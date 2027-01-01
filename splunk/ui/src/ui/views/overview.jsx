// Overview (DESIGN.md 13.1): tiles, the nn_score histogram with the outlier threshold, the
// timeline, top entities by risk, the entity × signal heatmap and source coverage.
import { useContext, useMemo, useState } from "preact/hooks";
import { Ctx, NoRun } from "../app.jsx";
import { Card, Tile, useAsync, ErrorNote } from "../components/basic.jsx";
import { AllowlistBanners, AllowlistToggle } from "../components/Allowlist.jsx";
import { Chart, histogramOption, timelineOption, rankedBarsOption, heatmapOption, classifySeriesOption, ipSeriesOption, themeVars, bucketLabel } from "../charts.jsx";
import { fmtNum } from "../format.js";
import { marksSourcesOn } from "../prefs.js";
import { TABLES, sourceLabel, SOURCE_NOTE, EXEC_LABEL, TIER_LABEL, UNKNOWN_REASON_LABEL, CLASSIFY_NOTE, AGW_FORMAT, MARKS_ONLY, SMB_GAP,
  TRAFFIC_NOTE, HPP_NOTE, UA_SERIES_MISSING, HEADERS_MISSING, ARTEX_NOTE, markSourceLabel } from "../labels.js";

/** The Source coverage pill of one source: "not in this run" for an absent one, and for the
 * marks-only sources in Splunk also "(off in Settings)" (design 0.1.7 section 14, R41) */
export function coverageText(s, n, { splunk = false, marksOn = false } = {}) {
  if (n) return fmtNum(n);
  return MARKS_ONLY.includes(s) && splunk && !marksOn ? "not in this run (off in Settings)" : "not in this run";
}

/** The Application Gateway lines of Source coverage (pure; tested): the join rate, the WAF mode,
 * the whole-second timestamps. [] without AGW rows. */
export function agwCoverage(sources, ps) {
  const a = Number(sources?.agw) || 0, f = Number(ps?.agwf) || 0;
  if (!a && !f) return [];
  const out = [];
  if (a) out.push(`Application Gateway access (${AGW_FORMAT.agw}): ${fmtNum(a)} requests${ps?.agw_l4 ? `; ${fmtNum(ps.agw_l4)} layer-4 rows and ${fmtNum(ps.agw_internal || 0)} internal rows dropped` : ""}.`);
  if (f) out.push(`Application Gateway firewall (${AGW_FORMAT.agwf}): ${fmtNum(f)} rows; join rate: ${fmtNum(ps?.agw_join || 0)} of ${fmtNum(a)} access requests carry joined firewall rows (by transaction id; ${a ? Math.round((100 * (ps?.agw_join || 0)) / a) : 0}%).${ps?.waf_only ? ` ${fmtNum(ps.waf_only)} firewall rows joined no access row.` : ""}`);
  const det = Number(ps?.waf_mode_detection) || 0;
  if (det) out.push(`WAF mode: ${fmtNum(det)} rows in Detection mode. Detection: matches were not blocked.${ps?.agw_mode_conflict ? ` ${fmtNum(ps.agw_mode_conflict)} rows disagreed on the mode (the firewall row's action wins).` : ""}`);
  out.push("Application Gateway logs whole seconds: timing signals that need the order within a second are not measured (\u201ccoarse timestamps\u201d).");
  return out;
}

/** The Traffic features card (report.traffic): distinct user agents per bucket with the spikes
 * ("rose", never "new"), repeated parameter names and header-set coverage. Descriptive only. */
function TrafficCard({ t, theme }) {
  const th = useMemo(() => themeVars(), [theme]);
  const s = t.series;
  const sec = s.unit === "day" ? 86400 : 3600;
  const values = useMemo(() => {
    if (!s.points.length) return [];
    const max = s.points[s.points.length - 1].b;
    const v = new Array(max + 1).fill(0);
    for (const p of s.points) v[p.b] = p.n;
    return v;
  }, [t]);
  const opt = useMemo(() => (values.length ? ipSeriesOption({ values, unit: s.unit, t0: s.b0 * sec, name: "distinct user agents", color: th.s1 }) : null), [values, theme]);
  const hd = t.headers || {};
  const logged = Object.entries(hd.logged || {});
  return (
    <Card title="Traffic features" sub={TRAFFIC_NOTE} style={{ marginTop: "14px" }}>
      <div class="wp-grid cols-2" data-testid="ov-traffic">
        <div>
          <h3>Distinct user agents per {s.unit}</h3>
          {opt ? <Chart option={opt} height={150} label={`Distinct user agents per ${s.unit}: ${values.join(", ")}`} /> : <div class="wp-muted wp-small">No user agents in this run.</div>}
          {s.spikes.length ? <ul class="wp-small" data-testid="ov-traffic-spikes" style={{ margin: "4px 0 0 18px", padding: 0 }}>{s.spikes.map((x) => <li key={x.bucket} class="wp-trend-spike">
            <span aria-hidden="true">{"\u25b2"} </span>{bucketLabel(s.unit, s.b0 * sec, x.bucket, true)} UTC: {x.text}{x.top_ips?.length ? `; ${x.top_ips_note}: ${x.top_ips.map((i) => i.ip).join(", ")}` : ""}</li>)}</ul>
            : <p class="wp-small wp-muted" data-testid="ov-traffic-nospike" style={{ margin: "4px 0 0" }}>No bucket rose above its recent median{s.missing.length ? ` (${s.missing.map((m) => UA_SERIES_MISSING[m] || m).join("; ")})` : ""}.</p>}
        </div>
        <div>
          <h3>Repeated parameter names</h3>
          <p class="wp-small" style={{ margin: 0 }} data-testid="ov-traffic-hpp">{t.hpp ? `${fmtNum(t.hpp.requests)} requests from ${fmtNum(t.hpp.ips)} addresses repeated a parameter name (${fmtNum(t.hpp.conflicting)} with conflicting values).` : "Not in this report."} <span class="wp-muted">{HPP_NOTE}; names only, no values.</span></p>
          <h3>Header sets</h3>
          <div class="wp-small" data-testid="ov-traffic-headers">{logged.length
            ? <>{fmtNum(hd.sets_seen)} distinct header-name sets over {fmtNum(hd.population)} entities; {fmtNum((hd.sets || []).length)} rare. Logged headers: {logged.map(([k, v]) => `${k}: ${v.join(", ") || "none of the expected"}`).join("; ")}.</>
            : <span class="wp-muted">{HEADERS_MISSING.no_headers}.</span>}
            {(hd.missing || []).filter((m) => m !== "no_headers").map((m) => <div key={m} class="wp-muted">{HEADERS_MISSING[m] || m}.</div>)}</div>
          {t.caveats.length > 0 && <p class="wp-small wp-muted" style={{ margin: "6px 0 0" }}>{t.caveats.join("; ")}.</p>}
        </div>
      </div>
    </Card>
  );
}

/** The ARTEX marks card: workers by confidence, name classes, the caveat and the Workers link */
function ArtexCard({ a, setTab }) {
  const none = !a.workers && !a.names && !a.generic;
  return (
    <Card title="ARTEX marks" sub={ARTEX_NOTE} style={{ marginTop: "14px" }}
      actions={<button class="wp-btn sm" type="button" data-testid="ov-artex-open" onClick={() => setTab("workers")}>Open Workers</button>}>
      <div data-testid="ov-artex" class="wp-small">
        {none ? <p style={{ margin: 0 }}>No worker ID or self-naming token in the ingested fields. Absence is not evidence.</p> : <>
          <p style={{ margin: 0 }}>Worker IDs: <b>{fmtNum(a.workers)}</b> ({fmtNum(a.strong)} strong leads, {fmtNum(a.lead)} leads) {"\u00b7"} name classes: <b>{fmtNum(a.names)}</b>{a.classes.length ? <> (<span class="wp-mono">{a.classes.join(", ")}</span>)</> : ""} {"\u00b7"} generic prefixes (low): {fmtNum(a.generic)}{a.authorized ? ` \u00b7 authorised testing: ${fmtNum(a.authorized)}` : ""}</p></>}
        <p class="wp-muted" style={{ margin: "4px 0 0" }}>Looked for in: {a.inRun.map(markSourceLabel).join(", ") || "no source in this run"}{(a.gaps || []).includes("smb") ? `. ${SMB_GAP}` : ""}.</p>
      </div>
    </Card>
  );
}

/** report.classify (DESIGN.md 13.14 I): attack tier by execution primary, unknown shares, caveats */
/** "Reaction pattern: N sessions (pause n, rephrase n, follow n); raised AI suspicion in k" (DESIGN.md 30) */
export function reactLine(rc) {
  if (!rc || typeof rc !== "object") return null;
  return `Reaction pattern: ${fmtNum(rc.family ?? 0)} of ${fmtNum(rc.assessed ?? 0)} assessed sessions (pause ${fmtNum(rc.think ?? 0)}, rephrase ${fmtNum(rc.rephrase ?? 0)}, follow ${fmtNum(rc.follow ?? 0)}); raised AI suspicion in ${fmtNum(rc.raised ?? 0)}${rc.behaviour_only ? `; AI suspected at low from behaviour only in ${fmtNum(rc.behaviour_only)}` : ""}`;
}

function ClassificationCard({ cl, onCell, onReact }) {
  const m = cl.counts.matrix;
  const u = cl.unknown || {};
  const label = (r, c, n) => `${fmtNum(n)} sessions with attack ${TIER_LABEL[r] || r} and execution ${EXEC_LABEL[c] || c}: show them in Anomalies`;
  return (
    <Card title="Classification" sub={CLASSIFY_NOTE} style={{ marginTop: "14px" }}>
      <div class="wp-table-wrap"><table class="wp-table wp-cls-matrix" data-testid="cls-matrix">
        <thead><tr><th>Attack by execution</th>{m.cols.map((c) => <th key={c}>{EXEC_LABEL[c] || c}</th>)}</tr></thead>
        <tbody>{m.rows.map((r, i) => <tr key={r}><th scope="row">{TIER_LABEL[r] || r}</th>{m.cells[i].map((n, j) => <td key={j} class={`num${n ? "" : " zero"}`}>
          {n && onCell ? <button type="button" class="wp-cellbtn" aria-label={label(r, m.cols[j], n)} title={label(r, m.cols[j], n)} onClick={() => onCell(r, m.cols[j])}>{fmtNum(n)}</button> : fmtNum(n)}</td>)}</tr>)}</tbody>
      </table></div>
      <TelemetryTiles cl={cl} />
      <div class="wp-small" data-testid="cls-unknown">
        Unknown execution: {fmtNum(u.all?.n)} of {fmtNum(cl.counts.sessions)} sessions ({fmtNum(u.all?.pct, 1)}%); among attack medium or high: {fmtNum(u.attack_ge_medium?.n)} ({fmtNum(u.attack_ge_medium?.pct, 1)}%)
        {u.by_reason && Object.keys(u.by_reason).length > 0 && <> {"\u00b7"} {Object.entries(u.by_reason).map(([k, n]) => `${UNKNOWN_REASON_LABEL[k] || k} ${fmtNum(n)}`).join(", ")}</>}
      </div>
      <div class="wp-small" data-testid="cls-ai">AI tooling recorded (host telemetry): {fmtNum(cl.counts.ai?.confirmed ?? 0)} sessions{cl.campaigns_ai_confirmed !== null && cl.campaigns_ai_confirmed !== undefined ? `, ${fmtNum(cl.campaigns_ai_confirmed)} campaigns` : ""} {"\u00b7"} AI assistance suspected: {fmtNum(cl.counts.ai?.suspected ?? 0)}</div>
      {cl.counts.react ? <div class="wp-small" data-testid="cls-react">{reactLine(cl.counts.react)}{cl.counts.react.family > 0 && onReact
        ? <> {"\u00b7"} <button type="button" class="wp-link" onClick={onReact} data-testid="cls-react-open">show them in Anomalies</button></> : ""}. <span class="wp-muted">Observed client behaviour; not proof of AI involvement.</span></div>
        : <div class="wp-small wp-muted" data-testid="cls-react-none">Reaction evidence not in this report (older engine).</div>}
      {cl.series && <ClassifySeries series={cl.series} />}
      {cl.caveats?.length > 0 && <ul class="wp-small wp-muted" style={{ margin: "4px 0 0 18px", padding: 0 }}>{cl.caveats.map((x, i) => <li key={i}>{x}</li>)}</ul>}
    </Card>
  );
}

const BAND_KEYS = [["lt_0_4", "lo", "below 0.4 (findings capped at low)"], ["0_4_to_0_7", "mid", "0.4 to 0.7 (capped at medium)"], ["ge_0_7", "hi", "0.7 or more"]];
const FIELD_LABEL = { ms_ts: "millisecond timestamps", latency: "latency", referer: "referer", ja4: "JA4 fingerprint", ua: "user agent", status: "status", bot: "bot-manager verdict" };

/** % unknown among attack >= medium, AI tooling from host telemetry, and telemetry completeness */
function TelemetryTiles({ cl }) {
  const u = cl.unknown || {};
  const bands = cl.tc_bands || {};
  const tot = BAND_KEYS.reduce((a, [k]) => a + (bands[k] || 0), 0) + (bands.null || 0);
  const topReason = Object.entries(u.by_reason || {}).filter(([, n]) => n > 0).sort((a, b) => b[1] - a[1] || (a[0] < b[0] ? -1 : 1))[0] || null;
  const missing = Object.entries(cl.fields || {}).filter(([, v]) => typeof v === "number" && v < 0.95).sort((a, b) => a[1] - b[1] || (a[0] < b[0] ? -1 : 1));
  return (
    <div class="wp-cls-tiles" data-testid="cls-tiles">
      <div data-testid="cls-unknown-ge-medium"><span class="wp-small">Unknown execution (attack medium or high)</span>
        <b class="big">{u.attack_ge_medium ? `${fmtNum(u.attack_ge_medium.pct, 1)}%` : "\u2013"}</b>
        <span class="wp-small wp-muted">{fmtNum(u.attack_ge_medium?.n)} {u.attack_ge_medium?.n === 1 ? "session" : "sessions"}{topReason ? `; most often overall: ${UNKNOWN_REASON_LABEL[topReason[0]] || topReason[0]} (${fmtNum(topReason[1])})` : ""}</span></div>
      <div data-testid="cls-ai-tile"><span class="wp-small">AI tooling recorded (host telemetry)</span>
        <b class="big">{fmtNum(cl.counts.ai?.confirmed ?? 0)}</b>
        <span class="wp-small wp-muted">sessions; web logs alone never record it</span></div>
      <div data-testid="cls-tc"><span class="wp-small">Telemetry completeness (sessions)</span>
        <div class="wp-tcbar" role="img" aria-label={BAND_KEYS.map(([k, , l]) => `${fmtNum(bands[k] || 0)} ${l}`).join(", ")}>
          {tot > 0 && BAND_KEYS.map(([k, c]) => (bands[k] ? <i key={k} class={c} style={{ width: `${(100 * bands[k]) / tot}%` }} /> : null))}</div>
        <span class="wp-small wp-tclegend" data-testid="cls-tc-legend">{BAND_KEYS.map(([k, c, l], i) => <span key={k}>{i ? " \u00b7 " : ""}<i class={`wp-swatch ${c}`} aria-hidden="true" />{fmtNum(bands[k] || 0)} {l}</span>)}</span>
        {missing.length > 0 && <div class="wp-small wp-muted" data-testid="cls-missing">Least complete inputs: {missing.slice(0, 4).map(([k, v]) => `${FIELD_LABEL[k] || k} ${fmtNum(100 * v, 0)}%`).join(", ")}</div>}</div>
    </div>
  );
}

const SCALES = [[60, "1 min (last 24 h)"], [900, "15 min (last 14 days)"], [86400, "1 day"]];
const TIER_SETS = [["all", "All sessions", ["high", "medium", "low", "none"]], ["ge_medium", "Attack medium or high", ["high", "medium"]],
  ["high", "Attack high", ["high"]]];

/** report.classify.series: sessions over time by execution primary, with a 1 min / 15 min / 1 day switch */
function ClassifySeries({ series }) {
  const { theme } = useContext(Ctx);
  const [scale, setScale] = useState(900);
  const [ts, setTs] = useState("all");
  const tiers = (TIER_SETS.find((x) => x[0] === ts) || TIER_SETS[0])[2];
  const opt = useMemo(() => classifySeriesOption({ series, scale, tiers, names: EXEC_LABEL }), [series, scale, ts, theme]);
  const n = series.scales[String(scale)]?.rows.length || 0;
  return (
    <div style={{ marginTop: "8px" }} data-testid="cls-series">
      <div class="wp-row wp-small">
        <span>Sessions by start, stacked by execution:</span>
        <span class="wp-seg" role="group" aria-label="Bucket size">{SCALES.map(([s, l]) => <button key={s} type="button" aria-pressed={s === scale} onClick={() => setScale(s)}>{l}</button>)}</span>
        <select class="wp-input" value={ts} aria-label="Attack tiers" onChange={(e) => setTs(e.currentTarget.value)}>
          {TIER_SETS.map(([k, l]) => <option key={k} value={k}>{l}</option>)}</select>
      </div>
      {n ? <Chart option={opt} height={240} label="Sessions over time by execution primary" />
        : <div class="wp-muted wp-small">No sessions in this bucket range.</div>}
    </div>
  );
}

export function OverviewView() {
  const { api, run, setTab, openSession, theme, setFocus, investigate, env, alGen = 0, showAl = false } = useContext(Ctx);
  const tr = useAsync(() => (run?.traffic && api.can("traffic") ? api.q("traffic") : null), [run?.runId]);
  const ax = useAsync(() => (run?.marks && api.can("artexOverview") ? api.q("artexOverview") : null), [run?.runId]);
  const ov = useAsync(() => (run && api.can("overview") ? api.q("overview", run.allowlist ? { allowlisted: showAl ? "show" : "hide" } : {}) : null), [run?.runId, alGen, showAl]);
  const o = ov.data;
  const opts = useMemo(() => (o ? {
    hist: histogramOption({ hist: o.hist, thresholds: o.thresholds }),
    timeline: timelineOption({ timeline: o.timeline, thresholds: o.thresholds }),
    top: rankedBarsOption({ items: o.topEntities.map((e) => ({ label: e.entity, value: e.risk, id: e.entity })), valueName: "max risk" }),
    heat: o.heatmap.entities.length ? heatmapOption(o.heatmap) : null,
  } : null), [o, theme]);
  if (!run) return <NoRun setTab={setTab} what="The overview" />;
  const filterTo = (f) => { setFocus((x) => ({ ...x, filter: f, session: null })); setTab("anomalies"); };
  const c = run.counts || {};
  const tg = !!run.target;     // a targeted run evaluates no clusters, emerging or vanished (22.6)
  const cold = run.target?.baseline === "none";      // nothing compared with a baseline (22.12)
  const NA = "n/a";
  return (
    <div>
      <div class="wp-tiles" data-testid="tiles">
        <Tile label="Sessions" value={fmtNum(run.sessions)} note={`${fmtNum(run.requests)} requests`} />
        <Tile label="Anomalies" value={fmtNum(run.anomalies)} note={`outlier ${cold ? "n/a" : fmtNum(c.OUTLIER)} \u00b7 cluster ${tg ? "n/a" : fmtNum(c.CLUSTER)} \u00b7 pattern ${fmtNum(c.PATTERN)} \u00b7 campaign ${fmtNum(c.CAMPAIGN)}`} onClick={() => filterTo({})} />
        <Tile label="Likely malicious" value={fmtNum(run.verdicts?.likely_malicious)} note={`${fmtNum(run.verdicts?.suspicious)} suspicious${run.allowlist?.suppressed?.anomalies ? ` \u00b7 ${fmtNum(run.allowlist.suppressed.anomalies)} allow-listed hidden` : ""}`} onClick={() => filterTo({ verdict: "likely_malicious" })} />
        {tg ? <Tile label="Clusters" value={NA} note="not evaluated (targeted run)" />
          : <Tile label="Clusters" value={fmtNum(run.clusters)} note="near-identical sessions across clients" onClick={() => filterTo({ type: "CLUSTER" })} />}
        <Tile label="Campaigns" value={fmtNum(run.campaigns?.total)} note={`${run.campaigns?.new === null ? "new: not compared" : `${fmtNum(run.campaigns?.new)} new`} \u00b7 ${fmtNum(run.campaigns?.adaptive ?? run.campaigns?.agentic)} adaptive${run.campaigns?.ai_tooling !== null && run.campaigns?.ai_tooling !== undefined ? ` \u00b7 AI tooling recorded ${fmtNum(run.campaigns.ai_tooling)}` : ""} \u00b7 ${fmtNum(run.campaigns?.full_chain)} full chain${run.campaigns?.full_chain_inferred ? ` (${fmtNum(run.campaigns.full_chain_inferred)} web-inferred)` : ""}`} onClick={() => setTab("campaigns")} />
        {tg ? <Tile label="Emerging archetypes" value={NA} note="not evaluated (targeted run)" />
          : <Tile label="Emerging archetypes" value={fmtNum(run.emerging)} note={`${fmtNum(run.vanished)} vanished`} onClick={() => setTab("patterns")} />}
      </div>
      {run.allowlist && <div style={{ marginTop: "10px" }}><AllowlistBanners info={run.allowlist} what="anomalies" hidden={run.allowlist.suppressed.anomalies} onInvestigate={investigate} />
        {run.allowlist.suppressed.anomalies > 0 && <div class="wp-row wp-small" style={{ marginTop: "6px" }} data-testid="ov-al-toggle"><AllowlistToggle n={run.allowlist.suppressed.anomalies} />
          <span class="wp-muted">{showAl ? "The charts below include them; the tiles above never count them." : "The charts below leave them out."}</span></div>}</div>}
      <ErrorNote error={ov.error} />
      {!api.can("overview") && <div class="wp-banner info">The browser engine does not serve the overview charts for this run yet.</div>}
      {opts && <div class="wp-grid cols-2">
        <Card title="Similarity to the baseline" sub={cold ? "No baseline: this run compared nothing with past behaviour." : "Each session's nearest-neighbour similarity to the baseline (log scale). Sessions left of the OUTLIER line are unlike anything seen before."}>
          {cold ? <div class="wp-muted" data-testid="hist-no-baseline">n/a: no baseline, so no outlier score and no similarity histogram.</div>
            : <Chart option={opts.hist} label="Histogram of nearest-neighbour similarity" />}
        </Card>
        <Card title="Sessions over time" sub={`Session start against similarity, coloured by the triage verdict. Click a point to open it.${o.timeline.total > o.timeline.shown ? ` ${fmtNum(o.timeline.shown)} of ${fmtNum(o.timeline.total)} sessions shown: every anomaly, and a stable sample of the others.` : ""}`}>
          <Chart option={opts.timeline} label="Sessions over time" onClick={(p) => { const i = p.value?.[2]; if (i !== undefined) openSession(o.timeline.sid[i]); }} />
        </Card>
        <Card title="Top entities by risk" sub="The highest heuristic risk among each entity's anomalies.">
          <Chart option={opts.top} height={Math.max(160, 24 * o.topEntities.length + 40)} label="Top entities by risk" onClick={(p) => filterTo({ text: p.name })} />
        </Card>
        <Card title="Signals by entity" sub="How many of each entity's anomalous sessions raised each signal.">
          {opts.heat ? <Chart option={opts.heat} height={360} label="Entity by signal heatmap" /> : <div class="wp-muted">No anomalies.</div>}
        </Card>
      </div>}
      {run.classify ? <ClassificationCard cl={run.classify} onCell={(tier, exec) => filterTo({ scope: "all", tier, exec })} onReact={() => filterTo({ scope: "anomalies", react: "fired" })} />
        : <div class="wp-small wp-muted" style={{ marginTop: "14px" }} data-testid="cls-none">Classification not in this report (engine &lt; 0.2).</div>}
      {tr.data?.available && <TrafficCard t={tr.data} theme={theme} />}
      {ax.data?.available && <ArtexCard a={ax.data} setTab={setTab} />}
      {o && <Card title="Source coverage" sub="Records the run parsed per source. A source with none is not in this run (not connected, or no rows in the window); the README says what each adds." style={{ marginTop: "14px" }}>
        <div class="wp-row" data-testid="coverage">
          {[...TABLES.web_sources, ...TABLES.extra_sources].map((s) => {
            const n = o.sources[s] ?? (s === "agwf" ? run.parse_stats?.agwf : MARKS_ONLY.includes(s) ? run.parse_stats?.[s] : 0);
            return (
            <span key={s} class={`wp-pill ${n ? "ok" : "warn"}`} title={SOURCE_NOTE[s]} data-testid={`coverage-${s}`}>
              {sourceLabel(s)} <b>{coverageText(s, n, { splunk: env?.source === "splunk", marksOn: marksSourcesOn() })}</b>
            </span>); })}
          <span class="wp-pill warn" title={SMB_GAP} data-testid="coverage-smb">SMB share names <b>not readable: gap</b></span>
        </div>
        {agwCoverage(run.sources, run.parse_stats).length > 0 && <ul class="wp-small" data-testid="coverage-agw-lines" style={{ margin: "8px 0 0 18px", padding: 0 }}>
          {agwCoverage(run.sources, run.parse_stats).map((x) => <li key={x}>{x}</li>)}</ul>}
        {run.classify?.fields && <div class="wp-small" style={{ marginTop: "8px" }} data-testid="coverage-fields">
          Field completeness (share of requests): {Object.entries(run.classify.fields).map(([k, v]) => `${FIELD_LABEL[k] || k} ${fmtNum(100 * v, 0)}%`).join(", ")}.</div>}
        {run.classify?.not_measurable?.length > 0 && <details class="wp-small" style={{ marginTop: "4px" }} data-testid="coverage-nm">
          <summary>Not measurable from these logs ({fmtNum(run.classify.not_measurable.length)})</summary>
          <ul style={{ margin: "4px 0 0 18px", padding: 0 }}>{run.classify.not_measurable.map((x) => <li key={x.id}><span class="wp-mono">{x.id}</span>: {x.why}</li>)}</ul>
          {run.classify.recommend?.length > 0 && <p class="wp-muted" style={{ margin: "4px 0 0" }}>To measure more: {run.classify.recommend.join("; ")}.</p>}
        </details>}
      </Card>}
    </div>
  );
}
