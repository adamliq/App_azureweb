// Overview (DESIGN.md 13.1): tiles, the nn_score histogram with the outlier threshold, the
// timeline, top entities by risk, the entity × signal heatmap and source coverage.
import { useContext, useMemo, useState } from "preact/hooks";
import { Ctx, NoRun } from "../app.jsx";
import { Card, Tile, useAsync, ErrorNote } from "../components/basic.jsx";
import { Chart, histogramOption, timelineOption, rankedBarsOption, heatmapOption, classifySeriesOption } from "../charts.jsx";
import { fmtNum } from "../format.js";
import { TABLES, sourceLabel, SOURCE_NOTE, EXEC_LABEL, TIER_LABEL, UNKNOWN_REASON_LABEL, CLASSIFY_NOTE } from "../labels.js";

/** report.classify (DESIGN.md 13.14 I): attack tier by execution primary, unknown shares, caveats */
function ClassificationCard({ cl }) {
  const m = cl.counts.matrix;
  const u = cl.unknown || {};
  return (
    <Card title="Classification" sub={CLASSIFY_NOTE} style={{ marginTop: "14px" }}>
      <div class="wp-table-wrap"><table class="wp-table wp-cls-matrix" data-testid="cls-matrix">
        <thead><tr><th>Attack by execution</th>{m.cols.map((c) => <th key={c}>{EXEC_LABEL[c] || c}</th>)}</tr></thead>
        <tbody>{m.rows.map((r, i) => <tr key={r}><th>{TIER_LABEL[r] || r}</th>{m.cells[i].map((n, j) => <td key={j} class={`num${n ? "" : " zero"}`}>{fmtNum(n)}</td>)}</tr>)}</tbody>
      </table></div>
      <div class="wp-small" data-testid="cls-unknown">
        Unknown execution: {fmtNum(u.all?.n)} of {fmtNum(cl.counts.sessions)} sessions ({fmtNum(u.all?.pct, 1)}%); among attack medium or high: {fmtNum(u.attack_ge_medium?.n)} ({fmtNum(u.attack_ge_medium?.pct, 1)}%)
        {u.by_reason && Object.keys(u.by_reason).length > 0 && <> {"\u00b7"} {Object.entries(u.by_reason).map(([k, n]) => `${UNKNOWN_REASON_LABEL[k] || k} ${fmtNum(n)}`).join(", ")}</>}
      </div>
      <div class="wp-small" data-testid="cls-ai">AI tooling recorded (host telemetry): {fmtNum(cl.counts.ai?.confirmed ?? 0)} sessions{cl.campaigns_ai_confirmed !== null && cl.campaigns_ai_confirmed !== undefined ? `, ${fmtNum(cl.campaigns_ai_confirmed)} campaigns` : ""} {"\u00b7"} AI assistance suspected: {fmtNum(cl.counts.ai?.suspected ?? 0)}</div>
      {cl.series && <ClassifySeries series={cl.series} />}
      {cl.caveats?.length > 0 && <ul class="wp-small wp-muted" style={{ margin: "4px 0 0 18px", padding: 0 }}>{cl.caveats.map((x, i) => <li key={i}>{x}</li>)}</ul>}
    </Card>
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
  const { api, run, setTab, openSession, theme, setFocus } = useContext(Ctx);
  const ov = useAsync(() => (run && api.can("overview") ? api.q("overview") : null), [run?.runId]);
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
  const NA = "n/a";
  return (
    <div>
      <div class="wp-tiles" data-testid="tiles">
        <Tile label="Sessions" value={fmtNum(run.sessions)} note={`${fmtNum(run.requests)} requests`} />
        <Tile label="Anomalies" value={fmtNum(run.anomalies)} note={`outlier ${fmtNum(c.OUTLIER)} \u00b7 cluster ${tg ? "n/a" : fmtNum(c.CLUSTER)} \u00b7 pattern ${fmtNum(c.PATTERN)} \u00b7 campaign ${fmtNum(c.CAMPAIGN)}`} onClick={() => filterTo({})} />
        <Tile label="Likely malicious" value={fmtNum(run.verdicts?.likely_malicious)} note={`${fmtNum(run.verdicts?.suspicious)} suspicious`} onClick={() => filterTo({ verdict: "likely_malicious" })} />
        {tg ? <Tile label="Clusters" value={NA} note="not evaluated (targeted run)" />
          : <Tile label="Clusters" value={fmtNum(run.clusters)} note="near-identical sessions across clients" onClick={() => filterTo({ type: "CLUSTER" })} />}
        <Tile label="Campaigns" value={fmtNum(run.campaigns?.total)} note={`${fmtNum(run.campaigns?.new)} new \u00b7 ${fmtNum(run.campaigns?.adaptive ?? run.campaigns?.agentic)} adaptive${run.campaigns?.ai_tooling !== null && run.campaigns?.ai_tooling !== undefined ? ` \u00b7 AI tooling recorded ${fmtNum(run.campaigns.ai_tooling)}` : ""} \u00b7 ${fmtNum(run.campaigns?.full_chain)} full chain${run.campaigns?.full_chain_inferred ? ` (${fmtNum(run.campaigns.full_chain_inferred)} web-inferred)` : ""}`} onClick={() => setTab("campaigns")} />
        {tg ? <Tile label="Emerging archetypes" value={NA} note="not evaluated (targeted run)" />
          : <Tile label="Emerging archetypes" value={fmtNum(run.emerging)} note={`${fmtNum(run.vanished)} vanished`} onClick={() => setTab("patterns")} />}
      </div>
      <ErrorNote error={ov.error} />
      {!api.can("overview") && <div class="wp-banner info">The browser engine does not serve the overview charts for this run yet.</div>}
      {opts && <div class="wp-grid cols-2">
        <Card title="Similarity to the baseline" sub="Each session's nearest-neighbour similarity to the baseline (log scale). Sessions left of the OUTLIER line are unlike anything seen before.">
          <Chart option={opts.hist} label="Histogram of nearest-neighbour similarity" />
        </Card>
        <Card title="Sessions over time" sub="Session start against similarity, coloured by the triage verdict. Click a point to open it.">
          <Chart option={opts.timeline} label="Sessions over time" onClick={(p) => { const i = p.value?.[2]; if (i !== undefined) openSession(o.timeline.sid[i]); }} />
        </Card>
        <Card title="Top entities by risk" sub="The highest heuristic risk among each entity's anomalies.">
          <Chart option={opts.top} height={Math.max(160, 24 * o.topEntities.length + 40)} label="Top entities by risk" onClick={(p) => filterTo({ text: p.name })} />
        </Card>
        <Card title="Signals by entity" sub="How many of each entity's anomalous sessions raised each signal.">
          {opts.heat ? <Chart option={opts.heat} height={360} label="Entity by signal heatmap" /> : <div class="wp-muted">No anomalies.</div>}
        </Card>
      </div>}
      {run.classify ? <ClassificationCard cl={run.classify} />
        : <div class="wp-small wp-muted" style={{ marginTop: "14px" }} data-testid="cls-none">Classification not in this report (engine &lt; 0.2).</div>}
      {o && <Card title="Source coverage" sub="Records the run parsed per source. A source with none is not connected; the README says what each adds." style={{ marginTop: "14px" }}>
        <div class="wp-row" data-testid="coverage">
          {[...TABLES.web_sources, ...TABLES.extra_sources].map((s) => (
            <span key={s} class={`wp-pill ${o.sources[s] ? "ok" : "warn"}`} title={SOURCE_NOTE[s]}>
              {sourceLabel(s)} <b>{o.sources[s] ? fmtNum(o.sources[s]) : "not connected"}</b>
            </span>))}
        </div>
      </Card>}
    </div>
  );
}
