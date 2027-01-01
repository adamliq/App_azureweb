// Settings "Detection rules" card (design 5, 11.5): the CISA rule tables this build carries or the
// open run used, with their provenance (title, id, TLP, dates, sha256, the CISA source link and
// the licence note), the indicator counts by category, the coverage of each category by log
// source and what these logs cannot show; the on/off switch for the next analysis and the
// authorized and suppressed entries of the configuration, with what they did in the open run.
import { Fragment } from "preact";
import { useContext, useState } from "preact/hooks";
import { Ctx } from "../app.jsx";
import { Card, useAsync, ErrorNote } from "./basic.jsx";
import { CisaLegend, RuleLink } from "./CisaBadge.jsx";
import { fmtNum, plural, DASH } from "../format.js";
import { cisaCategory, sourceLabel, CISA_STATUS_NOTE } from "../labels.js";
import { tableRef, cisaPartial } from "../model/cisa.js";

const SOURCE_ORDER = ["afd", "waf", "agw", "agwf", "apim", "app", "aad_signin", "aad_audit", "kv", "graph", "mde_proc"];
const SHORT = { afd: "AFD", waf: "WAF", apim: "APIM", app: "App Svc", aad_signin: "Sign-ins", aad_audit: "Entra audit", kv: "Key Vault", graph: "Graph", mde_proc: "Defender" };

/** The coverage matrix as {sources, rows: [[category, [cell | null]]]} (pure; tested). */
export function coverageRows(cov) {
  if (!cov || typeof cov !== "object") return { sources: [], rows: [] };
  const seen = new Set();
  for (const v of Object.values(cov)) for (const k of Object.keys(v || {})) seen.add(k);
  const sources = [...SOURCE_ORDER.filter((s) => seen.has(s)), ...[...seen].filter((s) => !SOURCE_ORDER.includes(s)).sort()];
  return { sources, rows: Object.keys(cov).map((cat) => [cat, sources.map((s) => (cov[cat] && typeof cov[cat][s] === "string" ? cov[cat][s] : null))]) };
}

/** The status sentence of the open run's CISA block. */
export function cisaStatusText(st) {
  if (!st) return "The open report was made before CISA rule tables: not evaluated.";
  if (CISA_STATUS_NOTE[st]) return CISA_STATUS_NOTE[st];
  const why = cisaPartial(st);
  return why.length ? `Evaluated on part of the data only: ${why.join("; ")}.` : st;
}

const authText = (e) => [e.cidr && `network ${e.cidr}`, e.identity && `identity ${e.identity}`, e.ua && `user agent "${e.ua}"`, e.until && `until ${e.until}`].filter(Boolean).join(", ");

function Table({ t, enabled }) {
  const p = t.provenance || {}, r = t.rule || {};
  const ref = tableRef(t);
  const cov = coverageRows(t.coverage);
  const cats = Object.entries(t.by_category || {}).sort((a, b) => b[1] - a[1] || (a[0] < b[0] ? -1 : 1));
  return (
    <div data-testid="cisa-table">
      <h3 style={{ marginTop: 0 }}>{r.title || t.prefix} <span class="wp-tag">{t.prefix}</span>{enabled === false && <span class="wp-tag"> not enabled</span>}</h3>
      <dl class="wp-kv wp-cisa-prov" data-testid="cisa-provenance">
        <dt>Rule</dt><dd><span class="wp-mono">{r.id || p.rule_id || DASH}</span> {"\u00b7"} incident {r.incident || p.incident || DASH} {"\u00b7"} level {r.level || DASH}, status {r.status || DASH}</dd>
        <dt>Author, TLP</dt><dd>{r.author || p.author || DASH} {"\u00b7"} <b>TLP:{r.tlp || p.tlp || DASH}</b></dd>
        <dt>Dates</dt><dd>published {r.date || DASH} {"\u00b7"} modified {r.modified || DASH} {"\u00b7"} retrieved {p.retrieved || DASH}{p.modified === false ? " (vendored unmodified)" : p.modified ? " (modified locally)" : ""}</dd>
        <dt>Source</dt><dd>{ref?.url ? <RuleLink t={ref}>{ref.url}</RuleLink> : <span class="wp-mono">{p.source_url || DASH}</span>}{p.ref && <div class="wp-small wp-muted">{p.ref}</div>}</dd>
        <dt>Rule file sha256</dt><dd class="wp-mono wp-small" data-testid="cisa-sha256">{p.sha256 || DASH}</dd>
        <dt>Table digest</dt><dd class="wp-mono wp-small">{t.digest || DASH}{t.tag ? <span class="wp-muted"> (IR tag {t.tag})</span> : null}</dd>
        <dt>Licence</dt><dd class="wp-small">{p.licence || DASH}</dd>
        <dt>Indicators</dt><dd>{fmtNum(t.indicators)}{cats.length ? <div class="wp-ev" style={{ marginTop: "2px" }}>{cats.map(([k, n]) => <span class="wp-tag" key={k}>{cisaCategory(k)} {fmtNum(n)}</span>)}</div> : null}</dd>
      </dl>
      <h3>Coverage by log source</h3>
      <p class="wp-small wp-muted" style={{ margin: "0 0 6px" }}>Where each kind of indicator can be seen in the logs webprint reads. A dash: the source never carries it.</p>
      {cov.rows.length ? <div class="wp-table-wrap"><table class="wp-table wp-cisa-cov" data-testid="cisa-coverage" aria-label={`Coverage of ${t.prefix} by log source`}>
        <thead><tr><th>Indicator</th>{cov.sources.map((s) => <th key={s} title={sourceLabel(s)}>{SHORT[s] || s}</th>)}</tr></thead>
        <tbody>{cov.rows.map(([cat, cells]) => <tr key={cat}><td>{cat}</td>{cells.map((c, i) => <td key={cov.sources[i]} class={c === null ? "wp-muted" : /^gap/.test(c) ? "gap" : ""}>{c === null ? DASH : c}</td>)}</tr>)}</tbody>
      </table></div> : <p class="wp-small wp-muted">No coverage table.</p>}
      <h3>Not observable in these logs</h3>
      {(t.not_observable || []).length ? <ul class="wp-small" data-testid="cisa-not-observable" style={{ margin: "0 0 0 18px", padding: 0 }}>{t.not_observable.map((x, i) => <li key={i}>{x}</li>)}</ul>
        : <p class="wp-small wp-muted">Nothing listed.</p>}
    </div>
  );
}

function ConfigLists({ cfg, hits, parse }) {
  const auth = Array.isArray(cfg?.cisa_authorized) ? cfg.cisa_authorized : [];
  const sup = Array.isArray(cfg?.cisa_suppress) ? cfg.cisa_suppress : [];
  return (
    <div data-testid="cisa-config">
      <h3>Authorized sources (<span class="wp-mono">cisa_authorized</span>)</h3>
      <p class="wp-small wp-muted" style={{ margin: "0 0 4px" }}>Your own pentests and scanners: their hits stay visible (struck through) but score as context only.</p>
      {auth.length ? <ul class="wp-small" style={{ margin: "0 0 0 18px", padding: 0 }}>{auth.map((e, i) => <li key={i} class="wp-break">{authText(e) || JSON.stringify(e)}</li>)}</ul>
        : <p class="wp-small wp-muted">None.</p>}
      {hits && <p class="wp-small">Open run: {fmtNum(hits.authorized_sessions)} authorized {hits.authorized_sessions === 1 ? "session" : "sessions"}.</p>}
      <h3>Suppressed indicators (<span class="wp-mono">cisa_suppress</span>)</h3>
      <p class="wp-small wp-muted" style={{ margin: "0 0 4px" }}>Known-benign indicators in this estate: their hits are counted, never silently dropped, but raise nothing.</p>
      {sup.length ? <ul class="wp-small" style={{ margin: "0 0 0 18px", padding: 0 }}>{sup.map((e, i) => <li key={i}><span class="wp-mono">{String(e.id)}</span>{e.sources?.length ? ` in ${e.sources.map(sourceLabel).join(", ")}` : " in every source"}</li>)}</ul>
        : <p class="wp-small wp-muted">None.</p>}
      {(hits || parse?.suppressed != null) && <p class="wp-small">Open run: {fmtNum(hits?.suppressed ?? parse?.suppressed ?? 0)} suppressed hits.</p>}
      <p class="wp-small wp-muted">Edit both in the Configuration card above (the same JSON <span class="wp-mono">webprint --config</span> reads).</p>
    </div>
  );
}

export function CisaRulesCard() {
  const { api, run, toast } = useContext(Ctx);
  const [tick, setTick] = useState(0);
  const eng = useAsync(() => (api.has("cisaTables") ? api.call("cisaTables") : null), [tick]);
  const cfg = useAsync(() => (api.has("getConfig") ? api.call("getConfig") : null), [tick]);
  const rc = run?.cisa ?? null;
  const tables = rc?.tables?.length ? rc.tables : eng.data?.tables || [];
  const fromRun = !!rc?.tables?.length;
  const enabledList = eng.data?.enabled ?? (cfg.data?.config?.cisa_rules || null);
  const enabled = Array.isArray(enabledList) ? enabledList.length > 0 : null;
  const prefixes = (eng.data?.tables || []).map((t) => t.prefix).filter(Boolean);
  const toggle = async (on) => {
    try {
      await api.call("setConfig", { config: { cisa_rules: on ? prefixes : [] } });
      setTick((x) => x + 1);
      toast(on ? "CISA rule matching is on for the next analysis" : "CISA rule matching is off for the next analysis");
    } catch (e) { toast(e.message, "error"); }
  };
  return (
    <Card id="cisa-rules" title="Detection rules: CISA indicators" style={{ gridColumn: "1 / -1" }}
      sub="Public indicator rules from CISA, matched on every record before redaction; only indicator ids are stored, never the matched log text.">
      <ErrorNote error={eng.error || cfg.error} />
      <div class="wp-row" style={{ marginBottom: "8px" }} data-testid="cisa-status">
        {run && <span class="wp-small">Open run: <b>{rc ? rc.status : "not evaluated"}</b>. {cisaStatusText(rc?.status ?? null)}</span>}
        {enabled !== null && <label class="wp-check"><input type="checkbox" checked={enabled} disabled={!api.has("setConfig") || (!enabled && !prefixes.length)}
          onChange={(e) => toggle(e.target.checked)} data-testid="cisa-toggle" /> match CISA rules in the next analysis{enabledList?.length ? ` (${enabledList.join(", ")})` : ""}</label>}
      </div>
      {rc?.hits && <p class="wp-small" style={{ margin: "0 0 8px" }} data-testid="cisa-hits">
        Hits in the open run: {plural(rc.hits.records, "record")}, {plural(rc.hits.requests, "request")}, {plural(rc.hits.sessions, "session")} ({fmtNum(rc.hits.by_strength?.strong)} strong, {fmtNum(rc.hits.by_strength?.medium)} medium, {fmtNum(rc.hits.by_strength?.weak)} weak),
        {" "}{plural(rc.hits.ips, "address", "addresses")} ({fmtNum(rc.hits.ips_attributed)} attributed, {fmtNum(rc.hits.ips_shared_egress)} shared egress, {fmtNum(rc.hits.ips_claimed)} claimed), {plural(rc.hits.extras_events, "extra-source event")}, {plural(rc.indicators, "distinct indicator")}.</p>}
      {!tables.length ? <p class="wp-muted" data-testid="cisa-none">{eng.loading && api.has("cisaTables") ? "Loading\u2026"
        : rc && rc.status === "off" ? "CISA rule matching was off for the open run, and no engine is running to list the bundled tables."
          : "No CISA rule table to show: open an analysis made with rule tables, or start the browser engine."}</p>
        : <>
          {!fromRun && <p class="wp-small wp-muted">The tables this build carries{run ? " (the open run used none)" : ""}.</p>}
          {tables.map((t) => <Fragment key={t.prefix}><Table t={t} enabled={Array.isArray(enabledList) ? enabledList.includes(t.prefix) : null} /></Fragment>)}
        </>}
      {cfg.data?.config && <ConfigLists cfg={cfg.data.config} hits={rc?.hits || null} parse={rc?.parse} />}
      {!cfg.data?.config && rc?.hits && <p class="wp-small">Open run: {fmtNum(rc.hits.suppressed)} suppressed hits, {fmtNum(rc.hits.authorized_sessions)} authorized sessions (the configuration needs the browser engine).</p>}
      <h3>The badge</h3>
      <CisaLegend />
    </Card>
  );
}
