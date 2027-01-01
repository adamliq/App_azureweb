// The KQL hunting-queries download (design 0.1.7 section 8.1 and 14): Threat IPs' export menu,
// the Workers view ("KQL for these workers") and High fidelity. The file comes from the worker
// or the page model (kql.js, the twin of kql.py: the same bytes as `webprint kql`), is saved
// through download.js as <run>.webprint.kql, and the toast says only how many queries it holds.
// The lookback and table choice are remembered (localStorage "webprint:kql": two option words,
// never an address, an ID or a token).
import { useContext, useState } from "preact/hooks";
import { Ctx } from "../app.jsx";
import { download, exportName } from "../download.js";
import { KQL_WHATS, KQL_TABLES, KQL_LOOKBACKS, KQL_NOTE, kqlToast } from "../labels.js";

const KEY = "webprint:kql";
const LOOKBACKS = KQL_LOOKBACKS.map((x) => x[0]);
const TABLES = KQL_TABLES.map((x) => x[0]);

/** The remembered defaults: {lookback, tables}; anything else in storage is ignored. */
export function kqlDefaults() {
  let v = null;
  try { v = JSON.parse(localStorage.getItem(KEY) || "null"); } catch { v = null; }
  const lookback = v && LOOKBACKS.includes(v.lookback) ? v.lookback : "run";
  const tables = v && TABLES.includes(v.tables) ? v.tables : "all";
  return { lookback, tables };
}
/** Remember the defaults (only the two option words) */
export function setKqlDefaults({ lookback, tables }) {
  const d = { lookback: LOOKBACKS.includes(lookback) ? lookback : "run", tables: TABLES.includes(tables) ? tables : "all" };
  try { localStorage.setItem(KEY, JSON.stringify(d)); } catch { /* storage blocked */ }
  return d;
}

/** Fetch and save the KQL file of the open run: resolves to the query count (or null on error). */
export async function downloadKql(api, toast, opts) {
  try {
    const f = await api.q("kqlExport", opts);
    download(exportName(f.name), f.text, f.mime);
    toast(kqlToast(f.count));
    return f.count;
  } catch (e) { toast(e.message, "error"); return null; }
}

/**
 * The export group: what (fixed by `what` when given), tables, lookback and the Download button.
 * compact: one row without the note (the Workers view and High fidelity). filter: the Workers
 * view's {campaign, ip} (page memory only; passed to the model, never stored).
 */
export function KqlExport({ what = null, label = "KQL hunting queries (.kql)", compact = false, testid = "kql-export", filter = null }) {
  const { api, run, toast } = useContext(Ctx);
  const [d, setD] = useState(kqlDefaults);
  const [w, setW] = useState(what || "all");
  const [busy, setBusy] = useState(false);
  if (!run || !api.can("kqlExport")) return null;
  const pick = (k, v) => setD(setKqlDefaults({ ...d, [k]: v }));
  const go = async () => {
    setBusy(true);
    // filter: the Workers view's {campaign, ip}, so the file holds only the worker IDs listed there
    const f = filter && (filter.campaign || filter.ip) ? { campaign: filter.campaign || null, ip: filter.ip || null } : {};
    try { await downloadKql(api, toast, { what: what || w, tables: d.tables, lookback: d.lookback, ...f }); } finally { setBusy(false); }
  };
  return (
    <div class="wp-kql" role="group" aria-label="KQL hunting queries" data-testid={testid}>
      <div class="wp-row" style={{ gap: "6px" }}>
        {!what && <select class="wp-input" aria-label="KQL: what to hunt" data-testid={`${testid}-what`} value={w} onChange={(e) => setW(e.currentTarget.value)}>
          {KQL_WHATS.map(([k, l]) => <option key={k} value={k}>{l}</option>)}</select>}
        <select class="wp-input" aria-label="KQL: tables" data-testid={`${testid}-tables`} value={d.tables} onChange={(e) => pick("tables", e.currentTarget.value)}>
          {KQL_TABLES.map(([k, l]) => <option key={k} value={k}>{l}</option>)}</select>
        <select class="wp-input" aria-label="KQL: look-back" data-testid={`${testid}-lookback`} value={d.lookback} onChange={(e) => pick("lookback", e.currentTarget.value)}>
          {KQL_LOOKBACKS.map(([k, l]) => <option key={k} value={k}>{l}</option>)}</select>
        <button class="wp-btn sm" type="button" disabled={busy} data-testid={`${testid}-download`} title={KQL_NOTE} onClick={go}>{label}</button>
      </div>
      {!compact && <p class="wp-small wp-muted" style={{ margin: "4px 0 0" }}>{KQL_NOTE}</p>}
    </div>
  );
}
