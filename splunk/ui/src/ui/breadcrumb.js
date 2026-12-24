// The Analyse breadcrumb (splunk/PERFORMANCE.md "Memory guard"): a tab that runs out of memory
// dies ("Aw, Snap") without any event the page could catch, so the page writes where a long job
// is at every stage change and removes it when the job ends. Found at the next load, it means the
// job never ended. Counters only: the operation, the stage, rows, sessions, the window (epoch
// seconds), the estimate and the time; never an address, a query, a file name or a search.
export const CRUMB_KEY = "webprint:lastJob";
const OPS = new Set(["detect", "buildBaseline"]);

const n = (x) => (Number.isFinite(Number(x)) && Number(x) >= 0 ? Math.round(Number(x)) : null);

/** The breadcrumb of a page job, or null for a job that leaves none. */
export function crumbOf(job, view = null) {
  if (!job || !OPS.has(job.name)) return null;
  const c = view?.counts || {};
  const w = job.params?.window;
  return {
    op: job.name,
    stage: typeof view?.cur?.id === "string" ? view.cur.id.slice(0, 24) : null,
    rows: n(c.rowsFetched ?? c.records ?? (view?.cur?.unit === "rows" ? view.cur.done : null)),
    sessions: n(c.sessions),
    window: Array.isArray(w) && w.length === 2 && w.every((x) => Number.isFinite(Number(x))) ? [Number(w[0]), Number(w[1])] : null,
    est: n(c.estBytes),
    at: Math.floor(Date.now() / 1000),
  };
}

/** Parse a stored breadcrumb, keeping only the known numeric fields (anything else is dropped). */
export function parseCrumb(text) {
  let o;
  try { o = JSON.parse(text); } catch { return null; }
  if (!o || typeof o !== "object" || !OPS.has(o.op)) return null;
  return { op: o.op, stage: typeof o.stage === "string" && /^[a-z]{1,24}$/.test(o.stage) ? o.stage : null, rows: n(o.rows), sessions: n(o.sessions),
    window: Array.isArray(o.window) && o.window.length === 2 && o.window.every((x) => Number.isFinite(x)) ? o.window : null, est: n(o.est), at: n(o.at) };
}

export function saveCrumb(c, store = globalThis.localStorage) {
  if (!c) return;
  try { store?.setItem(CRUMB_KEY, JSON.stringify(c)); } catch { /* storage blocked */ }
}

export function loadCrumb(store = globalThis.localStorage) {
  try { const t = store?.getItem(CRUMB_KEY); return t ? parseCrumb(t) : null; } catch { return null; }
}

export function clearCrumb(store = globalThis.localStorage) {
  try { store?.removeItem(CRUMB_KEY); } catch { /* storage blocked */ }
}

/** The banner text of a breadcrumb found at load. */
export function crumbText(c, { stageLabel = (x) => x, fmtNum = String } = {}) {
  if (!c) return "";
  const what = c.op === "buildBaseline" ? "The last baseline build" : "The last Analyse";
  const at = c.stage ? ` during ${stageLabel(c.stage)}` : "";
  const rows = c.rows ? ` with ${fmtNum(c.rows)} rows` : "";
  return `${what} did not finish${at}${rows}: the tab probably ran out of memory. Shorten the window, analyse one IP, or run the window in the CLI (Data).`;
}
