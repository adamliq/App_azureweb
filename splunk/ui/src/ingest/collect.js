// From a Splunk window to IR text chunks inside the engine worker (splunk/DESIGN.md 7.1, 7.2):
// the page passes {splunk: {splunkdPath, csrf, app}, user} to init; buildBaseline and detect
// with a `plan` (or a bare {earliest, latest, budgetRows}) plan the slices from the census,
// stream each slice through Splunk Web's splunkd proxy, and hand every self-contained chunk
// (the `#wp` window line, the header and whole rows) to the caller as it arrives.
import { SplunkClient } from "./rest.js";
import { SplunkSource } from "./splunk.js";
import { runPlan } from "./source.js";

/** splunkd proxy path for SplunkClient: same-origin, so an absolute URL becomes its path. */
export function proxyPath(p) {
  if (!p) return "/en-US/splunkd/__raw";
  const m = /^[a-z][a-z0-9+.-]*:\/\/[^/]*(\/.*)?$/i.exec(p);
  return (m ? m[1] || "/" : p).replace(/\/$/, "");
}

/** A SplunkSource for the page's Splunk session, or null outside Splunk. */
export function splunkSource(init, opts = {}) {
  const s = init?.splunk;
  if (!s) return null;
  const { client: clientOpts = {}, ...rest } = opts;
  const client = new SplunkClient({ splunkdPath: proxyPath(s.splunkdPath), csrf: s.csrf || null, app: s.app || "webprint",
    user: init.user && init.user !== "anonymous" ? init.user : "-", ...clientOpts });
  // the app setting cisa (design 11.4): false runs the `_nocisa` IR searches
  return new SplunkSource({ ...(init.cisa === false ? { cisa: false } : {}), ...rest, client });
}

const fmtN = (n) => (Number.isFinite(Number(n)) ? Math.round(Number(n)).toLocaleString("en-US") : "?");

/** Is `plan` a complete SlicePlan (planned before) rather than a bare request? */
export const isPlanned = (plan) => !!plan && Array.isArray(plan.slices);

/**
 * Run a plan (planning it first when it is a bare request) and collect its chunks as text. A
 * slice that is retried drops what it delivered before (onDiscard), so a chunk is never counted
 * twice. → {plan, texts (in plan order), slices: [{id, rows, bytes, complete}], rows, bytes}
 */
export async function collect(source, plan, { purpose, signal, progress = () => {}, concurrency = 2, ...opts } = {}) {
  // progress v2 (DESIGN.md 8.4): every call names its stage ("plan" or "fetch"); totals are
  // exact (searches, slices) or the plan's estimate (rows), never invented
  if (!isPlanned(plan)) {
    const targeted = Array.isArray(plan.target) && plan.target.length;
    progress({ stage: "plan", detail: "census and skew", total: targeted && plan.extras !== false ? 3 : 2, unit: "searches", done: 0 });
    plan = await source.plan({ purpose: purpose || plan?.purpose || "baseline", earliest: Number(plan.earliest), latest: Number(plan.latest),
      budgetRows: plan.budgetRows, extras: plan.extras !== false,
      ...(targeted ? { target: plan.target } : {}) }, { signal, onSearch: () => progress({ stage: "plan", inc: 1, quiet: true }) });
  }
  const dec = new TextDecoder("utf-8");
  const bySlice = new Map();
  let done = 0, rows = 0, bytes = 0, pages = 0;
  let total = plan.slices.length;
  const est = Number(plan.estRows);
  const live = new Map();                       // slice id → [rows, bytes] delivered by its current attempt
  let liveRows = 0, liveBytes = 0;
  const sub = () => ({ slices: [done, total], bytes: liveBytes, ...(pages ? { pages } : {}), ...(source.mode ? { mode: source.mode } : {}) });
  progress({ stage: "fetch", unit: "rows", done: 0, ...(Number.isFinite(est) && est > 0 ? { total: est, totalKind: "estimate" } : {}), sub: sub(),
    detail: `${total} slice${total === 1 ? "" : "s"}` });
  if (plan.sampled) progress({ stage: "fetch", warn: { code: "sampled", text: `the window is larger than the row budget; sampling ${plan.blocks?.length ?? "some"} time blocks (about ${fmtN(est)} rows)` } });
  if (plan.overBudget) progress({ stage: "fetch", warn: { code: "over_budget", text: "no block fits the row budget; the newest block alone is fetched" } });
  // the Splunk source reports its search jobs, result pages and the export → jobs fallback here
  const hooks = { onJob: source.onJob, onPage: source.onPage, onWarn: source.onWarn };
  source.onJob = (slice, j) => progress({ stage: "fetch", quiet: true, sub: { splunk: { sid: String(j.sid || ""), state: j.state || "", pct: Math.round((j.progress || 0) * 100), events: j.events || 0, results: j.results || 0 } } });
  source.onPage = () => { pages++; progress({ stage: "fetch", quiet: true, sub: sub() }); };
  source.onWarn = (m) => progress({ stage: "fetch", quiet: true, sub: sub(), warn: { code: "fallback", text: m } });
  let res;
  try {
    res = await runPlan(source, plan, { ...opts, concurrency, signal, semaphore: source.semaphore || null,
      onChunk: (c, slice) => {
        if (!bySlice.has(slice.id)) bySlice.set(slice.id, []);
        bySlice.get(slice.id).push(dec.decode(c.bytes));
        const l = live.get(slice.id) || [0, 0];
        l[0] += c.rows || 0; l[1] += c.bytes.length;
        live.set(slice.id, l);
        liveRows += c.rows || 0; liveBytes += c.bytes.length;
        progress({ stage: "fetch", done: liveRows, sub: sub(), count: null });
      },
      onDiscard: (slice) => {
        bySlice.delete(slice.id);
        const l = live.get(slice.id);
        if (l) { liveRows -= l[0]; liveBytes -= l[1]; live.delete(slice.id); }
        progress({ stage: "fetch", done: liveRows, sub: sub(), quiet: true });
      },
      onRetry: (slice, attempt, why, ms) => progress({ stage: "fetch", quiet: true, detail: `waiting ${Math.round(ms / 1000)} s before retry`,
        warn: { code: "retry", key: slice.id, text: `slice ${slice.id}: ${String(why || "error").slice(0, 80)}; retry ${attempt + 1} in ${Math.round(ms / 1000)} s` } }),
      onSplit: (slice, parts) => {
        total += parts.length - 1;          // done never passes total
        progress({ stage: "fetch", quiet: true, sub: sub(), warn: { code: "split", key: slice.id, text: `slice ${slice.id} split in two (Splunk finalized the search)` } });
      },
      onSlice: (r) => {
        done++; rows += r.rows || 0; bytes += r.bytes || 0;
        progress({ stage: "fetch", done: liveRows, sub: sub(), detail: `${r.slice.id}: ${r.rows} rows` });
      } });
  } finally { Object.assign(source, hooks); }
  progress({ stage: "fetch", done: rows, count: { rowsFetched: rows, bytesFetched: bytes } });
  const texts = [];
  for (const r of res) texts.push(...(bySlice.get(r.slice.id) || []));
  return { plan, texts, slices: res.map((r) => ({ id: r.slice.id, rows: r.rows, bytes: r.bytes, complete: r.complete !== false,
    endTag: r.endTag || "" })), rows, bytes };
}
