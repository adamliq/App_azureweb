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

/** Is `plan` a complete SlicePlan (planned before) rather than a bare request? */
export const isPlanned = (plan) => !!plan && Array.isArray(plan.slices);

/**
 * Run a plan (planning it first when it is a bare request) and collect its chunks as text. A
 * slice that is retried drops what it delivered before (onDiscard), so a chunk is never counted
 * twice. → {plan, texts (in plan order), slices: [{id, rows, bytes, complete}], rows, bytes}
 */
export async function collect(source, plan, { purpose, signal, progress = () => {}, concurrency = 2, ...opts } = {}) {
  if (!isPlanned(plan)) {
    progress({ stage: "plan", detail: "census and skew" });
    plan = await source.plan({ purpose: purpose || plan?.purpose || "baseline", earliest: Number(plan.earliest), latest: Number(plan.latest),
      budgetRows: plan.budgetRows, extras: plan.extras !== false,
      ...(Array.isArray(plan.target) && plan.target.length ? { target: plan.target } : {}) }, { signal });
  }
  const dec = new TextDecoder("utf-8");
  const bySlice = new Map();
  let done = 0, rows = 0, bytes = 0;
  const total = plan.slices.length;
  const res = await runPlan(source, plan, { ...opts, concurrency, signal, semaphore: source.semaphore || null,
    onChunk: (c, slice) => {
      if (!bySlice.has(slice.id)) bySlice.set(slice.id, []);
      bySlice.get(slice.id).push(dec.decode(c.bytes));
    },
    onDiscard: (slice) => { bySlice.delete(slice.id); },
    onSlice: (r) => {
      done++; rows += r.rows || 0; bytes += r.bytes || 0;
      progress({ stage: "fetch", done, total, rows, detail: `${r.slice.id}: ${r.rows} rows` });
    } });
  const texts = [];
  for (const r of res) texts.push(...(bySlice.get(r.slice.id) || []));
  return { plan, texts, slices: res.map((r) => ({ id: r.slice.id, rows: r.rows, bytes: r.bytes, complete: r.complete !== false,
    endTag: r.endTag || "" })), rows, bytes };
}
