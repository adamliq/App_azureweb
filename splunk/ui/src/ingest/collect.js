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

/** The searches source.plan(req) runs (the plan stage's total) */
export function planSearches(source, req) {
  const f = source?.constructor?.planSearches;
  if (typeof f === "function") return f(req, { probeK: source.probeK !== false });
  return Array.isArray(req?.target) && req.target.length && req.extras !== false ? 3 : 2;
}

/** Bytes of fetched chunks held while they wait for an earlier slice (O4): above it, a worker
 * whose slice is done waits before it fetches the next one. */
export const HOLD_BYTES = 256 * 2 ** 20;

/**
 * Run a plan (planning it first when it is a bare request) and collect its chunks. A slice that
 * is retried drops what it delivered before (onDiscard), so a chunk is never counted twice.
 * → {plan, texts (in plan order; null with onText), slices: [{id, rows, bytes, complete}], rows, bytes}
 *
 * onText(text, slice) (O4, streaming): each chunk is kept as bytes (outside the JS heap) until
 * its slice and every slice before it are done, then decoded and handed on, in plan order: the
 * same texts in the same order as `texts`, but the window is never held as text at once.
 * Finished slices waiting for an earlier one hold at most about `holdBytes`.
 *
 * The memory guard of collect (splunk/PERFORMANCE.md "Memory guard"):
 *   preflight(plan): after planning and before any fetch; throws to refuse (MemoryGuardError)
 *   watchdog: an engine/watchdog.js Watchdog, told the fetched rows and bytes at every chunk;
 *     when it trips, the fetch is aborted through an AbortController chained to `signal` (so the
 *     other slice's fetch stops and its search job is cancelled) and its error is thrown
 */
export async function collect(source, plan, { purpose, signal, progress = () => {}, concurrency = 2, preflight = null, watchdog = null,
  onText = null, holdBytes = HOLD_BYTES, ...opts } = {}) {
  const streaming = typeof onText === "function";
  // progress v2 (DESIGN.md 8.4): every call names its stage ("plan" or "fetch"); totals are
  // exact (searches, slices) or the plan's estimate (rows), never invented
  if (!isPlanned(plan)) {
    const targeted = Array.isArray(plan.target) && plan.target.length;
    const req = { purpose: purpose || plan?.purpose || "baseline", earliest: Number(plan.earliest), latest: Number(plan.latest),
      budgetRows: plan.budgetRows, extras: plan.extras !== false, ...(targeted ? { target: plan.target } : {}) };
    progress({ stage: "plan", detail: "census and skew", total: planSearches(source, req), unit: "searches", done: 0 });
    plan = await source.plan(req, { signal, onSearch: () => progress({ stage: "plan", inc: 1, quiet: true }) });
  }
  if (plan.kProbe?.error) progress({ stage: "plan", quiet: true, warn: { code: "k_probe", text: "the records-per-event probe failed; estimates count one row per event" } });
  else if (plan.rowsPerEvent > 1) progress({ stage: "plan", quiet: true, detail: `${plan.rowsPerEvent} records per event` });
  // the refusal comes before any fetch (a pre-planned plan is checked here as well)
  if (preflight) await preflight(plan);
  // a tripped watchdog aborts every slice of the plan, not only the one that tripped it
  const ctl = new AbortController();
  const onOuter = () => ctl.abort(signal.reason);
  if (signal) { if (signal.aborted) ctl.abort(signal.reason); else signal.addEventListener("abort", onOuter, { once: true }); }
  let guardErr = null;
  const guard = (fn) => {
    if (!watchdog || guardErr) return;
    try { fn(); } catch (e) {
      if (e?.name !== "MemoryGuardError") throw e;
      guardErr = e;
      ctl.abort();
      throw e;
    }
  };
  // the k re-check: measured rows of the web slices done against their padded estimate
  let measRows = 0, measEst = 0, revised = false;
  const dec = new TextDecoder("utf-8");
  const bySlice = new Map();           // slice id → its chunks (bytes when streaming, else text)
  let held = 0;                         // streaming: bytes fetched and not yet handed on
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
    res = await runPlan(source, plan, { ...opts, concurrency, signal: ctl.signal, semaphore: source.semaphore || null,
      onChunk: (c, slice) => {
        if (guardErr) throw guardErr;
        if (!bySlice.has(slice.id)) bySlice.set(slice.id, []);
        bySlice.get(slice.id).push(streaming ? c.bytes : dec.decode(c.bytes));
        if (streaming) held += c.bytes.length;
        const l = live.get(slice.id) || [0, 0];
        l[0] += c.rows || 0; l[1] += c.bytes.length;
        live.set(slice.id, l);
        liveRows += c.rows || 0; liveBytes += c.bytes.length;
        guard(() => watchdog.rows(liveRows, liveBytes, "fetch"));
        progress({ stage: "fetch", done: liveRows, sub: sub(), count: null });
      },
      onDiscard: (slice) => {
        if (streaming) for (const b of bySlice.get(slice.id) || []) held -= b.length;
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
        const w = r.slice.window ? r.slice.window[1] - r.slice.window[0] : 0;
        if (r.slice.kind === "web" && r.slice.estRows > 0 && w > 0) {
          measRows += r.rows || 0;
          measEst += r.slice.estRows * (r.slice.latest - r.slice.earliest) / w;
          const ratio = measEst > 0 ? measRows / measEst : 1;
          watchdog?.revise(ratio);
          // more than 1.5x off the estimate (k moved, or wider hours): re-projected, once
          if (!revised && (ratio > 1.5 || ratio < 1 / 1.5) && Number.isFinite(est) && est > 0) {
            revised = true;
            progress({ stage: "fetch", quiet: true, total: Math.round(est * ratio), totalKind: "estimate",
              warn: { code: "estimate_revised", text: `the first slice held ${ratio.toFixed(1)}x the estimated rows; the estimate is now about ${fmtN(est * ratio)} rows` } });
          }
          guard(() => watchdog.rows(liveRows, liveBytes, "fetch"));
        }
        progress({ stage: "fetch", done: liveRows, sub: sub(), detail: `${r.slice.id}: ${r.rows} rows` });
      },
      ...(streaming ? {
        // in plan order, once the slice and all before it are done: decode and hand on each chunk
        onOrdered: async (r) => {
          const parts = bySlice.get(r.slice.id) || [];
          bySlice.delete(r.slice.id);
          for (let i = 0; i < parts.length; i++) {
            const b = parts[i];
            parts[i] = null;
            held -= b.length;
            try { await onText(dec.decode(b), r.slice); } catch (e) {
              // a watchdog stop while parsing aborts the other slice's fetch too
              if (e?.name === "MemoryGuardError" && !guardErr) { guardErr = e; ctl.abort(); }
              throw e;
            }
          }
        },
        wait: () => held > holdBytes,
      } : {}) });
  } catch (e) {
    throw guardErr || e;
  } finally {
    Object.assign(source, hooks);
    signal?.removeEventListener?.("abort", onOuter);
  }
  if (guardErr) throw guardErr;
  progress({ stage: "fetch", done: rows, count: { rowsFetched: rows, bytesFetched: bytes } });
  let texts = null;
  if (!streaming) {
    texts = [];
    for (const r of res) texts.push(...(bySlice.get(r.slice.id) || []));
  }
  return { plan, texts, slices: res.map((r) => ({ id: r.slice.id, rows: r.rows, bytes: r.bytes, complete: r.complete !== false,
    endTag: r.endTag || "" })), rows, bytes };
}
