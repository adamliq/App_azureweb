// From a Splunk window to IR text chunks inside the engine worker (splunk/DESIGN.md 7.1, 7.2):
// the page passes {splunk: {splunkdPath, csrf, app}, user} to init; buildBaseline and detect
// with a `plan` (or a bare {earliest, latest, budgetRows}) plan the slices from the census,
// stream each slice through Splunk Web's splunkd proxy, and hand every self-contained chunk
// (the `#wp` window line, the header and whole rows) to the caller as it arrives.
import { SplunkClient } from "./rest.js";
import { SplunkSource } from "./splunk.js";
import { runPlan, Adaptive } from "./source.js";
import { scrubText } from "./scrub.js";
import { JOBS } from "./quota.js";
import { BB } from "./plan.js";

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
const KREPLAN = BB.k_replan, KREPLAN_BEFORE = BB.k_replan_before, KREPLAN_MIN_EST = 2000;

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
 * rollback {mark(slice), undo(mark, slice)} (0.1.9 design 4, amending 0.1.8 R14): with a consumer
 * that can take a slice back, the head-of-line slice (the earliest in plan order not yet handed
 * on) streams: its chunks are decoded and handed to onText as they arrive, after the chunks it
 * got while an earlier slice was still open. Its first streamed chunk takes a mark; a retry,
 * re-queue, split or expiry of the slice undoes it (awaited) before the slice runs again. So a
 * slice's rows reach the consumer when its last page arrived, or streamed as the head slice
 * with a checkpoint that any retry rolls back first. Without rollback, as before.
 *
 * The memory guard of collect (splunk/PERFORMANCE.md "Memory guard"):
 *   preflight(plan): after planning and before any fetch; throws to refuse (MemoryGuardError)
 *   watchdog: an engine/watchdog.js Watchdog, told the fetched rows and bytes at every chunk;
 *     when it trips, the fetch is aborted through an AbortController chained to `signal` (so the
 *     other slice's fetch stops and its search job is cancelled) and its error is thrown
 *
 * 0.1.8 (design 6 and 7): the plan's quota-derived concurrency (adaptive: down after a 429, a 503
 * or a long queue wait); progress `sub.fetch` {slice: [i, n], rows, rowsEst, bytes, etaS, rate,
 * jobs: {running, queued, paging, limit}, retries, waits, finalized, truncated, requeued, k}
 * built from numbers and fixed words only (no address, no search text, no user or role name);
 * every warning text that may carry Splunk text goes through scrubText; `finally` deletes every
 * job of the build still alive (10 s cap).
 */
/** progress sub.plan (design 7): numbers and fixed words only, from an allowlist of the plan's
 * fields (never the target, the search text, a user or a role name) */
export function planSub(plan) {
  const q = plan?.quota || null;
  const num = (v) => (Number.isFinite(Number(v)) ? Number(v) : null);
  const QS = new Set(["roles", "admin_default", "user_default"]);
  const sp = plan?.sampling || null;
  return {
    quota: q ? { diskMB: num(q.diskMB), jobs: num(q.jobs), source: QS.has(q.source) ? q.source : null, concurrency: num(q.concurrency ?? plan.concurrency) } : null,
    totalRows: num(plan?.totalRows), fractionBp: sp ? num(sp.fraction_bp) : null, tileS: sp ? num(sp.tile_s) : null,
    strata: sp && Array.isArray(sp.strata) ? [num(sp.strata[0]), num(sp.strata[1])] : null,
  };
}

export async function collect(source, plan, { purpose, signal, progress = () => {}, concurrency = 2, preflight = null, watchdog = null,
  onText = null, holdBytes = HOLD_BYTES, rollback = null, select = null, onSliceEnd = null, ...opts } = {}) {
  const { replan: _replan, ...runOpts } = opts;
  const streaming = typeof onText === "function";
  const headStream = streaming && !!rollback && typeof rollback.mark === "function" && typeof rollback.undo === "function";
  const marks = new Map();             // slice id → the consumer's mark (the slice streamed)
  const stream = { streamedChunks: 0, heldChunks: 0, undone: 0, peakHeld: 0 };
  // progress v2 (DESIGN.md 8.4): every call names its stage ("plan" or "fetch"); totals are
  // exact (searches, slices) or the plan's estimate (rows), never invented
  if (!isPlanned(plan)) {
    const targeted = Array.isArray(plan.target) && plan.target.length;
    const req = { purpose: purpose || plan?.purpose || "baseline", earliest: Number(plan.earliest), latest: Number(plan.latest),
      budgetRows: plan.budgetRows, extras: plan.extras !== false, ...(targeted ? { target: plan.target } : {}) };
    // 0.1.8: the baseline budget's inputs (numbers and fixed words; the engine sets rowsMax)
    for (const f of ["budgetSource", "rowsMax", "minPct", "windowPushdown"]) if (plan[f] !== undefined && plan[f] !== null) req[f] = plan[f];
    progress({ stage: "plan", detail: "census and skew", total: planSearches(source, req), unit: "searches", done: 0 });
    plan = await source.plan(req, { signal, onSearch: () => progress({ stage: "plan", inc: 1, quiet: true }) });
  }
  if (plan.kProbe?.error) progress({ stage: "plan", quiet: true, warn: { code: "k_probe", text: "the records-per-event probe failed; estimates count one row per event" } });
  else if (plan.rowsPerEvent > 1) progress({ stage: "plan", quiet: true, detail: `${plan.rowsPerEvent} records per event` });
  // the refusal comes before any fetch (a pre-planned plan is checked here as well)
  if (preflight) await preflight(plan);
  if (plan.refused) {
    const text = typeof plan.refused === "object" && plan.refused.text ? plan.refused.text : "no time block of the window fits the row budget";
    throw Object.assign(new Error(text), { code: plan.refused.code || "refused", detail: { code: plan.refused.code || "refused", facts: plan.refused.facts || null } });
  }
  // 0.1.9 (design 9, 10): a sliced baseline fetches only the cells its stored slices cannot give
  const full = plan;
  if (typeof select === "function") plan = { ...plan, slices: select(plan) };
  source.beginBuild?.();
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
  let measRows = 0, measEst = 0, revised = false, measuredOnce = false;
  let xRows = 0, xEst = 0;
  // 0.1.8 (design 5.3): a baseline whose first slices hold more than K_REPLAN x their estimate,
  // early in the fetch (below K_REPLAN_BEFORE of the plan), stops with code k_replan and the
  // measured factors; the engine re-plans within the budget (once: opts.replan)
  const replanOk = opts.replan === true && plan.purpose === "baseline";
  const planFetch = Math.max(1, Number(plan.fetchEstRows) || Number(plan.estRows) || 1);
  const dec = new TextDecoder("utf-8");
  const bySlice = new Map();           // slice id → its chunks (bytes when streaming, else text)
  let held = 0;                         // streaming: bytes fetched and not yet handed on
  let done = 0, rows = 0, bytes = 0, pages = 0;
  let total = plan.slices.length;
  const est = Number(plan.estRows);
  const live = new Map();                       // slice id → [rows, bytes] delivered by its current attempt
  let liveRows = 0, liveBytes = 0;
  // 0.1.8: the job path's counters (progress sub.fetch)
  const C = Math.max(1, Number(plan.concurrency) > 0 ? Number(plan.concurrency) : concurrency);
  const adaptive = plan.concurrency ? new Adaptive(C) : null;
  const jobState = new Map();                   // slice id → "queued" | "running" | "paging"
  let retries = 0, finalized = 0, truncated = 0, requeued = 0, lastWait = null, rowsEst = Number.isFinite(est) && est > 0 ? est : null;
  const t0 = Date.now();
  let rate = null, lastT = t0, lastRows = 0;
  const speed = () => {
    const now = Date.now(), dt = (now - lastT) / 1000;
    if (dt < 1) return;
    const r = Math.max(0, liveRows - lastRows) / dt;
    const a = 1 - Math.exp(-dt / 30);            // EWMA over about 30 s
    rate = rate === null ? r : rate + a * (r - rate);
    lastT = now; lastRows = liveRows;
  };
  // the wait in force (a cool-down, a queue): {code, s left} while it lasts, else null
  const waitNow = () => {
    if (!lastWait) return null;
    const left = lastWait.until - Date.now();
    return left > 0 ? { code: lastWait.code, s: Math.max(0, Math.ceil(Math.min(lastWait.s * 1000, left) / 1000)) } : null;
  };
  const fetchSub = () => {
    speed();
    let running = 0, queued = 0, paging = 0;
    for (const v of jobState.values()) { if (v === "queued") queued++; else if (v === "paging") paging++; else running++; }
    const rem = rowsEst !== null ? Math.max(0, rowsEst - liveRows) : null;
    const etaS = (done >= 2 || Date.now() - t0 >= 20000) && rate > 0 && rem !== null ? Math.round(rem / rate) : null;
    return { slice: [done, total], rows: liveRows, rowsEst: rowsEst !== null ? Math.round(rowsEst) : null, bytes: liveBytes, etaS,
      rate: rate === null ? null : Math.round(rate), jobs: { running, queued, paging, limit: adaptive ? adaptive.limit() : C },
      retries: (source.client?.retryCount || 0) + retries, waits: waitNow(), finalized, truncated, requeued, k: Number(plan.rowsPerEvent) || 1 };
  };
  const sub = () => ({ slices: [done, total], bytes: liveBytes, ...(pages ? { pages } : {}), ...(source.mode ? { mode: source.mode } : {}), fetch: fetchSub() });
  progress({ stage: "fetch", unit: "rows", done: 0, ...(Number.isFinite(est) && est > 0 ? { total: est, totalKind: "estimate" } : {}), sub: { ...sub(), plan: planSub(plan) },
    detail: `${total} slice${total === 1 ? "" : "s"}` });
  if (plan.sampled) {
    const sp = plan.sampling;
    progress({ stage: "fetch", warn: { code: "sampled", text: sp
      ? `the window is larger than the row budget; sampling ${Math.floor(sp.fraction_bp / 100)}.${Math.floor((sp.fraction_bp % 100) / 10)} % of its events in ${sp.tile_s > 0 && Array.isArray(sp.blocks) ? sp.blocks.reduce((n, [a, b]) => n + Math.round((b - a) / sp.tile_s), 0) : plan.blocks?.length ?? "some"} time blocks (about ${fmtN(est)} rows)`
      : `the window is larger than the row budget; sampling ${plan.blocks?.length ?? "some"} time blocks (about ${fmtN(est)} rows)` } });
  }
  if (plan.overBudget) progress({ stage: "fetch", warn: { code: "over_budget", text: "no block fits the row budget; the newest block alone is fetched" } });
  // the Splunk source reports its search jobs, result pages and the export → jobs fallback here
  const hooks = { onJob: source.onJob, onPage: source.onPage, onWarn: source.onWarn, plannedMaxCount: source.plannedMaxCount };
  const client = source.client || null;
  const clientHooks = client ? { onWait: client.onWait } : null;
  source.plannedMaxCount = plan.maxCount ?? null;
  // the sid is our own text (webprint_ir_<random>_<n>_<attempt>), never an address or a hash
  source.onJob = (slice, j) => {
    const st = String(j.state || "");
    // the k check before paging (0.1.8 design 5.3): a done job's result count against the
    // slice's estimate, so a k far above the probe re-plans before its rows are held
    if (replanOk && !guardErr && st === "DONE" && slice?.kind === "web" && Number(j.results) > 0 && slice.estRows >= KREPLAN_MIN_EST) {
      const est0 = slice.edgePad || !slice.window ? slice.estRows : slice.estRows * (slice.latest - slice.earliest) / Math.max(1, slice.window[1] - slice.window[0]);
      const jr = Number(j.results) / Math.max(1, est0);
      if (jr > KREPLAN && measEst < KREPLAN_BEFORE * planFetch) {
        const kNew = Math.round(Number(plan.rowsPerEvent || 1) * jr * 100) / 100;
        guardErr = Object.assign(new Error(`the records per event were about ${kNew}, not ${plan.rowsPerEvent}`), { code: "k_replan", plan, k: kNew, kx: null, ratio: jr });
        ctl.abort();
        return;
      }
    }
    jobState.set(slice.id, st === "QUEUED" ? "queued" : st === "DONE" ? "paging" : "running");
    progress({ stage: "fetch", quiet: true, sub: { splunk: { sid: String(j.sid || ""), state: st, pct: Math.round((j.progress || 0) * 100), events: j.events || 0, results: j.results || 0 }, fetch: fetchSub() } });
  };
  source.onPage = (slice) => { pages++; if (slice?.id) jobState.set(slice.id, "paging"); progress({ stage: "fetch", quiet: true, sub: sub() }); };
  source.onWarn = (m) => progress({ stage: "fetch", quiet: true, sub: sub(), warn: { code: "fallback", text: scrubText(m) } });
  if (client) {
    client.onWait = (w) => {
      lastWait = { code: String(w.code), s: Number(w.s) || 0, until: Date.now() + Math.max(2, Number(w.s) || 0) * 1000 };
      // a busy search head or a long queue: one search fewer for a minute
      if (adaptive && (w.code === "http_429" || w.code === "http_503" || (w.code === "queued" && w.s > JOBS.QUEUE_SLOW_S))) adaptive.down();
      progress({ stage: "fetch", quiet: true, sub: sub() });
    };
  }
  const sem = source.semaphore || null;
  const semN = sem ? sem.n : null;
  if (sem && C > sem.n) sem.n = C;
  const handOn = async (b, slice) => {
    try { await onText(dec.decode(b), slice); } catch (e) {
      // a watchdog stop while parsing aborts the other slice's fetch too
      if (e?.name === "MemoryGuardError" && !guardErr) { guardErr = e; ctl.abort(); }
      throw e;
    }
  };
  let res;
  try {
    res = await runPlan(source, plan, { ...runOpts, concurrency: C, adaptive, signal: ctl.signal, semaphore: sem,
      onChunk: async (c, slice, isHead) => {
        if (guardErr) throw guardErr;
        if (headStream && isHead?.()) {
          if (!marks.has(slice.id)) marks.set(slice.id, await rollback.mark(slice));
          // the chunks that came while an earlier slice was open go first, in order
          const parts = bySlice.get(slice.id);
          if (parts && parts.length) {
            bySlice.set(slice.id, []);
            for (let i = 0; i < parts.length; i++) { const b = parts[i]; parts[i] = null; held -= b.length; await handOn(b, slice); }
          }
          stream.streamedChunks++;
          await handOn(c.bytes, slice);
        } else {
          if (!bySlice.has(slice.id)) bySlice.set(slice.id, []);
          bySlice.get(slice.id).push(streaming ? c.bytes : dec.decode(c.bytes));
          if (streaming) { held += c.bytes.length; stream.heldChunks++; if (held > stream.peakHeld) stream.peakHeld = held; }
        }
        const l = live.get(slice.id) || [0, 0];
        l[0] += c.rows || 0; l[1] += c.bytes.length;
        live.set(slice.id, l);
        liveRows += c.rows || 0; liveBytes += c.bytes.length;
        // the bytes held before parse count for a baseline (R22, R24; outside the JS heap)
        if (watchdog?.kind === "baseline" || watchdog?.kind === "sliced") watchdog.c.held = held;
        guard(() => watchdog.rows(liveRows, liveBytes, "fetch"));
        progress({ stage: "fetch", done: liveRows, sub: sub(), count: null });
      },
      onDiscard: async (slice) => {
        jobState.delete(slice.id);
        if (marks.has(slice.id)) {
          const m = marks.get(slice.id);
          marks.delete(slice.id);
          stream.undone++;
          await rollback.undo(m, slice);
        }
        if (streaming) for (const b of bySlice.get(slice.id) || []) held -= b.length;
        bySlice.delete(slice.id);
        const l = live.get(slice.id);
        if (l) { liveRows -= l[0]; liveBytes -= l[1]; live.delete(slice.id); }
        progress({ stage: "fetch", done: liveRows, sub: sub(), quiet: true });
      },
      onRetry: (slice, attempt, why, ms) => {
        retries++;
        jobState.delete(slice.id);
        progress({ stage: "fetch", quiet: true, detail: `waiting ${Math.round(ms / 1000)} s before retry`, sub: sub(),
          warn: { code: "retry", key: slice.id, text: `slice ${slice.id}: ${scrubText(String(why || "error")).slice(0, 80)}; retry ${attempt + 1} in ${Math.round(ms / 1000)} s` } });
      },
      onFault: (e) => {
        if (adaptive && (e?.status === 429 || e?.status === 503 || e?.code === "queued")) adaptive.down();
      },
      onRequeue: (slice, n) => {
        requeued++;
        jobState.delete(slice.id);
        progress({ stage: "fetch", quiet: true, sub: sub(), warn: { code: "requeued", key: slice.id,
          text: `slice ${slice.id}: Splunk kept refusing or dropping its search; it runs again later (${n} of ${JOBS.SLICE_RETRIES})` } });
      },
      onSplit: (slice, parts, why = "finalized") => {
        total += parts.length - 1;          // done never passes total
        jobState.delete(slice.id);
        if (why === "truncated") truncated++; else finalized++;
        progress({ stage: "fetch", quiet: true, sub: sub(), warn: { code: why === "truncated" ? "truncated" : "split", key: slice.id,
          text: why === "truncated" ? `slice ${slice.id} split in two (the search reached its result limit; rows re-fetched)`
            : `slice ${slice.id} split in two (Splunk finalized the search; rows re-fetched)` } });
      },
      onSlice: (r) => {
        done++; rows += r.rows || 0; bytes += r.bytes || 0;
        jobState.delete(r.slice.id);
        const w = r.slice.window ? r.slice.window[1] - r.slice.window[0] : 0;
        if (r.slice.kind === "web" && r.slice.estRows > 0 && w > 0) {
          measRows += r.rows || 0;
          // an edge-padded slice's estimate is already its fetch (its own _time range)
          const sliceEst = r.slice.edgePad ? r.slice.estRows : r.slice.estRows * (r.slice.latest - r.slice.earliest) / w;
          measEst += sliceEst;
          // the measured rows per event and bytes per row after the first web slice (the next
          // plan sizes its slices with them; this one is revised through the watchdog's ratio)
          if (!measuredOnce && typeof source.measured === "function" && plan.rowsPerEvent > 0 && (r.rows || 0) > 0) {
            measuredOnce = true;
            source.measured(r.rows || 0, sliceEst / plan.rowsPerEvent, r.bytes || 0, (Date.now() - t0) / 1000);
          }
          const ratio = measEst > 0 ? measRows / measEst : 1;
          if (replanOk && ratio > KREPLAN && measEst < KREPLAN_BEFORE * planFetch && measEst >= KREPLAN_MIN_EST) {
            const kNew = Math.round(Number(plan.rowsPerEvent || 1) * ratio * 100) / 100;
            const xr = xEst > 0 ? xRows / xEst : 1;
            guardErr = Object.assign(new Error(`the records per event were about ${kNew}, not ${plan.rowsPerEvent}`),
              { code: "k_replan", plan, k: kNew, kx: xr > KREPLAN ? Math.round(Number(plan.extrasPerEvent || 1) * xr * 100) / 100 : null, ratio });
            ctl.abort();
            throw guardErr;
          }
          watchdog?.revise(ratio);
          // more than 1.5x off the estimate (k moved, or wider hours): re-projected, once
          if (!revised && (ratio > 1.5 || ratio < 1 / 1.5) && Number.isFinite(est) && est > 0) {
            revised = true;
            rowsEst = est * ratio;
            progress({ stage: "fetch", quiet: true, total: Math.round(est * ratio), totalKind: "estimate",
              warn: { code: "estimate_revised", text: `the first slice held ${ratio.toFixed(1)}x the estimated rows; the estimate is now about ${fmtN(est * ratio)} rows` } });
          }
          guard(() => watchdog.rows(liveRows, liveBytes, "fetch"));
        }
        if (r.slice.kind === "extras" && r.slice.estRows > 0) { xRows += r.rows || 0; xEst += r.slice.estRows; }
        progress({ stage: "fetch", done: liveRows, sub: sub(), detail: `${r.slice.id}: ${r.rows} rows` });
      },
      ...(streaming ? {
        // in plan order, once the slice and all before it are done: decode and hand on each chunk
        onOrdered: async (r) => {
          const parts = bySlice.get(r.slice.id) || [];
          bySlice.delete(r.slice.id);
          marks.delete(r.slice.id);
          for (let i = 0; i < parts.length; i++) {
            const b = parts[i];
            parts[i] = null;
            held -= b.length;
            await handOn(b, r.slice);
          }
          // the slice is complete in the consumer: its end tag (a sliced baseline's cell keeps it)
          if (onSliceEnd) await onSliceEnd(r.slice, { complete: r.complete !== false, endTag: r.endTag || "" });
        },
        wait: () => held > holdBytes,
      } : {}) });
  } catch (e) {
    throw guardErr || e;
  } finally {
    // every job of the build still alive is deleted (a cancel, a failure, a watchdog stop; after
    // a success there is none): at most 10 s, then ttl and auto_cancel reap the rest
    try { await source.cleanup?.({ capMs: 10000 }); } catch { /* best effort */ }
    Object.assign(source, hooks);
    if (client) Object.assign(client, clientHooks);
    if (sem && semN !== null) sem.n = semN;
    signal?.removeEventListener?.("abort", onOuter);
  }
  if (guardErr) throw guardErr;
  progress({ stage: "fetch", done: rows, sub: sub(), count: { rowsFetched: rows, bytesFetched: bytes } });
  let texts = null;
  if (!streaming) {
    texts = [];
    for (const r of res) texts.push(...(bySlice.get(r.slice.id) || []));
  }
  return { plan: full, texts, stream, slices: res.map((r) => ({ id: r.slice.id, rows: r.rows, bytes: r.bytes, complete: r.complete !== false,
    endTag: r.endTag || "" })), rows, bytes };
}
