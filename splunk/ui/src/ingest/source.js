// IR sources and the slice runner (splunk/DESIGN.md sections 7.1 and 7.2).
//
//   interface IrSource {
//     kind: "splunk" | "file" | "demo";
//     plan(req: {purpose, earliest, latest, budgetRows?, extras}): Promise<SlicePlan>;
//     open(slice, signal, {attempt}): Promise<ReadableStream<Uint8Array>>;   // raw CSV bytes
//     onIncomplete?(slice, attempt): void;    // the sentinel did not arrive
//     onError?(slice, err, attempt): boolean; // true: handled (e.g. switched to jobs), retry
//   }
//   Slice     {id, kind: "web"|"extras", earliest, latest (_time, padded), window: [a, b],
//              estRows, sentinel?: boolean (default true), ownMeta?: boolean}
//   SlicePlan {id, purpose, window, pad, slices, estRows, sampled, blocks?}
//
// runSlice streams one slice through the RowSplitter into `onChunk` (awaited: the backpressure
// of section 7.2), checks the sentinel, retries a broken slice from the start (after telling
// `onDiscard` to drop the slice's partial output), and splits a slice Splunk finalized early.
// runPlan runs a plan's slices, at most `concurrency` (2: section 6.5) at a time.
//
// 0.1.8 (design 6.2, 6.4, 6.5): the concurrency adapts (an Adaptive: down by one for 60 s after a
// 429, a 503 or a long queue wait, up again after 5 clean slices); a slice whose retries are
// spent is queued again at the end of the plan, SLICE_RETRIES times, so no single 408 or 429
// aborts a build; a slice Splunk finalized or truncated (max_count) is split and run again
// (exact: the kept rows of a finalized job are never mixed with a re-run, R15); a job that
// expired (404) is run again without counting as a fault of Splunk (R20).
import { splitRows, CHUNK_BYTES } from "./splitter.js";
import { isTransient, sleep } from "./rest.js";
import { JOBS } from "./quota.js";
import { scrubText } from "./scrub.js";
import { IR_VERSION } from "../engine/ir.js";

export class SliceError extends Error {
  constructor(message, { slice, cause, exhausted = false } = {}) {
    super(message);
    this.name = "SliceError";
    this.slice = slice;
    if (cause) this.cause = cause;
    // the slice's retries were spent on transient failures: runPlan may queue it again
    this.exhausted = exhausted;
  }
}

/**
 * Adaptive concurrency (design 6.2): `limit()` slices at once, starting at `max`. down() (a 429,
 * a 503, a queue wait over 30 s) lowers it by one, to at least 1, and holds it for `holdMs`;
 * after `upAfter` consecutive clean slices and the hold, it goes up by one, to at most `max`.
 */
export class Adaptive {
  constructor(max, { holdMs = JOBS.ADAPT_DOWN_S * 1000, upAfter = JOBS.ADAPT_UP_AFTER, now = () => Date.now() } = {}) {
    this.max = Math.max(1, max | 0);
    this.cur = this.max;
    this.holdMs = holdMs;
    this.upAfter = upAfter;
    this.now = now;
    this.until = 0;
    this.clean = 0;
    this.lastDown = -Infinity;
    this.downs = 0;
  }
  limit() {
    if (this.cur < this.max && this.now() >= this.until && this.clean >= this.upAfter) { this.cur++; this.clean = 0; }
    return this.cur;
  }
  down() {
    const t = this.now();
    this.until = t + this.holdMs;
    this.clean = 0;
    // one step per burst: the refusals of one moment count once
    if (t - this.lastDown < 2000) return this.cur;
    this.lastDown = t;
    this.downs++;
    this.cur = Math.max(1, this.cur - 1);
    return this.cur;
  }
  ok() { this.clean++; }
}

export function sliceMeta(slice) {
  const m = { ir: IR_VERSION, kind: slice.kind, slice: slice.id, window: slice.window };
  if (slice.target) m.target = slice.target;          // a targeted web slice (ir.fetch --target-ip)
  return m;
}

/** Halve a slice (a finalized search): two slices with the same pad, ids suffixed a/b. An
 * edge-padded slice (its _time range is its own, the window is its block's) halves its _time
 * range and keeps the window. */
export function splitSlice(slice, minSeconds = 300) {
  if (slice.edgePad) {
    const x = slice.earliest, y = slice.latest;
    const min = Math.min(minSeconds, 10);
    if (y - x < 2 * min) return null;
    const m = x + Math.floor((y - x) / 2);
    const half = (p, q, sfx) => ({ ...slice, id: slice.id + sfx, earliest: p, latest: q, estRows: Math.round((slice.estRows || 0) / 2) });
    return [half(x, m, "a"), half(m, y, "b")];
  }
  const [a, b] = slice.window;
  if (b - a < 2 * minSeconds) return null;
  const m = a + Math.floor((b - a) / 2);
  const padLo = a - slice.earliest, padHi = slice.latest - b;
  const half = (x, y, s) => ({ ...slice, id: slice.id + s, window: [x, y], earliest: x - padLo, latest: y + padHi,
    estRows: Math.round((slice.estRows || 0) / 2) });
  return [half(a, m, "a"), half(m, b, "b")];
}

/**
 * → {slice, rows, bytes, chunks, attempts} or {slice, split: [s1, s2]}.
 */
export async function runSlice(source, slice, { onChunk, onDiscard, onRetry, onFault, signal, chunkBytes = CHUNK_BYTES,
                                                tries = 3, backoffMs = 1000, minSplit = 300, maxExpired = 5 } = {}) {
  const wantSentinel = slice.sentinel !== false;
  let lastErr = null, expired = 0, n = 0;
  for (let attempt = 0; attempt < tries; attempt++, n++) {
    if (signal?.aborted) throw signal.reason ?? new DOMException("aborted", "AbortError");
    let delivered = 0;
    try {
      const stream = await source.open(slice, signal, { attempt: n });
      const it = splitRows(stream, { chunkBytes, signal, tag: slice.id, meta: slice.ownMeta ? null : sliceMeta(slice) });
      let res;
      for (;;) {
        const { value, done } = await it.next();
        if (done) { res = value; break; }
        delivered++;
        await onChunk?.(value, slice);
      }
      if (!wantSentinel || res.complete) {
        return { slice, rows: res.rows, bytes: res.bytes, chunks: res.chunks, attempts: attempt + 1, complete: res.complete,
                 endTag: res.endTag || "" };
      }
      lastErr = new SliceError(`slice ${slice.id}: the stream ended without the ~end sentinel`, { slice });
      source.onIncomplete?.(slice, attempt);
    } catch (e) {
      if (e?.name === "AbortError") throw e;
      if (e?.finalized || e?.code === "truncated") {
        // exact (D5, R15): the finalized or truncated job's rows are dropped, its window halved
        if (delivered) await onDiscard?.(slice, attempt);
        const parts = splitSlice(slice, minSplit);
        if (parts) return { slice, split: parts, why: e?.code === "truncated" ? "truncated" : "finalized" };
        throw new SliceError(`slice ${slice.id}: Splunk ${e?.code === "truncated" ? "cut the results of" : "finalized"} the search and the slice is too short to split`, { slice, cause: e });
      }
      onFault?.(e, slice);
      if (e?.code === "job_expired" && expired < maxExpired) {
        // R20: the job was reaped while it waited; run it again (not a fault of Splunk)
        expired++;
        if (delivered) await onDiscard?.(slice, attempt);
        attempt--;
        continue;
      }
      lastErr = e;
      const handled = source.onError?.(slice, e, attempt) === true;
      if (!handled && !isTransient(e) && !(e instanceof SliceError)) {
        if (delivered) await onDiscard?.(slice, attempt);
        throw e;
      }
    }
    if (delivered) await onDiscard?.(slice, attempt);
    if (attempt + 1 < tries) {
      onRetry?.(slice, attempt, lastErr?.message || String(lastErr), backoffMs * 2 ** attempt);
      await sleep(backoffMs * 2 ** attempt, signal);
    }
  }
  throw lastErr instanceof SliceError ? Object.assign(lastErr, { exhausted: true })
    : new SliceError(`slice ${slice.id} failed after ${tries} tries: ${lastErr?.message || lastErr}`, { slice, cause: lastErr, exhausted: true });
}

/**
 * Run every slice of a plan; slices that Splunk finalized are split and queued again. Results
 * come back in plan order (a split slice's halves in its place). `skip(slice)` → true leaves a
 * slice out (already cached or complete in a resumed job).
 *
 * Streaming (O4, splunk/PERFORMANCE.md "Memory guard"): `onOrdered(r)` is called, awaited and
 * one at a time, with each finished slice's result in plan order, as soon as every slice before
 * it has finished (a slice whose chunks were discarded for a retry is never handed on half
 * done). `wait()` → true holds a worker whose finished slice is still waiting for an earlier
 * one (the reorder buffer is full), until that earlier slice is handed on.
 */
export async function runPlan(source, plan, { concurrency = 2, onSlice, onSplit, onRequeue = null, skip, semaphore = null, onOrdered = null, wait = null,
                                             adaptive = null, sliceRetries = JOBS.SLICE_RETRIES, requeueMs = null, ...opts } = {}) {
  const queue = plan.slices.map((s, i) => ({ s, key: [i], requeued: 0, notBefore: 0 }));
  const nPlanned = plan.slices.length;
  const done = [];
  let failed = null;
  const cmp = (x, y) => {
    for (let i = 0; i < Math.min(x.length, y.length); i++) if (x[i] !== y[i]) return x[i] - y[i];
    return x.length - y.length;
  };
  // 0.1.9 (design 4): the keys not yet handed to onOrdered (queued, fetched, done and waiting);
  // the smallest is the head-of-line slice, whose chunks a consumer that can roll back may take
  // as they arrive
  const notOut = queue.map((q) => q.key);
  const dropKey = (key) => { const i = notOut.findIndex((k) => cmp(k, key) === 0); if (i >= 0) notOut.splice(i, 1); };
  const isHead = (key) => {
    if (failed) return false;
    let m = null;
    for (const k of notOut) if (m === null || cmp(k, m) < 0) m = k;
    return m !== null && cmp(m, key) === 0;
  };
  const active = [];                    // keys of the slices being fetched
  const finishing = [];                 // keys fetched, on their way to the reorder buffer
  const ready = [];                     // finished, not yet handed to onOrdered
  let chain = Promise.resolve();
  let wakers = [];
  const wake = () => { const w = wakers; wakers = []; for (const f of w) f(); };
  const nap = (ms) => new Promise((res) => { wakers.push(res); setTimeout(res, ms); });
  // the smallest key still to finish (queued or being fetched)
  const firstOpen = () => {
    let m = null;
    for (const q of queue) if (m === null || cmp(q.key, m) < 0) m = q.key;
    for (const k of active) if (m === null || cmp(k, m) < 0) m = k;
    for (const k of finishing) if (m === null || cmp(k, m) < 0) m = k;
    return m;
  };
  const firstOpenActive = () => {
    const m = firstOpen();
    return m !== null && active.some((k) => cmp(k, m) === 0);
  };
  const release = async () => {
    while (ready.length && !failed) {
      // sorted each time: slices finish (and join the buffer) while one is being handed on
      ready.sort((x, y) => cmp(x.key, y.key));
      const m = firstOpen();
      if (m !== null && cmp(m, ready[0].key) < 0) break;
      const d = ready.shift();
      d.out = true;
      try { await onOrdered(d.r); } finally { dropKey(d.key); }
      wake();
    }
  };
  const hand = async (entry) => {
    ready.push(entry);
    await (chain = chain.then(release));
    // hold this worker while the reorder buffer is full, but only while the slice it waits for
    // is being fetched: a re-queued earlier slice needs a worker (no deadlock)
    while (!failed && !entry.out && wait?.() && firstOpenActive()) await nap(1000);
  };
  // the next slice: the smallest key whose back-off has passed
  const take = async () => {
    for (;;) {
      if (failed || !queue.length) return null;
      if (adaptive && active.length >= adaptive.limit()) { await nap(1000); continue; }
      const now = Date.now();
      let bi = -1, soon = Infinity;
      for (let i = 0; i < queue.length; i++) {
        const q = queue[i];
        if (q.notBefore > now) { soon = Math.min(soon, q.notBefore); continue; }
        if (bi < 0 || cmp(q.key, queue[bi].key) < 0) bi = i;
      }
      // taken and counted as being fetched in one step: the worker resumes a microtask later,
      // and release() must not hand on a later slice in between (0.1.9: the sliced build
      // takes slices in plan order)
      if (bi >= 0) { const e = queue.splice(bi, 1)[0]; active.push(e.key); return e; }
      await nap(Math.max(1, Math.min(1000, soon - now)));
    }
  };
  async function worker() {
    for (;;) {
      const entry = await take();
      if (!entry) break;
      const { s, key } = entry;
      if (skip?.(s)) {
        active.splice(active.indexOf(key), 1);
        done.push({ key, r: { slice: s, skipped: true } });
        if (onOrdered) await hand({ key, r: { slice: s, skipped: true } }).catch((e) => { failed ??= e; wake(); });
        continue;
      }
      try {
        // the page's shared search-job slots (design ctx 2, UX23): context jobs take them too
        const rel = semaphore ? await semaphore.acquire(opts.signal) : null;
        let r;
        // the chunk hook learns whether its slice is the head of line (streaming only)
        const so = onOrdered && opts.onChunk ? { ...opts, onChunk: (c, sl) => opts.onChunk(c, sl, () => isHead(key)) } : opts;
        try { r = await runSlice(source, s, so); } finally { rel?.(); }
        if (r.split) {
          onSplit?.(s, r.split, r.why || "finalized");
          r.split.forEach((p, k) => { queue.push({ s: p, key: key.concat(k), requeued: 0, notBefore: 0 }); notOut.push(key.concat(k)); });
          dropKey(key);
          active.splice(active.indexOf(key), 1);
          wake();
          continue;
        }
        active.splice(active.indexOf(key), 1);
        // fetched, not yet in the reorder buffer (onSlice is awaited first): still open for
        // release(), so no later slice is handed on in between
        finishing.push(key);
        adaptive?.ok();
        source.sliceDone?.();
        wake();
        done.push({ key, r });
        try { await onSlice?.(r); } finally { finishing.splice(finishing.indexOf(key), 1); }
        if (onOrdered) await hand({ key, r });
      } catch (e) {
        const i = active.indexOf(key);
        if (i >= 0) active.splice(i, 1);
        // a slice whose retries were spent on transient failures is queued again behind the
        // others (with a back-off; its key keeps its place in plan order), SLICE_RETRIES times;
        // then the build fails with the last status (no single 408 or 429 aborts a build)
        if (e instanceof SliceError && e.exhausted && !failed && e.name !== "AbortError" && !opts.signal?.aborted) {
          if (entry.requeued < sliceRetries) {
            entry.requeued++;
            const base = requeueMs ?? Math.max(1, (opts.backoffMs ?? 1000) * 4);
            entry.notBefore = Date.now() + Math.min(JOBS.BACKOFF_CAP_MS, base * 2 ** (entry.requeued - 1));
            onRequeue?.(s, entry.requeued, e);
            queue.push(entry);
            wake();
            continue;
          }
          const c = e.cause;
          const last = c?.status ? `HTTP ${c.status}` : c?.code || `network error: ${scrubText(String(c?.message || c || "")).slice(0, 80)}`;
          const idx = plan.slices.indexOf(s);
          failed ??= new SliceError(`Splunk kept refusing or dropping the search for slice ${idx >= 0 ? idx + 1 : "?"} of ${nPlanned} (last: ${last})`, { slice: s, cause: c });
          wake();
          continue;
        }
        failed ??= e; wake();
      }
    }
  }
  await Promise.all(Array.from({ length: Math.max(1, concurrency) }, worker));
  if (failed) throw failed;
  if (onOrdered) {
    await (chain = chain.then(release));
    if (failed) throw failed;
  }
  return done.sort((x, y) => cmp(x.key, y.key)).map((d) => d.r);
}

/** A ReadableStream of one byte array (tests, small inputs). */
export function bytesStream(u8, piece = 0) {
  let o = 0;
  return new ReadableStream({
    pull(c) {
      if (o >= u8.length) { c.close(); return; }
      const n = piece > 0 ? piece : u8.length;
      c.enqueue(u8.slice(o, o + n));
      o += n;
    },
  });
}
