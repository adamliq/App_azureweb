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
import { splitRows, CHUNK_BYTES } from "./splitter.js";
import { isTransient, sleep } from "./rest.js";
import { IR_VERSION } from "../engine/ir.js";

export class SliceError extends Error {
  constructor(message, { slice, cause } = {}) {
    super(message);
    this.name = "SliceError";
    this.slice = slice;
    if (cause) this.cause = cause;
  }
}

export function sliceMeta(slice) {
  const m = { ir: IR_VERSION, kind: slice.kind, slice: slice.id, window: slice.window };
  if (slice.target) m.target = slice.target;          // a targeted web slice (ir.fetch --target-ip)
  return m;
}

/** Halve a slice (a finalized search): two slices with the same pad, ids suffixed a/b. */
export function splitSlice(slice, minSeconds = 300) {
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
export async function runSlice(source, slice, { onChunk, onDiscard, onRetry, signal, chunkBytes = CHUNK_BYTES,
                                                tries = 3, backoffMs = 1000, minSplit = 300 } = {}) {
  const wantSentinel = slice.sentinel !== false;
  let lastErr = null;
  for (let attempt = 0; attempt < tries; attempt++) {
    if (signal?.aborted) throw signal.reason ?? new DOMException("aborted", "AbortError");
    let delivered = 0;
    try {
      const stream = await source.open(slice, signal, { attempt });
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
      if (e?.finalized) {
        if (delivered) await onDiscard?.(slice, attempt);
        const parts = splitSlice(slice, minSplit);
        if (parts) return { slice, split: parts };
        throw new SliceError(`slice ${slice.id}: Splunk finalized the search and the slice is too short to split`, { slice, cause: e });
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
  throw lastErr instanceof SliceError ? lastErr
    : new SliceError(`slice ${slice.id} failed after ${tries} tries: ${lastErr?.message || lastErr}`, { slice, cause: lastErr });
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
export async function runPlan(source, plan, { concurrency = 2, onSlice, onSplit, skip, semaphore = null, onOrdered = null, wait = null, ...opts } = {}) {
  const queue = plan.slices.map((s, i) => ({ s, key: [i] }));
  const done = [];
  let failed = null;
  const cmp = (x, y) => {
    for (let i = 0; i < Math.min(x.length, y.length); i++) if (x[i] !== y[i]) return x[i] - y[i];
    return x.length - y.length;
  };
  const active = [];                    // keys of the slices being fetched
  const ready = [];                     // finished, not yet handed to onOrdered
  let chain = Promise.resolve();
  let wakers = [];
  const wake = () => { const w = wakers; wakers = []; for (const f of w) f(); };
  // the smallest key still to finish: the queue is in key order (split halves go in front)
  const firstOpen = () => {
    let m = queue.length ? queue[0].key : null;
    for (const k of active) if (m === null || cmp(k, m) < 0) m = k;
    return m;
  };
  const release = async () => {
    ready.sort((x, y) => cmp(x.key, y.key));
    while (ready.length && !failed) {
      const m = firstOpen();
      if (m !== null && cmp(m, ready[0].key) < 0) break;
      const d = ready.shift();
      d.out = true;
      await onOrdered(d.r);
      wake();
    }
  };
  const hand = async (entry) => {
    ready.push(entry);
    await (chain = chain.then(release));
    while (!failed && !entry.out && wait?.()) await new Promise((res) => wakers.push(res));
  };
  async function worker() {
    while (queue.length && !failed) {
      const { s, key } = queue.shift();
      if (skip?.(s)) {
        done.push({ key, r: { slice: s, skipped: true } });
        if (onOrdered) await hand({ key, r: { slice: s, skipped: true } }).catch((e) => { failed ??= e; wake(); });
        continue;
      }
      try {
        active.push(key);
        // the page's shared search-job slots (design ctx 2, UX23): context jobs take them too
        const rel = semaphore ? await semaphore.acquire(opts.signal) : null;
        let r;
        try { r = await runSlice(source, s, opts); } finally { rel?.(); }
        if (r.split) {
          onSplit?.(s, r.split);
          r.split.forEach((p, k) => queue.unshift({ s: p, key: key.concat(k) }));
          active.splice(active.indexOf(key), 1);
          continue;
        }
        active.splice(active.indexOf(key), 1);
        done.push({ key, r });
        await onSlice?.(r);
        if (onOrdered) await hand({ key, r });
      } catch (e) { failed ??= e; wake(); }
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
