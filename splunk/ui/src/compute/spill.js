// Sorted runs and k-way merges (DESIGN.md 8.2; parallel.py Spiller / write_run / merge_runs).
//
// A run is a sequence of frames: u32 little-endian byte length, then a codec frame of up to
// FRAME tuples. Runs live in an Fs (OPFS sync handles in pool workers, IndexedDB, memory) or
// inline as ArrayBuffers (no storage: the S3 rung, and small stages). Where a run ends never
// changes a result: every merge orders tuples on a total order.

import { encodeFrame, decodeFrame, comparator } from "./codec.js";

export const FRAME = 256;
export const FANIN = 64;

/** Encode sorted tuples as run bytes (frames). */
export function runBytes(tuples) {
  const parts = [];
  let n = 0;
  for (let i = 0; i < tuples.length; i += FRAME) {
    const f = new Uint8Array(encodeFrame(tuples.slice(i, i + FRAME)));
    const h = new Uint8Array(4);
    new DataView(h.buffer).setUint32(0, f.length, true);
    parts.push(h, f); n += 4 + f.length;
  }
  const out = new Uint8Array(n);
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
}

/** A reader over a run: {size, readAt(off, len), close()} (sync) → iterator of tuples. */
export function* readRun(reader) {
  let off = 0;
  const size = reader.size;
  while (off + 4 <= size) {
    const h = reader.readAt(off, 4);
    const len = h[0] | (h[1] << 8) | (h[2] << 16) | (h[3] * 16777216);
    const f = reader.readAt(off + 4, len);
    off += 4 + len;
    for (const t of decodeFrame(f.byteOffset === 0 && f.byteLength === f.buffer.byteLength ? f.buffer : f.slice().buffer)) yield t;
  }
  reader.close?.();
}

export const bytesReader = (b) => {
  const u = b instanceof Uint8Array ? b : new Uint8Array(b);
  return { size: u.length, readAt: (o, l) => u.subarray(o, o + l), close() {} };
};

/** k-way merge of sorted iterators by cmp; equal tuples come out in iterator order. */
export function* mergeIters(iters, cmp) {
  const heads = [], heap = [];
  const less = (i, j) => { const c = cmp(heads[i], heads[j]); return c < 0 || (c === 0 && i < j); };
  const sink = (k) => {
    const n = heap.length;
    for (;;) {
      const a = 2 * k + 1;
      if (a >= n) return;
      const b = a + 1;
      const m = b < n && less(heap[b], heap[a]) ? b : a;
      if (!less(heap[m], heap[k])) return;
      [heap[m], heap[k]] = [heap[k], heap[m]];
      k = m;
    }
  };
  iters.forEach((it, i) => {
    const r = it.next();
    heads[i] = r.done ? undefined : r.value;
    if (!r.done) heap.push(i);
  });
  for (let k = (heap.length >> 1) - 1; k >= 0; k--) sink(k);
  while (heap.length) {
    const i = heap[0];
    yield heads[i];
    const r = iters[i].next();
    if (r.done) { heap[0] = heap[heap.length - 1]; heap.pop(); }
    else heads[i] = r.value;
    if (heap.length) sink(0);
  }
}

/** Open run refs ({path} in fs, or {bytes}) as sync readers. */
export async function openRuns(refs, fs) {
  const out = [];
  for (const r of refs) {
    if (r.bytes) out.push(bytesReader(r.bytes));
    else {
      const rd = fs.openRead ? await fs.openRead(r.path) : null;
      if (rd) out.push(rd);
      else {
        const b = await fs.read(r.path);
        if (!b) throw new Error(`spill run ${r.path} is missing`);
        out.push(bytesReader(b));
      }
    }
  }
  return out;
}

/** A merged iterator over run refs; more than `fanin` runs are first merged in groups into
 * intermediate runs (deterministic names under `tmpDir`). */
export async function mergeRuns(refs, { fs = null, cmp = "py", fanin = FANIN, tmpDir = "merge" } = {}) {
  const c = comparator(cmp);
  let level = 0;
  while (refs.length > Math.max(2, fanin)) {
    const next = [];
    for (let g = 0; g < refs.length; g += fanin) {
      const it = mergeIters((await openRuns(refs.slice(g, g + fanin), fs)).map(readRun), c);
      const path = `${tmpDir}/m${String(level).padStart(2, "0")}-${String(g / fanin).padStart(6, "0")}.run`;
      next.push(await writeRun(it, fs ? { fs, path } : null));
    }
    refs = next;
    level++;
  }
  return mergeIters((await openRuns(refs, fs)).map(readRun), c);
}

/** Write sorted tuples as a run: {path} when `to` names an fs, else {bytes}. */
export async function writeRun(tuples, to) {
  if (!to) {
    const all = Array.isArray(tuples) ? tuples : [...tuples];
    return { bytes: runBytes(all).buffer, n: all.length };
  }
  const w = await to.fs.writer(to.path);
  let frame = [], n = 0;
  const flush = async () => {
    if (!frame.length) return;
    await w.write(runBytes(frame));
    n += frame.length; frame = [];
  };
  for (const t of tuples) { frame.push(t); if (frame.length >= FRAME) await flush(); }
  await flush();
  await w.close();
  return { path: to.path, n };
}

/** Buffers records per (stage, dest); a full buffer is sorted and written as one run. `limit`
 * bounds the records buffered over all destinations: past it the largest buffers are written
 * (ties by key) until half the budget is free. */
export class Spiller {
  constructor({ fs = null, root = "spill", task = "t00000", limit = 200000, cmp = "py" } = {}) {
    this.fs = fs; this.root = root; this.task = task; this.limit = limit;
    this.cmp = comparator(cmp);
    this.buf = new Map();
    this.runs = new Map();          // key → [RunRef]
    this.total = 0;
    this.pending = [];
  }

  static key(stage, dest) { return `${stage}/${String(dest).padStart(5, "0")}`; }

  add(stage, dest, rec) {
    const k = Spiller.key(stage, dest);
    let b = this.buf.get(k);
    if (!b) this.buf.set(k, b = []);
    b.push(rec);
    if (++this.total >= this.limit) this._relieve();
  }

  _relieve() {
    const keys = [...this.buf.keys()].sort((a, b) => (this.buf.get(b).length - this.buf.get(a).length) || (a < b ? -1 : a > b ? 1 : 0));
    for (const k of keys) {
      if (this.total <= this.limit >> 1) break;
      this._flush(k);
    }
  }

  _flush(k) {
    const b = this.buf.get(k);
    this.buf.delete(k);
    if (!b || !b.length) return;
    this.total -= b.length;
    b.sort(this.cmp);
    const list = this.runs.get(k) || [];
    this.runs.set(k, list);
    const n = list.length;
    const slot = list.push(null) - 1;
    const path = `${this.root}/${k}/${this.task}-${String(n).padStart(4, "0")}.run`;
    this.pending.push(writeRun(b, this.fs ? { fs: this.fs, path } : null).then((ref) => { list[slot] = ref; }));
  }

  /** Flush everything; resolves to {key → [RunRef]} (keys sorted). */
  async close() {
    for (const k of [...this.buf.keys()].sort()) this._flush(k);
    await Promise.all(this.pending);
    const out = {};
    for (const k of [...this.runs.keys()].sort()) out[k] = this.runs.get(k);
    return out;
  }
}
