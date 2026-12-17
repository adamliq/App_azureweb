// Vector shards on the pool (rungs R1/R2/R3): the store's uniques are split into pieces of
// about equal non-zeros, one or more per worker, each kept in its worker with its own inverted
// index (and, on R1, in WASM memory). A query block goes to every worker; each returns its
// per-query top-k rows (own row excluded) and the coordinator merges them by (-score, row).
// Every global top-k row is in its shard's top-k, so the merge is exact.

import { Segment } from "../vdb/segment.js";
import { TopK, scoreInverted } from "./kernels.js";
import { selectRows } from "../vdb/store.js";
import { registerTask } from "./registry.js";

// ------------------------------------------------------------------- worker side
const SHARDS = new Map();          // shard id → {seg, uptr, urows, wasm handle}
let wasmScorer = null;

let wasmCreating = null;           // the one WasmScorer.create in flight

// Shard loads run concurrently (one per piece, several pieces per worker): they must share one
// instance, or a piece placed in an instance that a racing load then replaced scores against
// the wrong memory.
async function scorerFor(kernel) {
  if (!kernel.startsWith("wasm")) return null;
  while (!wasmScorer) {
    if (!wasmCreating) {
      wasmCreating = import("../wasm/loader.js").then(({ WasmScorer }) => WasmScorer.create())
        .then((w) => { wasmScorer = w; }).finally(() => { wasmCreating = null; });
    }
    await wasmCreating;
  }
  return wasmScorer;
}

registerTask("vdb.shardLoad", async (p) => {
  const seg = new Segment();
  Object.assign(seg, { dim: p.dim, nRows: p.U, nUnique: p.U, indptr: p.indptr, indices: p.indices, data: p.data });
  seg.buildCsc();
  const sh = { seg, uptr: p.uptr, urows: p.urows, kernel: p.kernel, h: null };
  const w = await scorerFor(p.kernel);
  // place and register in one step, in the instance current now (a drop may have replaced it)
  if (w) sh.h = wasmScorer.place(seg);
  SHARDS.set(p.sid, sh);
  return { sid: p.sid, bytes: seg.bytes() + p.uptr.byteLength + p.urows.byteLength };
});

// Drop the named shards only (several ShardRuntimes may share a worker: the active rung's and
// a benchmark's). The WASM scorer is a bump allocator, so its memory is reclaimed by starting
// a fresh instance: at once when no WASM shard is left, else by re-placing the ones left.
registerTask("vdb.shardDrop", async (p) => {
  const sids = p?.sids || [...SHARDS.keys()];
  let freed = false;
  for (const s of sids) { const sh = SHARDS.get(s); if (sh) { freed ||= !!sh.h; SHARDS.delete(s); } }
  if (freed && wasmScorer) {
    const left = [...SHARDS.values()].filter((sh) => sh.h);
    if (!left.length) wasmScorer = null;
    else {
      const { WasmScorer } = await import("../wasm/loader.js");
      const fresh = await WasmScorer.create();
      // re-place every WASM shard present now (loads may have finished during the await)
      for (const sh of SHARDS.values()) if (sh.h) sh.h = fresh.place(sh.seg);
      wasmScorer = fresh;
    }
  }
  return SHARDS.size;
});

/** Shard ids loaded in this thread (tests). */
export function loadedShards() { return [...SHARDS.keys()].sort(); }

/** Top-k of every query over this worker's shards. */
export function shardTopk(sids, Q, k, own, kernel = "js") {
  const nq = Q.indptr.length - 1;
  const rows = new Int32Array(nq * k).fill(-1), scores = new Float64Array(nq * k), counts = new Int32Array(nq);
  const shards = sids.map((s) => { const x = SHARDS.get(s); if (!x) throw new Error(`shard ${s} is not loaded`); return x; });
  const maxU = Math.max(1, ...shards.map((s) => s.seg.nUnique));
  const acc = new Float64Array(maxU);
  const bufs = shards.map((s) => new Float32Array(s.seg.nUnique));
  const bufs2 = kernel === "wasm-rows" ? shards.map((s) => new Float32Array(s.seg.nUnique)) : null;
  const t = new TopK(k);
  for (let j = 0; j < nq; j++) {
    t.reset();
    const lo = Q.indptr[j], hi = Q.indptr[j + 1];
    shards.forEach((sh, i) => {
      const su = bufs[i];
      if (kernel === "wasm-rows" && sh.h) {
        if (j % 2 === 0) {
          const nb = j + 1 < nq ? { cols: Q.indices, vals: Q.data, lo: Q.indptr[j + 1], hi: Q.indptr[j + 2] } : null;
          wasmScorer.scoreRows2(sh.h, { cols: Q.indices, vals: Q.data, lo, hi }, nb, su, bufs2[i]);
        } else su.set(bufs2[i]);
      } else if (sh.h) wasmScorer.scoreInverted(sh.h, Q.indices, Q.data, lo, hi, su);
      else scoreInverted(sh.seg.colPtr, sh.seg.colRows, sh.seg.colData, Q.indices, Q.data, lo, hi, acc.subarray(0, sh.seg.nUnique), su);
      selectRows(su, null, sh.uptr, sh.urows, k, own[j], t);
    });
    const [r, s] = t.sorted();
    counts[j] = r.length;
    rows.set(r, j * k); scores.set(s, j * k);
  }
  return { rows, scores, counts };
}

registerTask("vdb.shardTopk", (p) => {
  const out = shardTopk(p.sids, p.Q, p.k, p.own, p.kernel);
  return { ...out, transfer: [out.rows.buffer, out.scores.buffer, out.counts.buffer] };
});

// ------------------------------------------------------------------- coordinator side

/** Split the store's uniques (alive ones) into pieces of about nnz/parts non-zeros. */
export function planShards(store, parts) {
  const ctx = store.uindex();
  let total = 0;
  for (const g of ctx.segs) total += g.seg.indptr[g.seg.nUnique];
  const quota = Math.max(1, Math.ceil(total / Math.max(1, parts)));
  const pieces = [];
  let worker = 0, used = 0;
  for (const g of ctx.segs) {
    const { seg } = g;
    let u0 = 0;
    for (let u = 0; u < seg.nUnique; u++) {
      used += seg.indptr[u + 1] - seg.indptr[u];
      if (used >= quota && worker < parts - 1) {
        pieces.push({ g, u0, u1: u + 1, worker });
        u0 = u + 1; used = 0; worker++;
      }
    }
    if (u0 < seg.nUnique) pieces.push({ g, u0, u1: seg.nUnique, worker });
  }
  return pieces;
}

function pieceData({ g, u0, u1 }, sid, kernel) {
  const { seg, uptr, urows } = g;
  const p0 = seg.indptr[u0], p1 = seg.indptr[u1];
  const indptr = new Int32Array(u1 - u0 + 1);
  for (let u = u0; u <= u1; u++) indptr[u - u0] = seg.indptr[u] - p0;
  const up = new Int32Array(u1 - u0 + 1);
  for (let u = u0; u <= u1; u++) up[u - u0] = uptr[u] - uptr[u0];
  return { sid, U: u1 - u0, dim: seg.dim, kernel, indptr, indices: seg.indices.slice(p0, p1), data: seg.data.slice(p0, p1),
    uptr: up, urows: urows.slice(uptr[u0], uptr[u1]) };
}

// Each runtime names its shards `r<runtime>s<n>`, so runtimes sharing a pool never overwrite
// or drop each other's shards.
let RUNTIME_SEQ = 0;

export class ShardRuntime {
  constructor(pool, { kernel = "js", block = 1024 } = {}) {
    this.pool = pool; this.kernel = kernel; this.block = block;
    this.key = null; this.byWorker = new Map(); this.bytes = 0; this.seq = 0;
    this.tag = `r${++RUNTIME_SEQ}`;
    this.sids = [];                // every shard id this runtime may have loaded (dropped by id)
  }

  get workers() { return this.pool.inProcess ? 1 : this.pool.size; }

  // The key names the store (uindex().key starts with its uid), its version, the kernel and the
  // pool's restart epoch: a worker restarted after a crash has lost its shards, so reload.
  async ensure(store) {
    const key = `${store.uindex().key}:${this.kernel}:${this.pool.epoch || 0}`;
    if (this.key === key) return;
    await this.drop();
    const pieces = planShards(store, this.workers);
    const loads = [];
    this.byWorker = new Map();
    for (const pc of pieces) {
      const sid = `${this.tag}s${++this.seq}`;
      this.sids.push(sid);
      const d = pieceData(pc, sid, this.kernel);
      const list = this.byWorker.get(pc.worker) || [];
      list.push(sid);
      this.byWorker.set(pc.worker, list);
      loads.push(this.pool.run({ fn: "vdb.shardLoad", input: { payload: d } }, {
        worker: pc.worker, transfer: [d.indptr.buffer, d.indices.buffer, d.data.buffer, d.uptr.buffer, d.urows.buffer] }));
    }
    const outs = await Promise.all(loads);
    this.bytes = outs.reduce((a, o) => a + (o.result?.bytes || 0), 0);
    this.key = key;
  }

  async drop() {
    const sids = this.sids;
    this.key = null; this.byWorker = new Map(); this.sids = [];
    if (sids.length) await this.pool.broadcast({ fn: "vdb.shardDrop", input: { payload: { sids } } }).catch(() => {});
  }

  /** runtime.topk for SparseStore.searchMany. A worker crash during the call (its shards are
   * gone) reloads the shards and re-runs the call once; the result is the same. */
  async topk(store, Q, k, own, opts = {}) {
    try { return await this._topk(store, Q, k, own, opts); }
    catch (e) {
      if (e?.name !== "WorkerCrash" || opts.signal?.aborted) throw e;
      this.key = null;
      return this._topk(store, Q, k, own, opts);
    }
  }

  async _topk(store, Q, k, own, { signal = null } = {}) {
    await this.ensure(store);
    const nq = Q.indptr.length - 1;
    const rows = new Array(nq), scores = new Array(nq);
    const t = new TopK(k);
    for (let lo = 0; lo < nq; lo += this.block) {
      const hi = Math.min(nq, lo + this.block);
      const p0 = Q.indptr[lo], p1 = Q.indptr[hi];
      const sub = { indptr: Q.indptr.slice(lo, hi + 1).map((x) => x - p0), indices: Q.indices.slice(p0, p1), data: Q.data.slice(p0, p1) };
      const subOwn = own.slice(lo, hi);
      const outs = await Promise.all([...this.byWorker.entries()].sort((a, b) => a[0] - b[0]).map(([w, sids]) =>
        this.pool.run({ fn: "vdb.shardTopk", input: { payload: { sids, Q: sub, k, own: subOwn, kernel: this.kernel } } }, { worker: w, signal })));
      for (let j = 0; j < hi - lo; j++) {
        t.reset();
        for (const o of outs) {
          const r = o.result;
          for (let x = 0; x < r.counts[j]; x++) t.push(r.scores[j * k + x], r.rows[j * k + x]);
        }
        const [rr, ss] = t.sorted();
        rows[lo + j] = rr; scores[lo + j] = ss;
      }
    }
    return { rows, scores };
  }
}
