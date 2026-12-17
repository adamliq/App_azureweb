// The WebGPU rung (R0): batch scoring on the GPU, exact results from the CPU (DESIGN.md 10.4).
//
// The GPU scores every (query, unique) in float32 and nominates candidates; the CPU re-scores
// the candidates exactly (float64 products in column order, rounded to float32: the Python
// arithmetic) and decides. For a query q and any unique v, |G - E| <= delta_q, with
//   delta_q = (gamma_n + 2^-24) * |q| * max|v| * 1.01 + n * 2^-126,  gamma_n = n u / (1 - n u),
//   u = 2^-24, n = min(nnz(q), max nnz(v))
// (the f32 dot error bound plus the rounding of E itself and flushed subnormals). So:
//   top-k: the k+1 best candidates by G, re-scored, give a floor L that at least k+1 rows
//          reach; every final row has E >= L, so G >= L - delta. When everything a thread list
//          omitted scores below L - 2 delta, the candidates with G >= L - 2 delta hold the exact
//          answer; otherwise the query is decided on the CPU (inverted index).
//   links: every pair with G >= thr - 2 delta is re-scored; kept when E >= thr (float32).
// Hence every rung returns bit-identical results.

import { SCORE_TILE, TOPK, LINKS, TOPK_THREADS, TOPK_PER_THREAD, IS_NONE } from "./wgsl.js";
import { getDevice, GpuLost } from "./device.js";
import { TopK, dotSparse } from "../compute/kernels.js";
import { selectRows } from "../vdb/store.js";

/** Packed (x, y) uint32 pairs in a growing buffer */
class PairBuf {
  constructor(cap = 1 << 16) { this.a = new Uint32Array(cap); this.n = 0; }
  _grow(need) {
    if (this.n + need <= this.a.length) return;
    let c = this.a.length * 2;
    while (c < this.n + need) c *= 2;
    const b = new Uint32Array(c);
    b.set(this.a.subarray(0, this.n));
    this.a = b;
  }
  push(x, y) { this._grow(2); this.a[this.n++] = x; this.a[this.n++] = y; }
  append(o) { this._grow(o.n); this.a.set(o.a.subarray(0, o.n), this.n); this.n += o.n; }
}

const U_ROUND = 2 ** -24;
const S_BUF = 64 << 20;                 // the score tile S: B x T x 4 bytes at most

export function deltaFor(qnorm, vnorm, nq, vmax) {
  const n = Math.min(nq, vmax);
  const g = (n * U_ROUND) / (1 - n * U_ROUND);
  return (g + U_ROUND) * qnorm * vnorm * 1.01 + n * 2 ** -126 + 1e-30;
}

function norm(vals, lo, hi) { let s = 0; for (let p = lo; p < hi; p++) s += vals[p] * vals[p]; return Math.sqrt(s); }

const STO = () => GPUBufferUsage.STORAGE | GPUBufferUsage.COPY_DST | GPUBufferUsage.COPY_SRC;
const pad4 = (n) => Math.max(4, Math.ceil(n / 4) * 4);

export class GpuScorer {
  static async create(opts = {}) {
    const d = await getDevice(opts);
    d.device.pushErrorScope("validation");
    const g = new GpuScorer(d, opts);
    const err = await d.device.popErrorScope();
    if (err) throw new Error(`WebGPU kernels do not compile here: ${err.message}`);
    return g;
  }

  constructor(d, { B = 256, onLost = null } = {}) {
    this.d = d;
    this.dev = d.device;
    this.B = B;
    this.maxBinding = Math.min(d.info.maxBinding, d.info.maxBuffer);
    if (onLost) d.listeners.add(onLost);
    const mk = (code) => this.dev.createComputePipeline({ layout: "auto", compute: { module: this.dev.createShaderModule({ code }), entryPoint: "main" } });
    this.pScore = mk(SCORE_TILE);
    this.pTopk = mk(TOPK);
    this.pLinks = mk(LINKS);
    this.handles = new Set();
  }

  get lost() { return this.d.lost; }
  _check() { if (this.d.lost) throw new GpuLost(`the GPU device was lost (${this.d.lost})`); }

  _buf(data, usage = STO()) {
    const size = pad4(data.byteLength);
    const b = this.dev.createBuffer({ size, usage });
    if (data.byteLength) this.dev.queue.writeBuffer(b, 0, data.buffer, data.byteOffset, data.byteLength - (data.byteLength % 4));
    return b;
  }

  _uniform(words) {
    const b = this.dev.createBuffer({ size: 16, usage: GPUBufferUsage.UNIFORM | GPUBufferUsage.COPY_DST });
    this.dev.queue.writeBuffer(b, 0, words);
    return b;
  }

  /** Upload uniques: parts = [{seg, valid: Uint8Array|null}] concatenated in order. Tiles keep
   * every buffer under the binding limit and S under 64 MiB. */
  upload(parts) {
    this._check();
    const tiles = [];
    const maxT = Math.max(64, Math.floor(S_BUF / (4 * this.B)));
    let g0 = 0, vmax = 0, vnorm = 0;
    for (const { seg, valid } of parts) {
      if (seg.dim > 65536) throw new Error("GPU scorer: dim above 65536");
      for (let u = 0; u < seg.nUnique; u++) {
        const lo = seg.indptr[u], hi = seg.indptr[u + 1];
        vmax = Math.max(vmax, hi - lo);
        vnorm = Math.max(vnorm, norm(seg.data, lo, hi));
      }
      let u0 = 0;
      while (u0 < seg.nUnique) {
        let u1 = u0;
        while (u1 < seg.nUnique && u1 - u0 < maxT && (seg.indptr[u1 + 1] - seg.indptr[u0]) * 4 <= this.maxBinding) u1++;
        if (u1 === u0) throw new Error("GPU scorer: one row exceeds the binding limit");
        const p0 = seg.indptr[u0], p1 = seg.indptr[u1];
        const rowptr = new Uint32Array(u1 - u0 + 1);
        for (let u = u0; u <= u1; u++) rowptr[u - u0] = seg.indptr[u] - p0;
        const cols = new Uint32Array(Math.ceil((p1 - p0) / 2));
        for (let p = p0; p < p1; p++) cols[(p - p0) >> 1] |= seg.indices[p] << (((p - p0) & 1) * 16);
        const vld = new Uint32Array(u1 - u0);
        for (let u = u0; u < u1; u++) vld[u - u0] = valid ? valid[u] : 1;
        tiles.push({ seg, u0, u1, g0: g0 + u0, T: u1 - u0, dim: seg.dim,
          rowptr: this._buf(rowptr), cols: this._buf(cols), vals: this._buf(seg.data.subarray(p0, p1)), valid: this._buf(vld) });
        u0 = u1;
      }
      g0 += seg.nUnique;
    }
    const h = { tiles, uniques: g0, vmax, vnorm, dim: parts[0]?.seg.dim || 0 };
    this.handles.add(h);
    return h;
  }

  release(h) {
    for (const t of h?.tiles || []) for (const k of ["rowptr", "cols", "vals", "valid"]) t[k].destroy();
    this.handles.delete(h);
  }

  _dense(Q, lo, hi, dim) {
    const Qd = new Float32Array((hi - lo) * dim);
    for (let j = lo; j < hi; j++) for (let p = Q.indptr[j]; p < Q.indptr[j + 1]; p++) Qd[(j - lo) * dim + Q.indices[p]] = Q.data[p];
    return Qd;
  }

  /** Score one tile for queries [lo, hi) and run `then(enc, S)` on the scores; returns the read
   * buffers mapped as ArrayBuffers. */
  async _tile(t, QdBuf, nb, then) {
    this._check();
    const dev = this.dev;
    dev.pushErrorScope("out-of-memory");
    dev.pushErrorScope("validation");
    const S = dev.createBuffer({ size: pad4(nb * t.T * 4), usage: GPUBufferUsage.STORAGE });
    const pu = this._uniform(new Uint32Array([t.T, nb, t.dim, 0]));
    const bg = dev.createBindGroup({ layout: this.pScore.getBindGroupLayout(0), entries: [
      { binding: 0, resource: { buffer: pu } }, { binding: 1, resource: { buffer: t.rowptr } }, { binding: 2, resource: { buffer: t.cols } },
      { binding: 3, resource: { buffer: t.vals } }, { binding: 4, resource: { buffer: t.valid } }, { binding: 5, resource: { buffer: QdBuf } },
      { binding: 6, resource: { buffer: S } }] });
    const enc = dev.createCommandEncoder();
    const pass = enc.beginComputePass();
    pass.setPipeline(this.pScore);
    pass.setBindGroup(0, bg);
    pass.dispatchWorkgroups(Math.ceil(t.T / 64), Math.ceil(nb / 4));
    pass.end();
    const { reads, extra } = then(enc, S);
    dev.queue.submit([enc.finish()]);
    const verr = await dev.popErrorScope();
    const merr = await dev.popErrorScope();
    try {
      if (verr || merr) throw new Error(`WebGPU error: ${(verr || merr).message}`);
      const out = [];
      for (const r of reads) {
        await r.mapAsync(GPUMapMode.READ);
        out.push(r.getMappedRange().slice(0));
        r.unmap();
      }
      return out;
    } catch (e) {
      // a destroyed or reset device fails mapAsync before device.lost resolves: give it a moment
      if (!this.d.lost) await Promise.race([this.dev.lost, new Promise((r) => setTimeout(r, 500))]);
      this._check();
      throw e;
    } finally {
      S.destroy(); pu.destroy();
      for (const r of reads) r.destroy();
      for (const r of extra) r.destroy();
    }
  }

  _readBuf(size) { return this.dev.createBuffer({ size: pad4(size), usage: GPUBufferUsage.MAP_READ | GPUBufferUsage.COPY_DST }); }

  /** Per query of [lo, hi): candidates [(G, g)] and the omitted bound (max fourth value of the
   * full thread lists, -inf when nothing was omitted), over every tile. */
  async topkCandidates(h, Q, lo, hi) {
    const nb = hi - lo;
    const QdBuf = this._buf(this._dense(Q, lo, hi, h.dim));
    const cand = Array.from({ length: nb }, () => ({ g: [], s: [], omit: -Infinity }));
    try {
      for (const t of h.tiles) {
        const n = nb * TOPK_THREADS * TOPK_PER_THREAD;
        const [sb, ib] = await this._tile(t, QdBuf, nb, (enc, S) => {
          const oS = this.dev.createBuffer({ size: n * 4, usage: GPUBufferUsage.STORAGE | GPUBufferUsage.COPY_SRC });
          const oI = this.dev.createBuffer({ size: n * 4, usage: GPUBufferUsage.STORAGE | GPUBufferUsage.COPY_SRC });
          const pu = this._uniform(new Uint32Array([t.T, nb, 0, 0]));
          const bg = this.dev.createBindGroup({ layout: this.pTopk.getBindGroupLayout(0), entries: [
            { binding: 0, resource: { buffer: pu } }, { binding: 1, resource: { buffer: S } },
            { binding: 2, resource: { buffer: oS } }, { binding: 3, resource: { buffer: oI } }] });
          const pass = enc.beginComputePass();
          pass.setPipeline(this.pTopk); pass.setBindGroup(0, bg); pass.dispatchWorkgroups(nb); pass.end();
          const rS = this._readBuf(n * 4), rI = this._readBuf(n * 4);
          enc.copyBufferToBuffer(oS, 0, rS, 0, n * 4);
          enc.copyBufferToBuffer(oI, 0, rI, 0, n * 4);
          return { reads: [rS, rI], extra: [oS, oI, pu] };
        });
        const s = new Float32Array(sb), ix = new Uint32Array(ib);
        for (let j = 0; j < nb; j++) {
          const c = cand[j];
          for (let th = 0; th < TOPK_THREADS; th++) {
            const o = (j * TOPK_THREADS + th) * TOPK_PER_THREAD;
            let full = true;
            for (let x = 0; x < TOPK_PER_THREAD; x++) {
              const v = s[o + x];
              if (IS_NONE(v)) { full = false; continue; }
              c.g.push(t.g0 + ix[o + x]); c.s.push(v);
            }
            if (full && s[o + TOPK_PER_THREAD - 1] > c.omit) c.omit = s[o + TOPK_PER_THREAD - 1];
          }
        }
      }
    } finally { QdBuf.destroy(); }
    return cand;
  }

  /** (query, g) pairs with G >= lo for queries [qlo, qhi), every tile; overflowing blocks are
   * split and re-run. */
  async linkCandidates(h, Q, qlo, qhi, glo, cap = 1 << 20) {
    // one block of queries over every tile; null when a tile's list overflowed. Pairs are kept
    // packed (query, global unique) in a growing Uint32Array: a near-duplicate flood has tens of
    // millions, which as [a, u] arrays cost seconds and gigabytes (splunk/PERFORMANCE.md)
    const block = async (a, b) => {
      const nb = b - a;
      const found = new PairBuf();
      const QdBuf = this._buf(this._dense(Q, a, b, h.dim));
      try {
        for (const t of h.tiles) {
          const [cb, pb] = await this._tile(t, QdBuf, nb, (enc, S) => {
            const cnt = this._buf(new Uint32Array(1));
            const pairs = this.dev.createBuffer({ size: cap * 8, usage: GPUBufferUsage.STORAGE | GPUBufferUsage.COPY_SRC });
            const pu = this.dev.createBuffer({ size: 16, usage: GPUBufferUsage.UNIFORM | GPUBufferUsage.COPY_DST });
            const words = new ArrayBuffer(16);
            new Uint32Array(words, 0, 3).set([t.T, nb, cap]);
            new Float32Array(words, 12, 1)[0] = glo;
            this.dev.queue.writeBuffer(pu, 0, words);
            const bg = this.dev.createBindGroup({ layout: this.pLinks.getBindGroupLayout(0), entries: [
              { binding: 0, resource: { buffer: pu } }, { binding: 1, resource: { buffer: S } },
              { binding: 2, resource: { buffer: cnt } }, { binding: 3, resource: { buffer: pairs } }] });
            const pass = enc.beginComputePass();
            pass.setPipeline(this.pLinks); pass.setBindGroup(0, bg); pass.dispatchWorkgroups(Math.ceil(t.T / 64), nb); pass.end();
            const rc = this._readBuf(4), rp = this._readBuf(cap * 8);
            enc.copyBufferToBuffer(cnt, 0, rc, 0, 4);
            enc.copyBufferToBuffer(pairs, 0, rp, 0, cap * 8);
            return { reads: [rc, rp], extra: [cnt, pairs, pu] };
          });
          const n = new Uint32Array(cb)[0];
          if (n > cap) return null;
          const pr = new Uint32Array(pb);
          for (let x = 0; x < n; x++) found.push(a + pr[2 * x], t.g0 + pr[2 * x + 1]);
        }
      } finally { QdBuf.destroy(); }
      return found;
    };
    const out = new PairBuf();
    const run = async (a, b) => {
      const got = await block(a, b);
      if (got) { out.append(got); return; }
      if (b - a === 1) throw new Error("GPU link candidates overflow a single query");
      const mid = a + ((b - a) >> 1);
      await run(a, mid); await run(mid, b);
    };
    for (let a = qlo; a < qhi; a += this.B) await run(a, Math.min(qhi, a + this.B));
    return out;
  }
}

/** The largest float32 not above x. */
export function f32Below(x) {
  const f = Math.fround(x);
  if (f <= x) return f;
  if (f === 0) return -1.401298464324817e-45;
  const b = new Float32Array([f]);
  const i = new Int32Array(b.buffer);
  i[0] += f > 0 ? -1 : 1;
  return b[0];
}

// ------------------------------------------------------------------ the R0 runtime

/** runtime.topk / runtime.linkCandidates for the store, on the GPU with exact re-scoring. */
export class GpuRuntime {
  constructor(scorer, { cpu = null } = {}) {
    this.g = scorer; this.cpu = cpu; this.key = null; this.h = null; this.stats = { queries: 0, cpuFallback: 0, candidates: 0 };
  }

  async ensure(store) {
    const ctx = store.uindex();
    if (this.key === ctx.key && this.h) return ctx;
    if (this.h) this.g.release(this.h);
    this.h = this.g.upload(ctx.segs.map((s) => ({ seg: s.seg, valid: Uint8Array.from(s.cnt, (c) => (c > 0 ? 1 : 0)) })));
    this.map = [];
    ctx.segs.forEach((s, i) => { for (let u = 0; u < s.seg.nUnique; u++) this.map.push(i * 4294967296 + u); });
    this.key = ctx.key;
    return ctx;
  }

  release() { if (this.h) this.g.release(this.h); this.h = null; this.key = null; }

  async topk(store, Q, k, own) {
    const ctx = await this.ensure(store);
    const nq = Q.indptr.length - 1;
    const rows = new Array(nq), scores = new Array(nq);
    const t = new TopK(k);
    const fallback = [];
    for (let lo = 0; lo < nq; lo += this.g.B) {
      const hi = Math.min(nq, lo + this.g.B);
      const cand = await this.g.topkCandidates(this.h, Q, lo, hi);
      for (let j = lo; j < hi; j++) {
        this.stats.queries++;
        const c = cand[j - lo];
        const qlo = Q.indptr[j], qhi = Q.indptr[j + 1];
        const delta = deltaFor(norm(Q.data, qlo, qhi), this.h.vnorm, qhi - qlo, this.h.vmax);
        const exact = (g) => {
          const key = this.map[g];
          const s = ctx.segs[Math.floor(key / 4294967296)], u = key % 4294967296;
          return { s, u, e: dotSparse(Q.indices, Q.data, qlo, qhi, s.seg.indices, s.seg.data, s.seg.indptr[u], s.seg.indptr[u + 1]) };
        };
        // the floor L: re-score candidates by descending G until k+1 rows are covered
        const order = c.g.map((_, i) => i).sort((a, b) => (c.s[b] - c.s[a]) || (c.g[a] - c.g[b]));
        let rowsSeen = 0, L = Infinity;
        const done = new Map();
        for (const i of order) {
          if (rowsSeen >= k + 1) break;
          const x = exact(c.g[i]);
          done.set(c.g[i], x);
          rowsSeen += x.s.cnt[x.u];
          L = Math.min(L, x.e);
        }
        if (rowsSeen < k + 1) L = -Infinity;             // fewer rows than k+1 among candidates
        const cut = L - 2 * delta;
        if (!(c.omit < cut)) { fallback.push(j); continue; }
        t.reset();
        for (let i = 0; i < c.g.length; i++) {
          if (!(c.s[i] >= cut)) continue;
          const x = done.get(c.g[i]) || exact(c.g[i]);
          this.stats.candidates++;
          const e = Math.min(x.s.uptr[x.u + 1], x.s.uptr[x.u] + k + 1);
          for (let p = x.s.uptr[x.u]; p < e; p++) if (x.s.urows[p] !== own[j]) t.push(x.e, x.s.urows[p]);
        }
        const [r, s] = t.sorted();
        rows[j] = r; scores[j] = s;
      }
    }
    if (fallback.length) {
      this.stats.cpuFallback += fallback.length;
      for (const j of fallback) {
        t.reset();
        for (const g of ctx.segs) selectRows(g.seg.scoreQuery(Q.indices, Q.data, Q.indptr[j], Q.indptr[j + 1]), g.cnt, g.uptr, g.urows, k, own[j], t);
        const [r, s] = t.sorted();
        rows[j] = r; scores[j] = s;
      }
    }
    return { rows, scores };
  }

  /** Candidates for vdb/links.js: blocks {lo, hi, ptr, u, s} of exact scores >= thrF. */
  async linkCandidates(ix, Q, thrF) {
    const seg = ix.seg;
    const h = this.g.upload([{ seg, valid: null }]);
    try {
      let qn = 0, qmax = 0;
      for (let j = 0; j < ix.m; j++) {
        qn = Math.max(qn, norm(Q.data, Q.indptr[j], Q.indptr[j + 1]));
        qmax = Math.max(qmax, Q.indptr[j + 1] - Q.indptr[j]);
      }
      const delta = deltaFor(qn, h.vnorm, qmax, h.vmax);
      const pairs = await this.g.linkCandidates(h, Q, 0, ix.m, f32Below(thrF - 2 * delta));
      // (query, unique) order: a counting sort by query, then each query's uniques ascending
      const np = pairs.n >> 1, pa = pairs.a;
      const start = new Int32Array(ix.m + 1);
      for (let x = 0; x < np; x++) start[pa[2 * x] + 1]++;
      for (let a = 0; a < ix.m; a++) start[a + 1] += start[a];
      const fill = start.slice(0, ix.m), byA = new Int32Array(np);
      for (let x = 0; x < np; x++) byA[fill[pa[2 * x]]++] = pa[2 * x + 1];
      const ptr = new Int32Array(ix.m + 1);
      let us = new Int32Array(Math.max(16, np >> 2)), ss = new Float32Array(us.length), n = 0;
      for (let a = 0; a < ix.m; a++) {
        const cand = byA.subarray(start[a], start[a + 1]).sort();
        for (let x = 0; x < cand.length; x++) {
          const u = cand[x];
          const e = dotSparse(Q.indices, Q.data, Q.indptr[a], Q.indptr[a + 1], seg.indices, seg.data, seg.indptr[u], seg.indptr[u + 1]);
          if (e >= thrF) {
            if (n === us.length) {
              const u2 = new Int32Array(us.length * 2), s2 = new Float32Array(us.length * 2);
              u2.set(us); s2.set(ss); us = u2; ss = s2;
            }
            us[n] = u; ss[n] = e; n++;
          }
        }
        ptr[a + 1] = n;
      }
      return [{ lo: 0, hi: ix.m, ptr, u: us.slice(0, n), s: ss.slice(0, n) }];
    } finally { this.g.release(h); }
  }
}
