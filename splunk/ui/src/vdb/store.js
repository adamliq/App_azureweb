// Exact sparse cosine search over session vectors: the semantics of webprint/store.py, exactly.
//
// * Rows live in immutable segments of up to `segmentRows`; each stores every distinct vector
//   once (CSR + inverted index). New rows go to an open tail, sealed when full or at save.
// * A score is float32( sum over the query's columns, ascending, of f64(q) * f64(v) ), the
//   Python order (compute/kernels.js), so every path here and on every rung is bit-identical.
// * Top-k orders by (-score, row): ties go to the older (lower) row; dead rows never appear;
//   rows sharing no column with the query score 0 and fill k.
// * Threshold comparisons (range, links) are made in float32, as NumPy compares a float32
//   array with a Python float (the threshold is rounded to float32 first, NEP 50).
//
// Batch scoring (searchMany, links, loo) runs in-process here; compute/ladder.js swaps in the
// pool (WASM/JS shards) or the GPU scorer through `runtime`, with identical results.

import { Grow } from "./grow.js";
import { Segment, MEMBERS } from "./segment.js";
import { derivedSid } from "./sid.js";
import { encodeNpy, decodeNpy } from "./npy.js";
import { pyDumps } from "./pyjson.js";
import { TopK, dotSparse } from "../compute/kernels.js";
import { gzipBytes, gunzipBytes } from "./gz.js";
import { linkPass } from "./links.js";

export const KINDS = ["ip", "key", "user", "net", "origin"];
export const DEFAULT_SEGMENT_ROWS = 262144;
export const DEFAULT_BLOCK_CELLS = 1 << 23;
export const MAX_SEGMENTS = 16;
const NEG = -Infinity;
const ROW_COLS = [["start", "<f8"], ["entity", "<i4"], ["kind", "|u1"], ["signals", "<u8"],
  ["maxsev", "|u1"], ["alive", "|u1"]];
const COL_CTORS = { start: Float64Array, entity: Int32Array, kind: Uint8Array,
  signals: BigUint64Array, maxsev: Uint8Array, alive: Uint8Array };

/** A sparse row {cols, vals} from a {col: value} object, a Map, or [cols, vals]. Columns ascend. */
export function toSparse(r) {
  if (r && r.cols && r.vals) {
    return { cols: Int32Array.from(r.cols), vals: Float32Array.from(r.vals) };
  }
  const ent = r instanceof Map ? [...r.entries()] : Object.entries(r).map(([c, v]) => [Number(c), v]);
  ent.sort((a, b) => a[0] - b[0]);
  return { cols: Int32Array.from(ent, (e) => e[0]), vals: Float32Array.from(ent, (e) => e[1]) };
}

/** CSR {indptr, indices, data} of sparse rows. */
export function toCsr(rows) {
  const sp = rows.map(toSparse);
  const indptr = new Int32Array(sp.length + 1);
  let n = 0;
  sp.forEach((r, i) => { n += r.cols.length; indptr[i + 1] = n; });
  const indices = new Int32Array(n), data = new Float32Array(n);
  sp.forEach((r, i) => { indices.set(r.cols, indptr[i]); data.set(r.vals, indptr[i]); });
  return { indptr, indices, data };
}

/** Rows [lo, hi) of a CSR, re-based. */
export function sliceCsr(Q, lo, hi) {
  const p0 = Q.indptr[lo], p1 = Q.indptr[hi];
  const indptr = new Int32Array(hi - lo + 1);
  for (let i = 0; i <= hi - lo; i++) indptr[i] = Q.indptr[lo + i] - p0;
  return { indptr, indices: Q.indices.slice(p0, p1), data: Float32Array.from(Q.data.subarray ? Q.data.subarray(p0, p1) : Q.data.slice(p0, p1)) };
}

/** Rows `idx` of a CSR (the engine's _take). */
export function takeCsr(Q, idx) {
  const indptr = new Int32Array(idx.length + 1);
  let n = 0;
  idx.forEach((r, i) => { n += Q.indptr[r + 1] - Q.indptr[r]; indptr[i + 1] = n; });
  const indices = new Int32Array(n), data = new Float32Array(n);
  idx.forEach((r, i) => {
    indices.set(Q.indices.subarray(Q.indptr[r], Q.indptr[r + 1]), indptr[i]);
    data.set(Q.data.subarray(Q.indptr[r], Q.indptr[r + 1]), indptr[i]);
  });
  return { indptr, indices, data };
}

export function normCsr(Q) {
  return {
    indptr: Q.indptr instanceof Int32Array ? Q.indptr : Int32Array.from(Q.indptr, Number),
    indices: Q.indices instanceof Int32Array ? Q.indices : Int32Array.from(Q.indices),
    data: Q.data instanceof Float32Array ? Q.data : Float32Array.from(Q.data),
  };
}

/** search_many's result: flat typed arrays (k slots per query). */
export class BatchHits {
  constructor(nq, k) {
    this.nq = nq; this.k = k;
    this.nnScore = new Float64Array(nq).fill(-1);
    this.nnRow = new Int32Array(nq).fill(-1);
    this.ownScore = new Float64Array(nq).fill(NaN);
    this.ownRow = new Int32Array(nq).fill(-1);
    this.topCount = new Int32Array(nq);
    this.topRows = new Int32Array(nq * k).fill(-1);
    this.topScores = new Float64Array(nq * k);
  }

  /** {rows, scores} of query j, best first. */
  top(j) {
    const n = this.topCount[j], o = j * this.k;
    return { rows: Array.from(this.topRows.subarray(o, o + n)), scores: Array.from(this.topScores.subarray(o, o + n)) };
  }

  setTop(j, rows, scores) {
    const n = Math.min(rows.length, this.k), o = j * this.k;
    this.topCount[j] = n;
    for (let i = 0; i < n; i++) { this.topRows[o + i] = rows[i]; this.topScores[o + i] = scores[i]; }
    if (n) { this.nnScore[j] = scores[0]; this.nnRow[j] = rows[0]; }
  }

  transferables() {
    return [this.nnScore, this.nnRow, this.ownScore, this.ownRow, this.topCount, this.topRows, this.topScores].map((a) => a.buffer);
  }

  static from(o) {
    const b = Object.create(BatchHits.prototype);
    Object.assign(b, o);
    return b;
  }

  /** Python-shaped lists (tests, parity dumps). */
  toLists() {
    const r = { nn_score: [], nn_row: [], own_score: [], own_row: [], top_rows: [], top_scores: [] };
    for (let j = 0; j < this.nq; j++) {
      r.nn_score.push(this.nnScore[j]); r.nn_row.push(this.nnRow[j]);
      r.own_score.push(this.ownScore[j]); r.own_row.push(this.ownRow[j]);
      const t = this.top(j);
      r.top_rows.push(t.rows); r.top_scores.push(t.scores);
    }
    return r;
  }
}

// Every store gets its own id: runtimes that keep a store's vectors elsewhere (pool shards,
// GPU buffers) key their uploads on uindex().key, and two stores with the same row, segment
// and version counts must never share a key.
let STORE_SEQ = 0;

export class SparseStore {
  constructor({ dim = 2048, segmentRows = DEFAULT_SEGMENT_ROWS, blockCells = DEFAULT_BLOCK_CELLS } = {}) {
    this.dim = dim;
    this.segmentRows = segmentRows;
    this.blockCells = blockCells;
    this.segments = [];
    this.segBase = [];
    this._tPtr = Grow.from(Int32Array, [0]);
    this._tInd = new Grow(Int32Array, 1024);
    this._tDat = new Grow(Float32Array, 1024);
    this._tSeg = null;
    this.col = {};
    for (const [name] of ROW_COLS) this.col[name] = new Grow(COL_CTORS[name], 1024);
    this.entities = [];
    this.entId = new Map();
    this.displays = new Map();
    this.sidOverride = new Map();
    this.sigNames = [];
    this._sigBit = new Map();
    this._sidIndex = null;
    this._entRows = null;
    this._ucache = null;
    this.nAlive = 0;
    this.version = 0;          // bumps on every mutation (shards and GPU uploads key on it)
    this.uid = ++STORE_SEQ;    // identifies this store in uindex().key (see STORE_SEQ)
  }

  get nRows() { return this.col.start.length; }
  get size() { return this.nAlive; }

  // ----------------------------------------------------------------------- metadata
  _bits(names) {
    let b = 0n;
    for (const n of names || []) {
      let bit = this._sigBit.get(n);
      if (bit === undefined) {
        if (this.sigNames.length >= 64) continue;
        bit = 1n << BigInt(this.sigNames.length);
        this._sigBit.set(n, bit);
        this.sigNames.push(n);
      }
      b |= bit;
    }
    return b;
  }

  sid(i) {
    const o = this.sidOverride.get(i);
    if (o !== undefined) return o;
    return derivedSid(this.entities[this.col.entity.a[i]], this.col.start.a[i]);
  }

  meta(i) {
    const c = this.col;
    const ent = this.entities[c.entity.a[i]];
    const bits = c.signals.a[i];
    const k = c.kind.a[i];
    const signals = [];
    this.sigNames.forEach((n, j) => { if ((bits >> BigInt(j)) & 1n) signals.push(n); });
    return { row: i, session_id: this.sid(i), entity: ent, display: this.displays.get(ent) ?? ent,
      kind: k < KINDS.length ? KINDS[k] : "?", start: c.start.a[i], signals,
      max_severity: c.maxsev.a[i], alive: !!c.alive.a[i] };
  }

  sidIndex() {
    if (!this._sidIndex) {
      const m = new Map();
      const alive = this.col.alive.a;
      for (let i = 0; i < this.nRows; i++) if (alive[i]) m.set(this.sid(i), i);
      this._sidIndex = m;
    }
    return this._sidIndex;
  }

  rowsOf(ids) {
    const idx = this.sidIndex();
    const out = [];
    for (const s of ids) { const i = idx.get(s); if (i !== undefined) out.push(i); }
    return out.sort((a, b) => a - b);
  }

  /** Rows of an entity, ascending. */
  entityRows(entity) {
    if (!this._entRows) {
      const by = new Map();
      const ents = this.col.entity.a;
      for (let i = 0; i < this.nRows; i++) {
        let l = by.get(ents[i]);
        if (!l) by.set(ents[i], l = []);
        l.push(i);
      }
      this._entRows = by;
    }
    const e = this.entId.get(entity);
    return e === undefined ? [] : (this._entRows.get(e) || []);
  }

  // ----------------------------------------------------------------------- mutation
  add(rows, metas) {
    const Q = toCsr(rows);
    this.addCsr(Q.indptr, Q.indices, Q.data, metas);
  }

  /** Upsert by meta.session_id: an existing row is soft-deleted and the new one appended. */
  addCsr(indptr, indices, data, metas) {
    if (indptr.length - 1 !== metas.length) throw new Error("rows and metas differ in length");
    const ind = indices instanceof Int32Array ? indices : Int32Array.from(indices);
    const dat = data instanceof Float32Array ? data : Float32Array.from(data);
    const idx = this.sidIndex();
    const c = this.col;
    for (let n = 0; n < metas.length; n++) {
      const m = metas[n];
      const sid = m.session_id;
      const old = idx.get(sid);
      if (old !== undefined) { idx.delete(sid); this._kill(old); }
      const ent = m.entity;
      let e = this.entId.get(ent);
      if (e === undefined) { e = this.entities.length; this.entId.set(ent, e); this.entities.push(ent); }
      if (m.display) this.displays.set(ent, m.display);
      const i = this.nRows;
      const start = Number(m.start);
      c.start.push(start);
      c.entity.push(e);
      const k = KINDS.indexOf(m.kind ?? "");
      c.kind.push(k >= 0 ? k : 255);
      c.signals.push(this._bits(m.signals));
      c.maxsev.push(Number(m.max_severity ?? 0));
      c.alive.push(1);
      this.nAlive++;
      if (derivedSid(ent, start) !== sid) this.sidOverride.set(i, sid);
      idx.set(sid, i);
      this._tInd.pushAll(ind, indptr[n], indptr[n + 1]);
      this._tDat.pushAll(dat, indptr[n], indptr[n + 1]);
      this._tPtr.push(this._tInd.length);
      if (this._tailRows() >= this.segmentRows) this._seal();
    }
    this._tSeg = null;
    this._entRows = null;
    this.version++;
  }

  _tailRows() { return this._tPtr.length - 1; }

  _nextBase() {
    const L = this.segments.length;
    return L ? this.segBase[L - 1] + this.segments[L - 1].nRows : 0;
  }

  _seal() {
    if (!this._tailRows()) return;
    const base = this._nextBase();
    this.segments.push(Segment.build(this._tPtr.view(), this._tInd.view(), this._tDat.view(), this.dim));
    this.segBase.push(base);
    this._tPtr = Grow.from(Int32Array, [0]);
    this._tInd = new Grow(Int32Array, 1024);
    this._tDat = new Grow(Float32Array, 1024);
    this._tSeg = null;
    this.version++;
  }

  _kill(i) {
    if (this.col.alive.a[i]) {
      this.col.alive.a[i] = 0;
      this.nAlive--;
      this.version++;
    }
  }

  remove(ids) {
    const idx = this.sidIndex();
    let n = 0;
    for (const s of ids) {
      const i = idx.get(s);
      if (i !== undefined) { idx.delete(s); this._kill(i); n++; }
    }
    return n;
  }

  /** Soft-delete rows by index. */
  kill(rows) {
    const idx = this.sidIndex();
    for (const i of rows) { if (this.col.alive.a[i]) { idx.delete(this.sid(i)); this._kill(i); } }
  }

  // ----------------------------------------------------------------------- scoring core
  /** [[base, segment], ...] including the open tail (built lazily). */
  allSegments() {
    const out = this.segments.map((s, i) => [this.segBase[i], s]);
    if (this._tailRows()) {
      if (!this._tSeg) this._tSeg = Segment.build(this._tPtr.view(), this._tInd.view(), this._tDat.view(), this.dim);
      out.push([this._nextBase(), this._tSeg]);
    }
    return out;
  }

  row(i) {
    for (const [base, seg] of this.allSegments()) {
      if (base <= i && i < base + seg.nRows) return seg.uniqueRow(seg.rowUniq[i - base]);
    }
    throw new RangeError(`row ${i}`);
  }

  /** Per segment: alive rows per unique (uptr/urows, rows ascending, global) and the alive count;
   * cached until rows are added or killed. */
  uindex() {
    const key = `${this.uid}:${this.nRows}:${this.nAlive}:${this.segments.length}:${this.version}`;
    if (this._ucache && this._ucache.key === key) return this._ucache;
    const alive = this.col.alive.a;
    const segs = [];
    for (const [base, seg] of this.allSegments()) {
      const U = seg.nUnique;
      const cnt = new Int32Array(U);
      for (let r = 0; r < seg.nRows; r++) if (alive[base + r]) cnt[seg.rowUniq[r]]++;
      const uptr = new Int32Array(U + 1);
      for (let u = 0; u < U; u++) uptr[u + 1] = uptr[u] + cnt[u];
      const fill = uptr.slice(0, U);
      const urows = new Int32Array(uptr[U]);
      for (let r = 0; r < seg.nRows; r++) if (alive[base + r]) urows[fill[seg.rowUniq[r]]++] = base + r;
      segs.push({ base, seg, cnt, uptr, urows });
    }
    this._ucache = { key, segs, own: new Map() };
    return this._ucache;
  }

  /** Full row scores (Float32Array, dead rows -inf) of one query (cols/vals sorted). */
  scoresOne(q) {
    const s = new Float32Array(this.nRows);
    const alive = this.col.alive.a;
    for (const [base, seg] of this.allSegments()) {
      const su = seg.scoreQuery(q.cols, q.vals, 0, q.cols.length);
      for (let r = 0; r < seg.nRows; r++) s[base + r] = alive[base + r] ? su[seg.rowUniq[r]] : NEG;
    }
    return s;
  }

  static topk(s, k, allowed = null) {
    const t = new TopK(k);
    for (let i = 0; i < s.length; i++) {
      const v = s[i];
      if (v === NEG || (allowed && !allowed(i))) continue;
      if (v >= t.floor()) t.push(v, i);
    }
    return Array.from(t.sorted()[0]);
  }

  _q(q) { return q && q.cols && q.vals ? { cols: Int32Array.from(q.cols), vals: Float32Array.from(q.vals) } : toSparse(q); }

  search(q, k = 5, { excludeEntity = null, onlyEntity = null, excludeIds = [] } = {}) {
    if (!this.nRows) return [];
    const s = this.scoresOne(this._q(q));
    for (const i of excludeIds.length ? this.rowsOf(excludeIds) : []) s[i] = NEG;
    if (excludeEntity !== null) for (const i of this.entityRows(excludeEntity)) s[i] = NEG;
    if (onlyEntity !== null) {
      const keep = new Set(this.entityRows(onlyEntity));
      for (let i = 0; i < s.length; i++) if (!keep.has(i)) s[i] = NEG;
    }
    return SparseStore.topk(s, k).map((i) => ({ score: s[i], meta: this.meta(i) }));
  }

  /** One pass: top-k over all rows plus the best row of `entity` (oldest on ties). */
  searchWithOwn(q, k, entity, { excludeIds = [] } = {}) {
    if (!this.nRows) return [[], null];
    const s = this.scoresOne(this._q(q));
    for (const i of excludeIds.length ? this.rowsOf(excludeIds) : []) s[i] = NEG;
    const rows = SparseStore.topk(s, k);
    let best = NEG, bi = -1;
    for (const i of this.entityRows(entity)) if (s[i] > best) { best = s[i]; bi = i; }
    const hits = rows.map((i) => ({ score: s[i], meta: this.meta(i) }));
    return [hits, bi >= 0 ? { score: s[bi], meta: this.meta(bi) } : null];
  }

  /** Every alive row scoring >= minScore (> 0; compared in float32), by (-score, row). */
  range(q, minScore, { excludeEntity = null, excludeIds = [] } = {}) {
    if (!(minScore > 0)) throw new RangeError("min_score must be > 0");
    if (!this.nRows) return [];
    const thr = Math.fround(minScore);
    const s = this.scoresOne(this._q(q));
    const ex = new Set(excludeIds.length ? this.rowsOf(excludeIds) : []);
    const exE = excludeEntity !== null ? (this.entId.get(excludeEntity) ?? -2) : null;
    const ents = this.col.entity.a;
    const rows = [];
    for (let i = 0; i < s.length; i++) {
      if (s[i] >= thr && !ex.has(i) && (exE === null || ents[i] !== exE)) rows.push(i);
    }
    rows.sort((a, b) => (s[b] - s[a]) || (a - b));
    return rows.map((i) => ({ score: s[i], meta: this.meta(i) }));
  }

  /** For each row: the best score among the other alive rows (-inf when it is the only one). */
  async loo(rows, opts = {}) {
    const out = new Float64Array(rows.length);
    if (!rows.length) return out;
    const Q = toCsr(rows.map((i) => this.row(i)));
    const bh = await this.searchMany(Q, 1, rows.map(() => null), rows, opts);
    for (let j = 0; j < rows.length; j++) out[j] = bh.nnRow[j] >= 0 ? bh.nnScore[j] : NEG;
    return out;
  }

  /** search_many: per query row of CSR Q, the top-k (own row excluded), the nearest, and the
   * best row of its entity. `runtime` (compute/ladder.js) may score on the pool or the GPU;
   * the result is identical. */
  async searchMany(Q, k, entities, ownIds, { runtime = null, signal = null } = {}) {
    Q = normCsr(Q);
    const nq = Q.indptr.length - 1;
    const res = new BatchHits(nq, k);
    if (nq === 0 || !this.nRows) return res;
    const own = new Int32Array(nq);
    for (let j = 0; j < nq; j++) {
      const o = ownIds[j];
      own[j] = o !== null && o !== undefined && o >= 0 && o < this.nRows ? o : -1;
    }
    if (runtime && runtime.topk) {
      const part = await runtime.topk(this, Q, k, own, { signal });
      for (let j = 0; j < nq; j++) res.setTop(j, part.rows[j], part.scores[j]);
    } else {
      this.topkLocal(Q, 0, nq, k, own, res);
    }
    this.ownBest(Q, entities, own, res);
    return res;
  }

  /** CPU top-k for query rows [lo, hi): decided on the uniques of each segment. A unique's
   * rows all share its score, so only its oldest k+1 alive rows can reach the top k (the own
   * row removes at most one). */
  topkLocal(Q, lo, hi, k, own, res, ctx = this.uindex()) {
    const t = new TopK(k);
    const maxU = Math.max(1, ...ctx.segs.map((g) => g.seg.nUnique));
    const acc = new Float64Array(maxU);
    const sus = ctx.segs.map((g) => new Float32Array(g.seg.nUnique));
    for (let j = lo; j < hi; j++) {
      t.reset();
      const qlo = Q.indptr[j], qhi = Q.indptr[j + 1];
      ctx.segs.forEach((g, gi) => {
        const su = g.seg.scoreQuery(Q.indices, Q.data, qlo, qhi, sus[gi], acc);
        selectRows(su, g.cnt, g.uptr, g.urows, k, own[j], t);
      });
      const [rows, scores] = t.sorted();
      res.setTop(j, rows, scores);
    }
  }

  /** The own-entity best of every query (always on the CPU): the entity's rows (cached), their
   * uniques scored exactly with vectors.dot, strict > over ascending rows (oldest on ties). */
  ownBest(Q, entities, own, res) {
    const ctx = this.uindex();
    const alive = this.col.alive.a;
    const nq = Q.indptr.length - 1;
    for (let j = 0; j < nq; j++) {
      const ent = entities[j];
      if (ent === null || ent === undefined) continue;
      let info = ctx.own.get(ent);
      if (!info) {
        if (ctx.own.size > 65536) ctx.own.clear();
        info = this._entityInfo(ent);
        ctx.own.set(ent, info);
      }
      if (!info.rows.length) continue;
      const qlo = Q.indptr[j], qhi = Q.indptr[j + 1];
      const cache = new Map();
      let best = NEG, bi = -1;
      for (let x = 0; x < info.rows.length; x++) {
        const r = info.rows[x];
        if (!alive[r] || r === own[j]) continue;
        const key = info.keys[x];
        let v = cache.get(key);
        if (v === undefined) {
          const [seg, u] = info.uniq[x];
          const lo = seg.indptr[u], hi = seg.indptr[u + 1];
          v = dotSparse(Q.indices, Q.data, qlo, qhi, seg.indices, seg.data, lo, hi);
          cache.set(key, v);
        }
        if (v > best) { best = v; bi = r; }
      }
      if (bi >= 0) { res.ownScore[j] = best; res.ownRow[j] = bi; }
    }
  }

  _entityInfo(ent) {
    const rows = this.entityRows(ent);
    const segs = this.allSegments();
    const uniq = [], keys = [];
    let si = 0;
    for (const r of rows) {
      while (si + 1 < segs.length && r >= segs[si + 1][0]) si++;
      const [base, seg] = segs[si];
      const u = seg.rowUniq[r - base];
      uniq.push([seg, u]); keys.push(si * 4294967296 + u);
    }
    return { rows, uniq, keys };
  }

  /** (query, row, score) for every alive row scoring >= minScore, sorted by (query, row). */
  rangeMany(Q, minScore) {
    const out = [];
    this.rangeEach(Q, minScore, (j, i, s) => { out.push([j, i, s]); });
    return out;
  }

  /** rangeMany as a stream (O5, splunk/PERFORMANCE.md "Memory guard"): fn(query, row, score)
   * for each pair in the same order, without holding the pairs (O(n^2) for a flood of
   * near-identical rows). */
  rangeEach(Q, minScore, fn) {
    Q = normCsr(Q);
    const thr = Math.fround(minScore);
    const nq = Q.indptr.length - 1;
    for (let j = 0; j < nq; j++) {
      const s = this.scoresOne({ cols: Q.indices.subarray(Q.indptr[j], Q.indptr[j + 1]), vals: Q.data.subarray(Q.indptr[j], Q.indptr[j + 1]) });
      for (let i = 0; i < s.length; i++) if (s[i] >= thr) fn(j, i, s[i]);
    }
  }

  /** The cluster linking pass over CSR Q against itself (engine._links_np): per row the links
   * to rows of other entities scoring >= thr (float32), the best link (-1 when none) and the
   * component root (the smallest row of the component). Exact; see vdb/links.js. */
  static links(Q, thr, entities, opts = {}) { return linkPass(normCsr(Q), thr, entities, opts); }

  // ----------------------------------------------------------------------- maintenance
  compact() {
    const alive = this.col.alive.a;
    const keep = [];
    for (let i = 0; i < this.nRows; i++) if (alive[i]) keep.push(i);
    const rows = keep.map((i) => this.row(i));
    const metas = keep.map((i) => this.meta(i));
    const fresh = new SparseStore({ dim: this.dim, segmentRows: this.segmentRows, blockCells: this.blockCells });
    fresh.displays = new Map(this.displays);
    fresh.add(rows, metas);
    fresh._seal();
    const v = this.version;
    Object.assign(this, fresh);
    this.version = v + 1;
  }

  needsCompact(maxSegments = MAX_SEGMENTS) {
    const dead = this.nRows - this.nAlive;
    return this.segments.length > maxSegments || (this.nRows > 0 && dead > 0.2 * this.nRows);
  }

  stats() {
    const segs = this.allSegments().map(([, s]) => s);
    const lp = new Map();
    for (const s of segs) {
      if (!s.nUnique) continue;
      for (let c = 0; c < s.dim; c++) {
        const n = s.colPtr[c + 1] - s.colPtr[c];
        if (n) lp.set(c, (lp.get(c) || 0) + n);
      }
    }
    const longest = [...lp.entries()].sort((a, b) => (b[1] - a[1]) || (a[0] - b[0])).slice(0, 10);
    const alive = this.col.alive.a, ents = new Set();
    for (let i = 0; i < this.nRows; i++) if (alive[i]) ents.add(this.col.entity.a[i]);
    return { rows: this.nRows, alive: this.nAlive, unique: segs.reduce((a, s) => a + s.nUnique, 0),
      nnz: segs.reduce((a, s) => a + s.indptr[s.nUnique], 0), dim: this.dim, entities: ents.size,
      segments: segs.length, longest_postings: longest, bytes: this.bytes() };
  }

  bytes() {
    let b = 0;
    for (const [, s] of this.allSegments()) b += s.bytes();
    for (const g of Object.values(this.col)) b += g.a.byteLength;
    return b;
  }

  // ----------------------------------------------------------------------- persistence
  /** {relative path → bytes} of the Python vectors/ directory (SparseStore.save): segNNNN/*.npy,
   * rows_*.npy, meta.json, entities.json.gz. Compacts and seals first, as Python does. */
  async toFiles(maxSegments = MAX_SEGMENTS) {
    if (this.needsCompact(maxSegments)) this.compact();
    this._seal();
    const out = {};
    this.segments.forEach((seg, n) => {
      const d = `seg${String(n).padStart(4, "0")}`;
      for (const [name, b] of Object.entries(seg.files())) out[`${d}/${name}`] = b;
    });
    for (const [name, dt] of ROW_COLS) out[`rows_${name}.npy`] = encodeNpy(this.col[name].view(), dt);
    const meta = { dim: this.dim, segment_rows: this.segmentRows, rows: this.nRows,
      segments: this.segments.map((s, i) => [this.segBase[i], s.nRows]), sig_names: this.sigNames,
      sid_override: [...this.sidOverride.entries()].sort((a, b) => a[0] - b[0]) };
    out["meta.json"] = new TextEncoder().encode(pyDumps(meta, { sortKeys: true, separators: [",", ":"] }));
    const ents = this.entities.map((e) => [e, this.displays.get(e) ?? e]);
    out["entities.json.gz"] = await gzipBytes(new TextEncoder().encode(pyDumps(ents, { separators: [",", ":"], ensureAscii: false })));
    return out;
  }

  /** Load a Python vectors/ directory; `get(path)` returns bytes or null (sync or async). */
  static async fromFiles(get, { blockCells = DEFAULT_BLOCK_CELLS } = {}) {
    const need = async (p) => {
      const b = await get(p);
      if (!b) throw new Error(`store file ${p} is missing`);
      return b;
    };
    const meta = JSON.parse(new TextDecoder().decode(await need("meta.json")));
    const st = new SparseStore({ dim: meta.dim, segmentRows: meta.segment_rows ?? DEFAULT_SEGMENT_ROWS, blockCells });
    for (let n = 0; n < meta.segments.length; n++) {
      const d = `seg${String(n).padStart(4, "0")}`;
      const files = {};
      for (const f of ["shape.json", ...["indptr", "indices", "data", "col_ptr", "col_rows", "col_data", "row_uniq", "members", "mult"].map((x) => `${x}.npy`)]) {
        files[f] = await need(`${d}/${f}`);
      }
      const seg = Segment.fromFiles((f) => files[f]);
      if (seg.dim !== st.dim) throw new Error(`${d}: dim ${seg.dim}, expected ${st.dim}`);
      st.segments.push(seg);
      st.segBase.push(meta.segments[n][0]);
    }
    for (const [name, dt] of ROW_COLS) {
      const { descr, data } = decodeNpy(await need(`rows_${name}.npy`));
      if (descr !== dt) throw new Error(`rows_${name}.npy: dtype ${descr}, expected ${dt}`);
      st.col[name] = Grow.from(COL_CTORS[name], data);
    }
    const n = st.nRows;
    for (const [name] of ROW_COLS) if (st.col[name].length !== n) throw new Error(`rows_${name}.npy: ${st.col[name].length} rows, expected ${n}`);
    let total = 0;
    st.segments.forEach((s, i) => {
      if (st.segBase[i] !== total) throw new Error("segment bases are not contiguous");
      total += s.nRows;
    });
    if (total !== n || meta.rows !== n) throw new Error(`segments hold ${total} rows, row columns ${n}`);
    const ents = JSON.parse(new TextDecoder().decode(await gunzipBytes(await need("entities.json.gz"))));
    for (const [e, disp] of ents) { st.entId.set(e, st.entities.length); st.entities.push(e); st.displays.set(e, disp); }
    const ea = st.col.entity.a;
    for (let i = 0; i < n; i++) if (ea[i] < 0 || ea[i] >= st.entities.length) throw new Error("row entity out of range");
    st.sigNames = [...(meta.sig_names || [])];
    st._sigBit = new Map(st.sigNames.map((x, i) => [x, 1n << BigInt(i)]));
    st.sidOverride = new Map((meta.sid_override || []).map(([i, s]) => [Number(i), s]));
    let alive = 0;
    for (let i = 0; i < n; i++) alive += st.col.alive.a[i];
    st.nAlive = alive;
    return st;
  }
}

/** Push the rows of the uniques of one segment into the top-k heap t: for every unique with
 * alive rows, its oldest k+1 alive rows (other than `own`) at the unique's score. `cnt` may be
 * null (then uptr gives the counts). */
export function selectRows(su, cnt, uptr, urows, k, own, t) {
  const U = su.length;
  for (let u = 0; u < U; u++) {
    if (cnt ? !cnt[u] : uptr[u] === uptr[u + 1]) continue;
    const v = su[u];
    if (v < t.floor()) continue;
    const e = Math.min(uptr[u + 1], uptr[u] + k + 1);
    for (let p = uptr[u]; p < e; p++) {
      const r = urows[p];
      if (r !== own) t.push(v, r);
    }
  }
}

export { MEMBERS };
