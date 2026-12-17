// archetypes.py: unsupervised discovery of the kinds of behaviour an estate has (DESIGN.md
// section 13.5): a mini-batch spherical k-means over a hash-ordered sample, labels by
// class-based TF-IDF, and per-day HyperLogLog populations with drift, emerging and vanished.
//
// The fit is numerically the same as Python's numpy code: every sum numpy computes with its
// pairwise summation (np.sum, sums along a contiguous axis, np.add.reduceat) is computed here
// with the same pairwise order (pairwiseSum below), np.add.at and np.cumsum are sequential, and
// random choices come from the same Mersenne Twister (pyrandom.js) with the same seed.

import { hash32 } from "./hash.js";
import { HyperLogLog } from "./sketch.js";
import { cmpStr } from "./pystr.js";
import { pyRound, pySum } from "./pyfmt.js";
import { PyRandom } from "./pyrandom.js";

export const M32 = 2 ** 32;
export const HLL_P = 12;
export const MAX_DAYS = 60;
export const LABEL_PREFIXES = ["sig:", "pillar:", "kind:", "cat:", "status:", "err:", "waf:", "bot:", "ua:",
  "api:", "op:", "motif:", "timing:", "stage:", "aspnet:", "b:"];
export const EXEMPLARS = 5;
const ENT_KEEP = 32;
export const LABEL_TOKENS = 6;
export const UNASSIGNED = -1;

export const hasLabelPrefix = (t) => LABEL_PREFIXES.some((p) => t.startsWith(p));

// --------------------------------------------------------------------- numpy summation

/** numpy's pairwise summation of a[o .. o+n) (pairwise_sum_DOUBLE: 8 accumulators up to 128
 * elements, halves above) */
export function pairwiseSum(a, o, n) {
  if (n < 8) {
    let r = 0.0;
    for (let i = 0; i < n; i++) r += a[o + i];
    return r;
  }
  if (n <= 128) {
    let r0 = a[o], r1 = a[o + 1], r2 = a[o + 2], r3 = a[o + 3];
    let r4 = a[o + 4], r5 = a[o + 5], r6 = a[o + 6], r7 = a[o + 7];
    let i = 8;
    const end = n - (n % 8);
    for (; i < end; i += 8) {
      const p = o + i;
      r0 += a[p]; r1 += a[p + 1]; r2 += a[p + 2]; r3 += a[p + 3];
      r4 += a[p + 4]; r5 += a[p + 5]; r6 += a[p + 6]; r7 += a[p + 7];
    }
    let res = ((r0 + r1) + (r2 + r3)) + ((r4 + r5) + (r6 + r7));
    for (; i < n; i++) res += a[o + i];
    return res;
  }
  let n2 = Math.floor(n / 2);
  n2 -= n2 % 8;
  return pairwiseSum(a, o, n2) + pairwiseSum(a, o + n2, n - n2);
}

/** np.sum of a 1-D float64 array (or a contiguous row) */
export const npSum = (a, o = 0, n = a.length - o) => 0.0 + pairwiseSum(a, o, n);

/** np.add.reduceat over one segment: the first element plus the pairwise sum of the rest */
const reduceatSeg = (a, o, n) => a[o] + pairwiseSum(a, o + 1, n - 1);

// ------------------------------------------------------------------------------- scoring

/** CSR {indptr, indices, data} of {col: value} Maps (columns ascending, data float32) */
export function csr(rows) {
  const indptr = new Int32Array(rows.length + 1);
  let n = 0;
  rows.forEach((r, i) => { n += r.size; indptr[i + 1] = n; });
  const indices = new Int32Array(n), data = new Float32Array(n);
  let o = 0;
  for (const r of rows) {
    for (const c of [...r.keys()].sort((x, y) => x - y)) { indices[o] = c; data[o] = r.get(c); o++; }
  }
  return { indptr, indices, data };
}

let SCRATCH = new Float64Array(4096);

/**
 * score_dense: B x k float32 cosines (row-major Float32Array) of CSR rows against dense centres
 * C (k x dim float64 or float32, row-major): per row and centre the products in column order,
 * summed as np.add.reduceat sums them.
 */
export function scoreDense(C, k, dim, Q, rlo = 0, rhi = Q.indptr.length - 1) {
  const B = rhi - rlo;
  const out = new Float32Array(B * k);
  if (B <= 0 || k === 0) return out;
  const { indptr, indices, data } = Q;
  for (let j = 0; j < B; j++) {
    const lo = indptr[rlo + j], hi = indptr[rlo + j + 1];
    const n = hi - lo;
    if (!n) continue;
    if (SCRATCH.length < n) SCRATCH = new Float64Array(n * 2);
    const P = SCRATCH;
    for (let c = 0; c < k; c++) {
      const base = c * dim;
      for (let t = 0; t < n; t++) P[t] = C[base + indices[lo + t]] * data[lo + t];
      out[j * k + c] = reduceatSeg(P, 0, n);
    }
  }
  return out;
}

/** assign_block: [archetype index (Int16Array, -1 below minSim), similarity (Float32Array)];
 * ties go to the lower centre index */
export function assignBlock(C, k, dim, Q, minSim) {
  const B = Q.indptr.length - 1;
  const ids = new Int16Array(B), sims = new Float32Array(B);
  if (k === 0) { ids.fill(UNASSIGNED); return [ids, sims]; }
  const S = scoreDense(C, k, dim, Q);
  for (let j = 0; j < B; j++) {
    let best = 0, bs = S[j * k];
    for (let c = 1; c < k; c++) if (S[j * k + c] > bs) { bs = S[j * k + c]; best = c; }
    sims[j] = bs;
    ids[j] = bs >= minSim ? best : UNASSIGNED;
  }
  return [ids, sims];
}

// -------------------------------------------------------------------------------- sample

/** The 32-bit hash threshold that keeps about `want` of `nRows` rows */
export function sampleThreshold(nRows, want) {
  if (nRows <= want) return M32;
  return Math.trunc(want / nRows * M32);
}

/** The hash order key of a session in the sample, else null */
export function inSample(sessionId, threshold) {
  const h = hash32(sessionId, 29);
  return h < threshold ? h : null;
}

// ----------------------------------------------------------------------------------- fit

/** Rows of C (k x dim float64) to unit length, in place (a zero row stays zero) */
function normaliseRows(C, k, dim) {
  const sq = new Float64Array(dim);
  for (let c = 0; c < k; c++) {
    const b = c * dim;
    for (let d = 0; d < dim; d++) sq[d] = C[b + d] * C[b + d];
    let n = Math.sqrt(npSum(sq));
    if (n === 0) n = 1.0;
    for (let d = 0; d < dim; d++) C[b + d] = C[b + d] / n;
  }
  return C;
}

function setRow(C, dim, c, Q, r) {
  for (let p = Q.indptr[r]; p < Q.indptr[r + 1]; p++) C[c * dim + Q.indices[p]] = Q.data[p];
}

function kmeanspp(Q, n, k, dim, rng) {
  const first = rng.randrange(n);
  const C = new Float64Array(k * dim);
  setRow(C, dim, 0, Q, first);
  const best = Float64Array.from(scoreDense(C, 1, dim, Q, 0, n));
  let chosen = 1;
  const d2 = new Float64Array(n), cs = new Float64Array(n);
  while (chosen < k) {
    for (let i = 0; i < n; i++) { const x = Math.max(0.0, 1.0 - best[i]); d2[i] = x * x; }
    const tot = npSum(d2);
    if (tot <= 0) break;
    const r = rng.random() * tot;
    let acc = 0.0;
    for (let i = 0; i < n; i++) { acc += d2[i]; cs[i] = acc; }
    let lo = 0, hi = n;                       // searchsorted(side="right")
    while (lo < hi) { const mid = (lo + hi) >>> 1; if (cs[mid] <= r) lo = mid + 1; else hi = mid; }
    const j = Math.min(lo, n - 1);
    setRow(C, dim, chosen, Q, j);
    const s = scoreDense(C.subarray(chosen * dim, (chosen + 1) * dim), 1, dim, Q, 0, n);
    for (let i = 0; i < n; i++) if (s[i] > best[i]) best[i] = s[i];
    chosen++;
  }
  return [normaliseRows(C.slice(0, chosen * dim), chosen, dim), chosen];
}

/** Lexicographic comparison of two float32 rows' little-endian bytes (numpy tobytes order) */
function cmpBytes(a, b) {
  const x = new Uint8Array(a.buffer, a.byteOffset, a.byteLength);
  const y = new Uint8Array(b.buffer, b.byteOffset, b.byteLength);
  const n = Math.min(x.length, y.length);
  for (let i = 0; i < n; i++) if (x[i] !== y[i]) return x[i] - y[i];
  return x.length - y.length;
}

const archetype = (id, size, created) => ({ id, size, label: [], pattern: "", pattern_share: 0.0,
  exemplars: [], sample_entities: [], created });

/**
 * fit: centres for the sample rows (CSR, in hash order). Returns {arch, centres (k x dim
 * Float32Array), k, ids (the sample's assignment)}; archetypes are numbered A01, A02, ... by
 * size; with `prev`, a new centre keeps the id of the most similar old one (>= 0.8).
 */
export function fit(rows, cfg, { dim = 2048, prev = [], prevCentres = null, created = "" } = {}) {
  const n = rows.indptr.length - 1;
  if (n === 0) return { arch: [], centres: new Float32Array(0), k: 0, ids: new Int16Array(0) };
  let k = Math.min(Math.trunc(cfg.archetype_k), Math.max(2, Math.floor(n / 50)), n);
  const rng = new PyRandom(cfg.seed);
  const nInit = Math.min(n, Math.trunc(cfg.archetype_init));
  let C;
  [C, k] = kmeanspp(rows, nInit, k, dim, rng);
  const v = new Float64Array(k);
  const bs = Math.max(1, Math.trunc(cfg.archetype_batch));
  let pos = 0;
  const acc = new Float64Array(k * dim);
  const m = new Float64Array(k);
  for (let it = 0; it < Math.trunc(cfg.archetype_iters); it++) {
    const lo = pos, hi = Math.min(n, pos + bs);
    pos = hi < n ? hi : 0;
    const S = scoreDense(C, k, dim, rows, lo, hi);
    m.fill(0); acc.fill(0);
    for (let j = 0; j < hi - lo; j++) {
      let a = 0, b = S[j * k];
      for (let c = 1; c < k; c++) if (S[j * k + c] > b) { b = S[j * k + c]; a = c; }
      m[a] += 1;
      const r = lo + j;
      for (let p = rows.indptr[r]; p < rows.indptr[r + 1]; p++) acc[a * dim + rows.indices[p]] += rows.data[p];
    }
    for (let c = 0; c < k; c++) {
      if (!(m[c] > 0)) continue;
      const den = v[c] + m[c], b = c * dim;
      for (let d = 0; d < dim; d++) C[b + d] = (C[b + d] * v[c] + acc[b + d]) / den;
    }
    for (let c = 0; c < k; c++) v[c] += m[c];
    normaliseRows(C, k, dim);
  }
  // tidy: final assignment over the whole sample, drop empty, merge near-duplicates
  let [ids] = assignBlock(C, k, dim, rows, -2.0);
  let sizes = new Array(k).fill(0);
  for (const a of ids) sizes[a]++;
  const keep = [];
  for (let j = 0; j < k; j++) if (sizes[j] > 0) keep.push(j);
  const K = keep.length;
  const Ck = new Float64Array(K * dim);
  keep.forEach((j, i) => Ck.set(C.subarray(j * dim, (j + 1) * dim), i * dim));
  const merged = Array.from({ length: K }, (_, i) => i);
  if (K) {
    const crow = [];
    for (let i = 0; i < K; i++) {
      const r = new Map();
      for (let d = 0; d < dim; d++) if (Ck[i * dim + d]) r.set(d, Ck[i * dim + d]);
      crow.push(r);
    }
    const S = scoreDense(Ck, K, dim, csr(crow));
    for (let a = 0; a < K; a++) {
      for (let b = a + 1; b < K; b++) {
        if (merged[b] === b && S[b * K + a] >= cfg.archetype_merge_sim) merged[b] = merged[a];
      }
    }
  }
  const survivors = [...new Set(merged)].sort((x, y) => x - y);
  const W = new Float64Array(survivors.length * dim);
  merged.forEach((s, j) => {
    const w = survivors.indexOf(s) * dim, sz = sizes[keep[j]];
    for (let d = 0; d < dim; d++) W[w + d] += Ck[j * dim + d] * sz;
  });
  const NS = survivors.length;
  normaliseRows(W, NS, dim);
  [ids] = assignBlock(W, NS, dim, rows, -2.0);
  sizes = new Array(NS).fill(0);
  for (const a of ids) sizes[a]++;
  const f32 = Float32Array.from(W);
  const rowOf = (j) => f32.subarray(j * dim, (j + 1) * dim);
  const order = Array.from({ length: NS }, (_, i) => i)
    .sort((x, y) => (sizes[y] - sizes[x]) || cmpBytes(rowOf(x), rowOf(y)));
  const centres = new Float32Array(NS * dim);
  order.forEach((old, nw) => centres.set(rowOf(old), nw * dim));
  const remap = new Int16Array(NS);
  order.forEach((old, nw) => { remap[old] = nw; });
  const outIds = Int16Array.from(ids, (a) => remap[a]);
  const outSizes = order.map((o) => sizes[o]);
  let names = order.map((_, j) => `A${String(j + 1).padStart(2, "0")}`);
  if (prev.length && prevCentres && prevCentres.length) names = stableIds(centres, NS, prevCentres, dim, prev.map((a) => a.id));
  const arch = outSizes.map((s, j) => archetype(names[j], s, created));
  return { arch, centres, k: NS, ids: outIds };
}

function stableIds(C, k, P, dim, prevIds) {
  const np = P.length / dim;
  const pairs = [];
  for (let i = 0; i < k; i++) {
    for (let j = 0; j < np; j++) {
      // C @ P.T in float64 (BLAS order is not reproducible; ids only need the >= 0.8 test)
      let s = 0.0;
      for (let d = 0; d < dim; d++) s += C[i * dim + d] * P[j * dim + d];
      if (s >= 0.8) pairs.push([-s, i, j]);
    }
  }
  pairs.sort((x, y) => (x[0] - y[0]) || (x[1] - y[1]) || (x[2] - y[2]));
  const names = new Array(k).fill(null);
  const used = new Set();
  for (const [, i, j] of pairs) if (names[i] === null && !used.has(j)) { names[i] = prevIds[j]; used.add(j); }
  const nums = prevIds.filter((x) => /^\d+$/.test(x.slice(1))).map((x) => Number(x.slice(1)));
  let nxt = (nums.length ? Math.max(...nums) : 0) + 1;
  for (let i = 0; i < k; i++) if (names[i] === null) names[i] = `A${String(nxt++).padStart(2, "0")}`;
  return names;
}

// ------------------------------------------------------------------------------------ labels

/** An exemplar item (-round(sim, 6), start, entity, sid), compared as a Python tuple */
const cmpItem = (x, y) => (x[0] - y[0]) || (x[1] - y[1]) || cmpStr(x[2], y[2]) || cmpStr(x[3], y[3]);

/** Per-archetype token document frequencies, exemplars and top patterns */
export class LabelAcc {
  constructor(k) {
    this.k = k;
    this.n = new Array(k).fill(0);
    this.df = Array.from({ length: k }, () => new Map());
    this.ex = Array.from({ length: k }, () => []);
    this.ents = Array.from({ length: k }, () => new Map());
    this.pat = Array.from({ length: k }, () => new Map());
  }

  add(a, tokens, sim, start, entity, sid, topPattern) {
    if (a < 0) return;
    this.n[a] += 1;
    const d = this.df[a];
    for (const t of tokens) if (hasLabelPrefix(t)) d.set(t, (d.get(t) || 0) + 1);
    const item = [-pyRound(sim, 6), start, entity, sid];
    const ex = this.ex[a];                    // the EXEMPLARS smallest items, ascending
    if (ex.length < EXEMPLARS || cmpItem(item, ex[ex.length - 1]) < 0) {
      let i = ex.length;
      while (i > 0 && cmpItem(ex[i - 1], item) > 0) i--;
      ex.splice(i, 0, item);
      if (ex.length > EXEMPLARS) ex.pop();
    }
    let be = this.ents[a];
    const cur = be.get(entity);
    if (cur === undefined || cmpItem(item, cur) < 0) {
      be.set(entity, item);
      if (be.size >= 2 * ENT_KEEP) {
        be = this.ents[a] = new Map([...be].sort((x, y) => cmpItem(x[1], y[1])).slice(0, ENT_KEEP));
      }
    }
    if (topPattern) this.pat[a].set(topPattern, (this.pat[a].get(topPattern) || 0) + 1);
  }

  apply(arch) {
    const k = arch.length;
    let tn = 0;
    for (const x of this.n) tn += x;
    const nAvg = tn / Math.max(k, 1);
    const tot = new Map();
    for (const d of this.df) for (const [t, c] of d) tot.set(t, (tot.get(t) || 0) + c);
    arch.forEach((ar, a) => {
      const na = Math.max(this.n[a], 1);
      const sc = [...this.df[a]].map(([t, c]) => [c / na * Math.log(1 + nAvg / tot.get(t)), t]);
      sc.sort((x, y) => (pyRound(y[0], 9) - pyRound(x[0], 9)) || cmpStr(x[1], y[1]));
      ar.label = sc.slice(0, LABEL_TOKENS).map((x) => x[1]);
      ar.exemplars = this.ex[a].map((x) => x[3]);
      ar.sample_entities = [...this.ents[a]].sort((x, y) => cmpItem(x[1], y[1])).slice(0, EXEMPLARS).map((x) => x[0]);
      if (this.pat[a].size) {
        const [pid, c] = [...this.pat[a]].sort((x, y) => (y[1] - x[1]) || cmpStr(x[0], y[0]))[0];
        ar.pattern = pid;
        ar.pattern_share = pyRound(c / na, 3);
      } else {
        ar.pattern = "";
        ar.pattern_share = 0.0;
      }
      ar.size = this.n[a] || ar.size;
    });
  }
}

// ------------------------------------------------------------------------------ populations

/** Per archetype (plus the unassigned bucket, the last row) and day: HLLs (p = 12) of session
 * ids and of cluster keys. sess[d][row] and keys[d][row] are register arrays. */
export class Populations {
  constructor(k, days = [], sess = null, keys = null) {
    this.k = k;
    this.days = [...days];
    const A = k + 1;
    if (sess === null || !sess.length || sess[0].length !== A) {
      this.sess = this.days.map(() => Array.from({ length: A }, () => new Uint8Array(1 << HLL_P)));
      this.keys = this.days.map(() => Array.from({ length: A }, () => new Uint8Array(1 << HLL_P)));
    } else {
      this.sess = sess; this.keys = keys;
    }
  }

  dayIndex(day) {
    let i = this.days.indexOf(day);
    if (i >= 0) return i;
    const A = this.k + 1;
    this.days.push(day);
    this.sess.push(Array.from({ length: A }, () => new Uint8Array(1 << HLL_P)));
    this.keys.push(Array.from({ length: A }, () => new Uint8Array(1 << HLL_P)));
    const order = this.days.map((_, j) => j).sort((x, y) => cmpStr(this.days[x], this.days[y]));
    this.sess = order.map((j) => this.sess[j]);
    this.keys = order.map((j) => this.keys[j]);
    this.days = order.map((j) => this.days[j]);
    if (this.days.length > MAX_DAYS) {
      const cut = this.days.length - MAX_DAYS;
      this.days = this.days.slice(cut);
      this.sess = this.sess.slice(cut);
      this.keys = this.keys.slice(cut);
    }
    i = this.days.indexOf(day);
    return i;
  }

  add(a, day, sid, ckey) {
    const row = a >= 0 ? a : this.k;
    const d = this.dayIndex(day);
    for (const [arr, h] of [[this.sess, hash32(sid, 17)], [this.keys, hash32(ckey, 17)]]) {
      const reg = arr[d][row];
      const i = h >>> (32 - HLL_P);
      const w = (h << HLL_P) >>> 0;
      const rho = Math.min(w ? Math.clz32(w) + 1 : 33 - HLL_P, 33 - HLL_P);
      if (rho > reg[i]) reg[i] = rho;
    }
  }

  count(a, day, keys = false) {
    const i = this.days.indexOf(day);
    if (i < 0) return 0;
    const row = a >= 0 ? a : this.k;
    const h = new HyperLogLog(HLL_P, (keys ? this.keys : this.sess)[i][row]);
    return h.isEmpty() ? 0 : h.estimate();
  }
}

/** Jensen-Shannon divergence (base 2) of two count vectors, add-one smoothed */
export function jsd(p, q) {
  const P = Float64Array.from(p, (x) => x + 1.0), Q = Float64Array.from(q, (x) => x + 1.0);
  const sp = npSum(P), sq = npSum(Q);
  for (let i = 0; i < P.length; i++) { P[i] /= sp; Q[i] /= sq; }
  const M = Float64Array.from(P, (x, i) => (x + Q[i]) / 2);
  const kl = (a, b) => npSum(Float64Array.from(a, (x, i) => x * Math.log2(x / b[i])));
  return pyRound(0.5 * kl(P, M) + 0.5 * kl(Q, M), 6);
}

const sumOf = (xs) => { let s = 0; for (const x of xs) s += x; return s; };

/**
 * population_report: archetypes[] (with status), vanished[] and drift{} for the live window.
 * `live` maps archetype index (-1 unassigned) -> [sessions, cluster keys (a count)].
 */
export function populationReport(arch, pops, baseDays, liveDays, live, window, cfg) {
  const k = arch.length;
  baseDays = baseDays.filter((d) => pops.days.includes(d));
  const nb = Math.max(baseDays.length, 1);
  let liveTotal = 0;
  for (const v of live.values()) liveTotal += v[0];
  let hours = 24.0;
  if (window) hours = Math.max(1.0, (window[1] - window[0]) / 3600.0);
  const baseCounts = arch.map((_, a) => baseDays.map((d) => pops.count(a, d)));
  const baseUn = baseDays.map((d) => pops.count(-1, d));
  const baseTot = baseDays.map((_, i) => {
    let s = 0;
    for (let a = 0; a < k; a++) s += baseCounts[a][i];
    return s + baseUn[i];
  });
  const out = [], vanished = [], driftTop = [];
  const lv = (a) => (live.has(a) ? live.get(a) : [0, 0]);
  arch.forEach((ar, a) => {
    const shares = [];
    baseDays.forEach((_, i) => { if (baseTot[i]) shares.push(baseCounts[a][i] / baseTot[i]); });
    const shareBase = shares.length ? pySum(shares) / nb : 0.0;
    const O = lv(a)[0];
    const E = liveTotal ? shareBase * liveTotal * Math.min(hours, 24.0) / 24.0 : 0.0;
    const z = (O - E) / Math.sqrt(E + 1.0);
    const present = baseCounts[a].filter((c) => c > 0).length;
    const last7 = baseCounts[a].slice(-7);
    let status = "stable";
    if (Math.abs(z) >= cfg.drift_z && Math.max(O, E) >= cfg.drift_min_sessions) status = z > 0 ? "drift_up" : "drift_down";
    if (last7.filter((c) => c > 0).length >= cfg.vanished_min_days && E >= cfg.vanished_min_sessions &&
      O <= 0.05 * E && hours >= 20.0) status = "vanished";
    const lk = Math.trunc(lv(a)[1]);
    if ((present <= cfg.emerging_max_base_days || shareBase < 1e-4) && O > 0 && lk >= cfg.emerging_min_entities) status = "emerging";
    const mean = sumOf(baseCounts[a]) / nb;
    const series = baseDays.map((d, i) => [d, baseCounts[a][i]]);
    for (const d of liveDays) if (!baseDays.includes(d)) series.push([d, pops.count(a, d)]);
    out.push({ id: ar.id, label: [...ar.label], pattern: ar.pattern, pattern_share: ar.pattern_share,
      sample_entities: [...ar.sample_entities], live_sessions: Math.trunc(O), live_keys: lk,
      base_daily_mean: pyRound(mean, 3), share_live: liveTotal ? pyRound(O / liveTotal, 6) : 0.0,
      share_base: pyRound(shareBase, 6), z: pyRound(z, 3), status, days: series });
    if (status === "vanished") {
      vanished.push({ id: ar.id, label: [...ar.label], expected: pyRound(E, 1), observed: Math.trunc(O),
        sample_entities: [...ar.sample_entities] });
    }
    if (status === "drift_up" || status === "drift_down") {
      driftTop.push({ id: ar.id, z: pyRound(z, 3), observed: Math.trunc(O), expected: pyRound(E, 1) });
    }
  });
  const baseMean = [...arch.map((_, a) => sumOf(baseCounts[a]) / nb), sumOf(baseUn) / nb];
  const liveVec = [...arch.map((_, a) => lv(a)[0]), lv(-1)[0]];
  driftTop.sort((x, y) => (Math.abs(y.z) - Math.abs(x.z)) || cmpStr(x.id, y.id));
  return { archetypes: out, vanished, drift: { jsd: k ? jsd(baseMean, liveVec) : 0.0, top: driftTop.slice(0, 10) } };
}
