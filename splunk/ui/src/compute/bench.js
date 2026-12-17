// Start-up micro-benchmark (DESIGN.md 10.3): a seeded synthetic store, searchMany(k=3) timed on
// each available rung after one warm-up. Correctness first: a rung whose BatchHits differ from
// the JS reference in any bit is disabled for the session (guards against driver bugs).

import { SparseStore } from "../vdb/store.js";
import { now } from "./sched.js";

function mulberry(seed) {
  let a = seed >>> 0;
  return () => { a = (a + 0x6d2b79f5) >>> 0; let t = a; t = Math.imul(t ^ (t >>> 15), t | 1); t ^= t + Math.imul(t ^ (t >>> 7), t | 61); return ((t ^ (t >>> 14)) >>> 0) / 4294967296; };
}

/** Rows like real token vectors: Zipf columns, ~nnz non-zeros, unit norm, some duplicates. */
export function syntheticCsr(n, { nnz = 48, dim = 2048, seed = 7, dup = 0.2 } = {}) {
  const r = mulberry(seed);
  const indptr = new Int32Array(n + 1);
  const cols = [], vals = [];
  let prev = null;
  for (let i = 0; i < n; i++) {
    if (prev && r() < dup) { cols.push(...prev[0]); vals.push(...prev[1]); indptr[i + 1] = cols.length; continue; }
    const set = new Set();
    const want = Math.max(1, Math.round(nnz * (0.5 + r())));
    while (set.size < want) set.add(Math.min(dim - 1, Math.floor(dim * Math.pow(r(), 3))));
    const cs = [...set].sort((a, b) => a - b);
    const vs = cs.map(() => 1 + Math.floor(r() * 4));
    const nrm = Math.hypot(...vs);
    const fv = vs.map((v) => Math.fround(v / nrm));
    cols.push(...cs); vals.push(...fv);
    indptr[i + 1] = cols.length;
    prev = [cs, fv];
  }
  return { indptr, indices: Int32Array.from(cols), data: Float32Array.from(vals) };
}

export function syntheticStore(rows = 20000, opts = {}) {
  const Q = syntheticCsr(rows, opts);
  const st = new SparseStore({ dim: opts.dim || 2048 });
  const metas = Array.from({ length: rows }, (_, i) => ({ session_id: `b${i}`, entity: `e${i % 997}`, start: 1.7e9 + i }));
  st.addCsr(Q.indptr, Q.indices, Q.data, metas);
  return st;
}

export function hitsEqual(a, b) {
  const keys = ["nnScore", "nnRow", "ownScore", "ownRow", "topCount", "topRows", "topScores"];
  for (const k of keys) {
    const x = a[k], y = b[k];
    if (x.length !== y.length) return `${k} length`;
    for (let i = 0; i < x.length; i++) if (!(Object.is(x[i], y[i]) || x[i] === y[i])) return `${k}[${i}]: ${x[i]} vs ${y[i]}`;
  }
  return null;
}

/** candidates: [{name, runtime}] (runtime null = in-process JS). Returns per-rung timings,
 * correctness and the reference. */
export async function benchRuntimes(candidates, { rows = 20000, queries = 256, k = 3, budgetMs = 600, store = null } = {}) {
  const st = store || syntheticStore(rows);
  const Q = syntheticCsr(queries, { seed: 11 });
  const ents = Array.from({ length: queries }, (_, i) => `e${(i * 7) % 997}`);
  const own = Array.from({ length: queries }, (_, i) => (i % 3 === 0 ? i * 5 : null));
  const t0 = now();
  const ref = await st.searchMany(Q, k, ents, own);
  const refMs = now() - t0;
  const out = [];
  const start = now();
  // CPU rungs first: the GPU's timed loop is skipped when its warm run already loses by 2x
  const ordered = [...candidates.filter((c) => c.name !== "gpu"), ...candidates.filter((c) => c.name === "gpu")];
  for (const c of ordered) {
    const rec = { name: c.name, ok: false, ms: null, warmMs: null, error: null };
    out.push(rec);
    try {
      const w0 = now();
      const first = await st.searchMany(Q, k, ents, own, { runtime: c.runtime });
      rec.warmMs = now() - w0;
      const diff = hitsEqual(first, ref);
      if (diff) { rec.error = `results differ from the JS reference (${diff})`; continue; }
      rec.ok = true;
      const best = Math.min(...out.filter((r) => r.ok && r.ms !== null).map((r) => r.ms));
      if (c.name === "gpu" && rec.warmMs > 2 * best) { rec.ms = rec.warmMs; continue; }
      const t1 = now();
      let n = 0;
      do { await st.searchMany(Q, k, ents, own, { runtime: c.runtime }); n++; } while (now() - t1 < 40 && n < 5);
      rec.ms = (now() - t1) / n;
    } catch (e) {
      rec.error = `${e.name}: ${e.message}`;
    }
    if (now() - start > budgetMs * 4) break;     // a slow fallback adapter must not stall start-up
  }
  return { results: out, refMs, rows: st.nRows, queries };
}

/** The decision: fastest correct rung; the GPU must beat the best CPU rung by 15%. */
export function chooseRung(results, order = ["gpu", "wasm", "js", "single"]) {
  const ok = results.filter((r) => r.ok);
  if (!ok.length) return "single";
  const cpu = ok.filter((r) => r.name !== "gpu").sort((a, b) => a.ms - b.ms);
  const gpu = ok.find((r) => r.name === "gpu");
  if (gpu && (!cpu.length || gpu.ms * 1.15 < cpu[0].ms)) return "gpu";
  return cpu.length ? cpu[0].name : order[order.length - 1];
}
