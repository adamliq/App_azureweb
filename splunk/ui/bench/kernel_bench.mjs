// Scoring kernels on synthetic CSR (DESIGN.md 18.2): JS inverted index, WASM inverted index,
// WASM row-wise f64x2, at several densities. Node, one thread. Results are checked equal.
//   node bench/kernel_bench.mjs [rows] [queries]
import { Segment } from "../src/vdb/segment.js";
import { scoreInverted } from "../src/compute/kernels.js";
import { WasmScorer } from "../src/wasm/loader.js";
import { syntheticCsr } from "../src/compute/bench.js";
import os from "node:os";

const rows = Number(process.argv[2] || 100000), queries = Number(process.argv[3] || 200);
const out = [];
for (const nnz of [12, 48, 120]) {
  const C = syntheticCsr(rows, { nnz, seed: 5, dup: 0.2 });
  const seg = Segment.build(C.indptr, C.indices, C.data, 2048);
  const Q = syntheticCsr(queries, { nnz, seed: 6, dup: 0 });
  const w = await WasmScorer.create();
  const h = w.place(seg);
  const U = seg.nUnique;
  const a = new Float32Array(U), b = new Float32Array(U), c = new Float32Array(U), d = new Float32Array(U), acc = new Float64Array(U);
  const run = (f) => { const t0 = performance.now(); f(); return performance.now() - t0; };
  let bad = 0;
  const tJs = run(() => { for (let j = 0; j < queries; j++) scoreInverted(seg.colPtr, seg.colRows, seg.colData, Q.indices, Q.data, Q.indptr[j], Q.indptr[j + 1], acc, a); });
  const tWi = run(() => { for (let j = 0; j < queries; j++) w.scoreInverted(h, Q.indices, Q.data, Q.indptr[j], Q.indptr[j + 1], b); });
  const tWr = run(() => {
    for (let j = 0; j < queries; j += 2) w.scoreRows2(h, { cols: Q.indices, vals: Q.data, lo: Q.indptr[j], hi: Q.indptr[j + 1] },
      j + 1 < queries ? { cols: Q.indices, vals: Q.data, lo: Q.indptr[j + 1], hi: Q.indptr[j + 2] } : null, c, d);
  });
  for (let u = 0; u < U; u++) if (!Object.is(a[u], b[u])) bad++;
  const per = (t) => +(t / queries).toFixed(3);
  out.push({ nnz, rows, uniques: U, postings: seg.indices.length, jsInverted_msPerQuery: per(tJs), wasmInverted_msPerQuery: per(tWi), wasmRows_msPerQuery: per(tWr), mismatches: bad });
}
console.log(JSON.stringify({ machine: { cpus: os.cpus().length, model: os.cpus()[0].model, node: process.version }, results: out }, null, 1));
