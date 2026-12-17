// Benchmark methods on the engine host (bench/browser_bench.cjs, PERFORMANCE.md): batch search,
// cluster links, interactive queries and store reload on the current rung, with timings only
// (results are checked elsewhere; the digests here let the harness compare rungs anyway).
import { registerMethods } from "../worker/host.js";
import { syntheticStore, syntheticCsr } from "./bench.js";
import { SparseStore } from "../vdb/store.js";
import { digest } from "./selftest.js";
import { now } from "./sched.js";
import { ledger } from "./memledger.js";

const time = async (f) => { const t0 = now(); const r = await f(); return [now() - t0, r]; };

registerMethods({
  async benchSearch(a, host) {
    const rt = host.rt;
    const { rows = 100000, queries = 2000, k = 5, nnz = 48, dim = 2048 } = a;
    const [buildMs, st] = await time(() => syntheticStore(rows, { nnz, dim, seed: 5, dup: 0.2 }));
    const Q = syntheticCsr(queries, { nnz, dim, seed: 6, dup: 0.1 });
    const ents = Array.from({ length: queries }, (_, i) => `e${(i * 13) % 997}`);
    const own = Array.from({ length: queries }, () => null);
    const [warmMs] = await time(() => rt.searchMany(st, Q, k, ents, own));
    const [ms, hits] = await time(() => rt.searchMany(st, Q, k, ents, own));
    ledger.set("bench.store", st.bytes());
    return { rung: rt.rung, P: rt.activeP, kernel: rt.kernel, rows, queries, k, nnz, buildMs, warmMs, ms, qps: queries / (ms / 1000),
      digest: digest(hits.toLists()), gpuStats: rt.gpu?.stats || null, storeBytes: st.bytes() };
  },

  async benchLinks(a, host) {
    const rt = host.rt;
    const { n = 20000, groups = 40, nnz = 40, dim = 2048 } = a;
    // near-identical sessions: a few templates, each copied with a one-column perturbation
    const base = syntheticCsr(groups, { nnz, dim, seed: 21, dup: 0 });
    const indptr = new Int32Array(n + 1), cols = [], vals = [];
    for (let i = 0; i < n; i++) {
      const g = i % groups, lo = base.indptr[g], hi = base.indptr[g + 1];
      const c = Array.from(base.indices.subarray(lo, hi)), v = Array.from(base.data.subarray(lo, hi));
      if (i % 3 === 1) v[(i >> 2) % v.length] = Math.fround(v[(i >> 2) % v.length] * 0.98);
      cols.push(...c); vals.push(...v); indptr[i + 1] = cols.length;
    }
    const Q = { indptr, indices: Int32Array.from(cols), data: Float32Array.from(vals) };
    const ents = Array.from({ length: n }, (_, i) => `10.${(i >> 8) & 255}.${i & 255}.1`);
    const [ms, r] = await time(() => rt.links(Q, 0.97, ents, { dim }));
    let comps = new Set(r.roots).size, linked = 0;
    for (const d of r.deg) if (d) linked++;
    return { rung: rt.rung, n, ms, components: comps, linked, digest: digest({ deg: r.deg, best: r.best, roots: r.roots }) };
  },

  async benchInteractive(a) {
    const { rows = 1000000, queries = 200, nnz = 48 } = a;
    const st = syntheticStore(rows, { nnz, seed: 5, dup: 0.2 });
    const Q = syntheticCsr(queries, { nnz, seed: 8 });
    const t = [];
    for (let j = 0; j < queries; j++) {
      const q = { cols: Q.indices.subarray(Q.indptr[j], Q.indptr[j + 1]), vals: Q.data.subarray(Q.indptr[j], Q.indptr[j + 1]) };
      const [ms] = await time(() => st.searchWithOwn(q, 5, `e${j % 997}`));
      t.push(ms);
    }
    t.sort((x, y) => x - y);
    return { rows, queries, p50: t[Math.floor(queries * 0.5)], p99: t[Math.floor(queries * 0.99)], max: t[t.length - 1] };
  },

  async benchReload(a, host) {
    const { rows = 1000000, nnz = 48 } = a;
    const st = syntheticStore(rows, { nnz, seed: 5, dup: 0.2 });
    const [saveMs, files] = await time(() => st.toFiles());
    let bytes = 0;
    const [writeMs] = await time(async () => { for (const [p, b] of Object.entries(files)) { bytes += b.length; await host.ufs.write(`bench/vectors/${p}`, b); } });
    const [loadMs, back] = await time(() => SparseStore.fromFiles((p) => host.ufs.read(`bench/vectors/${p}`)));
    const q = syntheticCsr(1, { nnz, seed: 9 });
    const [firstQueryMs] = await time(() => back.searchWithOwn({ cols: q.indices, vals: q.data }, 5, "e1"));
    await host.ufs.remove("bench");
    return { rows, bytes, storage: host.fs.kind, saveMs, writeMs, loadMs, firstQueryMs, searchableMs: loadMs + firstQueryMs };
  },

  async benchStartup(a, host) {
    return { initMs: host.lastInitMs ?? null, caps: { jit: host.caps.jit, gpu: !!host.caps.gpu, wasm: host.caps.wasmSimd }, decision: host.rt.decision };
  },
});
