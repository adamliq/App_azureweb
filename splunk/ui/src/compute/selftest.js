// A deterministic workload that exercises every part of the runtime the same way on every rung:
// a synthetic store (searchMany, loo, links), a two-stage plan through the executor with
// spills, a store save/load through the storage backend and a state tar round trip. Its digest
// must be identical on every rung, every P, every storage backend (rungs.spec.cjs, ladder.spec).

import { registerTask } from "./registry.js";
import { syntheticStore, syntheticCsr } from "./bench.js";
import { SparseStore } from "../vdb/store.js";
import { saveVersion, openCurrent, exportState, importState } from "../vdb/statefs.js";
import { runsFor, destsOf } from "./executor.js";

// ---- a toy plan: word counts over text chunks (MAP: emit (word, 1, seq) to crc-shards;
// REDUCE: merged runs → totals), like parallel.py's map/reduce shape
function crc(s) { let h = 0x811c9dc5; for (let i = 0; i < s.length; i++) h = Math.imul(h ^ s.charCodeAt(i), 0x01000193); return h >>> 0; }

registerTask("selftest.map", async (text, args, ctx) => {
  const words = text.split(/\s+/).filter(Boolean);
  words.forEach((w, i) => {
    ctx.emit("COUNT", crc(w) % args.shards, [w, args.chunk, i]);
    if (i % 4096 === 0) ctx.checkAbort();
  });
  await ctx.yield();
  return { words: words.length };
});

registerTask("selftest.reduce", (merged) => {
  const out = [];
  let cur = null, n = 0, first = null;
  for (const [w, chunk, i] of merged) {
    if (w !== cur) { if (cur !== null) out.push([cur, n, first]); cur = w; n = 0; first = [chunk, i]; }
    n++;
  }
  if (cur !== null) out.push([cur, n, first]);
  return out;
});

export function corpus(seed = 3, chunks = 12, words = 3000) {
  let a = seed;
  const r = () => { a = (Math.imul(a, 1103515245) + 12345) >>> 0; return a / 4294967296; };
  const vocab = ["get", "post", "/api", "/login", "admin", "\u00e9t\u00e9", "\ud83d\ude00", "\ud800lone", "Z", "a", "B", "zz"];
  return Array.from({ length: chunks }, () => Array.from({ length: words }, () => vocab[Math.floor(Math.pow(r(), 2) * vocab.length)] + (r() < 0.3 ? Math.floor(r() * 50) : "")).join(" "));
}

export async function runToyPlan(rt, { root = "selftest/spill", spillLimit = 5000, shards = 8, inline = false } = {}) {
  const texts = corpus();
  const map = await rt.runStage({ name: "MAP", fn: "selftest.map", tasks: texts.map((t, i) => ({ input: { payload: t }, args: { shards, chunk: i } })), spill: true },
    { root, spillLimit, inline });
  const dests = destsOf(map.runs, "COUNT");
  const red = await rt.runStage({ name: "REDUCE", fn: "selftest.reduce", tasks: dests.map((d) => ({ input: { runs: runsFor(map.runs, "COUNT", d) } })) },
    { root, spillLimit, inline });
  return { words: map.results.reduce((a, r) => a + r.words, 0), counts: red.results.flat() };
}

/** A stable digest of any JSON-able value with typed arrays (FNV-1a over a canonical string). */
export function digest(v) {
  const s = JSON.stringify(v, (_k, x) => {
    if (ArrayBuffer.isView(x)) return Array.from(x, (y) => (typeof y === "bigint" ? y.toString() : Object.is(y, -0) ? "-0" : Number.isNaN(y) ? "NaN" : y === -Infinity ? "-inf" : y));
    if (typeof x === "number" && !Number.isFinite(x)) return String(x);
    return x;
  });
  let h1 = 0x811c9dc5, h2 = 0x01000193;
  for (let i = 0; i < s.length; i++) { const c = s.charCodeAt(i); h1 = Math.imul(h1 ^ c, 0x01000193); h2 = Math.imul(h2 ^ c, 0x5bd1e995); }
  return `${(h1 >>> 0).toString(16).padStart(8, "0")}${(h2 >>> 0).toString(16).padStart(8, "0")}:${s.length}`;
}

/** The full self-test; `fs` is the user-root Fs (any backend). Returns {digest, parts, timings}. */
export async function selftest(rt, fs, { rows = 6000, queries = 300, k = 5 } = {}) {
  const t = {};
  let t0 = Date.now();
  const st = syntheticStore(rows, { nnz: 24, dim: 512, seed: 5, dup: 0.4 });
  const Q = syntheticCsr(queries, { nnz: 24, dim: 512, seed: 6, dup: 0.3 });
  const ents = Array.from({ length: queries }, (_, i) => (i % 5 === 4 ? null : `e${(i * 13) % 997}`));
  const own = Array.from({ length: queries }, (_, i) => (i % 2 ? (i * 17) % rows : null));
  st.remove(Array.from({ length: 300 }, (_, i) => `b${(i * 19) % rows}`));
  t.build = Date.now() - t0; t0 = Date.now();
  const hits = await rt.searchMany(st, Q, k, ents, own);
  t.search = Date.now() - t0; t0 = Date.now();
  const loo = await rt.loo(st, Array.from({ length: 200 }, (_, i) => (i * 29) % rows));
  t.loo = Date.now() - t0; t0 = Date.now();
  const LQ = syntheticCsr(1500, { nnz: 12, dim: 512, seed: 9, dup: 0.6 });
  const lents = Array.from({ length: 1500 }, (_, i) => `e${(i * 7) % 40}`);
  const links = await rt.links(LQ, 0.9, lents, { dim: 512 });
  t.links = Date.now() - t0; t0 = Date.now();
  const plan = await runToyPlan(rt, { root: "selftest/spill", inline: !fs || fs.kind === "memory" });
  t.plan = Date.now() - t0; t0 = Date.now();
  let files = null, reload = null, tarDigest = null;
  if (fs) {
    await fs.remove("selftest");
    const vf = await st.toFiles();
    const stateFiles = { "state.json": new TextEncoder().encode(JSON.stringify({ format: 2, version: 1 })) };
    for (const [p, b] of Object.entries(vf)) stateFiles[`vectors/${p}`] = b;
    await saveVersion(fs, "selftest/baselines/b1", stateFiles);
    const cur = await openCurrent(fs, "selftest/baselines/b1");
    const back = await SparseStore.fromFiles((p) => cur.get(`vectors/${p}`));
    reload = (await rt.searchMany(back, Q, k, ents, own)).toLists();
    const tar = await exportState(fs, "selftest/baselines/b1", "b1");
    await importState(fs, "selftest/baselines/b2", tar);
    const cur2 = await openCurrent(fs, "selftest/baselines/b2");
    const names = [];
    for (const p of cur2.files) names.push([p, digest(await cur2.get(p)).split(":")[0]]);
    tarDigest = digest(names);
    files = digest(Object.entries(vf).filter(([p]) => !p.endsWith(".gz")).map(([p, b]) => [p, digest(b)]));
    await fs.remove("selftest");
    t.storage = Date.now() - t0;
  }
  const parts = { hits: digest(hits.toLists()), loo: digest(loo), links: digest({ deg: links.deg, best: links.best, roots: links.roots }),
    plan: digest(plan), files, reload: reload && digest(reload), tar: tarDigest };
  return { digest: digest(parts), parts, timings: t, rung: rt.rung, P: rt.activeP ?? rt.P, kernel: rt.kernel };
}
