// Builder C: the vector store (vdb/) against webprint/store.py and against brute force.
import test from "node:test";
import assert from "node:assert/strict";
import { join } from "node:path";
import { readFileSync } from "node:fs";
import { SparseStore, toCsr, BatchHits } from "../src/vdb/store.js";
import { encodeNpy, decodeNpy } from "../src/vdb/npy.js";
import { gunzipBytes, gzipBytes } from "../src/vdb/gz.js";
import { dotSparse } from "../src/compute/kernels.js";
import { MinUnionFind } from "../src/vdb/unionfind.js";
import { derivedSid } from "../src/vdb/sid.js";
import { pythonOk, tmp, runPy, readTree, dec, rng, randomRows } from "./_util.mjs";

const PY = pythonOk();

function sameNum(a, b, what) {
  if (Number.isNaN(b)) assert.ok(Number.isNaN(a), `${what}: ${a} vs NaN`);
  else assert.ok(Object.is(a, b) || a === b, `${what}: ${a} !== ${b}`);
}

function eqDeep(a, b, what) {
  if (Array.isArray(b)) {
    assert.equal(a.length, b.length, `${what}: length ${a.length} vs ${b.length}`);
    b.forEach((x, i) => eqDeep(a[i], x, `${what}[${i}]`));
  } else if (typeof b === "number") sameNum(a, b, what);
  else assert.deepEqual(a, b, what);
}

test("store = webprint.store.SparseStore: results, metadata and saved files", { skip: !PY && "python3 with numpy unavailable" }, async () => {
  const dir = tmp();
  runPy("_store_ref.py", [dir, "7"]);
  const inp = JSON.parse(readFileSync(join(dir, "input.json"), "utf8"));
  const ref = dec(JSON.parse(readFileSync(join(dir, "ref.json"), "utf8")));
  const st = new SparseStore({ dim: inp.dim, segmentRows: inp.segment_rows, blockCells: 1 << 12 });
  const sp = ([c, v]) => ({ cols: Int32Array.from(c.map(Number)), vals: Float32Array.from(v) });
  inp.batches.forEach((b, i) => {
    st.add(b.rows.map(sp), b.metas);
    if (i === 1) assert.equal(st.remove(inp.removes), ref.removed);
  });
  const Q = toCsr(inp.queries.map(sp));
  for (const k of [1, 3, 5]) {
    const bh = await st.searchMany(Q, k, inp.q_ents, inp.own_ids);
    eqDeep(bh.toLists(), ref[`search_many_${k}`], `search_many k=${k}`);
  }
  inp.queries.slice(0, 12).forEach((q, j) => {
    const e = inp.q_ents[j];
    const pair = (hs) => hs.map((h) => [h.score, h.meta.row]);
    const r = ref.search[j];
    eqDeep(pair(st.search(sp(q), 4)), r.a, `search ${j}`);
    if (e) {
      eqDeep(pair(st.search(sp(q), 4, { excludeEntity: e })), r.b, `search exclude ${j}`);
      eqDeep(pair(st.search(sp(q), 4, { onlyEntity: e })), r.c, `search only ${j}`);
    }
    const allSids = inp.batches.flatMap((b) => b.metas.map((m) => m.session_id));
    const [hits, own] = st.searchWithOwn(sp(q), 3, e || "none", { excludeIds: [...inp.removes.slice(0, 3), ...allSids.slice(0, 5)] });
    eqDeep(pair(hits), r.w, `search_with_own ${j}`);
    eqDeep(own ? [own.score, own.meta.row] : null, r.own, `own ${j}`);
  });
  inp.queries.slice(0, 10).forEach((q, j) => eqDeep(st.range(sp(q), 0.3).map((h) => [h.score, h.meta.row]), ref.range[j], `range ${j}`));
  eqDeep(st.rangeMany(toCsr(inp.queries.slice(0, 10).map(sp)), 0.9), ref.range_many, "range_many");
  eqDeep(Array.from(await st.loo(inp.loo_rows)), ref.loo, "loo");
  const metas = [];
  for (let i = 0; i < st.nRows; i += 11) metas.push(st.meta(i));
  eqDeep(metas.map((m) => ({ ...m, max_severity: m.max_severity })), ref.metas, "meta");
  const { longest_postings: lp, bytes: _b, ...stats } = st.stats();
  const { longest_postings: rlp, ...rstats } = ref.stats_before;
  assert.deepEqual(stats, rstats);
  assert.deepEqual(lp, rlp);
  // links (engine._links_np)
  const LQ = toCsr(inp.link_rows.map(sp));
  for (const thr of ["0.5", "0.9", "0.97"]) {
    const r = SparseStore.links(LQ, Number(thr), inp.link_ents, { dim: inp.dim });
    eqDeep(Array.from(r.deg), ref.links[thr].deg, `deg ${thr}`);
    eqDeep(Array.from(r.best), ref.links[thr].best, `best ${thr}`);
    eqDeep(Array.from(r.roots), ref.links[thr].roots, `roots ${thr}`);
  }
  // saved files: byte-equal (.npy, .json), equal after decompression (.gz)
  const py = readTree(join(dir, "vectors"));
  const js = await st.toFiles();
  assert.deepEqual(Object.keys(js).sort(), Object.keys(py).sort());
  for (const [p, b] of Object.entries(py)) {
    if (p.endsWith(".gz")) assert.deepEqual(await gunzipBytes(js[p]), await gunzipBytes(b), p);
    else assert.ok(Buffer.from(js[p]).equals(Buffer.from(b)), `${p} differs`);
  }
  // compaction then save
  assert.equal(st.remove(inp.removes2), ref.removed2);
  const pyc = readTree(join(dir, "vectors_c"));
  const jsc = await st.toFiles();
  assert.equal(st.nRows, ref.n_rows_compacted);
  assert.deepEqual(Object.keys(jsc).sort(), Object.keys(pyc).sort());
  for (const [p, b] of Object.entries(pyc)) {
    if (p.endsWith(".gz")) assert.deepEqual(await gunzipBytes(jsc[p]), await gunzipBytes(b), p);
    else assert.ok(Buffer.from(jsc[p]).equals(Buffer.from(b)), `compacted ${p} differs`);
  }
  eqDeep((await st.searchMany(Q, 3, inp.q_ents, inp.q_ents.map(() => null))).toLists(), ref.search_many_c, "search_many after compact");
  // a Python-saved store loads and answers the same
  const loaded = await SparseStore.fromFiles((p) => py[p] ?? null);
  // (the Python store at "vectors" is the pre-compaction one)
  const st2 = new SparseStore({ dim: inp.dim, segmentRows: inp.segment_rows });
  inp.batches.forEach((b, i) => { st2.add(b.rows.map(sp), b.metas); if (i === 1) st2.remove(inp.removes); });
  const a = (await loaded.searchMany(Q, 5, inp.q_ents, inp.own_ids)).toLists();
  eqDeep(a, ref.search_many_5, "search_many on the loaded Python store");
  const back = await loaded.toFiles();
  for (const [p, b] of Object.entries(py)) if (!p.endsWith(".gz")) assert.ok(Buffer.from(back[p]).equals(Buffer.from(b)), `re-saved ${p}`);
});

function bruteScores(st, q) {
  const s = new Float64Array(st.nRows);
  for (let i = 0; i < st.nRows; i++) {
    const r = st.row(i);
    s[i] = st.col.alive.a[i] ? dotSparse(q.cols, q.vals, 0, q.cols.length, r.cols, r.vals, 0, r.cols.length) : -Infinity;
  }
  return s;
}

test("searchMany = brute force over every filter, with ties, duplicates and dead rows", async () => {
  for (const seed of [1, 2, 3]) {
    const r = rng(seed);
    const st = new SparseStore({ dim: 64, segmentRows: 1 + Math.floor(r() * 90) });
    const rows = randomRows(r, 300, 64, { dupFrac: 0.5 });
    const ents = rows.map((_, i) => `e${Math.floor(r() * 30)}`);
    st.add(rows, rows.map((_, i) => ({ session_id: `s${i}`, entity: ents[i], start: 1e9 + i })));
    st.remove(Array.from({ length: 40 }, () => `s${Math.floor(r() * 300)}`));
    const qs = randomRows(r, 60, 64, { dupFrac: 0 }).concat(rows.slice(0, 20));
    const qEnts = qs.map(() => (r() < 0.8 ? `e${Math.floor(r() * 32)}` : null));
    const own = qs.map(() => (r() < 0.7 ? Math.floor(r() * 300) : null));
    for (const k of [1, 4, 9]) {
      const bh = await st.searchMany(toCsr(qs), k, qEnts, own);
      qs.forEach((q, j) => {
        const s = bruteScores(st, q);
        if (own[j] !== null) s[own[j]] = -Infinity;
        const order = [...s.keys()].filter((i) => s[i] !== -Infinity).sort((a, b) => (s[b] - s[a]) || (a - b)).slice(0, k);
        const t = bh.top(j);
        assert.deepEqual(t.rows, order, `seed ${seed} k ${k} q ${j}`);
        assert.deepEqual(t.scores, order.map((i) => s[i]));
        if (qEnts[j] !== null) {
          let best = -Infinity, bi = -1;
          for (const i of st.entityRows(qEnts[j])) if (s[i] > best) { best = s[i]; bi = i; }
          assert.equal(bh.ownRow[j], bi);
          if (bi >= 0) assert.equal(bh.ownScore[j], best); else assert.ok(Number.isNaN(bh.ownScore[j]));
        }
      });
    }
  }
});

test("links = brute-force links and union-find (float32 threshold)", () => {
  for (const seed of [4, 5]) {
    const r = rng(seed);
    const rows = randomRows(r, 200, 32, { dupFrac: 0.6, maxNnz: 4 });
    const ents = rows.map(() => `e${Math.floor(r() * 12)}`);
    const Q = toCsr(rows);
    for (const thr of [0.3, 0.9, 0.97, 1]) {
      const got = SparseStore.links(Q, thr, ents, { dim: 32 });
      const deg = new Float64Array(rows.length), best = new Float64Array(rows.length).fill(-1);
      const uf = new MinUnionFind(rows.length);
      const tf = Math.fround(thr);
      for (let a = 0; a < rows.length; a++) {
        for (let b = 0; b < rows.length; b++) {
          if (a === b || ents[a] === ents[b]) continue;
          const s = dotSparse(rows[a].cols, rows[a].vals, 0, rows[a].cols.length, rows[b].cols, rows[b].vals, 0, rows[b].cols.length);
          if (s >= tf) { deg[a]++; best[a] = Math.max(best[a], s); uf.union(a, b); }
        }
      }
      assert.deepEqual(Array.from(got.deg), Array.from(deg), `deg ${seed} ${thr}`);
      assert.deepEqual(Array.from(got.best), Array.from(best), `best ${seed} ${thr}`);
      assert.deepEqual(Array.from(got.roots), Array.from(uf.roots()), `roots ${seed} ${thr}`);
    }
  }
});

test("npy round trip and corrupt input rejected", () => {
  for (const [a, d] of [[new Int32Array([1, -2, 3]), "<i4"], [new Float32Array([0.5, -0]), "<f4"], [new Float64Array([]), "<f8"],
    [new BigUint64Array([1n, 2n ** 63n]), "<u8"], [new Uint8Array([0, 255]), "|u1"], [new Int32Array([5, 6]), "<i8"]]) {
    const b = encodeNpy(a, d);
    assert.equal((b[8] | (b[9] << 8)) + 10, Math.ceil(((b[8] | (b[9] << 8)) + 10) / 64) * 64);
    const r = decodeNpy(b);
    assert.equal(r.descr, d);
    assert.deepEqual(Array.from(r.data, (x) => Number(x)), Array.from(a, (x) => Number(x)));
  }
  const good = encodeNpy(new Int32Array([1, 2, 3]));
  assert.throws(() => decodeNpy(good.slice(0, good.length - 1)), /truncated/);
  assert.throws(() => decodeNpy(new Uint8Array([1, 2, 3])), /not a .npy/);
  const bad = good.slice();
  bad.set(new TextEncoder().encode("'shape': (3, 2)"), bad.indexOf(0x27, 30) - 1);
  assert.throws(() => decodeNpy(bad));
});

test("loading rejects corrupt store files", async () => {
  const st = new SparseStore({ dim: 16, segmentRows: 3 });
  const rows = randomRows(rng(9), 7, 16);
  st.add(rows, rows.map((_, i) => ({ session_id: `s${i}`, entity: "e", start: i })));
  const files = await st.toFiles();
  await SparseStore.fromFiles((p) => files[p]);
  const broken = { ...files, "seg0000/col_rows.npy": encodeNpy(new Int32Array([99, 99, 99])) };
  await assert.rejects(SparseStore.fromFiles((p) => broken[p]), /invalid segment|CSC/);
  const missing = { ...files };
  delete missing["rows_alive.npy"];
  await assert.rejects(SparseStore.fromFiles((p) => missing[p] ?? null), /missing/);
  const short = { ...files, "rows_start.npy": encodeNpy(new Float64Array([1])) };
  await assert.rejects(SparseStore.fromFiles((p) => short[p]), /rows/);
});

test("derived session ids round microseconds like CPython", () => {
  assert.equal(derivedSid("1.2.3.4", 1700000000), "1.2.3.4@20231114T221320Z");
  assert.equal(derivedSid("e", 1699999999.9999996), "e@20231114T221320Z");
  assert.equal(derivedSid("e", 1699999999.999999), "e@20231114T221319Z");
});

test("BatchHits survives structured clone", async () => {
  const st = new SparseStore({ dim: 8 });
  st.add([{ 1: 1 }, { 2: 1 }], [{ session_id: "a", entity: "x", start: 0 }, { session_id: "b", entity: "y", start: 1 }]);
  const bh = await st.searchMany(toCsr([{ 1: 1 }]), 2, ["y"], [null]);
  const c = BatchHits.from(structuredClone({ ...bh }));
  assert.deepEqual(c.toLists(), bh.toLists());
  assert.deepEqual(await gunzipBytes(await gzipBytes(new Uint8Array([1, 2, 3]))), new Uint8Array([1, 2, 3]));
});
