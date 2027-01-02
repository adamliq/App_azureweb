// 0.1.9 stage C (design 8, 10.4, 11; review R12, R13, R16-R18): the partial store on its own:
// the file format and its checks, the manifest commit, the key and census signature, the TTL,
// the sweep of orphans, Delete baseline through savedAs, the quota guard's eviction order.
import { test } from "node:test";
import assert from "node:assert/strict";
import { MemoryFs, SubFs } from "../src/vdb/fs.js";
import { Config } from "../src/engine/config.js";
import { withLock, lockFree } from "../src/vdb/locks.js";
import {
  PartialStore, openStore, partialKeyBase, partialKey, censusSig, packBlock, encodeFile, decodeHeader, readBlock, CorruptError,
  cacheNames, sweepCaches, deleteCaches, noteSavedAs, quotaGuard, isSealed, ttlSeconds, PARTIAL_FORMAT, CACHE_IDLE_TTL_H, useGzip, codecReady,
} from "../src/engine/partials.js";

const H = 3600;
const sig = (c) => c.repeat(64);
const entry = (i, o = {}) => ({ key: `c1-${String(i).padStart(40, "0")}`, sigIn: sig("a"), sigInJ: sig("b"), sigOut: sig("c"), sigOutJ: sig("d"), variant: "chain",
  cell: { i, s0: i * 6 * H, s1: (i + 1) * 6 * H }, census: "e".repeat(32), sealed: true, maxAgeS: 10 * 86400, records: 10, sessions: 2, heads: 0, ...o });
const blocks = (n = 6) => Array.from({ length: n }, (_, i) => packBlock({ i, list: [1, 2, 3], m: new Map([["k", i]]) }));

test("without the gzip codec (the unbundled sources) the blocks are raw (flags 0) and read back the same", async () => {
  await codecReady;
  assert.equal(await useGzip(false), false);
  try {
    const f = encodeFile("wpp", { key: "c1-x", sig: sig("a") }, blocks(2));
    const h = decodeHeader("wpp", f.bytes);
    assert.equal(h.flags, 0);
    assert.equal(readBlock(h, (o, l) => f.bytes.subarray(o, o + l), 1).m.get("k"), 1);
  } finally { assert.equal(await useGzip(true), true); }
  const g = encodeFile("wpp", { key: "c1-x", sig: sig("a") }, blocks(2));
  assert.equal(decodeHeader("wpp", g.bytes).flags, 1);
});

test("the file format: header, per-block sha256, gzip blocks; a flipped byte, a short file and a wrong magic are refused", () => {
  const f = encodeFile("wpp", { key: "c1-x", sig: sig("a") }, blocks(3));
  const h = decodeHeader("wpp", f.bytes);
  assert.equal(h.header.blocks.length, 3);
  assert.equal(new DataView(f.bytes.buffer).getUint32(4, true), PARTIAL_FORMAT);
  const at = (o, l) => f.bytes.subarray(o, o + l);
  assert.deepEqual(readBlock(h, at, 2).list, [1, 2, 3]);
  assert.equal(readBlock(h, at, 1).m.get("k"), 1);
  const bad = f.bytes.slice();
  bad[h.bodyAt + h.header.blocks[1][0] + 3] ^= 1;
  const hb = decodeHeader("wpp", bad);
  assert.throws(() => readBlock(hb, (o, l) => bad.subarray(o, o + l), 1), CorruptError);
  assert.deepEqual(readBlock(hb, (o, l) => bad.subarray(o, o + l), 0).list, [1, 2, 3]);
  assert.throws(() => decodeHeader("wpk", f.bytes), CorruptError);
  assert.throws(() => decodeHeader("wpp", f.bytes.subarray(0, 10)), CorruptError);
});

test("the key: config, version and pad change it; the cell's own bounds, never the window; the census signature of the pad-widened cell", () => {
  const cfg = new Config();
  const b = partialKeyBase(cfg, { J: 900, pad: 3600, src: { macros: "m1" } });
  const k = partialKey(b, { s0: 0, s1: 6 * H });
  assert.match(k, /^c1-[0-9a-f]{40}$/);
  assert.equal(partialKey(partialKeyBase(cfg, { J: 900, pad: 3600, src: { macros: "m1" } }), { s0: 0, s1: 6 * H }), k);
  assert.notEqual(partialKey(partialKeyBase(cfg, { J: 900, pad: 1800, src: { macros: "m1" } }), { s0: 0, s1: 6 * H }), k);
  assert.notEqual(partialKey(partialKeyBase(cfg, { J: 900, pad: 3600, src: { macros: "m2" } }), { s0: 0, s1: 6 * H }), k);
  const c2 = Config.fromDict({ ...cfg.toDict(), outlier_threshold: cfg.outlier_threshold + 1 });
  assert.notEqual(partialKey(partialKeyBase(c2, { J: 900, pad: 3600, src: { macros: "m1" } }), { s0: 0, s1: 6 * H }), k);
  assert.notEqual(partialKey(b, { s0: 0, s1: 6 * H, pieces: [[0, H]] }), k);
  const census = Array.from({ length: 24 }, (_, h) => [h * H, 100 + h]);
  const cell = { s0: 6 * H, s1: 12 * H };
  const s = censusSig(cell, { census, pad: 3600 });
  // an hour inside the pad changes it; an hour outside does not
  assert.notEqual(censusSig(cell, { census: census.map(([t, n]) => [t, t === 5 * H ? n + 1 : n]), pad: 3600 }), s);
  assert.equal(censusSig(cell, { census: census.map(([t, n]) => [t, t === 2 * H ? n + 1 : n]), pad: 3600 }), s);
  assert.notEqual(censusSig(cell, { census, xcensus: [[7 * H, 3]], pad: 3600 }), s);
  assert.ok(isSealed(cell, 12 * H + 3600 + 7200, 3600) || !isSealed(cell, 12 * H, 3600));
  assert.equal(isSealed(cell, 12 * H, 3600), false);
  assert.equal(ttlSeconds(null), CACHE_IDLE_TTL_H * 3600);
  assert.equal(ttlSeconds(999), CACHE_IDLE_TTL_H * 3600);
  assert.equal(ttlSeconds(0), 0);
});

test("the store: put, verified reads, the manifest commit (a tmp left by a crash is read), TTL on read, the sweep of orphans", async () => {
  const root = new MemoryFs();
  const ufs = new SubFs(root, "u");
  let now = 1_000_000_000_000;
  const st = await openStore(ufs, "b", { now: () => now, jobId: "j1" });
  const carry = new Uint8Array([1, 2, 3, 4, 5]);
  const n0 = await st.putCell(entry(0), blocks(), carry);
  const n1 = await st.putCell(entry(1, { sealed: false }), blocks(), carry);
  assert.deepEqual([...(await st.readCarry(n0))], [1, 2, 3, 4, 5]);
  assert.equal((await st.readBlocks(n0, [0, 2]))[1].i, 2);
  // the own job sees its unsealed cell; another job does not
  assert.equal(st.candidates(entry(1).key, entry(1).census).length, 1);
  const other = await openStore(ufs, "b", { now: () => now, jobId: "j2" });
  assert.equal(other.candidates(entry(1).key, entry(1).census).length, 0);
  assert.equal(other.candidates(entry(0).key, entry(0).census).length, 1);
  assert.equal(other.candidates(entry(0).key, "f".repeat(32)).length, 0);
  // a crash between the manifest's tmp write and its rename: the tmp is read
  await ufs.rename("blcache/b/manifest.json", "blcache/b/manifest.json.tmp");
  const again = await openStore(ufs, "b", { now: () => now });
  assert.equal(Object.keys(again.manifest.entries).length, 2);
  await ufs.rename("blcache/b/manifest.json.tmp", "blcache/b/manifest.json");
  // a corrupt carry is a miss and its entry goes
  const p = `blcache/b/k/${n1}.wpk`;
  const b = await ufs.read(p);
  b[b.length - 1] ^= 0xff;
  await ufs.write(p, b);
  const s2 = await openStore(ufs, "b", { now: () => now });
  assert.equal(await s2.readCarry(n1), null);
  assert.equal(s2.corrupt, 1);
  assert.equal(s2.manifest.entries[n1], undefined);
  // an orphan (a write that never reached the manifest) is swept; a listed file is not
  await ufs.write("blcache/b/c/c1-orphan.0000000000000000.wpp", new Uint8Array(100));
  await ufs.write("blcache/b/c/c1-orphan.0000000000000000.wpp.tmp", new Uint8Array(100));
  const s3 = await openStore(ufs, "b", { now: () => now });
  assert.equal(await s3.sweep(), 200);
  assert.ok(await ufs.read(`blcache/b/c/${n0}.wpp`));
  // the idle TTL: used 49 h ago is expired on read (R16), and the sweep removes the cache
  now += 49 * H * 1000;
  const s4 = await openStore(ufs, "b", { now: () => now });
  assert.equal(s4.alive().length, 0);
  assert.equal(s4.candidates(entry(0).key, entry(0).census).length, 0);
  const sw = await sweepCaches(ufs, { now: () => now });
  assert.deepEqual(sw.removed, ["b"]);
  assert.deepEqual(await root.list(""), []);
});

test("TTL 0: an entry serves only its own job, for at most RESUME_MAX_S; the maximum age from built is not stretched by use", async () => {
  const ufs = new SubFs(new MemoryFs(), "u");
  let now = 2_000_000_000_000;
  const st = await openStore(ufs, "b", { now: () => now, jobId: "j1", ttlH: 0 });
  const n = await st.putCell(entry(0, { maxAgeS: 3 * 86400 }), blocks(), new Uint8Array(4));
  assert.equal(st.candidates(entry(0).key, entry(0).census).length, 1);
  assert.equal((await openStore(ufs, "b", { now: () => now, jobId: "j2", ttlH: 0 })).candidates(entry(0).key, entry(0).census).length, 0);
  now += 25 * H * 1000;
  assert.equal((await openStore(ufs, "b", { now: () => now, jobId: "j1", ttlH: 0 })).alive().length, 0);
  // 48 h TTL, used every day: still gone 3 days after it was built
  const s2 = await openStore(ufs, "c", { now: () => now, ttlH: 48 });
  const m = await s2.putCell(entry(0, { maxAgeS: 3 * 86400 }), blocks(), new Uint8Array(4));
  for (let d = 0; d < 3; d++) { now += 86400 * 1000; s2.touch([m]); }
  now += 1000;
  assert.equal(s2.alive().length, 0);
  void n;
});

test("Delete baseline removes the caches of that name and those saved as it (R17); a busy lock is skipped by the sweep (R18)", async () => {
  const ufs = new SubFs(new MemoryFs(), "u");
  for (const name of ["a", "b", "c"]) {
    const st = await openStore(ufs, name);
    await st.putCell(entry(0), blocks(), new Uint8Array(4));
  }
  assert.deepEqual(await cacheNames(ufs), ["a", "b", "c"]);
  assert.equal(await noteSavedAs(ufs, "b", "weekly"), true);
  assert.equal(await noteSavedAs(ufs, "b", "weekly"), false);
  assert.deepEqual(await deleteCaches(ufs, "weekly"), ["b"]);
  assert.deepEqual(await deleteCaches(ufs, "a"), ["a"]);
  assert.deepEqual(await cacheNames(ufs), ["c"]);
  if (globalThis.navigator?.locks) {
    let now = Date.now() + 100 * H * 1000;
    await withLock("wp-test-u:c", "exclusive", async () => {
      assert.equal(await lockFree("wp-test-u:c"), false);
      const sw = await sweepCaches(ufs, { now: () => now, udir: "wp-test-u" });
      assert.deepEqual(sw.removed, []);
    });
    void now;
  }
});

test("the quota guard: expired entries, then other baselines' caches (least recently updated first), then this cache's unused entries", async () => {
  const root = new MemoryFs({ quota: 200 * 2 ** 20 });
  const ufs = new SubFs(root, "u");
  let now = 3_000_000_000_000;
  const big = () => [packBlock(crypto.getRandomValues(new Uint8Array(60000)))];
  const fill = async (name, n, t) => {
    now = t;
    const st = await openStore(ufs, name, { now: () => now });
    for (let i = 0; i < n; i++) await st.putCell(entry(i), big(), new Uint8Array(4));
    return st;
  };
  await fill("old", 4, now);
  await fill("newer", 4, now + 1000);
  const self = await openStore(ufs, "self", { now: () => now });
  const guard = quotaGuard(ufs, { now: () => now, self: "self" });
  // usage + bytes + 64 MiB reserve within 0.8 of the quota: 160 - 64 = 96 MiB free for data
  assert.equal(await guard(1000, self), true);
  assert.deepEqual(await cacheNames(ufs), ["newer", "old"]);
  const usage = (await root.estimate()).usage;
  const want = 0.8 * 200 * 2 ** 20 - 64 * 2 ** 20 - usage + 100;
  assert.equal(await guard(want, self), true);
  assert.deepEqual(await cacheNames(ufs), ["newer"], "the least recently updated cache went first");
  assert.equal(await guard(10 * 2 ** 30, self), false);
});
