// Regression tests for runtime faults found in review: store identity in the shard and GPU
// keys, benchmark runtimes sharing the pool, worker crashes, transferred buffers on retry, a
// cached GPU decision that cannot start, cancel and serialisation of engine calls, and the
// CURRENT switch of a saved baseline.
import test from "node:test";
import assert from "node:assert/strict";
import { Pool } from "../src/compute/pool.js";
import { Runtime } from "../src/compute/ladder.js";
import { ShardRuntime, loadedShards } from "../src/compute/shards.js";
import { capsDigest } from "../src/compute/caps.js";
import { SparseStore } from "../src/vdb/store.js";
import { GpuRuntime } from "../src/gpu/scorer.js";
import { MemoryFs, OpfsFs } from "../src/vdb/fs.js";
import { saveVersion, currentVersion, listBaselines, openCurrent } from "../src/vdb/statefs.js";
import { EngineHost, registerMethods, serveEngine } from "../src/worker/host.js";
import { EngineClient } from "../src/app/engine-client.js";
import { syntheticStore, syntheticCsr, hitsEqual } from "../src/compute/bench.js";
import "../src/compute/tasks.js";
import { nodeSpawner } from "./_util.mjs";

const CAPS = { cores: 4, memGB: 8, wasmSimd: true, gpu: null, ua: { brand: "other", major: 0 } };

/** Two 8-row stores with the same shape and different vectors. */
function twin(seed) {
  const s = new SparseStore({ dim: 64, segmentRows: 4, blockCells: 1000 });
  const indptr = [0], indices = [], data = [], metas = [];
  for (let i = 0; i < 8; i++) {
    indices.push((i * 7 + seed) % 64); data.push(1); indptr.push(indices.length);
    metas.push({ entity: `e${i}`, start: 1000 + i, id: `x${seed}-${i}`, session_id: `x${seed}-${i}` });
  }
  s.addCsr(Int32Array.from(indptr), Int32Array.from(indices), Float32Array.from(data), metas);
  return s;
}

const Q1 = { indptr: Int32Array.from([0, 1]), indices: Int32Array.from([3]), data: Float32Array.from([1]) };

test("F1: stores of the same shape (two segments: several WASM shard loads per worker) have different keys; a shard runtime reused across stores scores the new one", async () => {
  const A = twin(0), B = twin(3);
  assert.notEqual(A.uindex().key, B.uindex().key);
  for (const P of [0, 2]) {
    const pool = await new Pool({ size: P, spawn: P ? nodeSpawner() : null }).start();
    try {
      for (const kernel of ["js", "wasm"]) {
        const rt = new ShardRuntime(pool, { kernel });
        const a = await A.searchMany(Q1, 2, [null], [-1], { runtime: rt });
        assert.equal(hitsEqual(a, await A.searchMany(Q1, 2, [null], [-1])), null);
        const b = await B.searchMany(Q1, 2, [null], [-1], { runtime: rt });
        assert.equal(hitsEqual(b, await B.searchMany(Q1, 2, [null], [-1])), null, `P ${P} ${kernel}`);
        await rt.drop();
      }
    } finally { pool.terminate(); }
  }
});

test("F1: the GPU runtime re-uploads for a different store of the same shape", async () => {
  const uploads = [];
  const fake = { upload: (segs) => { uploads.push(segs); return { id: uploads.length }; }, release() {} };
  const g = new GpuRuntime(fake);
  const A = twin(0), B = twin(3);
  await g.ensure(A);
  await g.ensure(A);
  assert.equal(uploads.length, 1);
  const ctx = await g.ensure(B);
  assert.equal(uploads.length, 2);
  assert.equal(uploads[1][0].seg, ctx.segs[0].seg, "B's own segments were uploaded");
});

test("F2: re-running the benchmark leaves the active shard rung loaded and correct", async () => {
  const rt = await Runtime.create({ caps: CAPS, spawn: nodeSpawner(), P: 2, forced: "js", env: {}, benchRows: 3000 });
  try {
    const st = syntheticStore(4000, { nnz: 20, dim: 256, seed: 3 });
    const Q = syntheticCsr(50, { nnz: 20, dim: 256, seed: 4 });
    const ents = Array(50).fill(null), own = Array(50).fill(null);
    const ref = await st.searchMany(Q, 5, ents, own);
    assert.equal(hitsEqual(await rt.searchMany(st, Q, 5, ents, own), ref), null);
    await rt.bench({ force: true });
    assert.equal(rt.rung, "js");
    assert.equal(hitsEqual(await rt.searchMany(st, Q, 5, ents, own), ref), null);
  } finally { rt.terminate(); }
});

test("F2: two shard runtimes on one pool use distinct shard ids and drop only their own", async () => {
  const pool = new Pool({ size: 0 });
  const A = twin(0), B = twin(3);
  const before = loadedShards();
  const mine = () => loadedShards().filter((s) => !before.includes(s));
  const ra = new ShardRuntime(pool, { kernel: "wasm" }), rb = new ShardRuntime(pool, { kernel: "wasm" });
  await ra.ensure(A); await rb.ensure(B);
  assert.equal(mine().length, ra.sids.length + rb.sids.length);
  await rb.drop();
  assert.deepEqual(mine(), [...ra.sids].sort());
  // ra's WASM shards were re-placed in a fresh instance and still score right
  const a = await A.searchMany(Q1, 2, [null], [-1], { runtime: ra });
  assert.equal(hitsEqual(a, await A.searchMany(Q1, 2, [null], [-1])), null);
  await ra.drop();
  assert.deepEqual(mine(), []);
});

test("F3: a crashed pool worker's shards are reloaded and the search stays exact", async () => {
  const rt = await Runtime.create({ caps: CAPS, spawn: nodeSpawner(), P: 2, forced: "js", env: {} });
  try {
    const st = syntheticStore(4000, { nnz: 20, dim: 256, seed: 3 });
    const Q = syntheticCsr(50, { nnz: 20, dim: 256, seed: 4 });
    const ents = Array(50).fill(null), own = Array(50).fill(null);
    const ref = await st.searchMany(Q, 5, ents, own);
    assert.equal(hitsEqual(await rt.searchMany(st, Q, 5, ents, own), ref), null);
    // between calls
    rt.pool._crash(rt.pool.slots[1], new Error("simulated OOM"));
    await rt.pool.slots[1].ready;
    assert.equal(hitsEqual(await rt.searchMany(st, Q, 5, ents, own), ref), null);
    // during a call, on worker 0 (pinned to 0 must not be retried on the empty fresh worker)
    const p = rt.searchMany(st, Q, 5, ents, own);
    await new Promise((r) => setImmediate(r));
    rt.pool._crash(rt.pool.slots[0], new Error("simulated crash"));
    assert.equal(hitsEqual(await p, ref), null);
  } finally { rt.terminate(); }
});

test("F3: a task pinned to worker 0 is not retried on the fresh worker", async () => {
  const pool = await new Pool({ size: 2, spawn: nodeSpawner() }).start();
  try {
    const p = pool.run({ fn: "rt.ping", input: { payload: 1 } }, { worker: 0 });
    pool._crash(pool.slots[0], new Error("simulated"));
    await assert.rejects(p, (e) => e.name === "WorkerCrash");
    assert.equal(pool.epoch, 1);
  } finally { pool.terminate(); }
});

test("F4: a crashed task whose buffers were transferred fails instead of hanging", async () => {
  const pool = await new Pool({ size: 2, spawn: nodeSpawner() }).start();
  const unhandled = [];
  const on = (e) => unhandled.push(e);
  process.on("unhandledRejection", on);
  try {
    const buf = new Float64Array(1 << 16).buffer;
    const p = pool.run({ fn: "rt.ping", input: { payload: { b: buf } } }, { transfer: [buf] });
    await new Promise((r) => setImmediate(r));
    assert.equal(buf.byteLength, 0, "transferred");
    pool._crash([...pool.pending.values()][0].slot, new Error("simulated"));
    const r = await Promise.race([p.then(() => "resolved", (e) => e.name), new Promise((res) => setTimeout(() => res("pending"), 3000))]);
    assert.equal(r, "WorkerCrash");
    // a postMessage that throws (a detached buffer) rejects the task too
    const q = pool.run({ fn: "rt.ping", input: { payload: { b: buf } } }, { transfer: [buf] });
    await assert.rejects(q);
    await new Promise((res) => setTimeout(res, 50));
    assert.deepEqual(unhandled, []);
  } finally { process.off("unhandledRejection", on); pool.terminate(); }
});

test("F6: a cached 'gpu' decision whose device cannot start falls back instead of failing init", async () => {
  const caps = { ...CAPS, gpu: { vendor: "v", architecture: "a", device: "d", isFallback: false }, ua: { brand: "edge", major: 140 } };
  const fs = new MemoryFs();
  await fs.write("caps.json", new TextEncoder().encode(JSON.stringify({ digest: capsDigest(caps, "dev") + "|P1", decision: { rung: "gpu", P: 1 } })));
  const rt = await Runtime.create({ caps, spawn: nodeSpawner(), P: 1, forced: "auto", cacheFs: fs, build: "dev", env: {} });
  try {
    assert.equal(rt.rung, "wasm");
    assert.ok(rt.disabled.gpu);
    assert.match(rt.decision.fellBack, /^gpu: /);
  } finally { rt.terminate(); }
  const forced = await Runtime.create({ caps, spawn: nodeSpawner(), P: 1, forced: "gpu", env: {} });
  try { assert.equal(forced.rung, "wasm"); } finally { forced.terminate(); }
});

/** A fake worker scope for serveEngine; send(msg) → the reply for msg.id. */
function fakeScope() {
  const waiters = new Map(), got = new Map();
  const scope = {
    postMessage(m) {
      if (m?.id === undefined) return;
      if (waiters.has(m.id)) { waiters.get(m.id)(m); waiters.delete(m.id); } else got.set(m.id, m);
    },
  };
  const reply = (id) => (got.has(id) ? Promise.resolve(got.get(id)) : new Promise((r) => waiters.set(id, r)));
  return { scope, send: (m) => scope.onmessage({ data: m }), reply };
}

test("F5: cancel aborts the engine call by id, and builds and analyses run one at a time", async () => {
  const log = [];
  let running = 0, maxRunning = 0;
  registerMethods({
    buildBaseline: async (a, host, { signal } = {}) => {
      running++; maxRunning = Math.max(maxRunning, running); log.push(`start ${a.n}`);
      try {
        for (let i = 0; i < 50; i++) {
          if (signal?.aborted) throw Object.assign(new Error("cancelled"), { name: "AbortError" });
          await new Promise((r) => setTimeout(r, 5));
        }
        log.push(`end ${a.n}`);
        return { n: a.n };
      } finally { running--; }
    },
  });
  const { scope, send, reply } = fakeScope();
  serveEngine(scope);
  send({ id: 1, method: "buildBaseline", args: { n: 1 } });
  send({ id: 2, method: "buildBaseline", args: { n: 2 } });
  await new Promise((r) => setTimeout(r, 20));
  send({ id: 3, method: "cancel", args: { callId: 1 } });
  const r1 = await reply(1), r2 = await reply(2), r3 = await reply(3);
  assert.equal(r1.ok, false);
  assert.equal(r1.error.name, "AbortError");
  assert.equal(r3.result.cancelled, 1);
  assert.deepEqual(r2.result, { n: 2 });
  assert.equal(maxRunning, 1, "the second build waited for the cancelled one");
  assert.deepEqual(log, ["start 1", "start 2", "end 2"]);

  // in-process host: the signal passed in is honoured, and a call cancelled while queued never runs
  const host = new EngineHost();
  const c1 = new AbortController(), c2 = new AbortController();
  const p1 = host.call("buildBaseline", { n: 3 }, { signal: c1.signal });
  const p2 = host.call("buildBaseline", { n: 4 }, { signal: c2.signal });
  c2.abort(); c1.abort();
  await assert.rejects(p1, { name: "AbortError" });
  await assert.rejects(p2, { name: "AbortError" });
  assert.ok(!log.includes("start 4"));
});

test("F5: the page client settles an aborted call at once and cancels it in the engine by id", async () => {
  const posted = [];
  const c = new EngineClient("/x/");
  c.mode = "worker";
  c.worker = { postMessage: (m) => posted.push(m) };
  const ctl = new AbortController();
  const p = c.call("buildBaseline", {}, { signal: ctl.signal });
  const id = posted[0].id;
  ctl.abort();
  await assert.rejects(p, { name: "AbortError" });
  assert.deepEqual(posted[1].args, { callId: id });
  assert.equal(posted[1].method, "cancel");
  c._onMessage({ id, ok: true, result: {} });     // a late reply is ignored
  await assert.rejects(c.call("detect", {}, { signal: ctl.signal }), { name: "AbortError" });
});

test("F7: OPFS rename moves onto CURRENT without removing it first", async () => {
  const ops = [];
  const dir = { removeEntry: async (n) => { ops.push(`remove ${n}`); } };
  const fh = { move: async (d, n) => { ops.push(`move ${n}`); } };
  const fs = Object.create(OpfsFs.prototype);
  fs._file = async () => fh;
  fs._parent = async () => [dir, "CURRENT"];
  await fs.rename("b/CURRENT.tmp", "b/CURRENT");
  assert.deepEqual(ops, ["move CURRENT"]);
  // an engine that refuses to overwrite gets remove-then-move
  ops.length = 0;
  let first = true;
  fh.move = async (d, n) => {
    if (first) { first = false; throw Object.assign(new Error("exists"), { name: "InvalidModificationError" }); }
    ops.push(`move ${n}`);
  };
  await fs.rename("b/CURRENT.tmp", "b/CURRENT");
  assert.deepEqual(ops, ["remove CURRENT", "move CURRENT"]);
});

test("F7: a save interrupted between removing CURRENT and moving CURRENT.tmp keeps a current version", async () => {
  const fs = new MemoryFs();
  const files = { "state.json": new TextEncoder().encode("{}") };
  await saveVersion(fs, "baselines/b", files);
  await saveVersion(fs, "baselines/b", files);
  // the window of a remove-then-move rename
  await fs.write("baselines/b/CURRENT.tmp", new TextEncoder().encode("v0002\n"));
  await fs.remove("baselines/b/CURRENT");
  assert.equal(await currentVersion(fs, "baselines/b"), "v0002");
  assert.deepEqual(await listBaselines(fs), ["b"]);
  assert.equal((await openCurrent(fs, "baselines/b")).version, 2);
  assert.equal(await saveVersion(fs, "baselines/b", files), 3);
  assert.equal(await currentVersion(fs, "baselines/b"), "v0003");
  // a CURRENT.tmp naming a version that is not there is not current
  await fs.write("baselines/c/CURRENT.tmp", new TextEncoder().encode("v0009\n"));
  assert.equal(await currentVersion(fs, "baselines/c"), null);
  assert.deepEqual(await listBaselines(fs), ["b"]);
});

test("F7: importState takes the baseline's exclusive lock", async () => {
  const names = [];
  const had = Object.getOwnPropertyDescriptor(globalThis, "navigator");
  Object.defineProperty(globalThis, "navigator", { configurable: true, value: { locks: { request: (n, o, fn) => { names.push([n, o.mode]); return fn(); } } } });
  try {
    const host = new EngineHost();
    host.rt = {}; host.ufs = new MemoryFs(); host.udir = "users/u1";
    await assert.rejects(host.call("importState", { baseline: "b1", data: new Uint8Array(10).buffer }));
    // the archive is invalid, so nothing was saved and no lock was needed; a valid one locks:
    const { tarPack } = await import("../src/vdb/tar.js");
    const te = new TextEncoder();
    const tar = tarPack([{ path: "b1/CURRENT", bytes: te.encode("v0001\n") },
      { path: "b1/v0001/state.json", bytes: te.encode(JSON.stringify({ format: 2 })) }]);
    const r = await host.call("importState", { baseline: "b1", data: tar.buffer });
    assert.equal(r.version, 1);
    assert.deepEqual(names, [["webprint:users/u1:b1", "exclusive"]]);
  } finally {
    if (had) Object.defineProperty(globalThis, "navigator", had); else delete globalThis.navigator;
  }
});
