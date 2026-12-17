// Builder C: the runtime (compute/, wasm/, executor, jobs) in Node.
import test from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { encodeFrame, decodeFrame, pyCmp, cpCompare } from "../src/compute/codec.js";
import { runBytes, readRun, bytesReader, mergeRuns, Spiller } from "../src/compute/spill.js";
import { Pool } from "../src/compute/pool.js";
import { Runtime } from "../src/compute/ladder.js";
import { ShardRuntime } from "../src/compute/shards.js";
import { Jobs } from "../src/compute/jobs.js";
import { gate } from "../src/compute/sched.js";
import { scoreInverted, scoreRows } from "../src/compute/kernels.js";
import { WasmScorer, kernelBytes } from "../src/wasm/loader.js";
import { MemoryFs } from "../src/vdb/fs.js";
import { Segment } from "../src/vdb/segment.js";
import { toCsr } from "../src/vdb/store.js";
import { syntheticStore, syntheticCsr, hitsEqual, chooseRung } from "../src/compute/bench.js";
import { selftest, runToyPlan, corpus } from "../src/compute/selftest.js";
import "../src/compute/tasks.js";
import { rng, randomRows, nodeSpawner, UI } from "./_util.mjs";

const CAPS = { cores: 4, memGB: 8, wasmSimd: true, gpu: null, ua: { brand: "other", major: 0 } };

test("codec round trip: nesting, lone surrogates, -0, NaN, typed arrays, wide strings", () => {
  const tuples = [
    ["a", 1, -0, NaN, Infinity, null, true, false, [1, ["x", []]], "\ud800", "\udfff\ud83d\ude00", "\u00e9", ""],
    [new Float32Array([0.1, -2]), new Int32Array([-5, 7]), 2 ** 53, -1e-310, "\u4e2d"],
    [],
  ];
  const back = decodeFrame(encodeFrame(tuples));
  assert.equal(back.length, 3);
  assert.ok(Object.is(back[0][2], -0));
  assert.ok(Number.isNaN(back[0][3]));
  assert.deepEqual(back[0].slice(9), tuples[0].slice(9));
  assert.deepEqual(Array.from(back[1][0]), Array.from(new Float32Array([0.1, -2])));
  assert.ok(back[1][0] instanceof Float32Array && back[1][1] instanceof Int32Array);
  assert.deepEqual(back[1].slice(2), tuples[1].slice(2));
  assert.deepEqual(decodeFrame(encodeFrame([["only latin \u00ff"]])), [["only latin \u00ff"]]);
});

test("pyCmp orders like Python (code points, tuples, numbers)", () => {
  const xs = ["b", "a", "\ud83d\ude00", "\uffff", "\ud800", "aa", "", "Z", "\u00e9", "\ud83d\ude00a", "\ue000"];
  const py = JSON.parse(execFileSync("python3", ["-c",
    "import json,sys; xs=json.loads(sys.stdin.read()); print(json.dumps(sorted(xs, key=lambda s: s.encode('utf-16-be','surrogatepass').decode('utf-16-be','surrogatepass'))))"],
  { input: JSON.stringify(xs) }).toString());
  assert.deepEqual([...xs].sort(cpCompare), py);
  const ts = [[1, "b"], [1, "a", 0], [0.5, "z"], [1, "a"], [-1, "\uffff"], [1, "a", -1]];
  assert.deepEqual([...ts].sort(pyCmp), [[-1, "\uffff"], [0.5, "z"], [1, "a"], [1, "a", -1], [1, "a", 0], [1, "b"]]);
});

test("spill runs and k-way merge equal a sort, for any limit and fan-in", async () => {
  const r = rng(1);
  const recs = Array.from({ length: 5000 }, (_, i) => [`k${Math.floor(r() * 300)}`, Math.floor(r() * 50), i]);
  const want = [...recs].sort(pyCmp);
  for (const limit of [7, 100, 100000]) {
    for (const fs of [null, new MemoryFs()]) {
      const sp = new Spiller({ fs, root: "s", task: "t00000", limit });
      for (const x of recs) sp.add("A", x[1] % 3, x);
      const runs = await sp.close();
      const all = [];
      for (const k of Object.keys(runs)) all.push(...runs[k]);
      for (const fanin of [2, 64]) {
        const got = [...await mergeRuns(all, { fs, fanin, tmpDir: `m${limit}-${fanin}` })];
        assert.deepEqual(got, want, `limit ${limit} fanin ${fanin}`);
      }
    }
  }
  assert.deepEqual([...readRun(bytesReader(runBytes(want.slice(0, 600))))], want.slice(0, 600));
});

test("JS kernels = WASM kernels, bit for bit (inverted and row-wise)", async () => {
  assert.ok(WebAssembly.validate(kernelBytes()));
  const r = rng(2);
  for (const dim of [16, 2048]) {
    const rows = randomRows(r, 700, dim, { maxNnz: 40 });
    const C = toCsr(rows);
    const seg = Segment.build(C.indptr, C.indices, C.data, dim);
    const w = await WasmScorer.create();
    const h = w.place(seg);
    const Q = toCsr(randomRows(r, 41, dim, { maxNnz: 60, dupFrac: 0 }));
    for (let j = 0; j < 40; j++) {
      const a = scoreInverted(seg.colPtr, seg.colRows, seg.colData, Q.indices, Q.data, Q.indptr[j], Q.indptr[j + 1], new Float64Array(seg.nUnique), new Float32Array(seg.nUnique));
      const Qd = new Float64Array(dim);
      for (let p = Q.indptr[j]; p < Q.indptr[j + 1]; p++) Qd[Q.indices[p]] = Q.data[p];
      const b = Float32Array.from(scoreRows(seg.indptr, seg.indices, seg.data, Qd, 0, seg.nUnique, new Float64Array(seg.nUnique)));
      const c = w.scoreInverted(h, Q.indices, Q.data, Q.indptr[j], Q.indptr[j + 1], new Float32Array(seg.nUnique));
      const d = new Float32Array(seg.nUnique), e = new Float32Array(seg.nUnique);
      w.scoreRows2(h, { cols: Q.indices, vals: Q.data, lo: Q.indptr[j], hi: Q.indptr[j + 1] }, { cols: Q.indices, vals: Q.data, lo: Q.indptr[j + 1], hi: Q.indptr[j + 2] }, d, e);
      for (const x of [b, c, d]) assert.ok(Buffer.from(x.buffer).equals(Buffer.from(a.buffer)), `dim ${dim} query ${j}`);
    }
  }
});

test("sharded search on 1, 3 and 8 workers (JS and WASM kernels) = the in-process store", async () => {
  const st = syntheticStore(4000, { nnz: 20, dim: 256, seed: 3, dup: 0.4 });
  st.remove(Array.from({ length: 200 }, (_, i) => `b${i * 7}`));
  const Q = syntheticCsr(150, { nnz: 20, dim: 256, seed: 4 });
  const ents = Array.from({ length: 150 }, (_, i) => `e${i % 50}`);
  const own = Array.from({ length: 150 }, (_, i) => (i % 2 ? i * 13 : null));
  const ref = await st.searchMany(Q, 5, ents, own);
  for (const P of [0, 1, 3, 8]) {
    const pool = await new Pool({ size: P, spawn: P ? nodeSpawner() : null }).start();
    try {
      for (const kernel of ["js", "wasm", "wasm-rows"]) {
        const rt = new ShardRuntime(pool, { kernel, block: 64 });
        const got = await st.searchMany(Q, 5, ents, own, { runtime: rt });
        assert.equal(hitsEqual(got, ref), null, `P ${P} kernel ${kernel}`);
        await rt.drop();
      }
    } finally { pool.terminate(); }
  }
});

test("executor: plan results independent of P (1, 3, 8), the spill limit and inline vs stored runs", async () => {
  const outs = [];
  for (const P of [0, 1, 3, 8]) {
    const rt = await Runtime.create({ caps: CAPS, spawn: P ? nodeSpawner() : null, P, forced: P ? "js" : "single", env: {} });
    try {
      for (const spillLimit of [50, 5000, 1e7]) {
        outs.push(JSON.stringify(await runToyPlan(rt, { spillLimit, inline: true })));
      }
    } finally { rt.terminate(); }
  }
  // stored runs (an Fs in-process)
  const fs = new MemoryFs();
  const rt = await Runtime.create({ caps: CAPS, P: 0, forced: "single", env: { fs } });
  outs.push(JSON.stringify(await runToyPlan(rt, { spillLimit: 77 })));
  assert.ok((await fs.list("selftest/spill/MAP")).length > 0, "runs were written to the fs");
  assert.equal(new Set(outs).size, 1);
  // and they are right
  const want = new Map();
  corpus().forEach((t) => t.split(/\s+/).filter(Boolean).forEach((w) => want.set(w, (want.get(w) || 0) + 1)));
  const got = JSON.parse(outs[0]);
  assert.equal(got.counts.length, want.size);
  for (const [w, n] of got.counts) assert.equal(n, want.get(w), w);
});

test("a crashed pool worker's task is retried on a fresh worker", async () => {
  const pool = await new Pool({ size: 2, spawn: nodeSpawner() }).start();
  try {
    await assert.rejects(pool.run({ fn: "rt.fail", input: { payload: { message: "boom" } } }), /boom/);
    const r = await pool.run({ fn: "rt.ping", input: { payload: 5 } });
    assert.equal(r.result.pong, 5);
    // simulate a crash: kill the worker running a slow task
    const slot = pool.slots[0];
    const p = pool.run({ fn: "rt.ping", input: { payload: 9 } }, {});
    pool._crash(slot, new Error("simulated"));
    assert.equal((await p).result.pong, 9);
  } finally { pool.terminate(); }
});

test("selftest digest is identical on every CPU rung and P", async () => {
  const digests = new Map();
  for (const [forced, P] of [["single", 0], ["js", 2], ["wasm", 3], ["js", 8]]) {
    const rt = await Runtime.create({ caps: CAPS, spawn: P ? nodeSpawner() : null, P, forced, env: {} });
    try {
      const r = await selftest(rt, new MemoryFs(), { rows: 3000, queries: 120 });
      assert.equal(rt.rung, forced);
      digests.set(`${forced}/${P}`, r.digest);
    } finally { rt.terminate(); }
  }
  assert.equal(new Set(digests.values()).size, 1, JSON.stringify([...digests]));
});

test("benchmark: every rung correct, choice prefers a GPU only when 15% faster", async () => {
  const rt = await Runtime.create({ caps: CAPS, spawn: nodeSpawner(), P: 2, forced: "auto", env: {}, benchRows: 3000 });
  try {
    const d = rt.decision;
    assert.ok(["wasm", "js", "single"].includes(d.rung), d.rung);
    for (const t of d.timings) assert.ok(t.ok, `${t.name}: ${t.error}`);
  } finally { rt.terminate(); }
  assert.equal(chooseRung([{ name: "gpu", ok: true, ms: 9 }, { name: "js", ok: true, ms: 10 }]), "js");
  assert.equal(chooseRung([{ name: "gpu", ok: true, ms: 8 }, { name: "js", ok: true, ms: 10 }]), "gpu");
  assert.equal(chooseRung([{ name: "gpu", ok: false, ms: 1 }, { name: "wasm", ok: true, ms: 3 }, { name: "js", ok: true, ms: 2 }]), "js");
});

test("jobs resume after a kill between every pair of steps, with the same result", async () => {
  const impl = (log) => ({ step: async (ctx) => { log.push(ctx.step); const i = Number(ctx.step.split(":")[1]); return (i ? ctx.outOf(`step:${i - 1}`) : 1) * 3 + i; } });
  const fs0 = new MemoryFs();
  const want = await (await new Jobs(fs0).create("t", {}, ["step:0", "step:1", "step:2", "step:3", "step:4"])).run(impl([]));
  for (let killAt = 0; killAt < 5; killAt++) {
    const fs = new MemoryFs();
    const jobs = new Jobs(fs);
    const job = await jobs.create("t", {}, ["step:0", "step:1", "step:2", "step:3", "step:4"]);
    const ran = [];
    const bad = { step: async (ctx) => { if (ctx.step === `step:${killAt}`) throw new Error("killed"); return impl(ran).step(ctx); } };
    await assert.rejects(job.run(bad), /killed/);
    const again = new Jobs(fs);
    const [left] = await again.unfinished();
    assert.equal(left.id, job.id);
    const ran2 = [];
    assert.equal(await left.run(impl(ran2)), want);
    assert.deepEqual(ran2, ["step:0", "step:1", "step:2", "step:3", "step:4"].slice(killAt));
    assert.equal((await again.unfinished()).length, 0);
  }
  // freeze holds steps until resume
  const fs = new MemoryFs();
  const job = await new Jobs(fs).create("t", {}, ["step:0", "step:1"]);
  gate.freeze();
  let finished = false;
  const p = job.run(impl([])).then(() => { finished = true; });
  await new Promise((r) => setTimeout(r, 30));
  assert.equal(finished, false);
  gate.resume();
  await p;
  assert.equal(finished, true);
});

test("build_wasm output is current", { skip: !process.env.WABT_DIR && "set WABT_DIR or npm ci to check" }, () => {
  execFileSync("node", ["tools/build_wasm.mjs", "--check"], { cwd: UI, env: process.env });
});
