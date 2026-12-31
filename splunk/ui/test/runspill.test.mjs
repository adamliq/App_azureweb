// O8 (splunk/PERFORMANCE.md "Memory guard"): run spill. The frames keep every value a report can
// hold (Maps, Sets, typed arrays, NaN, -0, undefined, shared and circular references), and a run
// released to storage reads back as the same report: canonical sha, JSON/JSONL export bytes and
// the views are those of the run before it was released.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, existsSync } from "node:fs";
import { createHash } from "node:crypto";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { encodeLines, RunDecoder, spillRun, loadRun, SpillError } from "../src/engine/runspill.js";
import { EngineSession, engineMethods, spillDir } from "../src/engine/index.js";
import { MemoryFs, SubFs } from "../src/vdb/fs.js";
import { PyFloat } from "../src/engine/pyjson.js";
import { STAGE_B_PENDING } from "./_util.mjs";

const here = dirname(fileURLToPath(import.meta.url));
const DEMO = join(here, "..", "..", "..", "docs", "demo", "data");
const sha = (s) => createHash("sha256").update(s).digest("hex");

const roundTrip = (v, meta = null) => {
  const dec = new RunDecoder();
  for (const line of encodeLines(v, meta)) dec.line(line.slice(0, -1));
  return dec.finish();
};

test("run spill: frames keep Maps, Sets, typed arrays, odd numbers, holes and shared references", () => {
  const shared = { a: 1 };
  const arr = [1, , 3];                                       // eslint-disable-line no-sparse-arrays
  const big = Array.from({ length: 700 }, (_, i) => ({ i, s: shared, m: new Map([[i, String(i)]]) }));
  const rep = { anomalies: big, m: new Map([[1, "one"], ["1", "string one"], [2.5, shared]]), set: new Set(["x", 2, shared]),
    f: new Float64Array([1.5, NaN, -0, Infinity]), u8: new Uint8Array([1, 2, 255]), n: [NaN, -0, Infinity, -Infinity, undefined, null],
    holes: arr, py: new PyFloat(1), b: 12345678901234567890n, odd: { "\u0000x": 1, ["__proto__"]: 2 }, shared, results: big };
  rep.self = rep;
  Object.defineProperty(rep.odd, "__proto__", { value: { q: 1 }, enumerable: true, writable: true, configurable: true });
  const { report: r, meta } = roundTrip(rep, { label: "x" });
  assert.deepEqual(meta, { label: "x" });
  assert.equal(r.anomalies.length, 700);
  assert.equal(r.results, r.anomalies, "a shared array is one array again");
  assert.equal(r.anomalies[5].s, r.shared, "a shared object is one object again");
  assert.equal(r.self, r, "a circular reference");
  assert.ok(r.m instanceof Map);
  assert.deepEqual([...r.m.keys()], [1, "1", 2.5]);
  assert.equal(r.m.get(2.5), r.shared);
  assert.ok(r.set instanceof Set && r.set.has(r.shared) && r.set.has(2));
  assert.ok(r.f instanceof Float64Array);
  assert.ok(Number.isNaN(r.f[1]) && Object.is(r.f[2], -0) && r.f[3] === Infinity);
  assert.deepEqual([...r.u8], [1, 2, 255]);
  assert.ok(Number.isNaN(r.n[0]) && Object.is(r.n[1], -0) && r.n[2] === Infinity && r.n[3] === -Infinity && r.n[4] === undefined && r.n[5] === null);
  assert.equal(r.n.length, 6);
  assert.equal(r.holes.length, 3);
  assert.ok(!(1 in r.holes) && r.holes[2] === 3);
  assert.ok(r.py instanceof PyFloat && r.py.v === 1);
  assert.equal(r.b, 12345678901234567890n);
  assert.equal(r.odd["\u0000x"], 1);
  assert.deepEqual(Object.getOwnPropertyDescriptor(r.odd, "__proto__").value, { q: 1 });
  assert.equal(Object.getPrototypeOf(r.odd), Object.prototype);
  assert.ok(r.anomalies[699].m instanceof Map && r.anomalies[699].m.get(699) === "699");
  assert.throws(() => [...encodeLines({ x: new Date(0) })], SpillError);
  assert.throws(() => [...encodeLines({ x: () => 1 })], SpillError);
});

test("run spill: gzip through a store, and a cut file is refused", async () => {
  const fs = new MemoryFs();
  const rep = { anomalies: Array.from({ length: 1000 }, (_, i) => ({ i, t: "x".repeat(i % 50) })), m: new Map([["k", [1, 2]]]) };
  const { bytes } = await spillRun(fs, "runs/a.wprun.gz", rep, { label: "a" });
  assert.ok(bytes > 0 && bytes === (await fs.size("runs/a.wprun.gz")));
  const back = await loadRun(fs, "runs/a.wprun.gz");
  assert.deepEqual(back.report.anomalies, rep.anomalies);
  assert.deepEqual([...back.report.m], [["k", [1, 2]]]);
  const b = await fs.read("runs/a.wprun.gz");
  await fs.write("runs/cut.wprun.gz", b.subarray(0, b.length >> 1));
  await assert.rejects(loadRun(fs, "runs/cut.wprun.gz"));
  await assert.rejects(loadRun(fs, "runs/none.wprun.gz"), /gone/);
});

test("run spill: none on the memory storage rung (a copy there would stay in this heap); OPFS/IDB get a tab folder", async () => {
  const m = engineMethods();
  const mem = { ufs: new SubFs(new MemoryFs(), "u-1") };
  await m.runs({}, mem);
  assert.equal(mem.wpEngine.spillFs, null);
  const idb = new MemoryFs(); idb.kind = "idb";
  const disk = { ufs: new SubFs(idb, "u-1") };
  await m.runs({}, disk);
  assert.ok(disk.wpEngine.spillFs, "a tab folder where storage persists");
});

test("run spill: a tab's folder; folders of tabs older than a day are removed", async () => {
  const fs = new MemoryFs(), u = new SubFs(fs, "u-1");
  const old = (Date.now() - 2 * 86400e3).toString(36), recent = (Date.now() - 3600e3).toString(36);
  await u.write(`runs/t${old}-aaaa/run-1.wprun.gz`, new Uint8Array([1]));
  await u.write(`runs/t${recent}-bbbb/run-1.wprun.gz`, new Uint8Array([1]));
  const d = spillDir(u);
  await new Promise((r) => setTimeout(r, 20));
  await d.write("run-2.wprun.gz", new Uint8Array([2]));
  const left = await u.list("runs");
  assert.ok(!left.some((p) => p.includes(old)), left.join(" "));
  assert.ok(left.some((p) => p.includes(recent)));
  assert.equal(left.filter((p) => p.endsWith("run-2.wprun.gz")).length, 1);
});

test("run spill: a released run reads back with the same report, exports and views", { timeout: 900_000, skip: STAGE_B_PENDING }, async () => {
  const man = JSON.parse(readFileSync(join(DEMO, "manifest.json"), "utf8"));
  const file = (n) => ({ name: n, data: new Uint8Array(readFileSync(join(DEMO, n))) });
  const s = new EngineSession();
  const fs = new MemoryFs();
  s.spillFs = new SubFs(fs, "u-1/runs/t1");
  s.setConfig({ config: JSON.parse(readFileSync(join(DEMO, man.config), "utf8")) });
  await s.buildBaseline({ files: man.baseline.map(file), name: "demo" });
  await s.tune({ apply: man.flow.tune_apply });
  const host = { wpEngine: s };
  const m = engineMethods();
  const r1 = await s.detect({ files: man.live.map(file), learn: man.flow.learn, detail: man.flow.detail });
  const before = {
    canon: s.exportRun({ runId: r1.runId, format: "canonical" }).text,
    json: s.exportRun({ runId: r1.runId, format: "json" }).text,
    jsonl: s.exportRun({ runId: r1.runId, format: "jsonl" }).text,
  };
  assert.equal(sha(before.canon), man.report.canonical_sha256);
  const views = async () => {
    const page = await m.anomalies({ runId: r1.runId, limit: 20, sort: "risk" }, host);
    const sid = page.rows?.[0]?.session_id ?? page.items?.[0]?.session_id;
    return JSON.stringify({ page, ov: await m.overview({ runId: r1.runId }, host), sess: sid ? await m.session({ runId: r1.runId, sessionId: sid }, host) : null,
      camp: await m.campaigns({ runId: r1.runId }, host), ips: await m.ipsSummary({ runId: r1.runId }, host) });
  };
  const v0 = await views();
  // a second Analyse keeping one run: the first is released to storage
  const r2 = await s.detect({ files: man.live.map(file), learn: false, detail: true, keepRuns: 1 });
  assert.ok(!s.runs.has(r1.runId));
  const stub = (await m.runs({}, host)).find((x) => x.runId === r1.runId);
  assert.equal(stub.released, true);
  assert.equal(stub.spilled, true);
  assert.equal(stub.path, undefined, "the stub lists no storage path");
  assert.deepEqual((await m.runs({}, host)).map((x) => x.runId), [r2.runId, r1.runId]);
  const files = await fs.list("u-1/runs/t1");
  assert.deepEqual(files, [`u-1/runs/t1/${r1.runId}.wprun.gz`]);
  assert.ok((await fs.size(files[0])) < Buffer.byteLength(before.json) / 4, "the spilled file is compressed");
  // open: read back (the views and the exports are the same)
  const sum = await m.openRun({ runId: r1.runId }, host);
  assert.equal(sum.sessions, r1.sessions);
  assert.ok(s.runs.has(r1.runId));
  assert.equal((await m.exportRun({ runId: r1.runId, format: "canonical" }, host)).text, before.canon);
  assert.equal((await m.exportRun({ runId: r1.runId, format: "json" }, host)).text, before.json);
  assert.equal((await m.exportRun({ runId: r1.runId, format: "jsonl" }, host)).text, before.jsonl);
  assert.equal(await views(), v0);
  assert.deepEqual((await m.runs({}, host)).map((x) => x.runId), [r2.runId, r1.runId], "the list keeps its order");
  // released again (unchanged since read back: the file is reused) and read back again
  await s.releaseRuns(1);
  assert.ok(!s.runs.has(r1.runId) && !s.runs.has(r2.runId));
  assert.equal((await m.exportRun({ runId: r2.runId, format: "canonical", as: "sha256" }, host)).sha256, sha((await m.exportRun({ runId: r2.runId, format: "canonical" }, host)).text));
  assert.equal(sha((await m.exportRun({ runId: r1.runId, format: "canonical" }, host)).text), man.report.canonical_sha256);
  // delete: the file goes with the run
  assert.deepEqual(await m.deleteRun({ runId: r1.runId }, host), { deleted: true });
  assert.ok(!(await fs.list("u-1/runs/t1")).some((p) => p.includes(`${r1.runId}.`)));
  await assert.rejects(m.openRun({ runId: r1.runId }, host), /no run/);
  // storage that cannot be written: the run is released as a stub only (RunReleased on open)
  const r3 = await s.detect({ files: man.live.map(file), learn: false, detail: true, keepRuns: 1 });
  fs.failWrites = Object.assign(new Error("quota"), { name: "QuotaExceededError" });
  const r4 = await s.detect({ files: man.live.map(file), learn: false, detail: true, keepRuns: 1 });
  fs.failWrites = null;
  const st3 = (await m.runs({}, host)).find((x) => x.runId === r3.runId);
  assert.equal(st3.released, true);
  assert.equal(st3.spilled, undefined);
  assert.ok(s.runs.has(r4.runId));
  await assert.rejects(m.openRun({ runId: r3.runId }, host), (e) => e.name === "RunReleased");
  assert.ok(!(await fs.list("u-1/runs/t1")).some((p) => p.includes(`${r3.runId}.`)), "no partial file is left");
  // a run the watchdog stops: the run it moved to storage is read back, the runs and the open run are as before
  const r5 = await s.detect({ files: man.live.map(file), learn: false, detail: true, keepRuns: 2 });
  const kept = [...s.runs.keys()], open = s.current, stubs = [...s.released.keys()];
  assert.deepEqual(kept, [r4.runId, r5.runId]);
  s.memEnv = { budgetGB: 0.0005 };
  const codes = [];
  await assert.rejects(s.detect({ files: man.live.map(file), detail: true, keepRuns: 1 }, { step: (x) => x.warn && codes.push(x.warn.code) }),
    (e) => e.name === "MemoryGuardError" && e.detail.code === "mem_watchdog");
  s.memEnv = {};
  assert.deepEqual([...s.runs.keys()], kept, "the moved runs are back, in their order");
  assert.equal(s.current, open);
  assert.deepEqual([...s.released.keys()], stubs);
  assert.ok(!codes.includes("runs_released"), "nothing was released");
  assert.equal(sha(s.exportRun({ runId: r4.runId, format: "canonical" }).text), sha(s.exportRun({ runId: r5.runId, format: "canonical" }).text));
});
