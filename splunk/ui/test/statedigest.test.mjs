// 0.1.8 stage C: the canonical state digest (src/engine/statedigest.js). The research walk
// digest differed between Node and Chromium; the cause was the digest, not the state: it fed
// constructor.name (esbuild names self-referencing classes `_Grow` and `_PatternState`, the
// minifier renames all) and SparseStore.uid (a per-realm counter of stores created) into the
// hash. These tests keep the canonical digest free of both, check it sees real changes, and
// run the same build as Node ESM, as an esbuild bundle and in another time zone.
// test/browser/statedigest.spec.cjs compares with Chromium; tests/test_js_parity.py
// test_state_digest with Python.
import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import zlib from "node:zlib";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { EngineSession } from "../src/engine/index.js";
import { runIr } from "../src/engine/run.js";
import "../src/engine/patternrun.js";
import { stateDigests, walkDigests, encode, firstDiff, f32s, ints } from "../src/engine/statedigest.js";

const here = path.dirname(fileURLToPath(import.meta.url));
const UI = path.join(here, "..");
const DEMO = path.join(UI, "..", "..", "docs", "demo", "data");
const AGW = path.join(DEMO, "agw");
const have = fs.existsSync(path.join(DEMO, "manifest.json")) && fs.existsSync(path.join(AGW, "manifest.json"));
const man = (d) => JSON.parse(fs.readFileSync(path.join(d, "manifest.json"), "utf8"));
const cfgOf = (d) => JSON.parse(fs.readFileSync(path.join(d, "config.json"), "utf8"));
const filesOf = (d) => man(d).baseline.map((n) => { const b = fs.readFileSync(path.join(d, n)); return { name: n, data: b.buffer.slice(b.byteOffset, b.byteOffset + b.length) }; });
const hex = (b) => Buffer.from(b).toString("hex");

async function sessionState(d) {
  const s = new EngineSession();
  s.setConfig({ config: cfgOf(d) });
  await s.buildBaseline({ files: filesOf(d), name: "digest" });
  await s.tune({ apply: true });
  return s.state;
}

test("canonical encoding: numbers, strings, sets, maps and vectors", () => {
  assert.equal(hex(encode(null)), "4e");
  assert.equal(hex(encode(1)), hex(encode(1.0)));
  assert.equal(hex(encode(-0)), hex(encode(0)), "-0 is 0");
  assert.equal(hex(encode(NaN)), "6e000000000000f87f", "NaN is the quiet NaN");
  assert.equal(hex(encode(f32s(new Float32Array([NaN])))), "6601000000" + "0000c07f");
  assert.equal(hex(encode("é")), "7302000000c3a9");
  assert.equal(hex(encode("\ud800")), "7303000000eda080", "a lone surrogate is surrogatepass UTF-8");
  assert.equal(hex(encode(new Set(["b", "a"]))), hex(encode(new Set(["a", "b"]))), "a set's order is not content");
  assert.notEqual(hex(encode(["b", "a"])), hex(encode(["a", "b"])), "a list's order is content");
  assert.equal(hex(encode(new Map([["b", 1], ["a", 2]]))), hex(encode({ a: 2, b: 1 })), "a Map and an object, keys sorted");
  // an integer vector's width is its content's, not its dtype's
  assert.equal(hex(encode(new Int32Array([1, 2]))), hex(encode(new Uint8Array([1, 2]))));
  assert.equal(hex(encode(ints([1, 300]))), "6902000000020100" + "2c01");
  assert.equal(hex(encode(ints([-1]))), "690100000008ffffffffffffffff");
});

test("the state digest: session build = runIr, repeatable, blind to identity counters, sees content", { skip: !have && "no demo IR", timeout: 600_000 }, async () => {
  const a = await sessionState(DEMO);
  const b = await sessionState(DEMO);
  const da = stateDigests(a, { records: true }), db = stateDigests(b, { records: true });
  assert.deepEqual(da, db, "two builds in one process");
  assert.notEqual(a.store.uid, b.store.uid, "the stores' identity counters differ");
  // the research walk: the store part differs by uid alone (the Node vs Chromium symptom)
  assert.notEqual(walkDigests(a).store, walkDigests(b).store);
  assert.deepEqual(walkDigests(a, { skip: ["cfg", "uid"] }), walkDigests(b, { skip: ["cfg", "uid"] }));
  // the ir.run flow (tools/parity_dump.mjs) gives the same state as the page's session flow
  let viaRun = null;
  const m = man(DEMO);
  const text = (n) => { const buf = fs.readFileSync(path.join(DEMO, n)); return (buf[0] === 0x1f ? zlib.gunzipSync(buf) : buf).toString("utf8"); };
  await runIr({ cfg: cfgOf(DEMO), baseline: m.baseline.map(text), live: m.live.map(text), onState: (st) => { viaRun = stateDigests(st, { records: true }); } });
  assert.deepEqual(viaRun, da, "runIr onState and EngineSession");
  // content changes are seen, and located
  const ps = a.profiles;
  const rows = [...ps.profiles];
  ps.profiles = new Map(rows.reverse());
  assert.equal(stateDigests(a).profiles, da.profiles, "profile insertion order is not content");
  const [base, seg] = a.store.allSegments()[0];
  const u = seg.rowUniq[7];
  const p0 = seg.indptr[u];
  const old = seg.data[p0];
  seg.data[p0] = Math.fround(old * 1.5);
  const dc = stateDigests(a, { records: true });
  seg.data[p0] = old;
  assert.notEqual(dc.store, da.store);
  assert.equal(firstDiff(dc.records.store, da.records.store), base + Array.from(seg.rowUniq).indexOf(u));
  const p = ps.profiles.values().next().value;
  p.sessions += 1;
  assert.notEqual(stateDigests(a).profiles, da.profiles);
  p.sessions -= 1;
  a.stop_tokens = [...a.stop_tokens, "zz-new"];
  assert.notEqual(stateDigests(a).stop_tokens, da.stop_tokens);
  assert.ok(a.patterns && a.patterns.campaigns.size + a.patterns.archetypes.length > 0, "the demo state has patterns to digest");
});

test("Node ESM, an esbuild bundle and TZ=Asia/Kolkata give the same state digest (agw IR)", { skip: !have && "no demo IR", timeout: 600_000 }, async () => {
  let esbuild = null;
  try { esbuild = await import("esbuild"); } catch { /* optional */ }
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "wp-sd-"));
  try {
    const run = (script, tz) => JSON.parse(execFileSync(process.execPath, [script, "--dir", AGW], { cwd: UI, env: { ...process.env, TZ: tz }, maxBuffer: 1 << 26 }).toString("utf8"));
    const esm = run(path.join(UI, "tools", "state_digest.mjs"), "UTC");
    const ist = run(path.join(UI, "tools", "state_digest.mjs"), "Asia/Kolkata");
    const here0 = stateDigests(await sessionState(AGW), { records: true });
    for (const k of ["state", "store", "profiles", "patterns", "records"]) {
      assert.deepEqual(esm.builds[0][k], here0[k], `child process UTC ${k}`);
      assert.deepEqual(ist.builds[0][k], here0[k], `child process Asia/Kolkata ${k}`);
    }
    if (esbuild) {
      const out = path.join(tmp, "state_digest.bundle.mjs");
      await esbuild.build({ entryPoints: [path.join(UI, "tools", "state_digest.mjs")], bundle: true, platform: "node", format: "esm",
        outfile: out, loader: { ".json": "json" }, logLevel: "error", define: { __WP_VERSION__: '"test"' } });
      const bun = run(out, "UTC").builds[0];
      for (const k of ["state", "records"]) assert.deepEqual(bun[k], here0[k], `bundle ${k}`);
      // the walk with class names differs for the bundle (the research symptom), without names it does not
      assert.notEqual(bun.walk.names.patterns, esm.builds[0].walk.names.patterns, "esbuild renames PatternState");
      assert.deepEqual(bun.walk.noNames, esm.builds[0].walk.noNames);
    }
  } finally { fs.rmSync(tmp, { recursive: true, force: true }); }
});
