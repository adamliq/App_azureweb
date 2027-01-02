// 0.1.9 stage B (design 6, 7, 16.1; review R1-R10, R24): the sliced, mergeable baseline build
// equals the one-shot. Every case compares the merged AggRun (every aggregate, requests,
// sources, window, parse counters) and the canonical state digest of the State built from it;
// the demo also its golden tune and detect reports. Edge cases are made by copying related
// rows of the demo IR (a Front Door row and its WAF hit, a Front Door row and its APIM request,
// an APIM request and the App Service request it reached) with new times and references, so
// they sit on 6 h lines.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, existsSync } from "node:fs";
import { gunzipSync } from "node:zlib";
import { createHash } from "node:crypto";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

import { Config } from "../src/engine/config.js";
import { recordsOf } from "../src/engine/records.js";
import { PlanBuilder } from "../src/engine/plan.js";
import { aggToDict } from "../src/engine/aggregate.js";
import { canonical } from "../src/engine/pyjson.js";
import { buildBaseline } from "../src/engine/pipeline.js";
import { stateDigests } from "../src/engine/statedigest.js";
import { EngineSession } from "../src/engine/index.js";
import { parseRecord } from "../src/engine/parser.js";
import { IrReader, rowTime } from "../src/engine/ir.js";
import { recordOf } from "../src/engine/records.js";
import { encodeTree, decodeTree } from "../src/engine/treecodec.js";
import * as S from "../src/engine/sliced.js";
import "../src/engine/extras.js";
import "../src/engine/patternrun.js";

const here = dirname(fileURLToPath(import.meta.url));
const DEMO = join(here, "..", "..", "..", "docs", "demo", "data");
const AGW = join(DEMO, "agw");
const have = existsSync(join(DEMO, "manifest.json"));
const gz = (d, n) => gunzipSync(readFileSync(join(d, n))).toString("utf8");
const man = (d) => JSON.parse(readFileSync(join(d, "manifest.json"), "utf8"));
const cfgOf = (d, over = {}) => Config.fromDict({ ...JSON.parse(readFileSync(join(d, "config.json"), "utf8")), ...over });
const textsOf = (d) => man(d).baseline.map((n) => gz(d, n));
const sha = (s) => createHash("sha256").update(s).digest("hex");
const HOUR = 3600, CELL = 21600;

/** the merged run in a comparable form (the parse counters apart) */
const runCanon = (run) => canonical({ aggs: [...run].map(aggToDict), episodes: run.episodes, sessions: run.sessions,
  requests: run.requests, window: run.window, signins: [...run.signins], sources: [...run.sources], site_via: [...run.site_via],
  artex_x: run.artex_x ?? null });
const digestOf = (run, cfg) => { const st = buildBaseline(run, cfg); st.settle(); return { st, d: JSON.stringify(stateDigests(st)) }; };

function oneshot(cfgFn, texts) {
  const cfg = cfgFn();
  const pb = new PlanBuilder(cfg, { purpose: "baseline" });
  for (const r of recordsOf(texts, { slices: true })) pb.add(r);
  return { cfg, run: pb.finish() };
}

/** sliced = one-shot: the run, the parse counters, the state digest */
async function same(name, cfgFn, texts, { cellS = CELL, state = true, expect = {} } = {}) {
  const a = oneshot(cfgFn, texts);
  const cfg = cfgFn();
  const { cells, recs } = S.partitionIr(texts, { cellS });
  const { run, build, fallback } = await S.buildSlicedRecords(cfg, cells, recs);
  if (expect.fallback === "any") assert.ok(S.FALLBACK_CODES.has(fallback), `${name}: fallback ${fallback}`);
  else assert.equal(fallback, expect.fallback ?? null, `${name}: fallback`);
  assert.equal(runCanon(run), runCanon(a.run), `${name}: the merged run`);
  assert.deepEqual(run.parse_stats, a.run.parse_stats, `${name}: the parse counters`);
  let digest = null;
  if (state) {
    const x = digestOf(a.run, a.cfg), y = digestOf(run, cfg);
    assert.equal(y.d, x.d, `${name}: the state digest`);
    digest = y;
  }
  return { build, run, cells, digest };
}

// ----------------------------------------------------------------------------- IR edits

const BL = have ? gz(DEMO, "baseline.wpir.csv.gz").split("\n") : [];
const HEAD = BL.slice(0, 2);
const ROWS = BL.slice(2).filter((l) => l && !l.startsWith("~end"));
const fields = (l) => {
  // a CSV split good for the leading unquoted fields
  const out = [];
  let cur = "", q = false;
  for (let i = 0; i < l.length; i++) {
    const c = l[i];
    if (q) { if (c === '"') { if (l[i + 1] === '"') { cur += c; i++; } else q = false; } else cur += c; continue; }
    if (c === '"') q = true; else if (c === ",") { out.push(cur); cur = ""; } else cur += c;
  }
  out.push(cur);
  return out;
};
const tOf = (l) => { const c = l.indexOf(","); return Date.parse(l.slice(c + 1, c + 24) + "Z") / 1000 + Number("0." + l.slice(c + 24, c + 28)) / 1000; };
const iso = (t) => { const ms = Math.floor(t * 1000); const frac = Math.round((t * 1000 - ms) * 10000); return new Date(ms).toISOString().slice(0, 23) + String(frac).padStart(4, "0").slice(0, 4) + "Z"; };
const retime = (l, t) => { const c = l.indexOf(","); return l.slice(0, c + 1) + iso(t) + l.slice(c + 29); };
const azRef = (l) => /""X-Azure-Ref"",""([^"]+)/.exec(l)?.[1] ?? null;

/** related demo rows: [afd, waf] and [afd, apim] by reference, [apim, app] by backend route */
function related() {
  const byRef = new Map();
  for (const l of ROWS) {
    const cat = l.slice(0, l.indexOf(","));
    let ref = null;
    if (cat === "afd" || cat === "waf") ref = fields(l.slice(0, 400))[3] || null;
    else if (cat === "apim") ref = azRef(l);
    if (!ref) continue;
    if (!byRef.has(ref)) byRef.set(ref, []);
    byRef.get(ref).push(l);
  }
  const pick = (want) => [...byRef.entries()].find(([, ls]) => ls.length === 2 && want.every((c) => ls.some((l) => l.startsWith(c + ","))));
  const apps = new Map();
  for (const l of ROWS) if (l.startsWith("app,")) { const f = fields(l); apps.set(`${f[4]}|${f[6]}`, l); }
  let apimApp = null;
  for (const l of ROWS) {
    if (!l.startsWith("apim,")) continue;
    const f = fields(l);
    const m = /^https?:\/\/([^/]+)(\/[^?]*)/.exec(f[16] || "");
    if (!m) continue;
    const a = apps.get(`${m[1]}|${m[2]}`);
    if (a && azRef(l) === null) { apimApp = [l, a]; break; }
  }
  return { afdWaf: pick(["afd", "waf"]), afdApim: pick(["afd", "apim"]), apimApp };
}
const REL = have ? related() : null;
let uniq = 0;
/** a copy of related rows: times set, the reference (and an APIM correlation id) made new */
function copy(lines, times, ref = null) {
  const n = ++uniq;
  return lines.map((l, i) => {
    let out = retime(l, times[i]);
    if (ref) out = out.split(ref).join(`${ref}z${n}`);
    if (l.startsWith("apim,")) { const cid = fields(l)[25]; if (cid) out = out.split(cid).join(`${cid.slice(0, -6)}${String(100000 + n).slice(1)}z`); }
    return out;
  });
}
const irText = (rows) => [...HEAD, ...rows].join("\n") + "\n";
const LINE = Date.UTC(2026, 11, 8, 6) / 1000;      // a 6 h line inside the demo window
const demoTexts = () => textsOf(DEMO);

// ----------------------------------------------------------------------------- cases

test("sliced = one-shot: the demo with extras, 6 h cells (run, counters, state) and its golden tune and detect reports", { skip: !have, timeout: 600_000 }, async () => {
  const m = man(DEMO);
  const { build, digest } = await same("demo 6 h", () => cfgOf(DEMO), demoTexts());
  assert.ok(build.stats.carriedJoinGroups > 0, "join groups crossed lines");
  assert.equal(build.stats.restarts, 0);
  // the golden reports from the sliced state
  const s = new EngineSession();
  s.setConfig({ config: JSON.parse(readFileSync(join(DEMO, m.config), "utf8")) });
  s.state = digest.st; s.baselineName = "demo";
  assert.equal(s.state.store.size, JSON.parse(m.tune).sessions);
  const t = await s.tune({ apply: m.flow.tune_apply });
  assert.equal(canonical(t), m.tune, "the tune report");
  const file = (n) => ({ name: n, data: new Uint8Array(readFileSync(join(DEMO, n))) });
  const r = await s.detect({ files: m.live.map(file), learn: m.flow.learn, detail: m.flow.detail });
  assert.equal(sha(s.exportRun({ runId: r.runId, format: "canonical" }).text), m.report.canonical_sha256, "the detect report");
});

test("sliced = one-shot: the demo at 1 h cells, and 15 min cells (J > the cell)", { skip: !have, timeout: 600_000 }, async () => {
  await same("demo 1 h", () => cfgOf(DEMO), demoTexts(), { cellS: HOUR });
  await same("demo 15 min", () => cfgOf(DEMO), demoTexts(), { cellS: 900, state: false });
});

test("sliced = one-shot: the agw demo with extras at 6 h, 1 h and 15 min", { skip: !existsSync(join(AGW, "manifest.json")) }, async () => {
  for (const cellS of [CELL, HOUR, 900]) await same(`agw ${cellS}`, () => cfgOf(AGW), textsOf(AGW), { cellS });
});

test("a T group straddling a 6 h line by 50 ms, and a WAF hit 700 s after its access row across the line (R1: J covers join_ttl)", { skip: !have }, async () => {
  const [ref, ls] = REL.afdWaf;
  const rows = [];
  const afd = ls.find((l) => l.startsWith("afd,")), waf = ls.find((l) => l.startsWith("waf,"));
  rows.push(...copy([afd, waf], [LINE - 0.03, LINE + 0.02], ref));
  rows.push(...copy([afd, waf], [LINE - 650, LINE + 50], ref));          // inside join_ttl (900 s)
  rows.push(...copy([afd, waf], [LINE + CELL - 0.05, LINE + CELL], ref));
  const cfg = () => cfgOf(DEMO);
  assert.equal(S.joinCarryS(cfg()), Math.max(600, Number(cfg().join_ttl) + 60));
  const { build } = await same("T across lines", cfg, [...demoTexts(), irText(rows)]);
  assert.equal(build.stats.restarts, 0, "no restart on normal traffic (R1)");
});

test("an APIM request and the App Service request it reached across a line; a fact with an old front and a pending request (R2)", { skip: !have }, async () => {
  const [apim, app] = REL.apimApp;
  const dt = tOf(apim) - tOf(app);
  const rows = [];
  // App Service just before the line, its APIM row just after (the b sweep carried)
  rows.push(...copy([app, apim], [LINE - 0.5, LINE - 0.5 + dt]));
  // the design's case: APIM at 05:59:00, App Service at 06:01:00 (no match, both swept across)
  rows.push(...copy([apim, app], [LINE - 60, LINE + 60]));
  // R2: a Front Door row at L - 5 h 50 min and its APIM row at L - 1100 s (one T group, closed
  // in the cell), the App Service request it reached pending at the cell end because another
  // carried group (a WAF hit 500 s after its access row) holds C back
  const [aref, als] = REL.afdApim;
  const afd = als.find((l) => l.startsWith("afd,")), apim2 = als.find((l) => l.startsWith("apim,"));
  const [wref, wls] = REL.afdWaf;
  rows.push(...copy([wls.find((l) => l.startsWith("afd,")), wls.find((l) => l.startsWith("waf,"))], [LINE - 1000, LINE - 500], wref));
  // the App Service row of that APIM request: any App Service row of its backend route
  const f = fields(apim2);
  const m = /^https?:\/\/([^/]+)(\/[^?]*)/.exec(f[16] || "");
  const appFor = m && ROWS.find((l) => { if (!l.startsWith("app,")) return false; const g = fields(l); return g[4] === m[1] && g[6] === m[2]; });
  const two = copy([afd, apim2], [LINE - 5 * HOUR - 50 * 60, LINE - 1100], aref);
  rows.push(...two);
  if (appFor) rows.push(retime(appFor, LINE - 1100 - 0.004));
  const { build } = await same("b across lines", () => cfgOf(DEMO), [...demoTexts(), irText(rows)]);
  assert.ok(build.stats.carriedJoinGroups > 0);
});

test("duplicate APIM facts (same id and ts) with App Service requests straddling the line (R3), and duplicate rows at a line", { skip: !have }, async () => {
  const [apim, app] = REL.apimApp;
  const dt = tOf(apim) - tOf(app);
  const two = copy([apim], [LINE - 1]);
  const rows = [two[0], two[0], retime(app, LINE - 1 - dt), retime(app, LINE + 0.3)];
  const [ref, ls] = REL.afdWaf;
  const d = copy(ls, [LINE - 0.001, LINE - 0.001], ref);
  rows.push(...d, ...d);
  await same("duplicates", () => cfgOf(DEMO), [...demoTexts(), irText(rows)]);
});

test("a session carried across three cells (requests and sources counted once, R10), an entity that never resyncs for 3 days (cascade)", { skip: !have }, async () => {
  const apps = ROWS.filter((l) => l.startsWith("app,"));
  const a = apps[10];
  const rows = [];
  // one request every 20 min for 3 days: never an idle gap, max_session chains across lines
  const t0 = LINE - 2 * HOUR;
  for (let t = t0; t < t0 + 3 * 86400; t += 1200) rows.push(retime(a, t));
  const { build } = await same("long sessions", () => cfgOf(DEMO), [...demoTexts(), irText(rows)], { cellS: HOUR });
  assert.ok(build.stats.maxCarryRows > 0);
  // a smaller max_session (chains start inside a cell, the carry starts at the first open one)
  await same("long sessions, max_session 1 h", () => cfgOf(DEMO, { max_session: 3600 }), [...demoTexts(), irText(rows)]);
});

test("an empty cell between busy ones, and a window of one cell", { skip: !have }, async () => {
  const ls = demoTexts();
  const cut = (text, a, b) => {
    const lines = text.split("\n");
    return [lines[0], lines[1], ...lines.slice(2).filter((l) => { if (!l || l.startsWith("~end")) return true; const t = tOf(l); return !(t >= a && t < b); })].join("\n");
  };
  // 18 h without any record (three empty 6 h cells)
  await same("a gap", () => cfgOf(DEMO), ls.map((t) => cut(t, LINE, LINE + 3 * CELL)));
  const one = [cut(cut(ls[0], 0, LINE - CELL), LINE, Infinity)];
  const { cells } = S.partitionIr(one);
  assert.equal(cells.length, 1);
  await same("one cell", () => cfgOf(DEMO), one);
});

test("the join-span guard: a reference that recurs 30 min after its group closed restarts with the key sticky; recurring for 2 days pins the carry: the one-shot (D5, R6)", { skip: !have }, async () => {
  const [ref, ls] = REL.afdWaf;
  const afd = ls.find((l) => l.startsWith("afd,"));
  const rows = copy([afd, afd], [LINE - 2000, LINE + 1800], ref);
  const r = await same("sticky", () => cfgOf(DEMO), [...demoTexts(), irText(rows)]);
  assert.equal(r.build.stats.restarts, 1, "one restart");
  assert.equal(r.build.sticky.size, 1);
  // a reference repeated every 5 min for 2 days: the carry would grow to the window
  const rep = [];
  for (let t = LINE - HOUR; t < LINE + 2 * 86400; t += 300) rep.push(retime(afd, t));
  await same("pinned", () => cfgOf(DEMO), [...demoTexts(), irText(rep)], { expect: { fallback: "any" } });
  // without the one-shot the fallback is a refusal-ready error with numbers only
  const { cells, recs } = S.partitionIr([...demoTexts(), irText(rep)]);
  await assert.rejects(() => S.buildSlicedRecords(cfgOf(DEMO), cells, recs, { oneshot: false }), (e) => e.fallback === true && S.FALLBACK_CODES.has(e.code) &&
    !JSON.stringify(e.detail).includes(ref) && !JSON.stringify(e.facts).includes(ref) && Number.isInteger(e.facts.hitCell));
  // a new reference repeated every 5 min for 2 days (never closed: always carried) pins B
  const fresh = copy([afd], [0], ref)[0];
  const nref = fields(fresh)[3];
  const rep2 = [];
  for (let t = LINE - HOUR; t < LINE + 2 * 86400; t += 300) rep2.push(retime(fresh, t));
  assert.ok(nref && nref !== ref);
  await same("pinned (fresh)", () => cfgOf(DEMO), [...demoTexts(), irText(rep2)], { expect: { fallback: "join_pinned" } });
});

test("rows without a record time produce no tuple, and every kept record's ts is its row time (R9)", { skip: !have }, async () => {
  const cfg = cfgOf(DEMO);
  let rows = 0, kept = 0, untimed = 0;
  for (const text of [...demoTexts(), ...textsOf(AGW)]) {
    const r = new IrReader((row) => {
      const rec = recordOf(row);
      if (rec === null) return;
      rows++;
      const t = rowTime(row);
      const it = parseRecord(rec, cfg, {});
      if (t === null) { untimed++; assert.ok(it === null || it === undefined, "a row without a time is dropped"); return; }
      if (it) { kept++; assert.equal(it.ts, t, `${row[0]}: ts = rowTime`); }
    });
    r.push(text); r.end();
  }
  // a broken time in every web and extras slot kind, and the drop category
  const bad = ROWS.filter((l, i) => i % 997 === 0).map((l) => { const c = l.indexOf(","); return l.slice(0, c + 1) + "not-a-time" + l.slice(c + 29); });
  let nb = 0;
  const r = new IrReader((row) => { const rec = recordOf(row); if (rec === null) return; nb++; assert.equal(rowTime(row), null); const it = parseRecord(rec, cfg, {}); assert.ok(!it, "dropped"); });
  r.push(irText(bad)); r.end();
  assert.ok(rows > 100000 && kept > 100000 && nb > 50, `${rows} ${kept} ${nb}`);
  // and through the build: such rows go to the first cell and change nothing
  await same("untimed rows", () => cfgOf(DEMO), [...demoTexts(), irText(bad)]);
});

test("an ip in two groups with equal starts keeps the one-shot's order (R10)", { skip: !have }, async () => {
  // the demo's net groups: an address seen by two resources is sessionized once per group
  const cfg = () => cfgOf(DEMO);
  const apps = ROWS.filter((l) => l.startsWith("app,"));
  const afds = ROWS.filter((l) => l.startsWith("afd,"));
  const ip = fields(apps[3])[3];
  const afd = afds.find((l) => fields(l)[11] === ip) || afds[0];
  const rows = [retime(apps[3], LINE + 100), retime(afd, LINE + 100)];
  await same("ip in two groups", cfg, [...demoTexts(), irText(rows)]);
});

test("treecodec: every partial and carry of the demo round-trips (key order, -0, NaN, Maps, Sets, typed arrays); class instances refused", { skip: !have }, async () => {
  const { cells, recs } = S.partitionIr(demoTexts());
  const cfg = cfgOf(DEMO);
  const b = new S.SlicedBuild(cfg, cells);
  let n = 0;
  for (let k = 0; k < cells.length; k++) {
    const cb = (await b.builder(k)).b;
    for (const r of recs[k]) cb.add(r);
    const out = cb.finish();
    for (const v of [out.partial, out.carryOut]) {
      const bytes = encodeTree(v);
      const back = decodeTree(bytes);
      assert.deepEqual(encodeTree(back), bytes, "deterministic bytes");
      n++;
    }
    await b._keep(k, out, []);
  }
  assert.ok(n > 10);
  const v = { a: -0, b: NaN, c: [Infinity, -Infinity, 1.5, 2 ** 40, -3], d: new Map([["x", new Set([1, "2"])]]), e: new Float32Array([1.25]), f: undefined, g: null, h: "\ud800", i: 2n ** 70n };
  const w = decodeTree(encodeTree(v));
  assert.ok(Object.is(w.a, -0) && Number.isNaN(w.b));
  assert.deepEqual(w, v);
  assert.deepEqual(Object.keys(w), Object.keys(v));
  class X {}
  assert.throws(() => encodeTree({ x: new X() }), /class instance/);
});

test("h64 = FNV-1a 64 of UTF-8 (lone surrogates as U+FFFD); seq0 bounds (R24); the grid; the H64 set", () => {
  assert.equal(S.h64(""), "cbf29ce484222325");
  assert.equal(S.h64("a"), "af63dc4c8601ec8c");
  assert.equal(S.h64("foobar"), "85944171f73967e8");
  assert.equal(S.h64("x\ud800y"), S.h64("x\ufffdy"));
  assert.equal(S.seq0Of(S.SL.seq_epoch), 0);
  assert.equal(S.seq0Of(S.SL.seq_epoch + 900), 2 ** 30);
  assert.throws(() => S.seq0Of(S.SL.seq_epoch - 1), (e) => e.code === "sliced_epoch");
  // below 2^53 far beyond any window
  assert.ok(S.seq0Of(Date.UTC(2200, 0, 1) / 1000) + 2 ** 30 < 2 ** 53);
  assert.deepEqual(S.gridCells(LINE - 100, LINE + CELL + 5).map((c) => [c.s0 - LINE, c.s1 - LINE]), [[-100, 0], [0, CELL], [CELL, CELL + 5]]);
  const h = new S.H64Set(4);
  const keys = Array.from({ length: 3000 }, (_, i) => S.h64("k" + i));
  for (const k of keys) assert.ok(h.add(k));
  assert.equal(h.size, 3000);
  assert.ok(keys.every((k) => h.has(k)) && !h.has(S.h64("nope")) && !h.add(keys[5]));
  assert.ok(h.has("0000000000000000") === false && h.add("0000000000000000") && h.has("0000000000000000"));
});

test("the same window in another time zone gives the same cells and digest (nothing reads local time)", { skip: !have, timeout: 600_000 }, async () => {
  const { execFileSync } = await import("node:child_process");
  const script = `
    import { readFileSync } from "node:fs"; import { gunzipSync } from "node:zlib";
    const S = await import(${JSON.stringify(join(here, "..", "src", "engine", "sliced.js"))});
    const { Config } = await import(${JSON.stringify(join(here, "..", "src", "engine", "config.js"))});
    const { buildBaseline } = await import(${JSON.stringify(join(here, "..", "src", "engine", "pipeline.js"))});
    const { stateDigests } = await import(${JSON.stringify(join(here, "..", "src", "engine", "statedigest.js"))});
    await import(${JSON.stringify(join(here, "..", "src", "engine", "extras.js"))}); await import(${JSON.stringify(join(here, "..", "src", "engine", "patternrun.js"))});
    const D = ${JSON.stringify(AGW)};
    const m = JSON.parse(readFileSync(D + "/manifest.json", "utf8"));
    const texts = m.baseline.map((n) => gunzipSync(readFileSync(D + "/" + n)).toString("utf8"));
    const cfg = Config.fromDict(JSON.parse(readFileSync(D + "/config.json", "utf8")));
    const { cells, recs } = S.partitionIr(texts, { cellS: 3600 });
    const { run } = await S.buildSlicedRecords(cfg, cells, recs);
    const st = buildBaseline(run, cfg); st.settle();
    console.log(JSON.stringify([cells.map((c) => [c.s0, c.s1]), stateDigests(st)]));`;
  const outs = ["UTC", "America/New_York", "Asia/Kolkata", "Australia/Lord_Howe"].map((tz) =>
    execFileSync(process.execPath, ["--input-type=module", "-e", script], { env: { ...process.env, TZ: tz }, encoding: "utf8" }).trim());
  for (const o of outs) assert.equal(o, outs[0]);
});

test("sliced = one-shot on the synth variants: --vary-days --long-sessions --boundary-joins --gap-days (design 16.4), at 6 h and 1 h", { timeout: 900_000 }, async () => {
  const { execFileSync } = await import("node:child_process");
  const { mkdtempSync, rmSync } = await import("node:fs");
  const { tmpdir } = await import("node:os");
  const root = join(here, "..", "..", "..");
  const dir = mkdtempSync(join(tmpdir(), "wp-variant-"));
  try {
    const py = (args) => execFileSync("python3", ["-m", ...args], { cwd: root, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });
    try { py(["webprint", "synth", "--out", dir, "--days", "4", "--vary-days", "--long-sessions", "--boundary-joins", "--gap-days", "2"]); }
    catch (e) { if (/No module named|ENOENT/.test(String(e.stderr || e.message))) return; throw e; }
    py(["webprint.ir", "project", "--out", join(dir, "bl.wpir.csv"), join(dir, "baseline.jsonl"), join(dir, "baseline_extras.jsonl")]);
    const texts = [readFileSync(join(dir, "bl.wpir.csv"), "utf8")];
    const a = await same("variants 6 h", () => cfgOf(DEMO), texts);
    assert.ok(a.build.stats.carriedJoinGroups > 0 && a.build.stats.restarts === 0);
    // the gap day: its inner 6 h cells are empty (the first holds the late rows of the day before)
    const empty = a.build.chain.filter((e) => e.records === 0).length;
    assert.ok(empty >= 3, `empty cells ${empty}`);
    await same("variants 1 h", () => cfgOf(DEMO), texts, { cellS: HOUR, state: false });
  } finally { rmSync(dir, { recursive: true, force: true }); }
});
