// 0.1.7 JS twin against Python (design 0.1.7 stage E): the marks grammar and the artex build
// (generated/marks_vectors.json), the KQL validators and exports (generated/kql_vectors.json),
// payload structure numbers, repeated parameter names and the packed S (react_vectors.json
// shapes4 / packs_s), the Application Gateway rule and action tables, and the R40 lint. All
// vectors are written by `python -m webprint.jsexport`; nothing here is hand-copied from Python.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import * as M from "../src/engine/marks.js";
import * as A from "../src/engine/artex.js";
import * as K from "../src/engine/kql.js";
import * as RX from "../src/engine/react.js";
import { payloadShape4, queryPollution, qpolNames } from "../src/engine/route.js";
import { agwRule, agwAction, verdict, wafHit } from "../src/engine/waf.js";
import { Config } from "../src/engine/config.js";

const here = dirname(fileURLToPath(import.meta.url));
const GEN = join(here, "..", "src", "engine", "generated");
const load = (n) => JSON.parse(readFileSync(join(GEN, n), "utf8"));
const MV = load("marks_vectors.json"), KV = load("kql_vectors.json"), RV = load("react_vectors.json");
const plain = (v) => (v instanceof Map ? Object.fromEntries([...v].map(([k, x]) => [k, plain(x)]))
  : v instanceof Set ? [...v].map(plain) : Array.isArray(v) ? v.map(plain)
    : v && typeof v === "object" ? Object.fromEntries(Object.entries(v).map(([k, x]) => [k, plain(x)])) : v);
const sortKeys = (o) => (Array.isArray(o) ? o.map(sortKeys) : o && typeof o === "object"
  ? Object.fromEntries(Object.keys(o).sort().map((k) => [k, sortKeys(o[k])])) : o);
const same = (a, b, msg) => assert.deepEqual(sortKeys(plain(a)), sortKeys(b), msg);

test("marks: gate, scan, web marks, loot names, classes, keep classes and prefixes equal Python's", () => {
  assert.ok(MV.scan.length >= 40);
  for (const [t, g, sg] of MV.gate) {
    assert.equal(M.gate(t), g, `gate ${JSON.stringify(t)}`);
    assert.equal(M.splGate(t), sg, `spl gate ${JSON.stringify(t)}`);
  }
  for (const [t, want] of MV.scan) assert.deepEqual(plain(M.scan(t)), want, `scan ${JSON.stringify(t)}`);
  for (const [args, want] of MV.web) assert.equal(M.webMarks(...args), want, `web ${JSON.stringify(args)}`);
  for (const [t, want] of MV.loot) assert.equal(M.decodeLoot(t), want, `loot ${JSON.stringify(t)}`);
  for (const [t, want] of MV.class) assert.equal(M.nameClass(t), want);
  for (const [t, want] of MV.secret_class) assert.equal(M.secretClass(t), want);
  for (const [t, want] of MV.keep) assert.equal(M.keepClass(t), want);
  for (const [t, want] of MV.prefix) assert.equal(M.oddPrefix(t), want);
});

test("marks: MAcc -> PartAcc -> build on hand-made sessions gives Python's report.artex, rows and campaigns", () => {
  const cfg = new Config();
  const t0 = 1794689000.0;
  const part = new A.PartAcc();
  const sessions = [];
  // the same sessions as artex._build_case (their marks are in the vectors)
  for (const [ent, sid, d] of MV.build.sessions) {
    sessions.push([ent, sid, d]);
    part.add(ent, "ip", sid, d, cfg);
  }
  const x = new A.XMarks(cfg.marks_extra_max);
  const ev = (source, ts, ip, device, marks, kind = "mark") => ({ source, ts, ip, actor: "", device, marks, ev_kind: kind });
  for (const e of [ev("mde_proc", t0 + 40, "", "web01", "w:i314!t7"), ev("dns", t0 + 90, "10.0.2.20", "", "n:artex-relay;p:artex"),
    ev("aks_audit", t0 + 95, "10.0.3.4", "", "n:artex-relay;p:artex"), ev("mde_proc", t0 + 45, "", "web01", "w:i322", "mark_id")]) x.addEvent(e);
  same(x.toTuple(), MV.build.x, "XMarks");
  const [blk, ips, camps] = A.build(part, x, cfg, { window: [t0, t0 + 3600], memberOf: new Map([["s1", "C1"]]),
    sources: { web: { agw: 7 } } });
  same(blk, MV.build.report, "report.artex");
  same(ips, MV.build.ips, "ips rows");
  same(camps, MV.build.campaigns, "campaigns");
  // the sessions' marks themselves come from MAcc (the reqs of artex._build_case)
  const reqs = [["w:i314!t7", 0, true], ["w:i322;l:i322|web01|C:\\x.txt", 30, true], ["n:artx_3f9a1c2e;w:i329!k", 60, true],
    ["q:artex_drop_1", 70, true]];
  const m = new A.MAcc(cfg.marks_ids_max);
  for (const [mk, dt, att] of reqs) m.add(mk, t0 + dt, "agw", "portal.contoso.test", att);
  same(m.finish(false), MV.build.sessions[0][2], "MAcc");
});

test("kql: validators, escaping and times equal Python's (R10, R13)", () => {
  const tryOf = (f, x) => { try { return f(x); } catch (e) { if (e.name !== "ValueError") throw e; return null; } };
  for (const [k, f] of [["ip", K.kqlIp], ["cidr", K.kqlCidr], ["worker", K.kqlWorker], ["token", K.kqlToken],
    ["str", K.kqlStr], ["time", K.kqlTime], ["iso", K.parseIso]]) {
    assert.ok(KV[k].length > 0);
    for (const [x, want] of KV[k]) assert.equal(tryOf(f, x), want, `${k} ${JSON.stringify(x)}`);
  }
});

test("kql: every export case gives Python's bytes and counts", () => {
  assert.ok(KV.exports.length >= 5);
  for (const c of KV.exports) {
    const [text, counts] = K.build(c.report, c.opts);
    assert.equal(text, c.text, c.name);
    same(counts, c.counts, c.name);
    assert.equal(K.exportKql(c.report, c.opts), c.text);
  }
  assert.equal(K.fileName("run-1"), "run-1.webprint.kql");
  assert.equal(K.fileName("bad\nrun"), "webprint.webprint.kql");
  assert.throws(() => K.build({}, { what: "nope" }), /--what/);
  assert.throws(() => K.build({}, { max_ips: 0 }), /--max-ips/);
});

test("kql: a hostile report never reaches the query text (ASCII only, every line a comment or a template line)", () => {
  const hostile = KV.exports.find((c) => c.name === "hostile");
  const text = K.exportKql(hostile.report, hostile.opts);
  assert.ok(/^[\x20-\x7e\n]*$/.test(text), "printable ASCII and newlines only");
  assert.ok(!text.includes("let ;"), "no injected statement");
  assert.ok(!text.includes("\n// x\n"), "no injected comment line");
  for (const line of text.split("\n")) assert.ok(!line.includes("\u2028"));
});

test("payload structure (pstat) and repeated parameter names (qpol) equal Python's on every case (R16, R30)", () => {
  assert.ok(RV.shapes4.length >= 60);
  for (const c of RV.shapes4) {
    assert.deepEqual(payloadShape4(c.path, c.rawq), c.out4, `pstat ${JSON.stringify(c.rawq).slice(0, 80)}`);
    assert.deepEqual(queryPollution(c.rawq), c.qpol, `qpol ${JSON.stringify(c.rawq).slice(0, 80)}`);
  }
  assert.deepEqual(qpolNames(0x10000 * 5 + 0x211, ["a", "b", "c"]), ["a", "c"]);
});

test("the packed S: pack_s / unpack_s equal Python's for every state, slot and missing code (R20)", () => {
  assert.ok(RV.packs_s.length > 40);
  for (const p of RV.packs_s) {
    assert.equal(RX.packS(p.block), p.sx, p.name || JSON.stringify(p.block));
    assert.deepEqual(RX.unpackS(p.sx), p.unpacked);
  }
  // S's counts in report.classify.counts.react
  const t = RX.tallyNew();
  const fired = RV.packs_s.find((p) => p.block && p.block.payload && p.block.payload.state === "fired" && p.block.payload.slot);
  RX.tallyAdd(t, 4, 0, fired.sx);
  assert.equal(t.s_fired, 1);
  assert.equal(t.slot_s, 1);
});

test("Application Gateway rule groups and actions (waf.agw_rule / agw_action); Detected never blocks (R32)", () => {
  assert.deepEqual(agwRule("Microsoft_DefaultRuleSet", "2.1", "942100", ""), ["DRS", "2.1", "SQLI", "942100", "DRS-2.1-SQLI-942100", true]);
  assert.deepEqual(agwRule("OWASP_CRS", "3.2", "949110", ""), ["CRS", "3.2", "BLOCKING", "949110", "CRS-3.2-BLOCKING-949110", true]);
  assert.deepEqual(agwRule("Microsoft_BotManagerRuleSet", "1.0", "Bot100100", ""), ["BotManager", "1.0", "BadBots", "Bot100100", "BotManager-1.0-BadBots-Bot100100", true]);
  assert.deepEqual(agwRule("Microsoft_DefaultRuleSet", "2.1", "99031001", ""), ["DRS", "2.1", "MS-ThreatIntel-SQLI", "99031001", "DRS-2.1-MS-ThreatIntel-SQLI-99031001", true]);
  assert.deepEqual(agwRule("Microsoft_DefaultRuleSet", "2.1", "123456", ""), ["DRS", "2.1", "GENERAL", "123456", "DRS-2.1-GENERAL-123456", false]);
  assert.deepEqual(agwRule("Microsoft_DefaultRuleSet", "2.1", "942100", "REQUEST-942-APPLICATION-ATTACK-SQLI"), ["DRS", "2.1", "SQLI", "942100", "DRS-2.1-SQLI-942100", true]);
  assert.deepEqual(agwAction("Detected"), ["block", "detection"]);
  assert.deepEqual(agwAction("Blocked"), ["block", "prevention"]);
  assert.deepEqual(agwAction("Matched"), ["anomalyscoring", ""]);
  const hit = (act, mode) => wafHit("h", 0, "t", "r", "p", mode, "DRS-2.1-SQLI-942100", "DRS", "2.1", "SQLI", "942100", act,
    "h", "/", [], "", "", [], [], "", "", 0, 0, "agwf");
  assert.equal(verdict([hit("block", "detection")]).blocked, false);
  assert.equal(verdict([hit("block", "prevention")]).blocked, true);
  assert.equal(verdict([hit("block", ""), hit("anomalyscoring", "prevention")]).blocked, true);
  assert.equal(verdict([hit("block", "detection"), hit("anomalyscoring", "prevention")]).blocked, false);
});

test("R40: no engine file compares a category with the literal afd / waf pair (FRONT_CATS / AFD_ONLY_CATS)", () => {
  const dir = join(here, "..", "src", "engine");
  const pat = /=== "(afd|waf)" \|\| [\w.]+ === "(afd|waf)"|\["afd", "waf"\]\.includes/;
  const bad = [];
  for (const f of readdirSync(dir).filter((n) => n.endsWith(".js") && n !== "config.js")) {
    readFileSync(join(dir, f), "utf8").split("\n").forEach((line, i) => { if (pat.test(line)) bad.push(`${f}:${i + 1}`); });
  }
  assert.deepEqual(bad, []);
});
