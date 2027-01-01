// engine/cisa.js against the frozen ARTEX vectors (design 11.9: the file `python -m webprint.rules
// vectors --write` copies here; the Python matcher and the SPL e2e assert the same cases) plus the
// port's own edge cases. Random records against webprint/cisa.py: tests/test_js_parity.py.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import {
  matcher, defaultMatcher, forCfg, Matcher, TABLES, merge, strengthOf, sessionStrength, bounded, fold, idNum,
  trieRegex, cell, CELL_RE, countSlice, status, recordSlot, countHits, suppressMap, applySuppress, storedKey, SLICE_CATEGORY,
} from "../src/engine/cisa.js";
import { pyLoads } from "../src/engine/pyjson.js";

const here = dirname(fileURLToPath(import.meta.url));
const VEC = JSON.parse(readFileSync(join(here, "fixtures", "cisa_vectors.json"), "utf8"));
const m = defaultMatcher();

test("vectors: written against the bundled table", () => {
  assert.equal(VEC.table, m.tag, "re-run `python -m webprint.rules vectors --write` after a table change");
  assert.equal(VEC.table_digest, m.digest);
  assert.ok(VEC.cases.length >= 59);
});

for (const c of VEC.cases) {
  test(`vector ${c.name}`, () => {
    // records as the engine reads them: JSON with Python's number types
    const rec = pyLoads(JSON.stringify(c.record));
    const r = m.evaluate(rec, c.source);
    const got = { slot: r.slot, roles: r.roles.join(";"), ioc: r.ioc, strength: r.strength, qualifies: r.qualifies,
                  clause: r.clause, attributed: r.attributed, shared_egress: r.shared_egress, claimed: r.claimed };
    assert.deepEqual(got, c.expect);
    assert.equal(m.slot(rec, c.source), c.expect.slot);
    assert.equal(m.cell(rec, c.source), c.expect.slot ? `${m.tag}|${c.expect.slot}` : "");
    assert.equal(merge(r.slot, r.roles), c.expect.ioc);
    assert.equal(m.roles(rec, c.source).join(";"), c.expect.roles);
    // a second pass (caches warm) gives the same answer
    assert.equal(m.slot(rec, c.source), c.expect.slot);
  });
}

test("table: counts of the r1v1 compile", () => {
  const t = TABLES.c261455;
  assert.equal(t.indicators.length, 454);
  const meta = m.meta();
  assert.equal(meta.tag, m.tag);
  assert.equal(meta.indicators, 454);
  assert.equal(meta.by_category.ip, 209);
  assert.equal(meta.by_category.hash, 86);
  assert.deepEqual(Object.keys(meta.rule), ["id", "title", "incident", "tlp", "author", "date", "modified", "level", "status"]);
  assert.deepEqual(t.indicators.filter((i) => i.shared_egress).map((i) => i.id),
    ["c261455:131", "c261455:138", "c261455:139", "c261455:140"]);
  t.indicators.forEach((i, k) => assert.equal(idNum(i.id), k + 1));
  assert.deepEqual(Object.keys(t.fields).sort(), ["aad_audit", "aad_signin", "afd", "agw", "agwf", "apim", "app", "graph", "kv", "mde_proc", "waf"]);
});

test("fold: ASCII only (no Unicode case mapping)", () => {
  assert.equal(fold("ArTeX-AGENT \u212a \u0130 \u017f"), "artex-agent \u212a \u0130 \u017f");
  assert.equal(fold("abc"), "abc");
});

test("boundaries: ipv4, hash, domain, token, escape-aware left edge", () => {
  const b = (s, n, mode, lb = true, rb = true) => { const i = s.indexOf(n); return bounded(s, i, i + n.length, mode, lb, rb); };
  assert.equal(b("x 38.244.50.120 y", "38.244.50.120", "ipv4"), true);
  assert.equal(b("138.244.50.120", "38.244.50.120", "ipv4"), false);
  assert.equal(b("1.38.244.50.120", "38.244.50.120", "ipv4"), false);
  assert.equal(b("38.244.50.1201", "38.244.50.120", "ipv4"), false);
  assert.equal(b("38.244.50.120.5", "38.244.50.120", "ipv4"), false);
  assert.equal(b("38.244.50.120./", "38.244.50.120", "ipv4"), true);
  assert.equal(b("ping%2038.244.50.120", "38.244.50.120", "ipv4"), true);
  assert.equal(b("https%3a%2f%2fxcai.pro", "xcai.pro", "domain"), true);
  assert.equal(b("myxcai.pro", "xcai.pro", "domain"), false);
  assert.equal(b("xcai.project", "xcai.pro", "domain"), false);
  assert.equal(b("a.xcai.pro.evil", "xcai.pro", "domain"), true);
  assert.equal(b("smartexpress", "artex", "token"), false);
  assert.equal(b("artex-agent", "artex", "token"), true);
  assert.equal(b("x_graph_overview", "graph_overview", "token_"), false);
  assert.equal(b("x-graph_overview(", "graph_overview", "token_"), true);
  assert.equal(b("ab12", "b12", "hash"), false);
  assert.equal(b("%3db12", "b12", "hash"), true);
  assert.equal(b("abc", "b", "substring"), true);
  assert.equal(b("--noformx", "--noform", "token", false, true), false);
  assert.equal(b("x--noform", "--noform", "token", false, true), true);
});

test("trie gate: yes exactly when a word occurs", () => {
  const words = ["artex", "artex-agent", "a.b", "x(y)", "llm \u9a71\u52a8", "\\path", "a/b"];
  const re = new RegExp(trieRegex(words));
  for (const w of words) assert.ok(re.test(`--${w}--`), w);
  for (const s of ["artx", "a-b", "xy", "llm", "path"]) assert.ok(!re.test(s), s);
});

test("cell: Python's text of field values", () => {
  assert.equal(cell(null), "");
  assert.equal(cell(true), "True");
  assert.equal(cell(pyLoads("1.0")), "1.0");
  assert.equal(cell(pyLoads("12345678901234567890")), "12345678901234567890");
  assert.equal(cell(pyLoads('{"b":1,"a":[1.5,"\u00e9",null,true]}')), '{"b":1,"a":[1.5,"\u00e9",null,true]}');
  // F3: U+0008 / U+2028 / U+2029 as Splunk's json_extract writes them; an escaped backslash stays
  assert.equal(cell({ a: "\u2028x\bq\\b\u2029" }), '{"a":"\\u2028x\\u0008q\\\\b\\u2029"}');
  assert.equal(cell(["\\\b"]), '["\\\\\\u0008"]');
  assert.equal(cell("\u2028raw"), "\u2028raw");
});

test("event: APIM header names, kept values, opaque values and XFF hops", () => {
  const rec = { category: "GatewayLogs", callerIpAddress: "198.51.100.9", properties: { url: "https://api.test/x",
    requestHeaders: { "X-Artx-Key": "k", "User-Agent": "ua", Authorization: "Bearer t", "X-Azure-Ref": "ref", "X-Forwarded-For": "1.2.3.4, 5.6.7.8" } } };
  const [tx, op, ips, sips] = m.event(rec, "apim");
  assert.deepEqual(tx, ["https://api.test/x", "X-Artx-Key", "User-Agent", "ua", "Authorization", "X-Azure-Ref", "X-Forwarded-For", "1.2.3.4, 5.6.7.8"]);
  assert.deepEqual(op, ["Bearer t"]);
  assert.deepEqual(ips, [["callerIpAddress", "198.51.100.9", "a"], ["xff", "1.2.3.4", "c"], ["xff", "5.6.7.8", "c"]]);
  assert.deepEqual(sips, []);
  assert.deepEqual(m.fields("nope"), []);
});

test("merge, strength, info", () => {
  assert.equal(merge("c261455:87;c261455:315", ["c261455:87@c", "c261455:2@a"]), "c261455:2@a;c261455:87@c;c261455:315");
  assert.equal(merge("c261455:280@a", ["c261455:280@c"]), "c261455:280@a");
  assert.equal(merge("c261455:9;c261455:10", []), "c261455:9;c261455:10", "no roles: the slot as it is");
  assert.equal(merge("", []), "");
  assert.equal(strengthOf([], ""), "");
  assert.equal(strengthOf([["ip", 2]], ""), "weak");
  assert.equal(strengthOf([["domain", 1]], ""), "medium");
  assert.equal(strengthOf([["domain", 1], ["ip", 1]], ""), "strong");
  assert.equal(strengthOf([["string", 2]], "medium"), "medium");
  assert.equal(strengthOf([["string", 2]], "strong"), "strong");
  assert.equal(sessionStrength({ ua: [1, 0, 0] }, ""), "strong");
  assert.equal(sessionStrength({ ip: [0, 0, 3], string: [0, 0, 0] }, ""), "weak");
  assert.equal(sessionStrength({}, ""), "");
  const inf = m.info("c261455:87@a;c261455:131@a;c261455:280@c;c261455:315;c261455:320", "afd");
  assert.deepEqual(inf.cats, [["ip", 2], ["string", 2], ["ua", 0]]);
  assert.equal(inf.attributed && inf.shared && inf.claimed, true);
  assert.equal(inf.strength, "strong");
  assert.equal(inf.ids[0], "c261455:320", "priority order: high first");
  assert.deepEqual(m.info("c261455:87", "afd").cats, [["ip", 1]]);
});

test("slice tags, status and the record slot (parser integration)", () => {
  const st = {};
  for (const tag of [m.tag, m.tag, "off", "", "c261455@ab12ab12ab12", 7]) countSlice(m, { category: SLICE_CATEGORY, webprintCisa: tag }, st);
  assert.deepEqual(st, { cisa_slices_on: 2, cisa_slices_off: 1, cisa_slices_untagged: 2, cisa_slices_stale: 1 });
  assert.equal(status(null, st), "off");
  assert.equal(status(m, {}), "on");
  assert.equal(status(m, { cisa_slices_on: 3 }), "on");
  assert.equal(status(m, { cisa_slices_off: 2 }), "off");
  assert.equal(status(m, st), "partial: some IR slices were fetched with the CISA macros off; text indicators not evaluated " +
    `(IR v1/v2 slices); indicators from another table revision ignored (engine ${m.tag})`);
  assert.equal(status(m, { cisa_slices_on: 1, cisa_bad_key: 2 }), "partial: malformed stored indicator keys ignored");
  // stored keys are validated, never re-matched; raw records are matched; suppression counts
  const s2 = {};
  const raw = VEC.cases[0];
  assert.equal(recordSlot(m, raw.record, raw.source, s2), raw.expect.slot);
  assert.equal(recordSlot(m, { ...raw.record, webprintCisa: "" }, raw.source, s2), "");
  assert.equal(recordSlot(m, { ...raw.record, webprintcisa: `${m.tag}|c261455:2` }, raw.source, s2), "c261455:2");
  assert.equal(recordSlot(m, { webprintCisa: "c261455@ab12ab12ab12|c261455:2" }, "afd", s2), "");
  assert.equal(recordSlot(m, { webprintCisa: "junk" }, "afd", s2), "");
  const sup = suppressMap([{ id: "c261455:315" }, { id: "c261455:320", sources: ["waf"] }]);
  assert.equal(recordSlot(m, raw.record, "afd", s2, sup), "c261455:320");
  assert.deepEqual(s2, { cisa_stale_key: 1, cisa_bad_key: 1, cisa_suppressed: 1 });
  assert.equal(applySuppress("c261455:315;c261455:320@a", "waf", sup, s2), "");
  // countHits: one record, its base ids (roles dropped) plus the extra ids, per source
  const s3 = {};
  countHits(s3, "afd", "", []);
  assert.deepEqual(s3, {});
  countHits(s3, "afd", "c261455:2;c261455:87@a", ["c261455:87", "c261455:90"]);
  countHits(s3, "waf", "c261455:2");
  assert.deepEqual(s3, { cisa_records: 2, cisa_records_afd: 1, "cisa_hit:c261455:2|afd": 1, "cisa_hit:c261455:87|afd": 1,
    "cisa_hit:c261455:90|afd": 1, cisa_records_waf: 1, "cisa_hit:c261455:2|waf": 1 });
  assert.equal(storedKey({}), null);
  assert.equal(storedKey({ webprintCisa: "" }), "");
});

test("validate: tag, digest, unknown ids, malformed values", () => {
  const tag = m.tag;
  assert.deepEqual(m.validate(""), ["", ""]);
  assert.deepEqual(m.validate(null), ["", ""]);
  assert.deepEqual(m.validate(`${tag}|c261455:87@a;c261455:2;c261455:999;c261455:2`), ["c261455:2;c261455:87@a", ""]);
  assert.deepEqual(m.validate("c261455@ffffffffffff|c261455:2"), ["", "digest"]);
  assert.deepEqual(m.validate(`c1@${m.digest.slice(0, 12)}|c1:2`), ["", "digest"]);
  for (const bad of ["c261455:2", `${tag}|`, `${tag}|c261455:2@c`, `${tag}|c261455:2;`, 7]) {
    assert.equal(m.validate(bad)[1], "bad", String(bad));
  }
  assert.ok(CELL_RE.test(`${tag}|c261455:315;c261455:320`));
});

test("describe: display fields of a hit id", () => {
  assert.deepEqual(m.describe("c261455:320@a"), { id: "c261455:320", list: "keywords_other", category: "ua",
    confidence: { host: "high", web: "high" }, value: "artex-agent", mode: "token", shared_egress: false });
  assert.equal(m.describe("c261455:131").shared_egress, true);
});

test("ipsetHit: the extras keep rule (I and S fields)", () => {
  const kv = VEC.cases.find((c) => c.name === "kv_write_listed_caller");
  assert.equal(m.ipsetHit(kv.record, "kv"), true);
  const claim = VEC.cases.find((c) => c.name === "kv_claim_ipaddr_slot");
  assert.equal(m.ipsetHit(claim.record, "kv"), true);
  assert.equal(m.ipsetHit({ category: "AuditEvent", callerIpAddress: "198.51.100.1", properties: {} }, "kv"), false);
});

test("slot-only IP fields: anchored, ASCII port ([0-9], as Splunk PCRE's \\d), brackets", () => {
  const ip = TABLES.c261455.ipset.v4[0];
  const rec = (v) => ({ category: "AdvancedHunting-DeviceProcessEvents", properties: { ProcessRemoteSessionIP: v } });
  const id = m.ipsetHit(rec(ip), "mde_proc") ? m.slot(rec(ip), "mde_proc") : "";
  assert.match(id, /@a$/);
  for (const v of [`[${ip}]:443`, ` ${ip} `]) assert.equal(m.slot(rec(v), "mde_proc"), id, v);
  for (const v of [`${ip}x`, `x${ip}`, `${ip}:`, `0${ip}`, `${ip}:\u0661\u0662`, `${ip}:4\u0663`]) {
    assert.equal(m.slot(rec(v), "mde_proc"), "", v);
    assert.equal(m.ipsetHit(rec(v), "mde_proc"), false, v);
  }
});

test("random tokens: no hits in text or opaque fields (fixed seed)", () => {
  let x = 0x9e3779b9;
  const rnd = () => { x ^= x << 13; x >>>= 0; x ^= x >>> 17; x ^= x << 5; x >>>= 0; return x; };
  const A = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
  let hits = 0;
  for (let k = 0; k < 2000; k++) {
    let s = "";
    for (let j = 0; j < 2048; j++) s += A[rnd() & 63];
    const rec = { category: "AppServiceHTTPLogs", properties: { CsUriQuery: k % 2 ? s : "", Cookie: k % 2 ? "" : s } };
    if (m.slot(rec, "app")) hits++;
  }
  assert.equal(hits, 0);
});

test("matcher(): one table per run, from cisa_rules", () => {
  const m2 = new Matcher(TABLES.c261455);
  const c = VEC.cases[0];
  assert.equal(m2.slot(c.record, c.source), c.expect.slot);
  assert.equal(matcher([]), null);
  assert.equal(matcher(null), null);
  assert.equal(forCfg({ cisa_rules: [] }), null);
  assert.equal(forCfg({ cisa_rules: ["c261455"] }), m);
  assert.throws(() => matcher(["c1"]), /unknown CISA rule/);
  assert.throws(() => matcher(["c261455", "c1"]), /exactly one/);
});

test("F4: the occurrence scan equals the per-needle scan (needles spliced at random)", () => {
  let x = 0x2545f491;
  const rnd = () => { x ^= x << 13; x ^= x >>> 17; x ^= x << 5; return (x >>> 0) / 4294967296; };
  const alpha = "abcdefghijklmnopqrstuvwxyz0123456789-._/%:=@ ";
  for (const opq of [false, true]) {
    const needles = opq ? m.opaque : m.gated;
    for (let t = 0; t < 3000; t++) {
      let s = "";
      const parts = Math.floor(rnd() * 7);
      for (let k = 0; k < parts; k++) {
        const len = Math.floor(rnd() * 13);
        for (let j = 0; j < len; j++) s += alpha[Math.floor(rnd() * alpha.length)];
        if (rnd() < 0.7) s += needles[Math.floor(rnd() * needles.length)];
      }
      const want = (opq ? m.ogate : m.gate).test(s) ? [...m._scan(s, needles)].sort() : [];
      const got = [...m._scanAt(s, opq ? m._oscan : m._gscan)].sort();
      assert.deepEqual(got, want, s);
    }
  }
});

test("fold: an ASCII string lower-cases natively, a non-ASCII one only A-Z and fold_extra", () => {
  assert.equal(fold("ArTeX-AGENT/1.3"), "artex-agent/1.3");
  assert.equal(fold("\u00c9A\u212a"), "\u00c9a\u212a");
  assert.equal(fold("\u00c9A\u212a", m._fx), "\u00c9ak");
});

test("F1: a campaign signature's P never names the CISA indicator pattern", async () => {
  const { sigAttack, CISA_PATTERN } = await import("../src/engine/patterns.js");
  const ms = [{ id: CISA_PATTERN, family: "attack", score: 0.9 }, { id: "agentic_attack", family: "attack", score: 0.8 }];
  assert.equal(sigAttack(ms).id, "agentic_attack");
  assert.equal(sigAttack(ms.slice(0, 1)), null);
  assert.equal(sigAttack([{ id: "x", family: "benign", score: 1 }]), null);
});

test("review: report.cisa.indicators carry the table's shared_egress flag", async () => {
  const { fillIndicators } = await import("../src/engine/cisa.js");
  const rc = { _per_source: new Map([["c261455:131", { afd: 1 }], ["c261455:87", { kv: 2 }]]) };
  fillIndicators(rc, m, new Map());
  assert.deepEqual(rc.indicators.map((x) => [x.id, x.shared_egress]), [["c261455:87", false], ["c261455:131", true]]);
});

test("F2: a shared-egress address mentioned in text is weak; a listed one medium", () => {
  assert.equal(m.info("c261455:131", "afd").strength, "weak");
  assert.equal(m.info("c261455:87", "afd").strength, "medium");
  assert.equal(m.info("c261455:131;c261455:296", "afd").strength, "medium");
});

// ---- wp-r18-v1: the packaged table is encoded (src/engine/r18.js, webprint/rules/compile.py)
import { r18, decodeTable, encodeTable, R18_ENCODING } from "../src/engine/r18.js";
import { dumps } from "../src/engine/pyjson.js";
import { createHash } from "node:crypto";
import { execFileSync } from "node:child_process";

const REPO = join(here, "..", "..", "..");
const RAW = JSON.parse(readFileSync(join(here, "..", "src", "engine", "generated", "cisa_c261455.json"), "utf8"));
const R18_FIXTURES = ["", "a", "Zz", "0123456789", "1.2.3.4", "a~b.c", "x\ny\t", "\u00e9t\u00e9 \u4e2d\u6587", "\u{1f600}ab", "\u212a\u017f", ["$", "{jndi:"].join(""), "ARTEX/UNTRUSTED_OUTPUT"];
const py = (code) => execFileSync("python3", ["-c", code], { cwd: REPO, encoding: "utf8", maxBuffer: 1 << 26 });

test("r18: self-inverse, length-preserving, wrapper shape", () => {
  for (const s of R18_FIXTURES) { assert.equal(r18(r18(s)), s); assert.equal([...r18(s)].length, [...s].length); }
  assert.equal(r18("Ab9.~"), ".~4oN");
  assert.deepEqual(Object.keys(RAW).sort(), ["digest", "encoding", "prefix", "table"]);
  assert.equal(RAW.encoding, R18_ENCODING);
  assert.throws(() => decodeTable({ ...RAW, encoding: "rot13" }), /unknown CISA table encoding/);
  assert.deepEqual(decodeTable(encodeTable(TABLES.c261455)), TABLES.c261455);
});

test("r18: JS equals Python on the fixtures", () => {
  const got = JSON.parse(py(`import json,sys; from webprint.rules.compile import r18; print(json.dumps([r18(s) for s in json.loads(sys.argv[1])]))`.replace("sys.argv[1]", JSON.stringify(JSON.stringify(R18_FIXTURES)))));
  assert.deepEqual(got, R18_FIXTURES.map(r18));
});

test("decoded table: digest is the sha256 of the plaintext, TABLES is decoded once", () => {
  const t = TABLES.c261455;
  assert.equal(TABLES.c261455, t, "cached");
  const { digest, ...rest } = t;
  assert.equal(createHash("sha256").update(dumps(rest, { item: ",", key: ":" }), "utf8").digest("hex"), digest);
  assert.equal(digest, RAW.digest);
  assert.equal(t.prefix, "c261455");
});

test("decoded table deep-equals Python's compiled TABLE, key order included", () => {
  const text = py("import json; from webprint.rules.compiled.c261455 import TABLE; print(json.dumps(TABLE, ensure_ascii=False, sort_keys=True))");
  assert.equal(JSON.stringify(TABLES.c261455), JSON.stringify(JSON.parse(text)));
});

test("encoded file: no indicator value of 6+ characters in plaintext", () => {
  const text = readFileSync(join(here, "..", "src", "engine", "generated", "cisa_c261455.json"), "utf8");
  const leaks = TABLES.c261455.indicators.map((i) => i.value).filter((v) => [...v].length >= 6 && text.includes(v));
  // the clause_strength key UNTRUSTED_OUTPUT is a table key (keys are not encoded)
  assert.deepEqual(leaks, ["UNTRUSTED_OUTPUT"]);
});
