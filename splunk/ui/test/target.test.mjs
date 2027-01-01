// Targeted runs (splunk/DESIGN.md 22): the target grammar, the SPL text built from it (and the
// injection attempts it must refuse), the view filter and its spoofing cases, the targeted Splunk
// and demo sources, the engine-worker detect / planIr / runs / lookup methods, and a targeted run
// of the demo IR (FULL CHAIN for 203.0.113.150; the state is left unchanged).
// tests/test_js_parity.py compares targeted runs byte for byte with Python.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, existsSync, readdirSync } from "node:fs";
import { createHash } from "node:crypto";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import {
  Target, TargetError, parseTargets, splitItems, MIN_PREFIX, SEARCH_MIN_PREFIX, MAX_TARGETS, NOT_EVALUATED, PARTIAL,
  WITHOUT_BASELINE,
} from "../src/engine/target.js";
import { FLAG_BIT } from "../src/engine/route.js";
import { Config } from "../src/engine/config.js";
import { runPlan } from "../src/engine/plan.js";
import { recordsOf } from "../src/engine/records.js";
import { HEADER, SENTINEL, SCHEMA, parseIr } from "../src/engine/ir.js";
import { EngineSession, engineMethods } from "../src/engine/index.js";
import { lookupReport, parseQuery } from "../src/engine/lookup.js";
import { canonical } from "../src/engine/pyjson.js";
import {
  expandMacros, targetTerms, targetWhere, targetWebSearch, targetCensusSearch, irSearch, censusSearch, extrasCensusSearch, targetRowKeep, targetRowIps,
  TARGET_CIDR_RE,
} from "../src/ingest/spl.js";
import { SplunkSource } from "../src/ingest/splunk.js";
import { SplunkClient } from "../src/ingest/rest.js";
import { collect } from "../src/ingest/collect.js";
import { makePlan } from "../src/ingest/plan.js";
import { DemoSource } from "../src/ingest/demo.js";
import { runSlice } from "../src/ingest/source.js";

const here = dirname(fileURLToPath(import.meta.url));
const ROOT = join(here, "..", "..", "..");
const DEMO = join(ROOT, "docs", "demo", "data");
const VECTORS = join(ROOT, "tests", "fixtures", "ir", "vectors.json");
const sha = (s) => createHash("sha256").update(s).digest("hex");
const dec = new TextDecoder();

// ------------------------------------------------------------------------------- grammar

test("target grammar: normalised CIDRs, sorted; the query as given", () => {
  const r = parseTargets(splitItems(" 203.0.113.150 , 2001:DB8:5:0:0:0:0:96/64\t198.51.100.7/24 203.0.113.150 "));
  assert.deepEqual(r.errors, []);
  assert.deepEqual(r.cidrs, ["198.51.100.0/24", "203.0.113.150/32", "2001:db8:5::/64"]);
  assert.deepEqual(r.query, ["203.0.113.150", "2001:DB8:5:0:0:0:0:96/64", "198.51.100.7/24", "203.0.113.150"]);
  assert.deepEqual(parseTargets(["2001:db8:0:0:1:0:0:1"]).cidrs, ["2001:db8::1:0:0:1/128"]);
  assert.deepEqual(parseTargets(["1::2:3:4:5:6:7"]).cidrs, ["1:0:2:3:4:5:6:7/128"]);
  assert.deepEqual(parseTargets(["10.1.2.3/16"]).cidrs, ["10.1.0.0/16"]);
  assert.deepEqual(parseTargets(["10.1.2.3/024"]).cidrs, ["10.1.2.0/24"]);
  assert.deepEqual(parseTargets(["::/48"], MIN_PREFIX).cidrs, ["::/48"]);
  // v4 before v6, then network, then prefix
  assert.deepEqual(parseTargets(["2001:db8::1", "9.9.9.9", "9.9.0.0/16", "9.9.9.0/24"]).cidrs,
    ["9.9.0.0/16", "9.9.9.0/24", "9.9.9.9/32", "2001:db8::1/128"]);
  assert.deepEqual(splitItems("a,,b \n c"), ["a", "b", "c"]);
});

test("target grammar: every error code", () => {
  const code = (items, mp) => parseTargets(items, mp).errors.map((e) => e.code);
  assert.deepEqual(parseTargets([]).errors, [{ item: "", code: "empty" }]);
  assert.deepEqual(code(["  "]), ["empty"]);
  assert.deepEqual(code(["1".repeat(50)]), ["too_long"]);
  assert.deepEqual(code(["1.2.3.4%eth0", "[::1]", "1.2.3.4:80".replace(":", " "), "fe80::1%1"]), ["chars", "chars", "chars", "chars"]);
  assert.deepEqual(code(["1.2.3.4/", "1.2.3.4/33", "::1/129", "1.2.3.4/1/2", "1.2.3.4/x", "1.2.3.4/1234"]),
    ["prefix", "prefix", "prefix", "prefix", "chars", "prefix"]);
  assert.deepEqual(code(["01.2.3.4", "1.2.3", "256.1.1.1", "1.2.3.4.5", "::ffff:1.2.3.4", "1:2:3:4:5:6:7:8:9",
    "1::2::3", ":1:2", "12345::1", "abc", "1:2:3:4:5:6:7:8::"]),
    ["address", "address", "address", "address", "mapped", "address", "address", "address", "address", "address", "address"]);
  // IPv4-mapped IPv6 in any spelling is `mapped` (review F1): its normalised text would be dotted,
  // which the SPL builders refuse, and the engine keys an IPv4 client by its IPv4 text
  assert.deepEqual(code(["::ffff:102:304", "0:0:0:0:0:ffff:cb00:7196", "::FFFF:CB00:7196/120", "::ffff:0:0/96",
    "0:0:0:0:0:ffff:1.2.3.4", "::ffff:203.0.113.150"]), Array(6).fill("mapped"));
  assert.deepEqual(code(["::1.2.3.4", "::fffe:1.2.3.4"]), ["address", "address"]);
  assert.deepEqual(code(["::ffff:0:0/95", "::fffe:102:304", "1::ffff:102:304"]), []);
  assert.deepEqual(code(["::ffff:102:304"], SEARCH_MIN_PREFIX), ["mapped"]);
  assert.deepEqual(code(["1.2.0.0/15", "2001:db8::/47"]), ["too_broad", "too_broad"]);
  assert.deepEqual(code(["1.0.0.0/8", "2001:db8::/32"], SEARCH_MIN_PREFIX), []);
  assert.deepEqual(code(["1.0.0.0/7"], SEARCH_MIN_PREFIX), ["too_broad"]);
  const many = Array.from({ length: MAX_TARGETS + 2 }, (_, i) => `10.0.0.${i}`);
  const r = parseTargets([...many, "10.0.0.0"]);
  assert.equal(r.cidrs.length, MAX_TARGETS);
  assert.deepEqual(r.errors.map((e) => e.code), ["too_many"]);
  assert.equal(r.errors[0].item, `10.0.0.${MAX_TARGETS}`);
});

test("target grammar: injection attempts never parse and never reach SPL", () => {
  const evil = ["1.2.3.4\" | delete", "1.2.3.4 OR *", "1.2.3.4\nindex=*", "`webprint_base`", "1.2.3.4`x`", "1.2.3.4)",
    "*", "1.2.3.4|delete", "$x$", "1.2.3.4\u2028OR", "\"1.2.3.4\"", "1.2.3.4/32 | collect", "1.2.3.4;", "1.2.3.4\\",
    "1.2.3.4\r\n| delete", "TERM(1.2.3.4)", "1.2.3.4 [search *]", "１.2.3.4"];
  for (const s of evil) {
    assert.throws(() => Target.parse(splitItems(s)), (e) => e instanceof TargetError && e.name === "TargetError" &&
      Array.isArray(e.errors) && e.errors.length > 0 && e.detail.errors === e.errors, s);
    assert.throws(() => Target.parse([s]), TargetError, s);
  }
  // the SPL builders take normalised CIDRs only (defence in depth)
  for (const bad of [["1.2.3.4"], ["1.2.3.4/32\" | delete"], ["1.2.3.4/32 OR *"], ["`m`/32"], ["1.2.3.4/32\n"], [],
    ["2001:DB8::/64"], [""], [7], "1.2.3.4/32"]) {
    for (const f of [targetTerms, targetWhere, targetWebSearch, targetCensusSearch]) assert.throws(() => f(bad), Error, JSON.stringify(bad));
    if (Array.isArray(bad) && bad.length) assert.throws(() => irSearch("web", null, { target: bad }), Error, JSON.stringify(bad));
  }
  // every CIDR the grammar produces passes the SPL check
  for (const c of parseTargets(["1.2.3.4", "1.2.3.0/24", "2001:db8::1", "2001:db8::/48", "::/128"]).cidrs) assert.match(c, TARGET_CIDR_RE);
});

test("target: B_XFF is route.FLAG_BIT.xff_spoof; constants", () => {
  const t = Target.parse(["203.0.113.150"]);
  assert.equal(t.claims({ client_ip: "", xff: "203.0.113.150", flags: FLAG_BIT.xff_spoof }), true);
  assert.equal(t.claims({ client_ip: "", xff: "203.0.113.150", flags: 0 }), false);
  assert.deepEqual([...NOT_EVALUATED], ["cluster", "emerging", "vanished", "drift", "archetype_status", "learn"]);
  assert.deepEqual([...PARTIAL], ["campaign", "motifs", "batch_popularity", "related", "waf_then_success", "distributed", "origin_join", "ips_population"]);
});

test("target: keep, keepEntity, coversNet, contains, payload, report", () => {
  const t = Target.parse(["203.0.113.150", "198.51.100.0/24", "2001:db8:5::/64"], [1797206400, 1797292800]);
  assert.equal(t.keep({ kind: "ip", entity: "ip:203.0.113.150" }), true);
  assert.equal(t.keep({ kind: "ip", entity: "ip:203.0.113.150|python-httpx" }), true);
  assert.equal(t.keep({ kind: "ip", entity: "ip:203.0.113.151" }), false);
  assert.equal(t.keep({ kind: "ip", entity: "ip:2001:db8:5::96" }), true);
  assert.equal(t.keep({ kind: "net", entity: "net:198.51.100.0/24" }), true);
  assert.equal(t.keep({ kind: "net", entity: "net:203.0.113.0/24" }), false);        // not wholly inside
  assert.equal(t.keep({ kind: "net", entity: "net:AS13335" }), false);
  assert.equal(t.keep({ kind: "net", entity: "net:2001:db8:5::/64" }), true);
  for (const k of ["key", "user", "origin"]) assert.equal(t.keep({ kind: k, entity: `${k}:203.0.113.150` }), false);
  assert.equal(t.keepEntity("ip:198.51.100.9"), true);
  assert.equal(t.keepEntity("user:x"), false);
  assert.equal(t.contains("203.0.113.150:443"), true);
  assert.equal(t.contains("[2001:db8:5::1]:443"), true);
  assert.equal(t.contains(""), false);
  assert.equal(t.coversNet("garbage"), false);
  const p = t.payload();
  assert.deepEqual(p, { cidrs: ["198.51.100.0/24", "203.0.113.150/32", "2001:db8:5::/64"],
    query: ["203.0.113.150", "198.51.100.0/24", "2001:db8:5::/64"], window: [1797206400, 1797292800] });
  assert.deepEqual(Target.fromPayload(JSON.parse(JSON.stringify(p))).payload(), p);
  const rep = t.report(new Map([["target_requests", 5], ["target_other_requests", 7]]),
    [{ entity: "net:198.51.100.0/24", kind: "net" }, { entity: "ip:203.0.113.150", kind: "ip" }, { entity: "net:198.51.100.0/24", kind: "net" }]);
  assert.deepEqual(rep, { version: 1, query: p.query, cidrs: p.cidrs,
    window: { start: "2026-12-14T00:00:00Z", end: "2026-12-15T00:00:00Z" }, requests: 5, other_requests: 7,
    claimed_requests: 0, sessions: 3, nets: ["net:198.51.100.0/24"], not_evaluated: [...NOT_EVALUATED], partial: [...PARTIAL],
    baseline: "used", without_baseline: [] });
  assert.equal(Target.parse(["1.2.3.4"]).report({}, []).window, null);
  // without a baseline (22.12): the same keys in the same order as Python
  const cold = t.report({}, [], false);
  assert.deepEqual(Object.keys(cold), Object.keys(rep));
  assert.equal(cold.baseline, "none");
  assert.deepEqual(cold.without_baseline, ["outlier", "seen_before", "novelty", "rarity", "origin_bypass", "motif_novelty",
    "extras_novelty", "learned_prototypes", "archetype", "campaign_history", "completeness_baseline"]);
  assert.deepEqual(cold.without_baseline, [...WITHOUT_BASELINE]);
  assert.ok(Object.isFrozen(WITHOUT_BASELINE));
});

// ----------------------------------------------------------------------------- SPL text

test("targeted SPL: terms, exact filter, web and census searches", () => {
  assert.equal(targetTerms(["203.0.113.150/32"]), "(TERM(203.0.113.150*))");
  assert.equal(targetTerms(["203.0.113.0/24", "203.0.113.128/25", "203.0.0.0/20", "203.0.113.7/32"]),
    "(TERM(203.0.113.*) OR TERM(203.0.*) OR TERM(203.0.113.7*))");
  // IPv6 has no term, not even for one address: a log may spell it expanded, with leading zeros
  // or in upper case, and one TERM matches only one spelling (review F2)
  assert.equal(targetTerms(["2001:db8:5::96/128"]), "");
  assert.equal(targetTerms(["203.0.113.150/32", "2001:db8:5::96/128"]), "");
  assert.equal(targetCensusSearch(["2001:db8:5::96/128"]), censusSearch());
  assert.ok(!targetWebSearch(["2001:db8:5::96/128"]).includes("TERM("));
  assert.equal(targetTerms(["203.0.113.150/32", "2001:db8:5::/64"]), "");
  assert.equal(targetWhere(["203.0.113.150/32", "2001:db8:5::/64"]),
    'where isnotnull(mvfilter(cidrmatch("203.0.113.150/32", wp_ips) OR cidrmatch("2001:db8:5::/64", wp_ips)))');
  assert.equal(targetWebSearch(["203.0.113.150/32"]),
    "`webprint_base` `webprint_web_terms` (TERM(203.0.113.150*)) | `webprint_ir_web_body` | `webprint_target_ips` | " +
    'where isnotnull(mvfilter(cidrmatch("203.0.113.150/32", wp_ips))) `webprint_ir_tail`');
  assert.equal(targetWebSearch(["2001:db8:5::/64"]),
    "`webprint_base` `webprint_web_terms` | `webprint_ir_web_body` | `webprint_target_ips` | " +
    'where isnotnull(mvfilter(cidrmatch("2001:db8:5::/64", wp_ips))) `webprint_ir_tail`');
  assert.equal(targetCensusSearch(["203.0.113.150/32"]),
    "| tstats count where `webprint_base` (TERM(203.0.113.150*)) by _time span=1h | eval t=_time | fields t count");
  assert.equal(targetCensusSearch(["2001:db8:5::/64"]), censusSearch());
  assert.equal(irSearch("web", null, { target: ["203.0.113.150/32"] }), targetWebSearch(["203.0.113.150/32"]));
  assert.equal(irSearch("extras", null, { target: ["203.0.113.150/32"] }), irSearch("extras"));
  assert.equal(irSearch("web", null, { target: [] }), irSearch("web"));
  assert.equal(censusSearch(null, { target: ["203.0.113.150/32"] }), targetCensusSearch(["203.0.113.150/32"]));
});

function macrosConf() {
  const defs = {};
  let name = null;
  for (const line of readFileSync(join(ROOT, "splunk", "app", "webprint", "default", "macros.conf"), "utf8").split("\n")) {
    const m = /^\[(.+)\]$/.exec(line);
    if (m) { name = m[1]; continue; }
    if (name && line.startsWith("definition = ")) defs[name] = line.slice(13);
  }
  return defs;
}

test("targeted SPL: expands fully with the generated macros; the plain web search is unchanged", (t) => {
  const defs = macrosConf();
  if (!defs.webprint_target_ips) return t.skip("macros.conf has no webprint_target_ips yet");
  const c = ["203.0.113.150/32", "198.51.100.23/32"];
  const web = irSearch("web", defs, { target: c });
  const v6 = irSearch("web", defs, { target: ["203.0.113.150/32", "2001:db8:5::96/128"] });
  assert.ok(!v6.includes("`") && !v6.includes("TERM("), "an IPv6 target drops the prefilter");
  assert.ok(!web.includes("`"), "fully expanded");
  const plain = irSearch("web", defs);
  const base = expandMacros("`webprint_base` `webprint_web_terms`", defs);
  const body = expandMacros("`webprint_ir_web_body`", defs), tail = expandMacros("`webprint_ir_tail`", defs);
  assert.equal(plain, `${base} | ${body} ${tail}`);
  assert.equal(web, `${base} ${targetTerms(c)} | ${body} | ${expandMacros("`webprint_target_ips`", defs)} | ${targetWhere(c)} ${tail}`);
  assert.ok(!censusSearch(defs, { target: c }).includes("`"));
});

const slotRow = (cat, vals) => {
  const fields = SCHEMA.web[cat].fields;
  const row = new Array(HEADER.length).fill("");
  row[0] = cat;
  for (const [k, v] of Object.entries(vals)) row[fields.indexOf(k) + 1] = v;
  return row;
};

test("target_row_keep: the SPL superset filter on IR rows", () => {
  const c = ["203.0.113.150/32", "2001:db8:5::/64"];
  assert.equal(targetRowKeep(slotRow("afd", { clientip: "203.0.113.150", socketip: "9.9.9.9" }), c), true);
  assert.equal(targetRowKeep(slotRow("afd", { clientip: "9.9.9.9", socketip: "203.0.113.150:5555" }), c), true);
  assert.equal(targetRowKeep(slotRow("waf", { clientip: "1.1.1.1", socketip: "2.2.2.2" }), c), false);
  assert.equal(targetRowKeep(slotRow("apim", { calleripaddress: "203.0.113.150" }), c), true);
  const hdr = JSON.stringify([["Host", "x"], ["X-Forwarded-For", "10.0.0.1, 203.0.113.150:80"]]);
  assert.deepEqual(targetRowIps(slotRow("apim", { calleripaddress: "4.4.4.4", requestheaders: hdr })), ["4.4.4.4", "10.0.0.1", "203.0.113.150"]);
  assert.equal(targetRowKeep(slotRow("apim", { calleripaddress: "4.4.4.4", requestheaders: hdr }), c), true);
  assert.equal(targetRowKeep(slotRow("app", { cip: "[2001:db8:5::96]:443" }), c), true);
  assert.equal(targetRowKeep(slotRow("app", { cip: "2001:db8:6::96" }), c), false);
  assert.equal(targetRowKeep(["kv", ...new Array(HEADER.length - 1).fill("")], c), true);
  assert.equal(targetRowKeep(["~drop", ...new Array(HEADER.length - 1).fill("")], c), true);
});

test("vectors.json target: split, parse, spl and keep_row equal Python", (t) => {
  if (!existsSync(VECTORS)) return t.skip("no vectors.json");
  const v = JSON.parse(readFileSync(VECTORS, "utf8")).target;
  if (!v) return t.skip("vectors.json has no target section yet (python -m webprint.ir vectors)");
  for (const [text, want] of v.split || []) assert.deepEqual(splitItems(text), want, JSON.stringify(text));
  for (const [items, want] of v.parse || []) assert.deepEqual(parseTargets(items), want, JSON.stringify(items));
  for (const [items, want] of v.parse_search || []) assert.deepEqual(parseTargets(items, SEARCH_MIN_PREFIX), want, JSON.stringify(items));
  for (const [cidrs, want] of v.spl || []) {
    assert.deepEqual({ terms: targetTerms(cidrs), where: targetWhere(cidrs), web: targetWebSearch(cidrs),
      census: targetCensusSearch(cidrs) }, want, JSON.stringify(cidrs));
  }
  for (const [row, cidrs, want] of v.keep_row || []) assert.equal(targetRowKeep(row, cidrs), want, JSON.stringify(row));
});

// --------------------------------------------------------------- the view filter (engine)

const irText = (rows) => HEADER.join(",") + "\n" + rows.map((r) => r.map((s) => (/[,"\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s)).join(",")).join("\n") + "\n";
const afd = (i, clientip, socketip) => slotRow("afd", { time: `2026-12-14T10:00:${String(i).padStart(2, "0")}Z`,
  resourceid: "/subscriptions/s/resourcegroups/g/providers/microsoft.cdn/profiles/fd", trackingreference: `ref${i}`,
  httpmethod: "GET", requesturi: `https://www.example.test/p${i}`, hostname: "www.example.test", useragent: "curl/8.0",
  clientip, socketip, httpstatuscode: "200" });

test("view filter: the socket IP decides; spoofed claims are counted, never attributed", () => {
  const cfg = new Config();
  const rows = [];
  for (let k = 0; k < 8; k++) {
    rows.push(afd(4 * k + 1, "203.0.113.150", "203.0.113.150"));      // the target
    rows.push(afd(4 * k + 2, "198.51.100.1", "203.0.113.150"));       // the target forging clientIp: still the target
    rows.push(afd(4 * k + 3, "203.0.113.150", "198.51.100.9"));       // someone claiming to be the target: claimed
    rows.push(afd(4 * k + 4, "198.51.100.2", "198.51.100.2"));        // someone else
  }
  const recs = () => [...recordsOf([irText(rows)])];
  const full = runPlan(recs(), cfg);
  const t = Target.parse(["203.0.113.150"]);
  const run = runPlan(recs(), cfg, { target: t });
  assert.equal(run.target, t);
  assert.deepEqual([...run].map((a) => a.entity), ["ip:203.0.113.150"]);
  assert.equal(run.parse_stats.target_requests, 16);
  assert.equal(run.parse_stats.target_other_requests, 16);
  assert.equal(run.parse_stats.target_claimed_requests, 8);
  assert.equal(full.parse_stats.target_requests, undefined);
  const mine = [...full].find((a) => a.entity === "ip:203.0.113.150");
  assert.equal([...run][0].requests, mine.requests);
  assert.throws(() => runPlan([], cfg, { purpose: "baseline", target: t }), /baseline/);
  // the attacker is kept when targeted, the forger is not
  const r2 = runPlan(recs(), cfg, { target: Target.parse(["198.51.100.9"]) });
  assert.deepEqual([...r2].map((a) => a.entity), ["ip:198.51.100.9"]);
  assert.equal(r2.parse_stats.target_claimed_requests, undefined);
});

// ------------------------------------------------------------------------ Splunk source

const CSRF = "tok";
const T0 = 1797206400;
const IR = (label) => HEADER.join(",") + "\n" + `${label},2026-12-14T10:00:00Z,r1` + ",".repeat(HEADER.length - 3) + "\n" +
  SENTINEL + ",".repeat(HEADER.length - 1) + "\n";

function fakeSplunk() {
  const searches = [];
  const fetchImpl = async (url, init = {}) => {
    const form = init.body ? Object.fromEntries(new URLSearchParams(init.body)) : {};
    if (url.includes("search/v2/jobs/export")) {
      searches.push(form.search);
      if (/tstats/.test(form.search) || /webprint_(extras_)?census/.test(form.search)) return new Response(`t,count\n${T0},10\n${T0 + 3600},5\n`);
      if (/webprint_skew/.test(form.search)) return new Response("count,p01,p99,max,min\n10,-3,20,40,-5\n");
      return new Response(IR(/webprint_ir_extras/.test(form.search) ? "kv" : "afd"));
    }
    return new Response("not found", { status: 404 });
  };
  return { searches, client: new SplunkClient({ csrf: CSRF, fetchImpl, backoffMs: 1, pollMs: 1 }) };
}

test("SplunkSource: targeted census and web search, unfiltered extras, target on web slices", async () => {
  const f = fakeSplunk();
  const src = new SplunkSource({ irJobs: false, edgePad: false, client: f.client });
  const cidrs = ["203.0.113.150/32"];
  const got = await collect(src, { earliest: T0, latest: T0 + 7200, target: cidrs }, { purpose: "live" });
  assert.deepEqual(got.plan.target, cidrs);
  for (const s of got.plan.slices) assert.deepEqual(s.target, s.kind === "web" ? cidrs : undefined);
  const census = f.searches.find((s) => /tstats/.test(s));
  assert.match(census, /TERM\(203\.0\.113\.150\*\)/);
  const web = f.searches.filter((s) => /webprint_ir_web_body/.test(s));
  assert.ok(web.length >= 1);
  for (const s of web) assert.match(s, /cidrmatch\("203\.0\.113\.150\/32", wp_ips\)/);
  const extras = f.searches.filter((s) => /webprint_ir_extras/.test(s));
  assert.ok(extras.length >= 1);
  for (const s of extras) assert.doesNotMatch(s, /TERM|cidrmatch/);
  // review F4: the extras are fetched whole, so a targeted plan counts their events
  assert.ok(f.searches.includes(extrasCensusSearch()), "the extras census ran");
  assert.equal(got.plan.extrasEvents, 15);
  // untargeted plans are unchanged
  const g = fakeSplunk();
  const plain = await collect(new SplunkSource({ irJobs: false, edgePad: false, client: g.client }), { earliest: T0, latest: T0 + 7200 }, { purpose: "live" });
  assert.equal(plain.plan.target, undefined);
  assert.ok(g.searches.every((s) => !/TERM|cidrmatch|tstats count where/.test(s)));
  // a full live window counts its extras too (inside its census; shown apart, PERFORMANCE.md "Memory guard")
  assert.equal(plain.plan.extrasEvents, 15);
  assert.equal(plain.plan.liveEstRows, plain.plan.estRows, "a full window's census already holds the extras");
  assert.equal(got.plan.liveEstRows, got.plan.estRows + got.plan.extrasEstRows, "a targeted plan adds the extras it fetches whole");
  await assert.rejects(src.plan({ purpose: "baseline", earliest: T0, latest: T0 + 60, target: cidrs }), /baseline/);
  // the plan id depends on the target
  const ctx = { census: [[T0, 10]], pad: 60 };
  assert.notEqual(makePlan({ purpose: "live", earliest: T0, latest: T0 + 3600 }, ctx).id,
    makePlan({ purpose: "live", earliest: T0, latest: T0 + 3600, target: cidrs }, ctx).id);
});

// ------------------------------------------------------------------------- demo source

const demoFetch = () => {
  const names = new Set(readdirSync(DEMO));
  return async (url) => {
    const name = url.slice("demo/data/".length);
    if (!names.has(name)) return new Response("nope", { status: 404 });
    return new Response(new Uint8Array(readFileSync(join(DEMO, name))));
  };
};

test("DemoSource: a targeted plan keeps only the target's web rows, extras whole", async (t) => {
  if (!existsSync(join(DEMO, "manifest.json"))) return t.skip("no demo data");
  const demo = new DemoSource({ fetchImpl: demoFetch(), verify: true });
  const m = await demo.load();
  const cidrs = ["203.0.113.150/32"];
  const plan = await demo.plan({ purpose: "live", extras: true, target: cidrs });
  assert.deepEqual(plan.target, cidrs);
  await assert.rejects(demo.plan({ purpose: "baseline", target: cidrs }), /baseline/);
  await assert.rejects(demo.plan({ purpose: "live", target: ["1.2.3.4"] }), /normalised/);
  for (const s of plan.slices) {
    const chunks = [];
    await runSlice(demo, s, { onChunk: (c) => chunks.push(dec.decode(c.bytes)) });
    const { rows } = parseIr(chunks.join(""));
    const counts = {};
    for (const r of rows) counts[r[0]] = (counts[r[0]] || 0) + 1;
    if (s.kind === "extras") assert.deepEqual(counts, m.files[s.name].rows);
    else {
      assert.ok(rows.length > 0 && rows.length < s.estRows / 10, `${rows.length} of ${s.estRows}`);
      assert.ok(rows.every((r) => targetRowKeep(r, cidrs)));
    }
  }
});

// --------------------------------------------------------------- engine worker methods

const file = (n) => ({ name: n, data: new Uint8Array(readFileSync(join(DEMO, n))) });

test("engine: a targeted detect of the demo IR (FULL CHAIN), errors, lookup, state unchanged", { timeout: 900_000 }, async (t) => {
  const mpath = join(DEMO, "manifest.json");
  if (!existsSync(mpath)) return t.skip("no demo data");
  const man = JSON.parse(readFileSync(mpath, "utf8"));
  const host = { args: {}, emit: () => {} };
  const m = engineMethods();
  const s = (host.wpEngine = new EngineSession());
  s.setConfig({ config: JSON.parse(readFileSync(join(DEMO, man.config), "utf8")) });
  await s.buildBaseline({ files: man.baseline.map(file), name: "demo" });
  await s.tune({ apply: man.flow.tune_apply });
  const before = canonical({ rows: s.state.store.size, cfg: s.state.cfg.toDict() });

  // bad targets: TargetError with the codes; learn refused; planIr outside Splunk
  await assert.rejects(m.detect({ files: man.live.map(file), target: { ips: ["1.2.3.4\" | delete", "10.0.0.0/8"] } }, host),
    (e) => e.name === "TargetError" && e.detail.errors.map((x) => x.code).join() === "chars,too_broad");
  await assert.rejects(m.detect({ files: man.live.map(file), target: { ips: ["203.0.113.150"] }, learn: true }, host), /never learns/);

  const r = await m.detect({ files: man.live.map(file), target: { ips: ["203.0.113.150"] }, detail: true }, host);
  assert.equal(r.target.requests > 0, true);
  assert.deepEqual(r.target.cidrs, ["203.0.113.150/32"]);
  assert.equal(r.target.window, null);
  assert.equal(r.target.sessions, 1);
  const rep = s.model(r.runId).r;
  assert.deepEqual(rep.clusters, []);
  assert.deepEqual(rep.archetypes, []);
  assert.deepEqual(rep.emerging, []);
  assert.deepEqual(rep.vanished, []);
  assert.ok(rep.anomalies.every((a) => !a.types.includes("CLUSTER") && (!a.archetype || !("status" in a.archetype))));
  const a = rep.anomalies.find((x) => x.entity === "ip:203.0.113.150");
  assert.ok(a, "203.0.113.150 is an anomaly");
  assert.equal(a.analysis.verdict, "likely_malicious");
  const camp = rep.campaigns.find((c) => c.id === a.campaign.id);
  assert.equal(camp.kill_chain.full_chain, true);
  const stages = new Set(camp.kill_chain.events.map((e) => `${e.stage}/${e.source}/${e.join}`));
  for (const k of ["credential_attack/aad_signin/ip", "foothold/mde_proc/device", "credential_access/kv/ip",
    "privilege/aad_audit/ip", "cloud_recon/graph/ip"]) assert.ok(stages.has(k), k);
  // the same session as the full run
  const py = JSON.parse((await import("node:zlib")).gunzipSync(readFileSync(join(DEMO, man.report.file))).toString("utf8"));
  const full = py.anomalies.find((x) => x.entity === "ip:203.0.113.150");
  assert.equal(a.nn_score, full.nn_score);
  assert.deepEqual(a.signals.map((x) => x.kind), full.signals.map((x) => x.kind));
  assert.equal(a.fingerprint, full.fingerprint);

  // runs / openRun / lookup
  const runs = await m.runs({}, host);
  assert.equal(runs[0].label, "IP 203.0.113.150");
  assert.deepEqual(runs[0].target, { query: ["203.0.113.150"], cidrs: ["203.0.113.150/32"], baseline: "used" });
  assert.equal(rep.target.baseline, "used");
  assert.deepEqual(rep.target.without_baseline, []);
  const sum = await m.openRun({ runId: r.runId }, host);
  assert.deepEqual(sum.target, rep.target);
  const lk = await m.lookup({ runId: r.runId, query: "203.0.113.150" }, host);
  assert.equal(lk.kind, "ip");
  assert.equal(lk.sessions.total, 1);
  assert.equal(lk.sessions.columns.verdict[0], "likely_malicious");
  assert.equal(lk.campaigns[0].full_chain, true);
  assert.deepEqual(lk.target, rep.target);
  assert.equal(lk.raw, null);                                      // not in Splunk
  await assert.rejects(m.planIr({ purpose: "live", earliest: 0, latest: 1, target: { ips: ["1.2.3.4"] } }, host), /Splunk/);

  // the state is unchanged: a full detect afterwards is the Python report, byte for byte
  assert.equal(canonical({ rows: s.state.store.size, cfg: s.state.cfg.toDict() }), before);
  const f = await m.detect({ files: man.live.map(file), detail: man.flow.detail, learn: man.flow.learn }, host);
  assert.equal(f.target, undefined);
  assert.equal(sha(s.exportRun({ runId: f.runId, format: "canonical" }).text), man.report.canonical_sha256);
  const lf = await m.lookup({ runId: f.runId, query: "203.0.113.0/24", limit: 2, sort: { key: "risk", dir: "desc" } }, host);
  assert.equal(lf.kind, "cidr");
  assert.equal(lf.coverage, "results");
  assert.ok(lf.sessions.total >= 3 && lf.sessions.columns.session_id.length === 2);
  assert.ok(lf.sessions.columns.risk[0] >= lf.sessions.columns.risk[1]);
});

// ------------------------------------------------------------- without a baseline (22.12)

const NOVELTY = new Set(["new_client", "novel_api_operation", "novel_country", "novel_host", "novel_method", "novel_ja4",
  "novel_network", "novel_route", "novel_ua_family", "rare_route", "rare_ua", "rare_ja4", "unusual_hour"]);

test("engine: a targeted detect without a baseline (no state loaded), the guards, and the Python report", { timeout: 900_000 }, async (t) => {
  const mpath = join(DEMO, "manifest.json");
  if (!existsSync(mpath)) return t.skip("no demo data");
  const man = JSON.parse(readFileSync(mpath, "utf8"));
  const host = { args: {}, emit: () => {} };
  const m = engineMethods();
  const s = (host.wpEngine = new EngineSession());
  s.resetConfig();
  s.setConfig({ config: JSON.parse(readFileSync(join(DEMO, man.config), "utf8")), replace: false });
  assert.equal(s.state, null);
  await assert.rejects(m.detect({ files: man.live.map(file) }, host), /baseline/i);              // need()
  await assert.rejects(m.detect({ files: man.live.map(file), baseline: false }, host), /needs a target/);
  await assert.rejects(m.detect({ files: man.live.map(file), target: { ips: ["203.0.113.150"] }, learn: true, baseline: false }, host), /never learns/);
  const cfg0 = s.cfg, tuned0 = s.tuned;
  const tr = man.target_report_cold || man.target_report;
  const r = await m.detect({ files: man.live.map(file), target: { ips: ["203.0.113.150"], window: tr.window }, detail: false, baseline: false }, host);
  assert.equal(s.state, null, "a run without a baseline never creates a state");
  assert.equal(s.cfg, cfg0);
  assert.equal(s.tuned, tuned0);
  const rep = s.model(r.runId).r;
  assert.equal(r.target.baseline, "none");
  assert.deepEqual(rep.target.without_baseline, [...WITHOUT_BASELINE]);
  assert.equal(rep.target.sessions, rep.results.length);              // detail forced on
  assert.equal(rep.thresholds.outlier, null);
  assert.deepEqual(rep.score_distribution, {});
  for (const x of [...rep.anomalies, ...rep.results]) {
    assert.ok(!x.types.includes("OUTLIER"));
    assert.equal(x.nn_score, null);
    assert.equal(x.nn_session, null);
    assert.ok(x.signals.every((g) => !NOVELTY.has(g.kind)), x.session_id);
  }
  const a = rep.anomalies.find((x) => x.entity === "ip:203.0.113.150");
  assert.ok(a, "203.0.113.150 is still flagged, by its pattern");
  assert.deepEqual(a.types, ["PATTERN"]);
  assert.equal(a.analysis.verdict, "likely_malicious");
  assert.ok(a.analysis.risk_factors.every((f) => !/Very low similarity/.test(f.explanation)));
  assert.equal(a.campaign.new, null);
  assert.ok(rep.campaigns.length && rep.campaigns.every((c) => c.new === null));
  assert.ok(rep.ips.rows.every((x) => x.baseline === null));
  assert.equal(rep.ips.totals.baseline, null);
  assert.equal(rep.ips.totals.new_malicious, null);
  assert.equal(rep.ips.series.new, null);
  const runs = await m.runs({}, host);
  assert.equal(runs[0].label, "IP 203.0.113.150 (no baseline)");
  assert.equal(runs[0].target.baseline, "none");
  if (man.target_report_cold) {
    assert.equal(sha(s.exportRun({ runId: r.runId, format: "canonical" }).text), man.target_report_cold.canonical_sha256);
  }
  // two runs give the same bytes
  const r2 = await m.detect({ files: man.live.map(file), target: { ips: ["203.0.113.150"], window: tr.window }, baseline: false }, host);
  assert.equal(s.exportRun({ runId: r2.runId, format: "canonical" }).text, s.exportRun({ runId: r.runId, format: "canonical" }).text);

  // with a baseline loaded, a run without it leaves the state, the config and the tune result as they were
  await s.buildBaseline({ files: man.baseline.map(file), name: "demo" });
  await s.tune({ apply: man.flow.tune_apply });
  const st = s.state, cfg = s.cfg, tuned = s.tuned, ver = st.version, scfg = canonical(st.cfg.toDict());
  const r3 = await m.detect({ files: man.live.map(file), target: { ips: ["203.0.113.150"], window: tr.window }, baseline: false }, host);
  assert.equal(s.state, st);
  assert.equal(s.cfg, cfg);
  assert.equal(s.tuned, tuned);
  assert.equal(st.version, ver);
  assert.equal(canonical(st.cfg.toDict()), scfg);
  // the first run was released to free memory (S5: two runs are kept); its stub is still listed
  assert.equal(s.exportRun({ runId: r3.runId, format: "canonical" }).text, s.exportRun({ runId: r2.runId, format: "canonical" }).text);
  assert.throws(() => s.exportRun({ runId: r.runId, format: "canonical" }), (e) => e.name === "RunReleased");
  assert.equal((await m.runs({}, host)).find((x) => x.runId === r.runId)?.released, true);
});

// ------------------------------------------------------------------------------- lookup

test("lookup: parseQuery kinds and a lookup of the Python demo report", async (t) => {
  assert.equal(parseQuery("203.0.113.150").kind, "ip");
  assert.equal(parseQuery("203.0.113.0/24").kind, "cidr");
  assert.equal(parseQuery("2001:db8::1").kind, "ip");
  assert.equal(parseQuery("2001:db8::/32").kind, "cidr");
  assert.deepEqual(parseQuery("ip:203.0.113.150|curl").cidrs, ["203.0.113.150/32"]);
  assert.equal(parseQuery("user:alice").kind, "entity");
  assert.equal(parseQuery("contoso").kind, "text");
  assert.equal(parseQuery("").error, "empty");
  assert.equal(parseQuery("1.2.0.0/7").error, "too_broad");
  assert.equal(parseQuery("1.2.3.256").error, "address");
  const p = join(DEMO, "report.py.json.gz");
  if (!existsSync(p)) return t.skip("no demo report");
  const rep = JSON.parse((await import("node:zlib")).gunzipSync(readFileSync(p)).toString("utf8"));
  const r = lookupReport(rep, { query: "203.0.113.150" });
  assert.equal(r.net, "203.0.113.0/24");
  assert.deepEqual(r.sessions.columns.scope.filter((x) => x === "ip").length, 1);
  assert.ok(r.campaigns.some((c) => c.full_chain));
  assert.equal(r.raw.spl, "`webprint_base` (TERM(203.0.113.150*))");
  assert.equal(lookupReport(rep, { query: "203.0.113.150" }, { raw: false }).raw, null);
  const bad = lookupReport(rep, { query: "1.2.3.4\" | delete" });
  assert.equal(bad.kind, "text");
  assert.equal(bad.raw, null);
  const err = lookupReport(rep, { query: "x" });
  assert.equal(err.error, "chars");
  assert.equal(err.sessions.total, 0);
});

// ------------------------------------------------------- the demo's targeted run (review F3)

test("EngineSession: stashState / restoreState put the analyst's own state back", () => {
  const s = new EngineSession();
  s.setConfig({ config: { outlier_threshold: 0.42 } });
  const st = { cfg: s.cfg, version: 3, store: { size: 7 }, settle() {} };
  s.state = st; s.baselineName = "mine"; s.tuned = { suggested_outlier_threshold: 0.42 };
  const cfg = s.cfg;
  assert.deepEqual(s.stashState(), { stashed: true, baseline: true });
  s.resetConfig(); s.state = { other: true }; s.baselineName = "demo"; s.tuned = null;
  const r = s.restoreState();
  assert.equal(r.restored, true);
  assert.equal(s.cfg, cfg);
  assert.equal(s.state, st);
  assert.equal(s.baselineName, "mine");
  assert.deepEqual(s.tuned, { suggested_outlier_threshold: 0.42 });
  assert.deepEqual(s.restoreState(), { restored: false });          // one slot, used once
  const m = engineMethods();
  assert.equal(typeof m.stashState, "function");
  assert.equal(typeof m.restoreState, "function");
});

test("runDemoTarget scores on a scratch state and always restores the analyst's state", async () => {
  const { runDemoTarget } = await import("../src/ui/demo.js");
  const man = { config: "config.json", baseline: ["b.csv"], live: ["l.csv"], flow: { tune_apply: true, detail: true },
    target_report: { query: ["203.0.113.150"], window: [1, 2], canonical_sha256: "x" } };
  const realFetch = globalThis.fetch;
  globalThis.fetch = async (url) => ({ ok: true, json: async () => (String(url).endsWith("manifest.json") ? man : { a: 1 }),
    arrayBuffer: async () => new ArrayBuffer(4) });
  const fake = (failOn) => {
    const calls = [];
    return { calls, has: () => true, call: async (m, a) => {
      calls.push(m);
      if (m === failOn) throw new Error(`${m} failed`);
      if (m === "detect") return { runId: "run-9", target: { query: ["198.51.100.23"] } };
      return {};
    } };
  };
  try {
    const ok = fake(null);
    const r = await runDemoTarget(ok, "data/", ["198.51.100.23"]);
    assert.equal(r.run.runId, "run-9");
    assert.equal(r.badge, null);                                    // not the manifest's target
    // the IP allow-list goes on after the parity check (DESIGN.md 29): detect runs without it
    assert.deepEqual(ok.calls, ["stashState", "resetConfig", "setConfig", "buildBaseline", "tune", "detect", "restoreState", "allowlistApply"]);
    for (const step of ["buildBaseline", "tune", "detect"]) {
      const bad = fake(step);
      await assert.rejects(runDemoTarget(bad, "data/", ["198.51.100.23"]), new RegExp(`${step} failed`));
      assert.equal(bad.calls.at(-1), "restoreState", step);
      assert.equal(bad.calls[0], "stashState");
    }
    const old = { has: (m) => m !== "stashState", call: async () => ({}) };
    await assert.rejects(runDemoTarget(old, "data/", ["1.2.3.4"]), /cannot keep the current state aside/);
  } finally {
    globalThis.fetch = realFetch;
  }
});

test("runDemoTarget without a baseline: the reference config inside stash / restore, no build or tune", async () => {
  const { runDemoTarget } = await import("../src/ui/demo.js");
  const { sha256Hex } = await import("../src/ui/demo.js");
  const text = "{\"cold\":1}";
  const man = { config: "config.json", baseline: ["b.csv"], live: ["l.csv"], flow: { tune_apply: true, detail: true },
    target_report: { query: ["203.0.113.150"], window: [1, 2], canonical_sha256: "used" },
    target_report_cold: { query: ["203.0.113.150"], window: [1, 2], canonical_sha256: await sha256Hex(text) } };
  const realFetch = globalThis.fetch;
  const fetched = [];
  globalThis.fetch = async (url) => { fetched.push(String(url)); return { ok: true, json: async () => (String(url).endsWith("manifest.json") ? man : { a: 1 }),
    arrayBuffer: async () => new ArrayBuffer(4) }; };
  try {
    const calls = [], args = {};
    const api = { has: () => true, call: async (m, a) => {
      calls.push(m); args[m] = a;
      if (m === "detect") return { runId: "run-3", target: { query: ["203.0.113.150"], baseline: "none" } };
      if (m === "exportRun") return { text };
      return {};
    } };
    const r = await runDemoTarget(api, "data/", ["203.0.113.150"], { baseline: false });
    assert.deepEqual(calls, ["stashState", "resetConfig", "setConfig", "detect", "restoreState", "exportRun", "allowlistApply"]);
    assert.equal(args.detect.allowlist, false);
    assert.equal(args.detect.baseline, false);
    assert.equal(args.detect.learn, false);
    assert.equal(args.detect.detail, true);
    assert.deepEqual(args.detect.target, { ips: ["203.0.113.150"], window: [1, 2] });
    assert.ok(!fetched.some((u) => u.endsWith("b.csv")), "the baseline IR is not fetched");
    assert.equal(r.badge.ok, true);
    assert.equal(r.badge.text, "targeted run without a baseline identical to the Python engine");
    // no target_report_cold in the manifest: no badge
    delete man.target_report_cold;
    const r2 = await runDemoTarget(api, "data/", ["203.0.113.150"], { baseline: false });
    assert.equal(r2.badge, null);
    // a failing detect still restores
    const bad = { has: () => true, call: async (m) => { calls.push(m); if (m === "detect") throw new Error("detect failed"); return {}; } };
    calls.length = 0;
    await assert.rejects(runDemoTarget(bad, "data/", ["203.0.113.150"], { baseline: false }), /detect failed/);
    assert.equal(calls.at(-1), "restoreState");
  } finally {
    globalThis.fetch = realFetch;
  }
});

test("extras census: the generated macro, expanded with macros.conf, is a plain tstats", () => {
  const defs = macrosConf();
  const s = extrasCensusSearch(defs);
  assert.ok(!s.includes("`"));
  assert.match(s, /^\| tstats count where index=azure sourcetype="mscs:azure:eventhub" \(TERM\(advancedhunting-deviceprocessevents\) OR auditevent OR /);
  assert.ok(!/"advancedhunting/.test(s), "tstats takes no quoted phrase");
});

test("lookup (raw, in Splunk): mapped IPv6 is a search error, never an SPL builder throw; IPv6 has no raw term", () => {
  const rep = { window: { start: "2026-12-14T00:00:00Z", end: "2026-12-15T00:00:00Z" }, anomalies: [], results: [] };
  for (const q of ["::ffff:102:304", "0:0:0:0:0:ffff:cb00:7196", "::ffff:203.0.113.150"]) {
    const r = lookupReport(rep, { query: q }, { raw: true });
    assert.equal(r.error, "mapped", q);
  }
  assert.equal(lookupReport(rep, { query: "2001:db8:5::96" }, { raw: true }).raw, null);
  assert.match(lookupReport(rep, { query: "203.0.113.150" }, { raw: true }).raw.spl, /TERM\(203\.0\.113\.150\*\)/);
});

test("CISA off (design 11.4): the `_nocisa` IR searches, targeted path included", (t) => {
  assert.equal(irSearch("web", null, { cisa: false }), "`webprint_ir_web_nocisa`");
  assert.equal(irSearch("extras", null, { cisa: false }), "`webprint_ir_extras_nocisa`");
  assert.equal(irSearch("web", null, { cisa: true }), irSearch("web"));
  assert.equal(targetWebSearch(["203.0.113.150/32"], { cisa: false }),
    "`webprint_base` `webprint_web_terms` (TERM(203.0.113.150*)) | `webprint_ir_web_body_nocisa` | `webprint_target_ips` | " +
    'where isnotnull(mvfilter(cidrmatch("203.0.113.150/32", wp_ips))) `webprint_ir_tail_nocisa`');
  assert.equal(irSearch("web", null, { target: ["203.0.113.150/32"], cisa: false }), targetWebSearch(["203.0.113.150/32"], { cisa: false }));
  assert.equal(irSearch("extras", null, { target: ["203.0.113.150/32"], cisa: false }), irSearch("extras", null, { cisa: false }));
  const defs = macrosConf();
  if (!defs.webprint_ir_web_nocisa) return t.skip("macros.conf has no _nocisa variants yet");
  for (const k of ["webprint_ir_web_nocisa", "webprint_ir_extras_nocisa", "webprint_ir_web_body_nocisa", "webprint_ir_tail_nocisa",
    "webprint_cisa_web", "webprint_cisa_extras", "webprint_ir_web_pre", "webprint_ir_web_project"]) assert.ok(defs[k], k);
  for (const cisa of [true, false]) {
    const s = irSearch("web", defs, { target: ["203.0.113.150/32"], cisa });
    assert.ok(!s.includes("`"), "fully expanded");
    assert.equal(s.includes(expandMacros("`webprint_cisa_web`", defs)), cisa);
    assert.ok(!irSearch("extras", defs, { cisa }).includes("`"));
  }
  assert.ok(!expandMacros("`webprint_ir_web_nocisa`", defs).includes("webprint_cisa"));
  assert.match(expandMacros("`webprint_ir_tail_nocisa`", defs), /f29="off"/);
});

test("marks-only sources (design 0.1.7 R41): the `_marks` extras and census macros, off by default", () => {
  assert.equal(irSearch("extras", null, {}), "`webprint_ir_extras`");
  assert.equal(irSearch("extras", null, { marks: true }), "`webprint_ir_extras_marks`");
  assert.equal(irSearch("extras", null, { marks: true, cisa: false }), "`webprint_ir_extras_marks_nocisa`");
  assert.equal(irSearch("web", null, { marks: true }), irSearch("web"), "the web search never changes");
  const defs = macrosConf();
  for (const k of ["webprint_ir_extras_marks", "webprint_ir_extras_marks_nocisa", "webprint_ir_extras_pre_marks", "webprint_extras_census_marks"]) assert.ok(defs[k], k);
  for (const cisa of [true, false]) assert.ok(!irSearch("extras", defs, { marks: true, cisa }).includes("`"), "fully expanded");
  const on = extrasCensusSearch(defs, { marks: true }), off = extrasCensusSearch(defs);
  assert.ok(!on.includes("`") && on !== off);
  assert.ok(on.length > off.length, "the marks census adds the AKS audit and DNS terms");
});
