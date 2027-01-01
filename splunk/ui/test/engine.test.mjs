// The browser engine (src/engine): unit checks with values taken from the Python engine, and the
// end-to-end flow on the demo IR (docs/demo/data), whose canonical report digest and tune output
// were written by the Python engine (manifest.json). tests/test_js_parity.py compares the two
// engines stage by stage on more inputs; this file needs no Python.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, existsSync } from "node:fs";
import { createHash } from "node:crypto";
import { gunzipSync } from "node:zlib";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { normalisePath } from "../src/engine/route.js";
import { LIBRARY, LIBRARY_VERSION, Matcher, PatternView, PATTERN_FEATURES, dayOf, libraryVersion } from "../src/engine/patterns.js";
import { bandKeys, linkGroups, killChain } from "../src/engine/campaigns.js";
import { assignBlock, fit, jsd, sampleThreshold, inSample, scoreDense, LabelAcc } from "../src/engine/archetypes.js";
import { Config } from "../src/engine/config.js";
import { SIGNAL_KINDS } from "../src/engine/fingerprint.js";
import { EngineSession, checkConfig, fileText } from "../src/engine/index.js";
import { canonical } from "../src/engine/pyjson.js";

const here = dirname(fileURLToPath(import.meta.url));
const DEMO = join(here, "..", "..", "..", "docs", "demo", "data");
const sha = (s) => createHash("sha256").update(s).digest("hex");

test("route: path normalisation as route.normalise_path", () => {
  assert.deepEqual(normalisePath("/x%2Fy/..//z"), ["/x/y/../z", false]);
  assert.deepEqual(normalisePath("/api/v1/users/12345/orders"), ["/api/v1/users/12345/orders", false]);
});

test("patterns: the library and its version are Python's", () => {
  assert.equal(LIBRARY.length, 29);
  assert.equal(LIBRARY_VERSION, libraryVersion(LIBRARY));
  if (existsSync(join(DEMO, "report.py.json.gz"))) {
    const rep = JSON.parse(gunzipSync(readFileSync(join(DEMO, "report.py.json.gz"))).toString("utf8"));
    assert.equal(LIBRARY_VERSION, rep.patterns.library_version);
  }
});

function view(feats = {}, sigs = {}, { kind = "ip", uabits = 0, obs = 15, timing = "steady" } = {}) {
  const f = new Float64Array(PATTERN_FEATURES.length);
  for (const [k, v] of Object.entries(feats)) f[PATTERN_FEATURES.indexOf(k)] = v;
  const has = new Uint8Array(SIGNAL_KINDS.length), sev = new Uint8Array(SIGNAL_KINDS.length);
  for (const [k, s] of Object.entries(sigs)) { has[SIGNAL_KINDS.indexOf(k)] = 1; sev[SIGNAL_KINDS.indexOf(k)] = s; }
  return new PatternView(f, has, sev, new Set(), uabits, [], timing, [0, 0, 0, 0], kind, obs);
}

// Python: Matcher(LIBRARY, Config()).match(view, keep_all=True) for the view below
const KEEP_ALL = [{"against":[],"because":["300 distinct paths","scanner user agent","forced browsing (404 sweep)","404 on 90% of requests"],"catalogue":["WEB-018","WEB-019","WEB-026"],"confidence":"low","coverage":1.0,"family":"attack","id":"vuln_scanner","margin":0.333,"missing":["no a sensitive path answered 2xx","no machine-speed crawl","no same path on many hosts"],"mitre":["T1595.002 Active Scanning: Vulnerability Scanning","T1595.003 Active Scanning: Wordlist Scanning"],"name":"Vulnerability scanner","proto":0.0,"rule":0.333,"score":0.333},{"against":["a named scanner (the scanner pattern describes it)"],"because":["404 sweep over many paths","404 on 90% of requests","300 distinct paths"],"catalogue":["WEB-018"],"confidence":"low","coverage":1.0,"family":"attack","id":"forced_browsing","margin":0.286,"missing":["no machine-speed crawl","no scripted client"],"mitre":["T1595.003 Active Scanning: Wordlist Scanning"],"name":"Forced browsing (wordlist)","proto":0.0,"rule":0.286,"score":0.286}];

test("patterns: every applicable pattern, its score and its explanation are Python's", () => {
  const m = new Matcher(LIBRARY, new Config());
  const v = view({ requests: 400, distinct_routes: 300, r404: 0.9, r4xx: 0.95 }, { scanner_ua: 3, path_enumeration: 3, sensitive_route_probe: 2 });
  assert.equal(canonical(m.match(v, null, { keepAll: true })), canonical(KEEP_ALL));
  // below pattern_min_score nothing is reported, and an empty session matches nothing
  assert.deepEqual(m.match(v), []);
  assert.deepEqual(m.match(view()), []);
});

test("campaigns: band keys and union-find groups as campaigns.py", () => {
  assert.deepEqual(bandKeys({ P: "vuln_scanner", M: "N+>S", U: "curl", J: "-", T: "burst", H: "www.x" }),
    ["P=vuln_scanner|M=N+>S|U=curl", "P=vuln_scanner|M=N+>S|T=burst", "P=vuln_scanner|H=www.x|U=curl|T=burst"]);
  assert.deepEqual(bandKeys({ P: "agentic_attack", M: "N+>S", U: "curl", J: "t13d", T: "burst", H: "www.x" }),
    ["P=agentic_attack|H=www.x|M=N+>S|U=curl", "P=agentic_attack|H=www.x|M=N+>S|J=t13d",
      "P=agentic_attack|H=www.x|M=N+>S|T=burst", "P=agentic_attack|H=www.x|U=curl|J=t13d|T=burst"]);
  assert.deepEqual(linkGroups([["a"], ["b"], ["a", "c"], [], ["c"], ["d", "b"]]), [[0, 2, 4], [1, 5]]);
});

test("campaigns: a kill chain orders stages and measures the elapsed time", () => {
  const cfg = new Config();
  const kc = killChain(new Map([["probe", 1000], ["exploit", 1300]]),
    [{ ts: 1500, stage: "foothold", source: "mde_proc", join: "device", joins: ["device"], confidence: "strong", what: "w", verbs: [] },
      { ts: 2000, stage: "privilege", source: "aad_audit", join: "identity", joins: ["identity"], confidence: "strong", what: "x", verbs: [] }],
    {}, cfg, ["kv"]);
  assert.deepEqual(Object.keys(kc.stages), ["probe", "exploit", "foothold", "privilege"]);
  assert.equal(kc.elapsed_s, 1000);
  assert.equal(kc.full_chain, true);
  assert.equal(kc.order_ok, true);
  assert.deepEqual(kc.missing_sources, ["kv"]);
});

test("archetypes: sampling, JSD and the day as Python computes them", () => {
  assert.equal(sampleThreshold(1000, 100), 429496729);
  assert.equal(inSample("s1", 2 ** 32), 1149935496);
  assert.equal(jsd([10, 20, 30, 0], [12, 18, 40, 3]), 0.012427);
  assert.equal(dayOf(1797228097.3), "2026-12-14");
});

test("archetypes: fit is deterministic, sizes add up, and assignment picks the best centre", () => {
  const rows = [];
  for (let i = 0; i < 300; i++) {
    const g = i % 3;
    const m = new Map([[g * 10, 0.8], [g * 10 + 1 + (i % 5), 0.6]]);
    rows.push(m);
  }
  const csrOf = (ms) => {
    const indptr = new Int32Array(ms.length + 1), idx = [], dat = [];
    ms.forEach((m, i) => { for (const c of [...m.keys()].sort((a, b) => a - b)) { idx.push(c); dat.push(m.get(c)); } indptr[i + 1] = idx.length; });
    return { indptr, indices: Int32Array.from(idx), data: Float32Array.from(dat) };
  };
  const Q = csrOf(rows);
  const cfg = new Config({ archetype_k: 6, archetype_iters: 20, archetype_batch: 64 });
  const a = fit(Q, cfg, { dim: 64 }), b = fit(Q, cfg, { dim: 64 });
  assert.deepEqual(a.arch, b.arch);
  assert.deepEqual([...a.centres], [...b.centres]);
  assert.equal(a.arch.reduce((s, x) => s + x.size, 0), 300);
  assert.ok(a.arch.every((x, i) => i === 0 || x.size <= a.arch[i - 1].size));
  const [ids, sims] = assignBlock(a.centres, a.k, 64, Q, 0.5);
  const S = scoreDense(a.centres, a.k, 64, Q);
  for (let j = 0; j < 300; j++) {
    let best = 0;
    for (let c = 1; c < a.k; c++) if (S[j * a.k + c] > S[j * a.k + best]) best = c;
    assert.equal(sims[j], S[j * a.k + best]);
    assert.equal(ids[j], sims[j] >= 0.5 ? best : -1);
  }
  const lab = new LabelAcc(a.k);
  lab.add(0, ["sig:x", "route:/a"], 0.9, 10, "ip:1", "s1", "vuln_scanner");
  lab.apply(a.arch);
  assert.deepEqual(a.arch[0].label, ["sig:x"]);
  assert.equal(a.arch[0].pattern, "vuln_scanner");
});

test("config: overlays are checked by type", () => {
  const [ok, errors] = checkConfig({ outlier_threshold: 0.8, archetype_k: 1.5, nope: 1, patterns: "" });
  assert.deepEqual(ok, { outlier_threshold: 0.8, patterns: "" });
  assert.equal(errors.length, 2);
});

test("files: gzip and plain IR text decode alike", async () => {
  const name = join(DEMO, "live_extras.wpir.csv.gz");
  if (!existsSync(name)) return;
  const gz = readFileSync(name);
  const plain = gunzipSync(gz);
  assert.equal(await fileText(gz), await fileText(plain));
});

test("end to end: the demo IR gives the Python engine's report and tune, byte for byte", { timeout: 600_000 }, async () => {
  const mpath = join(DEMO, "manifest.json");
  if (!existsSync(mpath)) return;
  const man = JSON.parse(readFileSync(mpath, "utf8"));
  const file = (n) => ({ name: n, data: new Uint8Array(readFileSync(join(DEMO, n))) });
  const s = new EngineSession();
  const { errors } = s.setConfig({ config: JSON.parse(readFileSync(join(DEMO, man.config), "utf8")) });
  assert.deepEqual(errors, []);
  const b = await s.buildBaseline({ files: man.baseline.map(file), name: "demo" });
  assert.equal(b.rows, JSON.parse(man.tune).sessions);
  const t = await s.tune({ apply: man.flow.tune_apply });
  assert.equal(canonical(t), man.tune);
  const r = await s.detect({ files: man.live.map(file), learn: man.flow.learn, detail: man.flow.detail });
  assert.equal(r.sessions, man.report.sessions);
  assert.equal(r.anomalies, man.report.anomalies);
  const text = s.exportRun({ runId: r.runId, format: "canonical" }).text;
  assert.equal(sha(text), man.report.canonical_sha256);
  // the streamed forms (O1, O-EXP): the digest made in the engine, the Blob, the user exports
  const bytesOf = async (b) => Buffer.from(await b.arrayBuffer());
  const dig = s.exportRun({ runId: r.runId, format: "canonical", as: "sha256" });
  assert.equal(dig.sha256, man.report.canonical_sha256);
  assert.equal(dig.text, undefined);
  assert.equal(dig.bytes, Buffer.byteLength(text, "utf8"));
  const cb = s.exportRun({ runId: r.runId, format: "canonical", as: "blob" });
  assert.equal(sha(await bytesOf(cb.blob)), man.report.canonical_sha256);
  for (const format of ["json", "jsonl"]) {
    const t1 = s.exportRun({ runId: r.runId, format }), b1 = s.exportRun({ runId: r.runId, format, as: "blob" });
    assert.equal(b1.name, t1.name);
    assert.equal(b1.mime, t1.mime);
    assert.equal(Buffer.compare(await bytesOf(b1.blob), Buffer.from(new TextEncoder().encode(t1.text))), 0, `${format} Blob = text`);
    assert.equal(b1.bytes, b1.blob.size);
  }
  assert.throws(() => s.exportRun({ runId: r.runId, format: "json", as: "sha256" }), /canonical report only/);
  // the view queries answer over the run
  const page = s.model(r.runId).anomalies({ limit: 5 });
  assert.equal(page.total, man.report.anomalies);
});

test("O6': a low report cap keeps the same anomalies and campaign lists as selecting after building all", { timeout: 600_000 }, async () => {
  // golden: the canonical report of the demo IR with report_max_anomalies = 7, made before the
  // running top-K (a149c1a; regenerated for IPS 4, the per-IP time lapse, for the reaction to
  // failures, for the behaviour-only AI low with the sturdier pause contrast, and for its review
  // fixes (same-phase success reactions, the slow-success contrast), and for 0.1.7 (traffic
  // features, payload structure S, report.artex) and its review fixes (artex.suppressed
  // relation_only and back_tier, ips.data.waf with AGW firewall rows): python
  // webprint.ir.run with the same config); 471 sessions are flagged, so 464 are cut
  const mpath = join(DEMO, "manifest.json");
  if (!existsSync(mpath)) return;
  const man = JSON.parse(readFileSync(mpath, "utf8"));
  const file = (n) => ({ name: n, data: new Uint8Array(readFileSync(join(DEMO, n))) });
  const s = new EngineSession();
  s.setConfig({ config: { ...JSON.parse(readFileSync(join(DEMO, man.config), "utf8")), report_max_anomalies: 7 } });
  await s.buildBaseline({ files: man.baseline.map(file), name: "demo" });
  await s.tune({ apply: man.flow.tune_apply });
  const r = await s.detect({ files: man.live.map(file), learn: man.flow.learn, detail: man.flow.detail });
  const rep = s.model(r.runId).r;
  assert.equal(rep.anomalies.length, 7);
  assert.equal(rep.anomalies_truncated, 464);
  assert.equal(sha(s.exportRun({ runId: r.runId, format: "canonical" }).text), "cf443afd7c6f8222e3584d6496e799439923644194c5568e1f51c1760b8901b7");
});
