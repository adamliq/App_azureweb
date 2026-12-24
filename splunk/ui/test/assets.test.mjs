// report.assets (DESIGN.md 27, splunk/DESIGN.md 25): the frozen vectors (Python's run_case with
// campaigns, merged and assets_caps), byte-equal canonical blocks; the REDUCE rid vector, edge_rm
// and rid_rules; origin_rid2; the cell fold's order independence; the demo IR's block at every
// pool size and in a targeted run.

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, existsSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { gunzipSync } from "node:zlib";
import { Config } from "../src/engine/config.js";
import { webRequest, replace } from "../src/engine/parser.js";
import { sessionize } from "../src/engine/sessionize.js";
import { accFactory, aggFromDict, aggToDict, capPutStr } from "../src/engine/aggregate.js";
import * as IPS from "../src/engine/ipstats.js";
import * as A from "../src/engine/assets.js";
import { LIBRARY } from "../src/engine/patterns.js";
import { canonical } from "../src/engine/pyjson.js";
import { correlate } from "../src/engine/correlate.js";
import { pathHash, hash32 } from "../src/engine/hash.js";
import { runIr } from "../src/engine/run.js";
import "../src/engine/patternrun.js";

const here = dirname(fileURLToPath(import.meta.url));
const ROOT = join(here, "..", "..", "..");
const DEMO = join(ROOT, "docs", "demo", "data");
const FROZEN = [join(ROOT, "tests", "fixtures", "assets_vectors.json"), join(ROOT, "tests", "fixtures", "assets", "vectors.json")];
const D0 = 1797206400;

/** webprint.ipstats.run_case's assets half in JS: {ips, assets} */
export function runCase(inp) {
  const saved = { ...A.C };
  try {
    for (const [k, v] of Object.entries(inp.assets_caps || {})) {
      if (!(k in A.C)) throw new Error(`unknown assets cap ${k}`);
      A.C[k] = v;
    }
    const cfg = Config.fromDict({ ...(inp.cfg || {}) });
    const aggs = (inp.aggs || []).map(aggFromDict);
    const n = aggs.length;
    const pats = inp.pats || new Array(n).fill(null);
    const sevs = inp.maxsev || new Array(n).fill(0);
    const types = (inp.types || aggs.map(() => [])).map((t) => [...t]);
    const prof = new Map((inp.profiles || []).map((e) => [e, true]));
    const state = { cfg, profiles: { profiles: prof, get: (e) => prof.get(e) } };
    const window = inp.window ? [...inp.window] : null;
    const report = JSON.parse(JSON.stringify(inp.report || {}));
    report.sources ||= {};
    report.anomalies ||= [];
    report.enrichment ||= "off";
    report.parse_stats = new Map(Object.entries(inp.stats || {}));
    const fold = new IPS.IpFold(IPS.windowUnit(window), { cells: cfg.assets_enabled !== false });
    aggs.forEach((a, i) => fold.add(a, pats[i] ? [pats[i], 0.0, "high"] : null, prof.has(a.entity)));
    const lives = aggs.map((a, i) => ({ kind: a.kind, entity: a.entity, start: a.start, requests: a.requests, maxsev: sevs[i],
      pat: [null, pats[i] ? [pats[i], 0.0, "high"] : null] }));
    const caps = inp.caps ? { anomalousMax: inp.caps[0], top: inp.caps[1], ...(inp.caps.length > 2 ? { cisaMax: inp.caps[2] } : {}) } : {};
    const thin = new Map(Object.entries(inp.thin || {}).sort((x, y) => (x[0] < y[0] ? -1 : 1)));
    const lines = [];
    const ips = IPS.build({ fold, lives, types, prun: null, run: { thin, signins: new Map(Object.entries(inp.signins || {})) },
      state, report, window, targeted: !!inp.targeted, defs: [...LIBRARY], ...caps,
      assetsCase: { campaigns: inp.campaigns || {}, merged: inp.merged || {} }, log: (l) => lines.push(l), compared: inp.compared !== false });
    return { ips: JSON.parse(JSON.stringify(ips)), assets: JSON.parse(JSON.stringify(report.assets)), log: lines };
  } finally {
    Object.assign(A.C, saved);
  }
}

/** The frozen vectors: the repo's copy when the Python side wrote it, else the design scratch
 * copy (WEBPRINT_ASSETS_VECTORS) */
function vectors() {
  const p = process.env.WEBPRINT_ASSETS_VECTORS || FROZEN.find((x) => existsSync(x));
  if (!p || !existsSync(p)) return null;
  const v = JSON.parse(readFileSync(p, "utf8"));
  return v.cases || (v.assets && v.assets.cases) || v.assets || null;
}

test("assets vectors: every case equals Python's canonical block", (t) => {
  const cases = vectors();
  if (!cases) return t.skip("no assets vectors");
  assert.ok(cases.length >= 15);
  for (const c of cases) {
    const got = runCase(c.input);
    assert.equal(canonical(got.assets), canonical(c.expected), `${c.name}`);
  }
});

test("assets vectors: the cases are independent of the address order of the fold", (t) => {
  const cases = vectors();
  if (!cases) return t.skip("no assets vectors");
  for (const c of cases) {
    const want = canonical(runCase(c.input).assets);
    // the partition order of the browser fold: aggregates in reverse (start, entity) per address
    // would change the success-after-block stream, so only whole addresses move
    const by = new Map();
    (c.input.aggs || []).forEach((a, i) => {
      if (!by.has(a.entity)) by.set(a.entity, []);
      by.get(a.entity).push(i);
    });
    const order = [...by.values()].reverse().flat();
    const pick = (xs) => (xs ? order.map((i) => xs[i]) : xs);
    const inp = { ...c.input, aggs: pick(c.input.aggs), pats: pick(c.input.pats), maxsev: pick(c.input.maxsev),
      types: pick(c.input.types) };
    assert.equal(canonical(runCase(inp).assets), want, c.name);
  }
});

// ------------------------------------------------------------------ helpers

test("assets: KMV, capPut, smallPut and pathHash", () => {
  const v = [];
  for (let i = 0; i < 200; i++) A.kmvAdd(v, (i * 2654435761) >>> 0);
  assert.equal(v.length, 64);
  assert.deepEqual(v, [...v].sort((a, b) => a - b));
  const [est, exact] = A.kmvEst(v);
  assert.equal(exact, false);
  assert.equal(est, Math.floor((63 * 4294967296) / v[63]));
  assert.deepEqual(A.kmvEst([5, 9]), [2, true]);
  const d = new Map();
  for (const k of ["c", "a", "d", "b"]) A.capPut(d, k, 1, 3);
  assert.deepEqual([...d.keys()].sort(), ["a", "b", "c"]);
  assert.equal(A.capPut(d, "z", 1, 3), 1);
  assert.equal(capPutStr(new Map([["x", 1]]), "x", 2, 1), 0);
  // the count dropped (refused or evicted) is the same in either arrival order
  for (const put of [A.capPut, capPutStr]) {
    const labels = Array.from({ length: 260 }, (_, i) => `L${String(i).padStart(3, "0")}`);
    for (const order of [labels, [...labels].reverse()]) {
      const m = new Map();
      let over = 0;
      for (const l of order) over += put(m, l, 2, 256);
      assert.equal(over, 8);
      assert.equal(m.size, 256);
    }
  }
  const h = [];
  for (const x of ["b.test", "\u{1F600}.test", "\uFF21.test", "a.test", "c.test", "a.test", "d.test"]) A.smallPut(h, x);
  assert.deepEqual(h, ["a.test", "b.test", "c.test", "d.test", "\uFF21.test"]);       // ASSETS_HOSTS + 1
  for (const s of ["www.example.test|GET /a", "\u00e9t\u00e9|POST /x", "\u{1F600}|GET /"]) assert.equal(pathHash(s), hash32(s, 0));
});

test("assets: collapse resolves merged_into, assigns the largest campaign, dissolves singletons", () => {
  const camps = new Map([["1.1.1.1", ["K0003"]], ["1.1.1.2", ["K0001", "K0002"]], ["1.1.1.3", ["K0001"]], ["1.1.1.4", ["K0002"]]]);
  const g = A.collapse(camps, new Map([["K0003", "K0001"]]));
  assert.deepEqual([...g].sort(), [["1.1.1.1", "K0001"], ["1.1.1.2", "K0001"], ["1.1.1.3", "K0001"]]);
});

test("assets: thin T_RID keeps the 4 smallest keys, the rest under (other)", () => {
  const m = new Map();
  const v = (r, b) => [r, b, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
  A.thinRidAdd(m, new Map([["e", v(1, 0)], ["d", v(2, 1)], ["c", v(3, 0)], ["b", v(4, 0)], ["a", v(5, 1)], ["(other)", v(6, 0)]]));
  assert.deepEqual([...m].sort(), [["(other)", [7, 0]], ["a", [5, 1]], ["b", [4, 0]], ["c", [3, 0]], ["d", [2, 1]]]);
  const n = new Map();
  A.thinRidMerge(n, [["(other)", [7, 1]], ["a", [5, 1]], ["b", [4, 0]], ["c", [3, 0]], ["d", [2, 1]]]);
  A.thinRidMerge(n, [["0", [1, 1]]]);
  assert.deepEqual([...n].sort(), [["(other)", [9, 2]], ["0", [1, 1]], ["a", [5, 1]], ["b", [4, 0]], ["c", [3, 0]]]);
});

// ------------------------------------------------------------------ REDUCE and JOIN

const FD = "/subscriptions/11111111-2222-3333-4444-555555555555/resourcegroups/rg-edge/providers/microsoft.cdn/profiles/contoso-fd";
const APIM = "/subscriptions/11111111-2222-3333-4444-555555555555/resourcegroups/rg-api/providers/microsoft.apimanagement/service/contoso-apim";
const APP = "/subscriptions/11111111-2222-3333-4444-555555555555/resourcegroups/rg-web/providers/microsoft.web/sites/shop-web";
const WAF_BLOCK = { rules: ["942100"], groups: ["SQLI"], actions: ["block"], final_action: "block", mode: "prevention",
  blocked: true, matched: true, bot: "", challenge: "", custom: [], match_vars: [] };
const req = (o) => replace(webRequest(), { category: "afd", host: "www.contoso.test", method: "GET", path: "/a",
  route: "/a", status: 200, ua: "Mozilla/5.0", ua_family: "Chrome", ...o });

test("assets: the 17-slot rid vector, edge_rm and rid_rules of an ip: session", () => {
  const cfg = new Config();
  const ip = "203.0.113.9";
  const rs = [
    req({ id: "1", ts: D0 + 1, socket_ip: ip, client_ip: ip, resource_id: FD, status: 200 }),
    req({ id: "2", ts: D0 + 10, socket_ip: ip, client_ip: ip, resource_id: FD, status: 403, waf: WAF_BLOCK, path: "/b", route: "/b" }),
    req({ id: "3", ts: D0 + 20, socket_ip: ip, client_ip: ip, resource_id: FD, status: 200, origin_rid: "app|" + APP,
      origin_status: 500 }),
    req({ id: "4", ts: D0 + 30, socket_ip: ip, client_ip: ip, resource_id: FD, status: 404, origin_rid: "apim|" + APIM,
      origin_rid2: "app|" + APP, origin_status: 404 }),
  ];
  const [s] = sessionize(rs, cfg, accFactory(cfg));
  const a = s.finish(cfg);
  const fd = a.resource_ids.get("afd|" + FD), app = a.resource_ids.get("app|" + APP), apim = a.resource_ids.get("apim|" + APIM);
  //                 REQ BLK OK OAB JOIN 2xx 3xx 4013 404 4xx 5xx 0 WDET FIRST LAST IOC IOCQ
  assert.deepEqual(fd, [4, 1, 2, 1, 0, 2, 0, 1, 1, 0, 0, 0, 0, D0 + 1, D0 + 30, 0, 0]);
  assert.deepEqual(app, [2, 0, 0, 0, 2, 0, 0, 0, 1, 0, 1, 0, 0, D0 + 20, D0 + 30, 0, 0]);
  assert.deepEqual(apim, [1, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 0, D0 + 30, D0 + 30, 0, 0]);
  // keys in code point order: afd, apim, app -> bits 0, 1, 2; edges sorted by (-requests, host, method, route)
  const routes = a.edges.map((e) => e.route);
  assert.deepEqual(routes, ["/a", "/b"]);
  assert.deepEqual(a.edge_rm, [0b111, 0b001]);
  assert.deepEqual([...a.rid_rules.keys()], ["afd|" + FD]);
  assert.deepEqual([...a.rid_rules.get("afd|" + FD)], [["SQLI/942100", 1]]);
  // the JSON form round-trips
  const b = aggFromDict(JSON.parse(JSON.stringify(aggToDict(a))));
  assert.equal(canonical(aggToDict(b)), canonical(aggToDict(a)));
});

test("assets: an exact-joined APIM row's backend reaches its Front Door row (origin_rid2)", () => {
  const cfg = Config.fromDict({ min_events_ip: 1, apim_vips: ["192.0.2.0/24"], afd_backend: ["198.18.0.0/24"] });
  const A1 = "203.0.113.150";
  const r = [
    req({ id: "afd|1", ts: D0, socket_ip: A1, client_ip: A1, resource_id: FD, tracking_ref: "ref1", path: "/api/x", route: "/api/x" }),
    req({ id: "apim|1", category: "apim", ts: D0 + 0.05, client_ip: "198.18.0.7", resource_id: APIM, tracking_ref: "ref1",
      host: "contoso-apim.azure-api.net", path: "/api/x", route: "/api/x", backend_host: "shop-web.azurewebsites.net",
      backend_path: "/x" }),
    req({ id: "app|1", category: "app", ts: D0 + 0.1, client_ip: "192.0.2.7", resource_id: APP, host: "shop-web.azurewebsites.net",
      path: "/x", route: "/x" }),
  ];
  const stats = {};
  const out = correlate(r, cfg, stats);
  const front = out.find((x) => x.id === "afd|1"), apim = out.find((x) => x.id === "apim|1");
  assert.equal(apim.corr, "exact");
  assert.equal(apim.origin_rid, "app|" + APP);
  assert.equal(front.origin_rid, "apim|" + APIM);
  assert.equal(front.origin_rid2, "app|" + APP);
  const s = sessionize(out, cfg, accFactory(cfg)).map((x) => x.finish(cfg)).find((x) => x.entity === `ip:${A1}`);
  assert.deepEqual([...s.resource_ids.keys()], ["afd|" + FD, "apim|" + APIM, "app|" + APP]);
  assert.equal(s.resource_ids.get("app|" + APP)[0], 1);
});

// ------------------------------------------------------------------ the demo IR

const rd = (names) => names.map((n) => gunzipSync(readFileSync(join(DEMO, n))).toString("utf8"));

async function demo(extra = {}) {
  const man = JSON.parse(readFileSync(join(DEMO, "manifest.json"), "utf8"));
  const cfg = { ...JSON.parse(readFileSync(join(DEMO, man.config), "utf8")), ...extra };
  return runIr({ cfg, baseline: rd(man.baseline), live: rd(man.live), detail: man.flow.detail, learn: man.flow.learn });
}

test("assets: the demo IR's block is the same at every partition count and within the size gate", async (t) => {
  if (!existsSync(join(DEMO, "manifest.json"))) return t.skip("no demo data");
  const blocks = [];
  for (const partitions of [1, 3, 8]) {
    const { report } = await demo({ partitions, join_shards: partitions });
    assert.ok(report.assets, "report.assets");
    blocks.push(canonical(report.assets));
  }
  assert.equal(blocks[1], blocks[0]);
  assert.equal(blocks[2], blocks[0]);
  const a = JSON.parse(blocks[0]);
  assert.equal(a.version, 1);
  assert.ok(a.rows.length > 0);
  assert.ok(blocks[0].length <= 100 * 1024, `block ${blocks[0].length} B`);
  // "other" is never negative (S = every anomalous-or-CISA column)
  const pass = (c) => c[3] > 0 || c[6] >= 2 || c[7] === 1;
  a.rows.forEach((row, ri) => {
    let req = 0, blk = 0;
    a.cells.data.forEach((c) => { if (c[0] === ri && pass(a.cols.data[c[1]])) { req += c[4]; blk += c[5]; } });
    assert.ok(row.requests - req >= 0 && row.blocked - blk >= 0, row.key);
  });
});

test("assets: assets_enabled off gives report.assets null", async (t) => {
  if (!existsSync(join(DEMO, "manifest.json"))) return t.skip("no demo data");
  const { report } = await demo({ assets_enabled: false });
  assert.equal(report.assets, null);
});

// ------------------------------------------------------------------ vectors.json "assets"

import { parseRecord } from "../src/engine/parser.js";
import { Enricher } from "../src/engine/enrich.js";
import { runPlan } from "../src/engine/plan.js";

const IRV = join(ROOT, "tests", "fixtures", "ir", "vectors.json");
const irAssets = () => (existsSync(IRV) ? JSON.parse(readFileSync(IRV, "utf8")).assets || null : null);
const WAF_FIELDS = ["rules", "groups", "actions", "final_action", "mode", "blocked", "matched", "bot", "challenge", "custom",
  "match_vars"];
/** parser.unwire of a WebRequest tuple */
function unwire(t) {
  const v = [...t];
  if (v[44] !== null) v[44] = Object.fromEntries(WAF_FIELDS.map((k, i) => [k, v[44][i]]));
  return webRequest(...v);
}

test("vectors.json assets join: origin_rid2 in the reference correlate and the plan", (t) => {
  const v = irAssets();
  if (!v) return t.skip("vectors.json has no assets section (python -m webprint.ir vectors)");
  const { cfg: overlay, records, expected } = v.join;
  const cfg = Config.fromDict(overlay);
  const stats = {};
  const items = records.map((r) => parseRecord(r, cfg, stats)).filter((x) => x && (x.kind === "web" || x.kind === "waf"));
  const enr = new Enricher(cfg);
  const out = correlate(items, cfg, stats).map((r) => enr.apply(r));
  assert.deepEqual(out.map((r) => [r.id, r.category, r.corr, r.origin_rid, r.origin_rid2]), expected);
  assert.ok(expected.some((x) => x[4]), "the vector has an origin_rid2");
  // the plan (T-JOIN fact with the front view, B-JOIN rid2 patch, REDUCE) gives the reference's
  // ip: aggregates at every partition count (min_events_ip 1 so every address has a session)
  const ov = { ...overlay, min_events_ip: 1 };
  const rc = Config.fromDict(ov);
  const ref = sessionize(out, rc, accFactory(rc)).map((s) => s.finish(rc)).filter((a) => a.kind === "ip");
  const key = (a) => canonical([a.entity, a.start, aggToDict(a).resource_ids, a.edge_rm]);
  const want = ref.map(key).sort();
  assert.ok(want.length > 0);
  assert.ok(ref.some((a) => a.resource_ids.size >= 3), "a front address is credited the backend via origin_rid2");
  for (const partitions of [1, 4]) {
    const pc = Config.fromDict({ ...ov, partitions, join_shards: partitions });
    const got = [...runPlan(records, pc, { purpose: "detect" })].filter((a) => a.kind === "ip").map(key).sort();
    assert.deepEqual(got, want, `partitions=${partitions}`);
  }
});

test("vectors.json assets aggregate: rid vectors, edge_rm and rid_rules equal Python's", (t) => {
  const v = irAssets();
  if (!v) return t.skip("vectors.json has no assets section (python -m webprint.ir vectors)");
  for (const c of v.aggregate) {
    const cfg = Config.fromDict(c.cfg);
    const reqs = c.requests.map(unwire);
    const aggs = sessionize(reqs, cfg, accFactory(cfg)).map((s) => s.finish(cfg)).filter((a) => a.kind === "ip");
    const got = aggs.map((a) => ({ entity: a.entity, start: a.start, resource_ids: a.resource_ids, edge_rm: a.edge_rm,
      rid_rules: a.rid_rules, edges: a.edges.map((e) => [e.host, e.method, e.route]) }));
    assert.equal(canonical(got), canonical(c.expected), c.name);
  }
});

// ------------------------------------------------------------------ targeted (single-IP) run

test("assets: a targeted run's block equals Python's and its cells equal the full run's", { timeout: 900_000 }, async (t) => {
  const mpath = join(DEMO, "manifest.json");
  if (!existsSync(mpath)) return t.skip("no demo data");
  const man = JSON.parse(readFileSync(mpath, "utf8"));
  if (!man.target_report) return t.skip("no targeted demo report");
  const py = (f) => JSON.parse(gunzipSync(readFileSync(join(DEMO, f))).toString("utf8"));
  const pyT = py(man.target_report.file), pyF = py(man.report.file);
  const tr = man.target_report;
  const man2 = JSON.parse(readFileSync(join(DEMO, man.config), "utf8"));
  const { report: rep } = await runIr({ cfg: man2, baseline: rd(man.baseline), live: rd(man.live), detail: man.flow.detail,
    learn: false, target: tr.query, liveWindow: tr.window });
  assert.ok(rep.assets && rep.assets.targeted, "a targeted block");
  assert.equal(canonical(rep.assets), canonical(pyT.assets));
  // the target's cells, keyed by row and column key, equal the full run's
  const cellsOf = (a, ip) => {
    const ci = a.cols.data.findIndex((c) => c[1] === ip);
    if (ci < 0) return null;
    return a.cells.data.filter((c) => c[1] === ci).map((c) => [a.rows[c[0]].key, ...c.slice(2)])
      .sort((x, y) => (x[0] < y[0] ? -1 : x[0] > y[0] ? 1 : 0));
  };
  const ip = tr.query[0];
  const got = cellsOf(rep.assets, ip);
  assert.ok(got && got.length > 0, "the target has cells");
  assert.deepEqual(got, cellsOf(pyF.assets, ip));
});

test("assets: the fold's compact thin T_RID equals thinRidAdd", () => {
  const v = (r, b) => [r, b, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
  const batches = [
    [["e", v(1, 0)], ["(other)", v(6, 0)]], [["d", v(2, 1)], ["c", v(3, 0)]], [["b", v(4, 0)], ["e", v(1, 1)]],
    [["a", v(5, 1)], ["\u{1F600}", v(2, 2)], ["\uFF21", v(1, 0)]], [["0", v(9, 9)]], [["d", v(1, 0)]],
  ];
  const m = new Map();
  let a = null;
  for (const b of batches) {
    A.thinRidAdd(m, new Map(b));
    a = A.thinRidPut(a, new Map(b));
    assert.deepEqual(A.thinRidPairs(a), A.thinRidPairs(m));
  }
  assert.equal(A.thinRidPut(null, new Map()), null);
});
