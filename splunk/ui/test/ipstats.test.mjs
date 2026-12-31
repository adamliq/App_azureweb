// report.ips (splunk/DESIGN.md 23): the SessionAcc counters, the thin tallies, the per-IP fold,
// the population totals, the row selection and finish(), on hand-built aggregates; the demo IR's
// six synthetic attackers; and, when Python has written them, the vectors.json "ipstats" cases.

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, existsSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { gunzipSync } from "node:zlib";
import { Config } from "../src/engine/config.js";
import { webRequest, replace } from "../src/engine/parser.js";
import { sessionize, Sessionizer, viewOf } from "../src/engine/sessionize.js";
import { accFactory, sessionAgg, aggFromDict, aggToDict, AGG_FIELDS } from "../src/engine/aggregate.js";
import * as IPS from "../src/engine/ipstats.js";
import { PARTIAL } from "../src/engine/target.js";
import { LIBRARY } from "../src/engine/patterns.js";
import { canonical } from "../src/engine/pyjson.js";
import { correlate } from "../src/engine/correlate.js";
import { runIr } from "../src/engine/run.js";
import { STAGE_B_PENDING } from "./_util.mjs";
import "../src/engine/patternrun.js";          // registers the pattern layers, as parity_dump does

const here = dirname(fileURLToPath(import.meta.url));
const ROOT = join(here, "..", "..", "..");
const DEMO = join(ROOT, "docs", "demo", "data");
const VECTORS = join(ROOT, "tests", "fixtures", "ir", "vectors.json");
const D0 = 1797206400;                       // 2026-12-14T00:00:00Z

// ------------------------------------------------------------------ SessionAcc counters (23.3)

const WAF_BLOCK = { rules: ["942100"], groups: ["SQLI"], actions: ["block"], final_action: "block", mode: "prevention",
  blocked: true, matched: true, bot: "", challenge: "", custom: [], match_vars: [] };
const WAF_DETECT = { ...WAF_BLOCK, mode: "detection", blocked: false };
const req = (o) => replace(webRequest(), { category: "afd", host: "www.example.test", method: "GET", path: "/a",
  route: "/a", status: 200, ua_family: "chrome", ...o });

test("ipstats: SessionAgg gains first_block, ok_after_block and forwarded after origins", () => {
  const i = AGG_FIELDS.indexOf("origins");
  assert.deepEqual(AGG_FIELDS.slice(i, i + 4), ["origins", "first_block", "ok_after_block", "forwarded"]);
  // aggregate files written before the change read with zeros (SCHEMA_VERSION stays 1)
  const d = aggToDict(sessionAgg({ session_id: "s", entity: "ip:1.2.3.4", display: "1.2.3.4", kind: "ip", start: 1,
    end: 2, requests: 3, truncated: 0 }));
  delete d.first_block; delete d.ok_after_block; delete d.forwarded;
  const a = aggFromDict(d);
  assert.equal(a.first_block, 0.0); assert.equal(a.ok_after_block, 0); assert.equal(a.forwarded, 0);
});

test("ipstats: SessionAcc counts the first block, 2xx/3xx after it, and forwarded requests", () => {
  const cfg = new Config();
  const ip = "203.0.113.9";
  const rs = [
    req({ id: "1", ts: D0 + 1, socket_ip: ip, status: 200 }),
    req({ id: "2", ts: D0 + 10, socket_ip: ip, status: 403, waf: WAF_BLOCK }),
    req({ id: "3", ts: D0 + 20, socket_ip: ip, status: 200 }),
    req({ id: "4", ts: D0 + 30, socket_ip: ip, status: 302 }),
    req({ id: "5", ts: D0 + 40, socket_ip: ip, status: 404 }),
    req({ id: "6", ts: D0 + 50, socket_ip: "", client_ip: ip, status: 200 }),      // no socket IP: forwarded
    req({ id: "7", ts: D0 + 60, socket_ip: ip, status: 200, waf: WAF_DETECT }),     // detection mode
  ];
  const [s] = sessionize(rs, cfg, accFactory(cfg));
  const a = s.finish(cfg);
  assert.equal(a.entity, `ip:${ip}`);
  assert.equal(a.first_block, D0 + 10);
  assert.equal(a.ok_after_block, 4);              // 3, 4, 6, 7 (404 is not ok)
  assert.equal(a.forwarded, 1);
  assert.equal(s.nblk, 1);
  // the fold: block 1, the detection-mode block counts in detect
  const f = new IPS.IpFold(IPS.windowUnit([D0, D0 + 60]));
  f.add(a, null, false);
  const p = f.accs.get(ip);
  assert.deepEqual(p.waf, [1, 1, 0, 0, 0]);
  assert.equal(p.sab, 4);
  assert.equal(p.fwd, 1);
  // APIM: the address from the trusted X-Forwarded-For hop is not the peer
  const ap = [1, 2, 3].map((k) => req({ id: `a${k}`, category: "apim", ts: D0 + k, client_ip: "10.1.1.1", xff: ip,
    api: "orders", status: 200 }));
  const sess = sessionize(ap, cfg, accFactory(cfg)).map((x) => x.finish(cfg));
  const ipS = sess.find((x) => x.kind === "ip");
  assert.equal(ipS.entity, `ip:${ip}`);
  assert.equal(ipS.forwarded, 3);
  // a non-ip view never counts forwarded requests
  for (const x of sess) if (x.kind !== "ip") assert.equal(x.forwarded, 0);
});

test("ipstats: thin tallies of dropped ip: sessions (Sessionizer onDrop)", () => {
  const cfg = new Config();
  const thin = new Map();
  const sz = new Sessionizer(cfg, accFactory(cfg), (acc) => IPS.thinAdd(thin, acc));
  const v = viewOf("ip", "ip:198.51.100.7", "198.51.100.7");
  sz.feedOne(v, req({ id: "1", ts: D0 + 3590, socket_ip: "198.51.100.7", bytes_in: 10, bytes_out: 100 }));
  sz.feedOne(v, req({ id: "2", ts: D0 + 3700, socket_ip: "198.51.100.7", status: 403, waf: WAF_BLOCK, bytes_out: 5 }));
  const v2 = viewOf("key", "key:r/s", "API key s (r)");
  sz.feedOne(v2, req({ id: "3", ts: D0 + 4000, socket_ip: "198.51.100.7" }));        // not an ip: view: no tally
  sz.close();
  const t = IPS.thinSorted(thin).get("198.51.100.7");
  const h = Math.floor((D0 + 3590) / 3600), d = Math.floor(D0 / 86400);
  assert.deepEqual(t, [1, 2, D0 + 3590, D0 + 3700, 10, 105, 1, 0, 110, [[h, 2], [h + 1, 0]], [[d, 2]], null, []]);
  assert.equal(thin.size, 1);
});

test("ipstats: thin tallies keep every day and are order-independent (review thin-hours-cap)", () => {
  const out = [];
  const hours = [...Array(200).keys()];
  for (const order of [hours, [...hours].reverse(), [...hours.slice(100), ...hours.slice(0, 100)]]) {
    const m = new Map();
    for (const h of order) {
      const s = D0 + h * 3600 + 1;
      IPS.thinAdd(m, { addr: "198.18.0.9", entity: "ip:198.18.0.9", start: s, last: s + 1, n: h + 1, joined: 0,
        bytes_in: 0, bytes_out: 0, nblk: 0, fwd: 0 });
    }
    out.push(JSON.stringify([...IPS.thinSorted(m)]));
  }
  assert.equal(out[0], out[1]);
  assert.equal(out[0], out[2]);
  const t = JSON.parse(out[0])[0][1];
  assert.equal(t[9].length, IPS.THIN_HOURS_CAP);
  assert.deepEqual(t[9][0], [Math.floor(D0 / 3600), 1]);
  assert.equal(t[10].length, 9);                       // 200 hours: 9 UTC days, every one kept
  assert.equal(t[10].reduce((a, [, n]) => a + n, 0), t[1]);
});

test("ipstats: name sets stay bounded per address (review js-fold-memory-per-address)", () => {
  const W = IPS.windowUnit([D0, D0 + 3600]);
  const p = new IPS.IpAcc("203.0.113.9");
  const names = [...Array(100).keys()].map((i) => `h${String(i).padStart(3, "0")}.test`);
  const edges = names.map((h) => ({ host: h, category: "afd", api: "", ok: 1, s2xx: 1, s3xx: 0, s4xx: 0, s5xx: 0, s0: 0, waf_blocked: 0 }))
    .concat(names.map((h) => ({ host: `${h.split(".")[0]}.azurewebsites.net`, category: "app", api: "", ok: 1, s2xx: 1, s3xx: 0, s4xx: 0, s5xx: 0, s0: 0, waf_blocked: 0 })));
  p.add({ start: D0, end: D0 + 10, requests: 200, bytes_in: 0, bytes_out: 0, edges, waf_actions: {}, first_block: 0,
    stages: {}, ok_hosts: [...names].reverse(), hosts: Object.fromEntries(names.map((h) => [h, 1])), direct: { legacy: 1 },
    origins: names, distinct_routes: 1, forwarded: 0, xff: {}, asns: {}, countries: {}, resource_ids: {} }, null, false, W);
  for (const k of ["okHosts", "afd", "apps", "origins"]) assert.ok(p[k].size <= IPS.LIST_CAP, k);
  assert.deepEqual([...p.okHosts].sort(), names.slice(0, IPS.LIST_CAP));
  assert.deepEqual([...p.apps].sort(), names.slice(0, IPS.LIST_CAP).map((h) => h.split(".")[0]));     // site names, not hosts
  assert.equal(p.hosts.size, 100);                     // the count, up to HOSTS_COUNT_CAP
  // the maps an address never fills share one empty map
  const q = new IPS.IpAcc("203.0.113.10");
  assert.equal(q.attacks, q.rids);
  assert.equal(q.attacks.size, 0);
});

test("ipstats: known networks follow learn and evict (review known-nets-cache-stale)", () => {
  const cfg = new Config();
  const profiles = { profiles: new Map([["ip:198.51.100.7", 1], ["ip:203.0.113.9", 1]]) };
  assert.deepEqual([...IPS.knownNets(profiles, cfg)].sort(), ["198.51.100.0/24", "203.0.113.0/24"]);
  profiles.profiles.delete("ip:203.0.113.9");
  profiles.profiles.set("ip:192.0.2.44", 1);
  assert.deepEqual([...IPS.knownNets(profiles, cfg)].sort(), ["192.0.2.0/24", "198.51.100.0/24"]);
  assert.equal(IPS.siteName("legacy-reports.scm.azurewebsites.net"), "legacy-reports");
  assert.equal(IPS.siteName("www.contoso.test"), "www.contoso.test");
});

test("ipstats: the backend of a joined front request is credited (review resources-only-front-record)", () => {
  // tests/test_resources.py test_backend_of_a_joined_front_request_is_credited, in JS
  const cfg = Config.fromDict({ min_events_ip: 1, afd_backend: ["192.0.2.0/24"] });
  const A = "203.0.113.150";
  const FD = "/subscriptions/s1/resourcegroups/rg-edge/providers/microsoft.cdn/profiles/contoso-fd";
  const APIM = "/subscriptions/s1/resourcegroups/rg-api/providers/microsoft.apimanagement/service/contoso-apim";
  const APP = "/subscriptions/s2/resourcegroups/rg-web/providers/microsoft.web/sites/shop-web";
  const T0 = D0;
  const r = (i, ts, rid, cat, o = {}) => req({ id: `${cat}|${i}`, category: cat, ts, resource: rid.split("/").pop(), resource_id: rid,
    host: "www.contoso.test", path: `/p${i}`, route: `/p${i}`, ua: "Mozilla/5.0", ua_family: "Chrome", client_ip: A,
    socket_ip: cat === "afd" ? A : "", ...o });
  const reqs = [];
  for (let i = 0; i < 3; i++) {
    reqs.push(r(i, T0 + i * 10, FD, "afd", { tracking_ref: `ref${i}` }));
    reqs.push(r(100 + i, T0 + i * 10 + 0.05, APIM, "apim", { tracking_ref: `ref${i}`, client_ip: "192.0.2.7", host: "contoso-apim.azure-api.net" }));
  }
  reqs.push(r(9, T0 + 100, FD, "afd", { origin_forwarded: true, latency_ms: 40.0, tracking_ref: "ref9",
    backend_host: "shop-web.azurewebsites.net", backend_path: "/cart" }));
  reqs.push(r(10, T0 + 100.01, APP, "app", { client_ip: "192.0.2.8", host: "shop-web.azurewebsites.net", path: "/cart", route: "/cart" }));
  const out = correlate(reqs, cfg, {});
  const front = new Map(out.filter((x) => x.category === "afd").map((x) => [x.id, x]));
  assert.equal(front.get("afd|0").origin_rid, "apim|" + APIM);
  assert.equal(front.get("afd|9").origin_rid, "app|" + APP);
  const s = sessionize(out, cfg, accFactory(cfg)).map((x) => x.finish(cfg)).find((x) => x.entity === `ip:${A}`);
  const rv = (k) => s.resource_ids.get(k).slice(0, 2);         // [requests, blocked] of the 17-slot vector
  assert.deepEqual(rv("afd|" + FD), [4, 0]);
  assert.deepEqual(rv("apim|" + APIM), [3, 0]);      // once, though the APIM rows share the session
  assert.deepEqual(rv("app|" + APP), [1, 0]);
});

test("ipstats: sign-ins are capped by (-(fail+ok), ip)", () => {
  const m = new Map([["b", [1, 0]], ["a", [1, 0]], ["c", [5, 1]]]);
  const [kept, cut] = IPS.signinsCapped(m, 2);
  assert.equal(cut, 1);
  assert.deepEqual([...kept.keys()], ["c", "a"]);
});

// ------------------------------------------------------------------ windows (23.5)

test("ipstats: window unit, buckets and compare ranges", () => {
  assert.deepEqual(IPS.windowUnit(null), { unit: "day", u: 86400, t0: 0.0, buckets: 0, nDays: 0 });
  assert.equal(IPS.compareRanges(IPS.windowUnit(null)), null);
  const one = IPS.windowUnit([D0 + 100, D0 + 86399]);
  assert.deepEqual([one.unit, one.t0, one.buckets], ["hour", D0, 24]);
  assert.deepEqual(IPS.compareRanges(one), { basis: "half", previous: [0, 12], current: [12, 24] });
  // review ux-targeted-compare-empty-half: the window's own halves, never an empty side
  const late = IPS.windowUnit([D0 + 9 * 3600 + 5, D0 + 10 * 3600 + 5]);     // 09:00-10:00
  assert.deepEqual(IPS.compareRanges(late), { basis: "half", previous: [0, 1], current: [1, 2] });
  const pm = IPS.windowUnit([D0 + 14 * 3600, D0 + 86399]);
  assert.deepEqual(IPS.compareRanges(pm), { basis: "half", previous: [0, 5], current: [5, 10] });
  const odd = IPS.windowUnit([D0 + 3600, D0 + 5 * 3600]);
  assert.deepEqual(IPS.compareRanges(odd), { basis: "half", previous: [0, 2], current: [3, 5] });
  assert.equal(IPS.compareRanges(IPS.windowUnit([D0 + 7200, D0 + 7300])), null);
  const two = IPS.windowUnit([D0 + 20 * 3600, D0 + 86400 + 3600]);
  assert.deepEqual([two.unit, two.t0, two.buckets], ["hour", D0 + 20 * 3600, 6]);
  assert.deepEqual(IPS.compareRanges(two), { basis: "day", previous: [0, 4], current: [4, 6] });
  const three = IPS.windowUnit([D0, D0 + 2.5 * 86400]);
  assert.deepEqual([three.unit, three.t0, three.buckets], ["day", D0, 3]);
  assert.deepEqual(IPS.compareRanges(three), { basis: "day", previous: [1, 2], current: [2, 3] });
  assert.equal(IPS.median([]), null);
  assert.equal(IPS.median([3, 1, 2]), 2);
  assert.equal(IPS.median([1, 2, 3, 4.0005]), 2.5);
});

// ------------------------------------------------------------------ the fold and build (23.4, 23.5)

const edge = (o) => ({ host: "www.example.test", method: "GET", route: "/a", category: "afd", api: "", ok: 0, s2xx: 0,
  s3xx: 0, s4xx: 0, s5xx: 0, s0: 0, waf_blocked: 0, requests: 0, ...o });
function agg(ip, start, end, o = {}) {
  const entity = `ip:${ip}`;
  return sessionAgg({ session_id: `${entity}@${start}`, entity, display: ip, kind: "ip", start, end, requests: 1,
    truncated: 0, edges: [edge({ ok: 1, s2xx: 1, requests: 1 })], ...o });
}
const M = (o) => new Map(Object.entries(o));

/** A detect-shaped input: aggregates with their att ids, flags, known flags, thin and sign-ins */
function detectOf(items, { window, thin = new Map(), signins = new Map(), sources = {}, profiles = [], top, anomalousMax,
  anomalies = [], campaigns = [], memberOf = new Map(), devicesOf = new Map(), targeted = false, trunc = 0 }) {
  const cfg = new Config();
  const prof = new Map(profiles.map((e) => [e, {}]));
  const state = { cfg, profiles: { profiles: prof, get: (e) => prof.get(e) } };
  const W = IPS.windowUnit(window);
  const fold = new IPS.IpFold(W);
  const order = [...items].sort((x, y) => (x.a.start - y.a.start) || (x.a.entity < y.a.entity ? -1 : 1));
  const lives = [], types = [];
  for (const it of order) {
    fold.add(it.a, it.att ? [it.att, 0.9, "high"] : null, prof.has(it.a.entity));
    lives.push({ sid: it.a.session_id, entity: it.a.entity, kind: it.a.kind, start: it.a.start, requests: it.a.requests,
      maxsev: it.maxsev ?? 0, pat: [null, it.att ? [it.att, 0.9, "high"] : null] });
    types.push(it.types || []);
  }
  const report = { sources: { aad_signin: 0, mde_proc: 0, waf: 0, ...sources }, parse_stats: {}, enrichment: "off",
    anomalies, campaigns };
  if (trunc) report.anomalies_truncated = trunc;
  const prun = { ctx: { lib: true, defs: [{ id: "vuln_scanner", mitre: ["T1595.002 Active Scanning: Vulnerability Scanning"] },
    { id: "bola_enumeration", mitre: ["T1119 Automated Collection"] }] }, memberOf: new Map(), devicesOf,
    ps: { campaigns: new Map(campaigns.map((c) => [c.id, c])) } };
  lives.forEach((x, j) => { if (memberOf.has(x.sid)) prun.memberOf.set(j, memberOf.get(x.sid)); });
  report.ips = IPS.build({ fold, lives, types, prun, run: { thin, signins }, state, report, window, targeted,
    ...(top !== undefined ? { top } : {}), ...(anomalousMax !== undefined ? { anomalousMax } : {}) });
  return report;
}

function scenario(opts = {}) {
  const A = "10.0.0.1", B = "10.0.5.2", C = "10.0.1.5", E = "10.0.1.6";
  const t = D0 + 1000;
  const items = [
    // A: a blocked session, then two more (success after block streamed over the sessions)
    { a: agg(A, t, t + 100, { requests: 10, bytes_in: 100, bytes_out: 1000,
      edges: [edge({ ok: 5, s2xx: 5, s4xx: 5, waf_blocked: 3, requests: 10, host: "a.test" })],
      first_block: t + 50, ok_after_block: 2, waf_actions: M({ block: 4, log: 2 }), stages: M({ recon: [t + 1, 1], probe: [t + 20, 3] }),
      distinct_routes: 60, hosts: M({ "a.test": 6, "b.test": 2, "c.test": 2 }), ok_hosts: ["a.test"],
      xff: M({ spoofed: 2 }), forwarded: 1 }), att: "vuln_scanner", maxsev: 2 },
    { a: agg(A, t + 1000, t + 1100, { requests: 5, edges: [edge({ ok: 5, s2xx: 5, requests: 5 })] }), att: "vuln_scanner",
      types: ["OUTLIER", "PATTERN"], maxsev: 3 },
    { a: agg(A, t + 2000, t + 2010, { requests: 4, edges: [edge({ ok: 4, s2xx: 4, requests: 4 })], first_block: t + 2005,
      ok_after_block: 1 }) },
    // B: anomalous with no stage and no block: first_malicious falls back to its flagged session
    { a: agg(B, t + 500, t + 600, { requests: 20, edges: [edge({ category: "apim", api: "orders", ok: 20, s2xx: 20, requests: 20 })],
      direct: M({ "legacy-site": 3 }), origins: ["legacy-site.azurewebsites.net"] }), att: "bola_enumeration",
      types: ["OUTLIER"], maxsev: 2 },
    // C, E: not anomalous
    { a: agg(C, t + 43200, t + 43300, { requests: 50 }) },
    { a: agg(E, t + 43300, t + 43400, { requests: 3 }) },
  ];
  const hr = (x) => Math.floor(x / 3600), dy = (x) => Math.floor(x / 86400);
  const thin = new Map([[A, [1, 2, D0 + 500, D0 + 560, 7, 70, 1, 1, 60, [[hr(D0 + 500), 2]], [[dy(D0 + 500), 2]]]],
    ["10.9.9.9", [2, 3, D0 + 50000, D0 + 50001, 0, 0, 0, 0, 1, [[hr(D0 + 50000), 3]], [[dy(D0 + 50000), 3]]]]]);
  const signins = new Map([[B, [3, 1]], ["172.16.0.1", [5, 0]]]);
  const anomalies = [
    { kind: "ip", entity: `ip:${A}`, stages: { recon: 1, probe: 2, post: 3 }, analysis: { verdict: "suspicious", risk_score: 6 } },
    { kind: "ip", entity: `ip:${B}`, stages: { recon: 1 }, analysis: { verdict: "likely_malicious", risk_score: 9 } },
  ];
  const campaigns = [{ id: "K0001", kill_chain: { stages: { probe: 1, foothold: 2 }, full_chain: true,
    mitre: ["T1505.003 Server Software Component: Web Shell"] } }];
  return detectOf(items, { window: [D0 + 500, t + 43400], thin, signins, sources: { aad_signin: 9, mde_proc: 1 },
    profiles: [`ip:${C}`, "ip:10.0.0.99"], anomalies, campaigns,
    memberOf: new Map([[`ip:${B}@${t + 500}`, "K0001"]]), devicesOf: new Map([["K0001", ["web01"]]]), ...opts });
}

test("ipstats: per-IP formulas on hand-built aggregates", () => {
  const rep = scenario();
  const ips = rep.ips;
  const t = D0 + 1000;
  assert.equal(ips.version, 4);
  assert.deepEqual([ips.unit, ips.t0, ips.buckets], ["hour", D0, 13]);
  assert.deepEqual([ips.rows_total, ips.rows_kept], [4, 4]);
  const row = (ip) => ips.rows.find((r) => r.ip === ip);
  const a = row("10.0.0.1");
  assert.equal(a.first_seen, D0 + 500);                        // the thin tally is earlier
  assert.equal(a.last_seen, t + 2010);
  assert.equal(a.duration_s, t + 2010 - D0 - 500);
  assert.equal(a.active_s, 270);
  assert.equal(a.requests, 21); assert.equal(a.sessions, 4);
  assert.equal(a.bytes_out, 1070);
  assert.deepEqual(a.status, { "2xx": 14, "3xx": 0, "4xx": 5, "5xx": 0, none: 0 });
  assert.deepEqual(a.waf, { block: 4, detect: 1, challenge: 0, log: 2, allow: 0 });
  assert.equal(a.success_after_block, 2 + 5 + 4);
  assert.deepEqual(a.signins, { failed: 0, ok: 0 });
  assert.equal(a.anomalies, 1);
  assert.deepEqual(a.types, ["OUTLIER", "PATTERN"]);
  assert.equal(a.max_severity, 3);
  assert.deepEqual(a.attacks, [{ id: "vuln_scanner", sessions: 2, requests: 15, blocked: 3, failed: 2, succeeded: 10,
    succeeded_basis: "status_2xx", corroborated: 0, mitre: ["T1595.002"] }]);
  assert.equal(a.first_malicious, t + 20);                     // the probe stage, before the first block
  assert.equal(a.time_to_detect_s, t + 20 - D0 - 500);
  assert.equal(a.time_to_block_s, 30);
  assert.equal(a.paths, 60);
  assert.equal(a.paths_per_min, 13.33);
  assert.equal(a.aggressiveness, "spray");
  assert.deepEqual(a.assets, { hosts: ["a.test"], n_hosts: 3, afd: ["a.test", "www.example.test"], apim_apis: [], app_sites: [], origins: [] });
  assert.deepEqual(a.attribution, { direct: 19, forwarded: 2, spoofed_claims: 2, direct_share: 0.9048 });
  assert.equal(a.baseline, "new_in_known_net");                // 10.0.0.99 is a baseline profile
  assert.equal(a.days_seen, 1);
  assert.deepEqual(a.buckets, [0]);
  const b = row("10.0.5.2");
  assert.equal(b.first_malicious, t + 500);
  assert.equal(b.time_to_detect_s, 0);
  assert.equal(b.time_to_block_s, null);
  assert.deepEqual(b.signins, { failed: 3, ok: 1 });
  assert.deepEqual(b.campaigns, ["K0001"]); assert.deepEqual(b.devices, ["web01"]); assert.equal(b.full_chain, true);
  assert.deepEqual(b.mitre, ["T1119", "T1505.003"]);
  assert.equal(b.direct_to_origin, true);
  assert.deepEqual(b.assets.apim_apis, ["orders"]);
  assert.deepEqual(b.assets.app_sites, ["legacy-site"]);
  assert.equal(row("10.0.1.5").baseline, "returning");
  assert.equal(row("10.0.1.5").first_malicious, null);
  // detect order: (-anomalies, -requests, ip)
  assert.deepEqual(ips.rows.map((r) => r.ip), ["10.0.0.1", "10.0.5.2", "10.0.1.5", "10.0.1.6"]);
  // population: the thin-only address counts, the sign-in-only one does not
  const T = ips.totals;
  assert.equal(T.ips, 5); assert.equal(T.thin_ips, 1); assert.equal(T.thin_requests, 3);
  assert.equal(T.requests, 21 + 20 + 50 + 3 + 3); assert.equal(T.sessions, 4 + 1 + 1 + 1 + 2);
  assert.equal(T.anomalous, 2);
  assert.deepEqual(T.baseline, { returning: 1, new_in_known_net: 2, new: 1 });   // regular addresses; 10.0.1.6 shares a /24 with a profile
  assert.equal(T.blocked_requests, 4); assert.equal(T.waf_detect, 1);
  assert.equal(T.blocked_share, 0.0412);
  assert.deepEqual(T.aggressiveness, { spray: 1, focused: 3 });
  assert.deepEqual(T.attribution, { direct: 95, forwarded: 2, spoofed_claims: 2, ips_forwarded: 1 });
  assert.equal(T.direct_to_origin, 1);
  assert.deepEqual(T.signins, { failed: 8, ok: 1, ips: 2, ips_without_web: 1 });
  assert.equal(T.likely_malicious, null);
  assert.equal(T.verdicts_complete, true);
  assert.equal(ips.series.ips.length, 13);
  assert.deepEqual(ips.series.requests.reduce((x, y) => x + y, 0), T.requests);
  assert.equal(ips.series.ips[0], 2);                          // A and B
  assert.equal(ips.series.ips[13 - 1], 3);                     // C, E and the thin-only IP (clamped)
  // 13 hourly buckets: the window's halves, 6 against 6 (the middle hour in neither)
  assert.deepEqual([ips.compare.previous.from, ips.compare.previous.to, ips.compare.current.from, ips.compare.current.to], [0, 6, 7, 13]);
  assert.deepEqual(ips.compare.previous, { from: 0, to: 6, ips: 2, new: 1, requests: ips.series.requests.slice(0, 6).reduce((x, y) => x + y, 0), malicious: null });
  assert.deepEqual(ips.compare.current.requests, ips.series.requests.slice(7).reduce((x, y) => x + y, 0));
  assert.deepEqual(ips.hist.requests, [1, 3, 0, 0, 0]);
  assert.deepEqual(ips.other, { ips: 1, sessions: 2, requests: 3, bytes_in: 0, bytes_out: 0, blocked_requests: 0, anomalous: 0, cisa_ips: 0 });
  assert.deepEqual(ips.data, { waf: false, signin: true, defender: true, cisa: true });
});

test("ipstats: finish fills the verdict fields, re-sorts, and is idempotent", () => {
  const rep = scenario();
  IPS.finish(rep);
  const once = canonical(rep.ips);
  IPS.finish(rep);
  assert.equal(canonical(rep.ips), once);
  const ips = rep.ips;
  assert.deepEqual(ips.rows.map((r) => [r.ip, r.verdict, r.max_risk]),
    [["10.0.5.2", "likely_malicious", 9], ["10.0.0.1", "suspicious", 6], ["10.0.1.5", null, null], ["10.0.1.6", null, null]]);
  const b = ips.rows[0];
  assert.deepEqual(b.stages, ["recon", "probe", "foothold"]);   // the anomaly's web stage, the campaign's kill chain
  assert.deepEqual(ips.rows[1].stages, ["recon", "probe"]);     // web "post" is dropped
  const T = ips.totals;
  assert.deepEqual([T.likely_malicious, T.suspicious, T.benign_anomalous, T.new_malicious, T.malicious_blocked],
    [1, 1, 0, 1, 0]);
  assert.equal(T.median_time_to_block_s, null);
  assert.equal(T.median_time_to_detect_s, 0);
  assert.equal(ips.series.malicious[0], 1);
  assert.equal(ips.compare.previous.malicious, 1);
  assert.equal(ips.compare.current.malicious, 0);
  assert.deepEqual(ips.attack_types.map((x) => [x.id, x.ips, x.likely_malicious, x.requests]),
    [["bola_enumeration", 1, 1, 20], ["vuln_scanner", 1, 0, 15]]);
  assert.deepEqual(ips.assets.slice(0, 3).map((x) => [x.kind, x.name, x.likely_malicious]),
    [["api", "orders", 1], ["app", "legacy-site", 1], ["device", "web01", 1]]);
  assert.deepEqual(ips.mitre, { T1119: "Automated Collection", "T1505.003": "Server Software Component: Web Shell",
    "T1595.002": "Active Scanning: Vulnerability Scanning" });
});

test("ipstats: caps cut rows into other and say so; targeted runs", () => {
  const rep = scenario({ top: 1, anomalousMax: 1 });
  const ips = rep.ips;
  assert.deepEqual(ips.caps, { anomalous: 1, top: 1, cisa: 2000, timeline: { buckets_per_row: 400, points: 40000 } });
  assert.deepEqual(ips.rows.map((r) => r.ip), ["10.0.0.1", "10.0.1.5"]);   // max severity 3 first, then the top IP
  assert.equal(ips.other.anomalous, 1);
  assert.equal(ips.other.ips, 3);
  assert.equal(ips.totals.verdicts_complete, false);
  IPS.finish(rep);
  assert.equal(rep.ips.totals.verdicts_complete, false);
  const tr = scenario({ trunc: 3 });
  assert.equal(tr.ips.totals.verdicts_complete, false);
  const tg = scenario({ targeted: true });
  assert.equal(tg.ips.totals.signins.ips_without_web, null);
  assert.ok(PARTIAL.includes("ips_population"));
  // no sign-in records: signins null everywhere
  const ns = scenario({ sources: { aad_signin: 0 } });
  assert.equal(ns.ips.totals.signins, null);
  assert.ok(ns.ips.rows.every((r) => r.signins === null));
});

test("ipstats: sessions over midnight, a 3-day window, an empty run", () => {
  const ip = "192.0.2.77";
  const rep = detectOf([{ a: agg(ip, D0 - 600, D0 + 600, { requests: 9 }) }, { a: agg(ip, D0 + 86400 + 10, D0 + 86400 + 20) }],
    { window: [D0 - 600, D0 + 86400 + 20] });
  const r = rep.ips.rows[0];
  assert.equal(rep.ips.unit, "day");
  assert.deepEqual(r.buckets, [0, 1, 2]);
  assert.equal(r.days_seen, 3);
  assert.deepEqual(rep.ips.series.requests, [9, 0, 1]);
  assert.deepEqual(rep.ips.compare, { basis: "day", previous: { from: 1, to: 2, ips: 1, new: 0, requests: 0, malicious: null },
    current: { from: 2, to: 3, ips: 1, new: 0, requests: 1, malicious: null } });
  const empty = detectOf([], { window: null });
  assert.deepEqual([empty.ips.rows, empty.ips.buckets, empty.ips.compare, empty.ips.totals.ips], [[], 0, null, 0]);
  IPS.finish(empty);
  assert.equal(empty.ips.totals.median_time_to_detect_s, null);
});

// ------------------------------------------------------------------ the demo IR (23.9)

test("ipstats: the demo IR's synthetic attackers", { timeout: 600_000 }, async (t) => {
  const mpath = join(DEMO, "manifest.json");
  if (!existsSync(mpath)) return t.skip("no demo data");
  const man = JSON.parse(readFileSync(mpath, "utf8"));
  const rd = (names) => names.map((n) => gunzipSync(readFileSync(join(DEMO, n))).toString("utf8"));
  const cfg = JSON.parse(readFileSync(join(DEMO, man.config), "utf8"));
  const { report } = await runIr({ cfg, baseline: rd(man.baseline), live: rd(man.live), detail: man.flow.detail, learn: man.flow.learn });
  const ips = report.ips;
  const row = (ip) => ips.rows.find((r) => r.ip === ip);
  const a = row("203.0.113.150");
  assert.deepEqual([a.requests, a.baseline, a.aggressiveness, a.paths, a.paths_per_min, a.full_chain, a.devices, a.verdict],
    [810, "new", "spray", 489, 7.01, true, ["web-iis01"], "likely_malicious"]);
  assert.deepEqual(a.status, { "2xx": 252, "3xx": 0, "4xx": 549, "5xx": 9, none: 0 });
  assert.deepEqual([a.waf.block, a.waf.log, a.success_after_block, a.signins.failed, a.signins.ok], [61, 689, 194, 40, 0]);
  assert.deepEqual([a.time_to_detect_s, a.time_to_block_s, a.attribution.forwarded], [14.105, 345.895, 60]);
  assert.equal(row("198.51.100.160").baseline, "new_in_known_net");
  assert.equal(row("198.51.100.23").time_to_block_s, 0);
  assert.equal(row("203.0.113.88").aggressiveness, "focused");
  assert.equal(row("203.0.113.88").time_to_block_s, null);
  assert.equal(row("192.0.2.150").direct_to_origin, true);
  assert.deepEqual(row("91.200.15.27").attacks.map((x) => x.id), ["credential_stuffing"]);
  assert.deepEqual(ips.rows.slice(0, 4).map((r) => r.ip), ["203.0.113.150", "198.51.100.160", "203.0.113.88", "198.51.100.23"]);
  assert.deepEqual([ips.rows_total, ips.totals.anomalous, ips.totals.likely_malicious, ips.totals.suspicious],
    [800, 123, 75, 5]);
  assert.deepEqual(ips.totals.aggressiveness, { spray: 4, focused: 796 });
  assert.deepEqual([ips.totals.blocked_requests, ips.totals.success_after_block, ips.totals.ips_success_after_block,
    ips.totals.malicious_blocked], [4857, 3312, 58, 30]);
});

// ------------------------------------------------------------------ Python's vectors

/** webprint.ipstats.run_case in JS: {ips: the detect block, finished: after finish} */
function runCase(inp) {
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
  const fold = new IPS.IpFold(IPS.windowUnit(window));
  aggs.forEach((a, i) => fold.add(a, pats[i] ? [pats[i], 0.0, "high"] : null, prof.has(a.entity)));
  const lives = aggs.map((a, i) => ({ kind: a.kind, entity: a.entity, start: a.start, end: a.end, cls: 0,
    requests: a.requests, maxsev: sevs[i], pat: [null, pats[i] ? [pats[i], 0.0, "high"] : null] }));
  const caps = inp.caps ? { anomalousMax: inp.caps[0], top: inp.caps[1], ...(inp.caps.length > 2 ? { cisaMax: inp.caps[2] } : {}) } : {};
  const thin = new Map(Object.entries(inp.thin || {}).sort((x, y) => (x[0] < y[0] ? -1 : 1)));
  const ips = IPS.build({ fold, lives, types, prun: null, run: { thin, signins: new Map(Object.entries(inp.signins || {})) },
    state, report, window, targeted: !!inp.targeted, defs: [...LIBRARY], ...caps, compared: inp.compared !== false,
    ...(inp.tl_points !== undefined && inp.tl_points !== null ? { tlPointsMax: inp.tl_points } : {}) });
  const built = JSON.parse(JSON.stringify(ips));
  report.ips = ips;
  IPS.finish(report);
  return { ips: built, finished: JSON.parse(JSON.stringify(report.ips)) };
}

test("vectors.json ipstats: build and finish equal Python's", { skip: STAGE_B_PENDING }, (t) => {
  if (!existsSync(VECTORS)) return t.skip("no vectors.json");
  const v = JSON.parse(readFileSync(VECTORS, "utf8")).ipstats;
  if (!v) return t.skip("vectors.json has no ipstats section yet (python -m webprint.ir vectors)");
  for (const [inp, want] of v) {
    const got = runCase(inp);
    // vectors written before the Azure resource ids (no totals.resources): compare without them
    if (want.ips && want.ips.totals && !("resources" in want.ips.totals)) {
      for (const b of [got.ips, got.finished]) {
        delete b.totals.resources;
        for (const r of b.rows) { delete r.resources; delete r.resources_more; }
      }
    }
    assert.equal(canonical(got.ips), canonical(want.ips), `${inp.name}: detect block`);
    assert.equal(canonical(got.finished), canonical(want.finished), `${inp.name}: finished block`);
  }
});

test("ipstats without a baseline (compared: false, splunk/DESIGN.md 22.12): seen-before not answered", (t) => {
  if (!existsSync(VECTORS)) return t.skip("no vectors.json");
  const v = JSON.parse(readFileSync(VECTORS, "utf8")).ipstats;
  if (!v) return t.skip("no ipstats vectors");
  const [inp] = v.find(([x]) => x.name === "day") || [];
  if (!inp) return t.skip("no day case");
  const on = runCase(inp), off = runCase({ ...inp, compared: false });
  for (const k of ["ips", "finished"]) {
    const b = off[k], ref = on[k];
    assert.ok(b.rows.length && b.rows.every((r) => r.baseline === null));
    assert.equal(b.totals.baseline, null);
    assert.equal(b.totals.new_malicious, null);
    assert.equal(b.series.new, null);
    assert.equal(b.compare.previous.new, null);
    assert.equal(b.compare.current.new, null);
    assert.deepEqual(Object.keys(b.series), Object.keys(ref.series));
    const strip = (r) => { const { baseline, ...rest } = r; return rest; };
    assert.equal(canonical(b.rows.map(strip)), canonical(ref.rows.map(strip)));
    assert.deepEqual(b.series.ips, ref.series.ips);
  }
});

// ------------------------------------------------------------------ per-IP time lapse (IPS 4)

const MCOLS = ["adaptive", "scripted", "interactive", "mixed", "unknown", "ai_suspected", "ai_confirmed"];
const caseOf = (name) => {
  const v = JSON.parse(readFileSync(VECTORS, "utf8")).ipstats || [];
  const x = v.find(([inp]) => inp.name === name);
  return x ? x[0] : null;
};

test("time lapse: timelineStep boundaries and power-of-two folds (T-PY-1)", () => {
  for (const [span, step] of [[0, 60], [7200, 60], [7201, 300], [28800, 300], [28801, 900], [172800, 900],
    [172801, 3600], [1209600, 3600], [1209601, 86400], [399 * 86400, 86400], [401 * 86400, 172800],
    [800 * 86400, 345600], [1600 * 86400, 691200]]) {
    const [s, t0, nb] = IPS.timelineStep(D0, D0 + span);
    assert.equal(s, step, `span ${span}`);
    assert.equal(t0, Math.floor(D0 / s) * s);
    assert.ok(nb <= IPS.TL_BUCKETS_MAX);
  }
});

test("vectors.json ipstats_timeline: steps and the IpAcc fold equal Python's (T-PY-7)", (t) => {
  if (!existsSync(VECTORS)) return t.skip("no vectors.json");
  const all = JSON.parse(readFileSync(VECTORS, "utf8"));
  const v = all.ipstats_timeline;
  if (!v) return t.skip("no ipstats_timeline vectors");
  for (const [first, last, want] of v.steps) assert.deepEqual(IPS.timelineStep(first, last), want, `${first} ${last}`);
  for (const [inp] of all.ipstats) {
    const fold = new IPS.IpFold(IPS.windowUnit(inp.window ? [...inp.window] : null));
    const prof = new Set(inp.profiles || []);
    for (const d of inp.aggs || []) { const a = aggFromDict(d); fold.add(a, null, prof.has(a.entity)); }
    const got = Object.fromEntries([...fold.accs.keys()].sort().map((k) => [k, fold.accs.get(k).tlJson()]));
    assert.deepEqual(got, v.folds[inp.name], inp.name);
  }
});

test("time lapse: the fold is order-free; append, bump, insert, grow and re-key the buffers", (t) => {
  const inp = caseOf("timeline");
  if (!inp) return t.skip("no timeline case");
  const aggs = inp.aggs.map(aggFromDict);
  const W = IPS.windowUnit([...inp.window]);
  const fold = (order) => {
    const f = new IPS.IpFold(W);
    for (const i of order) f.add(aggs[i], null, false);
    return Object.fromEntries([...f.accs].map(([k, p]) => [k, p.tlJson()]));
  };
  const ref = fold(aggs.map((_, i) => i));
  let seed = 7;
  const rnd = () => (seed = (seed * 1103515245 + 12345) % 2147483648) / 2147483648;
  for (let n = 0; n < 30; n++) {
    const order = aggs.map((_, i) => i);
    for (let i = order.length - 1; i > 0; i--) { const j = Math.floor(rnd() * (i + 1)); [order[i], order[j]] = [order[j], order[i]]; }
    assert.deepEqual(fold(order), ref);
  }
  // 1-minute sessions: the buffer grows past its first 2 keys, out-of-order starts insert
  const p = new IPS.IpAcc("x");
  const mk = (s, e, n) => aggFromDict({ ...inp.aggs[4], start: s, end: e, requests: n });
  const starts = [0, 600, 120, 1200, 1800, 60, 2400, 120];
  for (const s of starts) p.add(mk(D0 + s, D0 + s + 5, 1), null, false, W, false);
  const j = p.tlJson();
  assert.equal(j.step, 60);
  assert.deepEqual(j.keys, [...new Set(starts)].sort((a, b) => a - b).map((s) => Math.floor((D0 + s) / 60)));
  assert.equal(j.vals[j.keys.indexOf(Math.floor((D0 + 120) / 60))][0], 4);    // bumped twice (2 x 2xx)
  assert.ok(p.tl.length >= 8 * 11 && p.tlN === 7);
  // a long session re-keys to 1 hour: one key left, back to the single-key form (no buffers)
  p.add(mk(D0 + 30, D0 + 5 * 86400, 1), null, false, W, false);
  assert.equal(p.tlg, 3600);
  assert.equal(p.tlN, 0);
  assert.equal(p.tl.length, 0);
  assert.deepEqual(p.tlJson().vals, [[...p.status, ...p.waf]]);
});

test("time lapse: rows, sums, points cap in build order, finish leaves it (T-PY-2/3/4)", (t) => {
  const inp = caseOf("timeline");
  if (!inp) return t.skip("no timeline case");
  const out = runCase(inp);
  const b = out.ips;
  assert.equal(b.version, 4);
  assert.deepEqual(b.rows.map((r) => r.ip), ["203.0.113.160", "198.51.100.71", "198.51.100.70", "2001:db8:5::97"]);
  assert.deepEqual(b.rows.filter((r) => r.timeline_omitted).map((r) => r.ip), ["198.51.100.71"]);
  const tb = b.timeline;
  assert.deepEqual([tb.rows_with, tb.rows_total, tb.points, tb.omitted_rows, tb.points_max], [3, 4, 9, 1, 12]);
  assert.deepEqual(tb.exec_bits, MCOLS);
  const unk = 1 << MCOLS.indexOf("unknown");
  const a = b.rows[0].timeline;
  assert.deepEqual([a.step, a.nb, a.tally_missing], [86400, 21, 0]);
  assert.deepEqual(a.rows[0], [0, 1, 1, 1, 12, 5, 7, 0, 5, 0, 0, 1, 0, 2, 7, 3, 0, unk]);
  const full = runCase({ ...inp, tl_points: null });
  for (const r of full.ips.rows) {
    const tl = r.timeline;
    assert.equal(tl.tally_missing, 0);
    const s = new Array(18).fill(0);
    for (const x of tl.rows) x.forEach((v, c) => { s[c] += v; });
    assert.deepEqual(s.slice(6, 11), [r.status["2xx"], r.status["3xx"], r.status["4xx"], r.status["5xx"], r.status.none]);
    assert.deepEqual(s.slice(11, 15), [r.waf.detect, r.waf.challenge, r.waf.log, r.waf.allow]);
    assert.equal(s[4] + tl.thin.reduce((x, y) => x + y[2], 0), r.requests);
  }
  const c = full.ips.rows.find((r) => r.ip === "198.51.100.71").timeline;
  assert.deepEqual(c.rows.map((x) => x[2]), [1, 1, 2, ...new Array(28).fill(1)]);
  for (const r of out.finished.rows) {
    const r0 = b.rows.find((x) => x.ip === r.ip);
    assert.deepEqual(r.timeline, r0.timeline);
    assert.equal(r.timeline_omitted, r0.timeline_omitted);
  }
});
