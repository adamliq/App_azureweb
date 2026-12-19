// Azure resource ids (DESIGN.md 25.5): the parser keeps the whole resourceId lower-cased next to
// its last segment; parsing into subscription / resource group / provider / name; the per
// session counters; the report.ips rows and totals; the strict portal link; and Python's
// vectors.json "resource_ids" cases.

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, existsSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { Config } from "../src/engine/config.js";
import { parseRecord, webRequest, replace } from "../src/engine/parser.js";
import { sessionize } from "../src/engine/sessionize.js";
import { accFactory, aggFromDict, aggToDict, RID_SESSION_CAP, OTHER_RID } from "../src/engine/aggregate.js";
import { RID_MAX, lastSegment, resourceId, parseResourceId, resourceEntry, ridKey, portalUrl } from "../src/engine/azres.js";
import * as IPS from "../src/engine/ipstats.js";

const here = dirname(fileURLToPath(import.meta.url));
const VECTORS = join(here, "..", "..", "..", "tests", "fixtures", "ir", "vectors.json");
const D0 = 1797206400;                       // 2026-12-14T00:00:00Z
const SUB = "11111111-2222-3333-4444-555555555555";
const AFD = `/SUBSCRIPTIONS/${SUB}/RESOURCEGROUPS/RG-SHOP-EDGE/PROVIDERS/MICROSOFT.CDN/PROFILES/contoso-fd`;
const NONE = { subscription: null, resource_group: null, provider: null, name: null };

test("azres: whole id lower-cased, last segment as before, upper and lower case alike", () => {
  const low = AFD.toLowerCase();
  assert.equal(resourceId(AFD), low);
  assert.equal(resourceId(low), low);
  assert.equal(lastSegment(AFD), "contoso-fd");
  assert.equal(lastSegment(resourceId(AFD)), lastSegment(AFD));
  assert.deepEqual(parseResourceId(resourceId(AFD)), { subscription: SUB, resource_group: "rg-shop-edge",
    provider: "microsoft.cdn/profiles", name: "contoso-fd" });
  assert.deepEqual(parseResourceId(AFD), parseResourceId(low));
  assert.equal(resourceId(""), "");
  // longer than RID_MAX: only the last segment is kept (untrusted text)
  const long = `/subscriptions/${SUB}/resourceGroups/${"g".repeat(RID_MAX)}/providers/Microsoft.Web/sites/Site1`;
  assert.equal(resourceId(long), "site1");
  assert.deepEqual(parseResourceId(long), NONE);
});

test("azres: missing, malformed and extra segments give nulls, never an error", () => {
  for (const x of [undefined, null, 42, {}, "", " ", "contoso-fd", "subscriptions/x", "/subscriptions", "/subscriptions/",
    "/resourceGroups/rg", "//subscriptions/s", "/subscriptions//resourceGroups/rg"]) {
    assert.deepEqual(parseResourceId(x), NONE, JSON.stringify(x));
  }
  assert.deepEqual(parseResourceId("/subscriptions/s/resourceGroups/rg"),
    { subscription: "s", resource_group: "rg", provider: null, name: null });
  assert.deepEqual(parseResourceId("/subscriptions/s/resourceGroups/rg/providers/Microsoft.Web/sites"),
    { subscription: "s", resource_group: "rg", provider: null, name: null });
  assert.deepEqual(parseResourceId("/subscriptions/s/resourceGroups/rg/providers/Microsoft.Web/sites/app/slots/staging"),
    { subscription: "s", resource_group: "rg", provider: "microsoft.web/sites", name: "app" });
  assert.deepEqual(parseResourceId("  /subscriptions/S/resourceGroups/RG/providers/A.B/c/D/  "),
    { subscription: "s", resource_group: "rg", provider: "a.b/c", name: "d" });
});

test("azres: resource entries and types; WAF-only requests count on the Front Door key", () => {
  assert.equal(ridKey("waf", "x"), "afd|x");
  assert.equal(ridKey("apim", "x"), "apim|x");
  const id = resourceId(AFD);
  assert.deepEqual(resourceEntry(ridKey("afd", id)), { id, type: "frontdoor", subscription: SUB,
    resource_group: "rg-shop-edge", provider: "microsoft.cdn/profiles", name: "contoso-fd" });
  const pol = `/subscriptions/${SUB}/resourcegroups/rg/providers/microsoft.network/frontdoorwebapplicationfirewallpolicies/p1`;
  assert.equal(resourceEntry("afd|" + pol).type, "waf");
  assert.equal(resourceEntry(`apim|/subscriptions/s/resourcegroups/rg/providers/microsoft.apimanagement/service/a`).type, "apim");
  assert.equal(resourceEntry(`app|/subscriptions/s/resourcegroups/rg/providers/microsoft.web/sites/a`).type, "appservice");
  // an IR 1 id (the last segment only): the type comes from the category, the parts are null
  assert.deepEqual(resourceEntry("app|legacy-reports"), { id: "legacy-reports", type: "appservice", ...NONE });
  assert.equal(resourceEntry("afd|contoso-fd").type, "frontdoor");
});

test("azres: the portal link only for a strict /subscriptions/<guid>/resourcegroups/../providers/ns/type/name", () => {
  const id = resourceId(AFD);
  assert.equal(portalUrl(id), "https://portal.azure.com/#resource" + id);
  assert.equal(portalUrl(AFD), "https://portal.azure.com/#resource" + id);
  for (const bad of ["", "contoso-fd", "/subscriptions/s/resourcegroups/rg/providers/microsoft.web/sites/a",
    `/subscriptions/${SUB}/resourcegroups/rg/providers/microsoft.web/sites/a/slots/b`,
    `/subscriptions/${SUB}/resourcegroups/rg/providers/microsoft.web/sites`,
    `/subscriptions/${SUB}/resourcegroups/rg/providers/microsoft.web/sites/a?x=1`,
    `/subscriptions/${SUB}/resourcegroups/rg/providers/microsoft.web/sites/a#b`,
    `/subscriptions/${SUB}/resourcegroups/rg/providers/microsoft.web/sites/<script>`,
    `/subscriptions/${SUB}/resourcegroups/rg/providers/microsoft.web/sites/a%2f..`,
    `/subscriptions/${SUB}/resourcegroups/rg/providers/microsoft.web/sites/a/`,
    `javascript:alert(1)//subscriptions/${SUB}/resourcegroups/rg/providers/microsoft.web/sites/a`,
    null, undefined, 7]) {
    assert.equal(portalUrl(bad), null, String(bad));
  }
});

test("azres: the parser keeps resource_id next to resource (Log Analytics _ResourceId too; tests/fixtures/ir odd records cover every category)", () => {
  const cfg = new Config();
  const afd = { category: "FrontDoorAccessLog", time: "2026-12-15T10:00:01Z", resourceId: AFD, trackingReference: "r1",
    httpMethod: "GET", requestUri: "https://www.contoso-shop.test/a", hostName: "www.contoso-shop.test",
    clientIp: "203.0.113.45", socketIp: "203.0.113.45", httpStatusCode: "200" };
  const r = parseRecord(afd, cfg, {});
  assert.equal(r.resource, "contoso-fd");
  assert.equal(r.resource_id, AFD.toLowerCase());
  // Log Analytics: TimeGenerated / _ResourceId
  const la = { ...afd, TimeGenerated: afd.time, _ResourceId: AFD };
  delete la.time; delete la.resourceId;
  const r2 = parseRecord(la, cfg, {});
  assert.equal(r2.resource_id, AFD.toLowerCase());
  assert.equal(r2.resource, "contoso-fd");
  // missing
  const r3 = parseRecord({ ...afd, resourceId: undefined }, cfg, {});
  assert.equal(r3.resource_id, "");
  assert.equal(r3.resource, "");
});

// ------------------------------------------------------------------ SessionAgg.resource_ids

const BLOCK = { rules: ["942100"], groups: ["SQLI"], actions: ["block"], final_action: "block", mode: "prevention",
  blocked: true, matched: true, bot: "", challenge: "", custom: [], match_vars: [] };
const req = (o) => replace(webRequest(), { category: "afd", host: "www.example.test", method: "GET", path: "/a",
  route: "/a", status: 200, ua_family: "chrome", socket_ip: "203.0.113.9", ...o });

test("azres: ip: sessions count requests and blocks per <cat>|<id>, capped with (other)", () => {
  const cfg = new Config();
  const fd = resourceId(AFD), api = "/subscriptions/s/resourcegroups/rg/providers/microsoft.apimanagement/service/a";
  const rs = [
    req({ id: "1", ts: D0 + 1, resource_id: fd }),
    req({ id: "2", ts: D0 + 2, resource_id: fd, status: 403, waf: BLOCK }),
    req({ id: "3", ts: D0 + 3, category: "waf", resource_id: fd, status: 403, waf: BLOCK }),
    req({ id: "4", ts: D0 + 4, category: "apim", client_ip: "203.0.113.9", socket_ip: "", resource_id: api }),
    req({ id: "5", ts: D0 + 5, resource_id: "" }),
  ];
  const [s] = sessionize(rs, cfg, accFactory(cfg));
  const a = s.finish(cfg);
  assert.equal(a.kind, "ip");
  // the first two slots of the rid vector (DESIGN.md 27: 17 slots) are [requests, blocked]
  assert.deepEqual([...a.resource_ids].map(([k, v]) => [k, v.slice(0, 2)]), [["afd|" + fd, [3, 2]], ["apim|" + api, [1, 0]]]);
  assert.equal(a.resource_ids.get("afd|" + fd).length, 17);
  // the JSON form round-trips; files without the field read as {}
  assert.deepEqual([...aggFromDict(aggToDict(a)).resource_ids], [...a.resource_ids]);
  const d = aggToDict(a);
  delete d.resource_ids;
  assert.equal(aggFromDict(d).resource_ids.size, 0);
  // cap: RID_SESSION_CAP ids, the rest under (other)
  const many = [];
  for (let i = 0; i < RID_SESSION_CAP + 5; i++) many.push(req({ id: `m${i}`, ts: D0 + 10 + i, resource_id: `/x/${String(i).padStart(3, "0")}` }));
  const [m] = sessionize(many, cfg, accFactory(cfg));
  const ma = m.finish(cfg);
  assert.equal(ma.resource_ids.size, RID_SESSION_CAP + 1);
  assert.deepEqual(ma.resource_ids.get(OTHER_RID).slice(0, 2), [5, 0]);
});

test("azres: report.ips rows list resources; totals give the table and the rollups; finish counts malicious", () => {
  const cfg = new Config();
  const st = { cfg, profiles: { profiles: new Map(), get: () => undefined } };
  const fdA = `/subscriptions/${SUB}/resourcegroups/rg-edge/providers/microsoft.cdn/profiles/fd`;
  const apB = "/subscriptions/aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee/resourcegroups/rg-api/providers/microsoft.apimanagement/service/ap";
  const agg = (ip, start, rids) => aggFromDict({ ...aggToDict(sessionize([req({ id: ip, ts: start, socket_ip: ip }),
    req({ id: ip + "b", ts: start + 1, socket_ip: ip }), req({ id: ip + "c", ts: start + 2, socket_ip: ip })], cfg,
  accFactory(cfg))[0].finish(cfg)), resource_ids: rids });
  const a1 = agg("203.0.113.1", D0 + 10, { [`afd|${fdA}`]: [10, 4], [`apim|${apB}`]: [5, 0], "app|legacy": [1, 0], "(other)": [7, 0] });
  const a2 = agg("203.0.113.2", D0 + 20, { [`afd|${fdA}`]: [3, 0] });
  const window = [D0 + 10, D0 + 30];
  const fold = new IPS.IpFold(IPS.windowUnit(window));
  for (const a of [a1, a2]) fold.add(a, null, false);
  const lives = [a1, a2].map((a) => ({ kind: a.kind, entity: a.entity, start: a.start, requests: a.requests, maxsev: 3, pat: null }));
  const report = { sources: {}, anomalies: [{ kind: "ip", entity: a1.entity, stages: {},
    analysis: { verdict: "likely_malicious", risk_score: 9 } }] };
  const ips = IPS.build({ fold, lives, types: [["OUTLIER"], []], state: st, report, window });
  const r1 = ips.rows.find((r) => r.ip === "203.0.113.1");
  assert.deepEqual(r1.resources.map((e) => [e.id, e.type, e.requests, e.blocked]),
    [[fdA, "frontdoor", 10, 4], [apB, "apim", 5, 0], ["legacy", "appservice", 1, 0]]);
  assert.equal(r1.resources_more, 0);
  assert.deepEqual(r1.resources[2], { id: "legacy", type: "appservice", ...NONE, requests: 1, blocked: 0 });
  const R = ips.totals.resources;
  assert.equal(R.total, 3);
  assert.deepEqual(R.rows.map((e) => [e.id, e.requests, e.ips, e.blocked, e.malicious_ips]),
    [[fdA, 13, 2, 4, null], [apB, 5, 1, 0, null], ["legacy", 1, 1, 0, null]]);
  assert.deepEqual(R.subscriptions.map((e) => [e.subscription, e.requests, e.ips, e.resources]),
    [[SUB, 13, 2, 1], ["aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", 5, 1, 1], [null, 1, 1, 1]]);
  assert.deepEqual(R.resource_groups.map((e) => [e.subscription, e.resource_group, e.ips]),
    [[SUB, "rg-edge", 2], ["aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", "rg-api", 1], [null, null, 1]]);
  report.ips = ips;
  IPS.finish(report);
  assert.deepEqual(R.rows.map((e) => e.malicious_ips), [1, 1, 1]);
  assert.deepEqual(R.subscriptions.map((e) => e.malicious_ips), [1, 1, 1]);
  IPS.finish(report);                         // idempotent
  assert.deepEqual(R.resource_groups.map((e) => e.malicious_ips), [1, 1, 1]);
});

test("vectors.json resource_ids: the parser's id, last segment and parts equal Python's", (t) => {
  if (!existsSync(VECTORS)) return t.skip("no vectors.json");
  const v = JSON.parse(readFileSync(VECTORS, "utf8")).resource_ids;
  if (!v) return t.skip("vectors.json has no resource_ids section");
  assert.ok(v.length >= 10);
  for (const [raw, kept, seg, seg2, parts, irValue] of v) {
    const k = resourceId(raw);
    assert.equal(k, kept, JSON.stringify(raw));
    assert.equal(lastSegment(raw), seg, JSON.stringify(raw));
    assert.equal(lastSegment(k), seg2, JSON.stringify(raw));
    assert.deepEqual(parseResourceId(k), parts, JSON.stringify(raw));
    assert.equal(typeof irValue, "string");
  }
});
