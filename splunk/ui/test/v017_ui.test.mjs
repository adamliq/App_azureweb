// 0.1.7 UI (design 0.1.7 stage F): the Workers, traffic and KQL view models over the synthetic
// AGW + ARTEX demo report (docs/demo/data/agw), the worker:/name: pivots, the Threat IPs
// columns, filters and sorts, the Source coverage wording, the Settings helpers, and the KQL
// download bytes against `webprint kql` (the CLI) for the same report.
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync, existsSync, mkdtempSync, writeFileSync } from "node:fs";
import { gunzipSync } from "node:zlib";
import { join, dirname } from "node:path";
import { tmpdir } from "node:os";
import { fileURLToPath } from "node:url";
import { execFileSync } from "node:child_process";
import { build } from "esbuild";
import { ReportModel } from "../src/ui/model/report.js";
import { artexView, artexLookup, ipArtex, parseMarkQuery, isMarkQuery, artexOverview, artexCampaigns } from "../src/ui/model/artex.js";
import { trafficView, uaCell, hppCell, headerSetCell, sessionTraffic } from "../src/ui/model/traffic.js";
import { ipsPage, ipsSummary, IPS_FILTERS, IPS_SORT_KEYS } from "../src/ui/model/ips.js";
import { checkSearch } from "../src/ui/model/lookup.js";
import { reactLines, IP_FILTERS, SOURCE_LABEL, kqlToast, PAYLOAD_SLOT, KQL_TABLES, KQL_LOOKBACKS } from "../src/ui/labels.js";
import { VIEW_QUERIES } from "../src/ui/model/api.js";
import TABLES from "../src/ui/tables.gen.json" with { type: "json" };

const HERE = dirname(fileURLToPath(import.meta.url));
const UI = join(HERE, "..");
const ROOT = join(UI, "..", "..");
const AGW = join(ROOT, "docs", "demo", "data", "agw");
const DEMO = join(ROOT, "docs", "demo", "data");
const have = existsSync(join(AGW, "manifest.json"));
const load = (dir) => {
  const man = JSON.parse(readFileSync(join(dir, "manifest.json"), "utf8"));
  return JSON.parse(gunzipSync(readFileSync(join(dir, man.report.file))).toString("utf8"));
};

let jsxMods;
async function jsx() {
  if (jsxMods) return jsxMods;
  const dir = mkdtempSync(join(tmpdir(), "wp-v017-"));
  const entry = join(dir, "entry.mjs");
  const src = (p) => JSON.stringify(join(UI, "src", p));
  writeFileSync(entry, [`export { workerSources } from ${src("ui/views/workers.jsx")};`,
    `export { coverageText, agwCoverage } from ${src("ui/views/overview.jsx")};`,
    `export { artexCellText, markColumns } from ${src("ui/views/ips.jsx")};`,
    `export { artexCampText } from ${src("ui/views/campaigns.jsx")};`,
    `export { thresholdGroups } from ${src("ui/views/settings.jsx")};`,
    `export { kqlDefaults, setKqlDefaults } from ${src("ui/components/KqlExport.jsx")};`,
    `export { dropLabel } from ${src("ui/components/AiFidelity.jsx")};`,
    `export { workerWhy } from ${src("ui/components/Marks.jsx")};`,
    `export { TABS } from ${src("ui/app.jsx")};`].join("\n"));
  const out = join(dir, "out.mjs");
  await build({ entryPoints: [entry], outfile: out, bundle: true, format: "esm", platform: "node", write: true, logLevel: "silent",
    jsx: "automatic", jsxImportSource: "preact", loader: { ".css": "text", ".json": "json" },
    define: { __WP_VERSION__: '"test"' }, nodePaths: [join(UI, "node_modules")] });
  jsxMods = await import(out);
  return jsxMods;
}

test("tables: the web sources include Application Gateway access and firewall; labels exist for the new sources", () => {
  assert.deepEqual(TABLES.web_sources, ["afd", "waf", "apim", "app", "agw", "agwf"]);
  for (const s of ["agw", "agwf", "aks_audit", "dns"]) assert.ok(SOURCE_LABEL[s], s);
  assert.ok(TABLES.extra_sources.includes("aks_audit") && TABLES.extra_sources.includes("dns"));
});

test("view queries: the 0.1.7 methods are page and worker queries", () => {
  for (const m of ["traffic", "artex", "artexOverview", "artexLookup", "ipArtex", "kqlExport"]) assert.ok(VIEW_QUERIES.includes(m), m);
  const idx = readFileSync(join(UI, "src", "engine", "index.js"), "utf8");
  for (const m of ["traffic", "artex", "artexOverview", "artexLookup", "ipArtex", "kqlExport"]) assert.ok(idx.includes(`"${m}"`), m);
});

test("mark queries: worker:/name: grammar, excluded IDs refused, search box accepts them", () => {
  assert.ok(isMarkQuery("worker:i314") && isMarkQuery(" Name:artx_x") && !isMarkQuery("203.0.113.5"));
  assert.deepEqual(parseMarkQuery("worker:i314"), { ok: true, kind: "worker", value: "i314", message: "" });
  assert.equal(parseMarkQuery("worker:i1").ok, false);
  assert.equal(parseMarkQuery("worker:i12345678").ok, false);
  assert.equal(parseMarkQuery("worker:i386").ok, false, "a CPU name is never a worker ID");
  assert.equal(parseMarkQuery("worker:i314' or 1").ok, false);
  assert.equal(parseMarkQuery("name:artx_<hex8>").ok, true);
  assert.equal(parseMarkQuery("name:A|B").ok, false);
  assert.equal(parseMarkQuery("name:x").ok, false);
  assert.equal(checkSearch("worker:i314").ok, true);
  assert.equal(checkSearch("worker:abc").ok, false);
  assert.match(checkSearch("worker:abc").message, /i followed by 2 to 7 digits/);
  assert.equal(checkSearch("203.0.113.5").ok, true);
});

test("older reports: every 0.1.7 model answers available: false", () => {
  const r = { ips: { rows: [{ ip: "203.0.113.5" }] }, results: [], anomalies: [] };
  assert.equal(artexView(r).available, false);
  assert.equal(artexOverview(r).available, false);
  assert.equal(trafficView(r).available, false);
  assert.equal(ipArtex(r, { ip: "203.0.113.5" }).available, false);
  assert.equal(artexLookup(r, { query: "worker:i314" }).available, false);
  assert.equal(headerSetCell(r, "203.0.113.5"), null);
  assert.equal(uaCell(r.ips.rows[0]), null);
  assert.equal(ipsSummary(r).traffic, false);
  assert.equal(ipsSummary(r).artexBlock, false);
});

test("Workers view model over the AGW demo: workers, names, loot, layout, filters by address and campaign", { skip: !have }, () => {
  const r = load(AGW);
  const v = artexView(r);
  assert.equal(v.available, true);
  assert.ok(v.workers.length >= 1, "the synthetic estate has worker IDs");
  assert.ok(v.workers.every((w) => /^i[0-9]{2,7}$/.test(w.id)));
  assert.ok(v.names.length >= 1);
  assert.equal(v.counts.workers, v.workers.length);
  assert.equal(v.counts.strong + v.counts.lead, v.workers.length);
  // every address in the synthetic fixture is a documentation or private address
  for (const ip of v.ips) assert.match(ip, /^(192\.0\.2\.|198\.51\.100\.|203\.0\.113\.|10\.|2001:db8:)/i, ip);
  const ip = v.workers[0].ips[0];
  const f = artexView(r, { ip });
  assert.ok(f.workers.length >= 1 && f.workers.every((w) => w.ips.includes(ip)));
  assert.ok(f.names.every((t) => t.ips.includes(ip)));
  const none = artexView(r, { ip: "192.0.2.254" });
  assert.equal(none.workers.length + none.names.length, 0);
  assert.equal(artexView(r, { campaign: "c-none" }).workers.length, 0);
  assert.deepEqual(artexCampaigns(r).map((c) => c.id), (r.campaigns || []).filter((c) => c.artex).map((c) => c.id).sort());
  const o = artexOverview(r);
  assert.equal(o.workers, v.workers.length);
  assert.ok(o.inRun.includes("web:agw"));
});

test("worker:/name: pivots list the addresses, sessions, sources and campaigns; unknown ones are not found", { skip: !have }, () => {
  const r = load(AGW);
  const w = artexView(r).workers[0];
  const d = artexLookup(r, { query: `worker:${w.id}` });
  assert.equal(d.ok, true);
  assert.equal(d.found, true);
  assert.deepEqual(d.ips.map((x) => x.ip), [...w.ips].sort());
  assert.ok(d.sessions.length >= 1, "the rest of what the addresses did");
  assert.ok(d.sessions.every((s) => w.ips.includes(s.ip)));
  assert.ok(d.sources.length >= 1);
  const t = artexView(r).names[0];
  const n = artexLookup(r, { query: `name:${t.class}` });
  assert.equal(n.found, true);
  assert.ok(n.notes.some((x) => /carry no name/.test(x)));
  assert.equal(artexLookup(r, { query: "worker:i999" }).found, false);
  assert.equal(artexLookup(r, { query: "worker:zz" }).ok, false);
  const ia = ipArtex(r, { ip: w.ips[0] });
  assert.ok(ia.workers.some((x) => x.id === w.id));
});

test("Threat IPs: UA, Params (HPP), Header set and ARTEX columns, the UA rotation and ARTEX filters and sorts", { skip: !have }, async () => {
  const r = load(AGW);
  const s = ipsSummary(r);
  assert.equal(s.traffic, true);
  assert.equal(s.artexBlock, true);
  assert.ok(IPS_FILTERS.includes("ua_rotation") && IPS_FILTERS.includes("artex"));
  assert.ok(IP_FILTERS.some(([k, l]) => k === "ua_rotation" && l === "UA rotation"));
  assert.ok(IP_FILTERS.some(([k, l]) => k === "artex" && l === "ARTEX marks"));
  for (const k of ["ua", "hpp", "hset", "artex"]) assert.ok(IPS_SORT_KEYS.includes(k), k);
  const all = ipsPage(r, { filter: "all", offset: 0, limit: 5000 });
  const ax = ipsPage(r, { filter: "artex", offset: 0, limit: 5000 });
  assert.ok(ax.total >= 1 && ax.total <= all.total);
  assert.ok(ax.rows.every((x) => x.artex));
  const sorted = ipsPage(r, { filter: "all", offset: 0, limit: 5000, sort: { key: "artex", dir: "desc" } });
  assert.ok(sorted.rows[0].artex, "the rows with marks sort first");
  const rows = all.rows.filter((x) => x.traffic);
  assert.ok(rows.length >= 1);
  for (const x of rows) {
    const u = uaCell(x);
    assert.ok(u && typeof u.text === "string" && /user agents/.test(u.title));
    const h = hppCell(x);
    assert.ok(h && !/attack/i.test(h.title), "R30: the HPP wording never says attack");
  }
  // Application Gateway logs no request headers: the header-set cell says so
  const hs = headerSetCell(r, rows[0].ip);
  assert.equal(hs.text, "not logged");
  // the haystack finds a worker ID
  const wid = artexView(r).workers[0].id;
  const q = ipsPage(r, { filter: "all", offset: 0, limit: 5000, q: wid });
  assert.ok(q.total >= 1 && q.rows.every((x) => (x.artex?.workers || []).includes(wid)));
  const { artexCellText, markColumns } = await jsx();
  assert.match(artexCellText(ax.rows[0].artex), /worker|name/);
  assert.deepEqual(markColumns({ traffic: true, artex: true }).map((c) => c.label), ["UA", "Params (HPP)", "Header set", "ARTEX"]);
  assert.deepEqual(markColumns({}).length, 0, "an older report keeps the earlier columns");
});

test("traffic view: the distinct-UA series and its spikes say rose, never new; HPP never says attack", { skip: !have }, () => {
  for (const r of [load(AGW), load(DEMO)]) {
    const t = trafficView(r);
    if (!t.available) continue;
    assert.ok(["hour", "day"].includes(t.series.unit));
    for (const s of t.series.spikes) { assert.match(s.text, /rose/); assert.doesNotMatch(s.text, /\bnew\b/i); }
    if (t.hpp) assert.doesNotMatch(t.hpp.text, /attack/i);
  }
});

test("session traffic block: the full features and the compact results row", () => {
  const full = sessionTraffic({ features: { traffic: { ua: { distinct: 4, state: "rotating_sessions" }, hpp: { requests: 2, conflicting: 1 }, headers: { sets: ["a"], missing: [] } } } });
  assert.equal(full.full, true);
  assert.equal(full.ua.distinct, 4);
  const c = sessionTraffic({ traffic: { ua: [3, null], hpp: [0, 0], hs: 0, pv: "missing:few_payloads" } });
  assert.equal(c.full, false);
  assert.equal(c.pvState, "missing:few_payloads");
  assert.equal(sessionTraffic({}), null);
});

test("reaction lines: S states and the slot wording", () => {
  const base = { family: "partial", think: null, rephrase: null, follow: null };
  const fired = reactLines({ ...base, payload: { state: "fired", distinct: 9, n: 20, struct_share: 0.8, react: 3, slot: true } });
  assert.equal(fired[0].id, "payload");
  assert.equal(fired[0].state, "fired");
  assert.match(fired[0].text, /fills the payload slot/);
  assert.equal(reactLines({ ...base, payload: { state: "template" } })[0].state, "contra");
  const miss = reactLines({ ...base, payload: { state: "missing", missing: ["few_payloads"], n: 3 } }, (c, b, sub) => `${sub}:${c}`);
  assert.equal(miss[0].text, "payload:few_payloads");
  assert.equal(PAYLOAD_SLOT, "payload adapts: varied structure (S) in place of rephrasing after blocks (P)");
});

test("KQL download: the bytes equal `webprint kql --report` for the same report; the toast counts only", { skip: !have }, () => {
  const r = load(AGW);
  const dir = mkdtempSync(join(tmpdir(), "wp-kql-"));
  const rp = join(dir, "run-7.json");
  writeFileSync(rp, JSON.stringify(r));
  const m = new ReportModel(r, { runId: "run-7", label: "agw", source: "python", readOnly: true });
  for (const [what, tables, lookback] of [["all", "all", "run"], ["workers", "host", "30d"], ["hifi", "web", "7d"], ["names", "all", "14d"]]) {
    const f = m.kqlExport({ what, tables, lookback });
    assert.equal(f.name, "run-7.webprint.kql");
    const out = join(dir, `${what}.kql`);
    execFileSync("python3", ["-m", "webprint", "kql", "--report", rp, "--what", what, "--tables", tables, "--lookback", lookback, "--out", out],
      { cwd: ROOT, stdio: ["ignore", "ignore", "pipe"] });
    assert.equal(f.text, readFileSync(out, "utf8"), `${what}/${tables}/${lookback}`);
    assert.ok(Number.isInteger(f.count));
  }
  assert.equal(kqlToast(1), "KQL file with 1 query");
  assert.equal(kqlToast(12), "KQL file with 12 queries");
  assert.doesNotMatch(kqlToast(3), /[0-9]+\.[0-9]+\.[0-9]+/);
});

test("Source coverage wording, AGW lines, Workers sources line, campaign text, settings helpers, the Workers tab", async () => {
  const { coverageText, agwCoverage, workerSources, artexCampText, thresholdGroups, kqlDefaults, setKqlDefaults, TABS } = await jsx();
  assert.equal(coverageText("afd", 0), "not in this run");
  assert.equal(coverageText("dns", 0, { splunk: true, marksOn: false }), "not in this run (off in Settings)");
  assert.equal(coverageText("dns", 0, { splunk: true, marksOn: true }), "not in this run");
  assert.equal(coverageText("agw", 12), "12");
  const lines = agwCoverage({ agw: 100 }, { agwf: 40, agw_join: 25, waf_mode_detection: 100 });
  assert.ok(lines.some((l) => /AGWAccessLogs/.test(l)));
  assert.ok(lines.some((l) => /ApplicationGatewayFirewallLog/.test(l) && /join rate/.test(l) && /25%/.test(l)));
  assert.ok(lines.some((l) => /Detection: matches were not blocked/.test(l)));
  assert.ok(lines.some((l) => /whole seconds/.test(l)));
  assert.deepEqual(agwCoverage({}, {}), []);
  const src = workerSources({ sources: { web: { agw: 5 }, dns: "not_in_run", kv: "in_run" }, gaps: ["smb"] });
  assert.ok(src.some((s) => s.kind === "dns" && /not in this run/.test(s.text) && !s.inRun));
  assert.ok(src.some((s) => s.kind === "smb" && /gap/.test(s.text)));
  assert.equal(artexCampText({ workers: 2, strong: 1, names: 1 }), "2 workers (1 strong), 1 name");
  const g = thresholdGroups({ ua_rot_min_req: 20, pv_min_n: 8, worker_show_min: 2, marks_report_max: 64, other: 1 });
  assert.deepEqual(g.map(([n, , rows]) => [n, rows.map(([k]) => k)]), [["Traffic features", ["ua_rot_min_req"]], ["Payload structure (S)", ["pv_min_n"]], ["ARTEX marks", ["marks_report_max", "worker_show_min"]]]);
  // the KQL defaults keep two option words only, anything else falls back
  const store = new Map();
  globalThis.localStorage = { getItem: (k) => store.get(k) ?? null, setItem: (k, v) => store.set(k, String(v)), removeItem: (k) => store.delete(k) };
  try {
    assert.deepEqual(kqlDefaults(), { lookback: "run", tables: "all" });
    setKqlDefaults({ lookback: "30d", tables: "203.0.113.5" });
    assert.deepEqual(kqlDefaults(), { lookback: "30d", tables: "all" });
    assert.doesNotMatch([...store.values()].join(" "), /[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+/);
  } finally { delete globalThis.localStorage; }
  assert.ok(KQL_TABLES.length > 3 && KQL_LOOKBACKS.length === 4);
  const ids = TABS.map(([k]) => k);
  assert.equal(ids[ids.indexOf("campaigns") + 1], "workers", "Workers comes after Campaigns");
});

test("engine runs keep parse_stats as a Map: the summary and Source coverage read it as an object", { skip: !have }, () => {
  const r = load(AGW);
  const m = new ReportModel({ ...r, parse_stats: new Map(Object.entries(r.parse_stats)) }, { runId: "run-1", label: "agw", source: "engine", readOnly: false });
  const s = m.summary();
  assert.equal(s.parse_stats.agwf, r.parse_stats.agwf);
  assert.equal(s.parse_stats.agw_join, r.parse_stats.agw_join);
  assert.equal(m.overview().sources.agwf, r.parse_stats.agwf);
});

test("review fixes: allow-listed marks move to authorised testing; roll-up text; KQL follows the Workers filter", { skip: !have }, async () => {
  const { artexCellText, artexCampText } = await jsx();
  const r = load(AGW);
  const a = r.artex;
  const w0 = a.workers[0];
  const rr = structuredClone(r);
  // every address of the first worker and of the first name token allow-listed (as allowlist.apply marks them)
  rr.artex.workers[0].allowlisted = true;
  const t0 = rr.artex.names.tokens[0];
  t0.allowlisted = true;
  const v = artexView(rr);
  assert.ok(!v.workers.some((w) => w.id === w0.id));
  const aw = v.authorizedWorkers.find((w) => w.id === w0.id);
  assert.ok(aw && aw.authorized === "allowlist" && /authorised tester/.test(aw.note));
  const an = v.authorizedNames.find((t) => t.class === t0.class);
  assert.ok(an && !/add the tester/.test(an.note));
  assert.equal(v.counts.workers, a.workers.length - 1);
  assert.equal(v.counts.authorized, (a.workers_authorized || []).length + (a.names.authorized || []).length + 2);
  const ipa = ipArtex(rr, { ip: w0.ips[0] });
  assert.ok(ipa.authorized.some((x) => x.id === w0.id) && !ipa.workers.some((x) => x.id === w0.id));
  assert.match(artexCellText({ workers: ["i314"], names: [], best: "strong", allowlisted: true }), /authorised testing/);
  assert.doesNotMatch(artexCellText({ workers: ["i314"], names: [], best: "strong", allowlisted: true }), /strong/);
  assert.match(artexCampText({ workers: 1, allowlisted: true }), /authorised testing/);
  // KQL for these workers: the Workers filter (campaign or address) limits the worker IDs
  const m = new ReportModel(r, { runId: "demo" });
  const all = m.kqlExport({ what: "workers" });
  assert.equal(all.counts.workers, a.workers.length);
  const none = m.kqlExport({ what: "workers", ip: "198.51.100.9" });
  assert.equal(none.counts.workers, 0);
  for (const w of a.workers) assert.doesNotMatch(none.text, new RegExp(`"${w.id}"`));
  const one = m.kqlExport({ what: "workers", ip: w0.ips[0] });
  assert.equal(one.counts.workers, artexView(r, { ip: w0.ips[0] }).workers.length);
});

test("review fixes: label not repeated, evidence wording, loot reason", async () => {
  const { dropLabel, workerWhy } = await jsx();
  assert.equal(dropLabel("Varied payload structure", "varied payload structure: 79 shapes over 120 attack requests"), "79 shapes over 120 attack requests");
  assert.equal(dropLabel("Pause after failures", "12 pauses"), "12 pauses");
  assert.equal(dropLabel(undefined, "x"), "x");
  const why = workerWhy({ score: 4, reasons: ["loot", "near_id", "multi_host"], evidence: ["multi_host", "concurrent"] });
  assert.match(why, /decoded loot name/);
  assert.match(why, /strong evidence: on more than one host or source within minutes/);
});
