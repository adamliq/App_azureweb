// Builder D: the UI's pure parts in Node (view model, formatters, labels, render maths, and the
// pure helpers inside the .jsx views, bundled with esbuild for the test).
import test from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { readFileSync, writeFileSync, mkdtempSync, readdirSync, statSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { gunzipSync } from "node:zlib";
import { build } from "esbuild";

import { ReportModel, csvCell, parseReportText, netOf, SORT_KEYS } from "../src/ui/model/report.js";
import { Api, NotAvailable } from "../src/ui/model/api.js";
import { fmtNum, fmtScore, fmtPct, fmtTime, fmtDay, fmtBytes, fmtDur, fmtMs, rungLabel, storageLabel, DASH } from "../src/ui/format.js";
import { SIGNAL_LABEL, STAGE_LABEL, TABLES, patternInfo, sigLabel, humanize, sourceLabel, execMixCell, execCell, claimsText, accountsText, tcInputLabel, IP_FILTERS } from "../src/ui/labels.js";
import { rawEventsSpl } from "../src/ui/env.js";
import { sha256Hex } from "../src/ui/demo.js";
import { pca, lasso, inPolygon, PointGrid, mulberry32, layoutGraph } from "../src/render/compute.js";

const HERE = dirname(fileURLToPath(import.meta.url));
const UI = join(HERE, "..");
const ROOT = join(UI, "..", "..");
const DEMO = join(ROOT, "docs", "demo", "data");

const report = () => JSON.parse(gunzipSync(readFileSync(join(DEMO, "report.py.json.gz"))).toString("utf8"));
let model;
const M = () => (model ||= new ReportModel(report(), { runId: "demo" }));

// The pure helpers that live in .jsx files: bundle them once into a temporary ESM module.
let jsxMods;
async function jsx() {
  if (jsxMods) return jsxMods;
  const dir = mkdtempSync(join(tmpdir(), "wp-d-"));
  const entry = join(dir, "entry.mjs");
  const src = (p) => JSON.stringify(join(UI, "src", p));
  writeFileSync(entry, [
    `export { classifyFile } from ${src("ui/views/data.jsx")};`,
    `export { ladderRows } from ${src("ui/views/settings.jsx")};`,
    `export { bannerNotes, closeKey } from ${src("ui/components/CapabilityBanner.jsx")};`,
    `export { rowsFromColumns, pagesFor } from ${src("ui/components/VirtualTable.jsx")};`,
    `export { fitView } from ${src("ui/components/ScatterMap.jsx")};`,
    `export { ipsNotes, ttbText, typesText, capText, ipColumns, DURATION_LABELS, compareUsable, ttbNote, hostsText, resourcesSub } from ${src("ui/views/ips.jsx")};`,
    `export { addressOf, noRowText } from ${src("ui/components/IpMetrics.jsx")};`,
    `export { cisaNotes, cisaTileNote } from ${src("ui/views/ips.jsx")};`,
    `export { cisaTitle, cisaCatsText, showValue, cisaIdsText, cisaSourcesText } from ${src("ui/components/CisaBadge.jsx")};`,
    `export { coverageRows, cisaStatusText } from ${src("ui/components/CisaRules.jsx")};`,
    `export { anomalyTable } from ${src("ui/views/anomalies.jsx")};`,
    `export { cisaOfSessions } from ${src("ui/views/investigate.jsx")};`,
    `export { bucketLabel, ipSeriesOption, stackedBarsOption, outcomeBarsOption, categoryBarsOption, assetEngagementOption } from ${src("ui/charts.jsx")};`,
    `export { stripName } from ${src("ui/components/AssetStrip.jsx")};`,
    `export { glyphs, footText, colMark } from ${src("ui/components/AssetTable.jsx")};`,
    `export { chartCaption } from ${src("ui/views/assets.jsx")};`,
    `export { assetTime, multiDayOf } from ${src("ui/components/AssetDetail.jsx")};`,
    `export { hostChipText } from ${src("ui/views/investigate.jsx")};`,
    `export { resourceNote, hifiNoteText, whyTitle } from ${src("ui/views/ips.jsx")};`,
    `export { aifHeader, hifiLine, toolingLine } from ${src("ui/components/AiFidelity.jsx")};`,
    `export { reactLine } from ${src("ui/views/overview.jsx")};`,
    `export { parseHash, hashOf, esMarksPref, setEsMarksPref } from ${src("ui/app.jsx")};`,
    `export { esTipText } from ${src("ui/views/assets.jsx")};`,
    `export { NotableLinks } from ${src("ui/components/ContextPanel.jsx")};`,
    `export { tickMs, trapNext, tlAriaLabel, tlUnavailableText, TL_TICK_MS, TL_REDUCED_TICK_MS } from ${src("ui/components/IpTimelapse.jsx")};`,
    `export { ipTimelapseOption, tlCursorArea, TL_LANES } from ${src("ui/charts.jsx")};`,
    `export { nodeAddress, initialGraphState } from ${src("ui/views/graph.jsx")};`,
    `export { graphPref, setGraphPref } from ${src("ui/app.jsx")};`,
  ].join("\n"));
  const out = join(dir, "out.mjs");
  await build({
    entryPoints: [entry], outfile: out, bundle: true, format: "esm", platform: "node", write: true, logLevel: "silent",
    jsx: "automatic", jsxImportSource: "preact", loader: { ".css": "text", ".json": "json" },
    define: { __WP_VERSION__: '"test"' }, nodePaths: [join(UI, "node_modules")],
  });
  jsxMods = await import(pathToFileURL(out).href);
  return jsxMods;
}

test("formatters return a dash for unusable values and fixed formats otherwise", () => {
  for (const f of [fmtNum, fmtScore, fmtPct, fmtTime, fmtDay, fmtBytes, fmtDur, fmtMs]) {
    assert.equal(f(null), DASH, f.name);
    assert.equal(f(undefined), DASH, f.name);
  }
  assert.equal(fmtNum(1234567), "1,234,567");
  assert.equal(fmtScore(0.123456), "0.123");
  assert.equal(fmtPct(0.25), "25%");
  assert.equal(fmtTime(60), "1970-01-01 00:01:00Z");
  assert.equal(fmtTime(0), DASH, "epoch 0 means no time in a report");
  assert.equal(fmtDay(86400), "1970-01-02");
  assert.equal(fmtBytes(1536), "1.5 KB");
  assert.equal(fmtMs(5), "5.00 ms");
  assert.match(rungLabel("gpu", 4), /WebGPU/);
  assert.match(rungLabel("wasm", 4), /WASM/);
  assert.equal(storageLabel("idb"), "IndexedDB");
});

test("labels cover every signal kind and stage the Python engine emits", () => {
  execFileSync(process.execPath, [join(UI, "tools", "ui_tables.mjs"), "--check"], { cwd: UI, stdio: "pipe" });
  for (const k of TABLES.signal_kinds) assert.ok(SIGNAL_LABEL[k], `no label for signal ${k}`);
  for (const s of TABLES.kill_chain) assert.ok(STAGE_LABEL[s], `no label for stage ${s}`);
  assert.equal(TABLES.library.length, 29);
  for (const p of TABLES.library) assert.equal(patternInfo(p.id).name, p.name);
  assert.equal(patternInfo("no_such").family, "custom");
  assert.equal(sigLabel("made_up_kind"), humanize("made_up_kind"));
});

test("ReportModel summary matches the demo report", () => {
  const s = M().summary();
  assert.equal(s.sessions, 1276);
  assert.equal(s.anomalies, 471);
  assert.deepEqual(s.counts, { OUTLIER: 118, CLUSTER: 394, PATTERN: 11, CAMPAIGN: 231 });
  assert.equal(s.verdicts.likely_malicious + s.verdicts.suspicious + s.verdicts.benign, 471);
  assert.equal(s.campaigns.total, 19);
  assert.equal(s.readOnly, true);
  assert.equal(s.source, "python");
});

test("anomalies: deterministic order, paging and filters", () => {
  const m = M();
  const all = m.anomalies({ limit: 5000 });
  assert.equal(all.total, 471);
  const again = m.anomalies({ limit: 5000 });
  assert.deepEqual(again.columns.session_id, all.columns.session_id);
  const risk = all.columns.risk;
  for (let i = 1; i < risk.length; i++) assert.ok((risk[i - 1] ?? -1) >= (risk[i] ?? -1), "risk descending");
  // pages concatenate to the whole list
  const p1 = m.anomalies({ offset: 0, limit: 100 }), p2 = m.anomalies({ offset: 100, limit: 100 });
  assert.deepEqual([...p1.columns.session_id, ...p2.columns.session_id], all.columns.session_id.slice(0, 200));
  assert.equal(m.anomalies({ limit: 1e9 }).columns.session_id.length, 471, "limit is capped, not refused");
  // every sort key gives a total order (no ties left to chance)
  for (const key of SORT_KEYS) {
    const a = m.anomalies({ sort: { key, dir: "asc" }, limit: 5000 }).columns.session_id;
    assert.equal(new Set(a).size, a.length, key);
    assert.deepEqual(m.anomalies({ sort: { key, dir: "asc" }, limit: 5000 }).columns.session_id, a, key);
  }
  const outl = m.anomalies({ filter: { type: "OUTLIER" }, limit: 5000 });
  assert.equal(outl.total, 118);
  assert.ok(outl.columns.types.every((t) => t.includes("OUTLIER")));
  const mal = m.anomalies({ filter: { verdict: "likely_malicious" }, limit: 5000 });
  assert.equal(mal.total, M().summary().verdicts.likely_malicious);
});

test("session, explain, facets, patterns and overview answer for every listed anomaly", () => {
  const m = M();
  const ids = m.anomalies({ limit: 20 }).columns.session_id;
  for (const sid of ids) {
    const s = m.session({ sessionId: sid });
    assert.equal(s.session_id, sid);
    assert.equal(s.vector, undefined, "vectors are not sent to the session panel");
    assert.ok(Array.isArray(m.explain({ sessionId: sid })) || typeof m.explain({ sessionId: sid }) === "object");
  }
  const f = m.facets();
  for (const k of ["types", "verdicts", "kinds", "patterns", "campaigns", "signals"]) assert.ok(k in f, k);
  const o = m.overview();
  assert.ok(o && typeof o === "object");
  assert.ok(m.patterns());
});

test("campaigns timeline has one lane per campaign, sorted by risk", () => {
  const c = M().campaigns();
  assert.equal(c.campaigns.length, 19);
  assert.equal(c.timeline.lanes.length, 19);
  for (let i = 1; i < c.campaigns.length; i++) assert.ok((c.campaigns[i - 1].max_risk ?? 0) >= (c.campaigns[i].max_risk ?? 0));
  assert.deepEqual(M().campaigns(), c, "deterministic");
});

test("graph columns are consistent and deterministic", () => {
  const g = M().graph({});
  const n = g.nodes.id.length;
  assert.ok(n > 0);
  assert.equal(new Set(g.nodes.id).size, n, "unique node ids");
  for (let i = 0; i < g.edges.src.length; i++) assert.ok(g.edges.src[i] < n && g.edges.dst[i] < n);
  assert.deepEqual(M().graph({}), g);
  const small = M().graph({ maxNodes: 50 });
  assert.ok(small.nodes.id.length <= 100, "maxNodes (clamped to at least 100) bounds every node");
  assert.ok(small.dropped > 0);
});

test("vectors are a well-formed CSR matrix", () => {
  const v = M().vectors();
  assert.equal(v.n, 1276);
  assert.equal(v.rowptr.length, v.n + 1);
  assert.equal(v.rowptr[v.n], v.cols.length);
  assert.equal(v.cols.length, v.vals.length);
  for (const c of v.cols) assert.ok(c >= 0 && c < v.dim);
});

test("exports: CSV is formula-safe and JSON round-trips", () => {
  assert.equal(csvCell("=1+1"), "'=1+1");
  assert.equal(csvCell("@cmd"), "'@cmd");
  assert.equal(csvCell("-3.5"), "-3.5");
  assert.equal(csvCell('a,"b"'), '"a,""b"""');
  assert.equal(csvCell(null), "");
  const csv = M().exportRun({ format: "csv" });
  assert.equal(csv.text.split("\r\n").length - 2, 471);
  const json = M().exportRun({ format: "json" });
  assert.equal(parseReportText(json.text).anomalies.length, 471);
  const jsonl = M().exportRun({ format: "jsonl" });
  assert.equal(parseReportText(jsonl.text).results.length, 1276);
  assert.throws(() => parseReportText("{\"x\":1}"), /not a webprint report/);
  assert.throws(() => parseReportText("{\"x\":1}\n{\"y\":2}\n"), /not a webprint report/);
  assert.throws(() => M().exportRun({ format: "xml" }), /unknown export format/);
});

test("netOf and the raw-events SPL use the base macro and quote values", () => {
  assert.equal(netOf("ip:198.51.100.7"), "198.51.100.0/24");
  const spl = rawEventsSpl({ entity: "ip:198.51.100.7", kind: "ip", start: 0, end: 60 });
  assert.match(spl, /`webprint_base`/);
  assert.ok(!/\|\s*(delete|outputlookup|collect)\b/.test(spl));
});

test("Api routes view queries to the open report and refuses missing engine methods", async () => {
  const api = new Api(null);
  assert.equal(api.has("detect"), false);
  await api.openReport(report(), { label: "demo" });
  const s = await api.q("summary");
  assert.equal(s.anomalies, 471);
  await assert.rejects(() => api.call("detect", {}), NotAvailable);
});

test("sha256Hex matches node:crypto", async () => {
  const { createHash } = await import("node:crypto");
  assert.equal(await sha256Hex("webprint"), createHash("sha256").update("webprint").digest("hex"));
});

test("pca is deterministic, centred and sign-normalised", () => {
  const v = M().vectors();
  const a = pca({ rowptr: v.rowptr, cols: v.cols, vals: v.vals, dim: v.dim, k: 2, seed: 7 });
  const b = pca({ rowptr: v.rowptr, cols: v.cols, vals: v.vals, dim: v.dim, k: 2, seed: 7 });
  assert.deepEqual(a, b);
  const x = a.x ?? a[0], y = a.y ?? a[1];
  assert.equal(x.length, v.n);
  const mean = (t) => t.reduce((s, q) => s + q, 0) / t.length;
  assert.ok(Math.abs(mean(x)) < 1e-3 && Math.abs(mean(y)) < 1e-3, "centred");
  let spread = 0; for (const q of x) spread = Math.max(spread, Math.abs(q));
  assert.ok(spread > 0, "not degenerate");
});

test("layoutGraph is deterministic for a seed", () => {
  const src = Int32Array.from([0, 1, 2, 3, 4]), dst = Int32Array.from([1, 2, 3, 4, 0]);
  const a = layoutGraph({ n: 6, src, dst, iterations: 50, seed: 3 });
  const b = layoutGraph({ n: 6, src, dst, iterations: 50, seed: 3 });
  assert.deepEqual(a, b);
  assert.equal(a.length, 12);
  assert.ok([...a].every(Number.isFinite));
});

test("lasso, inPolygon and PointGrid picking", () => {
  const rnd = mulberry32(5);
  const n = 2000, x = new Float32Array(n), y = new Float32Array(n);
  for (let i = 0; i < n; i++) { x[i] = rnd() * 10; y[i] = rnd() * 10; }
  const square = [2, 2, 6, 2, 6, 6, 2, 6];
  const inside = lasso(x, y, square);
  const brute = [];
  for (let i = 0; i < n; i++) if (x[i] > 2 && x[i] < 6 && y[i] > 2 && y[i] < 6) brute.push(i);
  assert.deepEqual([...inside], brute);
  assert.equal(inPolygon(4, 4, square), true);
  assert.equal(inPolygon(7, 4, square), false);
  const grid = new PointGrid(x, y, 64);
  for (let t = 0; t < 50; t++) {
    const px = rnd() * 10, py = rnd() * 10, r = 0.4;
    let best = -1, bd = r * r;
    for (let i = 0; i < n; i++) { const d = (x[i] - px) ** 2 + (y[i] - py) ** 2; if (d < bd) { bd = d; best = i; } }
    assert.equal(grid.nearest(px, py, r), best);
  }
});

test("classifyFile sorts dropped files", async () => {
  const { classifyFile } = await jsx();
  assert.equal(classifyFile("live.wpir.csv.gz"), "ir");
  assert.equal(classifyFile("export.csv"), "ir");
  assert.equal(classifyFile("webprint-state.tar.gz"), "state");
  assert.equal(classifyFile("config.json"), "config");
  assert.equal(classifyFile("demo.report.json"), "report");
  assert.equal(classifyFile("results.jsonl.gz"), "report");
  assert.equal(classifyFile("noname", "#wpir v1"), "ir");
  assert.equal(classifyFile("picture.png"), "unknown");
});

test("ladderRows explains each rung", async () => {
  const { ladderRows } = await jsx();
  const ladder = {
    rung: "wasm", available: { gpu: false, wasm: true, js: true, single: true, main: true }, disabled: {},
    decision: { timings: [{ name: "wasm", ok: true, ms: 3 }, { name: "js", ok: true, ms: 9 }] },
  };
  const rows = ladderRows(ladder, { secure: false });
  const gpu = rows.find((r) => r.rung === "gpu"), wasm = rows.find((r) => r.rung === "wasm");
  assert.equal(gpu.available, false);
  assert.match(gpu.reason, /secure context/);
  assert.equal(wasm.chosen, true);
  assert.equal(wasm.ms, 3);
  assert.equal(ladderRows(null, null).length, rows.length, "renders before the engine reports");
});

test("bannerNotes covers insecure pages, memory storage, CSP, resumable jobs and read-only runs", async () => {
  const { bannerNotes } = await jsx();
  const ids = (o) => bannerNotes(o).map((n) => n.id);
  assert.ok(ids({ caps: { secure: false }, storage: "memory" }).includes("insecure"));
  assert.ok(ids({ caps: { secure: true }, storage: "memory" }).includes("memory"));
  assert.ok(ids({ caps: { secure: true, wasmCompileAllowed: false }, storage: "opfs" }).includes("csp"));
  assert.ok(ids({ caps: { secure: true, gpu: null }, storage: "opfs", ladder: { available: { gpu: false } } }).includes("nogpu"));
  const resume = bannerNotes({ caps: { secure: true }, storage: "opfs", jobs: [{ id: 1 }], wasDiscarded: true });
  assert.match(resume.find((n) => n.id === "resume").text, /discarded/);
  assert.ok(ids({ caps: { secure: true }, storage: "opfs", readOnlyRun: true }).includes("readonly"));
  assert.ok(ids({ caps: { secure: true }, storage: "opfs", gpuLost: "reset" }).includes("gpulost"));
  // the sampled-run disclosure: a dismissal closes it for that run only, never for the next sampled run
  const { closeKey } = await jsx();
  const smp = bannerNotes({ caps: { secure: true }, storage: "opfs", sampled: "Sampled run: ..." }).find((n) => n.id === "sampled");
  assert.equal(smp.level, "warn");
  assert.notEqual(closeKey(smp, "run-1"), closeKey(smp, "run-2"));
  assert.equal(closeKey({ id: "gpulost" }, "run-1"), closeKey({ id: "gpulost" }, "run-2"), "other warnings stay closed for the page load");
});

test("virtual table helpers: rows from columns and the pages a window needs", async () => {
  const { rowsFromColumns, pagesFor, fitView } = await jsx();
  assert.deepEqual(rowsFromColumns({ a: [1, 2], b: ["x", "y"] }), [{ a: 1, b: "x" }, { a: 2, b: "y" }]);
  assert.deepEqual(rowsFromColumns({}), []);
  assert.deepEqual(pagesFor(0, 30, 200), [0, 0]);
  assert.deepEqual(pagesFor(190, 230, 200), [0, 1]);
  assert.deepEqual(pagesFor(-50, 0, 200), [0, 0]);
  const v = fitView([0, 10], [0, 20], 448, 448, 24);
  assert.deepEqual(v, { cx: 5, cy: 10, ppu: 20 });
  assert.deepEqual(fitView([], [], 100, 100), { cx: 0, cy: 0, ppu: 1 });
});

// ---- search and targeting (splunk/DESIGN.md 22.8)
test("parseQuery sorts searches into ip, cidr, entity and text, and gives the grammar's error codes", async () => {
  const { parseQuery } = await import("../src/ui/model/lookup.js");
  assert.equal(parseQuery("203.0.113.150").kind, "ip");
  assert.deepEqual(parseQuery(" 203.0.113.150 ").cidrs, ["203.0.113.150/32"]);
  assert.equal(parseQuery("203.0.113.7/24").kind, "cidr");
  assert.deepEqual(parseQuery("203.0.113.7/24").cidrs, ["203.0.113.0/24"]);
  assert.equal(parseQuery("2001:DB8::1").kind, "ip");
  assert.equal(parseQuery("ip:203.0.113.150").kind, "entity");
  assert.deepEqual(parseQuery("ip:203.0.113.150").cidrs, ["203.0.113.150/32"]);
  assert.equal(parseQuery("key:contoso-apim/partner-acme").kind, "entity");
  assert.equal(parseQuery("contoso").kind, "text");
  assert.equal(parseQuery("").error, "empty");
  assert.equal(parseQuery("999.1.1.1").error, "address");
  assert.equal(parseQuery("1.2.3").error, "address");
  assert.equal(parseQuery("10.0.0.0/4").error, "too_broad");
  assert.equal(parseQuery("010.1.1.1").error, "address");
});

test("ReportModel.lookup finds every session of an IP with its /24 context, and the summary is the IP's own", async () => {
  const { summarise, targetOfQuery, investigateQuery } = await import("../src/ui/model/lookup.js");
  const m = M();
  const x = m.lookup({ query: "203.0.113.150", limit: 5000, sort: { key: "risk", dir: "desc" }, raw: true });
  assert.equal(x.kind, "ip");
  assert.equal(x.net, "203.0.113.0/24");
  assert.equal(x.coverage, "results");
  assert.equal(x.sessions.total, 7);
  const own = x.sessions.columns.scope.filter((s) => s !== "net").length;
  assert.equal(own, 1);
  const s = summarise(x.sessions.columns);
  assert.equal(s.sessions, 1);
  assert.equal(s.context, 6);
  assert.equal(s.verdict, "likely_malicious");
  assert.deepEqual(s.entities, ["ip:203.0.113.150"]);
  const camp = x.campaigns.find((c) => c.id === s.campaigns[0][0]);
  assert.equal(camp.full_chain, true);
  assert.ok(camp.kill_chain && camp.kill_chain.full_chain);
  // the raw-events search is the base macro and the address's TERM prefilter, around the window
  assert.equal(x.raw.spl, "`webprint_base` (TERM(203.0.113.150*))");
  assert.ok(x.raw.earliest < Date.parse(x.window.start) / 1000 && x.raw.latest > Date.parse(x.window.end) / 1000);
  assert.equal(targetOfQuery(x), "203.0.113.150");
  assert.equal(investigateQuery("ip:203.0.113.150"), "203.0.113.150");
  assert.equal(investigateQuery("key:a/b"), "key:a/b");
  // paging and sorting the same result
  const p = m.lookup({ query: "203.0.113.150", offset: 2, limit: 2, sort: { key: "start", dir: "asc" } });
  assert.equal(p.sessions.total, 7);
  assert.equal(p.sessions.columns.session_id.length, 2);
  assert.equal(p.raw, null);
  // a range, an entity, a text, an invalid query, nothing found
  assert.equal(m.lookup({ query: "203.0.113.0/24", limit: 0 }).sessions.total, 7);
  assert.equal(m.lookup({ query: "net:203.0.113.0/24", limit: 0 }).sessions.total, 3);
  assert.ok(m.lookup({ query: "contoso", limit: 0 }).sessions.total > 0);
  assert.equal(m.lookup({ query: "999.1.1.1" }).error, "address");
  assert.equal(m.lookup({ query: "198.18.0.1" }).sessions.total, 0);
  // the view model answers it through the Api too, and the summary has no target
  assert.equal(m.summary().target, null);
});

test("checkSearch and checkTarget validate with the grammar's messages", async () => {
  const { checkSearch, checkTarget } = await import("../src/ui/model/lookup.js");
  assert.equal(checkSearch("203.0.113.150").ok, true);
  assert.match(checkSearch("999.1.1.1").message, /Not a valid IPv4 or IPv6 address/);
  assert.match(checkSearch("").message, /Enter an IP address/);
  assert.match(checkSearch("10.0.0.0/4").message, /at least \/8 for IPv4 and \/32 for IPv6/);
  assert.deepEqual(checkTarget("203.0.113.150, 2001:db8:5::/64"), { ok: true, cidrs: ["203.0.113.150/32", "2001:db8:5::/64"], query: ["203.0.113.150", "2001:db8:5::/64"], message: "" });
  assert.match(checkTarget("203.0.0.0/8").message, /^203\.0\.0\.0\/8: Range too broad: at least \/16 for IPv4 and \/48 for IPv6/);
  assert.equal(checkTarget("").ok, false);
  assert.equal(checkTarget("").message, "");
  assert.match(checkTarget(Array.from({ length: 17 }, (_, i) => `10.0.${i}.1`).join(",")).message, /At most 16/);
});

test("the banner and the Threat IPs model of a targeted run without a baseline (22.12)", async () => {
  const { targetBanner } = await import("../src/ui/model/lookup.js");
  const { TARGET_LABELS, targetWithoutBaseline, BASELINE_NOT_COMPARED } = await import("../src/ui/labels.js");
  const { WITHOUT_BASELINE } = await import("../src/engine/target.js");
  const { BASELINE_RANK } = await import("../src/ui/model/ips.js");
  for (const k of WITHOUT_BASELINE) assert.ok(TARGET_LABELS.without_baseline[k], `label for ${k}`);
  assert.equal(targetWithoutBaseline("outlier"), "outlier score (OUTLIER)");
  assert.equal(BASELINE_NOT_COMPARED, "not compared");
  assert.equal(BASELINE_RANK[null], undefined);           // sorts with rank 0, after returning
  const base = { query: ["203.0.113.150"], cidrs: ["203.0.113.150/32"], window: null, requests: 9, sessions: 2,
    not_evaluated: ["cluster"], partial: ["campaign"], claimed_requests: 0 };
  const used = targetBanner(base);                         // an older run: no baseline key reads as used
  assert.equal(used.noBaseline, false);
  assert.deepEqual(used.withoutBaseline, []);
  assert.equal(targetBanner({ ...base, baseline: "used", without_baseline: [] }).noBaseline, false);
  const b = targetBanner({ ...base, baseline: "none", without_baseline: [...WITHOUT_BASELINE] });
  assert.equal(b.noBaseline, true);
  assert.equal(b.sessions, 2);
  assert.deepEqual(b.withoutBaseline, WITHOUT_BASELINE.map((k) => TARGET_LABELS.without_baseline[k]));
  // the Threat IPs model: compared false, the baseline split null
  const p = join(DEMO, "report.target_cold.py.json.gz");
  const rep = existsSync(p) ? JSON.parse(gunzipSync(readFileSync(p)).toString("utf8")) : null;
  if (rep) {
    const m = new ReportModel(rep, { runId: "c" });
    const s = m.ipsSummary();
    assert.equal(s.compared, false);
    assert.equal(s.malicious.baseline, null);
    assert.equal(m.summary().target.baseline, "none");
    assert.equal(m.summary().campaigns.new, null);
    const tb = targetBanner(m.summary().target);
    assert.equal(tb.noBaseline, true);
  }
  const t = JSON.parse(gunzipSync(readFileSync(join(DEMO, "report.target.py.json.gz"))).toString("utf8"));
  const mt = new ReportModel(t, { runId: "t" });
  assert.equal(mt.ipsSummary().compared, true);
  assert.notEqual(mt.summary().campaigns.new, null);
});

test("the targeted banner names the target, the window and what is not evaluated", async () => {
  const { targetBanner } = await import("../src/ui/model/lookup.js");
  const { TARGET_LABELS } = await import("../src/ui/labels.js");
  const { NOT_EVALUATED, PARTIAL } = await import("../src/engine/target.js");
  for (const k of NOT_EVALUATED) assert.ok(TARGET_LABELS.not_evaluated[k], `label for ${k}`);
  for (const k of PARTIAL) assert.ok(TARGET_LABELS.partial[k], `label for ${k}`);
  const t = JSON.parse(gunzipSync(readFileSync(join(DEMO, "report.target.py.json.gz"))).toString("utf8"));
  const m = new ReportModel(t, { runId: "t" });
  assert.deepEqual(m.summary().target.query, ["203.0.113.150"]);
  const b = targetBanner(m.summary().target);
  assert.equal(b.who, "203.0.113.150");
  assert.equal(b.window, "2026-12-14 00:00 \u2013 2026-12-15 00:00 UTC");
  assert.equal(b.counts, "810 requests, 1 session");
  assert.ok(b.notEvaluated.includes("clusters") && !b.notEvaluated.includes("learning"));
  assert.equal(b.claims, 0);
  assert.equal(targetBanner(null), null);
  // the targeted report answers the search too: the one session, FULL CHAIN
  const x = m.lookup({ query: "203.0.113.150", limit: 50 });
  assert.equal(x.sessions.total, 1);
  assert.deepEqual(x.target.cidrs, ["203.0.113.150/32"]);
  assert.ok(x.campaigns.some((c) => c.full_chain));
});

test("review fixes: mapped addresses, the analyse label, the no-target reason, the targeted estimate", async () => {
  const { checkSearch, checkTarget, whyNoTarget, analyseLabel, targetEstimateText, targetOfQuery } = await import("../src/ui/model/lookup.js");
  // F1: an IPv4-mapped IPv6 address is refused with a clear message, in the search and the target field
  for (const q of ["::ffff:102:304", "::ffff:203.0.113.150", "0:0:0:0:0:ffff:cb00:7196"]) {
    const s = checkSearch(q);
    assert.equal(s.ok, false, q);
    assert.match(s.message, /IPv4-mapped/, q);
    assert.match(checkTarget(q).message, /IPv4-mapped/, q);
  }
  // F4: the button names what it analyses; a broad range says why it has no button
  assert.equal(analyseLabel("203.0.113.150"), "Analyse this IP over a longer window");
  assert.equal(analyseLabel("2001:db8::1"), "Analyse this IP over a longer window");
  assert.equal(analyseLabel("203.0.113.0/24"), "Analyse this range over a longer window");
  assert.equal(analyseLabel("198.51.100.0/24, 203.0.113.150"), "Analyse these addresses over a longer window");
  const broad = { kind: "cidr", cidrs: ["1.0.0.0/8"] };
  assert.equal(targetOfQuery(broad), null);
  assert.match(whyNoTarget(broad), /^No targeted analysis for this search\. 1\.0\.0\.0\/8: Range too broad: at least \/16 for IPv4/);
  assert.equal(whyNoTarget({ kind: "ip", cidrs: ["203.0.113.150/32"] }), null);
  assert.equal(whyNoTarget({ kind: "text", cidrs: [] }), null);
  // F4: the estimate counts the extra-source events, which a targeted run fetches whole
  const est = { estRows: 3253, slices: [{ kind: "web" }, { kind: "extras" }, { kind: "extras" }], extrasEvents: 1497 };
  assert.equal(targetEstimateText(est, { fmtNum: (n) => n.toLocaleString("en-US") }),
    "About 3,253 web rows to read for the target in 1 slice, plus all 1,497 extra-source events of the window (Entra, Defender, Key Vault, Graph), which are never filtered by IP.");
  assert.match(targetEstimateText({ estRows: 5, slices: [] }), /plus every extra-source event of the window/);
  assert.equal(targetEstimateText(null), "");
});

// ---------------------------------------------------------------- Threat IPs (splunk/DESIGN.md 23.10)
test("fmtDelta gives the direction, the signed change and the percentage", async () => {
  const { fmtDelta } = await import("../src/ui/format.js");
  assert.deepEqual(fmtDelta(12, 10), { dir: "up", text: "+2 (+20%)", arrow: "\u25b2" });
  assert.deepEqual(fmtDelta(5, 10), { dir: "down", text: "\u22125 (\u221250%)", arrow: "\u25bc" });
  assert.equal(fmtDelta(3, 3).dir, "flat");
  assert.equal(fmtDelta(4, 0).text, "+4");
  assert.equal(fmtDelta(null, 3).dir, null);
  assert.equal(fmtDelta(undefined, 3).text, DASH);
});

test("ReportModel.ips filters, sorts and pages the demo's Threat IPs rows", () => {
  const m = M();
  const all = m.ips({ limit: 5000 });
  assert.equal(all.available, true);
  assert.equal(all.total, m.r.ips.rows.length);
  assert.equal(all.rowsKept, m.r.ips.rows_kept);
  assert.equal(all.rowsTotal, m.r.ips.rows_total);
  assert.deepEqual(all.rows.slice(0, 4).map((r) => r.ip), ["203.0.113.150", "198.51.100.160", "203.0.113.88", "198.51.100.23"]);
  // deterministic: the same query twice gives the same order; paging slices it
  assert.deepEqual(m.ips({ limit: 5000 }).rows.map((r) => r.ip), all.rows.map((r) => r.ip));
  assert.deepEqual(m.ips({ offset: 2, limit: 3 }).rows.map((r) => r.ip), all.rows.slice(2, 5).map((r) => r.ip));
  // filters
  const mal = m.ips({ filter: "malicious", limit: 5000 });
  assert.equal(mal.total, m.r.ips.totals.likely_malicious);
  assert.ok(mal.rows.every((r) => r.verdict === "likely_malicious"));
  assert.ok(m.ips({ filter: "anomalous", limit: 5000 }).rows.every((r) => r.anomalies > 0));
  assert.ok(m.ips({ filter: "new", limit: 5000 }).rows.every((r) => r.baseline === "new"));
  const sab = m.ips({ filter: "sab", limit: 5000 });
  assert.equal(sab.total, m.r.ips.rows.filter((r) => r.success_after_block > 0).length);
  assert.deepEqual(m.ips({ filter: "direct" }).rows.map((r) => r.ip), ["192.0.2.150"]);
  // text: address prefix, pattern id or name, MITRE id, campaign, host
  assert.deepEqual(m.ips({ q: "203.0.113.15" }).rows.map((r) => r.ip), ["203.0.113.150"]);
  assert.ok(m.ips({ q: "K0020" }).rows.some((r) => r.ip === "203.0.113.150"));
  assert.ok(m.ips({ q: "t1119" }).rows.some((r) => r.ip === "203.0.113.88"));
  assert.ok(m.ips({ q: "object-id enumeration" }).rows.some((r) => r.ip === "203.0.113.88"));
  assert.ok(m.ips({ q: "legacy-reports" }).rows.some((r) => r.ip === "192.0.2.150"));
  assert.ok(m.ips({ attack: "vuln_scanner" }).rows.some((r) => r.ip === "198.51.100.23"));
  // resource filters
  const rg = m.ips({ resource_group: "rg-shop-web", limit: 5000 });
  // shop-web (reached through Front Door) and legacy-reports (direct) both sit in rg-shop-web
  assert.ok(rg.rows.some((r) => r.ip === "192.0.2.150"));
  assert.ok(rg.rows.every((r) => r.resources.some((x) => x.resource_group === "rg-shop-web")));
  assert.equal(rg.total, m.r.ips.rows.filter((r) => r.resources.some((x) => x.resource_group === "rg-shop-web")).length);
  const sub = m.r.ips.totals.resources.subscriptions[0].subscription;
  assert.equal(m.ips({ subscription: sub, limit: 5000 }).total, m.r.ips.rows.filter((r) => r.resources.length).length);
  assert.equal(m.ips({ subscription: "00000000-0000-0000-0000-000000000000" }).total, 0);
  // sorts: every key, both directions, ties end with the address
  for (const key of ["risk", "ip", "verdict", "requests", "days", "baseline", "assets", "types", "ttb", "bytes", "first_seen"]) {
    for (const dir of ["asc", "desc"]) {
      const a = m.ips({ sort: { key, dir }, limit: 5000 }).rows.map((r) => r.ip);
      assert.equal(a.length, all.total, key);
      assert.equal(new Set(a).size, a.length, key);
    }
  }
  const ip = m.ips({ sort: { key: "ip", dir: "asc" }, limit: 5000 }).rows.map((r) => r.ip);
  assert.deepEqual(ip, [...ip].sort());
  const bytes = m.ips({ sort: { key: "bytes", dir: "desc" }, limit: 5000 }).rows;
  assert.ok(bytes.every((r, i) => !i || bytes[i - 1].bytes_out >= r.bytes_out));
  // never blocked sorts after any time
  const ttb = m.ips({ filter: "malicious", sort: { key: "ttb", dir: "asc" }, limit: 5000 }).rows;
  assert.ok(ttb.findIndex((r) => r.time_to_block_s === null) > ttb.findLastIndex((r) => r.time_to_block_s !== null));
});

test("ReportModel.ipsSummary and ipRow on the demo, an older report and a targeted report", async () => {
  const m = M();
  const s = m.ipsSummary();
  assert.equal(s.available, true);
  assert.equal(s.unit, "hour");
  assert.equal(s.series.ips.length, s.buckets);
  assert.equal(s.malicious.rows, s.totals.likely_malicious);
  assert.equal(s.malicious.duration.reduce((a, b) => a + b, 0), s.totals.likely_malicious);
  assert.equal(s.malicious.aggressiveness.spray + s.malicious.aggressiveness.focused, s.totals.likely_malicious);
  assert.ok(!("rows" in s));
  assert.ok(s.subscriptions.length >= 1 && s.resourceGroups.some((x) => x.resource_group === "rg-shop-edge"));
  // contoso-fd, shop-web (behind it), contoso-apim, orders-api (behind contoso-apim, via origin_rid2:
  // the DESIGN.md 25.5 correction), legacy-reports
  assert.equal(s.resources.total, 5);
  const row = m.ipRow({ ip: "203.0.113.150" });
  assert.equal(row.reason, "listed");
  assert.equal(row.row.requests, 810);
  assert.equal(row.row.full_chain, true);
  assert.deepEqual(row.row.devices, ["web-iis01"]);
  assert.ok(row.row.resources.some((x) => x.type === "frontdoor" && x.resource_group === "rg-shop-edge"));
  assert.equal(m.ipRow({ ip: "198.18.0.1" }).reason, "absent");
  // a session in the run but no row (not anomalous, not in the top 500): "not_listed"
  const listed = new Set(m.r.ips.rows.map((r) => r.ip));
  const unlisted = (m.r.results || []).map((x) => x.entity).find((e) => e.startsWith("ip:") && !listed.has(e.slice(3)));
  if (unlisted) assert.equal(m.ipRow({ ip: unlisted.slice(3) }).reason, "not_listed");
  assert.deepEqual(m.ipRows({ ips: ["203.0.113.150", "203.0.113.88", "10.0.0.1"] }).rows.map((r) => r.ip), ["203.0.113.150", "203.0.113.88"]);
  // a report from before Threat IPs answers "not available", never throws
  const old = report();
  delete old.ips;
  const mo = new ReportModel(old, { runId: "old" });
  assert.equal(mo.ipsSummary().available, false);
  assert.deepEqual(mo.ips(), { available: false, total: 0, offset: 0, rows: [], rowsTotal: 0, rowsKept: 0, other: null });
  assert.equal(mo.ipRow({ ip: "203.0.113.150" }).reason, "no_ips");
  // targeted: the one target row, ips_population labelled, the notes say so
  const t = new ReportModel(JSON.parse(gunzipSync(readFileSync(join(DEMO, "report.target.py.json.gz"))).toString("utf8")), { runId: "t" });
  const ts = t.ipsSummary();
  assert.ok(ts.target.partial.includes("ips_population"));
  assert.ok(t.ips().rows.some((r) => r.ip === "203.0.113.150"));
  assert.equal(ts.totals.signins.ips_without_web, null);
  const { ipsNotes, compareUsable, ttbNote, hostsText, resourcesSub } = await jsx();
  assert.match(ipsNotes(ts)[0], /^Targeted run/);
  // review ux-targeted-compare-empty-half: both compare sides hold buckets; a targeted run shows no delta
  for (const side of ["previous", "current"]) assert.ok(ts.compare[side].to > ts.compare[side].from, side);
  assert.ok(ts.compare.current.to <= ts.buckets);
  assert.equal(compareUsable(ts), false);
  const full = M().ipsSummary();
  assert.equal(compareUsable(full), true);
  assert.equal(compareUsable({ ...full, compare: { ...full.compare, current: { ...full.compare.current, from: 2, to: 2 } } }), false);
  // review ux-median-ttb-excludes-never: the tile says which addresses the median covers
  const tt = full.totals;
  assert.equal(ttbNote(tt), `over the ${tt.malicious_blocked} blocked of ${tt.likely_malicious} likely-malicious IPs; ${tt.likely_malicious - tt.malicious_blocked} never blocked are not in it`);
  assert.equal(ttbNote({ likely_malicious: 0, malicious_blocked: 0 }), "no likely-malicious IP");
  // review ux-assets-hosts-count-vs-list: the count and the named hosts do not read as one list
  assert.equal(hostsText({ n_hosts: 3, hosts: ["portal.contoso-shop.test"] }),
    "3 distinct hosts: portal.contoso-shop.test (2 more not named: Host values that never got a successful answer are attacker-controlled text)");
  assert.equal(hostsText({ n_hosts: 1, hosts: ["a.test"] }), "1 distinct host: a.test");
  // review ux-resources-listed-ips-label: the IPs column counts every address with a session
  assert.match(resourcesSub(full), new RegExp(`counted over all ${full.rowsTotal} addresses with a session, of which ${full.rowsKept} are listed`));
  const fd = full.resources.rows.find((x) => x.type === "frontdoor");
  assert.ok(fd.ips > full.rowsKept || fd.ips <= full.rowsTotal);
  // the methods are view queries the engine worker answers too
  const { VIEW_QUERIES } = await import("../src/ui/model/api.js");
  for (const q of ["ips", "ipsSummary", "ipRow", "ipRows"]) assert.ok(VIEW_QUERIES.includes(q), q);
  assert.match(readFileSync(join(UI, "src", "engine", "index.js"), "utf8"), /VIEW_METHODS = \[[^\]]*"ips", "ipsSummary", "ipRow", "ipRows"/);
});

test("Threat IPs helpers: notes, cells, reasons, bucket labels, portal links", async () => {
  const { ipsNotes, ttbText, typesText, capText, ipColumns, addressOf, noRowText, bucketLabel } = await jsx();
  const s = M().ipsSummary();
  const notes = ipsNotes(s);
  assert.ok(notes.some((n) => /^623 of 800 addresses are listed/.test(n)), notes.join("\n"));
  assert.ok(notes.some((n) => /305 IPs with fewer than 3 requests/.test(n)));
  // no WAF data, detection mode, no extras
  const nowaf = { ...s, data: { waf: false, signin: false, defender: false }, totals: { ...s.totals, thin_ips: 0 } };
  const n2 = ipsNotes(nowaf);
  assert.ok(n2.some((n) => /^No WAF logs/.test(n)) && n2.some((n) => /^No Entra sign-in logs/.test(n)) && n2.some((n) => /^No Defender logs/.test(n)));
  const det = { ...s, totals: { ...s.totals, blocked_requests: 0, waf_detect: 7 } };
  assert.ok(ipsNotes(det).some((n) => /^WAF in detection mode: nothing was blocked \(7 requests/.test(n)));
  assert.deepEqual(ipsNotes({ available: false }), []);
  const r150 = M().ipRow({ ip: "203.0.113.150" }).row;
  assert.equal(typesText(r150), "Adaptive automated attack \u00b7 T1059");
  assert.equal(ttbText(r150, s.data), "6m");
  assert.equal(ttbText({ ...r150, time_to_block_s: null }, s.data), "never");
  assert.equal(ttbText({ ...r150, time_to_block_s: null }, { waf: false }), DASH);
  assert.equal(ttbText({ anomalies: 0, time_to_block_s: null }, s.data), DASH);
  assert.equal(capText("x".repeat(100)).length, 80);
  assert.deepEqual(ipColumns(null, s.data).map((c) => c.label), ["Risk", "IP", "Verdict", "CISA", "Reqs", "Execution", "Keys/users", "24 h peak", "Resumed", "Days", "Baseline", "Assets", "Types (MITRE)", "Time to block", "Bytes out"]);
  // no CISA data in the run (CISA off, an older report): no CISA column
  assert.ok(!ipColumns(null, { ...s.data, cisa: false }).some((c) => c.key === "cisa"));
  assert.equal(addressOf({ cidrs: ["203.0.113.150/32"] }), "203.0.113.150");
  assert.equal(addressOf({ cidrs: ["2001:db8::1/128"] }), "2001:db8::1");
  assert.equal(addressOf({ cidrs: ["203.0.113.0/24"] }), null);
  assert.match(noRowText({ reason: "not_listed", other: { ips: 481 }, caps: { top: 500 } }), /^Counted but not listed: only anomalous IPs and the top 500 by requests are kept \(481 others/);
  assert.equal(noRowText({ reason: "absent", thin: 0 }), "No requests from this address in the run.");
  assert.match(noRowText({ reason: "no_ips" }), /predates Threat IPs/);
  assert.equal(bucketLabel("hour", 1797206400, 0), "Dec 14 00:00");
  assert.equal(bucketLabel("hour", 1797206400, 13), "13:00");
  assert.equal(bucketLabel("day", 1797206400, 1), "Dec 15");
  // portal links: strict ids only, encoded, never for a bare name or an odd id
  const { portalUrl } = await import("../src/engine/azres.js");
  const id = s.resources.rows[0].id;
  assert.equal(portalUrl(id), `https://portal.azure.com/#resource${id}`);
  assert.equal(portalUrl("contoso-fd"), null);
  assert.equal(portalUrl(`${id}/extra`), null);
  assert.equal(portalUrl("/subscriptions/x/resourcegroups/rg/providers/microsoft.cdn/profiles/a\"><script>"), null);
  assert.equal(portalUrl("javascript:alert(1)"), null);
});

test("Threat IPs chart options: one series per part, labels escaped, 100% outcome", async () => {
  const { ipSeriesOption, stackedBarsOption, outcomeBarsOption, categoryBarsOption } = await jsx();
  // themeVars reads the DOM: give it a stand-in
  globalThis.document ??= { querySelector: () => null, body: { getAttribute: () => "light" } };
  globalThis.getComputedStyle ??= () => ({ getPropertyValue: () => "#123456" });
  const s = M().ipsSummary();
  const o = ipSeriesOption({ values: s.series.ips, unit: s.unit, t0: s.t0, compare: s.compare, name: "Unique IPs" });
  assert.equal(o.xAxis.data.length, s.buckets);
  assert.equal(o.series[0].markArea.data.length, 2);
  const tip = o.tooltip.formatter([{ dataIndex: 12 }]);
  assert.match(tip, /234<\/b> Unique IPs/);
  const st = stackedBarsOption({ items: [{ id: "a", label: "<b>", values: [1, 2] }], names: ["x", "y"], colors: ["#000", "#111"] });
  assert.equal(st.series.length, 2);
  assert.ok(!/<b>/.test(st.tooltip.formatter([{ dataIndex: 0 }]).replace(/<\/?b>|<br\/>|<span[^>]*>|<\/span>/g, "")));
  const out = outcomeBarsOption({ items: [{ id: "x", label: "X", blocked: 1, failed: 1, succeeded: 2 }] });
  assert.deepEqual(out.series.map((x) => x.data[0].value), [25, 25, 50]);
  const c = categoryBarsOption({ labels: ["a", "b"], series: [{ name: "n", values: [1, 2], color: "#000" }] });
  assert.equal(c.legend, undefined);
});

test("CISA indicators: anomalies filter, sort and facets, the session's indicators, campaigns", async () => {
  const m = M();
  const { cisaRow, cisaWant, cisaRank, cisaSession, splitId } = await import("../src/ui/model/cisa.js");
  // the demo's ARTEX actor: one strong session, text hits (no address role)
  const hit = m.anomalies({ filter: { cisa: "any" }, limit: 5000 });
  const want = m.r.anomalies.filter((a) => a.cisa).length;
  assert.ok(want > 0);
  assert.equal(hit.total, want);
  assert.ok(hit.columns.cisa.every((c) => c && c.strength));
  assert.equal(m.anomalies({ filter: { cisa: "strong" }, limit: 5000 }).total, m.r.anomalies.filter((a) => a.cisa?.strength === "strong").length);
  assert.equal(m.anomalies({ filter: { cisa: "attributed" }, limit: 5000 }).total, m.r.anomalies.filter((a) => a.cisa?.ip === "attributed").length);
  assert.equal(m.anomalies({ filter: { scope: "all", cisa: "weak" }, limit: 5000 }).columns.cisa.filter((c) => c.strength !== "weak").length, 0);
  // the cisa column: null for sessions without a hit; the cisa sort puts hits first
  const all = m.anomalies({ limit: 5000 });
  assert.equal(all.columns.cisa.filter(Boolean).length, want);
  const bySort = m.anomalies({ sort: { key: "cisa", dir: "desc" }, limit: want }).columns.cisa;
  assert.ok(bySort.every(Boolean));
  assert.deepEqual(m.facets().cisa.reduce((a, [, n]) => a + n, 0), want);
  // the session panel: ids resolved to the report's indicators, values as given (text), the rule link
  const sid = hit.columns.session_id[0];
  const d = m.session({ sessionId: sid });
  assert.ok(d.cisaInfo);
  assert.equal(d.cisaInfo.strength, "strong");
  assert.deepEqual(d.cisaInfo.indicators.map((x) => x.id), d.cisa.ids.map((x) => x.split("@")[0]));
  assert.ok(d.cisaInfo.indicators.every((x) => x.known && typeof x.value === "string" && x.category));
  assert.match(d.cisaInfo.tables[0].url, /^https:\/\/github\.com\/cisagov\/Detection_Rules\//);
  const none = m.anomalies({ limit: 5000 }).columns.session_id.find((x, i) => !all.columns.cisa[i]);
  assert.equal(m.session({ sessionId: none }).cisaInfo, null);
  // roles: "@a" attributed, "@c" claimed; an id the report does not describe is kept, marked unknown
  assert.deepEqual(splitId("c261455:87@a"), { id: "c261455:87", role: "attributed" });
  assert.deepEqual(splitId("c261455:90@c"), { id: "c261455:90", role: "claimed" });
  const fake = cisaSession(m.r, { ids: ["c261455:90@c", "c261455:315", "c261455:9999@a"], strength: "medium", ip: "claimed", categories: { ip: 3 } });
  assert.deepEqual(fake.indicators.map((x) => [x.id, x.role, x.known]), [["c261455:90", "claimed", false], ["c261455:315", "", true], ["c261455:9999", "attributed", false]]);
  // the compact form and the filter / rank of the Threat IPs row form
  assert.equal(cisaRow(null), null);
  assert.deepEqual(cisaRow({ strength: "medium", ip: "", ids: ["a:1"], categories: { ua: 2 } }), { strength: "medium", ip: "", authorized: false, categories: { ua: 2 }, n: 1, clause: "", corroborated: false });
  assert.equal(cisaRank({ strength: "strong", attributed: true }), 7);
  assert.equal(cisaRank({ strength: "weak" }), 2);
  assert.equal(cisaRank(null), 0);
  assert.equal(cisaWant({ strength: "weak", shared_egress: true }, "shared_egress"), true);
  assert.equal(cisaWant({ strength: "weak", ip: "shared" }, "shared_egress"), true);
  assert.equal(cisaWant(null, "any"), false);
  // campaigns carry the union of their sessions' indicators
  const camps = m.campaigns().campaigns.filter((c) => c.cisa);
  assert.ok(camps.length >= 1);
  assert.ok(camps.every((c) => c.cisaInfo && c.cisaInfo.indicators.length === c.cisa.ids.length));
  // summary: the report's block without the indicator list
  const s = m.summary();
  assert.equal(s.cisa.status, "on");
  assert.equal(s.cisa.tables[0].prefix, "c261455");
  assert.equal(s.cisa.indicators, m.r.cisa.indicators.length);
  assert.equal(s.cisa.hits.sessions, m.r.cisa.hits.sessions);
  // CSV export names the strength
  assert.match(m.exportRun({ format: "csv" }).text, /,strong(\r\n|,)/);
  // a report from before the rule tables: no cisa anywhere, nothing throws
  const old = report();
  delete old.cisa;
  for (const a of old.anomalies) delete a.cisa;
  for (const c of old.campaigns || []) delete c.cisa;
  for (const r of old.ips.rows) delete r.cisa;
  delete old.ips.totals.cisa;
  const mo = new ReportModel(old, { runId: "old" });
  assert.equal(mo.summary().cisa, null);
  assert.equal(mo.anomalies({ filter: { cisa: "any" } }).total, 0);
  assert.equal(mo.session({ sessionId: sid }).cisaInfo, null);
  assert.equal(mo.ipsSummary().cisa, null);
  assert.equal(mo.ips({ filter: "cisa" }).total, 0);
  const { anomalyTable, cisaOfSessions } = await jsx();
  assert.ok(anomalyTable(null).some((c) => c.key === "cisa"));
  assert.ok(!anomalyTable(null, false).some((c) => c.key === "cisa"));
  const map = new Map([[sid, cisaRow(d.cisa)]]);
  assert.equal(cisaOfSessions({ session_id: [sid, "x"], scope: ["ip", "ip"] }, map).sessions, 1);
  assert.equal(cisaOfSessions({ session_id: [sid], scope: ["net"] }, map), null);
});

test("CISA indicators on Threat IPs: filter, narrowing, sort, haystack, tile, notes, ipRow", async () => {
  const m = M();
  const rows = m.r.ips.rows.filter((r) => r.cisa);
  assert.ok(rows.length >= 1);
  assert.deepEqual(m.ips({ filter: "cisa", limit: 5000 }).rows.map((r) => r.ip).sort(), rows.map((r) => r.ip).sort());
  assert.equal(m.ips({ filter: "cisa", cisa: "strong", limit: 5000 }).total, rows.filter((r) => r.cisa.strength === "strong").length);
  assert.equal(m.ips({ filter: "cisa", cisa: "claimed", limit: 5000 }).total, rows.filter((r) => r.cisa.claimed).length);
  assert.equal(m.ips({ cisa: "any", limit: 5000 }).total, rows.length, "cisa narrows any filter");
  // sort: hits first (descending), every row kept, ties by requests then address
  const sorted = m.ips({ sort: { key: "cisa", dir: "desc" }, limit: 5000 }).rows;
  assert.equal(sorted.length, m.r.ips.rows.length);
  assert.ok(sorted.slice(0, rows.length).every((r) => r.cisa));
  // free text: indicator ids and category names
  assert.ok(m.ips({ q: rows[0].cisa.ids[0] }).rows.some((r) => r.ip === rows[0].ip));
  assert.ok(m.ips({ q: "user agent" }).rows.some((r) => r.ip === "203.0.113.150"));
  // summary: totals.cisa and the status
  const s = m.ipsSummary();
  assert.equal(s.cisa.ips_matching, m.r.ips.totals.cisa.ips_matching);
  assert.equal(s.cisaStatus, "on");
  const { cisaNotes, cisaTileNote, cisaTitle, showValue, coverageRows, cisaStatusText } = await jsx();
  assert.deepEqual(cisaNotes(s), []);
  assert.match(cisaTileNote(s.cisa), new RegExp(`^${s.cisa.ips_qualifying} need attention \\(${s.cisa.ips_strong} strong, ${s.cisa.ips_medium} medium, \\d+ weak from a listed connecting address\\) \u00b7 \\d+ weak only \\(no attention needed\\) \u00b7 attributed ${s.cisa.ips_attributed} \u00b7 shared egress ${s.cisa.ips_shared_egress}$`));
  // review ux-tile-need-attention-vs-weak: the fixture's 8 addresses, 2 of them weak but listed
  // connecting addresses, read as part of the 8, not against them
  assert.equal(cisaTileNote({ ips_matching: 8, ips_qualifying: 8, ips_strong: 5, ips_medium: 1, ips_weak: 2, ips_attributed: 4, ips_shared_egress: 1 }),
    "8 need attention (5 strong, 1 medium, 2 weak from a listed connecting address) \u00b7 0 weak only (no attention needed) \u00b7 attributed 4 \u00b7 shared egress 1");
  assert.equal(cisaTileNote({ ips_matching: 3, ips_qualifying: 1, ips_strong: 0, ips_medium: 1, ips_weak: 2, ips_attributed: 0, ips_shared_egress: 2 }),
    "1 need attention (0 strong, 1 medium, 0 weak from a listed connecting address) \u00b7 2 weak only (no attention needed) \u00b7 attributed 0 \u00b7 shared egress 2");
  assert.match(cisaNotes({ ...s, cisa: { ...s.cisa, status: "partial: slices 3 of 5 without the CISA tag" } })[0], /part of the data only: slices 3 of 5/);
  assert.match(cisaNotes({ ...s, cisa: null, cisaStatus: "off" })[0], /not evaluated/);
  assert.match(cisaNotes({ ...s, other: { ...s.other, cisa_ips: 4 }, caps: { cisa: 2000 } })[0], /^4 addresses with a CISA rule hit are not listed/);
  // the row: strength, categories; the title says what the marks mean
  const r150 = m.ipRow({ ip: "203.0.113.150" }).row;
  assert.equal(r150.cisa.strength, "strong");
  assert.match(cisaTitle(r150.cisa), /^CISA ARTEX indicator match, strong: .*Requests per category: .*user agent 140/);
  assert.match(cisaTitle({ strength: "weak", ip: "claimed", authorized: true }), /claimed only: .*Authorized by the configuration/);
  // an address without a row: the report's ip indicators naming it (extras-only address)
  const ipInd = { id: "c261455:87", list: "ips", category: "ip", value: "198.18.0.9", by_source: { kv: 2 }, confidence: { web: "high", host: "high" } };
  const r2 = report();
  r2.cisa.indicators = [...r2.cisa.indicators, ipInd];
  assert.deepEqual(new ReportModel(r2, { runId: "x" }).ipRow({ ip: "198.18.0.9" }).cisa, [ipInd]);
  assert.deepEqual(m.ipRow({ ip: "198.18.0.9" }).cisa, []);
  // values are shown as text: control characters made visible, capped
  assert.equal(showValue("a\u0000b\nc"), "a\\x00b\\x0ac");
  assert.equal(showValue("x".repeat(300)).length, 120);
  // review sec-bidi-not-neutralised: bidi overrides / isolates, zero-width and C1 controls are escaped
  assert.equal(showValue("ab\u202ecd\u2066e\u2069\u200bf\u0085\u2028"), "ab\\u202ecd\\u2066e\\u2069\\u200bf\\x85\\u2028");
  assert.equal(showValue("\u81ea\u4e3b caf\u00e9"), "\u81ea\u4e3b caf\u00e9");
  // review ux-ipmetrics-raw-source-keys: ids without raw role suffixes, sources by name (all entries)
  const { cisaIdsText, cisaSourcesText } = await jsx();
  assert.equal(cisaIdsText(["c261455:131@a", "c261455:87@c", "c261455:315"]),
    "c261455:131 (connecting address), c261455:87 (claimed in a forwarded-for header), c261455:315");
  assert.equal(cisaSourcesText([{ by_source: { kv: 1, aad_signin: 2 } }, { by_source: { kv: 3, mde_proc: 1 } }]),
    ["kv", "aad_signin", "mde_proc"].map(sourceLabel).join(", "));
  assert.ok(!/\bkv\b|aad_signin/.test(cisaSourcesText([{ by_source: { kv: 1, aad_signin: 2 } }])));
  assert.doesNotMatch(cisaTitle({ strength: "weak", ip: "shared", ids: ["c261455:131@a"] }), /@a/);
  // the settings card: the coverage matrix in source order, gaps kept, unknown sources last
  const cov = coverageRows(m.r.cisa.tables[0].coverage);
  // 0.1.7 (intentional): Application Gateway access and firewall follow Front Door and its WAF
  assert.deepEqual(cov.sources.filter((x) => ["afd", "waf", "apim", "app"].includes(x)), ["afd", "waf", "apim", "app"]);
  assert.equal(cov.sources.indexOf("agw"), cov.sources.indexOf("waf") + 1);
  // ja4: Front Door and (0.1.7) Application Gateway only
  const agwAt = cov.sources.indexOf("agw");
  assert.ok(agwAt > 0);
  assert.ok(cov.rows.some(([cat, cells]) => cat === "ja4" && cells[0] && cells[agwAt] &&
    cells.every((c, i) => i === 0 || i === agwAt || c === null)));
  assert.deepEqual(coverageRows(null), { sources: [], rows: [] });
  assert.match(cisaStatusText("partial: x; y"), /part of the data only: x; y\./);
  assert.match(cisaStatusText(null), /not evaluated/);
});

test("the views never write markup from data (no innerHTML)", () => {
  const walk = (d) => readdirSync(d).flatMap((f) => { const p = join(d, f); return statSync(p).isDirectory() ? walk(p) : [p]; });
  for (const f of walk(join(UI, "src", "ui")).filter((p) => /\.(jsx?|mjs)$/.test(p))) {
    assert.doesNotMatch(readFileSync(f, "utf8"), /innerHTML|dangerouslySetInnerHTML|insertAdjacentHTML/, f);
  }
});

// ---------------------------------------------------------------- Assets (DESIGN.md 27)
test("Assets model: decode, UI column order, filter, exact other, find, texts, click targets", async () => {
  const A = await import("../src/ui/model/assets.js");
  const r = report();
  const m = M().assets();
  assert.equal(m.available, true);
  assert.equal(m.rows.length, r.assets.rows.length);
  assert.equal(m.cols.length, r.assets.cols.data.length);
  assert.equal(m.cells.length, r.assets.cells.data.length);
  // cells keep the report's fields and their detail
  const c0 = m.cells[0];
  assert.deepEqual([c0.row, c0.col, c0.outcome, c0.flags, c0.requests, c0.blocked, c0.paths, c0.ips], r.assets.cells.data[0]);
  assert.equal(c0.ioc, r.assets.cells.detail[0].ioc);
  // UI order: max_risk of the Threat IPs row / the campaign, descending, null last, then build index
  const risk = (c) => c.max_risk;
  for (let i = 1; i < m.order.length; i++) {
    const a = m.cols[m.order[i - 1]], b = m.cols[m.order[i]];
    if (risk(a) === null) assert.equal(risk(b), null);
    else if (risk(b) !== null) assert.ok(risk(a) > risk(b) || (risk(a) === risk(b) && a.index < b.index), `${a.key} ${b.key}`);
  }
  assert.deepEqual([...m.order].sort((a, b) => a - b), m.cols.map((c) => c.index));
  const ip150 = m.cols.find((c) => c.key === "203.0.113.150");
  assert.equal(ip150.max_risk, r.ips.rows.find((x) => x.ip === "203.0.113.150").max_risk);
  const k15 = m.cols.find((c) => c.key === "K0015");
  assert.equal(k15.label, "K0015 \u00d740");
  assert.equal(k15.max_risk, r.campaigns.find((c) => c.id === "K0015").max_risk);
  assert.equal(k15.sample.length, 8);
  // the filter: anomalous or CISA (cisa.qualifies)
  const shown = A.shownColumns(m, true);
  assert.equal(shown.length, r.assets.cols.data.filter((v) => v[3] > 0 || v[6] >= 2 || v[7] === 1).length);
  assert.equal(A.shownColumns(m, false).length, m.cols.length);
  // other = row less the shown cells, never negative, on both filter states
  for (const S of [shown, A.shownColumns(m, false)]) {
    const other = A.otherColumn(m, S);
    other.forEach((o, i) => {
      const row = m.rows[i];
      const cs = m.cells.filter((c) => c.row === i && S.includes(c.col));
      assert.equal(o.requests, row.requests - cs.reduce((s, c) => s + c.requests, 0));
      assert.equal(o.blocked, row.blocked - cs.reduce((s, c) => s + c.blocked, 0));
      assert.ok(o.requests >= 0 && o.blocked >= 0 && (o.ips === null || o.ips >= 0) && o.oc.every((v) => v >= 0), JSON.stringify(o));
      const ocs = cs.reduce((acc, c) => A.cellOc(c).map((v, k) => acc[k] + v), [0, 0, 0]);
      assert.deepEqual(o.oc, row.outcome_pairs.map((v, k) => v - ocs[k]));
    });
  }
  assert.equal(A.otherColumn(m, shown)[0].ips, 974);
  // find a column, a campaign member, a filtered column, an unknown address
  assert.equal(m.cols[A.findColumn(m, shown, "203.0.113.150").col].key, "203.0.113.150");
  assert.equal(A.findColumn(m, shown, k15.sample[0]).inGroup, "K0015");
  const filtered = m.cols.find((c) => !c.passes);
  assert.deepEqual(A.findColumn(m, shown, filtered.key), { inOther: true, filtered: true });
  assert.deepEqual(A.findColumn(m, shown, "192.0.2.254"), { inOther: true });
  assert.equal(A.findColumn(m, shown, "  "), null);
  // texts
  assert.match(A.cellText(c0, { cisa: true }), /^Got through, 750 requests, attack session got 2xx\/3xx here, CISA indicator on this resource, 2xx\/3xx after a block, CISA indicator/);
  const virt = m.cells.find((c) => c.flags & A.F.VIRTUAL);
  assert.equal(virt.outcome, 2);
  assert.match(A.cellReasons(virt).join(";"), /WAF cells stop at Denied/);
  assert.deepEqual(A.statusClasses({ s2xx: 2, s404: 1, s5xx: 0 }), [["2xx", 2], ["404", 1]]);
  assert.deepEqual([null, 0, 1, 9, 10, 99999].map(A.sizeStep), [null, 0, 0, 0, 1, 4]);
  const backend = m.rows.find((x) => x.layer === 3);
  assert.equal(A.metricOf({ blocked: 3 }, backend, "blocked"), null);
  assert.equal(A.metricOf({ paths: null }, m.rows[0], "paths"), null);
  // labels: rich-text markup stripped, IPv6 shortened, middle ellipsis on code points
  assert.equal(A.plainLabel("{a|x}"), "ax");
  assert.equal(A.colLabel({ kind: 0, key: "2001:db8:85a3:0:0:8a2e:370:7334" }), "2001:db8:\u2026:370:7334");
  assert.equal(A.colLabel({ kind: 0, key: "2001:db8::1" }), "2001:db8::1");
  assert.equal(A.midEllipsis("\u{1F600}".repeat(30), 5), "\u{1F600}\u{1F600}\u2026\u{1F600}\u{1F600}");
  // click targets: IP literals and K ids only
  for (const ok of ["203.0.113.150", "2001:db8::1", "K0015"]) assert.ok(A.safeQuery(ok), ok);
  for (const bad of ["<img src=x onerror=alert(1)>", "203.0.113.150 OR 1=1", "K15x", "k0015", "", "1.2.3", "a\"b", "{a|x}"]) assert.ok(!A.safeQuery(bad), bad);
  // the Threat IPs filter of a row (virtual: its Front Door with blocked > 0)
  const vrow = m.rows.find((x) => x.virtual);
  assert.deepEqual(A.ipsResourceOf(vrow), { resource: vrow.id, blocked: true, row: vrow.index, name: vrow.display, ips: vrow.ips_blocked });
  assert.equal(A.ipsResourceOf({ folded: 3 }), null);
  // notes and reasons
  const notes = A.assetsNotes(m);
  assert.ok(notes.some((n) => n.key === "virt") && notes.some((n) => n.key === "dropped" && /431 columns \(840 cells\)/.test(n.text)), JSON.stringify(notes));
  assert.ok(!notes.some((n) => n.key === "target"));
  assert.match(A.REASON_TEXT.no_resource_ids, /no Azure resource ids/);
});

test("Assets model: older reports, assets off, a targeted run and the empty reasons", async () => {
  const A = await import("../src/ui/model/assets.js");
  const r = report();
  const { assets, ...old } = r;
  assert.deepEqual(A.assetsModel(old), { available: false, why: "not_in_report", target: null });
  assert.equal(A.assetsModel({ ...r, assets: null }).why, "off");
  const t = JSON.parse(gunzipSync(readFileSync(join(DEMO, "report.target.py.json.gz"))).toString("utf8"));
  const tm = new ReportModel(t, { runId: "t" }).assets();
  assert.equal(tm.targeted, true);
  assert.deepEqual(tm.partial, ["campaign", "origin_join", "waf_then_success"]);
  assert.equal(tm.defaults.anomalous_only, false);
  assert.ok(tm.rows.every((x) => x.band === null));
  assert.ok(A.assetsNotes(tm).some((n) => n.key === "target"));
  // the targeted cells equal the full run's (contract 7, observed on the demo)
  const full = M().assets();
  const key = (mm, c) => `${mm.rows[c.row].key}|${mm.cols[c.col].key}`;
  const fullBy = new Map(full.cells.map((c) => [key(full, c), c]));
  for (const c of tm.cells) {
    const f = fullBy.get(key(tm, c));
    assert.ok(f, key(tm, c));
    assert.deepEqual([c.outcome, c.flags, c.requests, c.blocked, c.paths], [f.outcome, f.flags, f.requests, f.blocked, f.paths]);
  }
  const empty = A.assetsModel({ ...r, assets: { ...r.assets, rows: [], cols: { fields: r.assets.cols.fields, data: [] }, cells: { fields: r.assets.cells.fields, data: [], detail: [] }, reason: "no_resource_ids" } });
  assert.equal(empty.reason, "no_resource_ids");
  assert.deepEqual(A.otherColumn(empty, []), []);
});

test("Assets links: Threat IPs resource filter and Investigate's host filter", async () => {
  const m = M();
  const a = m.assets();
  const fd = a.rows[0];
  const all = m.ips({ limit: 5000 }).total;
  const on = m.ips({ resource: fd.id, limit: 5000 });
  const want = report().ips.rows.filter((x) => x.resources.some((y) => y.id === fd.id)).length;
  assert.equal(on.total, want);
  assert.ok(want > 0 && want < all);
  const blk = m.ips({ resource: fd.id, resource_blocked: true, limit: 5000 });
  assert.equal(blk.total, report().ips.rows.filter((x) => x.resources.some((y) => y.id === fd.id && y.blocked > 0)).length);
  assert.ok(blk.total < on.total && blk.rows.every((x) => x.resources.some((y) => y.id === fd.id && y.blocked > 0)));
  // the host filter keeps the query's sessions with an edge on a listed host
  const base = m.lookup({ query: "203.0.113.150", limit: 5000 });
  const api = m.lookup({ query: "203.0.113.150", limit: 5000, hosts: ["api.contoso-shop.test"] });
  assert.equal(base.hosts, null);
  assert.deepEqual(api.hosts, ["api.contoso-shop.test"]);
  assert.ok(api.sessions.total >= 1 && api.sessions.total <= base.sessions.total);
  const none = m.lookup({ query: "203.0.113.150", hosts: ["nowhere.test"] });
  assert.equal(none.sessions.total, 0);
  const { hostChipText, resourceNote } = await jsx();
  assert.equal(hostChipText("contoso-apim", ["api.contoso-shop.test"]), "Resource contoso-apim (host api.contoso-shop.test)");
  assert.equal(hostChipText(null, ["a", "b"]), "(hosts a, b)");
  assert.equal(resourceNote(3, { name: "shop-web", ips: 991 }), "Showing 3 of 991 addresses that engaged shop-web; the others are not listed in Threat IPs (thin sessions only, or beyond the Threat IPs row caps).");
  // with other filters on, the note says what matches them all (review A-9)
  assert.equal(resourceNote(3, { name: "shop-web", ips: 991 }, true), "3 listed addresses that engaged shop-web match the filters.");
  assert.match(resourceNote(2, { name: "WAF on x", blocked: true, ips: null }), /^Showing 2 listed addresses that were blocked on WAF on x\.$/);
});

test("Assets review fixes: cut resource lists, exact address, CISA-only wording, folded other, hash caps", async () => {
  const A = await import("../src/ui/model/assets.js");
  const { ipsPage } = await import("../src/ui/model/ips.js");
  const r = report();
  // C-1: an address whose Threat IPs resource list was cut at 16 still matches the resource
  // filter through report.assets.ip_rows; without the row index it does not
  const fd = r.assets.rows[0];
  const ip = "198.51.100.250";
  const cutRow = { ...r.ips.rows[0], ip, resources: [], resources_more: 20, max_risk: 1 };
  const rr = { ...r, ips: { ...r.ips, rows: [...r.ips.rows, cutRow] }, assets: { ...r.assets, ip_rows: { [ip]: [0] } } };
  const page = (args) => ipsPage(rr, { limit: 5000, ...args }).rows.map((x) => x.ip);
  assert.ok(page({ resource: fd.id, resource_row: 0 }).includes(ip));
  assert.ok(!page({ resource: fd.id }).includes(ip));
  assert.ok(!page({ resource: fd.id, resource_row: 1 }).includes(ip));
  // A-5: "Threat IPs row" keeps exactly one address (q is a substring filter)
  const one = r.ips.rows[0].ip;
  assert.deepEqual(ipsPage(r, { ip: one }).rows.map((x) => x.ip), [one]);
  assert.ok(ipsPage(r, { q: "203.0.113.1", limit: 5000 }).total > ipsPage(r, { ip: "203.0.113.1" }).total);
  // A-1: a cell red only by a CISA indicator reads "IOC reached", not "Got through"
  const m = M().assets();
  const apim = m.cells.find((c) => m.rows[c.row].name === "contoso-apim" && m.cols[c.col].key === "203.0.113.150");
  assert.equal(apim.outcome, 3);
  assert.equal(A.cisaOnly(apim), true);
  assert.equal(A.outcomeLabel(apim), "IOC reached (CISA)");
  assert.match(A.cellText(apim, { cisa: true }), /^IOC reached \(CISA\), 60 requests, CISA indicator on this resource, the indicator request was not blocked/);
  const fd150 = m.cells.find((c) => c.row === 0 && m.cols[c.col].key === "203.0.113.150");
  assert.equal(A.outcomeLabel(fd150), "Got through");
  // C-3: the folded-row vectors' "other" is exact and never negative (oc counts pairs)
  const V = JSON.parse(readFileSync(join(UI, "..", "..", "tests", "fixtures", "assets_vectors.json"), "utf8"));
  for (const name of ["folded_mixed_tiers", "folded_virtual_policy_a", "cap_overflow"]) {
    const vm = A.assetsModel({ assets: V.cases.find((c) => c.name === name).expected });
    for (const S of [A.shownColumns(vm, true), A.shownColumns(vm, false)]) {
      for (const o of A.otherColumn(vm, S)) assert.ok(o.requests >= 0 && o.blocked >= 0 && o.oc.every((v) => v >= 0), `${name} ${JSON.stringify(o)}`);
    }
  }
  // A-10: a shared link's name is capped; hosts only narrow a search this tab made (app.jsx)
  const { parseHash } = await jsx();
  const h = parseHash(`#investigate?hosts=a.test,b.test&name=${"N".repeat(300)}&resource=x`);
  assert.deepEqual(h.hosts, ["a.test", "b.test"]);
  assert.equal([...h.resourceName].length, 80);
  assert.equal(parseHash("#assets").hosts, null);
  // the Assets ES marks toggle (design ctx 11.6)
  assert.equal(parseHash("#assets").esMarks, null);
  assert.equal(parseHash("#assets?es=1").esMarks, true);
  assert.equal(parseHash("#assets?es=0").esMarks, false);
  assert.equal(parseHash("#assets?es=x").esMarks, null);
  assert.equal(parseHash("#assets?es=1").tab, "assets");
});

test("Assets: the chart caption and the Table footer count the same shown columns ('other' named, never counted)", async () => {
  const { footText, chartCaption } = await jsx();
  // the repro of the 54 vs 55 mismatch: 54 shown of 128, other on
  const ofN = (t) => Number((t.match(/ of ([\d,]+) shown/) || [])[1]?.replace(/,/g, ""));
  const cap = chartCaption(1, 24, 54, 128, true);
  assert.equal(cap, "columns 1\u201324 of 54 shown \u00b7 128 in report \u00b7 rest in other");
  for (const [edge, want] of [
    [{ a: 1, b: 7 }, "Columns 1\u20137 of 54 shown \u00b7 other at the end"],
    [{ a: 49, b: 55 }, "Columns 49\u201354 of 54 shown \u00b7 other in view"],
    [{ a: 50, b: 54 }, "Columns 50\u201354 of 54 shown \u00b7 other at the end"],
  ]) {
    const t = footText(edge, 54, true);
    assert.equal(t, want);
    assert.equal(ofN(t), ofN(cap), `${t} | ${cap}`);
  }
  assert.equal(footText({ a: 55, b: 55 }, 54, true), "other in view \u00b7 54 columns shown");
  assert.equal(footText({ a: 0, b: 0 }, 54, true), "54 columns + other");
  assert.equal(footText({ a: 0, b: 0 }, 54, false), "54 columns");
  assert.equal(footText({ a: 3, b: 9 }, 54, false), "Columns 3\u20139 of 54 shown");
  // the filter off: 128 shown, never "of 129"
  assert.equal(ofN(footText({ a: 120, b: 129 }, 128, true)), ofN(chartCaption(120, 128, 128, 128, true)));
  assert.equal(footText({ a: 1, b: 10 }, 1234, true), "Columns 1\u201310 of 1,234 shown \u00b7 other at the end");
  assert.equal(chartCaption(1, 1, 0, 128, true), "no column passes the filter \u00b7 128 in report");
});

test("Assets ES marks: column labels, cell glyph slot, Table text; nothing when the marks are off or absent", async () => {
  const { colMark, assetEngagementOption } = await jsx();
  const A = await import("../src/ui/model/assets.js");
  globalThis.document ??= { querySelector: () => null, body: { getAttribute: () => "light" } };
  globalThis.getComputedStyle ??= () => ({ getPropertyValue: () => "#123456" });
  const m = M().assets();
  const shown = A.shownColumns(m, true);
  const rows = m.rows.map((x) => x.index);
  const other = A.otherColumn(m, shown);
  const layout = { top: 100, bottom: 42, x0: 8, gW: 400, fit: 20, xo: 420, otherW: 58, xs: 490, sparkW: 170 };
  const ip = m.cols[shown.find((i) => m.cols[i].kind !== 1)].key;
  const camp = m.cols[shown.find((i) => m.cols[i].kind === 1)].key;
  const marks = { available: true, ips: { [ip]: { mark: "open", ti: true, fed: true, w: 80, risk: 140, glyph: "\u25cf" } }, lines: {}, camps: { [camp]: { open: 3, notable: 0, ti: 0 } } };
  assert.deepEqual(colMark(marks, { kind: 0, key: ip }), { glyph: "\u25cf", ti: true, text: ", open ES notable, ES risk 140, threat intel 80 (scored)" });
  assert.deepEqual(colMark(marks, { kind: 1, key: camp }), { glyph: "3\u25cf", ti: false, text: ", 3 members with an open ES notable" });
  assert.equal(colMark(null, { kind: 0, key: ip }), null);
  assert.equal(colMark(marks, { kind: 0, key: "192.0.2.254" }), null);
  const o = assetEngagementOption({ m, shown, rows, other, layout, win: [0, 19], marks });
  const fmt = o.xAxis[0].axisLabel.formatter;
  const pi = shown.findIndex((i) => m.cols[i].key === ip), pc = shown.findIndex((i) => m.cols[i].key === camp);
  assert.equal(fmt(m.cols[shown[pi]].label, pi), `${m.cols[shown[pi]].label} {e|\u25cf}{t|TI}`);
  assert.equal(fmt(m.cols[shown[pc]].label, pc), `{k|${m.cols[shown[pc]].label}} {e|\u00b7 3\u25cf}`);
  assert.ok(o.xAxis[0].axisLabel.rich.e && o.xAxis[0].axisLabel.rich.t);
  // an unmarked column keeps its plain label; no marks: the PR's labels exactly
  const pu = shown.findIndex((i) => m.cols[i].kind !== 1 && m.cols[i].key !== ip);
  assert.equal(fmt(m.cols[shown[pu]].label, pu), m.cols[shown[pu]].label);
  const off = assetEngagementOption({ m, shown, rows, other, layout, win: [0, 19] });
  assert.equal(off.xAxis[0].axisLabel.formatter(m.cols[shown[pi]].label, pi), m.cols[shown[pi]].label);
  // the glyph slot: from 22 px the ES glyph takes the bottom-left slot; below, it is dropped
  const cell = m.cells.find((c) => c.col === shown[pi]);
  const draw = (o2, w) => {
    const api = { value: (k) => [pi, rows.indexOf(cell.row), cell.index][k], coord: () => [100, 100], size: () => [w, 26] };
    return o2.series[0].renderItem({}, api).children.filter((x) => x.type === "text").map((x) => x.style.text);
  };
  assert.ok(draw(o, 24).includes("\u25cf"));
  assert.ok(!draw(o, 20).includes("\u25cf"));
  assert.ok(!draw(off, 24).includes("\u25cf"));
  // the legend's ES entry only with marks
  assert.ok(A.legendHelp({ cisa: true, es: true }).some((x) => x.key === "es" && /never 0/.test(x.text)));
  assert.ok(!A.legendHelp({ cisa: true }).some((x) => x.key === "es"));
});

test("Assets components and chart option: names, glyphs, times, escaped tooltip, structural zeros", async () => {
  const { stripName, glyphs, assetTime, multiDayOf, assetEngagementOption } = await jsx();
  const A = await import("../src/ui/model/assets.js");
  globalThis.document ??= { querySelector: () => null, body: { getAttribute: () => "light" } };
  globalThis.getComputedStyle ??= () => ({ getPropertyValue: () => "#123456" });
  const m = M().assets();
  assert.deepEqual(stripName({ folded: 4, layerName: "appservice" }).text, "+4 more");
  assert.equal(stripName({ display: "a-very-long-resource-name-here", id: "/x" }).text, "a-very-lo\u2026ame-here");
  // A-13: a virtual row keeps "WAF on " whole
  assert.equal(stripName({ virtual: true, display: "WAF on contoso-frontdoor-production", id: "/x" }).text, "WAF on conto\u2026ction");
  assert.equal(glyphs({ flags: A.F.SAB | A.F.CISA | A.F.X5XX }, true), " \u25b2 \u25c6 5xx");
  assert.equal(glyphs({ flags: A.F.CISA }, false), "");
  assert.equal(assetTime(1797238800.13, false), "09:00:00 UTC");
  assert.equal(assetTime(1797238800.13, true), "12-14 09:00:00 UTC");
  assert.equal(multiDayOf(m), false);
  const shown = A.shownColumns(m, true);
  const rows = m.rows.map((x) => x.index);
  const other = A.otherColumn(m, shown);
  const layout = { top: 100, bottom: 42, x0: 8, gW: 400, fit: 20, xo: 420, otherW: 58, xs: 490, sparkW: 170 };
  const xss = { ...m, cols: m.cols.map((c, i) => (i === shown[0] ? { ...c, label: A.plainLabel("<img src=x onerror=alert(1)>{a|x}") } : c)) };
  let tipped = null;
  const o = assetEngagementOption({ m: xss, shown, rows, other, layout, win: [0, 19], tip: (p) => { tipped = p; return "x"; } });
  assert.deepEqual(o.series.map((s) => s.id), ["heat", "other", "spark"]);
  assert.equal(o.series[0].data.length, m.cells.filter((c) => shown.includes(c.col)).length);
  assert.equal(o.xAxis[0].data[0], "<img src=x onerror=alert(1)>ax");
  assert.equal(o.xAxis[0].axisLabel.formatter("K0015 \u00d740", shown.indexOf(m.cols.findIndex((c) => c.key === "K0015"))), "{k|K0015 \u00d740}");
  assert.equal(o.dataZoom.length, 1);
  assert.equal(o.aria.enabled, false);
  assert.equal(o.tooltip.renderMode, "html");
  assert.equal(o.tooltip.confine, true);
  o.tooltip.formatter({ seriesId: "heat" });
  assert.equal(tipped.seriesId, "heat");
  const few = assetEngagementOption({ m, shown: shown.slice(0, 3), rows, other, layout: { ...layout, fit: 20 }, win: [0, 2], showOther: false });
  assert.deepEqual(few.dataZoom, []);
  assert.ok(!few.series.some((s) => s.id === "other"));
});

test("Assets chart layout: the column window fills the width, never overlaps other / sparklines; the legend's explanations", async () => {
  const A = await import("../src/ui/model/assets.js");
  const L = A.CHART_LAYOUT;
  let prev = 0;
  for (const w of [300, 560, 609, 769, 852, 1000, 1400]) {
    for (const showOther of [true, false]) {
      const d = A.columnFit(w, 54, { showOther });
      assert.ok(d.colW >= L.minCol && d.colW <= L.maxCol, `${w}: colW ${d.colW}`);
      assert.ok(Math.abs(d.gW - d.fit * d.colW) < 1e-9);
      assert.ok(d.x0 + d.gW + L.gap <= d.xo + 1e-9, `${w}: heatmap / other`);
      if (showOther) assert.ok(d.xo + L.other + L.gap <= d.xs + 1e-9, `${w}: other / sparklines`);
      assert.ok(d.xs + d.sparkW <= w + 1e-9, `${w}: past the width`);
      // filled: less than one minimum column left over
      assert.ok(d.fit === 54 || w - (d.xs + d.sparkW) < L.minCol + L.gap + 6 + 1e-9, `${w}: ${w - d.xs - d.sparkW} unused`);
      assert.equal(d.sparkW, w >= L.sparkMin ? L.spark : 0);
    }
    const f = A.columnFit(w, 54).fit;
    assert.ok(f >= prev, `${w}: the window shrank`);
    prev = f;
  }
  assert.ok(A.columnFit(769, 54).fit > A.columnFit(609, 54).fit);
  // few columns: all shown, the width capped (the other bar follows the last column)
  const few = A.columnFit(1400, 3);
  assert.equal(few.fit, 3); assert.equal(few.colW, L.maxCol); assert.equal(few.xo, L.x0 + 3 * L.maxCol + L.gap);
  assert.deepEqual(A.columnFit(10, 0).fit, 1);
  // the window after a resize keeps its first column where it still fits
  assert.deepEqual(A.clampWindow(0, 16, 54), [0, 15]);
  assert.deepEqual(A.clampWindow(30, 16, 54), [30, 45]);
  assert.deepEqual(A.clampWindow(45, 16, 54), [38, 53]);
  assert.deepEqual(A.clampWindow(5, 60, 54), [0, 53]);
  assert.deepEqual(A.clampWindow(0, 1, 0), [0, 0]);
  // the legend: short keys for one line, the full explanations from the cell semantics
  const on = A.legendHelp({ cisa: true, metric: "requests" }), off = A.legendHelp({ cisa: false, metric: "distinct paths" });
  const all = (xs) => xs.map((x) => `${x.term}: ${x.text}`).join("\n");
  for (const [, t] of [...A.RED_REASONS, ...A.AMBER_REASONS]) assert.ok(all(on).includes(t), t);
  assert.ok(!all(off).includes("CISA"), all(off));
  assert.ok(all(off).includes("distinct paths on a log scale"));
  assert.deepEqual(on.filter((x) => x.short).map((x) => x.short), ["Seen", "Denied", "Got through", "IOC reached", "2xx/3xx after block", "CISA", "CISA, not a through reason", "5xx > 10%", "n/a"]);
  assert.ok(on.every((x) => x.short.length <= 26), "short keys stay short");
  assert.equal(A.STRIP_COMPACT_BELOW > 1366, true, "the 1440 px layout uses the compact strip");
});

test("Assets ES marks toggle survives a tab switch: setTab('assets') writes es=1|0 back (review F3)", async () => {
  const { hashOf, esMarksPref, setEsMarksPref } = await jsx();
  globalThis.location ??= { hash: "" };
  esMarksPref();
  setEsMarksPref(null);
  assert.equal(hashOf("assets", {}), "#assets");
  setEsMarksPref(false);
  assert.equal(hashOf("overview", {}), "#overview");
  assert.equal(hashOf("assets", {}), "#assets?es=0");
  setEsMarksPref(true);
  assert.equal(hashOf("assets", null), "#assets?es=1");
  assert.equal(hashOf("investigate", { lookupHosts: ["a.test"] }).startsWith("#investigate?hosts=a.test"), true);
  setEsMarksPref(null);
});

test("Assets ES tooltip line: one parenthetical, no stray comma (review F3 wording)", async () => {
  const { esTipText } = await jsx();
  assert.equal(esTipText(", open ES notable, ES risk 140, threat intel 80 (scored)"), "ES context (display only): open ES notable, ES risk 140, threat intel 80 (scored)");
  assert.equal(esTipText(", 3 members with an open ES notable"), "ES context (display only): 3 members with an open ES notable");
});

test("Notable links: Copy id's accessible name contains its label; a disabled Review says why in text (review F4, F2 a11y)", async () => {
  const { NotableLinks } = await jsx();
  const flat = (v, out = []) => {
    if (v === null || v === undefined || v === false) return out;
    if (Array.isArray(v)) { v.forEach((x) => flat(x, out)); return out; }
    if (typeof v !== "object") { out.push(String(v)); return out; }
    out.push(v); flat(v.props?.children, out); return out;
  };
  const text = (v) => flat(v).filter((x) => typeof x === "string").join("");
  const off = NotableLinks({ q: { eventId: "ABC-123@@notable@@0123456789abcdef0123456789abcdef", eventTime: 1 }, allowed: false, env: {}, toast: () => {} });
  const nodes = flat(off).filter((x) => typeof x === "object");
  const copy = nodes.find((x) => x.props?.label === "Copy id");
  assert.ok(copy, "the copy button");
  assert.ok(copy.props.ariaLabel.includes(copy.props.label), `${copy.props.ariaLabel} contains ${copy.props.label}`);
  const span = nodes.find((x) => x.props?.["data-testid"] === "ctx-ir-off");
  assert.ok(span, "the disabled Review span");
  assert.match(text(span), /^Review \(Incident Review: unavailable here, .+\)$/);
  const none = NotableLinks({ q: { eventId: null }, allowed: true, env: {}, toast: () => {} });
  assert.match(text(flat(none).find((x) => x.props?.["data-testid"] === "ctx-ir-off")), /Incident Review: unavailable, this notable has no usable event id/);
});

test("classification wording: labels name behaviour, CISA claim categories match the engine", async () => {
  const L = await import("../src/ui/labels.js");
  const E = await import("../src/engine/cisa.js");
  assert.deepEqual([...L.CISA_CLAIM_CATEGORIES].sort(), [...E.CLAIM_CATEGORIES].sort());
  assert.equal(L.SIGNAL_LABEL.agentic_tempo, "Machine-speed tempo");
  assert.equal(L.SIGNAL_LABEL.agent_ua, "Agent-framework UA (claim)");
  assert.equal(L.patternLabel("agentic_attack"), "Adaptive automated attack");
  assert.match(L.patternInfo("agentic_attack").name, /AI involvement unconfirmed/);
  assert.equal(L.cisaClaimOnly({ categories: { ua: 3, string: 1 } }), true);
  assert.equal(L.cisaClaimOnly({ categories: { ua: 3, hash: 1 } }), false);
  assert.equal(L.cisaClaimOnly({ categories: {} }), false);
  assert.equal(E.claimOnly(["ua", "tool"]), true);
  assert.equal(E.claimOnly({ ip: 1 }), false);
  assert.equal(E.indicatorSource("ua", ["afd"], new Set(["mde_proc"])), "claim");
  assert.equal(E.indicatorSource("hash", ["mde_proc"], new Set(["mde_proc"])), "host");
  assert.equal(E.indicatorSource("ip", ["afd"], new Set(["mde_proc"])), "intel");
  assert.equal(E.indicatorSource("ja4", ["afd"], new Set(["mde_proc"])), "infra");
});

test("two-axis classification in the views' models: anomalies, filters, lookup, hosts (DESIGN.md 13.14 I)", async () => {
  const m = M();
  const r = report();
  // the Anomalies attack and AI columns come from each anomaly's classification
  const all = m.anomalies({ limit: 5000 });
  assert.equal(all.columns.attack.length, 471);
  for (let i = 0; i < all.columns.session_id.length; i++) {
    const an = r.anomalies.find((a) => a.session_id === all.columns.session_id[i]);
    assert.equal(all.columns.attack[i].tier, an.classification.attack.tier);
    assert.equal(all.columns.attack[i].basis, an.classification.attack.basis);
    assert.equal(all.columns.ai[i], an.classification.execution.ai);
  }
  // the Overview matrix click: scope all, tier x primary, equals the report's matrix cell
  const mx = r.classify.counts.matrix;
  for (const [i, tier] of mx.rows.entries()) {
    for (const [j, exec] of mx.cols.entries()) {
      const n = m.anomalies({ filter: { scope: "all", tier, exec }, limit: 0 }).total;
      assert.equal(n, mx.cells[i][j], `${tier} x ${exec}`);
    }
  }
  const ge = m.anomalies({ filter: { scope: "all", tier: "ge_medium" }, limit: 0 }).total;
  assert.equal(ge, mx.cells[0].reduce((a, b) => a + b, 0) + mx.cells[1].reduce((a, b) => a + b, 0));
  const f = m.facets();
  assert.ok(f.exec.length > 0 && f.tiers.length > 0 && f.ai.length > 0);
  assert.equal(f.tiers.reduce((a, [, n]) => a + n, 0), 471);
  // Investigate: the lookup rows carry the cell; the summary has the mix and a statement
  const { summarise } = await import("../src/ui/model/lookup.js");
  const lk = m.lookup({ query: "203.0.113.150", limit: 5000, sort: { key: "risk", dir: "desc" } });
  assert.ok(lk.sessions.columns.cls.every((c) => c && c.tier && c.p));
  const s = summarise(lk.sessions.columns);
  assert.ok(s.exec.length > 0 && s.tier);
  assert.match(s.statement.text, /AI (involvement (unconfirmed|suspected|recorded)|assistance suspected)/);
  for (const key of ["attack", "exec"]) {
    const a = m.lookup({ query: "203.0.113.0/24", limit: 5000, sort: { key, dir: "asc" } }).sessions.columns.session_id;
    assert.equal(new Set(a).size, a.length);
  }
  // Assets: per edge host, the cells sum to the host's sessions; AI tooling only from host telemetry
  const { hostClassify } = await import("../src/ui/model/assets.js");
  const hc = hostClassify(r);
  assert.ok(hc.rows.length > 0);
  for (const h of hc.rows) {
    assert.equal(h.cells.flat().reduce((a, b) => a + b, 0), h.sessions, h.host);
    assert.ok(h.unknown_pct >= 0 && h.unknown_pct <= 100);
    assert.equal(h.ai_confirmed, 0, "the demo records no AI tooling");
  }
  assert.equal(hostClassify({ ...r, classify: undefined }), null, "older report: no classification");
  // an older report (no classify, no cls) renders with null cells
  const old = { ...r, classify: undefined, results: r.results.map(({ cls, ...x }) => x),
    anomalies: r.anomalies.map(({ classification, ...a }) => a) };
  const om = new ReportModel(old, { runId: "old" });
  assert.equal(om.summary().classify, null);
  assert.ok(om.anomalies({ limit: 10 }).columns.attack.every((x) => x === null));
  assert.equal(om.facets().tiers.length, 0);
});

test("classification cells: address mix, claims, accounts and completeness inputs as text", () => {
  // the primary with its share and the mix; unknown is never hidden
  assert.equal(execMixCell({ primary: "adaptive", exec: { adaptive: 1, unknown: 99 }, unknown_sessions: 99, sessions: 100 }), "adaptive 1/100 \u00b7 unknown 99");
  assert.equal(execMixCell({ primary: "ai_suspected", exec: { ai_suspected: 1, interactive: 40 }, sessions: 41 }), "AI suspected 1/41 \u00b7 interactive 40");
  assert.equal(execMixCell({ primary: "scripted", exec: { scripted: 5, interactive: 9, adaptive: 0, mixed: 2, unknown: 1 }, sessions: 17 }),
    "scripted 5/17 \u00b7 interactive 9 \u00b7 unknown 1 +1");
  assert.equal(execMixCell({ primary: "unknown", exec: { unknown: 3 }, sessions: 3 }), "unknown 3/3");
  // claims are labelled, never raw ids
  const t = claimsText([{ kind: "payload_text", value: "cmd" }, { kind: "payload_text", value: "sqli" }, { kind: "ua_family", value: "headlesschrome" },
    { kind: "ua_family", value: "python-requests" }, { kind: "cisa_ua", value: "ua" }, { kind: "agent_ua", value: "artex" }]);
  assert.equal(t, "payload text: command injection, SQL injection; user agent: HeadlessChrome, python-requests; CISA user-agent indicator; agent-framework user agent: artex");
  assert.doesNotMatch(t, /payload_text|ua_family|cisa_ua/);
  // accounts: none seen is not zero accounts targeted
  assert.equal(accountsText({ accounts_targeted: 0 }), "");
  assert.equal(accountsText({ accounts_targeted: 64, accounts_capped: true }), "64+ API keys or users seen");
  assert.equal(tcInputLabel("waf"), "WAF verdicts");
  assert.equal(tcInputLabel("bot_manager"), "Bot Manager verdicts");
  // the status-inferred wording of the outcome filter
  assert.ok(IP_FILTERS.some(([k, l]) => k === "sab" && l === "2xx/3xx after a block"));
});

test("time lapse UI helpers: playback ticks, the focus trap, the chart option, the hash and the Graph address", async () => {
  const { tickMs, trapNext, tlAriaLabel, tlUnavailableText, TL_TICK_MS, TL_REDUCED_TICK_MS, ipTimelapseOption, tlCursorArea, TL_LANES,
    nodeAddress, parseHash, hashOf, ipColumns } = await jsx();
  // ticks: 700 ms at 1x; never under 1.5 s with reduced motion
  assert.equal(TL_TICK_MS, 700);
  assert.equal(tickMs(1, false), 700);
  assert.equal(tickMs(4, false), 175);
  assert.equal(tickMs(0.5, false), 1400);
  assert.equal(tickMs(4, true), TL_REDUCED_TICK_MS);
  assert.equal(tickMs(0.5, true), 1500);
  // the focus trap wraps at both ends and pulls focus back in from outside
  const L = ["a", "b", "c"];
  assert.equal(trapNext(L, "c", false), "a");
  assert.equal(trapNext(L, "a", true), "c");
  assert.equal(trapNext(L, "b", false), null);
  assert.equal(trapNext(L, "zz", false), "a");
  assert.equal(trapNext(L, "zz", true), "c");
  assert.equal(trapNext([], "a", false), null);
  // the chart: one frame series "cursor", lanes High to None, no animation, labels escaped in tooltips
  const v = M().ipTimeline({ ip: "203.0.113.150" });
  const theme = { text: "#000", text2: "#666", grid: "#eee", axis: "#ccc", surface: "#fff", s1: "#1", s3: "#3", s4: "#4", s5: "#5", base: "#b", critical: "#c", serious: "#s", warning: "#w", good: "#g", band: "rgba(0,0,0,.1)" };
  const { option, height, lanesShown } = ipTimelapseOption({ v, lanes: 4, theme });
  assert.equal(option.animation, false);
  assert.ok(height >= 254);
  assert.equal(lanesShown, Math.min(4, v.resources.lanes.length));
  assert.equal(option.series.filter((x) => x.id === "cursor").length, 1);
  assert.deepEqual(TL_LANES, ["high", "medium", "low", "none"]);
  assert.deepEqual(option.yAxis[2].data, ["None", "Low", "Medium", "High"]);
  const sess = option.series.find((x) => x.name === "Sessions");
  assert.equal(sess.data.length, v.sessions.n);
  assert.match(sess.tooltip.formatter({ value: [0, 1, 0, 0] }), /^<b>/);
  assert.deepEqual(tlCursorArea(null, 10, "highlight", theme).data, []);
  assert.equal(tlCursorArea(2, 10, "highlight", theme).data.length, 1);
  assert.equal(tlCursorArea(2, 10, "build", theme).data.length, 2, "build up veils the buckets still to come");
  assert.equal(tlCursorArea(9, 10, "build", theme).data.length, 1);
  // a lower bound says so in the legend
  // (TL-1) "flagged sessions only" only when the report kept no detail results (as tlNotes says)
  const lb = ipTimelapseOption({ v: { ...v, lower_bound: true, coverage: { ...v.coverage, sessions: "anomalies" } }, theme }).option;
  assert.ok(lb.legend.data.some((n) => n === "2xx (status-inferred) (\u2265, flagged sessions only)"));
  assert.ok(lb.legend.data.some((n) => n === "Blocked (\u2265, flagged sessions only)"));
  const lbAll = ipTimelapseOption({ v: { ...v, lower_bound: true, coverage: { ...v.coverage, sessions: "results" } }, theme }).option;
  assert.ok(lbAll.legend.data.some((n) => n === "2xx (status-inferred) (\u2265)"));
  assert.ok(!lbAll.legend.data.some((n) => /flagged sessions only/.test(String(n))));
  // (TL-2) the Sessions lane tooltip words AI labels with their qualifier, never the enum
  for (const [e, want] of [["ai_suspected", "AI tooling: suspected (not attribution)"], ["ai_confirmed", "AI tooling: confirmed (host telemetry)"], ["scripted", "Execution: Scripted"]]) {
    const vx = { ...v, sessions: { ...v.sessions, exec: v.sessions.exec.map((x, i) => (i === 0 ? e : x)) } };
    const tip = ipTimelapseOption({ v: vx, theme }).option.series.find((x) => x.name === "Sessions").tooltip.formatter({ value: [0, 1, 0, 0] });
    assert.ok(tip.includes(want), tip);
    assert.ok(!/ai_suspected|ai_confirmed|execution scripted/.test(tip), tip);
  }
  assert.match(tlAriaLabel(v), /^Time lapse of 203\.0\.113\.150: \d+ buckets of 1 minute, [\d,]+ requests, [\d,]+ blocked; the table lists every bucket\.$/);
  assert.equal(tlUnavailableText({ reason: "invalid_ip" }), "Not a valid IP address.");
  assert.equal(tlUnavailableText({ reason: "absent" }), "No sessions of this address in the window.");
  // the hash: tl is one strict address, on #ips and #graph only; anything else is dropped
  assert.equal(parseHash("#ips?tl=203.0.113.150").tl, "203.0.113.150");
  assert.equal(parseHash("#graph?tl=2001%3Adb8%3A%3A1").tl, "2001:db8::1");
  for (const bad of ["#ips?tl=999.1.1.1", "#ips?tl=1.2.3.0%2F24", "#graph?tl=ip%3A1.2.3.4", `#ips?tl=${"1".repeat(500)}`]) {
    const h = parseHash(bad);
    assert.equal(h.tl, null, bad);
    assert.equal(h.tlInvalid, true, bad);
  }
  assert.equal(parseHash("#overview?tl=203.0.113.150").tl, null);
  assert.equal(parseHash("#ips").tlInvalid, false);
  assert.equal(hashOf("ips", { tl: "203.0.113.150" }), "#ips?tl=203.0.113.150");
  assert.equal(parseHash(hashOf("graph", { tl: "2001:db8::1" })).tl, "2001:db8::1");
  assert.equal(hashOf("ips", { tl: "nope" }), "#ips");
  assert.equal(hashOf("overview", { tl: "203.0.113.150" }), "#overview");
  // Threat IPs: the time lapse column only when the run answers it
  const cols = ipColumns(null, M().ipsSummary().data, null, null, { onTimelapse: () => {} }).map((c) => c.key);
  assert.deepEqual(cols.slice(0, 3), ["risk", "ip", "tl"]);
  // Graph: a client ip: node, or a session's client; anything else has no address
  const nodes = { c: { kind: "client", label: "ip:203.0.113.150|curl/8" }, s: { kind: "session", label: "x" }, u: { kind: "client", label: "user:bob" },
    bad: { kind: "client", label: "ip:999.1.1.1" }, h: { kind: "host", label: "ip:1.2.3.4" } };
  const adj = { s: ["c", "r"], c: ["s"] };
  const g = { hasNode: (n) => n in nodes, getNodeAttributes: (n) => nodes[n], getNodeAttribute: (n, k) => nodes[n]?.[k], neighbors: (n) => adj[n] || [] };
  assert.equal(nodeAddress(g, "c"), "203.0.113.150");
  assert.equal(nodeAddress(g, "s"), "203.0.113.150");
  assert.equal(nodeAddress(g, "u"), null);
  assert.equal(nodeAddress(g, "bad"), null);
  assert.equal(nodeAddress(g, "h"), null);
  assert.equal(nodeAddress(g, "missing"), null);
});

test("the #graph hash: parseHash validates it, hashOf writes the view's state, and the view starts from it", async () => {
  const { parseHash, hashOf, setGraphPref, initialGraphState } = await jsx();
  const ok = parseHash("#graph?scope=entity&id=ip%3A203.0.113.150&v=likely_malicious&risk=4&mode=dim&k=c,s&d=1&max=8000&q=admin&tl=203.0.113.150");
  assert.equal(ok.graphInvalid, false);
  assert.equal(ok.tl, "203.0.113.150");
  assert.deepEqual(ok.graph.filter, { verdict: ["likely_malicious"], minRisk: 4 });
  assert.deepEqual(ok.graph.view, { mode: "dim", kinds: ["client", "session"], depth: 1 });
  const forged = parseHash(`#graph?scope=entity&id=ip%3A999.1.1.1&q=${"x".repeat(500)}&v=benign`);
  assert.equal(forged.graphInvalid, true);
  assert.equal(forged.graph.id, null);
  assert.equal(forged.graph.q, null);
  assert.deepEqual(forged.graph.filter, { verdict: ["benign"] });
  assert.equal(parseHash("#ips?v=evil").graphInvalid, false, "only the graph tab reads graph keys");
  const st = initialGraphState(forged.graph, null);
  assert.equal(st.scope, "anomalies", "a scope whose id was dropped falls back to flagged entities");
  assert.equal(st.max, 5000);
  setGraphPref(ok.graph);
  const h = hashOf("graph", { tl: "203.0.113.150" });
  assert.deepEqual(parseHash(h).graph, { ...ok.graph, tl: null });
  assert.equal(parseHash(h).tl, "203.0.113.150");
  setGraphPref(null);
  assert.equal(hashOf("graph", {}), "#graph");
});

test("AI-fidelity texts: engine corroborator labels, the pause median, the allow-list note, the tooling line, sentences (review)", async () => {
  const { hifiNoteText, toolingLine } = await jsx();
  const { CORR_LABEL, reactLines, sentence, AIFID_TOOLING_LINE, AIFID_TOOLING_JOINED } = await import("../src/ui/labels.js");
  const rules = JSON.parse(readFileSync(join(UI, "src", "engine", "generated", "classify_rules.json"), "utf8"));
  // the labels are the engine's classify_rules.CORROBORATOR texts: intel is a CISA-listed peer, never threat intel
  assert.deepEqual({ ...CORR_LABEL }, rules.corroborator);
  assert.equal(CORR_LABEL.intel, "CISA-listed address on the direct peer");
  assert.match(CORR_LABEL.ja4, /^CISA-listed TLS fingerprint \(JA4\)/);
  for (const v of Object.values(CORR_LABEL)) assert.doesNotMatch(v, /threat intel/i);
  // the pause median: over all reactions; the histogram bin when there were more than the 32
  // sampled, so it agrees with the 1-10 s share beside it (R-b)
  const rx = (n, lo = 2, hi = 4) => ({ think: { state: "fired", pool: "block", n, median_s: 0.68, median_lo_s: lo, median_hi_s: hi, llm_share: 0.73, cv: 0.712 } });
  assert.match(reactLines(rx(74))[0].text, /^Median pause 2\u20134 s \(74 WAF blocks or 403s;/);
  assert.match(reactLines(rx(74, 60, null))[0].text, /^Median pause over 60 s \(74 WAF blocks or 403s;/);
  assert.match(reactLines(rx(32))[0].text, /^Median pause 0\.68 s \(32 WAF blocks or 403s;/);
  // an older report without the bin keeps the sampled median
  assert.match(reactLines({ think: { state: "fired", pool: "block", n: 74, median_s: 0.68 } })[0].text, /^Median pause 0\.68 s/);
  // the High-fidelity note's allow-list sentence: only with an applied list, per mode
  const h = { available: true, n: 1, considered: 623, near: 33, min: 2, hidden: 0 };
  const head = "1 of 623 listed addresses have at least two independent strong signal families (33 have one).";
  assert.equal(hifiNoteText({ ...h, applied: false, allowlisted: "show" }), head);
  assert.equal(hifiNoteText({ ...h, applied: true, allowlisted: "show" }), head + " Allow-listed addresses are shown.");
  assert.equal(hifiNoteText({ ...h, applied: true, allowlisted: "hide" }), head + " Allow-listed addresses without a conflict are hidden.");
  assert.equal(hifiNoteText({ ...h, hidden: 2, applied: true, allowlisted: "hide" }), head + " 2 allow-listed addresses are hidden.");
  // the host-telemetry line follows the missing data
  assert.equal(toolingLine({ ceiling: "medium", missing: [{ id: "no_host_telemetry" }] }), AIFID_TOOLING_LINE);
  assert.equal(toolingLine({ ceiling: "medium", missing: [] }), AIFID_TOOLING_JOINED);
  assert.equal(toolingLine({ ceiling: "high", missing: [] }), "");
  // stand-alone texts start with a capital
  assert.equal(sentence("observed client behaviour; not proof of AI involvement"), "Observed client behaviour; not proof of AI involvement");
  assert.equal(sentence(""), "");
});

test("High fidelity and AI fidelity in the app: the preset, the columns, the exports, the card, the session lines (DESIGN.md 30)", async () => {
  const { ipColumns, hifiNoteText, whyTitle, aifHeader, hifiLine, reactLine } = await jsx();
  const { exportHifi, evaluate } = await import("../src/engine/hifi.js");
  const { aiFidelityCell, reactLines, IP_FILTERS: F } = await import("../src/ui/labels.js");
  const { IPS_FILTERS } = await import("../src/ui/model/ips.js");
  const { VIEW_QUERIES } = await import("../src/ui/model/api.js");
  const m = M();
  const r = m.r;
  // the preset is a Show filter of the view and of the model; the three queries are view queries the worker answers too
  assert.ok(F.some(([k, l]) => k === "hifi" && l === "High fidelity") && IPS_FILTERS.includes("hifi"));
  for (const q of ["ipsHifi", "ipsHifiExport", "ipAiFidelity"]) assert.ok(VIEW_QUERIES.includes(q), q);
  assert.match(readFileSync(join(UI, "src", "engine", "index.js"), "utf8"), /VIEW_METHODS = \[[^\]]*"ipsHifi", "ipsHifiExport", "ipAiFidelity"/);
  const page = m.ips({ filter: "hifi", limit: 5000 });
  assert.deepEqual(page.rows.map((x) => x.ip), ["203.0.113.150"]);
  assert.deepEqual(page.rows[0].hifi.families, ["telemetry", "web"]);
  assert.equal(page.rows[0].hifi.blocklist, "yes");
  // AND with the other filters
  assert.equal(m.ips({ filter: "hifi", q: "198.51.100.160", limit: 5000 }).total, 0);
  assert.equal(m.ips({ filter: "hifi", q: "203.0.113.150", limit: 5000 }).total, 1);
  // other filters carry no hifi block; every row of the demo has the reaction block (IPS v5)
  assert.ok(!("hifi" in m.ips({ limit: 1 }).rows[0]));
  const s = m.ipsSummary();
  assert.equal(s.react, true);
  const h = m.ipsHifi();
  const ev = evaluate(r, null, { hifi_min_families: 2, hifi_web_min_signals: 2 });
  assert.equal(h.n, 1); assert.equal(h.near, ev.near); assert.equal(h.considered, ev.considered); assert.equal(h.hidden, 0);
  assert.equal(hifiNoteText(h), `1 of ${ev.considered} listed addresses have at least two independent strong signal families (${ev.near} have one).`);   // no list applied: no allow-list sentence
  // the exports: engine bytes, run id in the file names only, a count (no address) for the toast
  for (const f of ["csv", "txt", "lookup"]) {
    const x = m.ipsHifiExport({ format: f });
    assert.equal(x.text, exportHifi(ev.rows, f, { run: "demo", window_end: r.window.end }), f);
    assert.equal(x.count, 1);
  }
  assert.equal(m.ipsHifiExport({ format: "txt" }).text, "203.0.113.150\n");
  assert.equal(m.ipsHifiExport({ format: "csv" }).name, "demo.hifi_ips.csv");
  assert.equal(m.ipsHifiExport({ format: "txt" }).name, "demo.hifi_ips.txt");
  assert.equal(m.ipsHifiExport({ format: "lookup" }).name, "webprint_hifi_ips.csv");
  assert.match(m.ipsHifiExport({ format: "lookup" }).text, /^ip,webprint_hifi,webprint_families,/);
  // zero rows (a report whose rows cannot qualify): disabled exports, header-only files
  const none = new ReportModel({ ...r, anomalies: [], ips: { ...r.ips, rows: r.ips.rows.map((x) => ({ ...x, verdict: null })) } }, { runId: "none" });
  assert.equal(none.ipsHifi().n, 0);
  assert.equal(none.ipsHifiExport({ format: "txt" }).text, "");
  assert.equal(none.ipsHifiExport({ format: "txt" }).count, 0);
  assert.equal(none.ipsHifiExport({ format: "csv" }).text.split("\r\n").length, 2);
  // the columns: AI fidelity in every filter when the report has the block, Why with the preset
  const keys = (o) => ipColumns(null, s.data, null, null, o).map((c) => c.key);
  assert.ok(!keys({}).includes("aifid") && !keys({}).includes("hifi"));
  assert.ok(keys({ aifid: true }).includes("aifid"));
  assert.deepEqual(keys({ aifid: true, why: true }).filter((k) => k === "hifi" || k === "aifid"), ["hifi", "aifid"]);
  assert.match(whyTitle(page.rows[0].hifi), /^Post-compromise telemetry: .*\nWeb attack evidence: .*\nNote: CISA hits in client-written categories \(string, ua\)/s);
  assert.match(whyTitle(page.rows[0].hifi), /IP list: on the IP list$/);
  const r160 = m.ipRow({ ip: "198.51.100.160" }).row;
  // reaction signals alone: AI assistance suspected at low, behaviour only (never "recorded")
  assert.equal(r160.classify.ai, "suspected");
  const p160 = m.ips({ q: "198.51.100.160", limit: 5 }).rows[0];
  assert.equal(p160.ai_conf, "low, behaviour only");
  assert.equal(aiFidelityCell(p160, p160.ai_conf).text, "suspected \u00b7 low, behaviour only");
  assert.match(aiFidelityCell(p160, p160.ai_conf).title, /^AI assistance suspected \(low, behaviour only\);.*not proof of AI involvement$/);
  assert.doesNotMatch(aiFidelityCell(p160, p160.ai_conf).text, /recorded|confirmed/);
  assert.equal(aiFidelityCell({ classify: { ai: "suspected", react: { sessions: 1, fired: { think: 1 } } } }, "low").text, "suspected \u00b7 low");
  assert.equal(aiFidelityCell({ classify: { ai: "unconfirmed", react: { sessions: 0, fired: {} } } }).text, "\u2013");
  assert.equal(aiFidelityCell({ classify: { ai: "unconfirmed" } }), null);
  // the sort: state, then the fired count
  const top = m.ips({ sort: { key: "aifid", dir: "desc" }, limit: 20 }).rows;
  const nf = (x) => ["think", "rephrase", "follow"].filter((k) => x.classify.react.fired[k] > 0).length;
  assert.equal(nf(top[0]), 3);
  for (let i = 1; i < top.length; i++) assert.ok(nf(top[i - 1]) >= nf(top[i]));
  // Investigate's card
  const c160 = m.ipAiFidelity({ ip: "198.51.100.160" });
  assert.equal(c160.listed, true);
  assert.equal(c160.reasons.effect, "behaviour_only");
  assert.equal(aifHeader(c160.reasons), "AI assistance suspected (low, behaviour only) \u00b7 highest reachable from web logs: medium");
  assert.match(c160.reasons.next, /^medium needs one external corroborator, one of: /);
  assert.deepEqual(c160.reasons.fired.map((x) => x.id), ["think", "rephrase", "follow"]);
  assert.ok(c160.reasons.missing.some((x) => x.id === "no_host_telemetry"));
  assert.match(hifiLine(c160.hifi), /^Does not qualify: [01] of 2 families/);
  const c150 = m.ipAiFidelity({ ip: "203.0.113.150" });
  assert.equal(hifiLine(c150.hifi), "Qualifies: telemetry, web");
  assert.ok(c150.hifi.notes.some((n) => /client-written categories \(string, ua\)/.test(n)));
  assert.equal(m.ipAiFidelity({ ip: "192.0.2.255" }).listed, false);
  // the session lines and the Overview line: counts, seconds and shares, no address
  const a = r.anomalies.find((x) => x.entity === "ip:203.0.113.150" && x.classification?.execution?.react?.family === "fired");
  const lines = reactLines(a.classification.execution.react);
  // 0.1.7 (intentional): a fourth line, S (varied payload structure), follows the three
  assert.deepEqual(lines.slice(0, 3).map((l) => [l.id, l.word]), [["think", "fired"], ["rephrase", "fired"], ["follow", "fired"]]);
  assert.deepEqual(lines.slice(3).map((l) => l.id), a.classification.execution.react.payload ? ["payload"] : []);
  assert.match(lines[0].text, /^Median pause 2\u20134 s \(74 WAF blocks or 403s; 73% in 1\u201310 s; CV 0\.712\); under 1 s: 83% of 66 reactions to successes, 27% after failures$/);
  assert.equal(lines[1].text, "Rephrased 16 of 35 blocked attempts on 5 routes (12 re-encodings, 0 replays)");
  assert.equal(lines[2].text, "Added a new parameter after 6 of 6 revisited request-shape errors (52 errors)");
  const IP = /\b\d{1,3}(?:\.\d{1,3}){3}\b/;
  for (const l of lines) assert.doesNotMatch(l.text, IP);
  assert.equal(reactLine(r.classify.counts.react), `Reaction pattern: ${r.classify.counts.react.family} of ${r.classify.counts.react.assessed} assessed sessions (pause ${r.classify.counts.react.think}, rephrase ${r.classify.counts.react.rephrase}, follow ${r.classify.counts.react.follow}); raised AI suspicion in ${r.classify.counts.react.raised}; AI suspected at low from behaviour only in ${r.classify.counts.react.behaviour_only}`);
  assert.equal(r.classify.counts.react.behaviour_only, 2);
  // the Overview link filters Anomalies to the sessions whose family fired
  const fired = m.anomalies({ filter: { react: "fired" }, limit: 5000 });
  assert.equal(fired.total, r.anomalies.filter((x) => x.classification?.execution?.react?.family === "fired").length);
  assert.ok(fired.total > 0);
});

test("execCell marks a behaviour-only AI-suspected low (review F4a)", () => {
  const lab = (c) => [{ label: "ai_suspected", confidence: c }];
  assert.equal(execCell({ primary: "ai_suspected", labels: lab("low"), react: { effect: "behaviour_only" } }), "AI suspected · low, behaviour only");
  assert.equal(execCell({ primary: "ai_suspected", labels: lab("medium"), react: { effect: "raised" } }), "AI suspected · medium");
  assert.equal(execCell({ primary: "adaptive", labels: [{ label: "adaptive", confidence: "high" }], react: { effect: "behaviour_only" } }), "adaptive · high");
});
