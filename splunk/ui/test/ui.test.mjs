// Builder D: the UI's pure parts in Node (view model, formatters, labels, render maths, and the
// pure helpers inside the .jsx views, bundled with esbuild for the test).
import test from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { readFileSync, writeFileSync, mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { gunzipSync } from "node:zlib";
import { build } from "esbuild";

import { ReportModel, csvCell, parseReportText, netOf, SORT_KEYS } from "../src/ui/model/report.js";
import { Api, NotAvailable } from "../src/ui/model/api.js";
import { fmtNum, fmtScore, fmtPct, fmtTime, fmtDay, fmtBytes, fmtDur, fmtMs, rungLabel, storageLabel, DASH } from "../src/ui/format.js";
import { SIGNAL_LABEL, STAGE_LABEL, TABLES, patternInfo, sigLabel, humanize } from "../src/ui/labels.js";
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
    `export { bannerNotes } from ${src("ui/components/CapabilityBanner.jsx")};`,
    `export { rowsFromColumns, pagesFor } from ${src("ui/components/VirtualTable.jsx")};`,
    `export { fitView } from ${src("ui/components/ScatterMap.jsx")};`,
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
  assert.equal(TABLES.library.length, 28);
  for (const p of TABLES.library) assert.equal(patternInfo(p.id).name, p.name);
  assert.equal(patternInfo("no_such").family, "custom");
  assert.equal(sigLabel("made_up_kind"), humanize("made_up_kind"));
});

test("ReportModel summary matches the demo report", () => {
  const s = M().summary();
  assert.equal(s.sessions, 1266);
  assert.equal(s.anomalies, 462);
  assert.deepEqual(s.counts, { OUTLIER: 111, CLUSTER: 394, PATTERN: 11, CAMPAIGN: 229 });
  assert.equal(s.verdicts.likely_malicious + s.verdicts.suspicious + s.verdicts.benign, 462);
  assert.equal(s.campaigns.total, 18);
  assert.equal(s.readOnly, true);
  assert.equal(s.source, "python");
});

test("anomalies: deterministic order, paging and filters", () => {
  const m = M();
  const all = m.anomalies({ limit: 5000 });
  assert.equal(all.total, 462);
  const again = m.anomalies({ limit: 5000 });
  assert.deepEqual(again.columns.session_id, all.columns.session_id);
  const risk = all.columns.risk;
  for (let i = 1; i < risk.length; i++) assert.ok((risk[i - 1] ?? -1) >= (risk[i] ?? -1), "risk descending");
  // pages concatenate to the whole list
  const p1 = m.anomalies({ offset: 0, limit: 100 }), p2 = m.anomalies({ offset: 100, limit: 100 });
  assert.deepEqual([...p1.columns.session_id, ...p2.columns.session_id], all.columns.session_id.slice(0, 200));
  assert.equal(m.anomalies({ limit: 1e9 }).columns.session_id.length, 462, "limit is capped, not refused");
  // every sort key gives a total order (no ties left to chance)
  for (const key of SORT_KEYS) {
    const a = m.anomalies({ sort: { key, dir: "asc" }, limit: 5000 }).columns.session_id;
    assert.equal(new Set(a).size, a.length, key);
    assert.deepEqual(m.anomalies({ sort: { key, dir: "asc" }, limit: 5000 }).columns.session_id, a, key);
  }
  const outl = m.anomalies({ filter: { type: "OUTLIER" }, limit: 5000 });
  assert.equal(outl.total, 111);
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
  assert.equal(c.campaigns.length, 18);
  assert.equal(c.timeline.lanes.length, 18);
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
  assert.ok(small.nodes.id.length <= 50 + 64, "maxNodes bounds sessions");
  assert.ok(small.dropped > 0);
});

test("vectors are a well-formed CSR matrix", () => {
  const v = M().vectors();
  assert.equal(v.n, 1266);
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
  assert.equal(csv.text.split("\r\n").length - 2, 462);
  const json = M().exportRun({ format: "json" });
  assert.equal(parseReportText(json.text).anomalies.length, 462);
  const jsonl = M().exportRun({ format: "jsonl" });
  assert.equal(parseReportText(jsonl.text).results.length, 1266);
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
  assert.equal(s.anomalies, 462);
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
  assert.equal(b.counts, "801 requests, 1 session");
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
