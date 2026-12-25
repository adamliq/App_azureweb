// S6 (splunk/PERFORMANCE.md "Memory guard"): the view caps draw at most so many points, nodes and
// table pages ("n of N shown": every anomaly, then a stable sample by the session id's fnv-1a),
// the report import size check, and the "Analyse without detail" estimate. View caps never change
// a report, an export or a count.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, existsSync, writeFileSync, mkdtempSync } from "node:fs";
import { gunzipSync, gzipSync } from "node:zlib";
import { join, dirname } from "node:path";
import { tmpdir } from "node:os";
import { fileURLToPath, pathToFileURL } from "node:url";
import { build } from "esbuild";
import { ReportModel, VIEW_CAPS, capIndices, fnv32 } from "../src/ui/model/report.js";
import { importTextSize, importRefusal, IMPORT_MAX_TEXT } from "../src/ui/download.js";
import { EngineSession } from "../src/engine/index.js";

const HERE = dirname(fileURLToPath(import.meta.url));
const UI = join(HERE, "..");
const DEMO = join(UI, "..", "..", "docs", "demo", "data");
const pyReport = () => JSON.parse(gunzipSync(readFileSync(join(DEMO, "report.py.json.gz"))).toString("utf8"));

test("capIndices: everything kept first, then the smallest fnv-1a of the rest, in their order", () => {
  const items = Array.from({ length: 100 }, (_, i) => ({ sid: `s${i}`, a: i % 10 === 0 }));
  assert.equal(capIndices(items, 100, (x) => x.a, (x) => x.sid), null, "within the cap: nothing to do");
  const pick = capIndices(items, 30, (x) => x.a, (x) => x.sid);
  assert.equal(pick.length, 30);
  assert.deepEqual(pick, [...pick].sort((a, b) => a - b), "in their order");
  for (let i = 0; i < 100; i += 10) assert.ok(pick.includes(i), `kept ${i}`);
  const rest = items.map((x, i) => i).filter((i) => !items[i].a).sort((a, b) => fnv32(`s${a}`) - fnv32(`s${b}`) || a - b).slice(0, 20);
  assert.deepEqual(pick.filter((i) => !items[i].a), rest.sort((a, b) => a - b));
  assert.deepEqual(capIndices(items, 30, (x) => x.a, (x) => x.sid), pick, "the same each time");
  assert.equal(capIndices(items, 5, (x) => x.a, (x) => x.sid).length, 5, "more kept than the cap: the first ones");
});

test("view caps on the demo report: map points, timeline points and graph nodes; the report is untouched", { skip: !existsSync(join(DEMO, "report.py.json.gz")) }, () => {
  const rep = pyReport();
  const before = JSON.stringify(rep);
  const m = new ReportModel(rep, { runId: "r" });
  const all = m.vectors({ maxPoints: 1e9 });
  const cap = 300;
  const v = m.vectors({ maxPoints: cap });
  assert.equal(v.total, all.total);
  assert.equal(v.n, Math.min(cap, all.total));
  assert.equal(v.sid.length, v.n);
  const anomalous = new Set(rep.anomalies.map((a) => a.session_id));
  const anomInAll = all.sid.filter((s) => anomalous.has(s)).length;
  assert.equal(v.sid.filter((s) => anomalous.has(s)).length, Math.min(cap, anomInAll), "every anomaly first");
  assert.equal(m.vectors().n, Math.min(VIEW_CAPS.mapPoints, all.total), "the default cap");
  const full = m.overview({ timelinePoints: 1e9 }).timeline;
  const tl = m.overview({ timelinePoints: 200 }).timeline;
  assert.equal(tl.total, full.total);
  assert.equal(tl.shown, Math.min(200, full.total));
  assert.equal(tl.sid.length, tl.shown);
  assert.equal(tl.cls.filter((c) => c !== "normal").length, Math.min(200, full.cls.filter((c) => c !== "normal").length));
  assert.equal(full.shown, full.total);
  const g = m.graph({ scope: "anomalies", maxNodes: 1e9 });
  assert.ok(g.nodes.id.length <= VIEW_CAPS.graphNodes);
  const g2 = m.graph({ scope: "anomalies", maxNodes: 50 });     // clamped to the 100-node floor
  assert.ok(g2.nodes.id.length <= 100 && g2.maxNodes === 100 && g2.dropped > 0 && g2.sessions + g2.dropped > g2.sessions);
  assert.equal(JSON.stringify(rep), before, "the report is unchanged");
});

test("VirtualTable trimPages: least recently used pages beyond the limit, never visible or loading ones", async () => {
  const dir = mkdtempSync(join(tmpdir(), "wp-caps-"));
  const entry = join(dir, "e.mjs");
  writeFileSync(entry, `export { trimPages, MAX_PAGES } from ${JSON.stringify(join(UI, "src", "ui", "components", "VirtualTable.jsx"))};`);
  const out = join(dir, "b.mjs");
  await build({ entryPoints: [entry], outfile: out, bundle: true, format: "esm", platform: "node", write: true, logLevel: "silent",
    jsx: "automatic", jsxImportSource: "preact", nodePaths: [join(UI, "node_modules")] });
  const { trimPages, MAX_PAGES } = await import(pathToFileURL(out).href);
  assert.equal(MAX_PAGES, VIEW_CAPS.tablePages);
  const c = new Map();
  for (let p = 0; p < 10; p++) c.set(p, [p]);
  c.set(10, "loading");
  assert.equal(trimPages(c, new Set([0, 1]), 4), 7);
  assert.deepEqual([...c.keys()], [0, 1, 9, 10]);
  assert.equal(trimPages(c, new Set(), 100), 0);
});

test("report import: the gzip trailer gives the text size; over 400 MB or 5x the budget is refused", async () => {
  const text = JSON.stringify({ anomalies: [], pad: "x".repeat(100_000) });
  const gz = gzipSync(Buffer.from(text));
  assert.deepEqual(await importTextSize(new Blob([gz])), { gz: true, textBytes: Buffer.byteLength(text) });
  assert.deepEqual(await importTextSize(new Blob([text])), { gz: false, textBytes: Buffer.byteLength(text) });
  // a trailer smaller than the file has wrapped: 4 GB or more
  const wrapped = Buffer.from(gz);
  wrapped.writeUInt32LE(10, wrapped.length - 4);
  assert.equal((await importTextSize(new Blob([wrapped]))).textBytes, 2 ** 32);
  assert.equal(importRefusal(100 * 2 ** 20, 2 * 2 ** 30), null);
  assert.match(importRefusal(IMPORT_MAX_TEXT + 1, 64 * 2 ** 30, "big.json.gz"), /^big\.json\.gz holds 400 MB of JSON, more than the 400 MB a browser tab can open/);
  assert.match(importRefusal(2 ** 32, 64 * 2 ** 30), /4 GB or more/);
  assert.match(importRefusal(300 * 2 ** 20, 1 * 2 ** 30, "r.json"), /needs about 1,500 MB of memory to open, more than the 1,024 MB/);
});

test("memEstimate: the detail-off estimate (never for a run without a baseline)", () => {
  const s = new EngineSession();
  s.memEnv = { budgetGB: 1 };
  const plan = { purpose: "live", estRows: 600_000, fetchEstRows: 700_000, limitRows: 750_000, overLimit: false };
  const on = s.memEstimate({ plan });
  assert.ok(on.detailOff && on.detailOff.est < on.est, JSON.stringify(on.detailOff));
  assert.ok(["ok", "warn", "block"].includes(on.detailOff.verdict));
  assert.equal(s.memEstimate({ plan, baseline: false }).detailOff, null);
  assert.equal(s.memEstimate({ plan, detail: false }).detailOff, null);
});

test("O9: a File/Blob is streamed as the bytes are; O12: an endless row fails; O13: a small search is capped", async () => {
  const { fileTextPieces, fileText, fileInfo } = await import("../src/engine/index.js");
  const name = join(DEMO, "live_extras.wpir.csv.gz");
  if (existsSync(name)) {
    const gz = readFileSync(name);
    const want = await fileText(gz);
    let got = "";
    for await (const p of fileTextPieces(new Blob([gz]))) got += p;
    assert.equal(got, want);
    assert.equal(await fileText(new Blob([gz])), want);
    assert.deepEqual(await fileInfo(new Blob([gz])), { gz: true, size: gz.length });
    assert.deepEqual(await fileInfo(new Uint8Array(gunzipSync(gz))), { gz: false, size: gunzipSync(gz).length });
  }
  const { RowSplitter, RowTooLong } = await import("../src/ingest/splitter.js");
  const sp = new RowSplitter({ maxRowBytes: 1000, tag: "web-00000" });
  const enc = new TextEncoder();
  sp.push(enc.encode("cat,f00\nafd,1\n"));
  assert.throws(() => { for (let i = 0; i < 20; i++) sp.push(enc.encode('afd,"' + "x".repeat(100))); }, (e) => e instanceof RowTooLong && e.offset === 14 && /web-00000/.test(e.message));
  const { IrReader } = await import("../src/engine/ir.js");
  const r = new IrReader(() => {}, { maxRowChars: 1000 });
  r.push("cat,f00\nafd,1\n");
  assert.throws(() => { for (let i = 0; i < 20; i++) r.push('afd,"' + "x".repeat(100)); }, (e) => e.name === "RowTooLong");
  const { readAll } = await import("../src/ingest/gunzip.js");
  const big = new Blob([new Uint8Array(3000)]).stream();
  await assert.rejects(readAll(big, { max: 1000 }), /more than/);
  assert.equal((await readAll(new Blob([new Uint8Array(3000)]).stream())).length, 3000);
});
