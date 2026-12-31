// The IP allow-list in the app (DESIGN.md 29, splunk/DESIGN.md 27): the view models over the demo
// report with tests/fixtures/allowlist/demo.csv applied (suppression, the toggle, conflicts, the
// export column only with a list), the Data drop routing, and the engine-worker methods on memory
// storage (get, preview, set with base digests, export bytes, re-apply to open runs, remove and
// clear restoring the canonical bytes, untrusted JSON refused without prototype pollution).
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync, existsSync } from "node:fs";
import { gunzipSync } from "node:zlib";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import * as AL from "../src/engine/allowlist.js";
import { canonical } from "../src/engine/pyjson.js";
import { ReportModel } from "../src/ui/model/report.js";
import { gapList } from "../src/ui/model/context.js";
import { markOf, alMode, alPasses, allowlistOf, allowlistPreviewIp, widerNet, checkItem, hasAllowlist } from "../src/ui/model/allowlist.js";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { build } from "esbuild";
import { EngineSession, engineMethods, AL_PATH } from "../src/engine/index.js";
import { MemoryFs, SubFs } from "../src/vdb/fs.js";

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = join(HERE, "..", "..", "..");
const DEMO = join(ROOT, "docs", "demo", "data");
const FIXTURE = join(ROOT, "tests", "fixtures", "allowlist", "demo.csv");
const have = existsSync(join(DEMO, "manifest.json")) && existsSync(FIXTURE);

const UI = join(HERE, "..");
// the pure helpers that live in .jsx files, bundled once (as ui.test.mjs does)
let jsxMods;
async function jsx() {
  if (jsxMods) return jsxMods;
  const dir = mkdtempSync(join(tmpdir(), "wp-al-"));
  const entry = join(dir, "entry.mjs");
  const src = (p) => JSON.stringify(join(UI, "src", p));
  writeFileSync(entry, [`export { classifyFile } from ${src("ui/views/data.jsx")};`,
    `export { entryStatus, dayPlus, codeText } from ${src("ui/components/Allowlist.jsx")};`].join("\n"));
  const out = join(dir, "out.mjs");
  await build({ entryPoints: [entry], outfile: out, bundle: true, format: "esm", platform: "node", write: true, logLevel: "silent",
    jsx: "automatic", jsxImportSource: "preact", loader: { ".css": "text", ".json": "json" },
    define: { __WP_VERSION__: '"test"' }, nodePaths: [join(UI, "node_modules")] });
  jsxMods = await import(out);
  return jsxMods;
}

const demoReport = () => {
  const man = JSON.parse(readFileSync(join(DEMO, "manifest.json"), "utf8"));
  return JSON.parse(gunzipSync(readFileSync(join(DEMO, man.report.file))).toString("utf8"));
};
const fixture = () => AL.parseText(readFileSync(FIXTURE), "csv", "demo.csv").entries;

test("classifyFile: allow-list names before the csv and json rules; IR content and reports stay what they are", async () => {
  const { classifyFile } = await jsx();
  assert.equal(classifyFile("whitelist.csv", "ip,reason\n"), "allowlist");
  assert.equal(classifyFile("Allow-List.txt", "203.0.113.7\n"), "allowlist");
  assert.equal(classifyFile("my_allowlist.json", '{"version": 1, "entries": []}'), "allowlist");
  assert.equal(classifyFile("allowlist-review.json", '{"anomalies": [], "entries": 1}'), "report");
  assert.equal(classifyFile("allowlist.json", '{"anomalies": []}'), "report");
  assert.equal(classifyFile("allowlist.csv", "#wp ir v1\n"), "ir");
  assert.equal(classifyFile("allowlist.csv.gz", ""), "ir");
  assert.equal(classifyFile("allowlist.jsonl", "{}"), "report");
  assert.equal(classifyFile("live.csv", "cat,a"), "ir");
  assert.equal(classifyFile("notes.txt", "x"), "unknown");
  assert.equal(classifyFile("config.json", "{}"), "config");
});

test("model helpers: marks, modes, the wider range, item checks, entry status", async () => {
  const { entryStatus, dayPlus, codeText } = await jsx();
  assert.match(codeText("host_bits"), /host bits/);
  assert.equal(markOf({ allowlist: { net: "a", conflict: [] } }), "suppressed");
  assert.equal(markOf({ allowlist: { net: "a", conflict: ["cisa"] } }), "conflict");
  assert.equal(markOf({ allowlist: { net: "a", conflict: [] }, anomalies: 0 }, { row: true }), "listed");
  assert.equal(markOf({ anomalies: 3 }, { row: true }), null);
  assert.equal(alMode({}, "hide"), "show");                       // no list: nothing is filtered
  assert.equal(alMode({ allowlist: {} }, undefined), "hide");
  assert.equal(alMode({ allowlist: {} }, "bogus"), "hide");
  assert.ok(alPasses("conflict", "hide") && !alPasses("suppressed", "hide") && alPasses("suppressed", "show"));
  assert.ok(alPasses("listed", "only") && !alPasses(null, "only") && !alPasses("suppressed", "conflict"));
  assert.equal(widerNet("203.0.113.7"), "203.0.113.0/24");
  assert.equal(widerNet("2001:db8:1:2::5"), "2001:db8:1:2::/64");
  assert.equal(widerNet("nope"), null);
  assert.deepEqual(checkItem("203.0.113.7/24").code, "host_bits");
  assert.equal(checkItem("10.0.0.0/15").code, "too_broad");
  assert.equal(checkItem("10.0.0.0/20").broad, true);
  assert.equal(checkItem("[::1]").code, "chars");
  assert.equal(checkItem("::ffff:1.2.3.4").code, "mapped");
  assert.equal(checkItem(" 203.0.113.7 ").net, "203.0.113.7/32");
  const w = AL.expiresEpoch("2026-12-14T23:59:56Z");
  assert.deepEqual(entryStatus({ expires: "2026-12-14" }, w), { text: "active", expired: false });
  assert.deepEqual(entryStatus({ expires: "2026-12-13" }, w), { text: "expired for the open run", expired: true });
  assert.equal(entryStatus({ expires: "2001-01-01" }, null).text, "expired (today)");
  assert.equal(entryStatus({ expires: null }, w).text, "active");
  assert.match(dayPlus(30, Date.UTC(2026, 11, 26)), /^2027-01-25$/);
});

test("ReportModel with the demo allow-list: suppressed out of verdicts and the default lists, conflicts shown, the toggle", { skip: !have && "no demo data" }, () => {
  const plain = new ReportModel(demoReport(), { runId: "r", readOnly: false });
  const base = plain.summary();
  assert.ok(!("allowlist" in base), "no list: the summary has no allowlist key");
  const plainAn = plain.anomalies({ limit: 5000 });
  assert.ok(!("allowlist" in plainAn.columns));
  assert.ok(!("allowlisted" in plain.facets()));
  const csv0 = plain.exportRun({ format: "csv" }).text;
  assert.ok(!csv0.split("\r\n")[0].includes("allowlist"));
  const before = canonical(plain.r);

  const r = demoReport();
  AL.apply(r, fixture());
  const m = new ReportModel(r, { runId: "r", readOnly: false });
  const s = m.summary();
  assert.ok(s.allowlist && s.allowlist.digest === AL.digest(fixture()));
  assert.ok(s.allowlist.suppressed.anomalies > 0);
  assert.equal(s.verdicts.likely_malicious, base.verdicts.likely_malicious - r.anomalies.filter((a) => markOf(a) === "suppressed" && a.analysis?.verdict === "likely_malicious").length);
  assert.equal(s.anomalies, base.anomalies, "the anomaly count is the run's");
  // the conflict: the ARTEX address (CISA hits) stays visible
  assert.ok(s.allowlist.conflicts.some((c) => c.ip === "203.0.113.150" && c.why.includes("cisa")));
  const hide = m.anomalies({ limit: 5000 });
  const show = m.anomalies({ limit: 5000, filter: { allowlisted: "show" } });
  assert.equal(show.total, plainAn.total);
  assert.equal(hide.total, plainAn.total - s.allowlist.suppressed.anomalies);
  assert.ok(!hide.columns.allowlist.includes("suppressed"));
  assert.ok(hide.columns.entity.some((e) => e.startsWith("ip:203.0.113.150")), "a conflict is never hidden");
  const al = show.columns.allowlist;
  const firstSup = al.indexOf("suppressed");
  assert.ok(firstSup > 0 && al.slice(firstSup).every((x) => x === "suppressed"), "shown again, suppressed sort last");
  assert.equal(m.anomalies({ filter: { allowlisted: "conflict" }, limit: 5000 }).columns.allowlist.every((x) => x === "conflict"), true);
  assert.ok(m.facets().allowlisted.some(([k]) => k === "suppressed"));
  // the filter counts follow the table: hidden suppressed anomalies are not counted (shown again with the toggle)
  const vsum = (f) => f.verdicts.reduce((a, [, n]) => a + n, 0);
  assert.equal(vsum(m.facets()), hide.total);
  assert.equal(vsum(m.facets({ allowlisted: "show" })), show.total);
  assert.deepEqual(m.facets({ allowlisted: "show" }).allowlisted, m.facets().allowlisted, "the allowlisted facet counts every mark");
  for (const [v, n] of m.facets().verdicts) assert.equal(m.anomalies({ filter: { verdict: v }, limit: 5000 }).total, n, `verdict ${v}`);
  // Graph: the anomalies and all scopes leave suppressed anomalies out unless shown; drill-ins draw everything
  const sup = r.anomalies.filter((a) => markOf(a) === "suppressed");
  const supSids = new Set(sup.map((a) => a.session_id));
  const gh = m.graph({ scope: "anomalies" });
  const gs = m.graph({ scope: "anomalies", allowlisted: "show" });
  assert.equal(gh.allowlist.hidden, sup.length);
  assert.equal(gs.allowlist.hidden, 0);
  assert.ok(!gh.nodes.sid.some((x) => x && supSids.has(x)), "no suppressed session drawn by default");
  assert.ok(gs.nodes.sid.some((x) => x && supSids.has(x)), "shown again with the toggle");
  assert.deepEqual(plain.graph({ scope: "anomalies" }).nodes, gs.nodes, "shown: the same graph as without a list");
  assert.ok(!("allowlist" in plain.graph({ scope: "anomalies" })), "no list: no allowlist key");
  assert.equal(m.graph({ scope: "all" }).allowlist.hidden, sup.length);
  const scope = m.graph({ scope: "entity", entity: m.rows.find((x) => supSids.has(x.sid)).entity });
  assert.ok(!("allowlist" in scope) && scope.nodes.sid.some((x) => x && supSids.has(x)), "an entity drill-in draws everything");
  assert.ok(m.graphFacets({ scope: "anomalies" }).scope_total < m.graphFacets({ scope: "anomalies", allowlisted: "show" }).scope_total);
  const head = m.exportRun({ format: "csv" }).text.split("\r\n")[0];
  assert.ok(head.endsWith(",allowlist"));
  assert.equal(m.exportRun({ format: "csv" }).text.split("\r\n").length, csv0.split("\r\n").length, "the export keeps every anomaly");
  // Threat IPs: the scanner row is hidden by default, shown last with the toggle
  const ips = m.ips({ limit: 5000 });
  const ipsAll = m.ips({ limit: 5000, allowlisted: "show" });
  assert.ok(!ips.rows.some((x) => x.ip === "198.51.100.23"));
  assert.equal(ipsAll.rows.at(-1).allowlist ? markOf(ipsAll.rows.at(-1), { row: true }) : null, "suppressed");
  assert.ok(ips.rows.some((x) => x.ip === "203.0.113.150" && markOf(x, { row: true }) === "conflict"));
  const sum = m.ipsSummary();
  assert.ok(sum.allowlist && sum.totals.allowlisted >= 1);
  assert.ok(!("allowlist" in plain.ipsSummary()));
  // Investigate's banner and the dialog's preview
  const of = m.allowlistOf({ ip: "198.51.100.23" });
  assert.equal(of.listed, true);
  assert.equal(of.reason, "Synthetic scanner CHG-1234");
  assert.equal(of.suppressed, true);
  assert.deepEqual(m.allowlistOf({ ip: "203.0.113.150" }).conflict.includes("cisa"), true);
  assert.equal(m.allowlistOf({ ip: "198.51.100.160" }).listed, false, "an expired entry marks nothing");
  const pv = plain.allowlistPreviewIp({ net: "203.0.113.150/32" });
  assert.ok(pv.conflict.includes("cisa") && pv.hides === 0);
  const pv2 = plain.allowlistPreviewIp({ net: "198.51.100.23/32" });
  assert.ok(pv2.anomalies > 0 && pv2.hides === pv2.anomalies && pv2.conflict.length === 0);
  // graph: the client attribute bits
  const g = m.graph({ scope: "entity", entity: "ip:198.51.100.23" });
  const ci = g.nodes.kind.indexOf("client");
  assert.ok(g.attrs.ipf[ci] & 128);
  // undo: an empty list gives the canonical bytes of the report never allow-listed
  AL.apply(r, []);
  m.alReindex();
  assert.equal(canonical(r), before);
  assert.ok(!hasAllowlist(r));
  assert.deepEqual(m.summary(), { ...base });
});

test("gapList leaves suppressed addresses out only with a list", () => {
  const row = (ip, extra = {}) => ({ ip, max_risk: 9, requests: 5, anomalies: 2, verdict: "likely_malicious", ctx: { gap: true }, ...extra });
  const r = { context: { sources: { notables: { status: "ok", mode: "macro" } } }, ips: { rows: [row("192.0.2.1"), row("192.0.2.2", { allowlist: { net: "192.0.2.2/32", conflict: [] } })] } };
  const a = gapList(r);
  if (!a.available) return;           // the context shape of this build: covered by context_ui
  assert.equal(a.rows.length, 2, "no report.allowlist: unchanged");
  r.allowlist = { version: 1 };
  assert.deepEqual(gapList(r).rows.map((x) => x.ip), ["192.0.2.1"]);
});

/** An engine host on memory storage with one engine run of the demo report */
function hostWith(report, { readOnly = false } = {}) {
  const fs = new MemoryFs();
  const host = { fs, udir: "u1", ufs: new SubFs(fs, "u1"), args: {} };
  const s = new EngineSession();
  host.wpEngine = s;
  const m = new ReportModel(report, { runId: "run-1", label: "demo", source: "engine", readOnly });
  s.runs.set("run-1", m);
  s.current = "run-1";
  return { host, s, m, M: engineMethods() };
}

test("engine methods: get, preview, set (add, merge, replace, remove, clear), export bytes, re-apply to open runs", { skip: !have && "no demo data" }, async () => {
  const { host, s, m, M } = hostWith(demoReport());
  const before = canonical(m.r);
  const g0 = await M.allowlistGet({}, host);
  assert.deepEqual(g0.entries, []);
  assert.equal(g0.digest, null);
  assert.equal(g0.storage, "memory");
  // preview of a CSV with errors: nothing saved, errors per line
  const bad = "ip,reason,expires\n203.0.113.7/24,x,\n10.0.0.0/8,y,\n198.51.100.1,z,2027-02-30\n";
  const pb = await M.allowlistPreview({ text: bad, name: "whitelist.csv", mode: "merge" }, host);
  assert.deepEqual(pb.errors.map((e) => [e.line, e.code]), [[2, "host_bits"], [3, "too_broad"], [4, "expires"]]);
  assert.equal(pb.diff, null);
  assert.equal(await host.ufs.read(AL_PATH), null);
  const rs = await M.allowlistSet({ text: bad, name: "whitelist.csv", base: null }, host);
  assert.equal(rs.saved, false);
  // import the fixture (Merge): every run is re-applied
  const csv = readFileSync(FIXTURE);
  const pv = await M.allowlistPreview({ data: new Uint8Array(csv), name: "demo.csv", mode: "merge" }, host);
  assert.equal(pv.errors.length, 0);
  assert.equal(pv.diff.added.length, 5);
  assert.equal(pv.runs, 1);
  assert.ok(pv.warnings.some((w) => w.code === "expired_now" && w.item === "198.51.100.160"), "expired at the open run's window end");
  const set = await M.allowlistSet({ data: new Uint8Array(csv), name: "demo.csv", base: null }, host);
  assert.equal(set.saved, true);
  assert.equal(set.applied, 1);
  assert.equal(set.digest, AL.digest(fixture()));
  assert.equal(m.r.allowlist.digest, set.digest);
  assert.ok(m.summary().allowlist.suppressed.anomalies > 0, "the model was re-indexed");
  // stored as the JSON export, in the engine storage file
  const stored = new TextDecoder().decode(await host.ufs.read(AL_PATH));
  assert.equal(stored, AL.exportText(fixture(), "json"));
  // a stale base (another tab changed it): nothing saved, the current digest comes back
  const stale = await M.allowlistSet({ add: [{ ip: "192.0.2.77", reason: "x" }], base: null }, host);
  assert.deepEqual(stale, { saved: false, conflict: true, digest: set.digest });
  // add (the Threat IPs dialog), validated like a file
  const add = await M.allowlistSet({ add: [{ ip: "192.0.2.77", reason: "  lab box ", expires: "2027-01-31", added: "2026-12-26" }], base: set.digest }, host);
  assert.equal(add.saved, true);
  assert.deepEqual(add.diff.added, [{ net: "192.0.2.77/32", reason: "lab box", expires: "2027-01-31", added: "2026-12-26" }]);
  const addBad = await M.allowlistSet({ add: [{ ip: "192.0.3.0/23", reason: "x" }], base: add.digest }, host);
  assert.equal(addBad.saved, false);
  assert.equal(addBad.errors[0].code, "host_bits");
  // export: the canonical bytes of each format, formula-escaped CSV
  const ed = await M.allowlistSet({ add: [{ ip: "192.0.2.77", reason: '=HYPERLINK("x")' }], base: add.digest }, host);
  assert.equal(ed.diff.changed.length, 1);
  assert.equal(ed.entries.find((e) => e.net === "192.0.2.77/32").added, "2026-12-26", "an edit keeps the added date");
  for (const fmt of ["csv", "txt", "json"]) {
    const x = await M.allowlistExport({ format: fmt }, host);
    assert.equal(x.text, AL.exportText(ed.entries, fmt));
    assert.equal(x.name, `webprint-allowlist.${fmt}`);
    // round trip: the export imports back to the same list
    assert.deepEqual(AL.parseText(x.text, fmt).entries.map((e) => [e.net, e.reason, e.expires]), ed.entries.map((e) => [e.net, e.reason, e.expires]));
  }
  assert.ok((await M.allowlistExport({ format: "csv" }, host)).text.includes(`"'=HYPERLINK(""x"")"`));
  // replace: the diff lists the removed entries
  const rp = await M.allowlistPreview({ text: "203.0.113.150 # ARTEX\n", mode: "replace" }, host);
  assert.equal(rp.diff.removed.length, ed.entries.length - 1);
  assert.equal(rp.result_count, 1);
  // remove one, then clear: the run's canonical bytes are the ones never allow-listed
  const rm = await M.allowlistSet({ remove: ["198.51.100.23/32"], base: ed.digest }, host);
  assert.equal(rm.entries.length, ed.entries.length - 1);
  assert.ok(!m.ips({ limit: 5000, allowlisted: "show" }).rows.find((x) => x.ip === "198.51.100.23").allowlist);
  const cl = await M.allowlistSet({ clear: true, base: rm.digest }, host);
  assert.equal(cl.saved, true);
  assert.equal(await host.ufs.read(AL_PATH), null);
  assert.equal(canonical(m.r), before);
  assert.equal(s.alDigest, null);
});

test("engine methods: read-only runs are never rewritten; detect's demo path applies after the parity check", { skip: !have && "no demo data" }, async () => {
  const { host, m, M } = hostWith(demoReport(), { readOnly: true });
  const before = canonical(m.r);
  const set = await M.allowlistSet({ text: "198.51.100.23 # scanner\n", base: null }, host);
  assert.equal(set.saved, true);
  assert.equal(set.applied, 0);
  assert.equal(canonical(m.r), before);
  // allowlistApply on an engine run applies the stored list
  const e = hostWith(demoReport());
  await e.host.ufs.write(AL_PATH, new TextEncoder().encode(AL.exportText(fixture(), "json")));
  const r = await e.M.allowlistApply({ runId: "run-1" }, e.host);
  assert.equal(r.applied, true);
  assert.equal(e.m.r.allowlist.digest, AL.digest(fixture()));
  assert.equal((await e.M.allowlistApply({ runId: "run-1" }, e.host)).applied, false, "already current");
});

test("engine methods: untrusted imports (prototype pollution, size, encoding) are refused", async () => {
  const { host, M } = hostWith({ anomalies: [], window: null });
  const p1 = await M.allowlistPreview({ text: '{"__proto__": {"polluted": 1}, "version": 1, "entries": []}', format: "json" }, host);
  assert.equal(p1.errors[0].code, "forbidden_key");
  const p2 = await M.allowlistPreview({ text: '{"version": 1, "entries": [{"ip": "203.0.113.7", "constructor": "x"}]}', format: "json" }, host);
  assert.equal(p2.errors[0].code, "forbidden_key");
  assert.equal({}.polluted, undefined);
  assert.equal(Object.prototype.x, undefined);
  const big = new Uint8Array(AL.MAX_BYTES + 10).fill(0x41);
  assert.equal((await M.allowlistPreview({ data: big }, host)).errors[0].code, "too_large");
  assert.equal((await M.allowlistPreview({ data: new Uint8Array([0xff, 0xfe, 0x41]) }, host)).errors[0].code, "encoding");
  assert.equal((await M.allowlistPreview({ text: '{"allow_cidrs": []}', format: "json" }, host)).errors[0].code, "version");
  await assert.rejects(M.allowlistPreview({ data: 42 }, host), /bytes or text/);
  const s = await M.allowlistSet({ text: '{"__proto__": {"polluted": 1}, "version": 1, "entries": []}', format: "json", base: null }, host);
  assert.equal(s.saved, false);
  assert.equal(await host.ufs.read(AL_PATH), null);
});

test("High fidelity with the demo allow-list: a conflict stays listed, never on the IP list; the toggle shows suppressed rows", { skip: !have && "no demo data" }, () => {
  const r = demoReport();
  AL.apply(r, fixture());
  const m = new ReportModel(r, { runId: "r", readOnly: false });
  const h = m.ipsHifi();
  assert.equal(h.n, 1);
  assert.equal(h.rows[0].ip, "203.0.113.150");
  assert.ok(h.rows[0].allowlist && h.rows[0].allowlist.conflict.length > 0, "the conflict is shown with its mark");
  assert.equal(h.rows[0].blocklist, "allowlisted");
  assert.equal(m.ipsHifiExport({ format: "txt" }).text, "", "an allow-listed address never reaches the block list");
  assert.equal(m.ipsHifiExport({ format: "txt" }).count, 0);
  assert.match(m.ipsHifiExport({ format: "csv" }).text, /,allowlisted\r\n$/);
  assert.deepEqual(m.ips({ filter: "hifi", limit: 5000 }).rows.map((x) => x.ip), ["203.0.113.150"]);
  // the shown mode: suppressed qualifying rows (none in the demo) would be counted as hidden in hide
  const show = m.ipsHifi({ allowlisted: "show" });
  assert.equal(show.n, h.n + h.hidden);
  // the selection follows a re-apply (memo keyed on the report's allowlist block)
  const r2 = demoReport();
  const m2 = new ReportModel(r2, { runId: "r2", readOnly: false });
  assert.equal(m2.ipsHifi().rows[0].blocklist, "yes");
  AL.apply(r2, fixture());
  assert.equal(m2.ipsHifi().rows[0].blocklist, "allowlisted");
});
