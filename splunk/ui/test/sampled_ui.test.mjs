// 0.1.8 stage D (design 7, 8, R27): the page's words of a sampled baseline and of the Splunk
// fetch. The pill and popover texts, the plan text (exact, raised, typed, refused), the quota
// line, the refusal card's actions, the Row budget clamp, the Settings minimum (localStorage:
// a number only), the export names (every download( site goes through exportName), the job
// panel's fetch line and Details line (numbers and fixed words only, never an address), the
// done line of a sampled build, and the non-dismissible banner note.
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync, readdirSync, statSync, mkdtempSync, writeFileSync } from "node:fs";
import { join, dirname, relative } from "node:path";
import { tmpdir } from "node:os";
import { fileURLToPath } from "node:url";
import { build } from "esbuild";
import { badgeText, popoverText, tileCount, bpExact, strataText, planText, quotaLine, refusalActions, refusalOf, clampBudget, budgetHint, buildSummaryExtra, baselineSampling } from "../src/ui/model/sampled.js";
import { exportName } from "../src/ui/download.js";
import { fetchLine, fetchDetail, summaryText, WAIT_LABEL } from "../src/ui/jobs.js";
import { planSub } from "../src/ingest/collect.js";
import { makePlan } from "../src/ingest/plan.js";
import { sampledLine } from "../src/engine/sampling.js";

const HERE = dirname(fileURLToPath(import.meta.url));
const UI = join(HERE, "..");
const IPV4 = /\b(?:\d{1,3}\.){3}\d{1,3}\b/;
const IPV6 = /\b[0-9a-f]{0,4}(?::[0-9a-f]{0,4}){2,7}\b/i;

// a sampled block as the planner makes it: 15 tiles of 15 min, 8 of them adjacent (merged)
const T0 = Date.UTC(2026, 11, 7) / 1000;
const blocks = [[T0, T0 + 900 * 8], ...Array.from({ length: 7 }, (_, i) => [T0 + 86400 * (i % 6 + 1) - 3600 * i, T0 + 86400 * (i % 6 + 1) - 3600 * i + 900])].sort((a, b) => a[0] - b[0]);
const S = { v: 1, method: "tiles", tile_s: 900, blocks, est_rows: 1046000, total_rows: 50120000, fraction_bp: 208, min_bp: 200, strata: [14, 14], budget_rows: 1110000 };

function memStorage() {
  const m = new Map();
  return { getItem: (k) => (m.has(k) ? m.get(k) : null), setItem: (k, v) => m.set(k, String(v)), removeItem: (k) => m.delete(k), clear: () => m.clear(), _m: m };
}

test("pill, popover and strata texts: numbers and fixed words; 'time-block sample', never a bare 'stratified sample'", () => {
  assert.equal(badgeText(S), "Sampled 2.0 %");
  assert.equal(tileCount(S), 15);
  assert.equal(bpExact(208), "2.08 %");
  assert.equal(bpExact(1000), "10.00 %");
  assert.equal(strataText([14, 14]), "all 14 weekday/half-day periods");
  assert.equal(strataText([11, 12]), "11 of the 12 weekday/half-day periods in the window");
  const pop = popoverText(S).join(" ");
  assert.match(pop, /^This baseline was learned from a time-block sample: 15 time blocks of 15 min \(2\.08 % of the window's events, all 14 weekday\/half-day periods\)\./);
  assert.match(pop, /Sessions longer than a block were cut at its edges\. Scores compare live sessions with this sample\./);
  assert.match(pop, /1 to 3 %/, "the quality caveat");
  assert.doesNotMatch(pop, /(?<!time-block )stratified sample/i);
  assert.doesNotMatch(pop, IPV4);
  // the badge follows the run's report.sampling.baseline, or a bare block (the state's)
  assert.equal(baselineSampling({ baseline: S, live: { blocks: [[1, 2]] } }), S);
  assert.equal(baselineSampling(S), S);
  assert.equal(baselineSampling({ live: { blocks: [[1, 2]], budget_rows: 5 } }), null);
  assert.equal(baselineSampling(null), null);
  // the banner line is the prompt's line (Python-equal, vectors.json "sampling")
  assert.equal(sampledLine(S), "Baseline: sampled 2.0 % (time blocks of 15 min, 14 of 14 periods); scores compare with this sample.");
});

test("plan text: exact, raised to reach the minimum, typed, refused; the quota line", () => {
  const exact = { totalRows: 480000, rowsPerEvent: 1, budget: { rows: 1000000, source: "default", max: 1500000 }, sampling: null, refused: null };
  assert.equal(planText(exact), "The window holds about 480,000 records. The Row budget of 1,000,000 (at most 1,500,000) holds it: the whole window is used (exact).");
  const raised = { totalRows: 50120000, rowsPerEvent: 10, minBp: 200, budget: { rows: 1110000, source: "raised", max: 1500000 }, sampling: S, refused: null };
  assert.equal(planText(raised, { searches: 4 }),
    "The window holds about 50,120,000 records (10 per event; 4 searches). A Row budget of 1,110,000 (raised to reach the 2 % minimum; at most 1,500,000) gives 15 blocks of 15 min, about 1,046,000 records: sampled 2.0 %, 14 of 14 weekday/half-day periods (a time-block sample).");
  const typed = { ...raised, budget: { rows: 1200000, source: "user", max: 1500000 } };
  assert.match(planText(typed), /A Row budget of 1,200,000 \(typed; at most 1,500,000\) gives/);
  const refused = { totalRows: 64000000, rowsPerEvent: 10, refused: { code: "sample_below_min", text: "This window holds about 64,000,000 records (10 per event). ..." } };
  assert.equal(planText(refused), "The window holds about 64,000,000 records (10 per event). This window holds about 64,000,000 records (10 per event). ...");
  assert.equal(quotaLine({ source: "roles", diskMB: 10000, jobs: 50, concurrency: 4 }), "Splunk quota (your roles): 50 searches, 10,000 MB of search disk; 4 searches at a time.");
  assert.equal(quotaLine({ source: "user_default", diskMB: 100, jobs: 3, concurrency: 1 }), "Splunk quota (Splunk's user defaults): 3 searches, 100 MB of search disk; 1 search at a time.");
  assert.equal(quotaLine(null), "");
});

test("a real sampled plan (makePlan) gives the plan text and a sub.plan of numbers only (no target, no user)", () => {
  const census = [];
  for (let h = 0; h < 7 * 24; h++) census.push([T0 + h * 3600, 300000]);
  const plan = makePlan({ purpose: "baseline", earliest: T0, latest: T0 + 7 * 86400, extras: false, budgetSource: "default", rowsMax: 1500000 },
    { census, pad: 3600, rowsPerEvent: 1, edgePad: true, now: T0 + 30 * 86400 });
  assert.ok(plan.sampling, "sampled");
  const txt = planText(plan);
  // 0.1.9 (D6, R27): the default sample target of a plan with cells is min(rowsMax, 3 000 000)
  assert.match(txt, /^The window holds about 50,400,000 records\. A Row budget of 1,500,000 \(at most 1,500,000\) gives \d+ blocks? of (15 min|\d+ h)/);
  const legacy = planText(makePlan({ purpose: "baseline", earliest: T0, latest: T0 + 7 * 86400, extras: false, budgetSource: "default", rowsMax: 1500000 },
    { census, pad: 3600, rowsPerEvent: 1, edgePad: true, now: T0 + 30 * 86400, cells: false }));
  assert.match(legacy, /^The window holds about 50,400,000 records\. A Row budget of [\d,]+ \(raised to reach the 2 % minimum; at most 1,500,000\) gives \d+ blocks? of (15 min|\d+ h)/);
  assert.match(txt, /sampled \d+\.\d %, \d+ of 14 weekday\/half-day periods/);
  plan.quota = { source: "roles", diskMB: 10000, jobs: 50, running: 0, usedMB: 0, concurrency: 4, sliceRows: 200000, user: "analyst", role: "wp_admin" };
  plan.target = ["203.0.113.7/32"];
  const ps = planSub(plan);
  assert.deepEqual(Object.keys(ps).sort(), ["fractionBp", "quota", "strata", "tileS", "totalRows"]);
  assert.deepEqual(ps.quota, { diskMB: 10000, jobs: 50, source: "roles", concurrency: 4 });
  const text = JSON.stringify(ps);
  assert.doesNotMatch(text, /203\.0\.113|analyst|wp_admin/);
  assert.equal(planSub({ quota: { source: "evil 10.0.0.1", diskMB: "x", jobs: 3 } }).quota.source, null);
});

test("refusal actions: the newest days, a lower minimum (not below 1 %), the memory budget, a larger Row budget", () => {
  const below = { code: "sample_below_min", facts: { minBp: 200, bestBp: 190, suggestDays: 5, budgetSource: "default", rowsMax: 1500000, budgetRows: 1500000 } };
  assert.deepEqual(refusalActions(below), { days: 5, lowerTo: 1.9, memory: true, raise: null });
  assert.equal(refusalActions({ code: "sample_below_min", facts: { minBp: 200, bestBp: 60 } }).lowerTo, null, "never below 1 %");
  assert.deepEqual(refusalActions({ code: "sample_disabled", facts: { minBp: 10000, budgetSource: "user", budgetRows: 500000, rowsMax: 1500000 } }), { days: null, lowerTo: 2, memory: false, raise: 1500000 });
  assert.deepEqual(refusalActions({ code: "no_tile_fits", facts: { budgetSource: "default", budgetRows: 1500000, rowsMax: 1500000 } }), { days: null, lowerTo: null, memory: true, raise: null });
  // the refusal of a plan, or of a MemoryGuardError from buildBaseline (detail forwarded by the worker)
  assert.deepEqual(refusalOf({ refused: { code: "no_tile_fits", facts: { a: 1 }, text: "t" } }), { code: "no_tile_fits", facts: { a: 1 }, text: "t" });
  assert.equal(refusalOf({ name: "MemoryGuardError", message: "m", detail: { code: "sample_below_min", facts: { minBp: 200 } } }).code, "sample_below_min");
  assert.equal(refusalOf({ name: "MemoryGuardError", message: "m", detail: { code: "over_budget", kind: "live" } }), null, "a live window's memory guard is the MemoryGuard panel");
  assert.equal(refusalOf({ name: "MemoryGuardError", message: "m", detail: { code: "over_budget", kind: "baseline" } }).code, "over_budget");
  assert.equal(refusalOf({ name: "Error", message: "network" }), null);
  assert.equal(refusalOf({ refused: null }), null);
});

test("Row budget input: empty is the default; a typed value is clamped to [100 000, rowsMax] in steps of 100 000", () => {
  assert.equal(clampBudget("", 1500000), null);
  assert.equal(clampBudget(null), null);
  assert.equal(clampBudget("abc", 1500000), null);
  assert.equal(clampBudget("5", 1500000), 100000);
  assert.equal(clampBudget("1234567", 1500000), 1200000);
  assert.equal(clampBudget("9000000", 1500000), 1500000);
  assert.equal(clampBudget("9000000", 1550000), 1500000, "rounded down to a step");
  assert.equal(clampBudget("2000000", null), 2000000, "no maximum known: only the minimum and the step");
});

test("Settings: the sample minimum is a number from 1 to 100 in localStorage (default 2, not stored); the refusal's lower minimum is for this page load", async () => {
  const ls = memStorage();
  const prev = globalThis.localStorage;
  globalThis.localStorage = ls;
  try {
    const P = await import(`../src/ui/prefs.js?t=${Date.now()}`);
    assert.equal(P.sampleMinPct(), 2);
    assert.equal(P.setSampleMinPct(5), 5);
    assert.equal(ls.getItem("webprint:sampleMinPct"), "5");
    assert.equal(P.sampleMinPct(), 5);
    assert.equal(P.setSampleMinPct(2), 2);
    assert.equal(ls.getItem("webprint:sampleMinPct"), null, "the default is not stored");
    assert.equal(P.setSampleMinPct(0.5), 2, "below 1 % is refused");
    assert.equal(P.setSampleMinPct("100"), 100);
    ls.setItem("webprint:sampleMinPct", "10.0.0.1");
    assert.equal(P.sampleMinPct(), 2, "anything but a number reads as the default");
    ls.setItem("webprint:sampleMinPct", "3");
    assert.equal(P.setSessionSampleMin(1.5), 1.5);
    assert.equal(P.sampleMinPct(), 1.5);
    assert.equal(ls.getItem("webprint:sampleMinPct"), "3", "Settings keeps its value");
    assert.equal(P.setSampleMinPct(4), 4, "a Settings change ends the page-load override");
    assert.equal(P.sampleMinPct(), 4);
    for (const v of ls._m.values()) assert.match(v, /^\d+(\.\d)?$/);
  } finally { globalThis.localStorage = prev; }
});

test("exportName: CSV and PNG of a run against a sampled baseline get .sampled-N.Npct; other files and exact runs keep their names", () => {
  const smp = { baseline: S };
  assert.equal(exportName("run-42.anomalies.csv", smp), "run-42.anomalies.sampled-2.0pct.csv");
  assert.equal(exportName("run-42.graph-3840x2160.png", smp), "run-42.graph-3840x2160.sampled-2.0pct.png");
  assert.equal(exportName("run-42.csv.gz", S), "run-42.sampled-2.0pct.csv.gz");
  assert.equal(exportName("run-42.sampled-2.0pct.csv", smp), "run-42.sampled-2.0pct.csv", "idempotent");
  assert.equal(exportName("run-42.json", smp), "run-42.json", "the report JSON carries report.sampling.baseline");
  assert.equal(exportName("run-42.kql", smp), "run-42.kql", "the KQL carries its header line");
  assert.equal(exportName("run-42.csv", null), "run-42.csv");
  assert.equal(exportName("run-42.csv", { live: { blocks: [[1, 2]] } }), "run-42.csv");
  assert.equal(exportName("run-42.csv", { baseline: { ...S, fraction_bp: 1234 } }), "run-42.sampled-12.3pct.csv");
});

test("R27: every download( call site in ui/ goes through exportName()", () => {
  const files = [];
  const walk = (d) => { for (const n of readdirSync(d)) { const p = join(d, n); if (statSync(p).isDirectory()) walk(p); else if (/\.(js|jsx)$/.test(n)) files.push(p); } };
  walk(join(UI, "src", "ui"));
  const bad = [];
  let n = 0;
  for (const f of files) {
    if (f.endsWith(join("ui", "download.js"))) continue;
    readFileSync(f, "utf8").split("\n").forEach((line, i) => {
      if (!/(^|[^\w.])download\(/.test(line) || /export function download/.test(line)) return;
      n++;
      if (!/download\(exportName\(/.test(line)) bad.push(`${relative(UI, f)}:${i + 1}`);
    });
  }
  assert.ok(n >= 12, `download sites found: ${n}`);
  assert.deepEqual(bad, []);
});

test("job panel: the fetch line and the Details line from sub.fetch (numbers and fixed words only)", () => {
  const f = { slice: [7, 18], rows: 412000, rowsEst: 1046000, bytes: 236 * 2 ** 20, etaS: 170, rate: 2400,
    jobs: { running: 2, queued: 0, paging: 1, limit: 4 }, retries: 2, waits: { code: "http_429", s: 8 }, finalized: 1, truncated: 0, requeued: 0, k: 10 };
  assert.equal(fetchLine(f), "Slice 7 of 18 \u00b7 412,000 of about 1,046,000 rows \u00b7 236 MB \u00b7 about 3 min left");
  assert.equal(fetchDetail(f, { quota: { jobs: 50, diskMB: 10000, source: "roles" } }),
    "3 searches running (limit 4; quota 50 searches, 10,000 MB) \u00b7 waiting 8 s (Splunk busy) \u00b7 2 retries \u00b7 1 slice split \u00b7 10 records per event \u00b7 2,400 rows/s");
  assert.equal(fetchLine({ slice: [0, 3], rows: 0, rowsEst: null, bytes: 0, etaS: null }), "Slice 0 of 3 \u00b7 0 rows \u00b7 0 MB");
  assert.equal(fetchLine({ slice: [1, 3], rows: 10, bytes: 1, etaS: 12 }), "Slice 1 of 3 \u00b7 10 rows \u00b7 0 MB \u00b7 about 12 s left");
  assert.equal(fetchLine(null), "");
  assert.equal(fetchDetail({ jobs: { running: 1, queued: 2, limit: 1 }, waits: { code: "queued", s: 30 } }), "1 search running (limit 1) \u00b7 2 queued in Splunk \u00b7 waiting 30 s (waiting for a search slot)");
  // an unknown wait code (never text from Splunk) is not shown
  assert.doesNotMatch(fetchDetail({ jobs: {}, waits: { code: "10.0.0.5 said no", s: 3 } }), /said|10\.0/);
  for (const w of Object.values(WAIT_LABEL)) assert.doesNotMatch(w, IPV4);
  // a storm of random counters never produces an address-shaped text
  for (let i = 0; i < 500; i++) {
    const r = () => Math.floor(Math.random() * 1e6);
    const g = { slice: [r() % 50, 50], rows: r(), rowsEst: r(), bytes: r() * 1000, etaS: r() % 7200, rate: r() % 90000, jobs: { running: r() % 5, queued: r() % 3, paging: r() % 2, limit: 4 },
      retries: r() % 9, waits: { code: Object.keys(WAIT_LABEL)[r() % 7], s: r() % 60 }, finalized: r() % 3, truncated: r() % 2, k: r() % 20 };
    const t = `${fetchLine(g)} ${fetchDetail(g, { quota: { jobs: 50, diskMB: 10000 } })}`;
    assert.doesNotMatch(t, IPV4, t);
    assert.doesNotMatch(t, IPV6, t);
  }
});

test("done line of a sampled build; a refusal reads 'Not started' once, without a double full stop", () => {
  const job = { name: "buildBaseline", status: "done", secs: 95, params: { mode: "replace" }, outcome: { version: 1, sessions: 4100, name: "wk", sampledBp: 208 },
    fetch: { finalized: 1, truncated: 1, requeued: 2 } };
  assert.equal(summaryText(job), "Done in 1 min 35 s \u00b7 baseline \"wk\" v1 \u00b7 4,100 sessions \u00b7 sampled 2.0 % \u00b7 2 slices split and fetched again \u00b7 2 slices retried");
  assert.equal(summaryText({ ...job, outcome: { version: 1, sessions: 10, name: "x" }, fetch: null }), "Done in 1 min 35 s \u00b7 baseline \"x\" v1 \u00b7 10 sessions");
  assert.equal(summaryText({ name: "planIr", status: "done", secs: 1, outcome: { slices: 0, estRows: 0, sampled: true, refused: true } }), "Done in 1 s \u00b7 the window cannot be built within the limits (see the Baseline card)");
  assert.equal(summaryText({ name: "planIr", status: "done", secs: 1, outcome: { slices: 47, estRows: 299785, sampled: true, sampledBp: 599 } }), "Done in 1 s \u00b7 47 slices \u00b7 about 299,785 rows (sampled 5.9 %)");
  assert.equal(buildSummaryExtra({ replanned: true }), " \u00b7 re-planned once (records per event)");
  assert.equal(buildSummaryExtra({ replanned: { oneshot: true, from: 10, to: 10 } }), " \u00b7 re-planned once (to build in one piece)");
  assert.equal(buildSummaryExtra({ replanned: { rowsPerSession: 18 } }), " \u00b7 re-planned once (session length)");
  const err = { name: "MemoryGuardError", message: "This window holds about 64,000,000 records (10 per event). The best sample is 1.9 %, below the 2 % minimum.", detail: { code: "sample_below_min" } };
  assert.equal(summaryText({ name: "buildBaseline", status: "failed", secs: 2, error: err }),
    "Not started: This window holds about 64,000,000 records (10 per event). The best sample is 1.9 %, below the 2 % minimum. Nothing was fetched.");
  assert.match(summaryText({ name: "buildBaseline", status: "failed", secs: 30, error: { ...err, message: "The records per event turned out to be 20 (probe: 10). Re-planned: x.", detail: { code: "k_underestimated" } } }),
    /^Stopped: The records per event turned out to be 20 \(probe: 10\)\. Re-planned: x\. Nothing was saved\.$/);
});

test("banner: the sampled baseline note is fixed (no dismiss) and separate from the live sample note", async () => {
  const dir = mkdtempSync(join(tmpdir(), "wp-sd-"));
  const entry = join(dir, "entry.mjs");
  writeFileSync(entry, `export { bannerNotes } from ${JSON.stringify(join(UI, "src", "ui", "components", "CapabilityBanner.jsx"))};\n` +
    `export { cliText } from ${JSON.stringify(join(UI, "src", "ui", "components", "MemoryGuard.jsx"))};`);
  const out = join(dir, "out.mjs");
  await build({ entryPoints: [entry], bundle: true, format: "esm", platform: "neutral", outfile: out, jsx: "automatic", jsxImportSource: "preact",
    loader: { ".js": "jsx" }, logLevel: "silent", mainFields: ["module", "main"], conditions: ["module", "import"] });
  const { bannerNotes, cliText } = await import(out);
  // the memory guard's CLI text rebuilds a sampled baseline from its blocks
  const cli = cliText([T0 + 86400, T0 + 90000], { baseSampling: S });
  assert.match(cli, /--baseline baseline\/\*\.wpir\.csv\* --baseline-window "[\d,;]+" --baseline-sampled "method=tiles;tile_s=900;[^"]+" --live /);
  assert.doesNotMatch(cliText([1, 2], { baseSampling: S, cold: true }), /--baseline-sampled/);
  assert.doesNotMatch(cliText([1, 2], {}), /--baseline-sampled/);
  const notes = bannerNotes({ caps: { secure: true }, storage: "opfs", sampled: "Sampled run: 3 time blocks", baseSampled: sampledLine(S) });
  const b = notes.find((n) => n.id === "baseline-sampled");
  assert.ok(b && b.fixed === true && b.level === "warn");
  assert.equal(b.text, sampledLine(S));
  const l = notes.find((n) => n.id === "sampled");
  assert.ok(l && !l.fixed, "the live sample note stays dismissible");
  assert.equal(bannerNotes({ caps: { secure: true }, storage: "opfs" }).some((n) => n.id === "baseline-sampled"), false);
});

test("the Python disclosure of a sampled baseline: fetch --cells, --baseline-days, --baseline-window and --baseline-sampled, parsed by webprint.budget", async () => {
  const { baselineCliText } = await import("../src/ui/model/sampled.js");
  const t = baselineCliText(S);
  const lines = t.split("\n");
  assert.equal(lines.length, 1 + S.blocks.length + 1);
  assert.match(lines[1], new RegExp(`--earliest ${S.blocks[0][0]} --latest ${S.blocks[0][1]} --cells --out baseline/block1$`));
  const run = lines[lines.length - 1];
  assert.match(run, / --baseline-days --baseline-window /);
  const win = /--baseline-window "([^"]+)"/.exec(run)[1];
  const arg = /--baseline-sampled "([^"]+)"/.exec(run)[1];
  assert.equal(win, S.blocks.map(([a, b]) => `${a},${b}`).join(";"));
  assert.equal(arg, "method=tiles;tile_s=900;budget_rows=1110000;est_rows=1046000;total_rows=50120000;fraction_bp=208;min_bp=200;strata=14/14");
  assert.equal(baselineCliText(null), "");
  const { execFileSync } = await import("node:child_process");
  let out = null;
  try {
    out = execFileSync("python3", ["-c", "import sys, json; from webprint import budget; bl = [[int(x) for x in w.split(',')] for w in sys.argv[2].split(';')]; print(json.dumps(budget.parse_sampled(sys.argv[1], bl)))", arg, win],
      { cwd: join(UI, "..", ".."), encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });
  } catch (e) { if (/No module named|ModuleNotFoundError|command not found/.test(String(e.stderr || e.message))) return; throw e; }
  const got = JSON.parse(out);
  assert.equal(got.fraction_bp, 208);
  assert.deepEqual(got.blocks, S.blocks);
});

test("budgetHint (review F3): the default is never above what the tab holds, raised only when it can be", () => {
  assert.deepEqual(budgetHint(300000, 2), { placeholder: "300,000 (default)", text: "At most 300,000: what this tab's memory holds. Empty: 300,000, the most this tab holds." });
  assert.deepEqual(budgetHint(1500000, 2), { placeholder: "1,000,000 (default)",
    text: "At most 1,500,000: what this tab's memory holds. Empty: 1,000,000, raised when the window must be sampled to reach the 2 % minimum (Settings)." });
  assert.equal(budgetHint(null, 5).text, "Empty: 1,000,000, raised when the window must be sampled to reach the 5 % minimum (Settings).");
  assert.equal(budgetHint(1000000).placeholder, "1,000,000 (default)");
  assert.ok(!/raised/.test(budgetHint(1000000).text));
});
