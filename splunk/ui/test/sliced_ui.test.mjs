// 0.1.9 stage E (design 13, 14, R19, R20, R27): the words of a baseline built in 6-hour slices
// (ui/model/sliced.js), the job panel's build lines, the Settings lifetime, and the engine's side
// of the Data card: cachePreview (how many of a planned window's slices this browser holds),
// the build facts of the baseline in use, and sub.build's fields. No line holds an address.
import { test } from "node:test";
import assert from "node:assert/strict";
import * as S from "../src/ui/model/sliced.js";
import { fetchLine, windowText, summaryText, jobTitle } from "../src/ui/jobs.js";
import { buildSummaryExtra } from "../src/ui/model/sampled.js";
import { build as esbuild } from "esbuild";
import { mkdtempSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { SplunkClient } from "../src/ingest/rest.js";
import { SplunkSource } from "../src/ingest/splunk.js";
import { EngineSession } from "../src/engine/index.js";
import { MemoryFs, SubFs } from "../src/vdb/fs.js";
import { Jobs } from "../src/compute/jobs.js";
import { startMock } from "./mock/mocksplunk.mjs";

const IPV4 = /\b(?:\d{1,3}\.){3}\d{1,3}\b/;
const IPV6 = /\b(?:[0-9a-f]{1,4}:){2,7}[0-9a-f]{0,4}\b/i;
const noIp = (t) => { assert.doesNotMatch(t, IPV4, t); assert.doesNotMatch(t, IPV6, t); return t; };
const H = 3600e3, D = 86400e3;
const NOW = Date.UTC(2027, 0, 2, 12, 30);

test("plan text: slices, stored and fetched counts, no store (D3) and the HTTP origin (R20)", () => {
  const plan = { cells: Array.from({ length: 28 }, (_, i) => ({ i })), cellS: 21600 };
  assert.equal(S.slicedPlanText(plan, null), "Built in 28 slices of 6 h (UTC).");
  assert.equal(S.slicedPlanText({ cells: [] }, null), "");
  assert.equal(S.slicedPlanText({ ...plan, refused: { code: "x" } }, null), "");
  const pv = { store: "opfs", cells: 28, stored: 20, fetch: 8, fetchRows: 1_200_000, usedAt: NOW - D - 2 * H, crossBuild: true, ttlH: 48 };
  assert.equal(noIp(S.slicedPlanText(plan, pv, { nowMs: NOW })), "Built in 28 slices of 6 h (UTC). 20 are stored in this browser from a build 1 day ago; 8 are fetched (about 1,200,000 rows).");
  assert.equal(S.slicedPlanText(plan, { ...pv, stored: 28, fetch: 0, fetchRows: 0 }, { nowMs: NOW }), "Built in 28 slices of 6 h (UTC). All 28 are stored in this browser from a build 1 day ago: only the census is searched again.");
  assert.match(S.slicedPlanText(plan, { ...pv, stored: 0, fetch: 28, usedAt: null }), /None is stored in this browser yet; finished slices are kept for 48 h after their last use, so a stopped build resumes and the next day's build fetches only the new slices\.$/);
  assert.match(S.slicedPlanText(plan, { ...pv, stored: 0, ttlH: 0 }), /kept only to resume a stopped build \(Settings\)\.$/);
  assert.match(S.slicedPlanText(plan, { ...pv, stored: 0, crossBuild: false }), /search macros could not be read, so slices stored by earlier builds are not used; finished slices are kept for 48 h after their last use, so a stopped build resumes\.$/);
  assert.equal(S.slicedPlanText(plan, { store: "memory" }), "Built in 28 slices of 6 h (UTC). This browser cannot keep slices (no OPFS storage here): the build runs without resume or reuse.");
  assert.match(S.slicedPlanText(plan, { store: "memory" }, { secure: false }), /This Splunk Web is not served over HTTPS, so this browser cannot keep slices/);
  assert.equal(S.slicedPlanText({ cells: [{ i: 0 }], cellS: 5400 }, null), "Built in 1 slice of 90 min (UTC).");
  assert.equal(S.agoText(NOW - 20 * 60e3, NOW), "less than an hour ago");
  assert.equal(S.agoText(NOW - 5 * H, NOW), "5 hours ago");
  assert.equal(S.agoText(NOW - 3 * D, NOW), "3 days ago");
});

test("Row budget hint of the sliced model: exact up to rowsMax, then a 3,000,000-record sample (D6, D7)", () => {
  const h = S.slicedBudgetHint(5_200_000, 2);
  assert.equal(h.placeholder, "5,200,000 (default)");
  assert.equal(h.text, "At most 5,200,000: what this tab's memory holds when the baseline is built in slices. Empty: a window of up to 5,200,000 records is used whole (exact); a larger one is sampled to about 3,000,000 records, or more to reach the 2 % minimum (Settings).");
  assert.match(S.slicedBudgetHint(1_300_000, 5).text, /sampled to about 1,300,000 records, or more to reach the 5 % minimum/);
  assert.match(S.slicedBudgetHint(null).text, /^Empty: the whole window when this tab holds it \(exact\)/);
});

test("the baseline in use: built exactly from slices, sampled, in one piece", () => {
  assert.equal(S.builtText({ mode: "sliced", cells: 28, reused: 20, fetched: 8 }, null), "Built exactly from 28 slices (20 reused).");
  assert.equal(S.builtText({ mode: "sliced", cells: 17, reused: 0 }, { fraction_bp: 600 }), "Built from a 6.0 % time-block sample in 17 slices.");
  assert.equal(S.builtText({ mode: "oneshot", fallback: 1 }, null), "Built exactly, in one piece (a join reference spans slices).");
  assert.equal(S.builtText(null, { fraction_bp: 220 }), "Built from a 2.2 % time-block sample of its window.");
  assert.equal(S.builtText(null, null), "");
  assert.equal(buildSummaryExtra({ sampledBp: 600, cells: 17, reused: 4 }), " \u00b7 sampled 6.0 % \u00b7 17 slices (4 from this browser)");
  assert.equal(summaryText({ name: "resume", status: "done", secs: 3, outcome: { version: 1, sessions: 12, name: "weekly", cells: 28, reused: 28 }, params: {} }),
    "Done in 3 s \u00b7 baseline \"weekly\" v1 \u00b7 12 sessions \u00b7 28 slices (28 from this browser)");
  assert.equal(jobTitle("resume", { baselineName: "weekly" }), "Resuming baseline \"weekly\"");
  assert.equal(jobTitle("resume", { baselineName: "weekly", load: true }), "Loading baseline \"weekly\"");
});

test("mem_finalize after the fetch (R29): the refusal card offers a sample; the done line says the slices stay", async () => {
  const { refusalOf, refusalActions, REFUSAL_TITLE } = await import("../src/ui/model/sampled.js");
  const e = { name: "MemoryGuardError", message: "the 900,000 sessions of this window need about 2.4 GB to merge, over the 2.0 GB this tab can use",
    detail: { code: "mem_finalize", stage: "finalize", sessions: 900000, estBytes: 2.4 * 2 ** 30, budget: 2 * 2 ** 30 } };
  const r = refusalOf(e);
  assert.equal(r.code, "mem_finalize");
  assert.ok(REFUSAL_TITLE.mem_finalize);
  assert.deepEqual(refusalActions(r, { rows: 5_000_000 }), { days: null, lowerTo: null, memory: true, raise: null, sample: 3_700_000 });
  assert.equal(refusalActions(r).sample, undefined, "no rows known: no sample offered");
  assert.equal(summaryText({ name: "buildBaseline", status: "failed", secs: 60, error: { name: "MemoryGuardError", message: e.message, detail: e.detail } }),
    `Stopped before merging the slices: ${e.message}. The fetched slices stay stored; see the Baseline card.`);
});

test("slice cache cell, storage line and the lifetime input", () => {
  assert.equal(S.cacheCellText({ cells: 28, bytes: 38 * 2 ** 20, expiresH: 41 }), "28 slices \u00b7 38.0 MB \u00b7 kept 41 h more");
  assert.equal(S.cacheCellText({ cells: 9, slices: 8, bytes: 38 * 2 ** 20, expiresH: 41 }), "8 slices \u00b7 38.0 MB \u00b7 kept 41 h more", "a day-start copy is not a slice");
  assert.equal(S.cacheCellText({ cells: 1, bytes: 1000, expiresH: 0 }), "1 slice \u00b7 1000 B \u00b7 expires within the hour");
  assert.equal(S.cacheCellText(null), "\u2013");
  assert.equal(S.cacheCellText({ cells: 0 }), "\u2013");
  const caches = [{ baseline: "b", savedAs: ["weekly"], cells: 3 }, { baseline: "weekly", savedAs: [], cells: 4 }];
  assert.equal(S.cacheOf(caches, "weekly").cells, 4);
  assert.equal(S.cacheOf(caches.slice(0, 1), "weekly").cells, 3);
  assert.equal(S.cacheOf(caches, "x"), null);
  assert.equal(S.cacheStorageLine({ storage: "opfs", caches: [{ bytes: 30 * 2 ** 20 }, { bytes: 8 * 2 ** 20 }], estimate: { usage: 2 ** 30, quota: 2.2 * 2 ** 30 } }),
    "OPFS: 38.0 MB of slices in 2 baselines \u00b7 1.2 GB free");
  assert.match(S.cacheStorageLine({ storage: "idb", caches: [] }), /cannot keep baseline slices/);
  assert.equal(S.checkTtlH("48"), 48);
  assert.equal(S.checkTtlH("0"), 0);
  assert.equal(S.checkTtlH("336"), 336);
  for (const bad of ["337", "-1", "1.5", "x", ""]) assert.equal(S.checkTtlH(bad), null, bad);
});

test("resume offers (design 9, 14, R19): resume, build again past a day, load a finished build, another tab", () => {
  const j = { id: "j1", status: "failed", name: "weekly", created: NOW - 2 * H, updated: NOW - H, cells: [12, 28], error: { name: "NetworkError" }, busy: false };
  assert.deepEqual(S.resumeOffer(j, { nowMs: NOW }), { action: "resume", text: "A build of baseline \"weekly\" stopped after slice 12 of 28 (network error). Resume fetches the remaining 16." });
  assert.match(S.resumeOffer({ ...j, status: "running", error: null }, { nowMs: NOW }).text, /\(the tab was closed or reloaded\)/);
  assert.match(S.resumeOffer({ ...j, status: "stopped", error: { name: "AbortError" } }, { nowMs: NOW }).text, /\(stopped\)/);
  assert.match(S.resumeOffer({ ...j, error: { name: "TimeoutError" } }, { nowMs: NOW }).text, /\(a time-out\)/);
  assert.match(S.resumeOffer({ ...j, error: { name: "MemoryGuardError" } }, { nowMs: NOW }).text, /\(the memory limit\)/);
  const old = S.resumeOffer({ ...j, updated: NOW - 2 * D }, { nowMs: NOW, stored: 12 });
  assert.equal(old.action, "again");
  assert.match(old.text, /more than a day ago\. Build again: 12 stored slices are reused\.$/);
  assert.equal(S.resumeOffer({ ...j, busy: true }, { nowMs: NOW }).action, "busy");
  assert.equal(S.resumeOffer({ ...j, busy: true }, { nowMs: NOW }).text, "Baseline \"weekly\" is being built in another tab (12 of 28 slices).");
  assert.equal(S.resumeOffer({ ...j, here: true }, { nowMs: NOW }).action, null, "this tab's own build: the job panel shows it");
  assert.equal(S.resumeOffer({ ...j, status: "cancelled" }, { nowMs: NOW }).action, null);
  const done = { ...j, status: "done", cells: [28, 28], error: null };
  assert.equal(S.resumeOffer(done, { nowMs: NOW, stored: 28 }).action, "load");
  assert.match(S.resumeOffer(done, { nowMs: NOW, stored: 28 }).text, /finished, but it is not loaded in this tab: its 28 slices are stored in this browser/);
  assert.equal(S.resumeOffer(done, { nowMs: NOW, stored: 28, loadedName: "weekly" }).action, null);
  assert.equal(S.resumeOffer(done, { nowMs: NOW, stored: 0 }).action, null);
  assert.equal(S.jobCellsText(j), "12 of 28 slices");
  for (const x of [j, { ...j, busy: true }, done]) noIp(S.resumeOffer(x, { nowMs: NOW, stored: 3 }).text);
});

test("job panel: the build line, its details, the search word and the since-midnight window (R27)", () => {
  const b = { mode: "sliced", store: "opfs", cells: [12, 28], cell: { i: 11, s0: 0, s1: 21600, sub: null }, reused: 14, rebased: 2, fetched: 4, redone: 1, variants: 2,
    sticky: 0, restarts: 1, cacheMB: 38, carry: { rows: 203 }, keptH: 48, cellS: 21600, phase: "cells" };
  assert.equal(S.buildLine(b), "Slice 12 of 28 (6 h, UTC) \u00b7 16 from this browser \u00b7 4 fetched");
  assert.equal(S.buildLine({ ...b, reused: 0, rebased: 0 }), "Slice 12 of 28 (6 h, UTC) \u00b7 4 fetched");
  assert.equal(S.buildDetail(b), "Carry: 203 rows of open sessions \u00b7 cache 38 MB, kept 48 h \u00b7 1 restart (a join reference spans slices) \u00b7 1 slice fetched again (changed or damaged) \u00b7 2 day-start copies");
  assert.equal(S.buildDetail({ ...b, store: "memory", restarts: 0, redone: 0, variants: 0 }), "Carry: 203 rows of open sessions \u00b7 slices held in memory (no resume)");
  assert.match(S.buildDetail({ ...b, keptH: 0 }), /cache 38 MB, kept only to resume a build/);
  assert.equal(S.buildLine(null), "");
  assert.equal(fetchLine({ slice: [7, 18], rows: 412000, rowsEst: 1046000, bytes: 236 * 2 ** 20 }, { word: "Search" }), "Search 7 of 18 \u00b7 412,000 of about 1,046,000 rows \u00b7 236 MB");
  assert.equal(fetchLine({ slice: [7, 18], rows: 1, bytes: 0 }), "Slice 7 of 18 \u00b7 1 rows \u00b7 0 MB");
  const [a, z] = S.defaultBaselineWindow(NOW);
  assert.equal(a, Date.UTC(2026, 11, 26) / 1000);
  assert.equal(z, Date.UTC(2027, 0, 2, 11) / 1000);
  assert.equal(S.sinceText(a), "since 00:00 UTC on 26 Dec");
  assert.equal(S.sinceText(a + 60), "");
  assert.equal(windowText([a, z], NOW / 1000), "since 00:00 UTC on 26 Dec");
  assert.equal(windowText([a, a + 2 * 86400], NOW / 1000), "26 Dec 00:00 \u2013 28 Dec 00:00 UTC");
  noIp(S.buildLine(b)); noIp(S.buildDetail(b));
});

/** bannerNotes lives in a .jsx file: bundled once for the test (as test/ui.test.mjs does) */
async function loadBannerNotes() {
  const dir = mkdtempSync(join(tmpdir(), "wp-e-"));
  try {
    const entry = join(dir, "entry.mjs");
    writeFileSync(entry, `export { bannerNotes } from ${JSON.stringify(join(dirname(fileURLToPath(import.meta.url)), "..", "src", "ui", "components", "CapabilityBanner.jsx"))};`);
    const out = join(dir, "out.mjs");
    const ui = join(dirname(fileURLToPath(import.meta.url)), "..");
    await esbuild({ entryPoints: [entry], bundle: true, format: "esm", platform: "node", outfile: out, jsx: "automatic", jsxImportSource: "preact", logLevel: "silent",
      loader: { ".css": "text", ".json": "json" }, define: { __WP_VERSION__: '"test"' }, nodePaths: [join(ui, "node_modules")] });
    return (await import(pathToFileURL(out).href)).bannerNotes;
  } finally { setTimeout(() => rmSync(dir, { recursive: true, force: true }), 2000).unref?.(); }
}

test("the resume notice counts baseline builds", async () => {
  const bannerNotes = await loadBannerNotes();
  const notes = (jobs) => bannerNotes({ caps: { secure: true }, storage: "opfs", jobs }).find((n) => n.id === "resume")?.text;
  assert.equal(notes([{ kind: "baseline" }]), "1 baseline build can be resumed on the Data tab: finished slices are fetched again only if they changed.");
  assert.equal(notes([{ kind: "baseline" }, { kind: "test" }]), "2 unfinished jobs (1 baseline build) can be resumed on the Data tab: finished slices are fetched again only if they changed.");
  assert.equal(notes([{ kind: "test" }]), "1 unfinished job can be resumed on the Data tab.");
});

// ---------------------------------------------------------------------------- engine side

const T0 = Date.UTC(2026, 11, 7) / 1000;
const W = [T0 + 86400, T0 + 3 * 86400];
const clientFor = (m) => new SplunkClient({ splunkdPath: "/x", fetchImpl: m.fetchImpl, backoffMs: 5, pollMs: 5, pollMaxMs: 20, pageSize: 5000 });
function envOf({ persistent = true, ttlH = 48 } = {}) {
  const ufs = new SubFs(new MemoryFs(), "u-test");
  return { ufs, jobs: new Jobs(ufs), persistent, ttlH, now: () => Date.UTC(2027, 0, 2) };
}

test("cachePreview: none stored, all stored after a build, the memory store, a window one day later; the build facts and sub.build", { timeout: 900_000 }, async () => {
  const m = await startMock({ events: 60_000, uniqueRefs: true, days: 7, user: { name: "admin", roles: ["admin"] } });
  try {
    const env = envOf();
    const src = new SplunkSource({ client: clientFor(m) });
    const eng = new EngineSession();
    eng.cacheEnv = env;
    const planOf = (w) => src.plan(eng.baselineReq({ purpose: "baseline", earliest: w[0], latest: w[1], extras: true }, { budgetSource: "default" }));
    const p = await planOf(W);
    assert.ok(p.cells.length >= 8, `cells ${p.cells.length}`);
    const none = await eng.cachePreview({ plan: p, name: "b" }, { source: src });
    assert.deepEqual({ store: none.store, stored: none.stored, fetch: none.fetch }, { store: "opfs", stored: 0, fetch: p.cells.length });
    assert.ok(none.fetchRows > 0);
    const subs = [];
    const sum = await eng.buildBaseline({ plan: p, name: "b" }, { source: src, step: (e) => { if (e?.sub?.build) subs.push(e.sub.build); } });
    assert.deepEqual(sum.built, { mode: "sliced", cells: p.cells.length, reused: 0, fetched: p.cells.length, store: "opfs" });
    assert.deepEqual(eng.summary().built, sum.built);
    const last = subs[subs.length - 1];
    assert.equal(last.cellS, 21600);
    assert.equal(last.keptH, 48);
    assert.ok(Number.isFinite(last.carry.rows));
    assert.deepEqual(last.cells, [p.cells.length, p.cells.length]);
    for (const x of subs) noIp(JSON.stringify(x));
    // the same window again: every slice is stored
    const p2 = await planOf(W);
    const all = await eng.cachePreview({ plan: p2, name: "b" }, { source: src });
    assert.equal(all.stored, p.cells.length, JSON.stringify(all));
    assert.equal(all.fetch, 0);
    assert.equal(all.fetchRows, 0);
    assert.equal(all.usedAt, Date.UTC(2027, 0, 2));
    noIp(JSON.stringify(all));
    // another name holds nothing
    assert.equal((await eng.cachePreview({ plan: p2, name: "other" }, { source: src })).stored, 0);
    // one day later: the overlap is stored, the new day fetched, and the build agrees
    const p3 = await planOf([W[0] + 86400, W[1] + 86400]);
    const next = await eng.cachePreview({ plan: p3, name: "b" }, { source: src });
    assert.ok(next.stored >= 4 && next.fetch >= 4 && next.stored + next.fetch === p3.cells.length, JSON.stringify(next));
    const s3 = await eng.buildBaseline({ plan: p3, name: "b" }, { source: src });
    assert.equal(s3.built.fetched, next.fetch, JSON.stringify({ built: s3.built, next }));
    // "Load from stored slices" (design 9): a finished job resumed in a new tab reads every slice
    const doneJob = (await env.jobs.list()).filter((j) => j.kind === "baseline" && j.status === "done").sort((a, b) => b.updated - a.updated)[0];
    assert.ok(doneJob, "a finished baseline job");
    const eng2 = new EngineSession();
    eng2.cacheEnv = env;
    const before = m.stats.dispatchedIr;
    const s4 = await eng2.buildBaseline({ resumeJob: doneJob.id, name: "b" }, { source: src });
    assert.equal(s4.built.fetched, 0, JSON.stringify(s4.built));
    assert.equal(s4.built.reused, p3.cells.length);
    assert.equal(s4.rows, s3.rows);
    assert.equal(m.stats.dispatchedIr, before, "no IR slice was fetched");
    // the memory store (no OPFS, D3) and a build in one piece
    eng.cacheEnv = envOf({ persistent: false });
    assert.equal((await eng.cachePreview({ plan: p2, name: "b" }, { source: src })).store, "memory");
    eng.cacheEnv = env;
    eng.sliced = false;
    assert.equal((await eng.cachePreview({ plan: p2, name: "b" }, { source: src })).store, "off");
  } finally { await m.close(); }
});
