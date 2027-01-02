// The memory guard (splunk/PERFORMANCE.md "Memory guard"): the model (engine/memmodel.js), the
// preflight and the watchdog (engine/watchdog.js), the k probe and the live limit (ingest/),
// the refusal before any fetch and the watchdog abort during the fetch on a mock Splunk with
// k > 1, run release (S5) and its stubs, the breadcrumb (no addresses), and the report being
// the same with the guard on and off.
import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync, existsSync, writeFileSync, mkdtempSync } from "node:fs";
import { join, dirname } from "node:path";
import { tmpdir } from "node:os";
import { fileURLToPath, pathToFileURL } from "node:url";
import { build } from "esbuild";
import { MEM, estimate, deviceBudget, verdict, rowsThatFit, estimateSliced, rowsThatFitSliced, rowsThatFitBaseline } from "../src/engine/memmodel.js";
import { Watchdog, MemoryGuardError, preflight, planRows } from "../src/engine/watchdog.js";
import { kProbeSearch, parseKProbe, kOf, censusSearch, extrasCensusSearch } from "../src/ingest/spl.js";
import { makePlan, applyLimit, planLiveRows, windowThatFits, splitWindows, DEFAULTS } from "../src/ingest/plan.js";
import { SplunkSource } from "../src/ingest/splunk.js";
import { SplunkClient } from "../src/ingest/rest.js";
import { collect } from "../src/ingest/collect.js";
import { HEADER, SENTINEL } from "../src/engine/ir.js";
import { EngineSession, engineMethods, canonical } from "../src/engine/index.js";
import { crumbOf, parseCrumb, saveCrumb, loadCrumb, clearCrumb, crumbText, CRUMB_KEY } from "../src/ui/breadcrumb.js";

const HERE = dirname(fileURLToPath(import.meta.url));
const UI = join(HERE, "..");
const DEMO = join(UI, "..", "..", "docs", "demo", "data");
const GiB = 2 ** 30;
const T0 = 1765065600;          // 2025-12-07 00:00 UTC
const CSRF = "tok-1";
const sha = (s) => createHash("sha256").update(s).digest("hex");

// ------------------------------------------------------------------------------ the model

test("memmodel: estimate is monotone in rows, bytes, sessions, detail, learn, pool and the baseline", () => {
  const base = { liveRows: 300_000, bytesPerRow: 525, sessions: 10_000, baseSessions: 10_000, detail: true, learn: false, poolWorkers: 2 };
  const e0 = estimate(base).peak;
  for (const [k, v] of [["liveRows", 400_000], ["bytesPerRow", 900], ["sessions", 20_000], ["baseSessions", 30_000], ["poolWorkers", 4], ["retainedRunBytes", 1e8]]) {
    assert.ok(estimate({ ...base, [k]: v }).peak > e0, `${k} grows the peak`);
  }
  assert.ok(estimate({ ...base, learn: true }).peak > e0, "learn grows the peak");
  assert.ok(estimate({ ...base, detail: false }).peak < e0, "no detail lowers the peak");
  assert.ok(estimate({ ...base, cold: true }).peak < e0, "no baseline: no state term");
  assert.equal(estimate({ ...base, cold: true }).parts.baseline, 0);
  assert.equal(estimate({ ...base, cold: true, learn: true }).parts.learn, 0, "a cold run never learns");
  // a fetch much larger than the rows kept (short window, wide pad) can be the peak
  const wide = estimate({ ...base, fetchRows: 3_000_000 });
  assert.ok(wide.peak > e0);
  assert.equal(wide.peak, Math.round(wide.parts.fixed + wide.parts.baseline + wide.parts.pool + wide.parts.fetch + wide.parts.map));
  // calibration (MEM version 6, compact records; bench/pipeline_bench.cjs, Chromium, js rung): 1M
  // records → 549k live rows peaked at 684 MB (the CDP heap, or REDUCE's heap plus the compact
  // typed arrays, whichever is larger); the model stays a little above every measured peak
  // (PERFORMANCE.md "Compact records")
  const cal = [[196_968, 6015, 5163, 305], [548_718, 16_811, 16_153, 684], [1_051_225, 31_808, 31_040, 1073]];
  for (const [liveRows, sessions, baseSessions, mb] of cal) {
    const r = estimate({ liveRows, sessions, baseSessions, poolWorkers: 3 }).peak / 2 ** 20 / mb;
    assert.ok(r >= 1 && r < 1.25, `${liveRows} rows: model / measured ${r.toFixed(2)}`);
  }
  assert.equal(MEM.version, 6);
  assert.ok(estimate({ liveRows: 0 }).peak >= MEM.fixed);
});

test("memmodel: deviceBudget (no deviceMemory, 4, 8, a heap limit, a setting; default 2 GB) and the verdict bands", () => {
  assert.deepEqual(deviceBudget({}), { bytes: 2 * GiB, source: "default", deviceGB: null, heapLimit: null });
  assert.equal(deviceBudget({ deviceMemory: 4 }).bytes, Math.round(4 * 0.35 * GiB));
  assert.equal(deviceBudget({ deviceMemory: 4 }).source, "device");
  assert.equal(deviceBudget({ deviceMemory: 8 }).bytes, Math.round(8 * 0.35 * GiB));
  assert.equal(deviceBudget({ deviceMemory: 8, heapLimit: 2 * GiB }).source, "heap");
  assert.equal(deviceBudget({ deviceMemory: 8, heapLimit: 2 * GiB }).bytes, Math.round(1.6 * GiB));
  assert.equal(deviceBudget({ heapLimit: 8 * GiB }).source, "cage", "never above the cage share");
  assert.equal(deviceBudget({ heapLimit: 8 * GiB }).bytes, Math.round(MEM.cage));
  assert.deepEqual([deviceBudget({ deviceMemory: 2, budgetGB: 6 }).bytes, deviceBudget({ budgetGB: 6 }).source], [6 * GiB, "setting"]);
  assert.equal(deviceBudget({ deviceMemory: 0, heapLimit: -1 }).source, "default");
  const b = { bytes: 1000 };
  assert.deepEqual([verdict(700, b), verdict(701, b), verdict(1000, b), verdict(1001, b), verdict(5, 0)], ["ok", "warn", "warn", "block", "ok"]);
});

test("memmodel: rowsThatFit inverts estimate within 1 %", () => {
  for (const ctx of [{}, { baseSessions: 20_000, poolWorkers: 3 }, { baseSessions: 5000, learn: true, fetchRatio: 3 }, { cold: true, bytesPerRow: 1500 }]) {
    for (const bytes of [0.5 * GiB, 2 * GiB, 2.8 * GiB]) {
      const r = rowsThatFit(bytes, ctx);
      const at = (n) => estimate({ ...ctx, liveRows: n, fetchRows: n * (ctx.fetchRatio || 1) }).peak;
      assert.ok(at(r) <= bytes, "the rows fit");
      assert.ok(at(Math.ceil(r * 1.01) + 1) > bytes, "1 % more does not");
    }
  }
  assert.equal(rowsThatFit(1, {}), 0, "nothing fits below the fixed cost");
});

// ----------------------------------------------------------------- k probe and the live limit

test("k probe: the search, its parse, k rounding (k = 1 keeps the plan ids), no double counting", () => {
  const s = kProbeSearch();
  assert.equal(s, "`webprint_base` | head 2000 | streamstats count as wp_ev | `webprint_records` | stats count as records dc(wp_ev) as events");
  assert.match(kProbeSearch(null, { n: "2000; | delete" }), /head 2000 \|/, "n is a number the code chooses");
  assert.deepEqual(parseKProbe("records,events\n100000,2000\n"), { events: 2000, records: 100000, k: 50 });
  assert.deepEqual(parseKProbe("records,events\n2003,2000\n"), { events: 2000, records: 2003, k: 1 });
  assert.deepEqual(parseKProbe(""), { events: 0, records: 0, k: 1 });
  assert.deepEqual(parseKProbe("records,events\n0,0\n"), { events: 0, records: 0, k: 1 });
  assert.equal(kOf(1, 1000), 0.01);
  const census = [[T0, 1000], [T0 + 3600, 500]];
  const req = { purpose: "live", earliest: T0, latest: T0 + 7200 };
  const p1 = makePlan(req, { census, pad: 3600 });
  const pk = makePlan(req, { census, pad: 3600, rowsPerEvent: 1 });
  assert.equal(pk.id, p1.id, "k = 1: the same id as before the probe");
  const p50 = makePlan(req, { census, pad: 3600, rowsPerEvent: 50 });
  assert.notEqual(p50.id, p1.id);
  assert.equal(p50.estRows, 50 * p1.estRows, "k multiplied once");
  assert.equal(p50.rowsPerEvent, 50);
  // the padded fetch: each slice fetches window + 2 pad of _time
  const w = p1.slices.filter((x) => x.kind === "web").reduce((n, x) => n + x.estRows * (x.latest - x.earliest) / (x.window[1] - x.window[0]), 0);
  assert.equal(p1.fetchEstRows, Math.round(w));
  assert.ok(p1.fetchEstRows > p1.estRows);
  // live limit fields: present on live plans, absent on baselines; budgets keep sampling silent-free
  assert.equal(p1.limitRows, DEFAULTS.budgetLive);
  assert.equal(p1.overLimit, false);
  assert.equal(makePlan(req, { census, pad: 0, rowsPerEvent: 1000 }).overLimit, true);
  assert.equal(makePlan(req, { census, pad: 0, rowsPerEvent: 1000 }).sampled, false, "a live window is never sampled silently");
  assert.equal(makePlan({ ...req, purpose: "baseline" }, { census, pad: 0 }).limitRows, undefined);
  // a targeted plan adds the extras it fetches whole
  const tp = makePlan({ ...req, target: ["203.0.113.150/32"] }, { census, pad: 0, limitRows: 2000 });
  tp.extrasEstRows = 1000;
  applyLimit(tp);
  assert.equal(planLiveRows(tp), tp.estRows + 1000);
  assert.equal(tp.overLimit, true);
  assert.deepEqual(planRows(tp), { live: tp.estRows + 1000, fetch: tp.fetchEstRows + 1000 });
});

test("windowThatFits: the newest or the first whole hours within a row budget", () => {
  const census = [[T0, 100], [T0 + 3600, 200], [T0 + 7200, 300], [T0 + 10800, 400]];
  assert.deepEqual(windowThatFits(census, T0, T0 + 4 * 3600, 700), [T0 + 7200, T0 + 4 * 3600]);
  assert.deepEqual(windowThatFits(census, T0, T0 + 4 * 3600, 700, { from: "start" }), [T0, T0 + 3 * 3600]);
  assert.deepEqual(windowThatFits(census, T0, T0 + 4 * 3600, 70, { rowsPerEvent: 0.1 }), [T0 + 7200, T0 + 4 * 3600]);
  assert.equal(windowThatFits(census, T0, T0 + 4 * 3600, 399), null, "not even the newest hour");
  assert.deepEqual(windowThatFits(census, T0, T0 + 4 * 3600, 1e9), [T0, T0 + 4 * 3600]);
});

test("splitWindows: consecutive whole-hour windows within a row budget", () => {
  const census = [[T0, 100], [T0 + 3600, 200], [T0 + 7200, 300], [T0 + 10800, 400]];
  const W = [T0, T0 + 4 * 3600];
  assert.deepEqual(splitWindows(census, ...W, 500), [[T0, T0 + 7200], [T0 + 7200, T0 + 10800], [T0 + 10800, T0 + 4 * 3600]]);
  assert.deepEqual(splitWindows(census, ...W, 700), [[T0, T0 + 10800], [T0 + 10800, T0 + 4 * 3600]]);
  assert.deepEqual(splitWindows(census, ...W, 1e9), [W]);
  assert.equal(splitWindows(census, ...W, 399), null, "one hour alone is too large");
  assert.deepEqual(splitWindows(census, ...W, 50, { rowsPerEvent: 0.1 }), [[T0, T0 + 7200], [T0 + 7200, T0 + 10800], [T0 + 10800, T0 + 4 * 3600]]);
  assert.equal(splitWindows(census, ...W, 100, { maxParts: 3 }), null, "more parts than allowed");
  // the parts tile the window: consecutive, the whole window, each within the budget
  const parts = splitWindows(census, T0 + 1800, T0 + 4 * 3600 - 900, 400);
  assert.equal(parts[0][0], T0 + 1800);
  assert.equal(parts.at(-1)[1], T0 + 4 * 3600 - 900);
  for (let i = 1; i < parts.length; i++) assert.equal(parts[i][0], parts[i - 1][1]);
});

// ------------------------------------------------------- mock Splunk, k > 1 (records per event)

const ROW = (i, label) => `${label},2025-12-07T00:${String(i % 60).padStart(2, "0")}:00Z,r${i}` + ",".repeat(HEADER.length - 3);
/** A mock splunkd: the census counts EVENTS, each event holds `k` records, the IR is one row per record. */
function mockSplunk({ events = 100, k = 10, perSlice = null, slow = 0 } = {}) {
  const searches = [], aborted = [];
  const ir = (label, n) => [HEADER.join(","), ...Array.from({ length: n }, (_, i) => ROW(i, label)), SENTINEL + ",".repeat(HEADER.length - 1)].join("\n") + "\n";
  const fetchImpl = async (url, init = {}) => {
    const form = init.body ? Object.fromEntries(new URLSearchParams(init.body)) : {};
    if (!url.includes("search/v2/jobs/export")) return new Response("not found", { status: 404 });
    const q = form.search;
    searches.push(q);
    if (/streamstats count as wp_ev/.test(q)) return new Response(`records,events\n${Math.min(events, 2000) * k},${Math.min(events, 2000)}\n`);
    if (/webprint_extras_census/.test(q)) return new Response(`t,count\n${T0},${Math.round(events / 10)}\n`);
    if (/tstats|webprint_census/.test(q)) return new Response(`t,count\n${T0},${events}\n${T0 + 3600},${events}\n`);
    if (/webprint_skew/.test(q)) return new Response("count,p01,p99,max,min\n10,-3,20,40,-5\n");
    const n = perSlice ?? events * k;
    const body = ir(/webprint_ir_extras/.test(q) ? "kv" : "afd", n);
    if (!slow) return new Response(body);
    // a slow stream (the watchdog test): small pieces, stops when the request is aborted
    const bytes = new TextEncoder().encode(body);
    let o = 0;
    const sig = init.signal;
    // the request's own signal: aborted by the chained controller (a browser's fetch then stops
    // and Splunk cancels the export's job: auto_cancel)
    sig?.addEventListener("abort", () => aborted.push(q), { once: true });
    return new Response(new ReadableStream({
      async pull(c) {
        if (sig?.aborted) { c.error(new DOMException("aborted", "AbortError")); return; }
        await new Promise((r) => setTimeout(r, slow));
        if (o >= bytes.length) { c.close(); return; }
        c.enqueue(bytes.slice(o, o + 4096)); o += 4096;
      },
    }));
  };
  return { searches, aborted, fetchImpl, client: new SplunkClient({ csrf: CSRF, fetchImpl, backoffMs: 1, pollMs: 1 }) };
}

test("mock Splunk k > 1: the probe runs first, k reaches the estimate once, the extras census is counted", async () => {
  const f = mockSplunk({ events: 100, k: 10 });
  const src = new SplunkSource({ irJobs: false, edgePad: false, client: f.client });
  const plan = await src.plan({ purpose: "live", earliest: T0, latest: T0 + 7200, extras: true });
  assert.match(f.searches[0], /streamstats count as wp_ev/, "the probe runs before the census");
  assert.deepEqual(plan.kProbe, { events: 100, records: 1000, k: 10 });
  assert.equal(plan.rowsPerEvent, 10);
  assert.equal(plan.estRows, 2 * 100 * 10, "census events x k, not x k twice");
  assert.equal(plan.extrasEvents, 10);
  assert.equal(plan.extrasEstRows, 100);
  assert.equal(plan.liveEstRows, plan.estRows, "a full window's census already counts its extras");
  assert.ok(f.searches.includes(extrasCensusSearch()));
  assert.equal(SplunkSource.planSearches({ purpose: "live", extras: true }), 4);
  // P4: a baseline plan runs the probe as well (k = 10 would otherwise fetch ten times its rows)
  // 0.1.8: k probe, kx probe (R2), census, extras census, skew and the 900 s census (R8)
  assert.equal(SplunkSource.planSearches({ purpose: "baseline", extras: true }), 6, "a baseline plan runs the probes");
  const n0 = f.searches.length;
  const bp = await src.plan({ purpose: "baseline", earliest: T0, latest: T0 + 7200, extras: true });
  assert.equal(f.searches.slice(n0).filter((q) => /streamstats count as wp_ev/.test(q) && !/webprint_extra_terms/.test(q)).length, 1);
  assert.equal(f.searches.slice(n0).filter((q) => /streamstats count as wp_ev/.test(q) && /webprint_extra_terms/.test(q)).length, 1, "the extras probe (kx)");
  assert.equal(bp.rowsPerEvent, 10);
  assert.deepEqual(bp.kProbe, { events: 100, records: 1000, k: 10 });
  // probeK false keeps the old plan (one row per event)
  const bp1 = await new SplunkSource({ irJobs: false, edgePad: false, client: f.client, probeK: false }).plan({ purpose: "baseline", earliest: T0, latest: T0 + 7200, extras: true });
  assert.equal(bp1.rowsPerEvent, 1);
  // the slices hold what the probe measured: the first slice's rows match its padded estimate
  const got = await collect(src, plan, { purpose: "live" });
  assert.equal(got.rows > 0, true);
  // a failed probe is not fatal: one row per event, and a warning
  const bad = new SplunkSource({ irJobs: false, edgePad: false, client: new SplunkClient({ csrf: CSRF, backoffMs: 1, retries: 0, fetchImpl: async (url, init) => {
    const q = Object.fromEntries(new URLSearchParams(init.body)).search;
    if (/streamstats/.test(q)) return new Response("nope", { status: 500 });
    return f.fetchImpl(url, init);
  } }) });
  const warns = [];
  const pb = await collect(bad, { earliest: T0, latest: T0 + 3600 }, { purpose: "live", progress: (x) => x.warn && warns.push(x.warn.code) });
  assert.ok(pb.plan.kProbe.error);
  assert.equal(pb.plan.rowsPerEvent, 1);
  assert.ok(warns.includes("k_probe"));
});

test("mock Splunk k > 1: the live limit refuses inside collect before any slice is fetched; override runs", async () => {
  const f = mockSplunk({ events: 1000, k: 500 });        // 1 000 000 rows per hour
  const src = new SplunkSource({ irJobs: false, edgePad: false, client: f.client });
  const budget = { bytes: 2 * GiB, source: "test" };
  const guard = (allow = null) => (plan) => preflight(plan, { budget, base: {}, allow });
  await assert.rejects(collect(src, { earliest: T0, latest: T0 + 7200 }, { purpose: "live", preflight: guard() }), (e) => {
    assert.equal(e.name, "MemoryGuardError");
    assert.equal(e.detail.code, "over_limit");
    assert.equal(e.detail.limitRows, DEFAULTS.budgetLive);
    assert.equal(e.detail.liveRows, 2 * 1000 * 500);
    assert.deepEqual(e.detail.window, [T0, T0 + 7200]);
    // every field survives the worker hop (host.js forwards name, message, detail)
    const hop = JSON.parse(JSON.stringify({ name: e.name, message: e.message, detail: e.detail }));
    assert.deepEqual(hop.detail, e.detail);
    return true;
  });
  assert.equal(f.searches.filter((q) => /webprint_ir_(web|extras)/.test(q)).length, 0, "nothing was fetched");
  // under the limit but over the budget: refused as well
  const g = mockSplunk({ events: 100, k: 10 });
  const s2 = new SplunkSource({ irJobs: false, edgePad: false, client: g.client });
  await assert.rejects(collect(s2, { earliest: T0, latest: T0 + 7200 }, { purpose: "live", preflight: (p) => preflight(p, { budget: { bytes: 1000 }, base: {} }) }),
    (e) => e.detail.code === "over_budget" && e.detail.verdict === "block");
  assert.equal(g.searches.filter((q) => /webprint_ir_(web|extras)/.test(q)).length, 0);
  // allow "override": fetched (the watchdog still applies)
  const ok = await collect(s2, { earliest: T0, latest: T0 + 7200 }, { purpose: "live", preflight: (p) => preflight(p, { budget: { bytes: 1000 }, base: {}, allow: "override" }) });
  assert.ok(ok.rows > 0);
  // "sample" is not accepted yet (it comes with the sampled-live parity proof)
  await assert.rejects(collect(s2, { earliest: T0, latest: T0 + 7200 }, { purpose: "live", preflight: (p) => preflight(p, { budget: { bytes: 1000 }, base: {}, allow: "sample" }) }), /memory/);
});

test("mock Splunk k > 1: the watchdog aborts during the fetch through the chained AbortController", async () => {
  // the census undercounts (k probe says 1) but each slice brings 40 000 rows: the slice-0 re-check
  // and the byte counts push the projection over the budget while slice 1 is still streaming
  const f = mockSplunk({ events: 1, k: 1, perSlice: 40_000, slow: 1 });
  const src = new SplunkSource({ irJobs: false, edgePad: false, client: f.client, sliceRows: 1 });
  const warns = [];
  const wd = new Watchdog({ budget: { bytes: 60 * 2 ** 20, source: "test" }, base: {}, warn: (c) => warns.push(c) });
  const outer = new AbortController();
  const t0 = Date.now();
  await assert.rejects(collect(src, { earliest: T0, latest: T0 + 7200 }, { purpose: "live", signal: outer.signal, preflight: (p) => { wd.plan = p; }, watchdog: wd }), (e) => {
    assert.equal(e.name, "MemoryGuardError", e.message);
    assert.equal(e.detail.code, "mem_watchdog");
    assert.equal(e.detail.stage, "fetch");
    assert.ok(e.detail.rows > 0 && e.detail.rows < 80_000, `stopped part way (${e.detail.rows} rows)`);
    return true;
  });
  assert.ok(Date.now() - t0 < 60_000);
  assert.equal(outer.signal.aborted, false, "the caller's signal is not aborted: the guard's own controller is");
  assert.ok(f.aborted.length >= 1, "the other slice's stream saw the abort");
});

test("watchdog: projection, warn once at 85 %, abort above 115 % (override: the cage), rows above 1.25 x the limit", () => {
  const plan = { purpose: "live", estRows: 100_000, liveEstRows: 100_000, fetchEstRows: 300_000, limitRows: 750_000, window: [T0, T0 + 3600] };
  const peak = estimate({ liveRows: 100_000, fetchRows: 300_000 }).peak;
  const warns = [];
  const wd = new Watchdog({ budget: { bytes: peak / 0.9 }, plan, warn: (c) => warns.push(c) });
  wd.rows(10, 5000);
  assert.deepEqual(warns, ["mem_high"]);
  wd.rows(20, 10_000);
  assert.deepEqual(warns, ["mem_high"], "once");
  wd.revise(1.5);                                  // the slices hold 1.5x the estimate
  assert.throws(() => wd.rows(30, 15_000), (e) => e.detail.code === "mem_watchdog");
  assert.throws(() => wd.sessions(1), (e) => e.name === "MemoryGuardError", "a tripped watchdog stays tripped");
  const ov = new Watchdog({ budget: { bytes: peak / 0.9 }, plan, allow: "override", cage: 100 * peak });
  ov.revise(1.5);
  ov.rows(30, 15_000);
  const lim = new Watchdog({ budget: { bytes: 1e15 }, plan: { ...plan, limitRows: 1000 } });
  assert.throws(() => lim.records(1251, "parse", { final: true }), /rows/);
  assert.doesNotThrow(() => new Watchdog({ budget: { bytes: 1e15 }, plan: { ...plan, limitRows: 1000 }, allow: "override" }).records(5000, "parse", { final: true }));
  // final record counts replace the plan's (over)estimate
  const fin = new Watchdog({ budget: { bytes: 1e15 }, plan: { ...plan, estRows: 1e7, liveEstRows: 1e7, fetchEstRows: 1e7 } });
  assert.ok(fin.records(10, "parse", { final: true }).peak < estimate({ liveRows: 1e6 }).peak);
  const e = new MemoryGuardError("x", { code: "over_limit", rows: 5, window: [1, 2] });
  assert.deepEqual(Object.keys(e.detail).sort(), ["allow", "budget", "budgetSource", "bytes", "code", "estBytes", "fits", "kind", "limitRows", "liveRows", "rows", "sessions", "stage", "verdict", "window"]);
});

// ------------------------------------------------------------------- the engine (demo data)

const haveDemo = existsSync(join(DEMO, "manifest.json"));
const file = (n) => ({ name: n, data: readFileSync(join(DEMO, n)) });

test("engine: a tiny budget stops detect (state, cfg, runs, threat_ips unchanged); the next detect succeeds; guard on/off same bytes; S5 stubs", { timeout: 1_800_000 }, async () => {
  const man = JSON.parse(readFileSync(join(DEMO, "manifest.json"), "utf8"));
  const cfg = JSON.parse(readFileSync(join(DEMO, man.config), "utf8"));
  const s = new EngineSession();
  s.setConfig({ config: cfg });
  await s.buildBaseline({ files: man.baseline.map(file), name: "demo" });
  await s.tune({ apply: man.flow.tune_apply });
  const full = await s.detect({ files: man.live.map(file), detail: man.flow.detail, learn: man.flow.learn });
  const ref = s.exportRun({ runId: full.runId, format: "canonical" }).text;
  const st = s.state, ver = st.version, cfgText = canonical(st.cfg.toDict()), rows = st.store.size, threat = JSON.stringify(st.cfg.threat_ips || []);
  assert.equal(sha(ref), man.report.canonical_sha256, "the guard on (default): still the Python report");
  // a budget far below the run: stopped at a check, the session untouched
  for (const gb of [0.0005, 0.02]) {
    s.memEnv = { budgetGB: gb };
    const runsBefore = [...s.runs.keys()];
    await assert.rejects(s.detect({ files: man.live.map(file), detail: true }), (e) => {
      assert.equal(e.name, "MemoryGuardError");
      assert.equal(e.detail.code, "mem_watchdog");
      assert.ok(["ingest", "reduce", "fingerprint"].includes(e.detail.stage), e.detail.stage);
      return true;
    });
    assert.equal(s.state, st);
    assert.equal(st.version, ver);
    assert.equal(st.store.size, rows);
    assert.equal(canonical(st.cfg.toDict()), cfgText);
    assert.equal(JSON.stringify(st.cfg.threat_ips || []), threat);
    assert.deepEqual([...s.runs.keys()], runsBefore, "no run added, none released");
    assert.equal(s.released.size, 0);
  }
  s.memEnv = {};
  const again = await s.detect({ files: man.live.map(file), detail: man.flow.detail, learn: man.flow.learn });
  assert.ok(s.runs.has(again.runId), "the next detect succeeds");
  // (watchdog on and off give the same bytes: T1 in progress.test.mjs runs the flows both ways)
  const off = await s.detect({ files: man.live.map(file), detail: man.flow.detail, learn: man.flow.learn });
  // a stop or a refusal with two runs kept releases neither (no storage: released only after a run succeeds)
  const two = [...s.runs.keys()], rel = [...s.released.keys()], cur = s.current;
  assert.equal(two.length, 2);
  s.memEnv = { budgetGB: 0.0005 };
  await assert.rejects(s.detect({ files: man.live.map(file), detail: true }), (e) => e.detail.code === "mem_watchdog");
  s.memEnv = {};
  const big = mockSplunk({ events: 1000, k: 500 });
  await assert.rejects(s.detect({ plan: { earliest: T0, latest: T0 + 7200 }, detail: true }, { source: new SplunkSource({ irJobs: false, edgePad: false, client: big.client }) }),
    (e) => e.detail.code === "over_limit");
  assert.equal(big.searches.filter((q) => /webprint_ir_(web|extras)/.test(q)).length, 0, "refused before any fetch");
  assert.deepEqual([...s.runs.keys()], two);
  assert.deepEqual([...s.released.keys()], rel);
  assert.equal(s.current, cur);
  // S5: two runs kept; the older are stubs; RunReleased on open; the current never points at a released run
  const ids = [...s.runs.keys()];
  assert.ok(ids.length <= 2, `kept ${ids.length}`);
  const methods = engineMethods();
  const host = { wpEngine: s };
  const listed = await methods.runs({}, host);
  const stub = listed.find((x) => x.released);
  assert.ok(stub, "a released run is listed as a stub");
  assert.equal(stub.runId, full.runId);
  await assert.rejects(methods.openRun({ runId: full.runId }, host), (e) => e.name === "RunReleased" && e.detail.code === "run_released");
  assert.ok(s.runs.has(s.current));
  // a pending context post-pass is never released
  const keepId = [...s.runs.keys()][0];
  s.ctxRuns.get(keepId).pending = true;
  await s.detect({ files: man.live.map(file), detail: true, keepRuns: 1 });
  assert.ok(s.runs.has(keepId), "the pending run stays");
  s.ctxRuns.get(keepId).pending = false;
  // memEstimate for the page: a plan's rows, the budget, the verdict, the rows that fit
  s.memEnv = { deviceMemory: 8 };
  // (MEM v6: compact records fit more rows, so 4M rows, not 2M, are over an 8 GB device's budget)
  const me = s.memEstimate({ plan: { purpose: "live", estRows: 4_000_000, fetchEstRows: 4_200_000, limitRows: 750_000, overLimit: true, rowsPerEvent: 3 } });
  assert.equal(me.verdict, "block");
  assert.equal(me.budgetSource, "device");
  assert.ok(me.fits > 0 && me.fits <= 750_000);
  assert.equal(me.overLimit, true);
});

// ----------------------------------------------------------------------------- breadcrumb

test("breadcrumb: counters only (no address, no query), parse drops unknown fields, cleared on end", () => {
  const job = { name: "detect", params: { source: "splunk", window: [T0, T0 + 3600], target: ["203.0.113.150/32"], baseline: "used" } };
  const view = { cur: { id: "fingerprint", unit: "sessions", done: 5 }, counts: { rowsFetched: 123456, sessions: 789, estBytes: 2 ** 30 } };
  const c = crumbOf(job, view);
  assert.deepEqual(Object.keys(c).sort(), ["at", "est", "op", "rows", "sessions", "stage", "window"]);
  assert.deepEqual([c.op, c.stage, c.rows, c.sessions, c.window, c.est], ["detect", "fingerprint", 123456, 789, [T0, T0 + 3600], 2 ** 30]);
  assert.doesNotMatch(JSON.stringify(c), /203\.0\.113|\/32/, "no address");
  assert.equal(crumbOf({ name: "planIr", params: {} }, view), null);
  const mem = new Map();
  const store = { setItem: (k, v) => mem.set(k, v), getItem: (k) => mem.get(k) ?? null, removeItem: (k) => mem.delete(k) };
  saveCrumb(c, store);
  assert.ok(mem.has(CRUMB_KEY));
  assert.deepEqual(loadCrumb(store), c);
  mem.set(CRUMB_KEY, JSON.stringify({ ...c, ip: "203.0.113.150", stage: "x y" }));
  assert.equal(loadCrumb(store).ip, undefined);
  assert.equal(loadCrumb(store).stage, null);
  assert.equal(parseCrumb("{"), null);
  assert.match(crumbText(c), /did not finish during fingerprint with 123456 rows/);
  clearCrumb(store);
  assert.equal(loadCrumb(store), null);
});

// --------------------------------------------------------------------- the dialog's helpers

test("MemoryGuard helpers: Shorten from the census or the measured share; the CLI text", async () => {
  const dir = mkdtempSync(join(tmpdir(), "wp-mg-"));
  const entry = join(dir, "e.mjs");
  writeFileSync(entry, `export { shortenOptions, splitOptions, sampleOptions, samplingText, cliText, gbPair, spanText, CONFIRM } from ${JSON.stringify(join(UI, "src", "ui", "components", "MemoryGuard.jsx"))};\nexport { preflightWindow, memLine } from ${JSON.stringify(join(UI, "src", "ui", "views", "data.jsx"))};`);
  const out = join(dir, "b.mjs");
  await build({ entryPoints: [entry], outfile: out, bundle: true, format: "esm", platform: "node", write: true, logLevel: "silent",
    jsx: "automatic", jsxImportSource: "preact", loader: { ".css": "text", ".json": "json" },
    define: { __WP_VERSION__: '"test"' }, nodePaths: [join(UI, "node_modules")] });
  const M = await import(pathToFileURL(out).href);
  // the estimate and the budget never read the same: decimals until they differ (at most 3)
  const G = 2 ** 30;
  assert.deepEqual(M.gbPair(2.5 * G, 1.2 * G), ["2.5 GB", "1.2 GB"]);
  assert.deepEqual(M.gbPair(0.234 * G, 0.189 * G), ["0.23 GB", "0.19 GB"]);
  assert.deepEqual(M.gbPair(0.2341 * G, 0.2339 * G), ["0.234 GB", "0.234 GB"], "at most 3 decimals");
  assert.deepEqual(M.gbPair(undefined, G), ["?", "1.0 GB"]);
  const census = [[T0, 100], [T0 + 3600, 200], [T0 + 7200, 300], [T0 + 10800, 400]];
  const w = [T0, T0 + 4 * 3600];
  const o = M.shortenOptions({ plan: { census, rowsPerEvent: 1, estRows: 1000 }, window: w, fits: 700 });
  assert.deepEqual(o, { newest: [T0 + 7200, T0 + 4 * 3600], first: [T0, T0 + 3 * 3600] });
  assert.deepEqual(M.shortenOptions({ plan: { census, rowsPerEvent: 1, estRows: 1000, liveEstRows: 2000 }, window: w, fits: 1400 }).newest, [T0 + 7200, T0 + 4 * 3600], "extras scale with the window");
  assert.deepEqual(M.shortenOptions({ window: w, fits: 500, rows: 1000 }), { newest: [T0 + 7200, T0 + 4 * 3600], first: [T0, T0 + 7200] });
  assert.deepEqual(M.shortenOptions({ window: w, fits: 0, rows: 1000 }), { newest: null, first: null });
  // Split: full windows with a census only, each part within 90 % of what fits
  assert.deepEqual(M.splitOptions({ kind: "full", plan: { census, rowsPerEvent: 1 }, window: w, fits: 560 }), [[T0, T0 + 7200], [T0 + 7200, T0 + 10800], [T0 + 10800, T0 + 4 * 3600]]);
  assert.equal(M.splitOptions({ kind: "targeted", plan: { census, rowsPerEvent: 1 }, window: w, fits: 560 }), null);
  assert.equal(M.splitOptions({ kind: "full", window: w, fits: 560 }), null, "no census (a stopped run)");
  assert.equal(M.splitOptions({ kind: "full", plan: { census, rowsPerEvent: 1 }, window: w, fits: 1e9 }), null, "one part is no split");
  // Sample: 12 h blocks of a week (one tile per stratum), only when blocks fit and something is cut
  const week = Array.from({ length: 7 * 24 }, (_, i) => [T0 + i * 3600, 100]);
  const ww = [T0, T0 + 7 * 86400];
  const smp = M.sampleOptions({ kind: "full", plan: { census: week, rowsPerEvent: 1 }, window: ww, fits: 6000 });
  assert.equal(smp.budgetRows, 5400);
  assert.ok(smp.blocks.length >= 1 && smp.estRows <= 5400 && smp.estRows > 0, JSON.stringify(smp));
  assert.equal(M.sampleOptions({ kind: "full", plan: { census: week, rowsPerEvent: 1 }, window: ww, fits: 1e9 }), null, "nothing to sample");
  // P4 (0.1.8): no 12 h block fits 450 rows: smaller tiles (here 3 h of 100 rows an hour), never over
  const small = M.sampleOptions({ kind: "full", plan: { census: week, rowsPerEvent: 1 }, window: ww, fits: 500 });
  assert.ok(small && small.estRows <= 450 && small.estRows > 0, JSON.stringify(small));
  assert.equal(M.sampleOptions({ kind: "full", plan: { census: week, rowsPerEvent: 1 }, window: ww, fits: 20 }), null, "not even a 15 min tile fits");
  assert.equal(M.sampleOptions({ kind: "cold", plan: { census: week, rowsPerEvent: 1 }, window: ww, fits: 6000 }), null);
  const sc = M.cliText(ww, { sample: smp });
  assert.match(sc, new RegExp(`--live-window "${smp.blocks.map(([a, b]) => `${a},${b}`).join(";")}" --live-budget-rows 5400`));
  assert.equal((sc.match(/ir fetch/g) || []).length, smp.blocks.length);
  assert.match(M.samplingText({ live: { blocks: smp.blocks, budget_rows: 5400 } }), /^Sampled run: \d+ time blocks? of the window within 5,400 rows/);
  assert.equal(M.samplingText(null), null);
  const cli = M.cliText(w, { target: ["203.0.113.150/32"], cold: true });
  assert.match(cli, /python -m webprint\.ir fetch --url https:\/\/SPLUNKD_HOST:8089 --earliest 1765065600 --latest 1765080000 --out live --target-ip 203\.0\.113\.150\/32/);
  assert.match(cli, /run --no-baseline .* --live-window 1765065600,1765080000/);
  assert.equal(M.CONFIRM, "run anyway");
  assert.match(M.memLine({ est: 1.5 * GiB, budget: 2.8 * GiB }), /about 1\.5 GB of memory of the 2\.8 GB/);
  assert.match(M.memLine({ est: 0.23 * GiB, budget: 0.19 * GiB }), /about 0\.23 GB of memory of the 0\.19 GB/, "never 0.2 of 0.2");
  // a span's end carries its date when it is on another day (next midnight, 24 h+ blocks)
  const D = Date.UTC(2026, 11, 20) / 1000;
  assert.equal(M.spanText(D, D + 3 * 3600), "12-20 00:00–03:00");
  assert.equal(M.spanText(D, D + 86400), "12-20 00:00–12-21 00:00");
  assert.equal(M.spanText(D, D + 36 * 3600, " \u2013 "), "12-20 00:00 \u2013 12-21 12:00");
  assert.match(M.samplingText({ live: { blocks: [[D, D + 86400]], budget_rows: 54000 } }), /\(12-20 00:00 \u2013 12-21 00:00 UTC\)/);
  const c72 = Array.from({ length: 72 }, (_, i) => [D + i * 3600, 1000]);
  for (const x of M.splitOptions({ kind: "full", plan: { census: c72, rowsPerEvent: 1 }, window: [D, D + 72 * 3600], fits: 30000 })) {
    const t = M.spanText(x[0], x[1]);
    if (x[1] - x[0] >= 86400 || new Date(x[1] * 1000).getUTCDate() !== new Date(x[0] * 1000).getUTCDate()) assert.match(t, /–\d\d-\d\d /, t);
  }
});

test("memmodel: the per-IP time lapse fold (MEM.ipTlKey) is in the detect peak, not retained", () => {
  const e = estimate({ liveRows: 30_000, sessions: 1000 });
  assert.equal(e.parts.iptl, Math.round(1000 * (MEM.ipTlKey * MEM.ipTlShare + MEM.ipTraffic)));
  const none = estimate({ liveRows: 30_000, sessions: 1000, m: { ...MEM, ipTlKey: 0, ipTraffic: 0 } });
  assert.equal(e.peak - none.peak, e.parts.iptl);
  assert.equal(e.retained, none.retained);
});

test("memmodel: the open reaction states (MEM.react) are P x react in fixed, held and retained, not per session (R14)", () => {
  const e = estimate({ liveRows: 30_000, sessions: 1000 });
  const open = MEM.react + MEM.traffic + MEM.marks;
  assert.equal(e.parts.fixed, Math.round(MEM.fixed + MEM.siteKmv + MEM.partitions * open));
  const p8 = estimate({ liveRows: 30_000, sessions: 1000, partitions: 8 });
  assert.equal(e.peak - p8.peak, Math.round((MEM.partitions - 8) * open));
  assert.equal(e.retained - p8.retained, Math.round((MEM.partitions - 8) * open));
  // the sessions do not scale it: 100 times the sessions add no reaction bytes
  const many = estimate({ liveRows: 30_000, sessions: 100_000 });
  assert.equal(many.parts.fixed, e.parts.fixed);
  const none = estimate({ liveRows: 30_000, sessions: 1000, m: { ...MEM, react: 0 } });
  assert.equal(e.peak - none.peak, MEM.partitions * MEM.react);
  assert.equal(MEM.react, 4400);
});

test("memmodel: 0.1.7 traffic, payload-structure and marks state (MEM 4) are P x open states plus the site sketch in fixed", () => {
  const e = estimate({ liveRows: 30_000, sessions: 1000 });
  const none = estimate({ liveRows: 30_000, sessions: 1000, m: { ...MEM, traffic: 0, marks: 0, siteKmv: 0 } });
  assert.equal(e.parts.fixed - none.parts.fixed, MEM.partitions * (MEM.traffic + MEM.marks) + MEM.siteKmv);
  assert.equal(e.retained - none.retained, MEM.partitions * (MEM.traffic + MEM.marks) + MEM.siteKmv);
  assert.equal(MEM.traffic, 2200);
  assert.equal(MEM.marks, 6000);
  assert.ok(MEM.ipTraffic > 0 && MEM.siteKmv === 128 * 4 * 400);
});

// ------------------------------------------------------------------------------ MEM v6 (0.1.9)

test("memmodel v6: estimateSliced terms (dual cells, extras at finalize, the memory store) and the finalize term binding", () => {
  const base = { rows: 5_000_000, cells: 28 };
  const e = estimateSliced(base);
  assert.equal(e.version, 6);
  // at 5M over 28 cells the finalize term (O(sessions)) binds, not a cell
  assert.ok(e.parts.final >= e.parts.cellWork && e.parts.final >= e.parts.cellFetch && e.parts.final >= e.parts.settle, JSON.stringify(e.parts));
  assert.equal(e.peak, e.parts.fixed + e.parts.current + e.parts.final);
  // a dual cell (D8) keeps the second builder's MAP store beside the first's JOIN (R23)
  const one = estimateSliced({ ...base, cellRows: 2_000_000 }), two = estimateSliced({ ...base, cellRows: 2_000_000, dual: 2 });
  assert.equal(two.parts.cellJoin - one.parts.cellJoin, Math.round(2_000_000 * MEM.mapRow));
  assert.equal(two.parts.cellMap, 2 * one.parts.cellMap);
  // extras at finalize: x items per partition and the episodes (capped)
  const x = estimateSliced({ ...base, xRows: 640_000, episodes: 10_000, maxEpisodes: 5000 });
  assert.equal(x.parts.finalizeX, Math.round(640_000 / MEM.partitions * MEM.xRow + 5000 * MEM.episodeBytes));
  assert.ok(x.peak > e.peak);
  // the memory store (D3): the partials so far in the cells and at finalize
  const m = estimateSliced({ ...base, store: "memory" });
  assert.ok(m.parts.memStore > 0 && m.parts.cellWork > e.parts.cellWork && m.parts.final > e.parts.final);
  // carry, closed keys and the largest cell grow the peak when they bind
  const small = { rows: 200_000, cells: 1 };
  for (const [k, v] of [["carryRows", 100_000], ["tGroups", 5_000_000], ["cellRows", 400_000], ["bytesPerRow", 1200]]) {
    assert.ok(estimateSliced({ ...small, [k]: v }).peak > estimateSliced(small).peak, k);
  }
  // rowsThatFitSliced inverts it
  for (const gb of [1.4, 2, 2.8]) {
    const b = gb * GiB, r = rowsThatFitSliced(b, { cells: 28 });
    assert.ok(estimateSliced({ rows: r, cells: 28 }).peak <= b && estimateSliced({ rows: r + 1, cells: 28 }).peak > b);
    // a sliced build holds several times the one-shot's rows
    assert.ok(r > 3 * rowsThatFitBaseline(b), `${gb} GB: ${r}`);
  }
});

test("watchdog v6: a sliced build projects the finalize term from the cells done and stops at 1.00", () => {
  const budget = { bytes: 2 * GiB, source: "default" };
  const plan = { estRows: 3_000_000, blockRows: 3_000_000, cellRows: 150_000, concurrency: 2 };
  const wd = new Watchdog({ budget, plan, kind: "sliced" });
  assert.equal(wd.projectedSessions(), null);
  wd.cell(0, 150_000);
  wd.records(150_000, "parse");
  wd.cellDone({ rows: 150_000, sessions: 5000, carryRows: 3000, tGroups: 60_000 });
  assert.equal(wd.projectedSessions(), 100_000);
  assert.equal(wd.projectedFinalize(), 100_000 * MEM.finSession);
  const est = wd.check("cell");
  assert.ok(est.parts.finalize === 100_000 * MEM.finSession && est.peak < budget.bytes);
  // a scanner-heavy estate: one row a session; the projection trips the stop
  const wd2 = new Watchdog({ budget, plan, kind: "sliced" });
  wd2.cell(0, 150_000);
  assert.throws(() => wd2.cellDone({ rows: 150_000, sessions: 150_000 }), (e) => e.code === "mem_watchdog");
  assert.equal(wd2.abortBytes, budget.bytes);
});
