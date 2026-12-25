// Step 6 of the docker end-to-end test (splunk/DESIGN.md 17): the installed app in Splunk Web
// over HTTPS, driven in headless Chromium with the WebGPU (SwiftShader) flags.
//
//   REPORT_PY=<work>/report_spl_py.json CONFIG=<work>/synth/config.json OUT=<dir> \
//     node splunk/docker/page_e2e.cjs
//
// For every rung in RUNGS (default gpu,wasm,js,single,main,auto) the page is opened with
// ?wp_rung=<rung> (auto: the start-up benchmark chooses) and driven through its own controls, as an analyst would: the synth config is
// dropped on the Data view, the baseline window (2026-12-04 to 2026-12-14) is built from Splunk,
// Tune and Apply set the OUTLIER threshold, and the live day (2026-12-14) is analysed. The run's
// canonical report must equal REPORT_PY (the Python engine on the same SPL output) byte for
// byte. On the first rung every view is opened and screenshotted (deviceScaleFactor 2) into
// SHOTS (default splunk/app/). The classic Simple XML view must boot too. Any page error, error
// toast or failed check fails the run (exit 1). Results: OUT/page_e2e.json and a markdown
// section appended to RESULTS (when set).
//
// On every rung, between Apply and the full Analyse, a targeted run (splunk/DESIGN.md 22.9):
// TARGET (default 203.0.113.150, "none" to skip) is analysed over the live day from the Data
// view's "Analyse one IP" card (Python's `ir run --target-ip` is baseline -> tune --apply ->
// targeted detect, and a targeted run never changes the state, so the full run that follows is
// unaffected). The run must open in Investigate on the IP with FULL CHAIN, the banner must be on
// every tab, the campaign FULL CHAIN, the SPL must fetch fewer rows than the full run, and the
// canonical report must equal REPORT_TARGET_PY (default <dir of REPORT_PY>/report_target_py.json:
// Python's `ir run --target-ip --live-window` on the rows of `ir fetch --target-ip`) byte for byte.
// When TARGET_IR (one IR file) is set, the web rows the page fetched must number the same.
// On the first rung, after the full run, SEARCH (default 198.51.100.160, "none" to skip) is typed
// into the header search box ("/" then Enter) and its sessions must be listed in Investigate.
// Screenshots of the targeted Data card, the targeted Investigate view and the search go to SHOTS
// too, and on the first rung: the targeted card with "Use baseline" off (data-use-baseline), the
// job panel mid-run on the full Analyse (job-panel) and the memory preflight dialog
// (memory-preflight). A finished job keeps its summary (progress v2): settle dismisses it. Timings, targeted against full, go to RESULTS.
//
// CISA ARTEX indicators (design_final.md 5, 7.3, 11.7), on the first rung after Threat IPs: the
// "CISA ARTEX indicator" tile filters Threat IPs to the report's matching addresses (203.0.113.150,
// strong, ids c261455:315 and :320), the Anomalies "CISA IOC" filter opens the session panel with
// the "CISA ARTEX indicators" section listing the report's ids, and Settings shows the rule card
// (rule-file sha256, TLP, status on). Screenshots cisa-threat-ips, cisa-session, cisa-rules. With
// FIXTURE_REPORT (cisa_fixture.py's report on the extra fixture, Python = JS) the report is opened
// through the Data view's file input and its indicator ids and counts must be shown.
//
// The per-IP time lapse and the graph filters (splunk/DESIGN.md 23.14, 13.5), on the first rung
// after Threat IPs: the Investigate card of 203.0.113.150 (chart, then table: ip-timelapse,
// ip-timelapse-table), the Threat IPs drawer (threat-ips-timelapse; its hash carries only the
// address), the Graph with Likely malicious, the filter panel and Dim (graph-filters, "n of N" in
// the status line) and the Graph Table view (graph-table).
//
// Environment: BASE (https://localhost:8000), SPLUNK_USER (admin), SPLUNK_PASSWORD
// (Webprint-test-1), RUNGS, SHOTS, RESULTS, PLAYWRIGHT_MODULE, TARGET, REPORT_TARGET_PY, TARGET_IR,
// SEARCH, FIXTURE_REPORT.
"use strict";
const fs = require("node:fs");
const path = require("node:path");

const ROOT = path.join(__dirname, "..", "..");
function loadPlaywright() {
  for (const t of [process.env.PLAYWRIGHT_MODULE, path.join(ROOT, "splunk/ui/node_modules/playwright"), "playwright"].filter(Boolean)) {
    try { return require(t); } catch { /* next */ }
  }
  return null;
}
const pw = loadPlaywright();
if (!pw) { console.error("page_e2e: playwright is not installed (npm ci in splunk/ui)"); process.exit(2); }

const BASE = process.env.BASE || "https://localhost:8000";
const OUT = process.env.OUT || path.join(ROOT, "splunk/docker/out");
const SHOTS = process.env.SHOTS || path.join(ROOT, "splunk/app");
const REPORT_PY = process.env.REPORT_PY;
const CONFIG = process.env.CONFIG;
const RUNGS = (process.env.RUNGS || "gpu,wasm,js,single,main,auto").split(",").filter(Boolean);
const GPU_FLAGS = ["--enable-unsafe-webgpu", "--enable-features=Vulkan", "--use-angle=swiftshader", "--use-webgpu-adapter=swiftshader"];
const BASELINE = ["2026-12-04T00:00", "2026-12-14T00:00"];
const LIVE = ["2026-12-14T00:00", "2026-12-15T00:00"];
const TARGET = process.env.TARGET === "none" ? null : (process.env.TARGET || "203.0.113.150");
const SEARCH = process.env.SEARCH === "none" ? null : (process.env.SEARCH || "198.51.100.160");
const FIXTURE_REPORT = process.env.FIXTURE_REPORT || null;
const REPORT_TARGET_PY = process.env.REPORT_TARGET_PY || (process.env.REPORT_PY ? path.join(path.dirname(process.env.REPORT_PY), "report_target_py.json") : null);
if (!REPORT_PY || !CONFIG) { console.error("set REPORT_PY and CONFIG"); process.exit(2); }
fs.mkdirSync(OUT, { recursive: true });
fs.mkdirSync(SHOTS, { recursive: true });
const want = fs.readFileSync(REPORT_PY, "utf8");

const checks = [];
const check = (name, ok, detail = "") => {
  checks.push({ name, ok: !!ok, detail: String(detail) });
  console.log(`[page_e2e] ${ok ? "PASS" : "FAIL"} ${name}${detail ? ` - ${detail}` : ""}`);
  return !!ok;
};

async function login(ctx) {
  const page = await ctx.newPage();
  await page.goto(`${BASE}/en-US/account/login`);
  await page.fill("#username", process.env.SPLUNK_USER || "admin");
  await page.fill("#password", process.env.SPLUNK_PASSWORD || "Webprint-test-1");
  await Promise.all([page.waitForNavigation(), page.click("input[type=submit]")]);
  // Splunk Web caches static files under /static/@<hash>:<app build>/. A reinstall of the same
  // version keeps the old bundles there, so bump the cache (what an admin does at /_bump).
  await page.goto(`${BASE}/en-US/_bump`);
  if (await page.locator("input[type=submit]").count()) {
    await Promise.all([page.waitForLoadState(), page.click("input[type=submit]")]);
  }
  await page.close();
}

function watch(page) {
  const errors = [];
  page.on("pageerror", (e) => errors.push(`pageerror: ${e.message}`));
  page.on("console", (m) => { if (m.type() === "error" && !/favicon|Failed to load resource/i.test(m.text())) errors.push(`console: ${m.text()}`); });
  return errors;
}

async function openApp(page, query = "") {
  await page.goto(`${BASE}/en-US/app/webprint/webprint${query}#data`);
  await page.waitForFunction(() => window.__webprintReady || window.__webprintError, null, { timeout: 180000 });
  const err = await page.evaluate(() => window.__webprintError || null);
  if (err) throw new Error(`the page did not start: ${err}`);
}

/**
 * Wait for every job to end (progress v2: a finished job keeps its summary on the panel until it
 * is dismissed); a failed job or an error toast fails the step; the summaries are dismissed.
 */
async function settle(page, label, timeout = 900000) {
  await page.waitForTimeout(200);
  await page.waitForFunction(() => !document.querySelector(".wp-progress:not(.end)"), null, { timeout });
  const failed = await page.$$eval(".wp-progress.end:not(.done)", (ps) => ps.map((p) => p.textContent.replace(/\s+/g, " ").trim()));
  const errs = await page.$$eval(".wp-toast.error", (ts) => ts.map((t) => t.textContent));
  if (failed.length || errs.length) throw new Error(`${label}: ${[...failed, ...errs].join(" | ")}`);
  await dismissJobs(page);
}

/** Dismiss the kept job summaries (the panel's close button), so they cover nothing. */
async function dismissJobs(page) {
  for (let n = 0; n < 10 && (await page.locator('[data-testid="job-dismiss"]').count()); n++) {
    await page.locator('[data-testid="job-dismiss"]').first().click();
    await page.waitForTimeout(100);
  }
}

const card = (page, title) => page.locator("section.wp-card", { has: page.locator("h2", { hasText: new RegExp(`^${title}$`) }) });

/**
 * The job panel mid-run (progress v2, DESIGN.md 8.4) on the full Analyse: the stage, "Step n of m",
 * counts and Details with the stages done so far; screenshot-job-panel. The panel's header and
 * its Details list must fit the viewport (nothing clipped).
 */
async function jobPanelShot(page) {
  const panel = page.locator('[data-testid="job-panel"]');
  await panel.waitFor({ timeout: 60000 });
  // the Analyse job itself (not the preflight's "Estimating the window"), past its first stage
  await page.waitForFunction(() => {
    const m = /step (\d+) of \d+/i.exec(document.querySelector('[data-testid="job-step"]')?.textContent || "");
    return m && Number(m[1]) >= 4 && /^Analysing/.test(document.querySelector('[data-testid="job-title"]')?.textContent || "")
      && document.querySelector('[data-testid="job-panel"]')?.dataset.status === "running";
  }, null, { timeout: 120000, polling: 50 });
  await page.evaluate(() => document.querySelectorAll(".wp-toast").forEach((el) => el.click()));
  await page.click('[data-testid="job-details"]');
  await page.waitForSelector('[data-testid="job-detail"] li.st.done', { timeout: 60000 }).catch(() => {});
  await page.waitForTimeout(300);
  const out = await page.evaluate(() => {
    const p = document.querySelector('[data-testid="job-panel"]');
    const r = p.getBoundingClientRect();
    return { status: p.dataset.status, title: document.querySelector('[data-testid="job-title"]')?.textContent || "",
      step: document.querySelector('[data-testid="job-step"]')?.textContent || "",
      done: document.querySelectorAll('[data-testid="job-detail"] li.st.done').length,
      fits: r.top >= 0 && r.left >= 0 && r.bottom <= innerHeight + 0.5 && r.right <= innerWidth + 0.5 };
  });
  out.shot = path.join(SHOTS, "screenshot-job-panel.png");
  await dismissJobs(page); await page.screenshot({ path: out.shot });
  if (await page.locator('[data-testid="job-details"]').count()) await page.click('[data-testid="job-details"]').catch(() => {});
  return out;
}

async function flow(page, beforeAnalyse = null, shoot = false) {
  const t = {};
  let t0 = Date.now();
  await page.click("#tab-data");
  await page.setInputFiles('[data-testid="file-input"]', { name: "webprint-config.json", mimeType: "application/json", buffer: fs.readFileSync(CONFIG) });
  await page.waitForSelector(".wp-toast:has-text('Configuration from webprint-config.json applied')", { timeout: 30000 });
  const base = card(page, "Baseline");
  await base.locator("label:has-text('Name') input").fill("e2e");
  await base.locator("label:has-text('From (UTC)') input").fill(BASELINE[0]);
  await base.locator("label:has-text('To (UTC)') input").fill(BASELINE[1]);
  await base.locator("button:has-text('Plan')").click();
  await settle(page, "plan");
  const planText = (await page.textContent('[data-testid="plan"]')).replace(/\s+/g, " ").trim();
  t.plan_ms = Date.now() - t0;
  t0 = Date.now();
  await base.locator("button:has-text('Build')").click();
  await settle(page, "build baseline");
  t.baseline_ms = Date.now() - t0;
  const an = card(page, "Analyse");
  t0 = Date.now();
  await an.locator("button", { hasText: /^Tune$/ }).click();
  await settle(page, "tune");
  await an.locator("button:has-text('Apply suggested threshold')").click();
  await settle(page, "apply threshold");
  t.tune_ms = Date.now() - t0;
  // the targeted run goes between Apply and the full Analyse: Python's `ir run --target-ip` is
  // baseline -> tune --apply -> targeted detect, and a targeted run never changes the state
  const mid = beforeAnalyse ? await beforeAnalyse() : null;
  await page.click("#tab-data");
  await an.locator("label:has-text('From (UTC)') input").fill(LIVE[0]);
  await an.locator("label:has-text('To (UTC)') input").fill(LIVE[1]);
  t0 = Date.now();
  await an.locator("button:has-text('Analyse')").click();
  const job = shoot ? await jobPanelShot(page) : null;
  await settle(page, "analyse");
  t.detect_ms = Date.now() - t0;
  const out = await page.evaluate(async () => {
    const c = window.__webprint.client;
    const runs = await c.call("runs");
    const runId = runs[0].runId;
    const [canon, status, fetch, diag, store] = await Promise.all([c.call("exportRun", { runId, format: "canonical" }), c.call("status"),
      c.call("lastFetch"), c.call("irDiagnostics"), c.call("storeStats")]);
    return { runId, text: canon.text, ladder: status.ladder, storage: status.storage, fetch, diag, store };
  });
  return { t, planText, mid, job, ...out };
}

/** The targeted run (22.9): Data -> Analyse one IP over the live day; the banner, FULL CHAIN, the report. */
async function targetFlow(page, shoot = true) {
  await page.click("#tab-data");
  const tc = page.locator('[data-testid="target-card"]');
  await tc.locator('[data-testid="target-ips"]').fill(TARGET);
  await tc.locator("label:has-text('From (UTC)') input").fill(LIVE[0]);
  await tc.locator("label:has-text('To (UTC)') input").fill(LIVE[1]);
  const learnOff = await tc.locator('[data-testid="target-learn"]').isDisabled();
  await page.waitForSelector('[data-testid="target-analyse"]:not([disabled])', { timeout: 30000 });
  const shots = [];
  await tc.scrollIntoViewIfNeeded();
  await page.evaluate(() => { document.activeElement?.blur?.(); document.querySelectorAll(".wp-toast").forEach((el) => el.click()); document.getElementById("wp-target-card")?.scrollIntoView({ block: "center" }); });
  await page.waitForTimeout(500);
  if (shoot) {
    shots.push(path.join(SHOTS, "screenshot-data-target.png"));
    await dismissJobs(page); await page.screenshot({ path: shots[shots.length - 1] });
  }
  // "Use baseline" (22.12): on with a baseline loaded; off shows the no-baseline note
  // (screenshot-data-use-baseline); back on for the run, which must equal Python's targeted run
  const useB = tc.locator('[data-testid="target-baseline"]');
  const useBaseline = { present: (await useB.count()) === 1 };
  if (useBaseline.present) {
    useBaseline.on = await useB.isChecked();
    useBaseline.enabled = !(await useB.isDisabled());
    await useB.uncheck();
    await page.waitForSelector('[data-testid="target-nobaseline"]', { timeout: 10000 }).catch(() => {});
    useBaseline.note = (await tc.locator('[data-testid="target-nobaseline"]').count()) ? (await tc.locator('[data-testid="target-nobaseline"]').textContent()).replace(/\s+/g, " ").trim() : "";
    if (shoot) {
      await page.evaluate(() => { document.activeElement?.blur?.(); document.getElementById("wp-target-card")?.scrollIntoView({ block: "center" }); });
      await page.waitForTimeout(400);
      shots.push(path.join(SHOTS, "screenshot-data-use-baseline.png"));
      await dismissJobs(page); await page.screenshot({ path: shots[shots.length - 1] });
    }
    await useB.check();
    useBaseline.restored = (await useB.isChecked()) && (await tc.locator('[data-testid="target-nobaseline"]').count()) === 0;
  }
  const t0 = Date.now();
  await tc.locator('[data-testid="target-analyse"]').click();
  await settle(page, "targeted analyse");
  const ms = Date.now() - t0;
  await page.waitForSelector('[data-testid="target-banner"]', { timeout: 60000 });
  // the run opens in Investigate on the target: its summary and the campaign's FULL CHAIN
  await page.waitForSelector('[data-testid="inv-summary"]', { timeout: 60000 });
  await page.waitForTimeout(1500);
  const invFullChain = (await page.locator('[data-testid="inv-full-chain"]').count()) > 0;
  const invText = (await page.textContent("main")).replace(/\s+/g, " ");
  await page.evaluate(() => { document.querySelectorAll(".wp-toast").forEach((el) => el.click()); window.scrollTo(0, 0); });
  await page.waitForTimeout(500);
  if (shoot) {
    shots.push(path.join(SHOTS, "screenshot-investigate-target.png"));
    await dismissJobs(page); await page.screenshot({ path: shots[shots.length - 1] });
  }
  const tabs = await page.$$eval(".wp-tab", (ts) => ts.map((t) => t.id.replace(/^tab-/, "")));
  const missing = [];
  for (const tab of tabs) {
    await page.click(`#tab-${tab}`);
    await page.waitForTimeout(300);
    if (!(await page.locator('[data-testid="target-banner"]').count())) missing.push(tab);
  }
  await page.click("#tab-campaigns");
  await page.waitForTimeout(800);
  const fullChain = /FULL/.test(await page.textContent("main"));
  if (shoot) await dismissJobs(page); await page.screenshot({ path: path.join(OUT, "targeted-campaigns.png") });
  const out = await page.evaluate(async () => {
    const c = window.__webprint.client;
    const runs = await c.call("runs");
    const runId = runs[0].runId;
    const [canon, fetch] = await Promise.all([c.call("exportRun", { runId, format: "canonical" }), c.call("lastFetch")]);
    return { text: canon.text, target: runs[0].target, fetch: { slices: fetch?.slices?.length, rows: fetch?.rows, bytes: fetch?.bytes, target: fetch?.target } };
  });
  // the Assets tab on the targeted run: its table against the targeted report's assets block
  const assets = await assetsFlow(page, JSON.parse(out.text));
  return { ms, learnOff, useBaseline, missing, fullChain, invFullChain, invHasIp: invText.includes(TARGET), shots, assets, banner: (await page.textContent('[data-testid="target-banner"]')).replace(/\s+/g, " ").trim(), ...out };
}

async function screenshots(page, report) {
  const shot = async (name) => {
    // transient notifications are dismissed so they do not cover the view
    await page.evaluate(() => document.querySelectorAll(".wp-toast").forEach((el) => el.click()));
    await page.waitForTimeout(150);
    const f = path.join(SHOTS, `screenshot-${name}.png`); await dismissJobs(page); await page.screenshot({ path: f }); return f;
  };
  const quiet = async (ms = 1200) => {
    await page.waitForFunction(() => !document.querySelector("main")?.textContent.includes("Loading\u2026"), null, { timeout: 120000 });
    await page.waitForTimeout(ms);
  };
  const files = [];
  await page.click("#tab-overview"); await quiet(1500);
  files.push(await shot("overview"));
  await page.click("#tab-anomalies"); await quiet();
  await page.locator(".wp-vt .wp-vt-row").first().click();
  await page.waitForFunction(() => /Fingerprint|Signals|Recommended/.test(document.querySelector("main")?.textContent || ""), null, { timeout: 60000 });
  await page.evaluate(() => document.querySelectorAll(".wp-vt").forEach((el) => { el.scrollLeft = 0; }));
  await page.waitForTimeout(800);
  files.push(await shot("anomalies"));
  await page.click("#tab-patterns"); await quiet();
  files.push(await shot("patterns"));
  await page.click('.wp-seg button:has-text("Archetype map")');
  await page.waitForSelector(".wp-mapwrap canvas", { timeout: 120000 });
  await quiet(2500);
  files.push(await shot("patterns-archetype-map"));
  await page.click('.wp-seg button:has-text("Emerging, vanished, drift")'); await quiet();
  files.push(await shot("patterns-emerging"));
  // the campaign with the longest kill chain, then its kill chain card
  const best = (report.campaigns || []).map((c) => ({ id: c.id, n: (c.kill_chain?.stages || []).length, full: !!c.kill_chain?.full_chain }))
    .sort((a, b) => (b.full - a.full) || (b.n - a.n))[0];
  await page.click("#tab-campaigns"); await quiet(1500);
  files.push(await shot("campaigns"));
  if (best) {
    await page.locator(".wp-vt .wp-vt-row", { hasText: best.id }).first().click();
    const kc = page.locator("section.wp-card", { has: page.locator("h2", { hasText: `Campaign ${best.id}` }) });
    await kc.waitFor({ timeout: 30000 });
    await kc.scrollIntoViewIfNeeded();
    await page.evaluate(() => window.scrollBy(0, -80));
    await page.waitForTimeout(800);
    files.push(await shot("campaigns-kill-chain"));
  }
  await page.click("#tab-graph"); await quiet(1000);
  await page.waitForFunction(() => document.querySelector("main canvas, main table"), null, { timeout: 120000 });
  await page.waitForTimeout(4000);
  files.push(await shot("graph"));
  await page.click("#tab-data"); await quiet();
  files.push(await shot("data"));
  await page.click("#tab-settings"); await quiet();
  // fill the benchmark column (a forced rung skips the start-up benchmark; the rung stays)
  await page.locator("button:has-text('Re-run benchmark')").click();
  await settle(page, "benchmark", 300000);
  await page.evaluate(() => window.scrollTo(0, 0));
  await page.waitForTimeout(800);
  files.push(await shot("settings-capabilities"));
  return files;
}

/**
 * Asset engagement (DESIGN.md 27, splunk/DESIGN.md 25) on a run: the Assets tab against the
 * run's report.assets through the UI's own model (splunk/ui/src/ui/model/assets.js): the caption
 * counts, one strip row per report row, and the Table view's cells (outcome, requests) and exact
 * "other" equal the report's. With `shots`, screenshots 19 (dark chart), 20 (light chart) and 21
 * (dark Table with the 203.0.113.150 x contoso-fd detail pinned); the theme is restored after.
 */
async function assetsFlow(page, report, { shots = false } = {}) {
  const { pathToFileURL } = require("node:url");
  const A = await import(pathToFileURL(path.join(ROOT, "splunk/ui/src/ui/model/assets.js")).href);
  const m = A.assetsModel(report);
  const out = { available: m.available, shots: [], stripBad: [], stripVals: [] };
  await page.click("#tab-assets");
  await page.waitForSelector('[data-testid="assets-view"]', { timeout: 60000 });
  if (!m.available || m.reason) {
    out.reason = m.reason || m.why;
    out.shown = 0;
    return out;
  }
  // the "Anomalous IPs only" toggle starts unchecked for every run: every column is shown
  const anomalousOnly = false;
  const shown = A.shownColumns(m, anomalousOnly);
  const other = A.otherColumn(m, shown);
  out.rows = m.rows.length; out.cols = m.cols.length; out.shown = shown.length; out.cells = m.cells.length;
  out.names = m.rows.map((x) => x.display);
  await page.waitForSelector('[data-testid="asset-chart"]', { timeout: 60000 });
  await page.waitForTimeout(800);
  out.caption = (await page.textContent('[data-testid="asset-caption"]')).replace(/\s+/g, " ").trim();
  out.captionOk = new RegExp(`columns 1\\u2013\\d+ of ${shown.length} shown \\u00b7 ${m.cols.length} in report`).test(out.caption);
  const strip = (await page.textContent('[data-testid="asset-strip"]')).replace(/\s+/g, " ");
  out.stripRows = await page.$$eval('[data-testid="asset-strip"] tbody tr', (rs) => rs.length);
  out.stripMissing = m.rows.filter((x) => !strip.includes(A.midEllipsis(x.display, 18))).map((x) => x.display);
  // the strip's numbers (the per-asset tiles) against the report's rows, by header name
  const F = await import(pathToFileURL(path.join(ROOT, "splunk/ui/src/ui/format.js")).href);
  const st = await page.$eval('[data-testid="asset-strip"] table', (t) => ({
    heads: [...t.querySelectorAll("thead th")].map((h) => h.textContent.trim()),
    rows: [...t.querySelectorAll("tbody tr")].map((tr) => ({ row: +tr.dataset.row, cells: [...tr.children].map((td) => td.textContent.trim()) })),
  }));
  const fmt = (v) => (v === null || v === undefined ? F.DASH : F.fmtNum(v));
  const colOf = (name) => st.heads.indexOf(name);
  out.stripBad = [];
  for (const r of st.rows) {
    const x = m.rows[r.row];
    const want = { IPs: fmt(x.ips), "Anomalous IPs": fmt(x.anomalous_ips), "Blocked\u21922xx IPs": fmt(x.sab_ips) };
    for (const [h, v] of Object.entries(want)) if (colOf(h) < 0 || r.cells[colOf(h)] !== v) out.stripBad.push(`${x.display} ${h}: ${r.cells[colOf(h)]} != ${v}`);
    if (colOf("Risk") < 0 || !r.cells[colOf("Risk")].startsWith(x.risk === null || x.risk === undefined ? F.DASH : String(x.risk))) out.stripBad.push(`${x.display} Risk: ${r.cells[colOf("Risk")]} != ${x.risk}`);
  }
  out.stripVals = st.rows.map((r) => `${m.rows[r.row].display} ${m.rows[r.row].ips}/${m.rows[r.row].anomalous_ips}/${m.rows[r.row].risk}`);
  const clean = async () => {
    await page.evaluate(() => { document.activeElement?.blur?.(); document.querySelectorAll(".wp-toast").forEach((el) => el.click()); window.scrollTo(0, 0); });
    await page.waitForTimeout(400);
  };
  const theme = async (t) => {
    const cur = await page.evaluate(() => document.querySelector(".wp-root")?.getAttribute("data-theme"));
    if (cur !== t) await page.click(`.wp-header button:has-text("${t === "dark" ? "Dark" : "Light"}")`);
    await page.waitForFunction((x) => document.querySelector(".wp-root")?.getAttribute("data-theme") === x, t, { timeout: 5000 });
    await page.waitForTimeout(1200);
  };
  const theme0 = await page.evaluate(() => document.querySelector(".wp-root")?.getAttribute("data-theme"));
  if (shots) {
    await theme("dark"); await clean();
    out.shots.push(path.join(SHOTS, "screenshot-asset-engagement.png"));
    await dismissJobs(page); await page.screenshot({ path: out.shots[out.shots.length - 1] });
    await theme("light"); await clean();
    out.shots.push(path.join(SHOTS, "screenshot-asset-engagement-light.png"));
    await dismissJobs(page); await page.screenshot({ path: out.shots[out.shots.length - 1] });
  }
  // the Table view: exactly the chart's cells (shown columns) and the exact other
  await page.click('.wp-assets .wp-seg[aria-label="View"] button:has-text("Table")');
  await page.waitForSelector('[data-testid="asset-table"]', { timeout: 60000 });
  const got = await page.$$eval('[data-testid="asset-table"] td[data-outcome]', (tds) => tds.map((t) => [+t.dataset.row, +t.dataset.col, +t.dataset.outcome, +t.dataset.requests]).sort((a, b) => a[0] - b[0] || a[1] - b[1]));
  const want = m.cells.filter((c) => shown.includes(c.col)).map((c) => [c.row, c.col, c.outcome, c.requests]).sort((a, b) => a[0] - b[0] || a[1] - b[1]);
  out.tableCells = got.length; out.wantCells = want.length;
  out.cellsOk = JSON.stringify(got) === JSON.stringify(want);
  out.heads = await page.$$eval('[data-testid="asset-table"] thead th[data-col]', (ths) => ths.map((t) => +t.dataset.col));
  out.headsOk = JSON.stringify(out.heads) === JSON.stringify(shown);
  const oth = await page.$$eval('[data-testid="asset-table"] td[data-col="other"]', (tds) => tds.map((t) => [+t.dataset.row, +t.dataset.requests]));
  const othWant = other.map((o, i) => [i, o.requests]).filter(() => oth.length > 0);
  out.otherOk = JSON.stringify(oth) === JSON.stringify(othWant) && (m.targeted || oth.length === m.rows.length) && other.every((o) => o.requests >= 0);
  out.otherReq = other.map((o) => o.requests);
  out.rowHeads = await page.$$eval('[data-testid="asset-table"] th[scope="row"]', (x) => x.length);
  // a pinned cell: 203.0.113.150 on the first Front Door row
  const ip = "203.0.113.150";
  const col = m.cols.find((c) => c.key === ip);
  const fd = m.rows.find((x) => x.layerName === "frontdoor") || m.rows[0];
  const cell = col && m.cells.find((c) => c.col === col.index && c.row === fd.index);
  if (cell && shown.includes(col.index)) {
    await page.locator(`[data-testid="asset-table"] td[data-row="${fd.index}"][data-col="${col.index}"]`).click();
    await page.waitForSelector('[data-testid="asset-detail"]', { timeout: 30000 });
    out.detail = (await page.textContent('[data-testid="asset-detail"]')).replace(/\s+/g, " ");
    out.detailWant = `${ip} \u00d7 ${fd.display} \u2014 ${A.OUTCOME_LABEL[cell.outcome]}`;
    const flat = out.detail.replace(/\s+/g, "");
    out.detailOk = out.detail.includes(out.detailWant) && flat.includes(`Requests${Number(cell.requests).toLocaleString("en-US")}`);
    out.portal = await page.$$eval('[data-testid="asset-portal"]', (as) => as.map((a) => [a.href, a.rel]));
    if (shots) {
      await theme("dark"); await clean();
      out.shots.push(path.join(SHOTS, "screenshot-asset-detail.png"));
      await dismissJobs(page); await page.screenshot({ path: out.shots[out.shots.length - 1] });
    }
  }
  await page.click('.wp-assets .wp-seg[aria-label="View"] button:has-text("Chart")');
  if (theme0) await theme(theme0);
  return out;
}

/** The header search on the full run (22.8): "/" focuses the box, Enter opens Investigate. */
/**
 * Two-axis classification (DESIGN.md 13.14 I) on the full run: the Overview matrix equals
 * report.classify.counts.matrix, a cell filters Anomalies to exactly that many sessions, the
 * Anomalies table shows the attack tier of each row, Investigate of TARGET shows the statement of
 * its riskiest session, Campaigns and Threat IPs show the Execution column, Assets the per-host
 * table of the UI's own model; screenshots 28-31.
 */
async function classifyFlow(page, report, ip) {
  const { pathToFileURL } = require("node:url");
  const A = await import(pathToFileURL(path.join(ROOT, "splunk/ui/src/ui/model/assets.js")).href);
  const cl = report.classify || null;
  const out = { present: !!cl, shots: [] };
  if (!cl) return out;
  const shot = async (name, locator = null) => {
    await page.evaluate(() => document.querySelectorAll(".wp-toast").forEach((el) => el.click()));
    await page.waitForTimeout(400);
    const f = path.join(SHOTS, `screenshot-${name}.png`);
    await dismissJobs(page);
    if (locator) await locator.screenshot({ path: f }); else await dismissJobs(page); await page.screenshot({ path: f });
    out.shots.push(f);
  };
  const mx = cl.counts.matrix;
  await page.click("#tab-overview");
  await page.waitForSelector('[data-testid="cls-matrix"]', { timeout: 60000 });
  out.cells = await page.$$eval('[data-testid="cls-matrix"] tbody tr', (trs) => trs.map((tr) => [...tr.querySelectorAll("td")].map((td) => Number(td.textContent.replace(/,/g, "")))));
  out.matrixOk = JSON.stringify(out.cells) === JSON.stringify(mx.cells);
  out.unknown = (await page.textContent('[data-testid="cls-unknown-ge-medium"]')).replace(/\s+/g, " ");
  out.unknownOk = out.unknown.includes(`${cl.unknown.attack_ge_medium.pct}%`);
  out.ai = (await page.textContent('[data-testid="cls-ai-tile"]')).replace(/\s+/g, " ");
  out.aiOk = out.ai.includes(`(host telemetry)${(cl.counts.ai?.confirmed ?? 0).toLocaleString("en-US")}`);
  const card = page.locator("section.wp-card", { has: page.locator('[data-testid="cls-matrix"]') });
  await card.scrollIntoViewIfNeeded();
  await shot("classification-overview", card);
  // a matrix cell (the first non-empty one with attack above none) filters Anomalies to it
  let ri = -1, ci = -1;
  mx.cells.forEach((row, i) => row.forEach((n, j) => { if (ri < 0 && n > 0 && mx.rows[i] !== "none") { ri = i; ci = j; } }));
  out.cell = ri >= 0 ? `${mx.rows[ri]} x ${mx.cols[ci]} = ${mx.cells[ri][ci]}` : "none";
  if (ri >= 0) {
    await page.click(`[data-testid="cls-matrix"] tbody tr:nth-child(${ri + 1}) td:nth-of-type(${ci + 1}) button`);
    await page.waitForFunction(() => location.hash === "#anomalies", null, { timeout: 30000 });
    const want = `Sessions (${mx.cells[ri][ci].toLocaleString("en-US")})`;
    out.filterOk = await page.waitForFunction((w) => [...document.querySelectorAll("main h2")].some((h) => h.textContent.startsWith(w)), want, { timeout: 30000 }).then(() => true, () => false);
  }
  await page.click("#tab-overview");
  await page.click("#tab-anomalies");
  await page.waitForSelector("abbr.wp-basis", { timeout: 60000 });
  const first = page.locator(".wp-vt .wp-vt-row").first();
  out.rowText = (await first.textContent()).replace(/\s+/g, " ");
  const top = [...report.anomalies].sort((a, b) => (b.analysis?.risk_score ?? -1) - (a.analysis?.risk_score ?? -1))[0];
  out.rowOk = !!top && out.rowText.includes(top.classification.attack.tier);
  await first.click();
  await page.waitForTimeout(1500);
  await page.evaluate(() => document.querySelectorAll(".wp-vt").forEach((el) => { el.scrollLeft = 0; }));
  await shot("classification-anomalies");
  // Investigate: the statement of the address's riskiest session
  await page.evaluate(() => document.activeElement?.blur?.());
  await page.keyboard.press("/");
  await page.locator('[data-testid="ip-search"]').fill(ip);
  await page.locator('[data-testid="ip-search"]').press("Enter");
  await page.waitForSelector('[data-testid="inv-statement"]', { timeout: 60000 });
  const own = report.anomalies.filter((a) => a.entity === `ip:${ip}` && a.classification?.statement)
    .sort((a, b) => (b.analysis?.risk_score ?? -1) - (a.analysis?.risk_score ?? -1));
  out.statement = (await page.textContent('[data-testid="inv-statement"]')).replace(/\s+/g, " ").trim();
  out.statementOk = own.length > 0 && out.statement.endsWith(own[0].classification.statement);
  await page.evaluate(() => window.scrollTo(0, 0));
  await shot("classification-investigate");
  // Campaigns and Threat IPs: the Execution column
  await page.click("#tab-campaigns");
  out.campaignsOk = await page.waitForSelector('.wp-vt [role="columnheader"][title="Execution"], th:has-text("Execution")', { timeout: 30000 }).then(() => true, () => false);
  await page.click("#tab-ips");
  out.ipsOk = await page.waitForSelector('.wp-vt [role="columnheader"][title="Execution"]', { timeout: 60000 }).then(() => true, () => false);
  // Assets: the per-host table equals the UI model's hostClassify
  const hc = A.hostClassify(report);
  await page.click("#tab-assets");
  await page.waitForSelector('[data-testid="asset-cls"]', { timeout: 60000 });
  out.hostRows = await page.$$eval('[data-testid="asset-cls"] tbody tr', (trs) => trs.map((tr) => [tr.querySelector("th").textContent.trim(), Number(tr.querySelector("td").textContent.replace(/,/g, ""))]));
  out.hostsOk = !!hc && JSON.stringify(out.hostRows) === JSON.stringify(hc.rows.map((h) => [h.host, h.sessions]));
  const ac = page.locator("section.wp-card", { has: page.locator('[data-testid="asset-cls"]') });
  await ac.scrollIntoViewIfNeeded();
  await shot("classification-assets", ac);
  return out;
}

async function searchFlow(page, q) {
  await page.click("#tab-overview");
  await page.waitForTimeout(500);
  await page.evaluate(() => document.activeElement?.blur?.());
  await page.keyboard.press("/");
  const box = page.locator('[data-testid="ip-search"]');
  const focused = await box.evaluate((el) => el === document.activeElement);
  await box.fill(q);
  await box.press("Enter");
  await page.waitForSelector('[data-testid="inv-sessions"]', { timeout: 60000 });
  await page.waitForTimeout(1500);
  // the Sessions card's virtual table (the address's own sessions first, then its network's)
  const table = card(page, "Sessions \\(\\d+\\)").locator(".wp-vt .wp-vt-row");
  const rows = await table.count();
  const rowText = rows ? (await table.first().textContent()) : "";
  const summary = (await page.textContent('[data-testid="inv-summary"]')).replace(/\s+/g, " ").trim();
  const hash = await page.evaluate(() => location.hash);
  await page.evaluate(() => { document.querySelectorAll(".wp-toast").forEach((el) => el.click()); window.scrollTo(0, 0); });
  await page.waitForTimeout(500);
  const shot = path.join(SHOTS, "screenshot-search.png");
  await dismissJobs(page); await page.screenshot({ path: shot });
  return { focused, rows, rowText, summary, hash, shot };
}

/**
 * Threat IPs (splunk/DESIGN.md 23.10) on the full run: the tab's top-IP table lists ARTEX
 * 203.0.113.150 (801 requests), the Azure resources card shows the estate's resource ids, and
 * the row opens Investigate with the Metrics card (FULL CHAIN, its resources with portal links).
 */
async function threatIpsFlow(page, report) {
  const ip = "203.0.113.150";
  await page.click("#tab-ips");
  await page.waitForSelector('[data-testid="ips-tiles"]', { timeout: 60000 });
  // the headline tiles as shown, against report.ips.totals
  const tiles = await page.$$eval('[data-testid="ips-tiles"] .wp-tile', (ts) => Object.fromEntries(ts.map((t) => [t.querySelector(".label")?.textContent.trim(), t.querySelector(".value")?.textContent.trim()])));
  const t = report.ips?.totals || {};
  const n = (x) => (x === null || x === undefined ? "\u2014" : Number(x).toLocaleString("en-US"));
  const tileWant = { "Unique IPs": n(t.ips), "Likely malicious": n(t.likely_malicious), "New vs baseline": n(t.baseline?.new), "Requests": n(t.requests),
    "Malicious blocked": `${n(t.malicious_blocked)}/${n(t.likely_malicious)}`, "2xx/3xx after a block": n(t.success_after_block) };
  const tileBad = Object.entries(tileWant).filter(([k, v]) => tiles[k] !== v).map(([k, v]) => `${k}: shown ${tiles[k]}, report ${v}`);
  await page.fill('[data-testid="ips-filter"]', ip);
  await page.waitForFunction((a) => [...document.querySelectorAll('.wp-vt[aria-label="Top IPs"] .wp-vt-row')].some((r) => r.textContent.includes(a)), ip, { timeout: 60000 });
  const rowText = (await page.locator('.wp-vt[aria-label="Top IPs"] .wp-vt-row').first().textContent()).replace(/\s+/g, " ");
  const resText = (await page.locator('[data-testid="ips-res-table"], [data-testid="ips-res-empty"]').first().textContent()).replace(/\s+/g, " ");
  const want = (report.ips?.totals?.resources?.rows || []).map((x) => x.name).filter(Boolean);
  const shot = path.join(SHOTS, "screenshot-threat-ips.png");
  await page.fill('[data-testid="ips-filter"]', "");
  await page.fill('[data-testid="ip-search"]', "").catch(() => {});
  await page.waitForTimeout(600);
  await page.evaluate(() => { document.activeElement?.blur?.(); document.querySelectorAll(".wp-toast").forEach((el) => el.click()); window.scrollTo(0, 0); });
  await page.waitForTimeout(300);
  await dismissJobs(page); await page.screenshot({ path: shot });
  await page.fill('[data-testid="ips-filter"]', ip);
  await page.waitForTimeout(600);
  await page.locator('.wp-vt[aria-label="Top IPs"] .wp-vt-row').first().click();
  await page.waitForSelector('[data-testid="ip-metrics-kv"]', { timeout: 60000 });
  const metrics = (await page.textContent('[data-testid="ip-metrics"]')).replace(/\s+/g, " ");
  const metricsShot = path.join(SHOTS, "screenshot-ip-metrics.png");
  await page.evaluate(() => { document.activeElement?.blur?.(); document.querySelectorAll(".wp-toast").forEach((el) => el.click()); });
  await page.locator("#ip-metrics").scrollIntoViewIfNeeded();
  await page.waitForTimeout(300);
  await dismissJobs(page);
  await page.locator("#ip-metrics").screenshot({ path: metricsShot });
  const links = await page.$$eval('[data-testid="ip-metrics-resources"] a', (as) => as.map((a) => a.href));
  const row = (report.ips?.rows || []).find((x) => x.ip === ip) || null;
  const mitre = [...new Set((row?.attacks || []).flatMap((a) => a.mitre || []))].sort();
  const firstMitre = (row?.attacks || []).find((a) => a.mitre?.length)?.mitre[0] || null;
  return { rowText, resText, want, metrics, links, row, shot, metricsShot, tiles, tileWant, tileBad, mitre, firstMitre,
    fullChain: await page.locator('[data-testid="ip-metrics-full-chain"]').count() > 0 };
}

/**
 * The per-IP time lapse and the graph filters (splunk/DESIGN.md 23.14, 13.5) on the full run,
 * from Investigate on 203.0.113.150 where threatIpsFlow leaves the page: the Investigate card
 * (chart, then table), the Threat IPs drawer, the Graph filter bar (Likely malicious, Dim,
 * "n of N" in the status line) and the Graph Table view; screenshots 35-39.
 */
async function timelapseFlow(page, report) {
  const ip = "203.0.113.150";
  const shots = [];
  const quiet = async () => {
    await page.evaluate(() => { document.activeElement?.blur?.(); document.querySelectorAll(".wp-toast").forEach((el) => el.click()); });
    await page.waitForTimeout(400);
    await dismissJobs(page);
  };
  const row = (report.ips?.rows || []).find((x) => x.ip === ip) || null;
  const out = { timeline: !!row?.timeline, shots };
  // the Investigate card: the chart, then the table with the cursor on a bucket
  const tlCard = page.locator("#ip-timelapse");
  await page.waitForSelector('#ip-timelapse [data-testid="tl-chart"]', { timeout: 60000 });
  await page.waitForTimeout(1200);
  out.cardSummary = (await page.textContent('#ip-timelapse [data-testid="tl-summary"]')).replace(/\s+/g, " ").trim();
  await tlCard.scrollIntoViewIfNeeded();
  await quiet();
  shots.push(path.join(SHOTS, "screenshot-ip-timelapse.png"));
  await tlCard.screenshot({ path: shots[shots.length - 1] });
  await page.click('#ip-timelapse .wp-seg[aria-label="Time lapse view"] button:has-text("Table")');
  await page.waitForSelector(`#ip-timelapse .wp-vt[aria-label="Time lapse buckets of ${ip}"] .wp-vt-row`, { timeout: 30000 });
  for (let k = 0; k < 3; k++) await page.locator('#ip-timelapse button[aria-label="Step forward"]').click();
  await page.waitForSelector('#ip-timelapse .wp-vt-row[aria-current="true"]', { timeout: 10000 });
  out.tableRows = await page.locator(`#ip-timelapse .wp-vt[aria-label="Time lapse buckets of ${ip}"] .wp-vt-row`).count();
  await tlCard.scrollIntoViewIfNeeded();
  await quiet();
  shots.push(path.join(SHOTS, "screenshot-ip-timelapse-table.png"));
  await tlCard.screenshot({ path: shots[shots.length - 1] });
  await page.click('#ip-timelapse .wp-seg[aria-label="Time lapse view"] button:has-text("Chart")');
  // the Threat IPs drawer from the row's time lapse button
  await page.click("#tab-ips");
  await page.waitForSelector('[data-testid="ips-tiles"]', { timeout: 60000 });
  await page.fill('[data-testid="ips-filter"]', "");
  const vt = '.wp-vt[aria-label="Top IPs"]';
  await page.waitForFunction((a) => [...document.querySelectorAll(`.wp-vt[aria-label="Top IPs"] .wp-vt-row`)].some((r) => r.textContent.includes(a)), ip, { timeout: 60000 });
  await page.evaluate(() => window.scrollTo(0, 0));
  await page.locator(`${vt} .wp-vt-row`, { hasText: ip }).first().locator('[data-testid="ips-timelapse"]').click();
  await page.waitForSelector('[data-testid="ip-drawer"] [data-testid="tl-chart"]', { timeout: 60000 });
  out.drawerHash = await page.evaluate(() => location.hash);
  out.drawerSummary = (await page.textContent('[data-testid="ip-drawer"] [data-testid="tl-summary"]')).replace(/\s+/g, " ").trim();
  for (let k = 0; k < 4; k++) await page.locator('[data-testid="ip-drawer"] button[aria-label="Step forward"]').click();
  await page.waitForTimeout(1200);
  await page.evaluate(() => document.querySelectorAll(".wp-toast").forEach((el) => el.click()));
  await dismissJobs(page);
  shots.push(path.join(SHOTS, "screenshot-threat-ips-timelapse.png"));
  await page.screenshot({ path: shots[shots.length - 1] });
  await page.keyboard.press("Escape");
  await page.waitForSelector('[data-testid="ip-drawer"]', { state: "detached", timeout: 10000 });
  out.closedHash = await page.evaluate(() => location.hash);
  // the Graph: Likely malicious, the filter panel open, Dim; the status line says "n of N"
  const STATUS = '[data-testid="graph-status"]';
  await page.click("#tab-graph");
  await page.waitForSelector(".wp-graph canvas", { timeout: 120000 });
  await page.waitForFunction((s) => /^Showing/.test(document.querySelector(s)?.textContent || ""), STATUS, { timeout: 120000 });
  out.statusAll = (await page.textContent(STATUS)).trim();
  await page.click('[data-testid="graph-preset-malicious"]');
  await page.waitForFunction(([s, t]) => (document.querySelector(s)?.textContent || "").trim() !== t, [STATUS, out.statusAll], { timeout: 60000 });
  await page.click('[data-testid="graph-filters-toggle"]');
  await page.waitForSelector("#wp-graph-filters");
  await page.click('#wp-graph-filters .wp-seg[aria-label="Filtered-out nodes"] button:has-text("Dim")');
  await page.waitForFunction((s) => /^Highlighting/.test(document.querySelector(s)?.textContent || ""), STATUS, { timeout: 60000 });
  out.statusDim = (await page.textContent(STATUS)).trim();
  // the panel closed again: the filter bar, the status line and the dimmed graph in one view
  await page.click('[data-testid="graph-filters-toggle"]');
  await page.waitForSelector("#wp-graph-filters", { state: "detached", timeout: 10000 }).catch(() => {});
  await page.waitForTimeout(3000);
  await page.evaluate(() => window.scrollTo(0, 0));
  await quiet();
  shots.push(path.join(SHOTS, "screenshot-graph-filters.png"));
  await page.screenshot({ path: shots[shots.length - 1] });
  // the Table view of the filtered graph (Hide: the shown nodes only)
  await page.click('[data-testid="graph-filters-toggle"]');
  await page.waitForSelector("#wp-graph-filters");
  await page.click('#wp-graph-filters .wp-seg[aria-label="Filtered-out nodes"] button:has-text("Hide")');
  await page.waitForFunction((s) => /^Showing/.test(document.querySelector(s)?.textContent || ""), STATUS, { timeout: 60000 });
  await page.click('[data-testid="graph-filters-toggle"]');
  await page.click('.wp-seg[aria-label="Show as"] button:has-text("Table")');
  await page.waitForSelector('[data-testid="graph-table"], main .wp-vt .wp-vt-row', { timeout: 60000 });
  await page.waitForTimeout(1200);
  out.statusTable = (await page.textContent(STATUS)).trim();
  await page.evaluate(() => window.scrollTo(0, 0));
  await quiet();
  shots.push(path.join(SHOTS, "screenshot-graph-table.png"));
  await page.screenshot({ path: shots[shots.length - 1] });
  // back to the plain graph for the flows after this one
  await page.click('.wp-seg[aria-label="Show as"] button:has-text("Graph")');
  await page.click('[data-testid="graph-preset-malicious"]');
  await page.waitForFunction(([s, t]) => (document.querySelector(s)?.textContent || "").trim() === t, [STATUS, out.statusAll], { timeout: 60000 }).catch(() => {});
  return out;
}

/** CISA ARTEX indicators on the full run (design 5, 11.7): Threat IPs tile and badge, the
 * session panel's indicator list, the Settings rule card; screenshots of the three. */
async function cisaFlow(page, report) {
  const clean = async () => {
    await page.evaluate(() => { document.activeElement?.blur?.(); document.querySelectorAll(".wp-toast").forEach((el) => el.click()); });
    await page.waitForTimeout(300);
  };
  const out = { shots: [] };
  const rc = report.cisa || {};
  const tc = report.ips?.totals?.cisa || {};
  out.wantIds = (rc.indicators || []).map((x) => x.id);
  out.matchIps = (report.ips?.rows || []).filter((r) => r.cisa).map((r) => r.ip).sort();
  // Threat IPs: the tile, the filter, the badge, the totals line
  await page.click("#tab-ips");
  await page.waitForSelector('[data-testid="ips-tiles"]', { timeout: 60000 });
  await page.fill('[data-testid="ips-filter"]', "");
  out.tile = (await page.locator('.wp-tile:has-text("CISA ARTEX indicator") .value').first().textContent()).trim();
  await page.click('.wp-tile[role=button]:has-text("CISA ARTEX indicator")');
  await page.waitForFunction((n) => Number(document.querySelector('.wp-vt[aria-label="Top IPs"]')?.getAttribute("aria-rowcount")) - 1 === n, out.matchIps.length, { timeout: 60000 });
  out.rows = await page.$$eval('.wp-vt[aria-label="Top IPs"] .wp-vt-row', (rs) => rs.map((r) => r.textContent.replace(/\s+/g, " ")));
  out.badge = await page.getAttribute('.wp-vt[aria-label="Top IPs"] [data-testid="cisa-badge"]', "data-strength");
  out.badgeLabel = await page.getAttribute('.wp-vt[aria-label="Top IPs"] [data-testid="cisa-badge"]', "aria-label");
  out.totals = (await page.textContent('[data-testid="ips-cisa-totals"]')).replace(/\s+/g, " ");
  await clean();
  await page.evaluate(() => window.scrollTo(0, 0));
  await page.waitForTimeout(500);
  out.shots.push(path.join(SHOTS, "screenshot-cisa-threat-ips.png"));
  await dismissJobs(page); await page.screenshot({ path: out.shots[out.shots.length - 1] });
  out.tileWant = Number(tc.ips_matching || 0).toLocaleString("en-US");
  // Anomalies: the CISA IOC filter, the session panel's indicators
  await page.click("#tab-anomalies");
  await page.waitForSelector('[data-testid="anom-cisa"]', { timeout: 60000 });
  await page.selectOption('[data-testid="anom-cisa"]', "any");
  out.anomWant = (report.anomalies || []).filter((a) => a.cisa).length;
  await page.waitForFunction((k) => Number(document.querySelector('.wp-vt[aria-label="Anomalies"]')?.getAttribute("aria-rowcount")) - 1 === k, out.anomWant, { timeout: 60000 });
  await page.locator('.wp-vt[aria-label="Anomalies"] .wp-vt-row[aria-rowindex="2"]').focus();
  await page.keyboard.press("Enter");
  await page.waitForSelector('[data-testid="cisa-section"]', { timeout: 60000 });
  out.section = (await page.textContent('[data-testid="cisa-section"]')).replace(/\s+/g, " ");
  out.links = await page.$$eval('[data-testid="cisa-indicators"] a', (as) => as.map((a) => a.href));
  await clean();
  await page.locator('[data-testid="cisa-section"]').scrollIntoViewIfNeeded();
  await page.evaluate(() => window.scrollBy(0, 120));
  await page.waitForTimeout(500);
  out.shots.push(path.join(SHOTS, "screenshot-cisa-session.png"));
  await dismissJobs(page); await page.screenshot({ path: out.shots[out.shots.length - 1] });
  // Settings: the rule card
  await page.click("#tab-settings");
  await page.waitForSelector('[data-testid="cisa-provenance"]', { timeout: 60000 });
  out.sha = (await page.textContent('[data-testid="cisa-sha256"]')).trim();
  out.status = (await page.textContent('[data-testid="cisa-status"]')).replace(/\s+/g, " ");
  out.provenance = (await page.textContent('[data-testid="cisa-provenance"]')).replace(/\s+/g, " ");
  out.notObservable = (await page.$$('[data-testid="cisa-not-observable"] li')).length;
  await clean();
  await page.locator("#cisa-rules").scrollIntoViewIfNeeded();
  await page.evaluate(() => { const el = document.getElementById("cisa-rules"); if (el) window.scrollTo(0, el.getBoundingClientRect().top + window.scrollY - 95); });
  await page.waitForTimeout(500);
  out.shots.push(path.join(SHOTS, "screenshot-cisa-rules.png"));
  await dismissJobs(page); await page.screenshot({ path: out.shots[out.shots.length - 1] });
  return out;
}

/** The extra fixture's report (cisa_fixture.py, Python = JS) opened through the Data view's file
 * input: the Anomalies CISA filter count, the Threat IPs tile and every indicator id of the report
 * in the Settings card's open-run totals or a session panel. */
async function cisaFixtureFlow(page, file) {
  const rep = JSON.parse(fs.readFileSync(file, "utf8"));
  await page.click("#tab-data");
  await page.setInputFiles('[data-testid="file-input"]', { name: "report_fixture_py.json", mimeType: "application/json", buffer: fs.readFileSync(file) });
  await page.waitForSelector(".wp-toast:has-text('Opened report_fixture_py.json')", { timeout: 120000 });
  const out = { ids: (rep.cisa?.indicators || []).map((x) => x.id), anomWant: (rep.anomalies || []).filter((a) => a.cisa).length,
    tileWant: Number(rep.ips?.totals?.cisa?.ips_matching || 0).toLocaleString("en-US") };
  await page.click("#tab-anomalies");
  await page.waitForSelector('[data-testid="anom-cisa"]', { timeout: 60000 });
  await page.selectOption('[data-testid="anom-cisa"]', "any");
  await page.waitForFunction((k) => Number(document.querySelector('.wp-vt[aria-label="Anomalies"]')?.getAttribute("aria-rowcount")) - 1 === k, out.anomWant, { timeout: 60000 });
  out.anomShown = out.anomWant;
  // every anomaly's panel: the ids it lists, against the report
  const seen = new Set();
  let prev = "";
  for (let i = 0; i < out.anomWant; i++) {
    await page.locator(`.wp-vt[aria-label="Anomalies"] .wp-vt-row[aria-rowindex="${i + 2}"]`).focus();
    await page.keyboard.press("Enter");
    await page.waitForSelector('[data-testid="cisa-section"]', { timeout: 60000 });
    // the panel of the previous row is still open until the new one renders
    await page.waitForFunction((p) => (document.querySelector('[data-testid="cisa-section"]')?.textContent || "") !== p, prev, { timeout: 5000 }).catch(() => {});
    await page.waitForTimeout(300);
    const txt = await page.textContent('[data-testid="cisa-section"]');
    prev = txt;
    for (const id of out.ids) if (txt.includes(`${id.split(":")[1]}`) && txt.includes(id)) seen.add(id);
  }
  out.sessionIds = [...seen];
  const anomIds = new Set((rep.anomalies || []).flatMap((a) => (a.cisa?.ids || []).map((x) => x.split("@")[0])));
  out.anomIds = [...anomIds];
  out.missingInPanels = out.anomIds.filter((x) => !seen.has(x));
  await page.click("#tab-ips");
  await page.waitForSelector('[data-testid="ips-tiles"]', { timeout: 60000 });
  out.tile = (await page.locator('.wp-tile:has-text("CISA ARTEX indicator") .value').first().textContent().catch(() => "")).trim();
  await page.click("#tab-settings");
  await page.waitForSelector('[data-testid="cisa-status"]', { timeout: 60000 });
  out.status = (await page.textContent('[data-testid="cisa-status"]')).replace(/\s+/g, " ");
  out.shot = path.join(OUT, "cisa-fixture-settings.png");
  await dismissJobs(page); await page.screenshot({ path: out.shot });
  return out;
}

/**
 * The memory preflight (splunk/PERFORMANCE.md "Memory guard") on the live day: the tab's budget
 * is set (setMemBudget, what Settings' memory field does) halfway between the estimate without
 * the window and with it, so
 * Analyse is refused before any fetch and the dialog lists the choices; screenshot-memory-preflight.
 * Close; the budget goes back to the device default. Nothing is analysed, the runs are unchanged.
 */
async function memoryFlow(page) {
  await page.click("#tab-data");
  const an = card(page, "Analyse");
  await an.locator("label:has-text('From (UTC)') input").fill(LIVE[0]);
  await an.locator("label:has-text('To (UTC)') input").fill(LIVE[1]);
  const pre = await page.evaluate(async (w) => {
    const c = window.__webprint.client;
    const [a, b] = w.map((x) => Date.parse(`${x}:00Z`) / 1000);
    const runs = (await c.call("runs")).length;
    const plan = await c.call("planIr", { purpose: "live", earliest: a, latest: b, extras: true });
    const mem = await c.call("memEstimate", { plan, learn: false, detail: true, baseline: true });
    // the budget between the estimate without the window (the baseline, the engine) and with it
    const est0 = (await c.call("memEstimate", { learn: false, detail: true, baseline: true })).est;
    const budget = await c.call("setMemBudget", { budgetGB: (est0 + (mem.est - est0) / 2) / 2 ** 30 });
    return { runs, est: mem.est, est0, verdict: mem.verdict, budget: budget.bytes ?? budget };
  }, LIVE);
  const out = { ...pre };
  try {
    await an.locator("button", { hasText: /^Analyse$/ }).click();
    const g = page.locator('[data-testid="mem-guard"]').first();
    await g.waitFor({ timeout: 120000 });
    await settle(page, "memory preflight");
    out.why = (await g.locator('[data-testid="mem-guard-why"]').textContent()).replace(/\s+/g, " ").trim();
    out.options = await g.locator('[data-testid^="mem-opt-"]').evaluateAll((els) => els.map((e) => e.dataset.testid));
    await page.evaluate(() => { document.activeElement?.blur?.(); document.querySelectorAll(".wp-toast").forEach((el) => el.click()); document.querySelector('[data-testid="mem-guard"]')?.scrollIntoView({ block: "start" }); window.scrollBy(0, -140); });
    await page.waitForTimeout(500);
    out.fits = await g.evaluate((el) => { const r = el.getBoundingClientRect(); return el.scrollWidth <= el.clientWidth + 1 && r.left >= 0 && r.right <= innerWidth + 0.5; });
    out.shot = path.join(SHOTS, "screenshot-memory-preflight.png");
    await dismissJobs(page); await page.screenshot({ path: out.shot });
    await g.locator('[data-testid="mem-close"]').click();
    out.closed = (await page.locator('[data-testid="mem-guard"]').count()) === 0;
  } finally {
    await page.evaluate(() => window.__webprint.client.call("setMemBudget", { budgetGB: null }));
  }
  out.runsAfter = (await page.evaluate(() => window.__webprint.client.call("runs"))).length;
  return out;
}

/** The page's "Copy LLM prompt" text for every anomaly against `python -m webprint.promptexport`. */
async function promptParity(page) {
  const { execFileSync } = require("node:child_process");
  let want;
  try {
    want = JSON.parse(execFileSync(process.env.PYTHON || "python3", ["-m", "webprint.promptexport", "--vectors", REPORT_PY], { cwd: ROOT, maxBuffer: 1 << 30 }));
  } catch (e) { console.log(`[page_e2e] prompt vectors unavailable: ${e.message}`); return false; }
  const got = await page.evaluate(async (ids) => {
    const out = [];
    for (const id of ids) out.push((await window.__webprint.api.q("prompt", { sessionId: id })).user);
    return out;
  }, want.map((w) => w.session_id));
  const bad = want.filter((w, i) => w.prompt !== got[i]).length;
  if (bad) console.log(`[page_e2e] ${bad} of ${want.length} prompts differ`);
  return bad === 0 && want.length > 0;
}

(async () => {
  const browser = await pw.chromium.launch({ headless: true, args: GPU_FLAGS });
  const ctx = await browser.newContext({ ignoreHTTPSErrors: true, viewport: { width: 1440, height: 1000 }, deviceScaleFactor: 2 });
  await login(ctx);
  const result = { base: BASE, rungs: {}, screenshots: [], classic: null };
  let ok = true;
  for (const [i, rung] of RUNGS.entries()) {
    const page = await ctx.newPage();
    const errors = watch(page);
    const r = { rung };
    try {
      // a fresh engine state per rung: nothing carried over in OPFS from the previous rung
      await openApp(page, `?wp_rung=${rung}`);
      const env = await page.evaluate(async () => {
        let opfs = false;
        try { await navigator.storage.getDirectory(); opfs = true; } catch { /* no OPFS */ }
        const ad = navigator.gpu ? await navigator.gpu.requestAdapter().catch(() => null) : null;
        return { secure: isSecureContext, gpu: !!navigator.gpu, adapter: !!ad, opfs, init: { ladder: window.__webprint.init.ladder, storage: window.__webprint.init.storage, caps: window.__webprint.init.caps } };
      });
      if (i === 0) {
        ok &= check("Splunk Web is a secure context", env.secure);
        ok &= check("navigator.gpu with a SwiftShader adapter", env.gpu && env.adapter);
        ok &= check("OPFS available", env.opfs, env.init.storage);
        result.caps = env.init.caps;
      }
      const t0 = Date.now();
      const f = await flow(page, TARGET ? () => targetFlow(page, i === 0) : null, i === 0);
      r.ms = Date.now() - t0;
      r.steps = f.t;
      r.ladder = { rung: f.ladder.rung, P: f.ladder.P, kernel: f.ladder.kernel, gpuStats: f.ladder.gpuStats || null };
      if (rung === "auto") r.label = `auto (${f.ladder.rung})`;
      r.storage = f.storage;
      r.fetch = { slices: f.fetch?.slices?.length, rows: f.fetch?.rows, bytes: f.fetch?.bytes };
      r.plan = f.planText;
      const equal = f.text === want;
      r.equal = equal;
      r.report_bytes = f.text.length;
      if (!equal) fs.writeFileSync(path.join(OUT, `report-${rung}.json`), f.text);
      if (rung === "auto") {
        result.bench = f.ladder.decision || null;
        ok &= check("auto: the benchmark chose a rung whose correctness check passed", f.ladder.decision && (f.ladder.decision.timings || []).some((t) => t.name === f.ladder.rung && t.ok), `${f.ladder.rung} P=${f.ladder.P}`);
      } else ok &= check(`${rung}: the engine ran on the requested rung`, f.ladder.rung === rung, `${f.ladder.rung} P=${f.ladder.P}`);
      if (rung === "gpu") ok &= check("gpu: detection scored queries on the GPU", (f.ladder.gpuStats?.queries || 0) > 0, JSON.stringify(f.ladder.gpuStats));
      ok &= check(`${rung}: canonical report equals the Python engine's on the same SPL output`, equal, `${f.text.length} bytes, ${r.ms} ms`);
      if (i === 0) {
        result.irDiagnostics = f.diag;
        result.store = f.store && { rows: f.store.rows, unique: f.store.unique, nnz: f.store.nnz, segments: f.store.segments, bytes: f.store.bytes };
        result.screenshots = await screenshots(page, JSON.parse(f.text));
        ok &= check("Copy LLM prompt equals analyst.build_prompt", await promptParity(page), "every anomaly of the run");
        ok &= check("screenshots of every view", result.screenshots.length >= 9, result.screenshots.map((x) => path.basename(x)).join(", "));
        if (SEARCH) {
          const sf = await searchFlow(page, SEARCH);
          result.search = { ip: SEARCH, rows: sf.rows, summary: sf.summary };
          result.screenshots.push(sf.shot);
          ok &= check(`search ${SEARCH}: "/" focuses the header search box`, sf.focused);
          ok &= check(`search ${SEARCH}: Investigate lists its sessions on the full run`, sf.hash === "#investigate" && sf.rows > 0 && sf.rowText.includes(SEARCH), `${sf.rows} rows; ${sf.summary.slice(0, 160)}`);
        }
        const ti = await threatIpsFlow(page, JSON.parse(f.text));
        result.threatIps = { row: ti.rowText.slice(0, 200), resources: ti.want, links: ti.links.length };
        result.screenshots.push(ti.shot, ti.metricsShot);
        result.threatIps.tiles = ti.tiles;
        ok &= check("Threat IPs: the headline tiles equal report.ips.totals", ti.tileBad.length === 0, ti.tileBad.join("; ") || Object.entries(ti.tileWant).map(([k, v]) => `${k} ${v}`).join(", "));
        ok &= check("Threat IPs: 203.0.113.150's row shows its MITRE ATT&CK types (the Metrics card lists every technique)",
          ti.mitre.length > 0 && ti.rowText.includes(ti.firstMitre) && ti.mitre.every((m) => ti.metrics.includes(m)), ti.mitre.join(", "));
        ok &= check("Threat IPs: 203.0.113.150 is listed with 801 requests", ti.row?.requests === 801 && /203\.0\.113\.150/.test(ti.rowText) && /801/.test(ti.rowText), ti.rowText.slice(0, 160));
        ok &= check("Threat IPs: the Azure resources card lists the estate's resource ids", ti.want.length > 0 && ti.want.every((n) => ti.resText.includes(n)), `${ti.want.join(", ")} in "${ti.resText.slice(0, 160)}"`);
        ok &= check("Threat IPs: the row opens Investigate with the Metrics card (801 requests, FULL CHAIN, portal links)",
          /801 requests/.test(ti.metrics) && ti.fullChain && ti.links.length > 0 && ti.links.every((h) => h.startsWith("https://portal.azure.com/#resource/subscriptions/")), `${ti.links.length} links`);
        // the per-IP time lapse and the graph filters (DESIGN.md 23.14, 13.5); screenshots 35-39
        const tl = await timelapseFlow(page, JSON.parse(f.text));
        result.timelapse = { card: tl.cardSummary, drawer: tl.drawerSummary, tableRows: tl.tableRows, graph: tl.statusDim, table: tl.statusTable };
        result.screenshots.push(...tl.shots);
        ok &= check("Time lapse: report.ips.rows[] of 203.0.113.150 carries a timeline; the Investigate card and the Threat IPs drawer say 801 requests in 1 session",
          tl.timeline && /801 requests in 1 session/.test(tl.cardSummary) && /801 requests in 1 session/.test(tl.drawerSummary) && tl.tableRows > 0, `${tl.cardSummary} | ${tl.tableRows} table rows`);
        ok &= check("Time lapse: the drawer's hash carries only the validated address; Esc drops it", tl.drawerHash === "#ips?tl=203.0.113.150" && tl.closedHash === "#ips", `${tl.drawerHash} -> ${tl.closedHash}`);
        ok &= check("Graph filters: Likely malicious with Dim says Highlighting n of N; the Table view lists the shown nodes", /^Highlighting [\d,]+ of [\d,]+ nodes/.test(tl.statusDim) && /^Showing [\d,]+ of [\d,]+ nodes/.test(tl.statusTable), `${tl.statusDim} | ${tl.statusTable}`);
        // CISA ARTEX indicators (design 5, 11.7)
        const cx = await cisaFlow(page, JSON.parse(f.text));
        result.cisa = { tile: cx.tile, rows: cx.rows.length, badge: cx.badge, ids: cx.wantIds, anomalies: cx.anomWant, sha: cx.sha, status: cx.status };
        result.screenshots.push(...cx.shots);
        ok &= check("CISA: the Threat IPs tile equals report.ips.totals.cisa.ips_matching", cx.tile === cx.tileWant, `${cx.tile} (report ${cx.tileWant})`);
        ok &= check("CISA: the tile filters Threat IPs to the report's matching addresses", cx.rows.length === cx.matchIps.length && cx.matchIps.every((ip) => cx.rows.some((r) => r.includes(ip))), `${cx.matchIps.join(", ")}`);
        ok &= check("CISA: 203.0.113.150 has the strong CISA IOC badge", cx.matchIps.includes("203.0.113.150") && cx.badge === "strong" && /^CISA ARTEX indicator match, strong/.test(cx.badgeLabel || ""), cx.badgeLabel);
        ok &= check("CISA: the totals line names the table tag", /CISA ARTEX indicators \(c261455@/.test(cx.totals), cx.totals.slice(0, 160));
        ok &= check("CISA: the Anomalies filter lists every anomaly with a CISA block, the session panel its indicator ids",
          cx.anomWant > 0 && ["c261455:315", "c261455:320"].every((id) => cx.wantIds.includes(id) && cx.section.includes(id)), `${cx.anomWant} anomalies; ${cx.wantIds.join(", ")}`);
        ok &= check("CISA: indicator links go to github.com/cisagov", cx.links.length > 0 && cx.links.every((h) => h.startsWith("https://github.com/cisagov/")), `${cx.links.length} links`);
        ok &= check("CISA: the Settings rule card shows the rule-file sha256, TLP:CLEAR and status on", cx.sha === "96969c4fa87c60628847d2c47c1352b588de9ca61674187b0eff39a9bf7a0767" && /TLP:CLEAR/.test(cx.provenance) && /Open run: on/.test(cx.status) && cx.notObservable >= 5, cx.status.slice(0, 120));
        // Asset engagement (DESIGN.md 27): the tab and its table against report.assets; screenshots 19-21
        const ax = await assetsFlow(page, JSON.parse(f.text), { shots: true });
        result.assets = { rows: ax.rows, cols: ax.cols, shown: ax.shown, cells: ax.tableCells, names: ax.names, other: ax.otherReq, caption: ax.caption, detail: ax.detailWant };
        result.screenshots.push(...ax.shots);
        ok &= check("Assets: report.assets is present and the tab shows it (no reason state)", ax.available && !ax.reason, ax.reason || `${ax.rows} rows, ${ax.cols} columns, ${ax.cells} cells`);
        ok &= check("Assets: the caption counts equal the report (shown columns, columns in report)", ax.captionOk, ax.caption);
        ok &= check("Assets: one strip row per report row, every resource name shown", ax.stripRows === ax.rows && ax.stripMissing.length === 0, `${ax.stripRows} rows; ${ax.names.join(", ")}${ax.stripMissing.length ? `; missing ${ax.stripMissing.join(", ")}` : ""}`);
        ok &= check("Assets: the strip's per-asset numbers (IPs, anomalous IPs, blocked->2xx IPs, risk) equal report.assets rows", ax.stripBad.length === 0, ax.stripBad.slice(0, 4).join("; ") || ax.stripVals.join(", "));
        ok &= check("Assets: the Table view's cells (outcome, requests) equal report.assets for the shown columns", ax.cellsOk && ax.headsOk && ax.rowHeads === ax.rows, `${ax.tableCells} cells against ${ax.wantCells}, ${ax.heads.length} columns`);
        ok &= check("Assets: the Table's exact other equals the report's row sums less the shown cells (never negative)", ax.otherOk, ax.otherReq.join(", "));
        ok &= check("Assets: a pinned cell shows its detail and an Azure portal link", ax.detailOk && (ax.portal || []).length === 1 && ax.portal[0][0].startsWith("https://portal.azure.com/#resource/subscriptions/") && /noopener/.test(ax.portal[0][1]), ax.detailWant);
        ok &= check("Assets: screenshots 19-21 (dark, light, detail)", ax.shots.length === 3, ax.shots.map((x) => path.basename(x)).join(", "));
        // two-axis classification (DESIGN.md 13.14 I): the page against the report; screenshots 28-31
        const cf = await classifyFlow(page, JSON.parse(f.text), TARGET || "203.0.113.150");
        result.classify = { cell: cf.cell, unknown: cf.unknown, statement: cf.statement, hosts: (cf.hostRows || []).length };
        result.screenshots.push(...cf.shots);
        ok &= check("Classification: the report has report.classify", cf.present);
        if (cf.present) {
          ok &= check("Classification: the Overview matrix equals report.classify.counts.matrix", cf.matrixOk, JSON.stringify(cf.cells));
          ok &= check("Classification: the unknown share (attack >= medium) and the AI tooling tile equal the report", cf.unknownOk && cf.aiOk, `${cf.unknown} | ${cf.ai}`);
          ok &= check("Classification: a matrix cell filters Anomalies to exactly that cell", cf.filterOk, cf.cell);
          ok &= check("Classification: the Anomalies row shows the attack tier of the riskiest anomaly", cf.rowOk, cf.rowText.slice(0, 160));
          ok &= check("Classification: Investigate shows the statement of the riskiest session", cf.statementOk, cf.statement);
          ok &= check("Classification: Campaigns and Threat IPs show the Execution column", cf.campaignsOk && cf.ipsOk);
          ok &= check("Classification: the Assets per-host table equals the UI model", cf.hostsOk, `${(cf.hostRows || []).length} hosts`);
          ok &= check("Classification: screenshots 28-31", cf.shots.length === 4, cf.shots.map((x) => path.basename(x)).join(", "));
        }
        // progress v2 (DESIGN.md 8.4): the job panel mid-run on the full Analyse
        if (f.job) {
          result.jobPanel = { title: f.job.title, step: f.job.step, done: f.job.done };
          result.screenshots.push(f.job.shot);
          ok &= check("Job panel: the full Analyse mid-run shows its stage, step and the stages done in Details; the panel fits the viewport",
            f.job.status === "running" && /^Analysing/.test(f.job.title) && /step \d+ of \d+/i.test(f.job.step) && f.job.done >= 1 && f.job.fits, `${f.job.title} | ${f.job.step} | ${f.job.done} stages done`);
        }
        // the memory guard's preflight (PERFORMANCE.md "Memory guard"): refused before any fetch
        const mf = await memoryFlow(page);
        result.memory = { why: mf.why, options: mf.options, est: mf.est, est0: mf.est0, budget: mf.budget };
        if (mf.shot) result.screenshots.push(mf.shot);
        ok &= check("Memory preflight: with the budget below the live day's estimate, Analyse is refused before the run with the choices (Analyse one IP among them)",
          !!mf.why && /rows|GB/.test(mf.why) && (mf.options || []).includes("mem-opt-target") && mf.fits, `${mf.why} | ${(mf.options || []).join(", ")} | est ${mf.est}, without the window ${mf.est0}, budget ${mf.budget}`);
        ok &= check("Memory preflight: Close removes the dialog; no run was added", mf.closed && mf.runsAfter === mf.runs, `${mf.runs} -> ${mf.runsAfter} runs`);
        if (FIXTURE_REPORT) {
          const fx = await cisaFixtureFlow(page, FIXTURE_REPORT);
          result.cisaFixture = { ids: fx.ids.length, anomalies: fx.anomWant, anomIds: fx.anomIds.length, tile: fx.tile, status: fx.status };
          ok &= check("CISA fixture (file path): the Anomalies CISA filter shows every anomaly with a CISA block", fx.anomShown === fx.anomWant && fx.anomWant > 0, `${fx.anomWant}`);
          ok &= check("CISA fixture (file path): every anomaly's indicator id is listed in its session panel", fx.missingInPanels.length === 0, `${fx.anomIds.length} ids${fx.missingInPanels.length ? `; missing ${fx.missingInPanels.join(", ")}` : ""}`);
          ok &= check("CISA fixture (file path): the Threat IPs tile equals the report", fx.tile === fx.tileWant, `${fx.tile} (report ${fx.tileWant})`);
        }
      }
      if (TARGET) {
        const tf = f.mid;
        r.target = { ip: TARGET, ms: tf.ms, full_ms: f.t.detect_ms, fetch: tf.fetch, full_fetch: r.fetch, banner: tf.banner, report_bytes: tf.text.length };
        ok &= check(`${rung}: target ${TARGET}: learn is disabled`, tf.learnOff);
        ok &= check(`${rung}: target ${TARGET}: the banner is on every tab`, tf.missing.length === 0, tf.missing.join(", ") || tf.banner);
        ok &= check(`${rung}: target ${TARGET}: FULL CHAIN on Campaigns`, tf.fullChain);
        ok &= check(`${rung}: target ${TARGET}: the run opens in Investigate on the IP with FULL CHAIN`, tf.invFullChain && tf.invHasIp);
        if (i === 0) result.screenshots.push(...tf.shots);
        ok &= check(`${rung}: target ${TARGET}: "Use baseline" is on with the baseline loaded; off shows the no-baseline note; back on for the run`,
          tf.useBaseline.present && tf.useBaseline.on && tf.useBaseline.enabled && /current settings/.test(tf.useBaseline.note || "") && tf.useBaseline.restored, tf.useBaseline.note || JSON.stringify(tf.useBaseline));
        r.target.assets = { rows: tf.assets.rows, shown: tf.assets.shown, cells: tf.assets.tableCells, reason: tf.assets.reason || null };
        ok &= check(`${rung}: target ${TARGET}: the Assets tab's table equals the targeted report.assets`, tf.assets.available && !tf.assets.reason && tf.assets.stripBad.length === 0 && tf.assets.cellsOk && tf.assets.headsOk && tf.assets.otherOk, `${tf.assets.tableCells} cells, ${tf.assets.shown} columns, ${tf.assets.rows} rows`);
        ok &= check(`${rung}: target ${TARGET}: the SPL fetched only the target's web rows`, (tf.fetch.rows || 0) > 0 && (tf.fetch.rows || 0) < (r.fetch.rows || Infinity), `${tf.fetch.rows} rows against ${r.fetch.rows}`);
        if (process.env.TARGET_IR) {
          const n = fs.readFileSync(process.env.TARGET_IR, "utf8").split("\n").filter((l) => l && !l.startsWith("#") && !l.startsWith("cat,")).length;
          r.target.python_rows = n;
          ok &= check(`${rung}: target ${TARGET}: the page fetched as many rows as ir fetch --target-ip`, tf.fetch.rows === n, `${tf.fetch.rows} against ${n}`);
        }
        if (REPORT_TARGET_PY && fs.existsSync(REPORT_TARGET_PY)) {
          const eq = tf.text === fs.readFileSync(REPORT_TARGET_PY, "utf8");
          r.target.equal = eq;
          if (!eq) fs.writeFileSync(path.join(OUT, `report-target-${rung}.json`), tf.text);
          ok &= check(`${rung}: target ${TARGET}: canonical report equals Python's ir run --target-ip`, eq, `${tf.text.length} bytes`);
        } else {
          fs.writeFileSync(path.join(OUT, `report-target-${rung}.json`), tf.text);
          ok &= check(`${rung}: target ${TARGET}: canonical report equals Python's ir run --target-ip`, false, `no ${REPORT_TARGET_PY}; the page's report is in OUT/report-target-<rung>.json`);
        }
      }
    } catch (e) {
      r.error = String(e?.stack || e);
      ok &= check(`${rung}: flow`, false, e.message);
      await page.screenshot({ path: path.join(OUT, `failed-${rung}.png`) }).catch(() => {});
    }
    r.errors = errors;
    ok &= check(`${rung}: no page errors`, errors.length === 0, errors.slice(0, 3).join(" | "));
    result.rungs[rung] = r;
    await page.close();
  }
  // the classic Simple XML fallback boots the same bundle
  {
    const page = await ctx.newPage();
    const errors = watch(page);
    try {
      await page.goto(`${BASE}/en-US/app/webprint/webprint_classic`);
      await page.waitForFunction(() => window.__webprintReady || window.__webprintError, null, { timeout: 180000 });
      const s = await page.evaluate(() => ({ err: window.__webprintError || null, tabs: document.querySelectorAll(".wp-tab").length }));
      result.classic = s;
      ok &= check("the classic view boots", !s.err && s.tabs === 10, s.err || `${s.tabs} tabs`);
      await dismissJobs(page); await page.screenshot({ path: path.join(OUT, "classic.png") });
    } catch (e) { ok &= check("the classic view boots", false, e.message); }
    ok &= check("classic: no page errors", errors.length === 0, errors.slice(0, 3).join(" | "));
    await page.close();
  }
  await browser.close();
  result.checks = checks;
  result.ok = !!ok;
  fs.writeFileSync(path.join(OUT, "page_e2e.json"), JSON.stringify(result, null, 1) + "\n");
  if (process.env.RESULTS) fs.appendFileSync(process.env.RESULTS, markdown(result));
  console.log(`[page_e2e] ${ok ? "PASS" : "FAIL"}`);
  process.exit(ok ? 0 : 1);
})().catch((e) => { console.error(e); process.exit(1); });

function markdown(r) {
  const s = (ms) => (ms === undefined ? "-" : (ms / 1000).toFixed(1));
  const lines = ["", "## Step 6: the app in Splunk Web (`page_e2e.cjs`, Chromium, WebGPU on SwiftShader)", "",
    "The installed app, opened at `/en-US/app/webprint/webprint?wp_rung=<rung>` and driven through its own controls: the synth",
    "config dropped on the Data view, Plan, Build (2026-12-04 to 2026-12-14 from Splunk), Tune, Apply, Analyse (2026-12-14).",
    "The run's canonical report is compared byte for byte with the Python engine's report on the same SPL output.", "",
    "| rung | P | kernel | storage | slices (live) | plan s | baseline s | tune s | analyse s | GPU queries (CPU re-run) | report = Python |",
    "|---|---|---|---|---|---|---|---|---|---|---|"];
  for (const [k, x] of Object.entries(r.rungs)) {
    const g = x.ladder?.gpuStats;
    lines.push(`| ${x.label || k} | ${x.ladder?.P ?? "-"} | ${x.ladder?.kernel ?? "-"} | ${x.storage ?? "-"} | ${x.fetch?.slices ?? "-"} | ${s(x.steps?.plan_ms)} | ${s(x.steps?.baseline_ms)} | ${s(x.steps?.tune_ms)} | ${s(x.steps?.detect_ms)} | ${x.ladder?.rung === "gpu" && g ? `${g.queries} (${g.cpuFallback})` : "-"} | ${x.error ? `error: ${x.error.split("\n")[0]}` : x.equal ? "**yes**" : "**no**"} |`);
  }
  lines.push("", `Start-up benchmark (auto pass): ${(r.bench?.timings || []).map((t) => `${t.name} ${t.ok ? t.ms.toFixed(1) + " ms" : "failed"}`).join(", ") || "-"}; chose ${r.bench?.rung || "-"}.`);
  for (const [k, x] of Object.entries(r.rungs)) {
    if (!x.target) continue;
    const t = x.target;
    lines.push("", `Targeted run on ${x.label || k} (${t.ip}, the live day, from the Data view's "Analyse one IP"): ${t.fetch?.rows ?? "-"} rows in ${t.fetch?.slices ?? "-"} slices`
      + ` against ${t.full_fetch?.rows ?? "-"} for the full window${t.python_rows !== undefined ? ` (ir fetch --target-ip: ${t.python_rows})` : ""}; analyse ${s(t.ms)} s against ${s(t.full_ms)} s;`
      + ` report = Python: ${t.equal === undefined ? "not compared" : t.equal ? "**yes**" : "**no**"}.`);
  }
  if (r.threatIps) lines.push("", `Threat IPs on the full run: ${r.threatIps.row}; Azure resources ${r.threatIps.resources.join(", ")}; ${r.threatIps.links} portal links in the Metrics card.`);
  if (r.timelapse) lines.push("", `Time lapse and graph filters on the full run: Investigate card "${r.timelapse.card}" (${r.timelapse.tableRows} table rows), Threat IPs drawer "${r.timelapse.drawer}"; Graph "${r.timelapse.graph}"; Table view "${r.timelapse.table}".`);
  if (r.cisa) lines.push("", `CISA ARTEX on the full run: tile ${r.cisa.tile}, ${r.cisa.rows} Threat IPs row(s) (badge ${r.cisa.badge}), ${r.cisa.anomalies} anomalies with a CISA block, ids ${r.cisa.ids.join(", ")}; Settings: ${r.cisa.status.split(".")[0]}.`);
  if (r.cisaFixture) lines.push("", `CISA fixture report through the file input: ${r.cisaFixture.anomalies} anomalies with a CISA block, ${r.cisaFixture.anomIds} indicator ids in their session panels, ${r.cisaFixture.ids} ids in report.cisa, Threat IPs tile ${r.cisaFixture.tile}.`);
  if (r.assets) lines.push("", `Asset engagement on the full run: ${r.assets.rows} rows (${r.assets.names.join(", ")}), ${r.assets.cols} columns in report.assets, ${r.assets.shown} shown (all columns; the anomalous-only toggle starts unchecked), ${r.assets.cells} table cells equal to the report; exact other ${r.assets.other.join(", ")}; caption "${r.assets.caption}"; pinned ${r.assets.detail}.`);
  for (const [k, v] of Object.entries(r.rungs || {})) if (v.target?.assets) lines.push("", `Assets on the targeted run (${k}): ${v.target.assets.rows} rows, ${v.target.assets.shown} columns, ${v.target.assets.cells} cells equal to the targeted report.`);
  if (r.classify) lines.push("", `Classification on the full run: the Overview matrix equals the report; matrix cell ${r.classify.cell} filters Anomalies; ${r.classify.unknown}; Investigate statement "${r.classify.statement}"; ${r.classify.hosts} hosts on Assets.`);
  if (r.jobPanel) lines.push("", `Job panel mid-run on the full Analyse: "${r.jobPanel.title}", ${r.jobPanel.step}, ${r.jobPanel.done} stages done in Details.`);
  if (r.memory) lines.push("", `Memory preflight on the live day (budget set halfway between the estimate without and with the window): ${r.memory.why}; choices ${(r.memory.options || []).join(", ")}.`);
  if (r.search) lines.push("", `Header search on the full run: ${r.search.ip} -> Investigate, ${r.search.rows} session rows.`);
  lines.push(`Classic view: ${r.classic && !r.classic.err ? "boots" : "FAILED"}. Screenshots: ${r.screenshots.map((x) => `\`${path.relative(path.join(ROOT, "splunk"), x)}\``).join(", ")}.`);
  const failed = r.checks.filter((c) => !c.ok);
  lines.push(`Checks: ${r.checks.length - failed.length} passed, ${failed.length} failed${failed.length ? `: ${failed.map((c) => c.name).join("; ")}` : ""}.`, "");
  return lines.join("\n");
}
