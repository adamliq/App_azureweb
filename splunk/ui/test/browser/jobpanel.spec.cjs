// The job panel (progress v2, splunk/DESIGN.md 8.4) on the demo page in Chromium: "Run the demo
// again" shows its phases, a rising step counter, stage rows marked done in Details, a live
// region that speaks only stage changes (never more than 3 times a second), a collapsed panel
// whose height never changes between ticks, and a summary that stays until it is dismissed.
// "Analyse one IP" without a baseline shows no baseline or tune phase, "(no baseline)" in the
// title, neighbours and clusters as "not run (no baseline)". Cancel shows "Cancelling…" and then
// "Cancelled during …". Screenshots: test/browser/out/job-*.png.
"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const path = require("node:path");
const fs = require("node:fs");
const { pw, launch, serve } = require("./_pw.cjs");

const UI = path.join(__dirname, "..", "..");
const DEMO_DATA = path.join(UI, "..", "..", "docs", "demo", "data");
const OUT = path.join(__dirname, "out");
const skip = (!pw && "playwright unavailable") || (!fs.existsSync(DEMO_DATA) && "no demo data")
  || (!fs.existsSync(path.join(__dirname, "dist", "index.html")) && "no harness build (node build.mjs --harness)");
const TGT = "203.0.113.150";

async function openUi(browser, srv, { theme = "light", width = 1440, height = 900 } = {}) {
  const ctx = await browser.newContext({ viewport: { width, height } });
  await ctx.addInitScript((t) => { try { localStorage.setItem("webprint:theme", t); if (window.name !== "wp-job") { sessionStorage.clear(); localStorage.removeItem("wp.jobPanel.expanded"); window.name = "wp-job"; } } catch { /* blocked */ } }, theme);
  const page = await ctx.newPage();
  const errors = [];
  page.on("pageerror", (e) => errors.push(`pageerror: ${e}`));
  page.on("console", (m) => { if (m.type() === "error") errors.push(`console: ${m.text()}`); });
  await page.goto(`${srv.url}/test/browser/dist/index.html`);
  await page.waitForFunction(() => window.__webprintReady || window.__webprintError, null, { timeout: 180000 });
  assert.equal(await page.evaluate(() => window.__webprintError || null), null);
  await page.waitForSelector('[data-testid="parity"]', { timeout: 300000 });
  await page.click("#tab-data");
  return { ctx, page, errors };
}

/** Watch the panel in the page: live-region changes (with times), collapsed heights, step texts. */
const watch = (page) => page.evaluate(() => {
  const w = window.__jobWatch = { live: [], heights: [], steps: [], stages: [], titles: [] };
  const tick = () => {
    const p = document.querySelector('[data-testid="job-panel"]');
    if (p) {
      const live = p.querySelector('[data-testid="job-live"]')?.textContent || "";
      if (w.live.at(-1)?.text !== live) w.live.push({ text: live, at: performance.now() });
      const st = p.querySelector('[data-testid="job-step"]')?.textContent || "";
      if (st && w.steps.at(-1) !== st) w.steps.push(st);
      const sg = p.querySelector('[data-testid="job-stage"]')?.textContent || "";
      if (sg && w.stages.at(-1) !== sg) w.stages.push(sg);
      const tt = p.querySelector('[data-testid="job-title"]')?.textContent || "";
      if (tt && w.titles.at(-1) !== tt) w.titles.push(tt);
      if (p.dataset.status === "running" && !p.classList.contains("open")) w.heights.push(Math.round(p.getBoundingClientRect().height));
    }
    if (!w.stop) requestAnimationFrame(tick);
  };
  requestAnimationFrame(tick);
});
const stopWatch = (page) => page.evaluate(() => { window.__jobWatch.stop = true; return window.__jobWatch; });

test("job panel: the demo run's phases, steps, live region, fixed height, summary kept; screenshots", { skip, timeout: 900000 }, async () => {
  fs.mkdirSync(OUT, { recursive: true });
  const srv = await serve({ extraRoots: { "/demo-data/": DEMO_DATA } });
  const browser = await launch();
  try {
    const { page, errors } = await openUi(browser, srv);
    await watch(page);
    await page.click("button:has-text('Run the demo again')");
    const panel = page.locator('[data-testid="job-panel"]');
    await panel.waitFor({ timeout: 30000 });
    assert.equal(await panel.getAttribute("role"), "region");
    assert.equal(await panel.getAttribute("aria-label"), "Job progress");
    assert.equal(await page.locator('[data-testid="job-live"]').getAttribute("aria-live"), "polite");
    // mid-run: the baseline phase with an engine stage, collapsed and expanded, light and dark
    await page.waitForFunction(() => /Phase [2-4] of 5 · step \d+ of \d+/.test(document.querySelector('[data-testid="job-step"]')?.textContent || ""), null, { timeout: 120000 });
    await page.screenshot({ path: path.join(OUT, "job-collapsed-light.png") });
    await panel.screenshot({ path: path.join(OUT, "job-panel-collapsed.png") });
    await page.click('[data-testid="job-details"]');
    await page.waitForSelector('[data-testid="job-detail"] li.st.done', { timeout: 60000 }).catch(() => {});
    await page.screenshot({ path: path.join(OUT, "job-expanded-light.png") });
    await panel.screenshot({ path: path.join(OUT, "job-panel-expanded.png") });
    await page.click('[data-testid="job-details"]');
    await page.waitForSelector('[data-testid="job-panel"][data-status="done"]', { timeout: 600000 });
    const w = await stopWatch(page);
    assert.equal(await page.textContent('[data-testid="job-title"]'), "Running the demo");
    assert.ok(w.stages.includes("Fingerprinting sessions") || w.stages.includes("Embedding vectors"), w.stages.join(" | "));
    const steps = w.steps.filter((s) => /^Phase 2 of 5 · step \d+ of \d+$/.test(s)).map((s) => Number(s.match(/step (\d+)/)[1]));
    assert.ok(steps.length >= 2 && steps.at(-1) > steps[0], `the step counter rises: ${w.steps.join(" | ")}`);
    // the live region: changes at stage changes only, never more than 3 in any second
    assert.ok(w.live.length >= 4, w.live.map((x) => x.text).join(" | "));
    const perSec = Math.max(...w.live.map((x) => w.live.filter((y) => y.at >= x.at && y.at < x.at + 1000).length));
    assert.ok(perSec <= 3, `live region changed ${perSec} times in a second`);
    // the collapsed panel's height never changed between ticks
    assert.ok(w.heights.length >= 10, `${w.heights.length} frames`);
    assert.equal(new Set(w.heights).size, 1, `heights ${[...new Set(w.heights)]}`);
    // the summary stays until dismissed; Details lists the phases done
    const sum = await page.textContent('[data-testid="job-summary"]');
    assert.match(sum, /^Done in \d+ (s|min)/);
    assert.match(await page.textContent('[data-testid="job-live"]'), /^Done in/);
    await page.click('[data-testid="job-details"]');
    assert.ok(await page.locator('[data-testid="job-detail"] li.ph.done').count() >= 4);
    assert.ok(await page.locator('[data-testid="job-detail"] li.st.done').count() >= 4, "engine stages marked done");
    await panel.screenshot({ path: path.join(OUT, "job-panel-summary.png") });
    await page.click('[data-testid="job-details"]');
    await page.waitForTimeout(1500);
    assert.equal(await panel.count(), 1, "the summary is kept");
    await page.click('[data-testid="job-dismiss"]');
    assert.equal(await panel.count(), 0);
    // the Engine log (Data) keeps the stage history
    await page.click("#tab-data");
    assert.match(await page.textContent("main"), /Running the demo: Fingerprinting sessions/);
    assert.deepEqual(errors, []);
  } finally { await browser.close(); await srv.close(); }
});

test("job panel: Analyse one IP without a baseline, dark theme; Cancel", { skip, timeout: 900000 }, async () => {
  fs.mkdirSync(OUT, { recursive: true });
  const srv = await serve({ extraRoots: { "/demo-data/": DEMO_DATA } });
  const browser = await launch();
  try {
    const { page, errors } = await openUi(browser, srv, { theme: "dark" });
    await page.fill('[data-testid="target-ips"]', TGT);
    const cb = page.locator('[data-testid="target-baseline"]');
    if (await cb.isChecked()) await cb.uncheck();
    await watch(page);
    await page.click('[data-testid="target-analyse"]');
    const panel = page.locator('[data-testid="job-panel"]');
    await panel.waitFor({ timeout: 30000 });
    assert.equal(await page.textContent('[data-testid="job-title"]'), `Demo: analysing ${TGT} (no baseline)`);
    assert.match(await page.textContent('[data-testid="job-params"]'), /demo · .*baseline: not used · learn off/);
    await page.click('[data-testid="job-details"]');
    await page.waitForFunction(() => /not run \(no baseline\)/.test(document.querySelector('[data-testid="job-detail"]')?.textContent || ""), null, { timeout: 120000 });
    await page.screenshot({ path: path.join(OUT, "job-expanded-dark.png") });
    await page.waitForSelector('[data-testid="job-panel"][data-status="done"]', { timeout: 600000 });
    await stopWatch(page);
    const det = await page.textContent('[data-testid="job-detail"]');
    assert.match(det, /Scoring against the baseline — not run \(no baseline\)/);
    assert.match(det, /Clustering outliers — not run \(no baseline\)/);
    assert.ok(!/Building the demo baseline|Tuning thresholds/.test(det), "no baseline or tune phase");
    assert.match(det, /Reading files.*Analysing.*Restoring your baseline.*Checking against the Python reference/s);
    assert.match(det, /Classifying sessions/);
    assert.match(await page.textContent('[data-testid="job-summary"]'), /^Done in \d+ s · \d+ sessions?/);
    await page.screenshot({ path: path.join(OUT, "job-summary-cold.png") });
    await page.click('[data-testid="job-details"]');

    // Cancel: a demo baseline build, cancelled mid-run (the IP run opened Investigate)
    await page.click("#tab-data");
    await page.click("button:has-text('Run the demo again')");
    await page.waitForFunction(() => /Phase [2-3] of 5/.test(document.querySelector('[data-testid="job-step"]')?.textContent || ""), null, { timeout: 120000 });
    await page.click('[data-testid="job-cancel"]');
    const txt = await page.textContent('[data-testid="job-cancel"]').catch(() => "");
    assert.ok(txt === "Cancelling\u2026" || (await page.locator('[data-testid="job-panel"][data-status="cancelled"]').count()) === 1, txt);
    await page.waitForSelector('[data-testid="job-panel"][data-status="cancelled"]', { timeout: 120000 });
    assert.match(await page.textContent('[data-testid="job-summary"]'), /^Cancelled during .+ after \d+ s\./);
    assert.deepEqual(errors.filter((e) => !/cancel/i.test(e)), []);
  } finally { await browser.close(); await srv.close(); }
});
