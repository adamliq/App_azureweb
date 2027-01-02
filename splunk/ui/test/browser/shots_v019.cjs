// Screenshots of the 0.1.9 baseline built in 6-hour slices (design 21 stage F; splunk/DESIGN.md),
// taken against the mock splunkd of the job path (test/mock/mocksplunk.mjs, proxied on the page's
// origin; OPFS on http://localhost) with a week of 140 000 events:
//   1. data-baseline-sliced-plan  the Data card's plan of baseline "default" one day on: 8 of
//                                 its 12 slices stored in this browser, 4 to fetch
//   2. data-baseline-resume       the resume banner after a build of "weekly" was killed by a
//                                 reload
//   3. job-panel-sliced           the job panel of that build of "default": slice i of 12, from
//                                 this browser, fetched; Details with the carry and the cache
//   4. data-baselines-cache       the saved baselines with the Slice cache column, Clear cache,
//                                 and the Delete dialog open
//   5. settings-slice-cache       the Settings card "Stored baseline slices"
// 1440x1000 at deviceScaleFactor 2, written to splunk/app/ and copied to screenshots/NN-*.png
// (README). Run after `node build.mjs --harness`:
//
//   node test/browser/shots_v019.cjs [first-number]   (default 58)
"use strict";
const path = require("node:path");
const fs = require("node:fs");
const http = require("node:http");
const { pathToFileURL } = require("node:url");
const { launch, serve } = require("./_pw.cjs");

const UI = path.join(__dirname, "..", "..");
const ROOT = path.join(UI, "..", "..");
const APP = path.join(UI, "..", "app");
const SHOTS = path.join(ROOT, "screenshots");
const FIRST = Number(process.argv[2] || 58);
const NAMES = ["data-baseline-sliced-plan", "data-baseline-resume", "job-panel-sliced", "data-baselines-cache", "settings-slice-cache"];
const IPV4 = /\b(?:\d{1,3}\.){3}\d{1,3}\b/;
const iso = (t) => new Date(t * 1000).toISOString().slice(0, 16);
const DAY = 86400;

function proxy(port) {
  return (req, res, url, body) => {
    if (!url.pathname.startsWith("/en-US/splunkd/")) return false;
    const up = http.request({ host: "127.0.0.1", port, path: url.pathname + url.search, method: req.method,
      headers: { "content-type": req.headers["content-type"] || "application/x-www-form-urlencoded" } }, (r) => { res.writeHead(r.statusCode, r.headers); r.pipe(res); });
    up.on("error", () => { try { res.writeHead(502).end(); } catch { /* closed */ } });
    res.on("close", () => up.destroy());
    up.end(body);
    return true;
  };
}

async function main() {
  const { startMock } = await import(pathToFileURL(path.join(UI, "test", "mock", "mocksplunk.mjs")).href);
  // a slow dispatch, so the job panel shows the build between slices
  const mock = await startMock({ events: 140_000, uniqueRefs: true, days: 7, dispatchDelayMs: 1500, user: { name: "admin", roles: ["admin"] } });
  const srv = await serve({ routes: proxy(mock.port) });
  const browser = await launch({ gpu: false });
  const t0 = mock.week.t0;
  const W1 = [t0 + DAY, t0 + 3 * DAY], W1b = [t0 + DAY, t0 + 4 * DAY], W2 = [t0 + 4 * DAY, t0 + 7 * DAY];
  const errors = [];
  const out = [];
  try {
    const ctx = await browser.newContext({ viewport: { width: 1440, height: 1000 }, deviceScaleFactor: 2 });
    await ctx.addInitScript(() => {
      try {
        if (window.name !== "wp-shots") { localStorage.clear(); sessionStorage.clear(); window.name = "wp-shots"; localStorage.setItem("webprint:theme", "light"); }
      } catch { /* blocked */ }
      window.$C = { LOCALE: "en-US", USERNAME: "analyst", APP: "webprint" };
    });
    const page = await ctx.newPage();
    page.on("pageerror", (e) => errors.push(`pageerror: ${e}`));
    const boot = async () => {
      await page.waitForFunction(() => window.__webprintReady || window.__webprintError, null, { timeout: 180000 });
      const bootErr = await page.evaluate(() => window.__webprintError || null);
      if (bootErr) throw new Error(String(bootErr));
      const info = page.locator(".wp-banner.info.compact button.x");
      if (await info.count()) await info.first().click();
    };
    await page.goto(`${srv.url}/test/browser/dist/index.html?source=splunk`);
    await boot();

    const clearToasts = async () => {
      for (let n = 0; n < 10 && await page.locator(".wp-toast").count(); n++) { await page.locator(".wp-toast").first().click().catch(() => {}); await page.waitForTimeout(100); }
    };
    const dismissJobs = async () => {
      for (let n = 0; n < 5 && await page.locator('[data-testid="job-dismiss"]').count(); n++) { await page.locator('[data-testid="job-dismiss"]').first().click(); await page.waitForTimeout(150); }
    };
    const shot = async (i, opts = {}) => {
      const f = path.join(APP, `screenshot-${NAMES[i]}.png`);
      await clearToasts();
      if (opts.dismissJob) await dismissJobs();
      if (!opts.keepMouse) await page.mouse.move(0, 0);
      await page.waitForTimeout(400);
      const text = await (opts.locator || page.locator("body")).textContent();
      if (IPV4.test(text.replace(/\b0\.\d+\.\d+\.\d+\b/g, ""))) errors.push(`${NAMES[i]}: an address in the screenshot's text`);
      if (opts.locator) await opts.locator.screenshot({ path: f }); else await page.screenshot({ path: f, clip: opts.clip, fullPage: !!opts.fullPage });
      out.push(f);
    };
    const status = () => page.locator('[data-testid="job-panel"]').getAttribute("data-status").catch(() => "");
    const waitEnd = async () => {
      await page.waitForFunction(() => ["done", "failed", "cancelled"].includes(document.querySelector('[data-testid="job-panel"]')?.dataset.status), null, { timeout: 900000 });
      if (await status() !== "done") throw new Error(await page.locator('[data-testid="job-summary"]').textContent());
    };
    const setWindow = async (w, name) => {
      if (name) await page.fill('[data-testid="base-name"]', name);
      await page.fill('[data-testid="base-earliest"]', iso(w[0]));
      await page.fill('[data-testid="base-latest"]', iso(w[1]));
    };
    const baseCard = page.locator("section.wp-card", { has: page.locator('[data-testid="base-build"]') });

    await page.click("#tab-data");
    await page.waitForSelector('[data-testid="row-budget"]');

    // "default" over two whole UTC days: 8 slices, all fetched
    await setWindow(W1, "default");
    await page.click('[data-testid="base-build"]');
    await page.waitForSelector('[data-testid="job-panel"][data-status="running"]', { timeout: 60000 });
    await waitEnd();
    await dismissJobs();

    // 1. one day on: the plan of "default" over three days, 8 of its 12 slices stored
    await setWindow(W1b);
    await page.click('[data-testid="base-plan"]');
    await page.waitForFunction(() => /are fetched \(about/.test(document.querySelector('[data-testid="plan-sliced"]')?.textContent || ""), null, { timeout: 120000 });
    await baseCard.scrollIntoViewIfNeeded();
    await shot(0, { locator: baseCard, dismissJob: true });

    // 3. build it: the job panel with a fetched slice in progress, Details open
    await page.click('[data-testid="base-build"]');
    await page.waitForSelector('[data-testid="job-panel"][data-status="running"]', { timeout: 60000 });
    if ((await page.locator('[data-testid="job-details"]').getAttribute("aria-expanded")) !== "true") await page.click('[data-testid="job-details"]');
    await page.waitForFunction(() => {
      const b = document.querySelector('[data-testid="build-cells"]')?.textContent || "";
      const m = /^Slice (\d+) of 12 .* from this browser \u00b7 (\d+) fetched$/.exec(b);
      return m && Number(m[1]) >= 9 && Number(m[1]) < 12 && Number(m[2]) >= 1 && /^Carry: /.test(document.querySelector('[data-testid="build-cache"]')?.textContent || "");
    }, null, { timeout: 600000, polling: 100 });
    const panel = page.locator('[data-testid="job-panel"]');
    await shot(2, { locator: panel });
    await waitEnd();
    await dismissJobs();

    // 2. "weekly" over the last three days, killed by a reload after slice 4; the resume banner
    await setWindow(W2, "weekly");
    await page.click('[data-testid="base-build"]');
    await page.waitForSelector('[data-testid="job-panel"][data-status="running"]', { timeout: 60000 });
    await page.waitForFunction(() => Number((/^Slice (\d+)/.exec(document.querySelector('[data-testid="build-cells"]')?.textContent || "") || [])[1] || 0) >= 5, null, { timeout: 300000 });
    await page.reload();
    await boot();
    await page.click("#tab-data");
    const offer = page.locator('[data-testid="baseline-resume"][data-action="resume"]');
    await offer.waitFor({ timeout: 60000 }).catch(async (e) => { throw new Error(`no resume offer: ${JSON.stringify(await page.locator('[data-testid="baseline-resume"]').evaluateAll((b) => b.map((x) => [x.dataset.action, x.textContent])))} ${e.message.split("\n")[0]}`); });
    await baseCard.scrollIntoViewIfNeeded();
    await shot(1, { locator: baseCard });

    // resume it, so both baselines are saved with their slices
    await page.click('[data-testid="baseline-resume-go"]');
    await page.waitForSelector('[data-testid="job-panel"][data-status="running"]', { timeout: 60000 });
    await waitEnd();
    await dismissJobs();

    // 4. the saved baselines with the Slice cache column, and the Delete dialog of "weekly"
    const table = page.locator('[data-testid="baselines-saved"]');
    await table.locator('tr[data-baseline="weekly"] [data-testid="baseline-cache"]').waitFor({ timeout: 30000 });
    await table.locator('tr[data-baseline="default"] [data-testid="baseline-cache"]').waitFor({ timeout: 30000 });
    await clearToasts();
    // the table just under the sticky header, so the centred dialog leaves it in view
    await page.evaluate(() => { const r = document.querySelector('[data-testid="baselines-saved"]').getBoundingClientRect(); window.scrollBy(0, r.top - 190); });
    await table.locator('tr[data-baseline="weekly"] [data-testid="baseline-delete"]').click();
    await page.waitForSelector('[data-testid="baseline-delete-dialog"]');
    await shot(3, { keepMouse: true });
    await page.click('[data-testid="baseline-delete-cancel"]');

    // 5. Settings: stored baseline slices
    await page.click("#tab-settings");
    const sc = page.locator('[data-testid="slice-cache"]');
    await sc.waitFor();
    await page.waitForFunction(() => /^OPFS: [\d.]+ [KMG]?B of slices in 2 baselines/.test(document.querySelector('[data-testid="bl-cache-storage"]')?.textContent || ""), null, { timeout: 30000 });
    const card = page.locator("section.wp-card", { has: sc });
    await card.scrollIntoViewIfNeeded();
    await shot(4, { locator: card });
    await ctx.close();

    fs.mkdirSync(SHOTS, { recursive: true });
    out.forEach((f) => {
      const name = path.basename(f).replace(/^screenshot-/, "");
      const n = FIRST + NAMES.indexOf(name.replace(/\.png$/, ""));
      fs.copyFileSync(f, path.join(SHOTS, `${String(n).padStart(2, "0")}-${name}`));
    });
    if (errors.length) throw new Error(errors.join("\n"));
    console.log(out.map((f) => path.relative(ROOT, f)).join("\n"));
    console.log(`mock: ${mock.stats.jobs} jobs, ${mock.stats.dispatchedIr} IR searches, ${mock.leftJobs().length} left`);
  } finally { await browser.close().catch(() => {}); await srv.close(); await mock.close(); }
}

main().catch((e) => { console.error(e); process.exit(1); });
