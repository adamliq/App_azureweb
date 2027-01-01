// Screenshots of the 0.1.8 baseline-at-scale UI (design 14 stage E; splunk/DESIGN.md 30), taken
// against the mock splunkd of the job path (test/mock/mocksplunk.mjs: a plain user, 3 searches,
// 100 MB of search disk) with a week of 500 000 events x k = 10 = 5M records and a 0.6 GB memory
// budget, so the baseline must be sampled (the same set-up as baseline_budget.spec.cjs):
//   1. data-baseline-sampled  the Baseline card after the build: plan text, quota line, badge
//   2. data-baseline-refused  the refusal card at a 90 % minimum
//   3. job-panel-baseline     the job panel while the build fetches: slice i/n, rows, MB, ETA,
//                             Details with the searches and the quota (no addresses)
//   4. sampled-badge          Overview of a run scored on the sampled baseline: the header pill
//                             with its popover and the fixed banner note
//   5. settings-sample-min    the Settings field "Baseline sample minimum"
// 1440x1000 at deviceScaleFactor 2, written to splunk/app/ and copied to screenshots/NN-*.png
// (README). Run after `node build.mjs --harness`:
//
//   node test/browser/shots_v018.cjs [first-number]   (default 53)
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
const FIRST = Number(process.argv[2] || 53);
const NAMES = ["data-baseline-sampled", "data-baseline-refused", "job-panel-baseline", "sampled-badge", "settings-sample-min"];
const IPV4 = /\b(?:\d{1,3}\.){3}\d{1,3}\b/;
const iso = (t) => new Date(t * 1000).toISOString().slice(0, 16);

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
  // a slow scan rate, so the job panel shows several slices, the rate and the ETA
  const mock = await startMock({ events: 500_000, k: 10, jobRate: 60_000 });
  const srv = await serve({ routes: proxy(mock.port) });
  const browser = await launch({ gpu: false });
  const memGB = 0.6;
  const t0 = mock.week.t0, t1 = t0 + 7 * 86400;
  const errors = [];
  const out = [];
  try {
    const ctx = await browser.newContext({ viewport: { width: 1440, height: 1000 }, deviceScaleFactor: 2 });
    await ctx.addInitScript((gb) => {
      try {
        if (window.name !== "wp-shots") {
          localStorage.clear(); sessionStorage.clear(); window.name = "wp-shots";
          localStorage.setItem("webprint:theme", "light");
          localStorage.setItem("webprint:memBudgetGB", String(gb));
        }
      } catch { /* blocked */ }
      window.$C = { LOCALE: "en-US", USERNAME: "analyst", APP: "webprint" };
    }, memGB);
    const page = await ctx.newPage();
    page.on("pageerror", (e) => errors.push(`pageerror: ${e}`));
    await page.goto(`${srv.url}/test/browser/dist/index.html?source=splunk`);
    await page.waitForFunction(() => window.__webprintReady || window.__webprintError, null, { timeout: 180000 });
    const bootErr = await page.evaluate(() => window.__webprintError || null);
    if (bootErr) throw new Error(String(bootErr));
    await page.evaluate((gb) => window.__webprint.client.call("setMemBudget", { budgetGB: gb }), memGB);

    const clearToasts = async () => {
      for (let n = 0; n < 10 && await page.locator(".wp-toast").count(); n++) { await page.locator(".wp-toast").first().click().catch(() => {}); await page.waitForTimeout(100); }
    };
    const shot = async (i, opts = {}) => {
      const f = path.join(APP, `screenshot-${NAMES[i]}.png`);
      await clearToasts();
      if (opts.dismissJob) for (let n = 0; n < 5 && await page.locator('[data-testid="job-dismiss"]').count(); n++) { await page.locator('[data-testid="job-dismiss"]').first().click(); await page.waitForTimeout(150); }
      if (!opts.keepMouse) await page.mouse.move(0, 0);
      await page.waitForTimeout(400);
      const text = await (opts.locator || page.locator("body")).textContent();
      if (IPV4.test(text.replace(/\b0\.\d+\.\d+\.\d+\b/g, ""))) errors.push(`${NAMES[i]}: an address in the screenshot's text`);
      if (opts.locator) await opts.locator.screenshot({ path: f }); else await page.screenshot({ path: f, clip: opts.clip, fullPage: !!opts.fullPage });
      out.push(f);
    };
    const baseCard = page.locator("section.wp-card", { has: page.locator('[data-testid="base-build"]') });

    // the "no GPU" note of the headless browser is not part of these views: dismiss it
    const info = page.locator(".wp-banner.info.compact button.x");
    if (await info.count()) await info.first().click();

    // Plan the week
    await page.click("#tab-data");
    await page.waitForSelector('[data-testid="row-budget"]');
    await page.fill('[data-testid="base-earliest"]', iso(t0));
    await page.fill('[data-testid="base-latest"]', iso(t1));
    await page.click('[data-testid="base-plan"]');
    await page.waitForSelector('[data-testid="plan-text"]', { timeout: 180000 });

    // 3. Build: the job panel mid-fetch, Details open, once the ETA is known
    await page.click('[data-testid="base-build"]');
    await page.waitForSelector('[data-testid="job-panel"][data-status="running"]', { timeout: 60000 });
    if ((await page.locator('[data-testid="job-details"]').getAttribute("aria-expanded")) !== "true") await page.click('[data-testid="job-details"]');
    await page.waitForFunction(() => {
      const c = document.querySelector('[data-testid="job-counts"]')?.textContent || "";
      const m = /^Slice (\d+) of (\d+) /.exec(c);
      const r = document.querySelector('[data-testid="job-rate"]')?.textContent || "";
      return m && /left/.test(r) && Number(m[1]) >= 3 && Number(m[1]) < Number(m[2]) && document.querySelector('[data-testid="job-fetch"]');
    }, null, { timeout: 600000, polling: 100 });
    await shot(2);
    await page.waitForFunction(() => ["done", "failed", "cancelled"].includes(document.querySelector('[data-testid="job-panel"]')?.dataset.status), null, { timeout: 900000 });
    if (await page.locator('[data-testid="job-panel"]').getAttribute("data-status") !== "done") throw new Error(await page.locator('[data-testid="job-summary"]').textContent());

    // 1. The Baseline card: plan, quota, the badge of the baseline in use
    await page.waitForSelector('[data-testid="baseline-card-sampled"]', { timeout: 30000 });
    await baseCard.scrollIntoViewIfNeeded();
    await shot(0, { locator: baseCard, dismissJob: true });

    // 4. Analyse a live hour; Overview with the pill's popover and the banner note
    await page.fill('[data-testid="live-earliest"]', iso(t0 + 3 * 86400 + 10 * 3600));
    await page.fill('[data-testid="live-latest"]', iso(t0 + 3 * 86400 + 11 * 3600));
    await page.click('[data-testid="live-analyse"]');
    const warnRun = page.locator('[data-testid="mem-warn-run"]');
    await Promise.race([warnRun.waitFor({ timeout: 120000 }).then(() => warnRun.click()).catch(() => {}),
      page.waitForSelector('[data-testid="job-panel"][data-status="done"] [data-testid="job-summary"]', { timeout: 120000 })]);
    await page.waitForFunction(() => document.querySelector('[data-testid="job-panel"]')?.dataset.status === "done"
      && [...document.querySelectorAll(".wp-pill")].some((p) => /^run /.test(p.textContent)), null, { timeout: 300000 });
    await page.click("#tab-overview");
    await page.waitForSelector('[data-testid="baseline-sampled"]', { timeout: 20000 });
    await page.waitForSelector('[data-banner="baseline-sampled"]', { timeout: 20000 });
    await clearToasts();
    for (let n = 0; n < 5 && await page.locator('[data-testid="job-dismiss"]').count(); n++) { await page.locator('[data-testid="job-dismiss"]').first().click(); await page.waitForTimeout(150); }
    await page.evaluate(() => window.scrollTo(0, 0));
    await page.click('[data-testid="baseline-sampled"] button');
    await page.waitForSelector('[data-testid="baseline-sampled-pop"]');
    await shot(3, { keepMouse: true, clip: { x: 0, y: 0, width: 1440, height: 420 } });
    await page.keyboard.press("Escape");

    // 5. Settings: the sample minimum, set to 90 %
    await page.click("#tab-settings");
    await page.fill('[data-testid="sample-min-pct"]', "90");
    await page.locator('[data-testid="sample-min-pct"]').dispatchEvent("change");
    // the card's Memory budget and Baseline sample minimum parts
    const minCard = page.locator("section.wp-card", { has: page.locator('[data-testid="sample-min"]') });
    const memH = minCard.locator("h3", { hasText: /^Memory budget$/i });
    await memH.scrollIntoViewIfNeeded();
    await page.evaluate(() => window.scrollBy(0, -40));
    const hb = await memH.boundingBox(), cb = await minCard.boundingBox();
    const sy = await page.evaluate(() => window.scrollY);  // boundingBox is viewport-relative; fullPage clips are page-relative
    await shot(4, { fullPage: true, clip: { x: cb.x, y: sy + hb.y - 16, width: cb.width, height: cb.y + cb.height - hb.y + 16 } });

    // 2. Plan again at 90 %: the refusal card
    await page.click("#tab-data");
    await page.click('[data-testid="base-plan"]');
    await page.waitForSelector('[data-testid="plan-refused"]', { timeout: 120000 });
    await baseCard.scrollIntoViewIfNeeded();
    await shot(1, { locator: baseCard, dismissJob: true });
    await ctx.close();

    fs.mkdirSync(SHOTS, { recursive: true });
    out.forEach((f) => {
      const name = path.basename(f).replace(/^screenshot-/, "");
      const n = FIRST + NAMES.indexOf(name.replace(/\.png$/, ""));
      fs.copyFileSync(f, path.join(SHOTS, `${String(n).padStart(2, "0")}-${name}`));
    });
    if (errors.length) throw new Error(errors.join("\n"));
    console.log(out.map((f) => path.relative(ROOT, f)).join("\n"));
    console.log(`mock: ${mock.stats.jobs} jobs, ${mock.leftJobs().length} left`);
  } finally { await browser.close().catch(() => {}); await srv.close(); await mock.close(); }
}

main().catch((e) => { console.error(e); process.exit(1); });
