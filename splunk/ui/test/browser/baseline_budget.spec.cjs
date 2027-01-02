// 0.1.8 stage D (design 8, 11.6, R27): a sampled baseline in Chromium, through the UI, against
// the mock splunkd of the job path (test/mock/mocksplunk.mjs, served on the page's origin; a
// plain user: 100 MB of search disk, 3 searches). The week holds 500 000 events x k = 10 = 5M
// records and the memory budget is 0.6 GB, so the window must be sampled.
//  1. Plan: the sampled plan text, the quota line, the Row budget maximum (input max and hint).
//  2. Build: the job panel shows slice i/n, rows, MB (and the ETA once known) and Details shows
//     the searches and the quota; no IP address in the panel's text at any tick; the done line
//     says "sampled N %".
//  3. Without a run, the header pill and the Data card badge name the sampled baseline.
//  4. Analyse: the pill and the fixed banner note on every view; the popover (Escape closes it);
//     the report JSON has sampling.baseline; the CSV name has the .sampled-N.Npct infix.
//  5. Analyse one IP (a targeted run): the pill follows the open run.
//  6. Settings: a minimum of 90 % makes Plan show the refusal card (no IP in it), with "Lower
//     the minimum"; a build is refused before any IR fetch.
// BIG=1: 5M events x k = 10 = 50M records at the 2 GB budget; the peak worker heap is recorded.
"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const path = require("node:path");
const fs = require("node:fs");
const http = require("node:http");
const { pathToFileURL } = require("node:url");
const { pw, launch, serve, record } = require("./_pw.cjs");

const UI = path.join(__dirname, "..", "..");
const OUT = path.join(__dirname, "out");
const BIG = process.env.BIG === "1";
const skip = (!pw && "playwright unavailable") || (!fs.existsSync(path.join(__dirname, "dist", "index.html")) && "run node build.mjs --harness first");
const IPV4 = /\b(?:\d{1,3}\.){3}\d{1,3}\b/;
const IPV6 = /\b(?:[0-9a-f]{1,4}:){2,7}[0-9a-f]{0,4}\b/i;
const iso = (t) => new Date(t * 1000).toISOString().slice(0, 16);
const VIEWS = ["overview", "anomalies", "campaigns", "ips", "assets", "graph", "patterns", "investigate", "data", "workers"];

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

async function openUi(browser, srv, memGB) {
  const ctx = await browser.newContext({ viewport: { width: 1400, height: 1000 }, acceptDownloads: true });
  await ctx.addInitScript((gb) => {
    try {
      if (window.name !== "wp-bb") {
        localStorage.clear(); sessionStorage.clear(); window.name = "wp-bb";
        localStorage.setItem("webprint:theme", "light");
        localStorage.setItem("webprint:memBudgetGB", String(gb));
      }
    } catch { /* blocked */ }
    window.$C = { LOCALE: "en-US", USERNAME: "analyst", APP: "webprint" };
  }, memGB);
  const page = await ctx.newPage();
  const errors = [];
  page.on("pageerror", (e) => errors.push(`pageerror: ${e}`));
  await page.goto(`${srv.url}/test/browser/dist/index.html?source=splunk`);
  await page.waitForFunction(() => window.__webprintReady || window.__webprintError, null, { timeout: 180000 });
  assert.equal(await page.evaluate(() => window.__webprintError || null), null);
  await page.evaluate((gb) => window.__webprint.client.call("setMemBudget", { budgetGB: gb }), memGB);
  return { ctx, page, errors };
}

/** the job panel's text while a job runs: every tick checked for addresses */
async function watchPanel(page, seen, until) {
  while (!(await until())) {
    const t = await page.locator('[data-testid="job-panel"]').textContent().catch(() => "");
    if (t) {
      seen.texts.push(t);
      assert.doesNotMatch(t, IPV4, t);
      assert.doesNotMatch(t, IPV6, t);
      const c = await page.locator('[data-testid="job-counts"]').textContent().catch(() => "");
      if (/^(Slice|Search) \d+ of \d+ \u00b7 [\d,]+ (of about [\d,]+ )?rows \u00b7 [\d,]+ MB/.test(c || "")) seen.fetch++;
      const r = await page.locator('[data-testid="job-rate"]').textContent().catch(() => "");
      if (/^about \d+ (s|min) left/.test(r || "") && /left$/.test(await page.locator('[data-testid="job-counts"]').getAttribute("title").catch(() => "") || "")) seen.eta++;
      const d = await page.locator('[data-testid="job-fetch"]').textContent().catch(() => "");
      if (d) seen.detail = d;
    }
    await page.waitForTimeout(150);
  }
}

async function download(page, click) {
  const [dl] = await Promise.all([page.waitForEvent("download", { timeout: 120000 }), click()]);
  const file = path.join(OUT, `bb-${Date.now()}-${dl.suggestedFilename()}`);
  await dl.saveAs(file);
  return { name: dl.suggestedFilename(), file };
}

test("sampled baseline in the UI: plan, progress, badge on every view, exports, refusal", { skip, timeout: BIG ? 7200000 : 1200000 }, async () => {
  fs.mkdirSync(OUT, { recursive: true });
  const { startMock } = await import(pathToFileURL(path.join(UI, "test", "mock", "mocksplunk.mjs")).href);
  const events = BIG ? 5_000_000 : 500_000;
  const mock = await startMock({ events, k: 10, jobRate: 1_500_000 });
  const srv = await serve({ routes: proxy(mock.port) });
  const browser = await launch({ gpu: false });
  const memGB = BIG ? 2 : 0.6;
  const t0 = mock.week.t0, t1 = t0 + 7 * 86400;
  const res = { events, k: 10, memGB, rows: mock.week.totalRows };
  try {
    const { page, errors } = await openUi(browser, srv, memGB);
    await page.click("#tab-data");
    await page.waitForSelector('[data-testid="row-budget"]');

    // 1. Plan
    await page.fill('[data-testid="base-earliest"]', iso(t0));
    await page.fill('[data-testid="base-latest"]', iso(t1));
    await page.click('[data-testid="base-plan"]');
    await page.waitForSelector('[data-testid="plan-text"]', { timeout: 180000 }).catch(async (e) => {
      throw new Error(`${e.message}\npanel: ${await page.locator('[data-testid="job-panel"]').textContent().catch(() => "")}\nerrors: ${errors.join(" | ")}`);
    });
    const planTxt = (await page.locator('[data-testid="plan-text"]').textContent()).trim();
    res.plan = planTxt;
    assert.match(planTxt, new RegExp(`^The window holds about ${(mock.week.totalRows / 1e6).toFixed(0)},\\d{3},\\d{3} records \\(10 per event\\)\\. A Row budget of [\\d,]+ \\((raised to reach the 2 % minimum; )?at most [\\d,]+\\) gives \\d+ blocks? of (\\d+ min|\\d+ h), about [\\d,]+ records: sampled \\d+\\.\\d %, \\d+ of 14 weekday/half-day periods \\(a time-block sample\\)\\.$`), planTxt);
    assert.match(await page.locator('[data-testid="plan-quota"]').textContent(), /^Splunk quota \(your roles\): 3 searches, 100 MB of search disk; \d searche?s? at a time\.$/);
    const hint = await page.locator('[data-testid="row-budget"]').textContent();
    const max = Number(/At most ([\d,]+)/.exec(hint)[1].replace(/,/g, ""));
    assert.ok(max >= 100000 && max % 100000 === 0, hint);
    assert.equal(await page.locator('[data-testid="row-budget-input"]').getAttribute("max"), String(max));
    // review F3: the default shown is never above the maximum; 0.1.9 (design 14, D6, D7): a
    // baseline built in slices is exact up to the maximum, else sampled to min(max, 3,000,000)
    assert.equal(await page.locator('[data-testid="row-budget-input"]').getAttribute("placeholder"), `${max.toLocaleString("en-US")} (default)`);
    assert.ok(hint.startsWith(`At most ${max.toLocaleString("en-US")}: what this tab's memory holds when the baseline is built in slices. Empty: a window of up to ${max.toLocaleString("en-US")} records is used whole (exact); a larger one is sampled to about ${Math.min(max, 3000000).toLocaleString("en-US")} records`), hint);
    res.rowsMax = max;
    // a typed value above the maximum is clamped
    await page.fill('[data-testid="row-budget-input"]', String(max * 10));
    await page.locator('[data-testid="row-budget-input"]').dispatchEvent("change");
    assert.equal(await page.locator('[data-testid="row-budget-input"]').inputValue(), String(max));
    await page.fill('[data-testid="row-budget-input"]', "");
    await page.locator('[data-testid="row-budget-input"]').dispatchEvent("change");

    // 2. Build, with the job panel's Details open
    const seen = { texts: [], fetch: 0, eta: 0, detail: "" };
    const tb = Date.now();
    await page.click('[data-testid="base-build"]');
    await page.waitForSelector('[data-testid="job-panel"][data-status="running"]', { timeout: 60000 });
    if ((await page.locator('[data-testid="job-details"]').getAttribute("aria-expanded")) !== "true") await page.click('[data-testid="job-details"]');
    const ended = async () => ["done", "failed", "cancelled"].includes(await page.locator('[data-testid="job-panel"]').getAttribute("data-status").catch(() => ""));
    await watchPanel(page, seen, ended);
    res.panelS = (Date.now() - tb) / 1000;
    const sum = await page.locator('[data-testid="job-summary"]').textContent();
    res.summary = sum;
    assert.equal(await page.locator('[data-testid="job-panel"]').getAttribute("data-status"), "done", `${sum}\n${errors.join(" | ")}`);
    assert.match(sum, /^Done in .* \u00b7 baseline "default" v\d+ \u00b7 [\d,]+ sessions \u00b7 sampled \d+\.\d %/);
    assert.ok(seen.fetch > 0, "the fetch line was shown");
    assert.match(seen.detail, /^\d+ searche?s? running \(limit \d; quota 3 searches, 100 MB\)/, seen.detail);
    res.etaSeen = seen.eta;
    const slicesTotal = Math.max(...seen.texts.map((t) => Number((/(?:Slice|Search) \d+ of (\d+) \u00b7/.exec(t) || [])[1] || 0)));
    res.slices = slicesTotal;
    if (res.panelS > 40 && slicesTotal >= 4) assert.ok(seen.eta > 0, "the ETA appears once two slices are done");
    assert.equal(mock.leftJobs().length, 0, "no job left in Splunk");

    // 3. No run open: the pill names the baseline in use; the Data card too
    await page.waitForSelector('[data-testid="baseline-sampled"]', { timeout: 30000 });
    const pill = await page.locator('[data-testid="baseline-sampled"] button').textContent();
    const pct = /Sampled (\d+\.\d) %/.exec(pill)[1];
    const warnTxt = await page.locator('[data-testid="job-panel"]').textContent().catch(() => "");
    // 0.1.9 (R27): this mock week's join references recur across the window, so the sliced build
    // falls back to one piece, which holds fewer rows than the sliced plan: it is planned again
    // within that (join_span_resampled) and the badge names the rate built, below the plan's
    const planPct = Number(/sampled (\d+\.\d) %/.exec(planTxt)[1]);
    if (/join_span_resampled/.test(warnTxt)) {
      assert.ok(Number(pct) < planPct && /re-planned once \(to build in one piece\)/.test(warnTxt), `${pill} / ${planTxt} / ${warnTxt}`);
    } else assert.ok(planTxt.includes(`sampled ${pct} %`), `${pill} / ${planTxt} / ${warnTxt}`);
    assert.equal(await page.locator('[data-testid="baseline-card-sampled"]').count(), 1);
    assert.equal(await page.locator('[data-testid="plan-refused"]').count(), 0);
    res.pill = pill.trim();

    // 4. Analyse a live hour inside the week
    await page.fill('[data-testid="live-earliest"]', iso(t0 + 3 * 86400 + 10 * 3600));
    await page.fill('[data-testid="live-latest"]', iso(t0 + 3 * 86400 + 11 * 3600));
    await page.click('[data-testid="live-analyse"]');
    const warnRun = page.locator('[data-testid="mem-warn-run"]');
    await Promise.race([warnRun.waitFor({ timeout: 120000 }).then(() => warnRun.click()).catch(() => {}),
      page.waitForSelector('[data-testid="job-panel"][data-status="done"] [data-testid="job-summary"]', { timeout: 120000 })]);
    await page.waitForFunction(() => document.querySelector('[data-testid="job-panel"]')?.dataset.status === "done" && /Analysing|Done/.test(document.querySelector('[data-testid="job-summary"]')?.textContent || "")
      && [...document.querySelectorAll(".wp-pill")].some((p) => /^run /.test(p.textContent)), null, { timeout: 300000 });
    for (const v of VIEWS) {
      await page.click(`#tab-${v}`);
      await page.waitForSelector('[data-testid="baseline-sampled"]', { timeout: 20000 });
      assert.match(await page.locator('[data-testid="baseline-sampled"] button').textContent(), new RegExp(`Sampled ${pct.replace(".", "\\.")} %`), v);
      const ban = page.locator('[data-banner="baseline-sampled"]');
      assert.equal(await ban.count(), 1, `banner on ${v}`);
      assert.equal(await ban.locator("button").count(), 0, "the baseline note cannot be dismissed");
    }
    // the popover: opens, holds the facts, Escape closes it and focus returns to the pill
    await page.click('[data-testid="baseline-sampled"] button');
    const pop = await page.locator('[data-testid="baseline-sampled-pop"]').textContent();
    assert.match(pop, /time-block sample: [\d,]+ time blocks? of (\d+ min|\d+ h) \(\d+\.\d\d % of the window's events/);
    assert.doesNotMatch(pop, IPV4);
    await page.keyboard.press("Escape");
    assert.equal(await page.locator('[data-testid="baseline-sampled-pop"]').count(), 0);
    assert.equal(await page.evaluate(() => document.activeElement?.closest('[data-testid="baseline-sampled"]') !== null), true);
    // dark theme and forced colours: the pill stays visible with a border
    await page.evaluate(() => document.querySelector(".wp-root")?.setAttribute("data-theme", "dark"));
    await page.emulateMedia({ forcedColors: "active" });
    const bw = await page.locator('[data-testid="baseline-sampled"] button').evaluate((b) => getComputedStyle(b).borderLeftWidth);
    assert.equal(bw, "4px");
    await page.emulateMedia({ forcedColors: "none" });
    await page.evaluate(() => document.querySelector(".wp-root")?.setAttribute("data-theme", "light"));
    // exports: the report JSON carries the block, the CSV name the infix
    await page.click("#tab-data");
    const j = await download(page, () => page.click('[data-testid="export-report-json"]'));
    const rep = JSON.parse(fs.readFileSync(j.file, "utf8"));
    assert.ok(rep.sampling?.baseline, "report.sampling.baseline");
    assert.equal(rep.sampling.baseline.method, "tiles");
    assert.equal(`${Math.floor(rep.sampling.baseline.fraction_bp / 100)}.${Math.floor((rep.sampling.baseline.fraction_bp % 100) / 10)}`, pct);
    const c = await download(page, () => page.click('[data-testid="export-report-csv"]'));
    assert.match(c.name, new RegExp(`\\.sampled-${pct.replace(".", "\\.")}pct\\.csv$`), c.name);
    fs.rmSync(j.file, { force: true }); fs.rmSync(c.file, { force: true });
    res.csvName = c.name;

    // 5. Analyse one IP: the targeted run is scored against the sampled baseline too
    const card = page.locator('[data-testid="target-card"]');
    await page.fill('[data-testid="target-ips"]', "203.0.113.150");
    await card.locator('input[type="datetime-local"]').nth(0).fill(iso(t0 + 3 * 86400 + 10 * 3600));
    await card.locator('input[type="datetime-local"]').nth(1).fill(iso(t0 + 3 * 86400 + 11 * 3600));
    const runBefore = await page.locator(".wp-pill", { hasText: /^run / }).textContent();
    await page.click('[data-testid="target-analyse"]');
    await page.waitForFunction((rb) => document.querySelector('[data-testid="job-panel"]')?.dataset.status === "done"
      && [...document.querySelectorAll(".wp-pill")].some((p) => /^run /.test(p.textContent) && p.textContent !== rb), runBefore, { timeout: 300000 });
    assert.equal(await page.locator('[data-testid="baseline-sampled"]').count(), 1, "the pill follows the targeted run");

    // 6. A minimum of 90 %: Plan shows the refusal card, and Build is refused before any IR fetch
    await page.click("#tab-settings");
    await page.fill('[data-testid="sample-min-pct"]', "90");
    await page.locator('[data-testid="sample-min-pct"]').dispatchEvent("change");
    assert.equal(await page.evaluate(() => localStorage.getItem("webprint:sampleMinPct")), "90");
    await page.click("#tab-data");
    await page.click('[data-testid="base-plan"]');
    await page.waitForSelector('[data-testid="plan-refused"]', { timeout: 120000 });
    const rtext = await page.locator('[data-testid="plan-refused"]').textContent();
    assert.equal(await page.locator('[data-testid="plan-refused"]').getAttribute("data-code"), "sample_below_min");
    assert.match(rtext, /below the 90\.0 % minimum set in Settings\..*Nothing was fetched\./);
    assert.doesNotMatch(rtext, IPV4);
    assert.equal(await page.locator('[data-testid="refused-memory"]').count(), 1);
    assert.equal(await page.evaluate(() => document.activeElement?.id), "wp-refused-h", "focus moves to the card");
    const irBefore = mock.stats.dispatchedIr;
    await page.click('[data-testid="base-build"]');
    await page.waitForSelector('[data-testid="job-panel"][data-status="failed"]', { timeout: 120000 });
    assert.match(await page.locator('[data-testid="job-summary"]').textContent(), /^Not started: This window holds about .* Nothing was fetched\.$/);
    await page.waitForSelector('[data-testid="plan-refused"]');
    assert.equal(mock.stats.dispatchedIr, irBefore, "no IR slice was fetched");
    // Lower the minimum (this page load only) when the best sample is at least 1 %
    if (await page.locator('[data-testid="refused-lower"]').count()) {
      await page.click('[data-testid="refused-lower"]');
      await page.waitForSelector('[data-testid="plan-text"]', { timeout: 120000 });
      assert.equal(await page.evaluate(() => localStorage.getItem("webprint:sampleMinPct")), "90", "Settings keeps its value");
    }
    const ls = await page.evaluate(() => JSON.stringify({ ...localStorage }));
    assert.doesNotMatch(ls, IPV4, "no address in localStorage");
    assert.deepEqual(errors, []);
    res.ok = true;
  } finally {
    res.mock = { jobs: mock.stats.jobs, irMB: Math.round(mock.stats.irBytesSent / 2 ** 20), irRows: mock.stats.irRowsSent, pushdown: mock.stats.pushdown || 0, left: mock.leftJobs().length };
    record("baseline_budget", res);
    await browser.close().catch(() => {});
    await srv.close();
    await mock.close();
  }
});
