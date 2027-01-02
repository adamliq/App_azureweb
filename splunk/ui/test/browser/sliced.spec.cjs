// 0.1.9 stage E (design 12, 13, 14, 16.5; R19, R20, R27): a baseline built in 6-hour slices in
// Chromium, through the UI, against the mock splunkd (test/mock/mocksplunk.mjs, proxied on the
// page's origin; OPFS on http://localhost).
//  1. Data card: the whole-UTC-day window hint, the sliced Row budget hint, Plan's slice text.
//  2. Build: the job panel's slice line (build-cells), "Search i of n" fetch line, the Details
//     cache line (build-cache); no address in the panel at any tick; the done line counts slices;
//     the current-baseline line says "Built exactly from N slices"; the Slice cache column.
//  3. Plan the same window again: every slice is stored in this browser.
//  4. A build killed by a reload (R19: a second tab meanwhile sees "being built in another tab",
//     no Resume); after the reload the resume banner; Resume fetches only the unfinished slices;
//     its state digest equals a full build of the same window under another name.
//  5. Delete (a confirmation dialog: focus, Escape, Cancel, Delete), Clear cache, Settings
//     (lifetime, the storage line, Clear all); dark theme and forced colours on the banner.
//  6. Privacy: no address in localStorage, the manifests, job.json, plan.json, the file names,
//     the job panel, the Baseline card and the Settings card.
//  7. No OPFS (?wp_storage=memory, D3) and an HTTP origin (R20): the Data card says why slices
//     are not kept, and offers no resume.
"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const path = require("node:path");
const fs = require("node:fs");
const http = require("node:http");
const { pathToFileURL } = require("node:url");
const { pw, launch, serve, record } = require("./_pw.cjs");

const UI = path.join(__dirname, "..", "..");
const skip = (!pw && "playwright unavailable") || (!fs.existsSync(path.join(__dirname, "dist", "index.html")) && "run node build.mjs --harness first");
const IPV4 = /\b(?:\d{1,3}\.){3}\d{1,3}\b/;
const IPV6 = /\b(?:[0-9a-f]{1,4}:){2,7}[0-9a-f]{0,4}\b/i;
// stored JSON holds ISO times ("00:00:00"): they are taken out before the IPv6 check
const noIp = (t, what) => {
  const s = String(t || "");
  assert.doesNotMatch(s, IPV4, `${what}: ${s.slice(0, 400)}`);
  assert.doesNotMatch(s.replace(/\d{4}-\d\d-\d\dT\d\d:\d\d(:\d\d(\.\d+)?)?Z?/g, "T"), IPV6, `${what}: ${s.slice(0, 400)}`);
  assert.doesNotMatch(s, /2001:db8|::ffff:/i, what);
};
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

async function openUi(ctx, base, query = "") {
  const page = await ctx.newPage();
  const errors = [];
  page.on("pageerror", (e) => errors.push(`pageerror: ${e}`));
  await page.goto(`${base}/test/browser/dist/index.html?source=splunk${query}`);
  await page.waitForFunction(() => window.__webprintReady || window.__webprintError, null, { timeout: 180000 });
  assert.equal(await page.evaluate(() => window.__webprintError || null), null);
  return { page, errors };
}

async function newCtx(browser) {
  const ctx = await browser.newContext({ viewport: { width: 1400, height: 1000 } });
  await ctx.addInitScript(() => {
    try {
      if (window.name !== "wp-sl") { localStorage.clear(); sessionStorage.clear(); window.name = "wp-sl"; localStorage.setItem("webprint:theme", "light"); }
    } catch { /* blocked */ }
    window.$C = { LOCALE: "en-US", USERNAME: "analyst", APP: "webprint" };
  });
  return ctx;
}

const status = (page) => page.locator('[data-testid="job-panel"]').getAttribute("data-status").catch(() => "");
const ended = async (page) => ["done", "failed", "cancelled"].includes(await status(page));

/** every tick of the job panel: no address; the build and fetch lines as designed */
async function watchPanel(page, seen, until) {
  while (!(await until())) {
    const t = await page.locator('[data-testid="job-panel"]').textContent().catch(() => "");
    if (t) {
      noIp(t, "job panel");
      const b = await page.locator('[data-testid="build-cells"]').textContent().catch(() => "");
      const m = /^Slice (\d+) of (\d+) \(6 h, UTC\)( \u00b7 (\d+) from this browser)? \u00b7 (\d+) fetched$/.exec(b || "");
      if (m) { seen.cells = Math.max(seen.cells, Number(m[1])); seen.total = Number(m[2]); seen.build++; }
      const c = await page.locator('[data-testid="job-counts"]').textContent().catch(() => "");
      if (/^Search \d+ of \d+ \u00b7 [\d,]+ (of about [\d,]+ )?rows \u00b7 [\d,]+ MB/.test(c || "")) seen.search++;
      const d = await page.locator('[data-testid="build-cache"]').textContent().catch(() => "");
      if (d) seen.detail = d;
      if (seen.onTick) await seen.onTick(seen);
    }
    await page.waitForTimeout(100);
  }
}

async function setWindow(page, w, name) {
  await page.fill('[data-testid="base-earliest"]', iso(w[0]));
  await page.fill('[data-testid="base-latest"]', iso(w[1]));
  if (name) await page.locator('[data-testid="base-earliest"]').locator("xpath=../..").locator("input").first().fill(name);
}

async function build(page, { details = true } = {}) {
  const seen = { cells: 0, total: 0, build: 0, search: 0, detail: "" };
  await page.click('[data-testid="base-build"]');
  await page.waitForSelector('[data-testid="job-panel"][data-status="running"]', { timeout: 60000 });
  if (details && (await page.locator('[data-testid="job-details"]').getAttribute("aria-expanded")) !== "true") await page.click('[data-testid="job-details"]');
  await watchPanel(page, seen, () => ended(page));
  seen.summary = await page.locator('[data-testid="job-summary"]').textContent();
  assert.equal(await status(page), "done", seen.summary);
  return seen;
}

/** the JSON files and every file name under this origin's OPFS webprint directory */
const opfsFiles = (page) => page.evaluate(async () => {
  const out = { json: [], names: [] };
  const walk = async (dir, p) => {
    for await (const [n, h] of dir.entries()) {
      if (h.kind === "directory") await walk(h, `${p}${n}/`);
      else {
        out.names.push(`${p}${n}`);
        if (/\.json(\.tmp)?$/.test(n)) out.json.push([`${p}${n}`, await (await h.getFile()).text()]);
      }
    }
  };
  await walk(await navigator.storage.getDirectory(), "");
  return out;
});

const digest = (page) => page.evaluate(() => window.__webprint.client.call("stateDigest", {})).then((d) => JSON.stringify(d));

test("a baseline built in slices: plan text, progress, cache column, kill-and-resume, delete, clear, settings, privacy", { skip, timeout: 1800000 }, async () => {
  const { startMock } = await import(pathToFileURL(path.join(UI, "test", "mock", "mocksplunk.mjs")).href);
  const mock = await startMock({ events: 140_000, uniqueRefs: true, days: 7, dispatchDelayMs: 700, user: { name: "admin", roles: ["admin"] } });
  const srv = await serve({ routes: proxy(mock.port) });
  const browser = await launch({ gpu: false });
  const t0 = mock.week.t0;
  const W1 = [t0 + DAY, t0 + 3 * DAY], W2 = [t0 + 3 * DAY, t0 + 6 * DAY];
  const res = {};
  try {
    const ctx = await newCtx(browser);
    const { page, errors } = await openUi(ctx, srv.url);
    await page.click("#tab-data");
    await page.waitForSelector('[data-testid="row-budget"]');
    // 1. the default window starts at 00:00 UTC (D8, R27); the sliced hint (D6, D7)
    const since = await page.locator('[data-testid="base-window-since"]').textContent();
    assert.match(since, /^The window starts at 00:00 UTC on \d+ [A-Z][a-z]{2}: whole UTC days, so the next day's build fetches only the new slices\.$/, since);
    assert.match(await page.locator('[data-testid="base-earliest"]').inputValue(), /T00:00$/);
    const hint = await page.locator('[data-testid="row-budget"]').textContent();
    assert.match(hint, /^At most [\d,]+: what this tab's memory holds when the baseline is built in slices\. Empty: a window of up to [\d,]+ records is used whole \(exact\)/, hint);
    res.rowsMax = Number(/At most ([\d,]+)/.exec(hint)[1].replace(/,/g, ""));
    await setWindow(page, W1);
    await page.click('[data-testid="base-plan"]');
    await page.waitForSelector('[data-testid="plan-sliced"]', { timeout: 120000 });
    await page.waitForFunction(() => /None is stored/.test(document.querySelector('[data-testid="plan-sliced"]')?.textContent || ""), null, { timeout: 60000 });
    const p1 = (await page.locator('[data-testid="plan-sliced"]').textContent()).trim();
    assert.match(p1, /^Built in 8 slices of 6 h \(UTC\)\. None is stored in this browser yet; finished slices are kept for 48 h after their last use, so a stopped build resumes and the next day's build fetches only the new slices\.$/, p1);
    assert.match(await page.locator('[data-testid="plan"]').textContent(), /to transfer in \d+ searche?s?\./);

    // 2. build "default" over W1
    const ir0 = mock.stats.dispatchedIr;
    const a = await build(page);
    res.buildA = { ...a, ir: mock.stats.dispatchedIr - ir0 };
    assert.equal(a.total, 8);
    assert.ok(a.build > 0 && a.search > 0, JSON.stringify(a));
    assert.match(a.detail, /^Carry: [\d,]+ rows? of open sessions \u00b7 cache \d+ MB, kept 48 h/, a.detail);
    assert.match(a.summary, /^Done in .* \u00b7 baseline "default" v\d+ \u00b7 [\d,]+ sessions \u00b7 8 slices$/, a.summary);
    await page.waitForSelector('[data-testid="baseline-built"]');
    assert.equal((await page.locator('[data-testid="baseline-built"]').textContent()).trim(), "Built exactly from 8 slices.");
    const dA = await digest(page);
    const row = page.locator('[data-testid="baselines-saved"] tr[data-baseline="default"]');
    await row.waitFor({ timeout: 30000 });
    assert.match(await row.locator('[data-testid="baseline-cache"]').textContent(), /^8 slices \u00b7 [\d.]+ [KM]B \u00b7 kept 4[78] h more$/);
    assert.match(await row.textContent(), /\(slices only\)/);

    // 3. the same window again: every slice is stored
    await page.click('[data-testid="base-plan"]');
    await page.waitForFunction(() => /All 8 are stored/.test(document.querySelector('[data-testid="plan-sliced"]')?.textContent || ""), null, { timeout: 120000 });
    assert.match(await page.locator('[data-testid="plan-sliced"]').textContent(), /All 8 are stored in this browser from a build less than an hour ago: only the census is searched again\./);

    // 4. a build of "weekly" over W2 killed by a reload; a second tab meanwhile sees it busy (R19)
    await page.fill('[data-testid="base-name"]', "weekly");
    await setWindow(page, W2);
    const irW0 = mock.stats.dispatchedIr;
    await page.click('[data-testid="base-build"]');
    await page.waitForSelector('[data-testid="job-panel"][data-status="running"]', { timeout: 60000 });
    await page.waitForFunction(() => Number((/^Slice (\d+)/.exec(document.querySelector('[data-testid="build-cells"]')?.textContent || "") || [])[1] || 0) >= 4, null, { timeout: 300000 });
    const tab2 = await openUi(ctx, srv.url);
    await tab2.page.click("#tab-data");
    const busy = tab2.page.locator('[data-testid="baseline-resume"][data-action="busy"]');
    await busy.waitFor({ timeout: 30000 });
    assert.match(await busy.textContent(), /^Baseline "weekly" is being built in another tab \(\d+ of 12 slices\)\.$/);
    assert.equal(await tab2.page.locator('[data-testid="baseline-resume-go"]').count(), 0, "no Resume while another tab builds it");
    await tab2.page.close();
    const irKill = mock.stats.dispatchedIr - irW0;
    await page.reload();
    await page.waitForFunction(() => window.__webprintReady || window.__webprintError, null, { timeout: 180000 });
    await page.click("#tab-data");
    await page.locator('[data-testid="baseline-resume"]').first().waitFor({ timeout: 60000 }).catch(() => {});
    const offer = page.locator('[data-testid="baseline-resume"][data-action="resume"]');
    assert.equal(await offer.count(), 1, `the resume offer: ${await page.locator('[data-testid="baseline-resume"]').allTextContents()}`);
    const otext = await offer.textContent();
    const om = /A build of baseline "weekly" stopped after slice (\d+) of 12 \(the tab was closed or reloaded\)\. Resume fetches the remaining (\d+)\./.exec(otext);
    assert.ok(om, otext);
    const doneAtKill = Number(om[1]);
    assert.ok(doneAtKill >= 3 && Number(om[2]) === 12 - doneAtKill, otext);
    // the banner in dark and forced colours: still bordered, the button named
    await page.evaluate(() => document.querySelector(".wp-root")?.setAttribute("data-theme", "dark"));
    await page.emulateMedia({ forcedColors: "active" });
    assert.notEqual(await offer.evaluate((b) => getComputedStyle(b).borderTopStyle), "none");
    await page.emulateMedia({ forcedColors: "none" });
    await page.evaluate(() => document.querySelector(".wp-root")?.setAttribute("data-theme", "light"));
    const irR0 = mock.stats.dispatchedIr;
    const seenR = { cells: 0, total: 0, build: 0, search: 0, detail: "" };
    await page.click('[data-testid="baseline-resume-go"]');
    await page.waitForSelector('[data-testid="job-panel"][data-status="running"]', { timeout: 60000 });
    assert.equal(await page.locator('[data-testid="job-title"]').textContent(), 'Resuming baseline "weekly"');
    await watchPanel(page, seenR, () => ended(page));
    const sumR = await page.locator('[data-testid="job-summary"]').textContent();
    assert.equal(await status(page), "done", sumR);
    const rm = /\u00b7 12 slices \((\d+) from this browser\)$/.exec(sumR);
    assert.ok(rm && Number(rm[1]) >= doneAtKill, sumR);
    res.resume = { doneAtKill, fromBrowser: Number(rm[1]), irBeforeKill: irKill, irResume: mock.stats.dispatchedIr - irR0 };
    const dR = await digest(page);
    assert.equal(await page.locator('[data-testid="baseline-resume"][data-action="resume"]').count(), 0, "the banner is gone");
    // the reference: a full build of W2 under another name (its own, empty cache)
    await page.fill('[data-testid="base-name"]', "weekly2");
    await setWindow(page, W2);
    const irF0 = mock.stats.dispatchedIr;
    const f = await build(page, { details: false });
    res.full = { ir: mock.stats.dispatchedIr - irF0, summary: f.summary };
    assert.equal(await digest(page), dR, "the resumed build equals a full build");
    assert.notEqual(dR, dA);
    assert.ok(res.resume.irResume < res.full.ir, JSON.stringify(res));
    // at most the unfinished slices were fetched: the resume's searches are no more than the
    // full build's share of those slices (the census searches come on top: 2 with extras)
    assert.ok(res.resume.irResume <= Math.ceil((res.full.ir * (12 - doneAtKill)) / 12) + 2, JSON.stringify(res));

    // "Load from stored slices": the finished build of "weekly" is not loaded in this tab
    const load = page.locator('[data-testid="baseline-resume"][data-action="load"]', { hasText: 'baseline "weekly"' });
    await load.waitFor({ timeout: 30000 });
    assert.match(await load.textContent(), /^The build of baseline "weekly" finished, but it is not loaded in this tab: its 12 slices are stored in this browser\./);
    const irL0 = mock.stats.dispatchedIr;
    await load.locator('[data-testid="baseline-resume-load"]').click();
    await page.waitForSelector('[data-testid="job-panel"][data-status="running"]', { timeout: 60000 });
    assert.equal(await page.locator('[data-testid="job-title"]').textContent(), 'Loading baseline "weekly"');
    await page.waitForFunction(() => ["done", "failed"].includes(document.querySelector('[data-testid="job-panel"]')?.dataset.status), null, { timeout: 300000 });
    assert.match(await page.locator('[data-testid="job-summary"]').textContent(), /\u00b7 12 slices \(12 from this browser\)$/);
    assert.equal(mock.stats.dispatchedIr, irL0, "loading fetched no IR slice");
    assert.equal(await digest(page), dR);
    await page.waitForFunction(() => ![...document.querySelectorAll('[data-testid="baseline-resume"][data-action="load"]')].some((b) => /baseline "weekly"/.test(b.textContent)), null, { timeout: 30000 });
    res.load = { ir: mock.stats.dispatchedIr - irL0 };

    // 6a. privacy, with the stored files in place
    const files = await opfsFiles(page);
    assert.ok(files.names.some((n) => /blcache\/weekly\/manifest\.json$/.test(n)), files.names.join("\n"));
    assert.ok(files.json.some(([n]) => /jobs\/[^/]+\/plan\.json$/.test(n)), "plan.json");
    assert.ok(files.json.some(([n]) => /jobs\/[^/]+\/job\.json$/.test(n)), "job.json");
    for (const n of files.names) if (/blcache\//.test(n)) assert.match(n, /blcache\/[A-Za-z0-9_-]+\/(manifest\.json|[ck]\/c1-[0-9a-f]{40}\.[0-9a-f]{16}\.wp[pk])$/, n);
    for (const [n, t] of files.json) noIp(t, n);
    // the Baseline card and the Jobs card (the engine log's clock times are not scanned)
    for (const title of ["Baseline", "Jobs"]) {
      const card = page.locator("section.wp-card", { has: page.locator("h2", { hasText: new RegExp(`^${title}$`) }) });
      const txt = await card.evaluate((el) => { const c = el.cloneNode(true); c.querySelectorAll("pre").forEach((p) => p.remove()); return c.textContent; });
      noIp(txt, `${title} card`);
    }

    // 5. Delete with its dialog: focus inside, Escape closes, focus back on Delete; Cancel; Delete
    const del = page.locator('[data-testid="baselines-saved"] tr[data-baseline="weekly2"] [data-testid="baseline-delete"]');
    await del.click();
    const dlg = page.locator('[data-testid="baseline-delete-dialog"]');
    await dlg.waitFor();
    assert.equal(await dlg.getAttribute("role"), "dialog");
    assert.equal(await dlg.getAttribute("aria-modal"), "true");
    assert.match(await dlg.textContent(), /Delete the saved baseline weekly2 and its stored slices\?/);
    assert.equal(await page.evaluate(() => !!document.activeElement?.closest('[data-testid="baseline-delete-dialog"]')), true, "focus in the dialog");
    await page.keyboard.press("Escape");
    await page.waitForSelector('[data-testid="baseline-delete-dialog"]', { state: "detached" });
    await page.waitForFunction(() => document.activeElement?.dataset?.testid === "baseline-delete", null, { timeout: 5000 })
      .catch(async () => assert.fail(`focus back on Delete, not ${await page.evaluate(() => `${document.activeElement?.tagName}#${document.activeElement?.id}`)}`));
    await del.click();
    await page.click('[data-testid="baseline-delete-cancel"]');
    assert.equal(await page.locator('[data-testid="baselines-saved"] tr[data-baseline="weekly2"]').count(), 1);
    await del.click();
    await page.click('[data-testid="baseline-delete-confirm"]');
    await page.waitForFunction(() => !document.querySelector('[data-testid="baselines-saved"] tr[data-baseline="weekly2"]'), null, { timeout: 30000 });
    let names = (await opfsFiles(page)).names;
    assert.ok(!names.some((n) => /blcache\/weekly2\//.test(n)), "weekly2's slices deleted");
    // Clear cache of "default": its row (slices only) goes
    await page.click('[data-testid="baselines-saved"] tr[data-baseline="default"] [data-testid="baseline-cache-clear"]');
    await page.waitForFunction(() => !document.querySelector('[data-testid="baselines-saved"] tr[data-baseline="default"]'), null, { timeout: 30000 });
    names = (await opfsFiles(page)).names;
    assert.ok(!names.some((n) => /blcache\/default\//.test(n)), "default's slices cleared");
    assert.ok(names.some((n) => /blcache\/weekly\//.test(n)), "weekly's slices kept");

    // Settings: the storage line, the lifetime (a number in localStorage), Clear all
    await page.click("#tab-settings");
    const sc = page.locator('[data-testid="slice-cache"]');
    await sc.waitFor();
    await page.waitForFunction(() => /^OPFS: [\d.]+ [KMG]?B of slices in 1 baseline/.test(document.querySelector('[data-testid="bl-cache-storage"]')?.textContent || ""), null, { timeout: 30000 });
    assert.equal(await page.locator('[data-testid="bl-cache-ttl"]').inputValue(), "48");
    await page.fill('[data-testid="bl-cache-ttl"]', "400");
    await page.locator('[data-testid="bl-cache-ttl"]').dispatchEvent("change");
    await page.waitForSelector('[data-testid="bl-cache-ttl-error"]');
    await page.fill('[data-testid="bl-cache-ttl"]', "24");
    await page.locator('[data-testid="bl-cache-ttl"]').dispatchEvent("change");
    await page.waitForFunction(() => localStorage.getItem("webprint:blCacheTtlH") === "24", null, { timeout: 10000 });
    assert.equal(await page.locator('[data-testid="bl-cache-ttl-error"]').count(), 0);
    noIp(await sc.textContent(), "Settings slice card");
    await page.click('[data-testid="bl-cache-clear-all"]');
    await page.waitForFunction(() => /^OPFS: 0 B of slices in 0 baselines/.test(document.querySelector('[data-testid="bl-cache-storage"]')?.textContent || ""), null, { timeout: 30000 });
    assert.ok(!(await opfsFiles(page)).names.some((n) => /blcache\//.test(n)), "all slices cleared");
    // 6b. localStorage: option words and numbers only
    const ls = await page.evaluate(() => JSON.stringify({ ...localStorage }));
    noIp(ls, "localStorage");
    assert.deepEqual(errors, []);
    res.ok = true;
  } finally {
    res.mock = { jobs: mock.stats.jobs, ir: mock.stats.dispatchedIr, left: mock.leftJobs().length };
    record("sliced_ui", res);
    await browser.close().catch(() => {});
    await srv.close();
    await mock.close();
  }
});

test("no OPFS (memory storage, D3) and an HTTP origin (R20): the Data card says why slices are not kept", { skip, timeout: 900000 }, async () => {
  const { startMock } = await import(pathToFileURL(path.join(UI, "test", "mock", "mocksplunk.mjs")).href);
  const mock = await startMock({ events: 40_000, uniqueRefs: true, days: 7, user: { name: "admin", roles: ["admin"] } });
  const srv = await serve({ routes: proxy(mock.port) });
  // wp.test resolves to the local server: a plain-HTTP origin that is not localhost (no secure context)
  const browser = await launch({ gpu: false, args: ["--host-resolver-rules=MAP wp.test 127.0.0.1"] });
  const t0 = mock.week.t0;
  const W = [t0 + DAY, t0 + 2 * DAY];
  try {
    for (const [base, query, secure] of [[srv.url, "&wp_storage=memory", true], [`http://wp.test:${srv.port}`, "", false]]) {
      const ctx = await newCtx(browser);
      const { page, errors } = await openUi(ctx, base, query);
      assert.equal(await page.evaluate(() => window.isSecureContext), secure);
      await page.click("#tab-data");
      await setWindow(page, W);
      await page.click('[data-testid="base-plan"]');
      await page.waitForFunction(() => /cannot keep slices/.test(document.querySelector('[data-testid="plan-sliced"]')?.textContent || ""), null, { timeout: 120000 });
      const t = (await page.locator('[data-testid="plan-sliced"]').textContent()).trim();
      assert.equal(t, secure ? "Built in 4 slices of 6 h (UTC). This browser cannot keep slices (no OPFS storage here): the build runs without resume or reuse."
        : "Built in 4 slices of 6 h (UTC). This Splunk Web is not served over HTTPS, so this browser cannot keep slices: the build runs without resume or reuse.");
      const a = await build(page, { details: true });
      assert.match(a.detail, /slices held in memory \(no resume\)/, a.detail);
      assert.match(a.summary, /\u00b7 4 slices$/, a.summary);
      await page.click('[data-testid="base-plan"]');
      await page.waitForFunction(() => /cannot keep slices/.test(document.querySelector('[data-testid="plan-sliced"]')?.textContent || ""), null, { timeout: 120000 });
      assert.equal(await page.locator('[data-testid="baseline-resume"]').count(), 0);
      assert.equal(await page.locator('[data-testid="baseline-cache"]').count(), 0, "no slice cache column rows");
      assert.deepEqual(errors, []);
      await ctx.close();
    }
  } finally {
    await browser.close().catch(() => {});
    await srv.close();
    await mock.close();
  }
});
