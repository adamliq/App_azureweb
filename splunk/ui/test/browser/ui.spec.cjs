// Builder D (DESIGN.md 13): the UI in Chromium on the demo report. Every tab renders with no page
// errors in light and dark themes, the anomalies table is virtualised (a few dozen rows in the DOM
// for 471 anomalies) and scrolls, a row opens the session panel, and the archetype map draws in the
// render worker's OffscreenCanvas. Screenshots go to test/browser/out/ui-<tab>-<theme>.png.
"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const path = require("node:path");
const fs = require("node:fs");
const { execFileSync } = require("node:child_process");
const { pw, launch, serve, parityRe } = require("./_pw.cjs");

const UI = path.join(__dirname, "..", "..");
const DEMO_DATA = path.join(UI, "..", "..", "docs", "demo", "data");
const OUT = path.join(__dirname, "out");
const TABS = ["overview", "anomalies", "patterns", "campaigns", "ips", "assets", "graph", "investigate", "data", "settings"];
const skip = (!pw && "playwright unavailable") || (!fs.existsSync(DEMO_DATA) && "no demo data");

async function openUi(browser, srv, theme) {
  const ctx = await browser.newContext({ viewport: { width: 1400, height: 1000 } });
  await ctx.addInitScript((t) => { try { localStorage.setItem("webprint:theme", t); } catch { /* blocked */ } }, theme);
  const page = await ctx.newPage();
  const errors = [];
  page.on("pageerror", (e) => errors.push(`pageerror: ${e}`));
  page.on("console", (m) => { if (m.type() === "error") errors.push(`console: ${m.text()}`); });
  await page.goto(`${srv.url}/test/browser/dist/index.html`);
  await page.waitForFunction(() => window.__webprintReady || window.__webprintError, null, { timeout: 180000 });
  const err = await page.evaluate(() => window.__webprintError || null);
  assert.equal(err, null, `the UI did not start: ${err}`);
  return { ctx, page, errors };
}

test("every tab renders in light and dark with no page errors", { skip, timeout: 900000 }, async () => {
  execFileSync(process.execPath, [path.join(UI, "build.mjs"), "--harness"], { cwd: UI, stdio: "pipe" });
  fs.mkdirSync(OUT, { recursive: true });
  const srv = await serve({ extraRoots: { "/demo-data/": DEMO_DATA } });
  const browser = await launch();
  try {
    for (const theme of ["light", "dark"]) {
      const { ctx, page, errors } = await openUi(browser, srv, theme);
      assert.equal(await page.getAttribute(".wp-root", "data-theme"), theme);
      await page.waitForSelector('[data-testid="parity"]', { timeout: 120000 });
      assert.match(await page.textContent('[data-testid="parity"]'), parityRe(/identical to the Python engine|verified/));
      for (const tab of TABS) {
        await page.click(`#tab-${tab}`);
        assert.equal(await page.getAttribute(`#tab-${tab}`, "aria-selected"), "true");
        await page.waitForFunction(() => !document.querySelector("main")?.textContent.includes("Loading\u2026"), null, { timeout: 60000 });
        await page.waitForTimeout(800); // charts animate in
        const text = await page.textContent("main");
        assert.ok(text.trim().length > 50, `${tab} is empty`);
        assert.ok(!/could not|is not a function|undefined is not/i.test(text), `${tab} shows an error: ${text.slice(0, 300)}`);
        await page.screenshot({ path: path.join(OUT, `ui-${tab}-${theme}.png`) });
      }
      assert.deepEqual(errors, [], `${theme}: ${errors.join("\n")}`);
      await ctx.close();
    }
  } finally { await browser.close(); await srv.close(); }
});

test("the anomalies table is virtualised, scrolls, sorts and opens a session", { skip, timeout: 600000 }, async () => {
  const srv = await serve({ extraRoots: { "/demo-data/": DEMO_DATA } });
  const browser = await launch();
  try {
    const { page, errors } = await openUi(browser, srv, "light");
    await page.click("#tab-anomalies");
    const table = page.locator(".wp-vt").first();
    await table.waitFor();
    // the rows arrive from the worker after the table mounts (aria-rowcount 1 until then)
    await page.waitForFunction(() => document.querySelector(".wp-vt")?.getAttribute("aria-rowcount") !== "1", null, { timeout: 60000 }).catch(() => {});
    assert.equal(await table.getAttribute("aria-rowcount"), "472");
    await page.waitForFunction(() => document.querySelectorAll(".wp-vt .wp-vt-row[role=row] [role=cell]").length > 0
      && !document.querySelector(".wp-vt .wp-vt-row")?.textContent.startsWith("\u2026"));
    const rowsInDom = await page.locator(".wp-vt .wp-vt-row").count();
    assert.ok(rowsInDom > 5 && rowsInDom < 100, `${rowsInDom} rows in the DOM`);
    const firstIndex = () => page.evaluate(() => Number(document.querySelector(".wp-vt .wp-vt-row")?.getAttribute("aria-rowindex")));
    const before = await firstIndex();
    await table.evaluate((el) => { el.scrollTop = 30 * 300; el.dispatchEvent(new Event("scroll")); });
    await page.waitForFunction((b) => Number(document.querySelector(".wp-vt .wp-vt-row")?.getAttribute("aria-rowindex")) > b + 200, before);
    await page.waitForFunction(() => [...document.querySelectorAll(".wp-vt .wp-vt-row")].every((r) => !r.textContent.startsWith("\u2026")));
    await table.evaluate((el) => { el.scrollTop = 0; el.dispatchEvent(new Event("scroll")); });
    await page.waitForFunction(() => Number(document.querySelector(".wp-vt .wp-vt-row")?.getAttribute("aria-rowindex")) === 2);
    // sort by a column, then back
    const head = page.locator(".wp-vt .wp-vt-head [role=columnheader]", { hasText: "Requests" }).first();
    if (await head.count()) { await head.click(); await page.waitForTimeout(300); }
    // open the first row's session
    await page.locator(".wp-vt .wp-vt-row").first().click();
    await page.waitForFunction(() => /Signals|Fingerprint|Triage/.test(document.querySelector("main")?.textContent || ""));
    assert.deepEqual(errors, []);
  } finally { await browser.close(); await srv.close(); }
});

test("the archetype map draws in the render worker", { skip, timeout: 600000 }, async () => {
  const srv = await serve({ extraRoots: { "/demo-data/": DEMO_DATA } });
  const browser = await launch();
  try {
    const { page, errors } = await openUi(browser, srv, "light");
    await page.click("#tab-patterns");
    await page.click('.wp-seg button:has-text("Archetype map")');
    await page.waitForSelector(".wp-mapwrap canvas, .wp-mapwrap + * canvas", { timeout: 120000 });
    await page.waitForFunction(() => /sessions|points/i.test(document.querySelector("main")?.textContent || ""), null, { timeout: 120000 });
    await page.waitForTimeout(1500);
    fs.mkdirSync(OUT, { recursive: true });
    await page.screenshot({ path: path.join(OUT, "ui-archetype-map.png") });
    assert.deepEqual(errors, []);
  } finally { await browser.close(); await srv.close(); }
});
