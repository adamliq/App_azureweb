// The IP allow-list dialogs and toggles in Chromium (DESIGN.md 29, splunk/DESIGN.md 27), on the demo
// page: the "What to allow-list" choice is a group of pressed buttons (no radio ARIA), focus goes
// back to a usable control when a dialog closes (Paste preview, Clear all), a time-of-day expiry
// survives Edit, a cleared date cannot be saved as "never", several allow-list files dropped
// together open one preview and name the others, and the Show allow-listed toggle is on Overview
// and Graph (where suppressed anomalies are left out until it is on).
"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const path = require("node:path");
const fs = require("node:fs");
const { pw, launch, serve } = require("./_pw.cjs");

const UI = path.join(__dirname, "..", "..");
const ROOT = path.join(UI, "..", "..");
const DEMO_DATA = path.join(ROOT, "docs", "demo", "data");
const FIXTURE = path.join(ROOT, "tests", "fixtures", "allowlist", "demo.csv");
const skip = (!pw && "playwright unavailable") || (!fs.existsSync(DEMO_DATA) && "no demo data")
  || (!fs.existsSync(path.join(UI, "test", "browser", "dist", "index.html")) && "no harness build (node build.mjs --harness)");
const SCANNER = "198.51.100.23";

async function openUi(browser, srv) {
  const ctx = await browser.newContext({ viewport: { width: 1400, height: 1000 }, acceptDownloads: true });
  const page = await ctx.newPage();
  const errors = [];
  page.on("pageerror", (e) => errors.push(`pageerror: ${e}`));
  page.on("console", (m) => { if (m.type() === "error") errors.push(`console: ${m.text()}`); });
  await page.goto(`${srv.url}/test/browser/dist/index.html`);
  await page.waitForFunction(() => window.__webprintReady || window.__webprintError, null, { timeout: 180000 });
  assert.equal(await page.evaluate(() => window.__webprintError || null), null);
  await page.waitForSelector('[data-testid="parity"]', { timeout: 300000 });
  return { page, errors };
}

const active = (page) => page.evaluate(() => {
  const a = document.activeElement;
  return a ? (a.getAttribute("data-testid") || a.id || a.tagName) : null;
});
const ready = (page) => page.waitForFunction(() => !/Reading/.test(document.querySelector('[data-testid="al-import-status"]')?.textContent || "Reading"), null, { timeout: 30000 });

test("allow-list dialogs: ARIA, focus return, time-of-day expiry kept by Edit, cleared date refused, multi-drop, Overview and Graph toggles", { skip, timeout: 900000 }, async () => {
  const srv = await serve({ extraRoots: { "/demo-data/": DEMO_DATA } });
  const browser = await launch();
  try {
    const { page, errors } = await openUi(browser, srv);

    // "What to allow-list": pressed buttons in a group, no role=radio with aria-pressed
    await page.click("#tab-ips");
    await page.waitForSelector('[data-testid="ips-filter"]', { timeout: 60000 });
    await page.fill('[data-testid="ips-filter"]', SCANNER);
    const add = `[data-testid="al-add"][aria-label="Allow-list this IP ${SCANNER}"]`;
    await page.waitForSelector(add, { timeout: 60000 });
    await page.click(add);
    await page.waitForSelector('[data-testid="al-ip-dialog"]');
    const aria = await page.$$eval('[data-testid="al-ip-dialog"] [aria-label="What to allow-list"]', (g) => g.map((x) => ({
      role: x.getAttribute("role"), radios: x.querySelectorAll("[role=radio],[aria-checked]").length,
      pressed: [...x.querySelectorAll("button")].map((b) => b.getAttribute("aria-pressed")) })));
    assert.deepEqual(aria, [{ role: "group", radios: 0, pressed: ["true", "false"] }]);
    await page.keyboard.press("Escape");
    await page.waitForSelector('[data-testid="al-ip-dialog"]', { state: "detached" });

    // Paste, then Preview by keyboard: on close, focus is on Paste..., not the body
    await page.click("#tab-settings");
    await page.waitForSelector('[data-testid="al-card"]');
    await page.click('[data-testid="al-paste-btn"]');
    await page.fill('[data-testid="al-paste"]', "203.0.113.8 expires=2027-01-31T18:00:00Z # x\n");
    await page.focus('[data-testid="al-paste-preview"]');
    await page.keyboard.press("Enter");
    await page.waitForSelector('[data-testid="al-import"]');
    await ready(page);
    await page.keyboard.press("Escape");
    await page.waitForSelector('[data-testid="al-import"]', { state: "detached" });
    assert.equal(await active(page), "al-paste-btn", "focus back on Paste..., not the body");

    // apply the same list; Edit changes only the reason: the time of day is kept
    await page.click('[data-testid="al-paste-btn"]');
    await page.fill('[data-testid="al-paste"]', "203.0.113.8 expires=2027-01-31T18:00:00Z # x\n");
    await page.click('[data-testid="al-paste-preview"]');
    await page.waitForSelector('[data-testid="al-import"]');
    await ready(page);
    await page.click('[data-testid="al-import-apply"]');
    await page.waitForSelector('[data-testid="al-import"]', { state: "detached", timeout: 60000 });
    await page.waitForSelector('[data-testid="al-table"] tbody tr');
    await page.click('button[aria-label="Edit 203.0.113.8"]');
    await page.waitForSelector('[data-testid="al-ip-dialog"]');
    assert.match(await page.textContent('[data-testid="al-ip-time"]'), /18:00:00 UTC/);
    await page.fill('[data-testid="al-reason"]', "y");
    await page.click('[data-testid="al-confirm"]');
    await page.waitForSelector('[data-testid="al-ip-dialog"]', { state: "detached", timeout: 60000 });
    const list = await page.evaluate(() => window.__webprint.api.call("allowlistExport", { format: "json" }).then((f) => JSON.parse(f.text).entries));
    assert.deepEqual(list.map((e) => [e.ip, e.reason, e.expires]), [["203.0.113.8", "y", "2027-01-31T18:00:00Z"]]);

    // a cleared date is not "never": Add is disabled and says why
    await page.fill('[data-testid="al-add-ip"]', "203.0.113.9");
    await page.fill('[data-testid="al-add-reason"]', "x");
    await page.selectOption('[data-testid="al-add-expires"]', "date");
    assert.ok(!(await page.isDisabled('[data-testid="al-add-save"]')));
    await page.fill('[data-testid="al-add-date"]', "");
    assert.ok(await page.isDisabled('[data-testid="al-add-save"]'), "an empty date cannot be saved");
    assert.match(await page.textContent('[data-testid="al-add-err"]'), /expires must be/);
    await page.selectOption('[data-testid="al-add-expires"]', "none");
    assert.ok(!(await page.isDisabled('[data-testid="al-add-save"]')));
    await page.fill('[data-testid="al-add-ip"]', "");

    // Clear all by keyboard: its opener is disabled afterwards, focus goes to Import...
    await page.focus('[data-testid="al-clear"]');
    await page.keyboard.press("Enter");
    await page.waitForSelector('[data-testid="al-clear-dialog"]');
    await page.click('[data-testid="al-clear-confirm"]');
    await page.waitForSelector('[data-testid="al-clear-dialog"]', { state: "detached", timeout: 60000 });
    await page.waitForSelector('[data-testid="al-empty"]');
    assert.equal(await active(page), "al-import-btn", "focus on Import..., not the body");

    // two allow-list files dropped on Data: one preview, the other named in an error
    await page.click("#tab-data");
    const demo = fs.readFileSync(FIXTURE);
    await page.setInputFiles('[data-testid="file-input"]', [
      { name: "allowlist-a.csv", mimeType: "text/csv", buffer: demo },
      { name: "whitelist-b.csv", mimeType: "text/csv", buffer: Buffer.from("ip,reason\n198.51.100.77,lab\n") }]);
    await page.waitForSelector('[data-testid="al-import"]', { timeout: 30000 });
    assert.match(await page.textContent('[data-testid="al-import"]'), /allowlist-a\.csv/);
    await page.waitForFunction(() => [...document.querySelectorAll(".wp-toast")].some((t) => /whitelist-b\.csv: not imported/.test(t.textContent)), null, { timeout: 30000 });
    await ready(page);
    await page.click('[data-testid="al-import-apply"]');
    await page.waitForSelector('[data-testid="al-import"]', { state: "detached", timeout: 60000 });

    // Overview: the toggle is there for the hidden findings it talks about
    await page.click("#tab-overview");
    await page.waitForSelector('[data-testid="al-note"]', { timeout: 60000 });
    await page.waitForSelector('[data-testid="ov-al-toggle"] [data-testid="al-toggle"]');
    assert.match(await page.textContent('[data-testid="ov-al-toggle"]'), /charts below leave them out/);

    // Graph: suppressed anomalies are not drawn until Show allow-listed is on
    await page.click("#tab-graph");
    await page.waitForSelector('[data-testid="graph-al"]', { timeout: 120000 });
    assert.match(await page.textContent('[data-testid="graph-al"]'), /\d+ allow-listed anomal(y is|ies are) not drawn/);
    const hidden = Number((await page.textContent('[data-testid="graph-al"]')).match(/(\d+) allow-listed/)[1]);
    assert.ok(hidden > 0);
    await page.click('[data-testid="graph-al"] [data-testid="al-toggle"]');
    await page.waitForFunction(() => /are drawn/.test(document.querySelector('[data-testid="graph-al"]')?.textContent || ""), null, { timeout: 120000 });
    assert.equal(await page.getAttribute('[data-testid="graph-al"] [data-testid="al-toggle"]', "aria-pressed"), "true");
    await page.click('[data-testid="graph-al"] [data-testid="al-toggle"]');
    await page.waitForFunction(() => /not drawn/.test(document.querySelector('[data-testid="graph-al"]')?.textContent || ""), null, { timeout: 120000 });
    assert.deepEqual(errors, []);
  } finally { await browser.close(); await srv.close(); }
});
