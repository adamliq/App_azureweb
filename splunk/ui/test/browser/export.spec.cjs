// Export next to import on the Data page: the Source card exports the open run (report JSON,
// results JSONL, CSV) and each row of the Runs list exports its report JSON. The exported report
// opens again through the same Source card (read-only), and that imported run exports too.
"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const path = require("node:path");
const fs = require("node:fs");
const { execFileSync } = require("node:child_process");
const { pw, launch, serve } = require("./_pw.cjs");

const UI = path.join(__dirname, "..", "..");
const DEMO_DATA = path.join(UI, "..", "..", "docs", "demo", "data");
const OUT = path.join(__dirname, "out");
const skip = (!pw && "playwright unavailable") || (!fs.existsSync(DEMO_DATA) && "no demo data");

const grab = async (page, sel) => {
  const [dl] = await Promise.all([page.waitForEvent("download"), page.click(sel)]);
  const file = path.join(OUT, `export-${dl.suggestedFilename()}`);
  await dl.saveAs(file);
  return { name: dl.suggestedFilename(), file };
};

test("Data page: export the open run and each run, then import it again", { skip, timeout: 900000 }, async () => {
  execFileSync(process.execPath, [path.join(UI, "build.mjs"), "--harness"], { cwd: UI, stdio: "pipe" });
  fs.mkdirSync(OUT, { recursive: true });
  const srv = await serve({ extraRoots: { "/demo-data/": DEMO_DATA } });
  const browser = await launch();
  try {
    const ctx = await browser.newContext({ viewport: { width: 1400, height: 1000 }, acceptDownloads: true });
    const page = await ctx.newPage();
    const errors = [];
    page.on("pageerror", (e) => errors.push(`pageerror: ${e}`));
    page.on("console", (m) => { if (m.type() === "error") errors.push(`console: ${m.text()}`); });
    await page.goto(`${srv.url}/test/browser/dist/index.html`);
    await page.waitForFunction(() => window.__webprintReady || window.__webprintError, null, { timeout: 180000 });
    assert.equal(await page.evaluate(() => window.__webprintError || null), null);
    await page.waitForSelector('[data-testid="parity"]', { timeout: 300000 });
    await page.click("#tab-data");
    await page.waitForSelector('[data-testid="export-open"]');
    assert.match(await page.textContent('[data-testid="export-open"]'), /Export the open run/);

    // the open run, three forms
    const json = await grab(page, '[data-testid="export-report-json"]');
    assert.match(json.name, /\.json$/);
    const rep = JSON.parse(fs.readFileSync(json.file, "utf8"));
    assert.ok(Array.isArray(rep.anomalies) && rep.anomalies.length > 0, "a whole report");
    const jsonl = await grab(page, '[data-testid="export-report-jsonl"]');
    assert.match(jsonl.name, /\.jsonl$/);
    const lines = fs.readFileSync(jsonl.file, "utf8").trim().split("\n");
    assert.ok(lines.length > 0 && lines.every((l) => JSON.parse(l)), "one JSON result per line");
    const csv = await grab(page, '[data-testid="export-report-csv"]');
    assert.match(csv.name, /\.csv$/);
    assert.ok(fs.readFileSync(csv.file, "utf8").split("\n").length > 2, "a header and rows");

    // a Runs row exports without opening the run (the click does not reach the row)
    const before = await page.locator('[aria-label="Runs"] [data-testid="run-export"]').count();
    assert.ok(before >= 1);
    const row = await grab(page, '[aria-label="Runs"] .wp-vt-row [data-testid="run-export"] >> nth=0');
    assert.match(row.name, /\.json$/);

    // import the exported report through the same card; it lists and exports as well
    await page.setInputFiles('[data-testid="file-input"]', json.file);
    await page.waitForFunction(() => /\(read-only\)/.test(document.body.textContent), null, { timeout: 120000 });
    await page.click("#tab-data");
    await page.waitForFunction((n) => document.querySelectorAll('[aria-label="Runs"] [data-testid="run-export"]').length > n, before, { timeout: 60000 });
    const again = await grab(page, '[data-testid="export-report-json"]');
    const rep2 = JSON.parse(fs.readFileSync(again.file, "utf8"));
    assert.equal(rep2.anomalies.length, rep.anomalies.length, "round trip keeps the anomalies");
    await page.screenshot({ path: path.join(OUT, "data-export.png") });
    assert.deepEqual(errors, []);
    await ctx.close();
  } finally {
    await browser.close();
    await srv.close();
  }
});
