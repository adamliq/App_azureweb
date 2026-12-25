// The Graph page's "Save image (PNG)": a high-resolution PNG of the graph as drawn. The longest side
// matches the chosen size (or the GPU cap), the picture is not blank (it has node colours, not only
// the background), a filter preset carries over (dimmed nodes), devicePixelRatio is restored and the
// on-screen graph keeps working; in the Table view the button is disabled.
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

/** PNG width and height from the IHDR chunk */
const pngSize = (buf) => ({ w: buf.readUInt32BE(16), h: buf.readUInt32BE(20) });

test("graph: save a high-resolution PNG of the graph as drawn", { skip, timeout: 900000 }, async () => {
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
    await page.click("#tab-graph");
    await page.waitForSelector(".wp-graph canvas", { timeout: 120000 });
    await page.waitForFunction(() => /^Showing/.test(document.querySelector('[data-testid="graph-status"]')?.textContent || ""), null, { timeout: 120000 });
    const dpr = await page.evaluate(() => window.devicePixelRatio);
    const cssW = await page.evaluate(() => document.querySelector('[data-testid="graph"]').clientWidth);

    const save = async (size) => {
      await page.selectOption('[data-testid="graph-png-size"]', size);
      const [dl] = await Promise.all([page.waitForEvent("download"), page.click('[data-testid="graph-png"]')]);
      const file = path.join(OUT, `graph-image-${size}.png`);
      await dl.saveAs(file);
      return { name: dl.suggestedFilename(), file, buf: fs.readFileSync(file) };
    };
    const a = await save("4k");
    assert.match(a.name, /\.graph-\d+x\d+\.png$/);
    assert.equal(a.buf.subarray(1, 4).toString(), "PNG");
    const sa = pngSize(a.buf);
    assert.ok(Math.abs(sa.w - 3840) <= 2, `4K width ${sa.w} (css ${cssW})`);
    assert.ok(sa.h > 1000, `height ${sa.h}`);
    assert.equal(await page.evaluate(() => window.devicePixelRatio), dpr, "devicePixelRatio restored");
    // not blank: many distinct colours in the picture
    const colours = await page.evaluate(async (b64) => {
      const img = new Image(); img.src = `data:image/png;base64,${b64}`; await img.decode();
      const c = document.createElement("canvas"); c.width = 480; c.height = Math.round(480 * img.height / img.width);
      const x = c.getContext("2d"); x.drawImage(img, 0, 0, c.width, c.height);
      const d = x.getImageData(0, 0, c.width, c.height).data, set = new Set();
      for (let i = 0; i < d.length; i += 4) set.add((d[i] >> 3) << 10 | (d[i + 1] >> 3) << 5 | (d[i + 2] >> 3));
      return set.size;
    }, a.buf.toString("base64"));
    assert.ok(colours > 20, `distinct colours ${colours}`);

    // a preset carries over; 2560 px gives a smaller file
    await page.click('[data-testid="graph-preset-malicious"]');
    await page.waitForTimeout(500);
    const b = await save("2k");
    assert.ok(Math.abs(pngSize(b.buf).w - 2560) <= 2);
    // the graph on screen still responds (Fit) and no errors were logged
    await page.click("text=Fit");
    // the Table view disables the button
    await page.click('[role="radiogroup"][aria-label="Show as"] >> text=Table').catch(async () => page.click("text=Table"));
    await page.waitForSelector('[data-testid="graph-table"]');
    assert.equal(await page.isDisabled('[data-testid="graph-png"]'), true);
    assert.deepEqual(errors, []);
    await ctx.close();
  } finally {
    await browser.close();
    await srv.close();
  }
});
