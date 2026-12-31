// Builder D (DESIGN.md 17): the GitHub Pages demo (docs/demo/) boots from its own folder under its
// Content-Security-Policy meta tag, loads only same-origin files, and shows the parity badge.
"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const path = require("node:path");
const fs = require("node:fs");
const { execFileSync } = require("node:child_process");
const { pw, launch, serve, parityRe } = require("./_pw.cjs");

const UI = path.join(__dirname, "..", "..");
const DOCS = path.join(UI, "..", "..", "docs");
const skip = (!pw && "playwright unavailable") || (!fs.existsSync(path.join(DOCS, "demo", "data")) && "no demo data");

test("docs/demo boots, stays same-origin and shows a verified parity badge", { skip, timeout: 600000 }, async () => {
  execFileSync(process.execPath, [path.join(UI, "build.mjs"), "--demo"], { cwd: UI, stdio: "pipe" });
  assert.ok(fs.existsSync(path.join(DOCS, ".nojekyll")));
  const html = fs.readFileSync(path.join(DOCS, "demo", "index.html"), "utf8");
  assert.match(html, /Content-Security-Policy/);
  assert.ok(!/https?:\/\//.test(html.replace(/http-equiv/g, "")), "no absolute URLs in the page");

  const srv = await serve({ root: DOCS });
  const browser = await launch();
  try {
    const page = await browser.newPage();
    const errors = [], foreign = [];
    page.on("pageerror", (e) => errors.push(String(e)));
    page.on("console", (m) => { if (m.type() === "error") errors.push(m.text()); });
    page.on("request", (r) => { if (!r.url().startsWith(srv.url) && !r.url().startsWith("data:")) foreign.push(r.url()); });
    await page.goto(`${srv.url}/demo/index.html`);
    await page.waitForFunction(() => window.__webprintReady || window.__webprintError, null, { timeout: 300000 });
    assert.equal(await page.evaluate(() => window.__webprintError || null), null);
    const badge = page.locator('[data-testid="parity"]');
    await badge.waitFor({ timeout: 300000 });
    const text = await badge.textContent();
    assert.match(text, parityRe(/verified|identical/i), `badge: ${text} (${await badge.getAttribute("title")})`);
    assert.match(await page.textContent("main"), /1,276/);
    assert.deepEqual(foreign, []);
    assert.deepEqual(errors, []);
  } finally { await browser.close(); await srv.close(); }
});
