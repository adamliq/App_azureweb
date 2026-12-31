// Screenshots of the classification views on the demo run after the behaviour-only AI low
// (DESIGN.md 30, splunk/DESIGN.md 28): the Anomalies table with the session panel of
// 198.51.100.160, Investigate of 203.0.113.150 (the statement of its riskiest session) and the
// kill chain of its campaign K0020. The docker end-to-end run (splunk/docker/page_e2e.cjs) takes
// the same views from Splunk; this script refreshes them from the demo harness. 1440x1000 at
// deviceScaleFactor 2, written to splunk/app/ and copied to screenshots/ (README). Run after
// `node build.mjs --harness`:
//
//   node test/browser/shots_classify.cjs
"use strict";
const path = require("node:path");
const fs = require("node:fs");
const { launch, serve } = require("./_pw.cjs");

const UI = path.join(__dirname, "..", "..");
const ROOT = path.join(UI, "..", "..");
const DEMO_DATA = path.join(ROOT, "docs", "demo", "data");
const APP = path.join(UI, "..", "app");
const SHOTS = path.join(ROOT, "screenshots");
const NAMES = { "classification-anomalies": "29", "classification-investigate": "30", "campaigns-kill-chain": "07" };

async function main() {
  const srv = await serve({ extraRoots: { "/demo-data/": DEMO_DATA } });
  const browser = await launch();
  const errors = [];
  const out = [];
  try {
    const ctx = await browser.newContext({ viewport: { width: 1440, height: 1000 }, deviceScaleFactor: 2 });
    await ctx.addInitScript(() => { try { localStorage.setItem("webprint:theme", "light"); } catch { /* blocked */ } });
    const page = await ctx.newPage();
    page.on("pageerror", (e) => errors.push(`pageerror: ${e}`));
    page.on("console", (m) => { if (m.type() === "error") errors.push(`console: ${m.text()}`); });
    await page.goto(`${srv.url}/test/browser/dist/index.html`);
    await page.waitForFunction(() => window.__webprintReady || window.__webprintError, null, { timeout: 180000 });
    await page.waitForSelector('[data-testid="parity"]', { timeout: 300000 });
    const shot = async (name) => {
      const f = path.join(APP, `screenshot-${name}.png`);
      for (let n = 0; n < 10 && await page.locator(".wp-toast").count(); n++) { await page.locator(".wp-toast").first().click(); await page.waitForTimeout(100); }
      await page.mouse.move(0, 0);
      await page.waitForTimeout(400);
      await page.screenshot({ path: f });
      out.push(f);
    };
    // 1. Anomalies: the table by risk and the session panel of 198.51.100.160
    await page.click("#tab-anomalies");
    await page.waitForSelector("abbr.wp-basis", { timeout: 60000 });
    const row = page.locator(".wp-vt .wp-vt-row", { hasText: "ip:198.51.100.160" }).first();
    await row.waitFor({ timeout: 60000 });
    await row.click();
    await page.waitForTimeout(1500);
    await page.evaluate(() => { document.querySelectorAll(".wp-vt").forEach((el) => { el.scrollLeft = 0; }); window.scrollTo(0, 0); });
    await shot("classification-anomalies");
    // 2. Investigate 203.0.113.150: the statement of its riskiest session
    await page.evaluate(() => document.activeElement?.blur?.());
    await page.keyboard.press("/");
    await page.locator('[data-testid="ip-search"]').fill("203.0.113.150");
    await page.locator('[data-testid="ip-search"]').press("Enter");
    await page.waitForSelector('[data-testid="inv-statement"]', { timeout: 60000 });
    await page.evaluate(() => window.scrollTo(0, 0));
    await shot("classification-investigate");
    // 3. Campaigns: the kill chain card of K0020
    await page.click("#tab-campaigns");
    await page.waitForTimeout(1500);
    await page.locator(".wp-vt .wp-vt-row", { hasText: "K0020" }).first().click();
    const kc = page.locator("section.wp-card", { has: page.locator("h2", { hasText: "Campaign K0020" }) });
    await kc.waitFor({ timeout: 30000 });
    await kc.scrollIntoViewIfNeeded();
    await kc.evaluate((el) => window.scrollTo(0, el.getBoundingClientRect().top + window.scrollY - 160));
    await page.waitForTimeout(800);
    await shot("campaigns-kill-chain");
    await ctx.close();
    out.forEach((f) => {
      const name = path.basename(f).replace(/^screenshot-/, "").replace(/\.png$/, "");
      fs.copyFileSync(f, path.join(SHOTS, `${NAMES[name]}-${name}.png`));
    });
    if (errors.length) throw new Error(errors.join("\n"));
    console.log(out.map((f) => path.relative(ROOT, f)).join("\n"));
  } finally { await browser.close(); await srv.close(); }
}
main().catch((e) => { console.error(e); process.exit(1); });
