// Screenshots of the 0.1.7 views on the second demo report (docs/demo/data/agw, synthetic
// Application Gateway + ARTEX scenario: contoso names, documentation addresses; DESIGN.md 31,
// splunk/DESIGN.md 29): the Workers view with a worker's detail, the Overview source coverage
// with the Application Gateway lines, Threat IPs scrolled to the traffic and ARTEX columns, the
// Threat IPs export menu with KQL, and the Investigate AI-fidelity card of the agent address
// with the payload-structure (S) line. 1440x1000 at deviceScaleFactor 2, written to splunk/app/
// and copied to screenshots/NN-*.png (README). Run after `node build.mjs --harness`:
//
//   node test/browser/shots_v017.cjs [first-number]   (default 48)
"use strict";
const path = require("node:path");
const fs = require("node:fs");
const { launch, serve } = require("./_pw.cjs");

const UI = path.join(__dirname, "..", "..");
const ROOT = path.join(UI, "..", "..");
const DEMO_DATA = path.join(ROOT, "docs", "demo", "data");
const APP = path.join(UI, "..", "app");
const SHOTS = path.join(ROOT, "screenshots");
const FIRST = Number(process.argv[2] || 48);
const NAMES = ["workers", "overview-agw-coverage", "threat-ips-traffic", "threat-ips-kql", "investigate-ai-fidelity-s"];
const AGENT = "203.0.113.77";

async function search(page, q) {
  await page.evaluate(() => document.activeElement?.blur?.());
  await page.keyboard.press("/");
  const box = page.locator('[data-testid="ip-search"]');
  await box.fill(q);
  await box.press("Enter");
}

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
    // the AGW + ARTEX demo from the Data tab
    await page.click("#tab-data");
    await page.click('[data-testid="demo-agw"]');
    await page.waitForFunction(() => /AGW \+ ARTEX demo/.test(document.querySelector('[data-testid="parity"]')?.textContent || ""), null, { timeout: 300000 });

    const shot = async (i, opts = {}) => {
      const f = path.join(APP, `screenshot-${NAMES[i]}.png`);
      for (let n = 0; n < 10 && await page.locator(".wp-toast").count(); n++) { await page.locator(".wp-toast").first().click(); await page.waitForTimeout(100); }
      for (let n = 0; n < 5 && await page.locator('[data-testid="job-dismiss"]').count(); n++) { await page.locator('[data-testid="job-dismiss"]').first().click(); await page.waitForTimeout(150); }
      if (!opts.keepMouse) await page.mouse.move(0, 0);
      await page.waitForTimeout(400);
      if (opts.locator) await opts.locator.screenshot({ path: f }); else await page.screenshot({ path: f });
      out.push(f);
    };

    // 1. Workers: the table, the first worker's detail
    await page.click("#tab-workers");
    await page.waitForSelector('[data-testid="workers-table"]');
    await page.locator('[data-testid="workers-table"] tbody tr').first().click();
    await page.waitForSelector('[data-testid="workers-detail"]');
    await page.evaluate(() => window.scrollTo(0, 0));
    await shot(0);

    // 2. Overview: the source coverage card with the Application Gateway lines
    await page.click("#tab-overview");
    await page.waitForSelector('[data-testid="coverage-agw-lines"]');
    const cov = page.locator("section.wp-card", { has: page.locator('[data-testid="coverage"]') });
    await cov.scrollIntoViewIfNeeded();
    await shot(1, { locator: cov });

    // 3. Threat IPs: scrolled right to the UA, Params (HPP), Header set and ARTEX columns
    await page.click("#tab-ips");
    await page.waitForSelector('[data-testid="ips-view"]');
    await page.waitForSelector('[data-testid="ips-artex"]');
    await page.evaluate(() => {
      const vt = document.querySelector('[data-testid="ips-view"] .wp-vt');
      const h = vt && [...vt.querySelectorAll('.wp-vt-head [role="columnheader"], .wp-vt-head > div')].find((el) => el.textContent.trim().startsWith("ARTEX"));
      if (!h) return;
      const over = h.getBoundingClientRect().right - vt.getBoundingClientRect().right + 16;
      if (over > 0) vt.scrollLeft += over;
    });
    await page.locator("#ips-top").evaluate((el) => window.scrollTo(0, el.getBoundingClientRect().top + window.scrollY - 120));
    await shot(2);

    // 4. Threat IPs: the export menu with the KQL options
    await page.click('[data-testid="ips-export"] summary');
    await page.waitForSelector('[data-testid="ips-kql-download"]');
    await shot(3, { keepMouse: true });
    await page.click('[data-testid="ips-export"] summary');

    // 5. Investigate: the AI-fidelity card of the agent address (the S line and the slot wording)
    await search(page, AGENT);
    await page.waitForSelector('[data-testid="inv-aifid"]');
    const card = page.locator("#inv-aifid");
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
  } finally { await browser.close(); await srv.close(); }
}

main().catch((e) => { console.error(e); process.exit(1); });
