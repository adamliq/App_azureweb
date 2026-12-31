// Screenshots of the High-fidelity preset and the per-IP AI fidelity on the demo run (DESIGN.md
// 30, splunk/DESIGN.md 28): Threat IPs with the High fidelity preset (note, Why column, exports,
// the reasons disclosure open), the Investigate AI-fidelity card of 198.51.100.160, the Anomalies
// session panel's "Reaction to failures" lines of the ARTEX session (203.0.113.150) and the
// preset in the dark theme. 1400x1000 at deviceScaleFactor 2, written to splunk/app/ and copied
// to screenshots/NN-*.png (README). Run after `node build.mjs --harness`:
//
//   node test/browser/shots_hifi.cjs [first-number]   (default 44)
"use strict";
const path = require("node:path");
const fs = require("node:fs");
const { launch, serve } = require("./_pw.cjs");

const UI = path.join(__dirname, "..", "..");
const ROOT = path.join(UI, "..", "..");
const DEMO_DATA = path.join(ROOT, "docs", "demo", "data");
const APP = path.join(UI, "..", "app");
const SHOTS = path.join(ROOT, "screenshots");
const FIRST = Number(process.argv[2] || 44);
const NAMES = ["threat-ips-high-fidelity", "investigate-ai-fidelity", "anomalies-reaction", "threat-ips-high-fidelity-dark"];

async function open(browser, srv, theme, errors) {
  const ctx = await browser.newContext({ viewport: { width: 1400, height: 1000 }, deviceScaleFactor: 2 });
  await ctx.addInitScript((t) => { try { localStorage.setItem("webprint:theme", t); } catch { /* blocked */ } }, theme);
  const page = await ctx.newPage();
  page.on("pageerror", (e) => errors.push(`pageerror: ${e}`));
  page.on("console", (m) => { if (m.type() === "error") errors.push(`console: ${m.text()}`); });
  await page.goto(`${srv.url}/test/browser/dist/index.html`);
  await page.waitForFunction(() => window.__webprintReady || window.__webprintError, null, { timeout: 180000 });
  await page.waitForSelector('[data-testid="parity"]', { timeout: 300000 });
  return { ctx, page };
}

async function hifiPreset(page) {
  await page.click("#tab-ips");
  await page.waitForSelector('[data-testid="ips-view"]');
  await page.click('.wp-seg[aria-label="Show"] button:has-text("High fidelity")');
  await page.waitForSelector('[data-testid="ips-hifi-note"]');
  await page.waitForSelector('[data-testid="ips-why"]');
  await page.click('[data-testid="ips-hifi-reasons"] summary');
  await page.waitForSelector('[data-testid="ips-hifi-reasons"] [data-testid="ips-why-list"]');
  // scroll the table until the AI fidelity column is whole at its right edge (the address
  // columns stay pinned)
  await page.evaluate(() => {
    const vt = document.querySelector('[data-testid="ips-view"] .wp-vt');
    const h = vt && [...vt.querySelectorAll('.wp-vt-head [role="columnheader"], .wp-vt-head > div')].find((el) => el.textContent.trim().startsWith("AI fidelity"));
    if (!h) return;
    const over = h.getBoundingClientRect().right - vt.getBoundingClientRect().right + 16;
    if (over > 0) vt.scrollLeft += over;
  });
  await page.waitForTimeout(200);
  // the preset note, the exports and the table's toolbar near the top
  await page.locator('[data-testid="ips-hifi-note"]').evaluate((el) => window.scrollTo(0, el.getBoundingClientRect().top + window.scrollY - 220));
}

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
    const shot = async (page, i, opts = {}) => {
      const f = path.join(APP, `screenshot-${NAMES[i]}.png`);
      for (let n = 0; n < 10 && await page.locator(".wp-toast").count(); n++) { await page.locator(".wp-toast").first().click(); await page.waitForTimeout(100); }
      await page.mouse.move(0, 0);
      await page.waitForTimeout(400);
      if (opts.locator) await opts.locator.screenshot({ path: f }); else await page.screenshot({ path: f });
      out.push(f);
    };

    const light = await open(browser, srv, "light", errors);
    const page = light.page;
    // 1. Threat IPs, High fidelity preset: the note, Why column, exports, reasons open
    await hifiPreset(page);
    await shot(page, 0);

    // 2. Investigate: the AI-fidelity card of 198.51.100.160 (all three signals fired, no tier)
    await search(page, "198.51.100.160");
    await page.waitForSelector('[data-testid="inv-aifid"]');
    await page.waitForFunction(() => /Does not qualify/.test(document.querySelector('[data-testid="aif-hifi"]')?.textContent || ""));
    const card = page.locator("#inv-aifid");
    await card.scrollIntoViewIfNeeded();
    await shot(page, 1, { locator: card });

    // 3. Anomalies: the ARTEX session's panel, Reaction to failures
    await page.locator('[data-testid="ip-search"]').fill("");
    await page.click("#tab-anomalies");
    await page.fill('input[aria-label="Filter text"]', "203.0.113.150");
    await page.waitForFunction(() => document.querySelector(".wp-vt .wp-vt-row [role=cell]") && !document.querySelector(".wp-vt .wp-vt-row")?.textContent.startsWith("\u2026"));
    await page.locator(".wp-vt .wp-vt-row").first().click();
    await page.waitForSelector('[data-testid="session-react"]');
    const react = page.locator('[data-testid="session-react"]');
    await react.evaluate((el) => el.scrollIntoView({ block: "center" }));
    await shot(page, 2);
    await light.ctx.close();

    // 4. the preset in the dark theme
    const dark = await open(browser, srv, "dark", errors);
    await hifiPreset(dark.page);
    await shot(dark.page, 3);
    await dark.ctx.close();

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
