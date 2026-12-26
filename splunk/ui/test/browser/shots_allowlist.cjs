// Screenshots of the IP allow-list on the demo run (DESIGN.md 29): the Settings card with
// entries, the import preview, a Threat IPs row marked Allow-listed with the show toggle, and
// the CISA conflict banner. 1400x1000 at deviceScaleFactor 2, written to splunk/app/ and
// copied to screenshots/NN-*.png (README). Run after `node build.mjs --harness`:
//
//   node test/browser/shots_allowlist.cjs [first-number]   (default 40)
"use strict";
const path = require("node:path");
const fs = require("node:fs");
const { launch, serve } = require("./_pw.cjs");

const UI = path.join(__dirname, "..", "..");
const ROOT = path.join(UI, "..", "..");
const DEMO_DATA = path.join(ROOT, "docs", "demo", "data");
const APP = path.join(UI, "..", "app");
const SHOTS = path.join(ROOT, "screenshots");
const FIRST = Number(process.argv[2] || 40);
const NAMES = ["allowlist-settings", "allowlist-import", "allowlist-threat-ips", "allowlist-conflict"];

// The imported file: four entries, one IPv6 range (needs the explicit broad confirmation),
// the ARTEX address of the demo (CISA indicator hits: a conflict, never hidden).
const LIST = [
  "ip,reason,expires",
  "198.51.100.23,Synthetic scanner CHG-1234,2027-01-31",
  "203.0.113.150,ARTEX test range,",
  "192.0.2.10,Pentest box (red team),2027-03-31",
  "2001:db8:10::/48,\"Monitoring, EU\",",
  "",
].join("\n");

async function main() {
  const srv = await serve({ extraRoots: { "/demo-data/": DEMO_DATA } });
  const browser = await launch();
  const errors = [];
  const out = [];
  try {
    const ctx = await browser.newContext({ viewport: { width: 1400, height: 1000 }, deviceScaleFactor: 2 });
    const page = await ctx.newPage();
    page.on("pageerror", (e) => errors.push(`pageerror: ${e}`));
    page.on("console", (m) => { if (m.type() === "error") errors.push(`console: ${m.text()}`); });
    await page.goto(`${srv.url}/test/browser/dist/index.html`);
    await page.waitForFunction(() => window.__webprintReady || window.__webprintError, null, { timeout: 180000 });
    await page.waitForSelector('[data-testid="parity"]', { timeout: 300000 });
    const shot = async (i, opts = {}) => {
      const f = path.join(APP, `screenshot-${NAMES[i]}.png`);
      for (let n = 0; n < 10 && await page.locator(".wp-toast").count(); n++) { await page.locator(".wp-toast").first().click(); await page.waitForTimeout(100); }
      await page.mouse.move(0, 0);
      await page.waitForTimeout(400);
      if (opts.locator) await opts.locator.screenshot({ path: f }); else await page.screenshot({ path: f });
      out.push(f);
    };

    // 2. the import preview (Settings, Import..., a CSV of four entries)
    await page.click("#tab-settings");
    await page.waitForSelector('[data-testid="al-card"]');
    await page.setInputFiles('[data-testid="al-file"]', { name: "whitelist.csv", mimeType: "text/csv", buffer: Buffer.from(LIST, "utf8") });
    await page.waitForSelector('[data-testid="al-import"]');
    await page.waitForFunction(() => !/Reading/.test(document.querySelector('[data-testid="al-import-status"]')?.textContent || "Reading"), null, { timeout: 30000 });
    await page.waitForSelector('[data-testid="al-import-broad"]');
    await shot(1);
    await page.check('[data-testid="al-import-broad"]');
    await page.click('[data-testid="al-import-apply"]');
    await page.waitForSelector('[data-testid="al-import"]', { state: "detached", timeout: 60000 });
    await page.waitForFunction(() => document.querySelectorAll('[data-testid="al-table"] tbody tr').length === 4, null, { timeout: 60000 });
    await page.waitForSelector('[data-testid="al-card-conflicts"]', { timeout: 60000 });

    // 1. the Settings card with the entries, their hits in the open run and the conflicts
    const card = page.locator("#al-card");
    await card.scrollIntoViewIfNeeded();
    await shot(0, { locator: card });

    // 3. Threat IPs with Show allow-listed on: the scanner greyed, marked Allow-listed
    await page.click("#tab-ips");
    await page.waitForSelector('[data-testid="ips-filter"]', { timeout: 60000 });
    await page.fill('[data-testid="ips-filter"]', process.env.AL_FILTER || "198.51.100.");
    await page.click('[data-testid="al-toggle"]');
    await page.waitForFunction(() => [...document.querySelectorAll('.wp-vt[aria-label="Top IPs"] .wp-vt-row')].some((r) => r.classList.contains("wp-al-dim")), null, { timeout: 60000 });
    // the conflict banner and the notes above the Top IPs table, the table's toolbar and rows below
    await page.locator('[data-testid="al-banners"]').first().evaluate((el) => window.scrollTo(0, el.getBoundingClientRect().top + window.scrollY - 160));
    await shot(2);
    await page.click('[data-testid="al-toggle"]');
    await page.fill('[data-testid="ips-filter"]', "");

    // 4. the CISA conflict banner on Overview (ARTEX: allow-listed, CISA indicator hits, shown)
    await page.click("#tab-overview");
    await page.waitForSelector('[data-testid="al-conflict-banner"]', { timeout: 60000 });
    await page.evaluate(() => window.scrollTo(0, 0));
    await shot(3);

    fs.mkdirSync(SHOTS, { recursive: true });
    out.forEach((f, i) => {
      const name = path.basename(f).replace(/^screenshot-/, "");
      const n = FIRST + NAMES.indexOf(name.replace(/\.png$/, ""));
      fs.copyFileSync(f, path.join(SHOTS, `${String(n).padStart(2, "0")}-${name}`));
    });
    if (errors.length) throw new Error(errors.join("\n"));
    console.log(out.map((f) => path.relative(ROOT, f)).join("\n"));
  } finally { await browser.close(); await srv.close(); }
}

main().catch((e) => { console.error(e); process.exit(1); });
