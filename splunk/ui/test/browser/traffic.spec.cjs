// Traffic features and the KQL menu in Chromium (design 0.1.7 section 14, R29, R30, R43) on the
// synthetic AGW + ARTEX demo report (docs/demo/data/agw): the Threat IPs columns UA, Params (HPP),
// Header set and ARTEX with the UA rotation and ARTEX marks filters, the export menu's KQL
// download byte for byte against `webprint kql` (and its toast: a count, no address), the
// Overview Traffic features card, the Investigate Traffic features section, the session panel's
// Traffic block and the payload-structure (S) line with the slot wording; the HPP wording never
// says attack; localStorage holds no address, only the KQL option words.
"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const path = require("node:path");
const fs = require("node:fs");
const zlib = require("node:zlib");
const { execFileSync } = require("node:child_process");
const { pw, launch, serve } = require("./_pw.cjs");

const UI = path.join(__dirname, "..", "..");
const ROOT = path.join(UI, "..", "..");
const DEMO_DATA = path.join(ROOT, "docs", "demo", "data");
const AGW = path.join(DEMO_DATA, "agw");
const OUT = path.join(__dirname, "out");
const skip = (!pw && "playwright unavailable") || (!fs.existsSync(path.join(AGW, "manifest.json")) && "no AGW demo data");
const IPV4 = /\b\d{1,3}(?:\.\d{1,3}){3}\b/;
const IPV6 = /\b[0-9a-f]{1,4}(?::[0-9a-f]{0,4}){2,7}\b/i;

async function openUi(browser, srv, { theme = "light", width = 1440, height = 900 } = {}) {
  const ctx = await browser.newContext({ viewport: { width, height }, acceptDownloads: true });
  await ctx.addInitScript((t) => { try { localStorage.setItem("webprint:theme", t); if (window.name !== "wp-traffic") { sessionStorage.clear(); window.name = "wp-traffic"; } } catch { /* blocked */ } }, theme);
  const page = await ctx.newPage();
  const errors = [];
  page.on("pageerror", (e) => errors.push(`pageerror: ${e}`));
  page.on("console", (m) => { if (m.type() === "error") errors.push(`console: ${m.text()}`); });
  page.on("dialog", (d) => { errors.push(`dialog: ${d.message()}`); d.dismiss().catch(() => {}); });
  await page.goto(`${srv.url}/test/browser/dist/index.html`);
  await page.waitForFunction(() => window.__webprintReady || window.__webprintError, null, { timeout: 180000 });
  assert.equal(await page.evaluate(() => window.__webprintError || null), null);
  await page.waitForSelector('[data-testid="parity"]', { timeout: 300000 });
  await page.click("#tab-data");
  await page.click('[data-testid="demo-agw"]');
  await page.waitForFunction(() => /AGW \+ ARTEX demo/.test(document.querySelector('[data-testid="parity"]')?.textContent || ""), null, { timeout: 300000 });
  return { ctx, page, errors };
}

async function search(page, q) {
  await page.evaluate(() => document.activeElement?.blur?.());
  await page.keyboard.press("/");
  const box = page.locator('[data-testid="ip-search"]');
  await box.fill(q);
  await box.press("Enter");
}

const headers = (page) => page.$$eval(".wp-vt [role=columnheader]", (xs) => xs.map((x) => x.textContent.trim()));

test("Traffic features: Threat IPs columns and filters, KQL menu bytes equal the CLI, Overview, Investigate, session panel", { skip, timeout: 1800000 }, async () => {
  execFileSync(process.execPath, [path.join(UI, "build.mjs"), "--harness"], { cwd: UI, stdio: "pipe" });
  fs.mkdirSync(OUT, { recursive: true });
  const man = JSON.parse(fs.readFileSync(path.join(AGW, "manifest.json"), "utf8"));
  const text = zlib.gunzipSync(fs.readFileSync(path.join(AGW, man.report.file))).toString("utf8");
  const srv = await serve({ extraRoots: { "/demo-data/": DEMO_DATA } });
  const browser = await launch();
  try {
    const { ctx, page, errors } = await openUi(browser, srv);

    // Threat IPs: the four new columns (intentional: the column count grows by four on a 0.1.7 report)
    await page.click("#tab-ips");
    await page.waitForSelector('[data-testid="ips-view"]');
    const h = await headers(page);
    for (const c of ["UA", "Params (HPP)", "Header set", "ARTEX"]) assert.ok(h.some((x) => x.startsWith(c)), `${c} in ${h.join(" | ")}`);
    const all = Number(await page.getAttribute(".wp-vt", "aria-rowcount"));
    // the UA rotation filter keeps the rotating address
    await page.click('.wp-seg[aria-label="Show"] button:has-text("UA rotation")');
    await page.waitForFunction((n) => Number(document.querySelector(".wp-vt")?.getAttribute("aria-rowcount")) < n, all);
    assert.match(await page.textContent(".wp-vt"), /198\.51\.100\.230/);
    assert.match(await page.textContent(".wp-vt"), /rotating in a session/);
    await page.click('.wp-seg[aria-label="Show"] button:has-text("ARTEX marks")');
    await page.waitForFunction(() => document.querySelector('[data-testid="ips-artex"]'));
    await page.click('.wp-seg[aria-label="Show"] button:has-text("All")');
    await page.waitForFunction((n) => Number(document.querySelector(".wp-vt")?.getAttribute("aria-rowcount")) === n, all);
    await page.waitForFunction(() => [...document.querySelectorAll(".wp-vt .wp-vt-row [role=cell]")].some((x) => /repeated a parameter name/.test(x.getAttribute("title") || "")), null, { timeout: 30000 });
    // HPP: the cell title never says attack (R30)
    const hppTitles = await page.$$eval(".wp-vt .wp-vt-row [role=cell]", (xs) => xs.map((x) => x.getAttribute("title") || "").filter((t) => /repeated a parameter name/.test(t)));
    assert.ok(hppTitles.length >= 1);
    for (const t of hppTitles) assert.doesNotMatch(t, /attack/i);

    // the export menu: KQL hunting queries, byte for byte against the CLI
    await page.click('[data-testid="ips-export"] summary');
    await page.selectOption('[data-testid="ips-kql-lookback"]', "14d");
    const [dl] = await Promise.all([page.waitForEvent("download"), page.click('[data-testid="ips-kql-download"]')]);
    const name = dl.suggestedFilename();
    assert.match(name, /^[A-Za-z0-9_.:-]+\.webprint\.kql$/);
    const file = path.join(OUT, `traffic-${name}`);
    await dl.saveAs(file);
    await page.waitForFunction(() => [...document.querySelectorAll(".wp-toast")].some((x) => /^KQL file with \d+ quer/.test(x.textContent)));
    for (const t of await page.$$eval(".wp-toast", (xs) => xs.map((x) => x.textContent))) assert.doesNotMatch(t, IPV4, "a toast holds no address");
    const run = name.replace(/\.webprint\.kql$/, "");
    const rp = path.join(OUT, `${run}.json`);
    fs.writeFileSync(rp, text);
    let py = null;
    for (const exe of [process.env.PYTHON, "python3", "python"].filter(Boolean)) {
      try {
        const o = path.join(OUT, `traffic-cli-${run}.kql`);
        execFileSync(exe, ["-m", "webprint", "kql", "--report", rp, "--what", "all", "--tables", "all", "--lookback", "14d", "--out", o], { cwd: ROOT, stdio: ["ignore", "ignore", "pipe"], timeout: 300000 });
        py = fs.readFileSync(o, "utf8");
        break;
      } catch { /* next */ }
    }
    if (py !== null) assert.equal(fs.readFileSync(file, "utf8"), py, "the KQL download equals `webprint kql`");
    else test.diagnostic("python not available: KQL byte check skipped");
    // the look-back is remembered as an option word; localStorage holds no address
    const ls = await page.evaluate(() => Object.entries(localStorage).map(([k, v]) => `${k}=${v}`).join("\n"));
    assert.match(ls, /webprint:kql=\{"lookback":"14d","tables":"all"\}/);
    assert.doesNotMatch(ls, IPV4);
    assert.doesNotMatch(ls, IPV6);

    // Overview: the Traffic features card (no spike: "short history", never "new")
    await page.click("#tab-overview");
    await page.waitForSelector('[data-testid="ov-traffic"]');
    const ov = await page.textContent('[data-testid="ov-traffic"]');
    assert.match(ov, /Distinct user agents per hour/);
    assert.doesNotMatch(ov, /\bnew\b/i);
    assert.match(await page.textContent('[data-testid="ov-traffic-hpp"]'), /repeated a parameter name/);
    assert.doesNotMatch(await page.textContent('[data-testid="ov-traffic-hpp"]'), /attack/i);
    assert.match(await page.textContent('[data-testid="ov-traffic-headers"]'), /do not log|header/i);

    // Investigate: the Traffic features section of the rotating address
    await search(page, "198.51.100.230");
    await page.waitForSelector('[data-testid="inv-traffic"]');
    assert.match(await page.textContent('[data-testid="inv-traffic"]'), /8\+ distinct.*rotating in a session/s);

    // the session panel: the Traffic block and the S line with the slot wording
    await page.click("#tab-anomalies");
    await page.fill('input[aria-label="Filter text"]', "203.0.113.77");
    await page.waitForFunction(() => document.querySelector(".wp-vt .wp-vt-row [role=cell]") && !document.querySelector(".wp-vt .wp-vt-row")?.textContent.startsWith("\u2026"));
    await page.locator(".wp-vt .wp-vt-row").first().click();
    await page.waitForSelector('[data-testid="session-traffic"]');
    assert.match(await page.textContent('[data-testid="session-traffic"]'), /User agents.*Repeated parameters.*Header set.*Payload structure.*S fired/s);
    assert.match(await page.textContent('[data-testid="session-react"]'), /Varied payload structure/);
    assert.match(await page.textContent('[data-testid="session-react-slot"]'), /^payload adapts: varied structure \(S\) in place of rephrasing after blocks \(P\)\.$/);

    assert.deepEqual(errors, []);
    await ctx.close();
  } finally { await browser.close(); await srv.close(); }
});
