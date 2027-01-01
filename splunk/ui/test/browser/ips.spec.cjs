// The Threat IPs tab and the Investigate Metrics card in Chromium (splunk/DESIGN.md 23.10) on the
// demo page: the tab is reachable by keyboard, the tiles show the run's numbers, the top-IP table
// sorts and filters (Seg, text, an attack bar, the Azure resource filter), 203.0.113.150 is first
// and its row opens Investigate with the Metrics card (FULL CHAIN, its Azure resources and portal
// links), the layout has no overflow, spill, overlap or unnamed control at 1280, 1920 and 1280 at
// 125% zoom in light and dark, and a targeted demo run shows the targeted note. Screenshots go to
// test/browser/out/ips-*.png.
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
const manifest = () => JSON.parse(fs.readFileSync(path.join(DEMO_DATA, "manifest.json"), "utf8"));
const skip = (!pw && "playwright unavailable") || (!fs.existsSync(DEMO_DATA) && "no demo data");

async function openUi(browser, srv, { theme = "light", width = 1400, height = 1000, dsf = 1 } = {}) {
  const ctx = await browser.newContext({ viewport: { width, height }, deviceScaleFactor: dsf });
  await ctx.addInitScript((t) => { try { localStorage.setItem("webprint:theme", t); sessionStorage.clear(); } catch { /* blocked */ } }, theme);
  const page = await ctx.newPage();
  const errors = [];
  page.on("pageerror", (e) => errors.push(`pageerror: ${e}`));
  page.on("console", (m) => { if (m.type() === "error") errors.push(`console: ${m.text()}`); });
  await page.goto(`${srv.url}/test/browser/dist/index.html`);
  await page.waitForFunction(() => window.__webprintReady || window.__webprintError, null, { timeout: 180000 });
  assert.equal(await page.evaluate(() => window.__webprintError || null), null);
  await page.waitForSelector('[data-testid="parity"]', { timeout: 300000 });
  return { ctx, page, errors };
}

const firstIps = (page, n = 4) => page.evaluate((k) => [...document.querySelectorAll('.wp-vt[aria-label="Top IPs"] .wp-vt-row')]
  .sort((a, b) => a.getAttribute("aria-rowindex") - b.getAttribute("aria-rowindex")).slice(0, k)
  .map((r) => r.querySelectorAll("[role=cell]")[1]?.textContent.trim()), n);
const expectCount = (page, n) => page.waitForFunction((k) => Number(document.querySelector('.wp-vt[aria-label="Top IPs"]')?.getAttribute("aria-rowcount")) - 1 === k, n, { timeout: 60000 });
const settle = (page) => page.waitForFunction(() => {
  const rows = [...document.querySelectorAll('.wp-vt[aria-label="Top IPs"] .wp-vt-row')];
  return document.querySelector('.wp-vt[aria-label="Top IPs"]') && rows.every((r) => !r.textContent.startsWith("\u2026"));
}, null, { timeout: 60000 });

/** Layout problems on the page (the checks of ui_audit.cjs, reduced): overflow, spill, overlaps, unnamed controls. */
function measure() {
  const root = document.querySelector(".wp-root");
  const vw = window.innerWidth;
  const visible = (el) => { const cs = getComputedStyle(el); if (cs.display === "none" || cs.visibility === "hidden" || +cs.opacity === 0) return false; const r = el.getBoundingClientRect(); return r.width > 0 && r.height > 0; };
  const name = (el) => { const s = el.tagName.toLowerCase(); return el.id ? `${s}#${el.id}` : `${s}.${[...el.classList].slice(0, 2).join(".")}`; };
  const clipped = (el, edge) => { for (let a = el.parentElement; a && a !== document.documentElement; a = a.parentElement) { const cs = getComputedStyle(a); if (cs.overflowX !== "visible" && a.getBoundingClientRect().right <= edge + 1) return true; } return false; };
  const out = { scroll: document.documentElement.scrollWidth - vw, beyond: [], spill: [], unnamed: [], untitled: [], overlaps: [] };
  const all = [...root.querySelectorAll("*")].filter(visible);
  for (const el of all) {
    const r = el.getBoundingClientRect();
    if (r.right > vw + 1 && !clipped(el, vw)) out.beyond.push(`${name(el)} right ${Math.round(r.right)}`);
    if (el.scrollWidth > el.clientWidth + 1 && el.textContent.trim() && getComputedStyle(el).textOverflow === "ellipsis" && !el.closest("[title]") && !el.classList.contains("wp-vt")) {
      out.untitled.push(`${name(el)}: ${el.textContent.trim().slice(0, 40)}`);
    }
  }
  for (const card of root.querySelectorAll("section.wp-card")) {
    const cr = card.getBoundingClientRect();
    for (const el of card.querySelectorAll("*")) {
      if (!visible(el)) continue;
      const r = el.getBoundingClientRect();
      if (r.right <= cr.right + 1 && r.left >= cr.left - 1) continue;
      let clip = false;
      for (let a = el.parentElement; a && a !== card; a = a.parentElement) if (getComputedStyle(a).overflowX !== "visible") { clip = true; break; }
      if (!clip) out.spill.push(`${name(el)} in ${(card.querySelector("h2")?.textContent || "").slice(0, 30)} by ${Math.round(r.right - cr.right)}`);
    }
  }
  for (const el of root.querySelectorAll("button, input, select, a[href], [role=tab]")) {
    if (!visible(el) || el.type === "hidden") continue;
    const nm = (el.getAttribute("aria-label") || el.getAttribute("title") || "").trim() || (["BUTTON", "A"].includes(el.tagName) || el.getAttribute("role") ? el.textContent.trim() : "")
      || (el.labels && [...el.labels].map((l) => l.textContent.trim()).join(" ").trim());
    if (!nm) out.unnamed.push(name(el));
  }
  // overlapping text in the header, the banners and the investigate summary
  const boxes = [];
  for (const scope of root.querySelectorAll(".wp-header, .wp-banners, [data-testid=inv-summary], [data-testid=target-card], [data-testid=ips-tiles], [data-testid=ip-metrics-kv], [data-testid=ips-notes], [data-testid=cisa-section], [data-testid=cisa-status], [data-testid=cisa-provenance], [data-testid=ips-cisa-totals]")) {
    const w = document.createTreeWalker(scope, NodeFilter.SHOW_TEXT);
    for (let n = w.nextNode(); n; n = w.nextNode()) {
      if (!n.nodeValue.trim() || !n.parentElement || !visible(n.parentElement)) continue;
      const det = n.parentElement.closest("details");
      if (det && !det.open && !n.parentElement.closest("summary")) continue;
      const rg = document.createRange(); rg.selectNodeContents(n);
      for (const r of rg.getClientRects()) if (r.width > 2 && r.height > 2) boxes.push({ n, r, t: n.nodeValue.trim().slice(0, 30) });
    }
  }
  for (let i = 0; i < boxes.length; i++) for (let j = i + 1; j < boxes.length; j++) {
    const a = boxes[i], b = boxes[j];
    if (a.n === b.n) continue;
    const w = Math.min(a.r.right, b.r.right) - Math.max(a.r.left, b.r.left), h = Math.min(a.r.bottom, b.r.bottom) - Math.max(a.r.top, b.r.top);
    if (w > 2 && h > 3) out.overlaps.push(`${a.t} / ${b.t}`);
  }
  return out;
}

function assertClean(m, where) {
  assert.ok(m.scroll <= 1, `${where}: the page scrolls sideways by ${m.scroll}px`);
  assert.deepEqual(m.beyond, [], `${where}: beyond the viewport`);
  assert.deepEqual(m.spill, [], `${where}: spills out of its card`);
  assert.deepEqual(m.unnamed, [], `${where}: controls without a name`);
  assert.deepEqual(m.untitled, [], `${where}: truncated text without a tooltip`);
  assert.deepEqual(m.overlaps, [], `${where}: overlapping text`);
}


test("Threat IPs: keyboard, tiles, table sort and filters, a row opens Investigate with the Metrics card", { skip, timeout: 900000 }, async () => {
  execFileSync(process.execPath, [path.join(UI, "build.mjs"), "--harness"], { cwd: UI, stdio: "pipe" });
  fs.mkdirSync(OUT, { recursive: true });
  const srv = await serve({ extraRoots: { "/demo-data/": DEMO_DATA } });
  const browser = await launch();
  try {
    const { page, errors } = await openUi(browser, srv);
    // keyboard: from the Workers tab (0.1.7, intentional: Workers now sits between Campaigns and
    // Threat IPs), ArrowRight selects Threat IPs
    await page.click("#tab-workers");
    await page.focus("#tab-workers");
    await page.keyboard.press("ArrowRight");
    await page.waitForFunction(() => document.querySelector("#tab-ips")?.getAttribute("aria-selected") === "true");
    // focus follows the selection (roving tabindex); wait for it rather than sampling once
    await page.waitForFunction(() => document.activeElement?.id === "tab-ips", null, { timeout: 10000 });
    assert.equal(await page.evaluate(() => document.activeElement?.id), "tab-ips");
    assert.equal(await page.evaluate(() => location.hash), "#ips");
    await page.waitForSelector('[data-testid="ips-tiles"]', { timeout: 60000 });
    const tiles = await page.textContent('[data-testid="ips-tiles"]');
    assert.match(tiles, /Unique IPs1,105/);
    assert.match(tiles, /Likely malicious.*75/);
    assert.match(tiles, /Malicious blocked30\/75/);
    assert.match(tiles, /vs first half/);
    assert.match(tiles, /over the 30 blocked of 75 likely-malicious IPs; 45 never blocked are not in it/);
    assert.match(await page.textContent('[data-testid="ips-notes"]'), /623 of 800 addresses are listed/);
    await settle(page);
    await expectCount(page, 623);
    assert.deepEqual(await firstIps(page), ["203.0.113.150", "198.51.100.160", "203.0.113.88", "198.51.100.23"]);
    // sort by Reqs descending, then ascending
    await page.click('.wp-vt[aria-label="Top IPs"] [role=columnheader]:has-text("Reqs")');
    await settle(page);
    const reqs = await page.evaluate(() => [...document.querySelectorAll('.wp-vt[aria-label="Top IPs"] .wp-vt-row')]
      .sort((a, b) => a.getAttribute("aria-rowindex") - b.getAttribute("aria-rowindex")).slice(0, 10)
      .map((r) => Number(r.querySelectorAll("[role=cell]")[[...document.querySelectorAll('.wp-vt[aria-label="Top IPs"] [role=columnheader]')]
        .findIndex((h) => h.textContent.startsWith("Reqs"))].textContent.replace(/,/g, ""))));
    assert.deepEqual(reqs, [...reqs].sort((a, b) => b - a));
    assert.ok(reqs[0] >= 810, JSON.stringify(reqs));
    await page.click('.wp-vt[aria-label="Top IPs"] [role=columnheader]:has-text("Reqs")');
    await settle(page);
    assert.equal(await page.getAttribute('.wp-vt[aria-label="Top IPs"] [role=columnheader]:has-text("Reqs")', "aria-sort"), "ascending");
    await page.click('.wp-vt[aria-label="Top IPs"] [role=columnheader]:has-text("Risk")');
    await settle(page);
    // filters: Seg, text, tile, attack bar (via the model), resource group
    await page.click('.wp-ips .wp-seg button:has-text("Direct to origin")');
    await expectCount(page, 1);
    await settle(page);
    assert.deepEqual(await firstIps(page), ["192.0.2.150"]);
    await page.click('.wp-ips .wp-seg button:has-text("All")');
    await page.fill('[data-testid="ips-filter"]', "T1119");
    await page.waitForFunction(() => Number(document.querySelector('.wp-vt[aria-label="Top IPs"]')?.getAttribute("aria-rowcount")) < 600);
    await settle(page);
    assert.ok((await firstIps(page, 10)).includes("203.0.113.88"));
    await page.fill('[data-testid="ips-filter"]', "");
    await page.click('.wp-tile[role=button]:has-text("Likely malicious")');
    await settle(page);
    await expectCount(page, 75);
    await page.click('.wp-ips .wp-seg button:has-text("All")');
    // rg-shop-web holds shop-web (reached through Front Door) and legacy-reports (direct)
    const demoRows = JSON.parse(require("node:zlib").gunzipSync(fs.readFileSync(path.join(DEMO_DATA, "report.py.json.gz"))).toString("utf8")).ips.rows;
    const inRg = demoRows.filter((r) => r.resources.some((x) => x.resource_group === "rg-shop-web")).length;
    assert.ok(inRg > 1);
    await page.selectOption('[data-testid="ips-rg"]', "rg-shop-web");
    await expectCount(page, inRg);
    await page.fill('[data-testid="ips-filter"]', "192.0.2.150");
    await expectCount(page, 1);
    await settle(page);
    assert.deepEqual(await firstIps(page), ["192.0.2.150"]);
    await page.fill('[data-testid="ips-filter"]', "");
    await expectCount(page, inRg);
    // the resources table lists the estate's resource ids, with portal links
    const res = await page.textContent('[data-testid="ips-res-table"]');
    assert.match(res, /legacy-reports/);
    const links = await page.$$eval('[data-testid="ips-res-table"] a', (as) => as.map((a) => [a.href, a.rel, a.target]));
    assert.ok(links.length >= 1 && links.every(([h, rel, t]) => h.startsWith("https://portal.azure.com/#resource/subscriptions/") && /noopener/.test(rel) && t === "_blank"), JSON.stringify(links));
    await page.selectOption('[data-testid="ips-rg"]', "");
    await settle(page);
    await expectCount(page, 623);
    // CISA (design 11.7): the tile filters to the matching addresses, the Seg narrows by strength / role
    const man = JSON.parse(require("node:zlib").gunzipSync(fs.readFileSync(path.join(DEMO_DATA, "report.py.json.gz"))).toString("utf8"));
    const cisaRows = man.ips.rows.filter((r) => r.cisa);
    assert.match(await page.textContent('[data-testid="ips-tiles"]'), new RegExp(`CISA ARTEX indicator.*${man.ips.totals.cisa.ips_matching}`));
    await page.click('.wp-tile[role=button]:has-text("CISA ARTEX indicator")');
    await expectCount(page, cisaRows.length);
    await settle(page);
    assert.deepEqual((await firstIps(page, cisaRows.length)).sort(), cisaRows.map((r) => r.ip).sort());
    assert.equal(await page.getAttribute('.wp-vt[aria-label="Top IPs"] [data-testid="cisa-badge"]', "data-strength"), "strong");
    assert.match(await page.getAttribute('.wp-vt[aria-label="Top IPs"] [data-testid="cisa-badge"]', "aria-label"), /^CISA ARTEX indicator match, strong/);
    await page.click('.wp-ips .wp-seg[aria-label="CISA IOC"] button:has-text("Claimed")');
    await expectCount(page, cisaRows.filter((r) => r.cisa.claimed).length);
    await page.click('.wp-ips .wp-seg[aria-label="CISA IOC"] button:has-text("Strong")');
    await expectCount(page, cisaRows.filter((r) => r.cisa.strength === "strong").length);
    assert.match(await page.textContent('[data-testid="ips-cisa-totals"]'), /CISA ARTEX indicators \(c261455@/);
    await page.click('.wp-ips .wp-seg button:has-text("All")');
    await settle(page);
    await expectCount(page, 623);
    // keyboard on the table: focus the first row, Enter opens Investigate on the address
    await page.locator('.wp-vt[aria-label="Top IPs"] .wp-vt-row[aria-rowindex="2"]').focus();
    await page.keyboard.press("Enter");
    await page.waitForFunction(() => location.hash === "#investigate");
    await page.waitForSelector('[data-testid="ip-metrics-kv"]', { timeout: 60000 });
    const kv = await page.textContent('[data-testid="ip-metrics"]');
    assert.match(kv, /810 requests in 1 session/);
    assert.match(await page.textContent('[data-testid="ip-metrics-assets"]'), /3 distinct hosts: portal.contoso-shop.test \(2 more not named/);
    assert.match(kv, /web-iis01/);
    assert.match(await page.textContent('[data-testid="ip-metrics-cisa"]'), /140 requests/);
    assert.match(await page.textContent('[data-testid="inv-cisa"]'), /1 session with a rule indicator/);
    assert.match(kv, /rg-shop-edge/);
    await page.waitForSelector('[data-testid="ip-metrics-full-chain"]');
    const plinks = await page.$$eval('[data-testid="ip-metrics-resources"] a', (as) => as.map((a) => a.href));
    assert.ok(plinks.length >= 1 && plinks.every((h) => h.startsWith("https://portal.azure.com/#resource/subscriptions/")));
    await page.screenshot({ path: path.join(OUT, "ips-investigate.png"), fullPage: true });
    // a range shows the listed addresses in it
    await page.evaluate(() => document.activeElement?.blur?.());
    await page.keyboard.press("/");
    await page.fill('[data-testid="ip-search"]', "203.0.113.0/24");
    await page.press('[data-testid="ip-search"]', "Enter");
    await page.waitForFunction(() => /203\.0\.113\.88/.test(document.querySelector('[data-testid="ip-metrics"]')?.textContent || ""), null, { timeout: 60000 })
      .catch(async (e) => { await page.screenshot({ path: path.join(OUT, "ips-range-fail.png"), fullPage: true }); throw e; });
    // an address the run never saw: the reason
    await page.keyboard.press("/");
    await page.fill('[data-testid="ip-search"]', "203.0.113.151");
    await page.press('[data-testid="ip-search"]', "Enter");
    await page.waitForSelector('[data-testid="inv-notfound"]');
    assert.deepEqual(errors, []);
  } finally { await browser.close(); await srv.close(); }
});

test("Threat IPs has no overflow, spill or overlap at 1280-1920 and 125% zoom, light and dark", { skip, timeout: 900000 }, async () => {
  const srv = await serve({ extraRoots: { "/demo-data/": DEMO_DATA } });
  const browser = await launch();
  const sizes = [["1280", 1280, 800, 1], ["1920", 1920, 1080, 1], ["1280z125", 1024, 640, 1.25]];
  try {
    for (const theme of ["light", "dark"]) {
      for (const [key, width, height, dsf] of sizes) {
        const { ctx, page, errors } = await openUi(browser, srv, { theme, width, height, dsf });
        await page.click("#tab-ips");
        await page.waitForSelector('[data-testid="ips-tiles"]', { timeout: 60000 });
        await settle(page);
        await page.waitForTimeout(600);
        assertClean(await page.evaluate(measure), `threat ips ${theme} ${key}`);
        await page.screenshot({ path: path.join(OUT, `ips-${theme}-${key}.png`), fullPage: true });
        await page.locator('.wp-vt[aria-label="Top IPs"] .wp-vt-row[aria-rowindex="2"]').click();
        await page.waitForSelector('[data-testid="ip-metrics-kv"]', { timeout: 60000 });
        await page.waitForTimeout(400);
        assertClean(await page.evaluate(measure), `metrics ${theme} ${key}`);
        assert.deepEqual(errors, []);
        await ctx.close();
      }
    }
  } finally { await browser.close(); await srv.close(); }
});

test("Threat IPs in a targeted demo run: the targeted note and the target's row", { skip: skip || (!manifest().target_report && "no target_report"), timeout: 900000 }, async () => {
  const man = manifest();
  const srv = await serve({ extraRoots: { "/demo-data/": DEMO_DATA } });
  const browser = await launch();
  try {
    const { page, errors } = await openUi(browser, srv);
    await page.click("#tab-data");
    await page.locator('[data-testid="target-ips"]').fill(man.target_report.query.join(", "));
    await page.click('[data-testid="target-analyse"]');
    await page.waitForSelector('[data-testid="target-banner"]', { timeout: 300000 });
    await page.click("#tab-ips");
    await page.waitForSelector('[data-testid="ips-tiles"]', { timeout: 60000 });
    assert.match(await page.textContent('[data-testid="ips-notes"]'), /Targeted run: the rows and totals cover the targeted addresses only/);
    const ttiles = await page.textContent('[data-testid="ips-tiles"]');
    assert.match(ttiles, /targeted addresses/);
    // review ux-targeted-compare-empty-half: no delta in a targeted run, no "-100%"
    assert.doesNotMatch(ttiles, /vs first half|-100%/);
    assert.doesNotMatch(await page.textContent('.wp-ips'), /Shaded: the compared ranges/);
    await settle(page);
    assert.ok((await firstIps(page, 10)).includes("203.0.113.150"));
    await page.locator('[data-testid="target-banner"] summary').click();
    assert.match(await page.textContent('[data-testid="target-banner"]'), /Threat IPs totals \(the targeted addresses only\)/);
    await page.screenshot({ path: path.join(OUT, "ips-targeted.png"), fullPage: true });
    assert.deepEqual(errors, []);
  } finally { await browser.close(); await srv.close(); }
});

test("CISA indicators: anomalies filter, the session's indicators as text with the rule link, the Settings card, no overlap", { skip, timeout: 900000 }, async () => {
  const srv = await serve({ extraRoots: { "/demo-data/": DEMO_DATA } });
  const browser = await launch();
  const rep = JSON.parse(require("node:zlib").gunzipSync(fs.readFileSync(path.join(DEMO_DATA, "report.py.json.gz"))).toString("utf8"));
  const hits = rep.anomalies.filter((a) => a.cisa);
  const sizes = [["1280", 1280, 800, 1], ["1920", 1920, 1080, 1], ["1280z125", 1024, 640, 1.25]];
  try {
    for (const theme of ["light", "dark"]) {
      for (const [key, width, height, dsf] of sizes) {
        const { ctx, page, errors } = await openUi(browser, srv, { theme, width, height, dsf });
        await page.click("#tab-anomalies");
        await page.waitForSelector('[data-testid="anom-cisa"]', { timeout: 60000 });
        await page.selectOption('[data-testid="anom-cisa"]', "any");
        await page.waitForFunction((k) => Number(document.querySelector('.wp-vt[aria-label="Anomalies"]')?.getAttribute("aria-rowcount")) - 1 === k, hits.length, { timeout: 60000 });
        // keyboard: the first row, Enter opens the session panel
        await page.locator('.wp-vt[aria-label="Anomalies"] .wp-vt-row[aria-rowindex="2"]').focus();
        await page.keyboard.press("Enter");
        await page.waitForSelector('[data-testid="cisa-section"]', { timeout: 60000 });
        // values are text nodes (no markup), the ids link to the CISA source in a new tab
        const vals = await page.$$eval('[data-testid="cisa-indicators"] .wp-cisa-val', (xs) => xs.map((x) => [x.textContent, x.children.length]));
        const want = new Map(rep.cisa.indicators.map((x) => [x.value, x]));
        assert.ok(vals.length >= 1 && vals.every(([v, n]) => n === 0 && want.has(v)), JSON.stringify(vals));
        const links = await page.$$eval('[data-testid="cisa-indicators"] a', (as) => as.map((a) => [a.href, a.rel, a.target]));
        assert.ok(links.length === vals.length && links.every(([h, rel, t]) => h.startsWith("https://github.com/cisagov/Detection_Rules/") && /noopener/.test(rel) && t === "_blank"), JSON.stringify(links));
        await page.waitForTimeout(300);
        assertClean(await page.evaluate(measure), `cisa session ${theme} ${key}`);
        await page.screenshot({ path: path.join(OUT, `cisa-session-${theme}-${key}.png`) });
        // Settings: provenance, coverage, not observable, the config lists
        await page.click("#tab-settings");
        await page.waitForSelector('[data-testid="cisa-provenance"]', { timeout: 60000 });
        assert.match(await page.textContent('[data-testid="cisa-sha256"]'), /^96969c4fa87c60628847d2c47c1352b588de9ca61674187b0eff39a9bf7a0767$/);
        assert.match(await page.textContent('[data-testid="cisa-provenance"]'), /TLP:CLEAR/);
        assert.match(await page.textContent('[data-testid="cisa-coverage"]'), /sslJa4/);
        assert.ok((await page.$$('[data-testid="cisa-not-observable"] li')).length >= 5);
        assert.match(await page.textContent('[data-testid="cisa-status"]'), /Open run: on/);
        await page.waitForSelector('[data-testid="cisa-config"]', { timeout: 60000 });
        await page.waitForTimeout(300);
        assertClean(await page.evaluate(measure), `cisa settings ${theme} ${key}`);
        assert.deepEqual(errors, []);
        await ctx.close();
      }
    }
  } finally { await browser.close(); await srv.close(); }
});

// Review findings ux-shared-badge-bars-squeezed, ux-indicator-shared-egress-never-shown and
// sec-bidi-not-neutralised on a report opened from a file: the demo report with its CISA anomaly
// given a shared-egress connecting address (c261455:131, as the CISA fixture's 104.28.225.223)
// and a bidi override in an indicator value.
test("CISA review: shared badge keeps its bars in a narrow cell, the indicator says shared egress, bidi is escaped", { skip, timeout: 900000 }, async () => {
  const srv = await serve({ extraRoots: { "/demo-data/": DEMO_DATA } });
  const browser = await launch();
  const rep = JSON.parse(require("node:zlib").gunzipSync(fs.readFileSync(path.join(DEMO_DATA, "report.py.json.gz"))).toString("utf8"));
  const a = rep.anomalies.find((x) => x.cisa);
  a.cisa.ip = "shared";
  a.cisa.ids = ["c261455:131@a", ...a.cisa.ids];
  const first = rep.cisa.indicators[0];
  rep.cisa.indicators = [{ id: "c261455:131", list: "keywords_ips", category: "ip", confidence: { host: "low", web: "low" }, value: "104.28.225.223",
    by_source: { afd: 1 }, sessions: 1, ips: 1, first: first.first, last: first.last, shared_egress: true },
  ...rep.cisa.indicators.map((x, i) => (i === 0 ? { ...x, value: `${x.value}\u202eevil` } : x))];
  const buf = Buffer.from(JSON.stringify(rep));
  try {
    for (const theme of ["light", "dark"]) {
      const { ctx, page, errors } = await openUi(browser, srv, { theme, width: 1280, height: 800 });
      await page.click("#tab-data");
      await page.setInputFiles('[data-testid="file-input"]', { name: "review_cisa.json", mimeType: "application/json", buffer: buf });
      await page.waitForSelector(".wp-toast:has-text('Opened review_cisa.json')", { timeout: 120000 });
      await page.click("#tab-anomalies");
      await page.waitForSelector('[data-testid="anom-cisa"]', { timeout: 60000 });
      await page.selectOption('[data-testid="anom-cisa"]', "shared_egress");
      await page.waitForFunction(() => Number(document.querySelector('.wp-vt[aria-label="Anomalies"]')?.getAttribute("aria-rowcount")) - 1 === 1, null, { timeout: 60000 });
      // the compact badge with the "shared" chip: three full bars (10 px), the cell does not spill
      const badge = await page.$eval('.wp-vt[aria-label="Anomalies"] [data-testid="cisa-badge"]', (b) => {
        const r = b.getBoundingClientRect(), s = b.querySelector("svg.bars").getBoundingClientRect(), c = b.closest("[role=cell]").getBoundingClientRect();
        return { bars: s.width, right: r.right, cell: c.right, sh: !!b.querySelector(".sh"), on: b.querySelectorAll("svg.bars rect.on").length };
      });
      assert.ok(badge.sh && badge.on === 3, JSON.stringify(badge));
      assert.ok(badge.bars >= 9.5, `bars squeezed to ${badge.bars}px (${theme})`);
      assert.ok(badge.right <= badge.cell + 0.5, JSON.stringify(badge));
      await page.locator('.wp-vt[aria-label="Anomalies"] .wp-vt-row[aria-rowindex="2"]').focus();
      await page.keyboard.press("Enter");
      await page.waitForSelector('[data-testid="cisa-section"]', { timeout: 60000 });
      const li = page.locator('[data-testid="cisa-indicators"] li', { hasText: "c261455:131" });
      const txt = await li.textContent();
      assert.match(txt, /shared egress/);
      assert.doesNotMatch(txt, /@ attributed/);
      const vals = await page.$$eval('[data-testid="cisa-indicators"] .wp-cisa-val', (xs) => xs.map((x) => x.textContent));
      assert.ok(vals.some((v) => v.includes("\\u202eevil")), JSON.stringify(vals));
      assert.ok(vals.every((v) => !v.includes("\u202e")), JSON.stringify(vals));
      assert.doesNotMatch(await page.getAttribute('[data-testid="cisa-section"] [data-testid="cisa-badge"]', "title"), /@a\b/);
      await page.screenshot({ path: path.join(OUT, `cisa-review-${theme}.png`) });
      assert.deepEqual(errors, []);
      await ctx.close();
    }
  } finally { await browser.close(); await srv.close(); }
});
