// IP search and single-IP targeting in Chromium (splunk/DESIGN.md 22.8, 22.9) on the demo page:
// the header search box ("/" focuses it, Enter opens Investigate, Escape clears) for an IP, a
// CIDR, an entity id, invalid input and an address the run never saw; "Show in graph" and the
// investigate action of the anomalies table; then a targeted run from Data's "Analyse one IP"
// card, whose banner is on every tab and whose canonical report equals Python's
// (manifest.target_report). The views are measured for overflow, overlapping text and unnamed
// controls at 1280, 1920 and 1280 at 125% zoom in light and dark. Screenshots go to
// test/browser/out/search-*.png.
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
const TABS = ["overview", "anomalies", "patterns", "campaigns", "ips", "assets", "graph", "investigate", "data", "settings"];
const manifest = () => JSON.parse(fs.readFileSync(path.join(DEMO_DATA, "manifest.json"), "utf8"));
const skip = (!pw && "playwright unavailable") || (!fs.existsSync(DEMO_DATA) && "no demo data")
  || (!manifest().target_report && "the demo data has no target_report");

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
  await page.waitForSelector('[data-testid="parity"]', { timeout: 120000 });
  return { ctx, page, errors };
}

async function search(page, q) {
  await page.evaluate(() => document.activeElement?.blur?.());
  await page.keyboard.press("/");
  const box = page.locator('[data-testid="ip-search"]');
  assert.equal(await box.evaluate((el) => el === document.activeElement), true, "/ focuses the search box");
  await box.fill(q);
  await box.press("Enter");
}

const mainText = (page) => page.evaluate(() => document.querySelector("main")?.textContent || "");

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
  for (const scope of root.querySelectorAll(".wp-header, .wp-banners, [data-testid=inv-summary], [data-testid=target-card]")) {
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

test("search: IP, CIDR, entity id, invalid input, not found, graph and the table's investigate action", { skip, timeout: 900000 }, async () => {
  execFileSync(process.execPath, [path.join(UI, "build.mjs"), "--harness"], { cwd: UI, stdio: "pipe" });
  fs.mkdirSync(OUT, { recursive: true });
  const srv = await serve({ extraRoots: { "/demo-data/": DEMO_DATA } });
  const browser = await launch();
  try {
    const { page, errors } = await openUi(browser, srv);
    const box = page.locator('[data-testid="ip-search"]');
    assert.equal(await box.getAttribute("placeholder"), "Search IP or entity");

    // a single IP: its session, the verdict, FULL CHAIN, its /24 context and the raw-events SPL
    await search(page, "203.0.113.150");
    await page.waitForSelector('[data-testid="inv-summary"]', { timeout: 60000 });
    assert.equal(await page.getAttribute("#tab-investigate", "aria-selected"), "true");
    assert.match(page.url(), /#investigate$/);
    assert.match(await page.textContent('[data-testid="inv-verdict"]'), /Likely malicious/);
    assert.match(await page.textContent('[data-testid="inv-sessions"]'), /^1\b.*\+6 in its network/);
    await page.waitForSelector('[data-testid="inv-full-chain"]');
    assert.match(await page.textContent('[data-testid="inv-campaigns"]'), /FULL CHAIN/);
    assert.match(await mainText(page), /Network context: 203\.0\.113\.0\/24/);
    const raw = page.locator('[data-testid="inv-raw"]');
    assert.equal(await raw.isDisabled(), true, "raw events open only inside Splunk");
    assert.equal(await raw.getAttribute("title"), "Available inside Splunk");
    const table = page.locator('.wp-vt[aria-label="Sessions of the search"]');
    assert.equal(await table.getAttribute("aria-rowcount"), "8");
    await table.locator(".wp-vt-row").first().click();
    await page.waitForFunction(() => /Fingerprint/.test(document.querySelector("main")?.textContent || ""));
    await page.screenshot({ path: path.join(OUT, "search-ip.png"), fullPage: true });

    // keyboard: the first row of the sessions table opens the panel with Enter
    await table.locator(".wp-vt-row").nth(1).focus();
    await page.keyboard.press("Enter");
    await page.waitForFunction(() => document.querySelectorAll('.wp-vt[aria-label="Sessions of the search"] .wp-vt-row[aria-selected="true"]').length === 1);

    // Show in graph: graph scope "One entity" on the IP
    await page.click('button:has-text("Show in graph")');
    await page.waitForFunction(() => location.hash === "#graph" || location.hash.startsWith("#graph?"));
    assert.equal(await page.getAttribute('.wp-seg button:has-text("One entity")', "aria-pressed"), "true");
    assert.equal(await page.inputValue('input[aria-label="Scope id"]'), "ip:203.0.113.150");

    // a range
    await search(page, "203.0.113.0/24");
    await page.waitForFunction(() => /Address range/.test(document.querySelector("main")?.textContent || ""));
    assert.match(await page.textContent('[data-testid="inv-sessions"]'), /^4\b/);

    // an entity id
    await search(page, "key:contoso-apim/partner-acme");
    await page.waitForFunction(() => /Entity/.test(document.querySelector("[data-testid=inv-summary]")?.closest("section")?.textContent || ""));
    assert.match(await page.textContent('[data-testid="inv-sessions"]'), /^6\b/);

    // invalid input: an inline message, no navigation; Escape clears it
    await page.click("#tab-overview");
    await search(page, "999.1.1.1");
    await page.waitForSelector('[data-testid="ip-search-error"]');
    assert.match(await page.textContent('[data-testid="ip-search-error"]'), /Not a valid IPv4 or IPv6 address/);
    assert.equal(await box.getAttribute("aria-invalid"), "true");
    assert.equal(await page.getAttribute("#tab-overview", "aria-selected"), "true");
    await page.screenshot({ path: path.join(OUT, "search-invalid.png") });
    await box.press("Escape");
    assert.equal(await box.inputValue(), "");
    assert.equal(await page.locator('[data-testid="ip-search-error"]').count(), 0);
    await search(page, "10.0.0.0/4");
    assert.match(await page.textContent('[data-testid="ip-search-error"]'), /too broad/);
    await box.press("Escape");

    // not found: an address the run never saw, with the targeted analysis on offer
    await search(page, "198.18.0.1");
    await page.waitForSelector('[data-testid="inv-notfound"]');
    assert.match(await page.textContent('[data-testid="inv-notfound"]'), /No session of this run/);
    assert.equal(await page.locator('button:has-text("Analyse this IP over a longer window")').count(), 1);

    // review fixes: a mapped IPv6 address gets a clear message; a range broader than /16 says why
    // it has no Analyse button; a long text never widens the page; a range or several addresses
    // name themselves on the button; each campaign carries its own FULL CHAIN tag
    await search(page, "::ffff:102:304");
    assert.match(await page.textContent('[data-testid="ip-search-error"]'), /IPv4-mapped/);
    await box.press("Escape");
    await search(page, "1.0.0.0/8");
    await page.waitForSelector('[data-testid="inv-notarget"]');
    assert.match(await page.textContent('[data-testid="inv-notarget"]'), /too broad/);
    assert.equal(await page.locator('[data-testid="inv-analyse"]').count(), 0);
    await search(page, "a".repeat(200));
    await page.waitForFunction(() => /aaaaaaaaaa/.test(document.querySelector('[data-testid="inv-notfound"]')?.closest("section")?.textContent || ""));
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth), "no horizontal scroll");
    assert.doesNotMatch(await page.textContent('[data-testid="inv-notfound"]'), /the text search/);
    await search(page, "198.51.100.0/24 203.0.113.150");
    await page.waitForSelector('[data-testid="inv-summary"]');
    assert.equal(await page.textContent('[data-testid="inv-analyse"]'), "Analyse these addresses over a longer window");
    const camps = await page.$$eval('[data-testid="inv-campaigns"] .wp-inv-camp', (els) => els.map((e) => e.textContent));
    assert.ok(camps.length >= 1 && camps.some((t) => /^K\d+FULL CHAIN \((observed|web-inferred)\)$/.test(t)), JSON.stringify(camps));
    await search(page, "203.0.113.0/24");
    await page.waitForFunction(() => document.querySelector('[data-testid="inv-analyse"]')?.textContent === "Analyse this range over a longer window");

    // the anomalies table's investigate action
    await page.click("#tab-anomalies");
    await page.fill('input[aria-label="Filter text"]', "203.0.113.150");
    const inv = page.locator(".wp-vt .wp-vt-row", { hasText: "ip:203.0.113.150" }).first().locator('[data-testid="investigate"]');
    await inv.waitFor();
    await inv.click();
    await page.waitForFunction(() => location.hash === "#investigate");
    await page.waitForFunction(() => document.querySelector('[data-testid="ip-search"]')?.value === "203.0.113.150", null, { timeout: 10000 });
    await page.waitForSelector('[data-testid="inv-summary"]');
    assert.deepEqual(errors, []);
  } finally { await browser.close(); await srv.close(); }
});

test("targeted run: Analyse one IP in Data, the banner on every tab, parity with Python", { skip, timeout: 900000 }, async () => {
  const man = manifest();
  const srv = await serve({ extraRoots: { "/demo-data/": DEMO_DATA } });
  const browser = await launch();
  try {
    const { page, errors } = await openUi(browser, srv);
    // from the investigation of the IP to the Data card, pre-filled
    await search(page, man.target_report.query[0]);
    await page.click('[data-testid="inv-analyse"]');
    await page.waitForFunction(() => location.hash === "#data");
    const card = page.locator('[data-testid="target-card"]');
    assert.equal(await card.locator('[data-testid="target-ips"]').inputValue(), man.target_report.query[0]);
    assert.equal(await card.locator('[data-testid="target-learn"]').isDisabled(), true, "learn is disabled for a target");
    // the demo baseline is loaded: "Use baseline" is on and can be turned off (22.12)
    const useB = card.locator('[data-testid="target-baseline"]');
    assert.equal(await useB.isChecked(), true, "Use baseline is on with a loaded baseline");
    assert.equal(await useB.isDisabled(), false);
    await useB.uncheck();
    assert.match(await card.locator('[data-testid="target-nobaseline"]').textContent(), /Uses the current settings/);
    await card.scrollIntoViewIfNeeded();
    await page.screenshot({ path: path.join(OUT, "search-target-use-baseline.png") });
    await useB.check();
    assert.equal(await card.locator('[data-testid="target-nobaseline"]').count(), 0);
    // validation: Analyse stays disabled until the input is a valid target
    const go = card.locator('[data-testid="target-analyse"]');
    await card.locator('[data-testid="target-ips"]').fill("203.0.0.0/8");
    await card.locator('[data-testid="target-ips"]').blur();
    assert.equal(await go.isDisabled(), true);
    assert.match(await card.locator('[data-testid="target-error"]').textContent(), /too broad/);
    await card.locator('[data-testid="target-ips"]').fill(man.target_report.query.join(", "));
    assert.equal(await go.isDisabled(), false);
    await go.click();
    await page.waitForSelector('[data-testid="target-banner"]', { timeout: 300000 });
    await page.waitForFunction(() => location.hash === "#investigate");
    await page.waitForFunction(() => /targeted run identical to the Python engine|targeted run differs/.test(document.querySelector('[data-testid="parity"]')?.textContent || ""), null, { timeout: 60000 });
    assert.match(await page.textContent('[data-testid="parity"]'), /targeted run identical to the Python engine/);
    const canon = await page.evaluate(async () => {
      const a = window.__webprint.api;
      const t = await a.call("exportRun", { runId: a.run.runId, format: "canonical" });
      const d = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(t.text));
      return [...new Uint8Array(d)].map((b) => b.toString(16).padStart(2, "0")).join("");
    });
    assert.equal(canon, man.target_report.canonical_sha256, "the targeted report is byte-identical to Python's ir run --target-ip");
    const banner = await page.textContent('[data-testid="target-banner"]');
    assert.match(banner, /Targeted run: 203\.0\.113\.150/);
    assert.match(banner, /2026-12-14 00:00 \u2013 2026-12-15 00:00 UTC/);
    assert.match(banner, /Clusters, campaigns across clients and emerging\/vanished are not evaluated in targeted mode/);
    await page.waitForSelector('[data-testid="inv-full-chain"]');
    for (const tab of TABS) {
      await page.click(`#tab-${tab}`);
      await page.waitForFunction(() => !document.querySelector("main")?.textContent.includes("Loading\u2026"), null, { timeout: 60000 });
      assert.equal(await page.locator('[data-testid="target-banner"]').count(), 1, `the banner on ${tab}`);
    }
    await page.click("#tab-overview");
    assert.match(await page.textContent('[data-testid="tiles"]'), /Clustersn\/anot evaluated \(targeted run\)/);
    // the classification card (DESIGN.md 13.14 I): attack tier by execution, unknown shares, caveats
    await page.waitForSelector('[data-testid="cls-matrix"]');
    assert.match(await page.textContent('[data-testid="cls-unknown"]'), /Unknown execution: \d+ of \d+ sessions/);
    assert.match(await page.textContent('[data-testid="cls-ai"]'), /AI tooling recorded \(host telemetry\): 0/);
    // the 1 min / 15 min / 1 day series (DESIGN.md 13.14 F.4): switching the bucket keeps the chart
    await page.waitForSelector('[data-testid="cls-series"]');
    for (const b of ["1 min (last 24 h)", "1 day", "15 min (last 14 days)"]) {
      await page.click(`[data-testid="cls-series"] .wp-seg button:has-text("${b}")`);
      assert.equal(await page.getAttribute(`[data-testid="cls-series"] .wp-seg button:has-text("${b}")`, "aria-pressed"), "true");
    }
    await page.click("#tab-patterns");
    await page.click('.wp-seg button:has-text("Emerging, vanished, drift")');
    assert.equal(await page.locator('[data-testid="not-evaluated"]').count(), 3);
    await page.click("#tab-campaigns");
    await page.waitForTimeout(800);
    // a campaign's classification (F.5): the statement, the member mix and coordination; never a claim as evidence
    await page.click('[aria-label="Campaigns"] .wp-vt-row >> nth=0');
    await page.waitForSelector('[data-testid="camp-cls"]');
    assert.match(await page.textContent('[data-testid="camp-cls"]'), /Member sessions.*Coordination.*AI tooling/s);
    await page.screenshot({ path: path.join(OUT, "search-targeted-campaigns.png") });
    assert.deepEqual(errors, []);
  } finally { await browser.close(); await srv.close(); }
});

test("targeted run without a baseline: the toggle is forced off, the banner says what was not compared, parity with Python", { skip: skip || (!manifest().target_report_cold && "the demo data has no target_report_cold"), timeout: 900000 }, async () => {
  const man = manifest();
  const srv = await serve({ extraRoots: { "/demo-data/": DEMO_DATA } });
  const browser = await launch();
  try {
    // no baseline is ever loaded: the boot demo cannot read the baseline IR
    const ctx = await browser.newContext({ viewport: { width: 1400, height: 1000 } });
    await ctx.addInitScript(() => { try { localStorage.setItem("webprint:theme", "light"); sessionStorage.clear(); } catch { /* blocked */ } });
    await ctx.route(/baseline(_extras)?\.wpir\.csv\.gz$/, (route) => route.abort());
    const page = await ctx.newPage();
    const errors = [];
    page.on("pageerror", (e) => errors.push(`pageerror: ${e}`));
    page.on("console", (m) => { if (m.type() === "error" && !/Failed to load resource|ERR_FAILED/.test(m.text())) errors.push(`console: ${m.text()}`); });
    await page.goto(`${srv.url}/test/browser/dist/index.html`);
    await page.waitForFunction(() => window.__webprintReady || window.__webprintError, null, { timeout: 180000 });
    await page.waitForSelector('[data-testid="parity"]', { timeout: 120000 });
    await page.click("#tab-data");
    const card = page.locator('[data-testid="target-card"]');
    await card.waitFor();
    const useB = card.locator('[data-testid="target-baseline"]');
    assert.equal(await useB.isChecked(), false, "Use baseline is off without a loaded baseline");
    assert.equal(await useB.isDisabled(), true, "and cannot be turned on");
    assert.match(await useB.evaluate((el) => el.closest("label").title), /No baseline yet: the address is analysed from the window alone/);
    await card.locator('[data-testid="target-ips"]').fill(man.target_report_cold.query.join(", "));
    assert.match(await card.locator('[data-testid="target-nobaseline"]').textContent(), /0 flagged is possible/);
    const go = card.locator('[data-testid="target-analyse"]');
    assert.equal(await go.isDisabled(), false, "Analyse is enabled without a baseline");
    await page.screenshot({ path: path.join(OUT, "search-target-nobaseline-card.png") });
    await go.click();
    await page.waitForSelector('[data-testid="target-banner-nobaseline"]', { timeout: 300000 });
    await page.waitForFunction(() => /targeted run without a baseline identical to the Python engine|targeted run without a baseline differs/.test(document.querySelector('[data-testid="parity"]')?.textContent || ""), null, { timeout: 60000 });
    assert.match(await page.textContent('[data-testid="parity"]'), /targeted run without a baseline identical to the Python engine/);
    const canon = await page.evaluate(async () => {
      const a = window.__webprint.api;
      const t = await a.call("exportRun", { runId: a.run.runId, format: "canonical" });
      const d = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(t.text));
      return [...new Uint8Array(d)].map((b) => b.toString(16).padStart(2, "0")).join("");
    });
    assert.equal(canon, man.target_report_cold.canonical_sha256, "byte-identical to Python's ir run --no-baseline --target-ip");
    const banner = await page.textContent('[data-testid="target-banner"]');
    assert.match(banner, /No baseline: nothing was compared with past behaviour\. Not available: outlier score \(OUTLIER\), seen before/);
    assert.match(banner, /Only a strong attack match \(an attack pattern or a threat indicator\) flags a session; a benign or weak pattern match does not, so 0 flagged is possible\. All 1 session is listed in Investigate\./);
    // Threat IPs: seen-before is "not compared", never "new"
    await page.click("#tab-ips");
    await page.waitForSelector('[data-testid="ips-tiles"]', { timeout: 60000 });
    assert.match(await page.textContent('[data-testid="ips-tiles"]'), /New vs baseline\u2013not compared \(run without a baseline\)/);
    await page.waitForSelector('[data-testid="ips-not-compared"]', { timeout: 60000 });
    assert.equal(await page.locator('[data-testid="ips-not-compared"]').first().textContent(), "not compared");
    assert.equal(await page.locator("main .wp-tag.new").count(), 0, "no address is called new");
    assert.equal(await page.locator('main .wp-seg button:has-text("New")').count(), 0, "no New filter");
    await page.click("#tab-overview");
    await page.waitForSelector('[data-testid="hist-no-baseline"]', { timeout: 60000 });
    assert.match(await page.textContent('[data-testid="tiles"]'), /outlier n\/a/);
    assert.deepEqual(errors, []);
    await ctx.close();
  } finally { await browser.close(); await srv.close(); }
});

test("search and targeting views have no overflow or overlap at 1280-1920 and 125% zoom, light and dark", { skip, timeout: 900000 }, async () => {
  const srv = await serve({ extraRoots: { "/demo-data/": DEMO_DATA } });
  const browser = await launch();
  const sizes = [["1280", 1280, 720, 1], ["1920", 1920, 1080, 1], ["1280z125", 1024, 576, 1.25]];
  try {
    for (const theme of ["light", "dark"]) {
      for (const [key, width, height, dsf] of sizes) {
        const { ctx, page, errors } = await openUi(browser, srv, { theme, width, height, dsf });
        await search(page, "203.0.113.150");
        await page.waitForSelector('[data-testid="inv-full-chain"]', { timeout: 60000 });
        await page.locator('.wp-vt[aria-label="Sessions of the search"] .wp-vt-row').first().click();
        await page.waitForTimeout(600);
        // the session's two-axis classification: the statement never attributes AI from web logs
        // (unconfirmed, or suspected at low from the reaction signals alone: behaviour only)
        const st = await page.textContent('[data-testid="session-statement"]');
        assert.match(st, /(AI involvement unconfirmed|; behaviour only, observed, not proof\))\.$/);
        assert.doesNotMatch(st, /recorded|confirmed/);
        assert.match(await page.textContent('[data-testid="session-execution"]'), /Adaptive automation|AI assistance suspected \(low, behaviour only\)$/);
        assertClean(await page.evaluate(measure), `investigate ${theme} ${key}`);
        await page.screenshot({ path: path.join(OUT, `search-investigate-${theme}-${key}.png`) });
        await search(page, "999.1.1.1");
        await page.waitForSelector('[data-testid="ip-search-error"]');
        assertClean(await page.evaluate(measure), `search error ${theme} ${key}`);
        await page.keyboard.press("Escape");
        await page.click("#tab-data");
        await page.locator('[data-testid="target-ips"]').fill("203.0.113.150");
        await page.locator('[data-testid="target-card"]').scrollIntoViewIfNeeded();
        assertClean(await page.evaluate(measure), `data ${theme} ${key}`);
        await page.screenshot({ path: path.join(OUT, `search-data-${theme}-${key}.png`) });
        assert.deepEqual(errors, []);
        await ctx.close();
      }
    }
  } finally { await browser.close(); await srv.close(); }
});
