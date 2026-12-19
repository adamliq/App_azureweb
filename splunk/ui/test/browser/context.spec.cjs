// Splunk context in the UI (design ctx 11, 13.4) on the demo page in Chromium:
// 1. a report opened from a file with report.context attached (feed mode): the Threat IPs
//    "ES context (not scored)" column, the TI tag in the Verdict cell, the ES filter, the tile,
//    the gap list, the status chip and the notes; Investigate's Splunk context panel with
//    Splunk strings as text only (an XSS notable title and TI description stay inert); links
//    stay disabled for an imported report; the session panel's compact line; stale cells after
//    24 h; forced colours keep the TI tag and glyphs visible; no request leaves the origin.
// 2. inside Splunk Web ($C set, the feature off so no probe runs): context applied to the
//    engine's own run after it was shown arrives in place (ctxChanged), and the Incident Review
//    link is built in code: same origin, validated event id, rel noopener noreferrer.
"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const path = require("node:path");
const fs = require("node:fs");
const zlib = require("node:zlib");
const { pathToFileURL } = require("node:url");
const { pw, launch, serve } = require("./_pw.cjs");

const UI = path.join(__dirname, "..", "..");
const ROOT = path.join(UI, "..", "..");
const DEMO_DATA = path.join(ROOT, "docs", "demo", "data");
const OUT = path.join(__dirname, "out");
const skip = (!pw && "playwright unavailable") || (!fs.existsSync(DEMO_DATA) && "no demo data")
  || (!fs.existsSync(path.join(__dirname, "dist", "index.html")) && "run node build.mjs --harness first");
const XSS = "<img src=x onerror=\"window.__xss=1\">";
const XSS_D = "<img src=x onerror=window.__xss=1>";

const engineCtx = () => import(pathToFileURL(path.join(UI, "src", "engine", "context.js")).href);
const vec = () => JSON.parse(fs.readFileSync(path.join(ROOT, "tests", "fixtures", "context", "vectors.json"), "utf8"));

/** A ctx_input for `report` from the notables/risk/TI vector case, with an XSS notable title and TI description. */
async function inputFor(report, cfg, { mode = "feed", fetchedAt = Math.floor(Date.now() / 1000) - 60 } = {}) {
  const C = await engineCtx();
  const base = vec().cases.find((c) => c.name === "notables_risk_macro").input.ctx_input;
  const inp = JSON.parse(JSON.stringify(base));
  inp.settings = { ...inp.settings, ti_mode: mode };
  inp.ti.mode = mode;
  inp.fetched_at = fetchedAt;
  const row = { ...inp.notables.rows[0], wp_ip: "203.0.113.88", title: XSS, event_id: "XSS-1", wp_rule: XSS };
  inp.notables.rows.push(row);
  for (const e of inp.ti.exact) if (e.wp_ip === "203.0.113.150") e.wp_r = e.wp_r.map((s) => s.replace('"d":"', `"d":"${XSS_D} `));
  inp.scope_ips = C.scope(report, cfg, { ...C.DEFAULTS, ...inp.settings }).ips;
  return inp;
}

async function reportWithContext(opts) {
  const C = await engineCtx();
  const rep = JSON.parse(zlib.gunzipSync(fs.readFileSync(path.join(DEMO_DATA, "report.py.json.gz"))).toString("utf8"));
  const cfg = vec().cases.find((c) => c.name === "notables_risk_macro").input.cfg;
  C.attach(rep, await inputFor(rep, cfg, opts), cfg);
  assert.ok(rep.context, "the context attached");
  return rep;
}

async function openUi(browser, srv, { splunk = false } = {}) {
  const ctx = await browser.newContext({ viewport: { width: 1400, height: 1000 } });
  await ctx.addInitScript((sp) => {
    try { localStorage.setItem("webprint:theme", "light"); sessionStorage.clear(); } catch { /* blocked */ }
    if (sp) window.$C = { LOCALE: "en-US", USERNAME: "analyst", APP: "webprint" };
  }, splunk);
  const page = await ctx.newPage();
  const errors = [], offOrigin = [];
  page.on("pageerror", (e) => errors.push(`pageerror: ${e}`));
  page.on("console", (m) => { if (m.type() === "error") errors.push(`console: ${m.text()}`); });
  page.on("request", (r) => { const u = r.url(); if (!u.startsWith(srv.url) && !u.startsWith("data:") && !u.startsWith("blob:")) offOrigin.push(u); });
  await page.goto(`${srv.url}/test/browser/dist/index.html`);
  await page.waitForFunction(() => window.__webprintReady || window.__webprintError, null, { timeout: 180000 });
  assert.equal(await page.evaluate(() => window.__webprintError || null), null);
  await page.waitForSelector('[data-testid="parity"]', { timeout: 300000 });
  return { ctx, page, errors, offOrigin };
}

/** In the page: is any column of a table cut by its scroll box, or any cell clipping its text? */
function clipCheck(t) {
  const wr = t.parentElement, b = wr.getBoundingClientRect();
  const cells = [...t.querySelectorAll("th, td")];
  return { sw: wr.scrollWidth, cw: wr.clientWidth, heads: [...t.querySelectorAll("thead th")].map((h) => h.textContent.trim()),
    out: cells.filter((e) => e.getBoundingClientRect().right > b.left + wr.clientLeft + wr.clientWidth + 1).map((e) => e.textContent.trim().slice(0, 30)),
    clipped: cells.filter((e) => e.scrollWidth > e.clientWidth + 1).map((e) => e.textContent.trim().slice(0, 30)) };
}

const VT = '.wp-vt[aria-label="Top IPs"]';
const rowCount = (page) => page.evaluate((s) => Number(document.querySelector(s)?.getAttribute("aria-rowcount")) - 1, VT);
const settle = (page) => page.waitForFunction((s) => {
  const rows = [...document.querySelectorAll(`${s} .wp-vt-row`)];
  return document.querySelector(s) && rows.length && rows.every((r) => !r.textContent.startsWith("\u2026"));
}, VT, { timeout: 60000 });

test("Splunk context: column, TI tag, filter, tile, gap list, panel, stale, forced colours", { skip, timeout: 900000 }, async () => {
  fs.mkdirSync(OUT, { recursive: true });
  const rep = await reportWithContext();
  const srv = await serve({ extraRoots: { "/demo-data/": DEMO_DATA } });
  const browser = await launch();
  try {
    const { ctx, page, errors, offOrigin } = await openUi(browser, srv);
    await page.click("#tab-data");
    await page.setInputFiles('[data-testid="file-input"]', { name: "ctx_report.json", mimeType: "application/json", buffer: Buffer.from(JSON.stringify(rep)) });
    await page.waitForSelector(".wp-toast:has-text('Opened ctx_report.json')", { timeout: 120000 });
    await page.click("#tab-ips");
    await page.waitForSelector('[data-testid="ctx-tile"]', { timeout: 60000 });
    await settle(page);
    // the column header and its cells; the TI tag sits in the Verdict cell (feed mode, fed)
    const head = await page.$$eval(`${VT} [role=columnheader]`, (hs) => hs.map((h) => h.textContent.trim()));
    assert.ok(head.some((h) => /^ES context/.test(h)), JSON.stringify(head));
    assert.ok(!head.some((h) => /^Bytes out/.test(h)), "Bytes out gives way to the ES column");
    const first = page.locator(`${VT} .wp-vt-row[aria-rowindex="2"]`);
    assert.match(await first.textContent(), /203\.0\.113\.150/);
    const cell = first.locator('[data-testid="ctx-cell"]');
    assert.match(await cell.textContent(), /open/);
    assert.match(await cell.evaluate((x) => x.closest("[title]")?.getAttribute("title") || ""), /^ES context, never used for the verdict\./);
    assert.match(await first.locator('[data-testid="ctx-ti-tag"]').getAttribute("title"), /^Fed WEB-031 \(scored\); weight \d+/);
    // the tile, the chip and the notes
    const tile = await page.textContent('[data-testid="ctx-tile"]');
    assert.match(tile, /notable/i);
    await page.waitForSelector('[data-testid="ctx-chip"]');
    assert.match(await page.textContent('[data-testid="ctx-chip"]'), /Splunk context/);
    assert.match(await page.textContent('[data-testid="ctx-asof"]'), /as of just now/);
    // the ES filter: open notables only, then back
    const all = await rowCount(page);
    await page.selectOption('[data-testid="ctx-filter"]', "notables");
    await page.waitForFunction(([s, n]) => Number(document.querySelector(s)?.getAttribute("aria-rowcount")) - 1 < n, [VT, all], { timeout: 60000 });
    await settle(page);
    const ips = await page.$$eval(`${VT} .wp-vt-row`, (rs) => rs.map((r) => r.querySelectorAll("[role=cell]")[1]?.textContent.trim()));
    assert.deepEqual(ips.sort(), ["203.0.113.150", "203.0.113.88"]);
    await page.selectOption('[data-testid="ctx-filter"]', "any");
    await page.waitForFunction(([s, n]) => Number(document.querySelector(s)?.getAttribute("aria-rowcount")) - 1 === n, [VT, all], { timeout: 60000 });
    // the gap list: likely malicious with no notable, TI-only hidden by default
    const gap = await page.textContent('[data-testid="ctx-gap"]');
    assert.ok(gap.length > 0);
    assert.doesNotMatch(gap, /203\.0\.113\.150/);
    // forced colours: the TI tag keeps a border and the glyphs stay visible
    await page.emulateMedia({ forcedColors: "active" });
    const fc = await page.$eval(`${VT} [data-testid="ctx-ti-tag"]`, (t) => { const cs = getComputedStyle(t); return { bw: cs.borderTopWidth, bs: cs.borderTopStyle, vis: cs.visibility }; });
    assert.ok(fc.bs !== "none" && parseFloat(fc.bw) >= 1 && fc.vis === "visible", JSON.stringify(fc));
    await page.screenshot({ path: path.join(OUT, "context-ips-forced.png") });
    await page.emulateMedia({ forcedColors: "none" });
    await page.screenshot({ path: path.join(OUT, "context-ips.png") });
    // Investigate: the panel, Splunk strings as text, no Incident Review anchor for an imported report
    await first.focus();
    await page.keyboard.press("Enter");
    await page.waitForFunction(() => location.hash === "#investigate");
    await page.waitForSelector('[data-testid="ctx-panel"]', { timeout: 60000 });
    assert.match(await page.textContent('[data-testid="ctx-scored"]'), /Used in scoring/);
    assert.match(await page.textContent('[data-testid="ctx-notables"]'), /ES notables: [1-9]/);
    assert.equal(await page.locator('[data-testid="ctx-ir-link"]').count(), 0, "imported reports: links disabled");
    const desc = await page.$$eval('[data-testid="ctx-ti-desc"]', (xs) => xs.map((x) => [x.textContent, x.querySelector("img, a") !== null]));
    assert.ok(desc.filter(([t, el]) => t.includes(XSS_D) && !el).length >= 2 && desc.every(([, el]) => !el), JSON.stringify(desc));
    assert.ok(desc.every(([t]) => !t.includes("\u202e")), "bidi controls never reach the page");
    await page.screenshot({ path: path.join(OUT, "context-panel.png"), fullPage: true });
    // the notables table fits the panel at the Investigate widths (split view from 1201 px, one
    // column below): no column is cut at the edge (screenshot 24 showed "Inciden…"), no cell
    // clips its own text, and the compact links keep their full accessible names
    for (const w of [1201, 1280, 1400, 1920, 1100]) {
      await page.setViewportSize({ width: w, height: 1000 });
      await page.waitForTimeout(300);
      const fit = await page.$eval('[data-testid="ctx-notables-table"]', clipCheck);
      assert.ok(fit.sw <= fit.cw + 1, `${w}px: the notables table scrolls sideways (${fit.sw} > ${fit.cw})`);
      assert.deepEqual(fit.out, [], `${w}px: columns past the panel's edge`);
      assert.deepEqual(fit.clipped, [], `${w}px: cells that clip their text`);
      assert.equal(fit.heads.length, 10, JSON.stringify(fit.heads));
    }
    await page.setViewportSize({ width: 1400, height: 1000 });
    // the link's name says Incident Review: the enabled <a> by aria-label, the disabled span in its
    // own (screen reader) text with the reason, never only in a title (review F2)
    const irNames = await page.$$eval('[data-testid="ctx-notables-table"] .wp-ctx-links', (xs) => xs.map((x) => { const e = x.firstElementChild; return { tag: e?.tagName, name: e?.tagName === "A" ? e.getAttribute("aria-label") || "" : e?.textContent || "" }; }));
    assert.ok(irNames.length > 0 && irNames.every((x) => /Incident Review/.test(x.name)), JSON.stringify(irNames.slice(0, 3)));
    assert.ok(irNames.filter((x) => x.tag === "SPAN").every((x) => /^Review \(Incident Review: unavailable/.test(x.name)), JSON.stringify(irNames.slice(0, 3)));
    // label in name (WCAG 2.5.3): the visible "Copy id" is inside the accessible name (review F4)
    assert.ok(await page.$$eval('[data-testid="ctx-notables-table"] .wp-ctx-links button', (xs) => xs.length > 0 && xs.every((b) => b.getAttribute("aria-label").includes(b.textContent.trim()) && b.textContent.trim() === "Copy id")));
    // the XSS notable title on 203.0.113.88 is a text node too
    await page.evaluate(() => document.activeElement?.blur?.());
    await page.keyboard.press("/");
    await page.fill('[data-testid="ip-search"]', "203.0.113.88");
    await page.press('[data-testid="ip-search"]', "Enter");
    await page.waitForFunction((x) => (document.querySelector('[data-testid="ctx-notables-table"]')?.textContent || "").includes(x), XSS, { timeout: 60000 });
    assert.equal(await page.locator('[data-testid="ctx-notables-table"] img').count(), 0);
    assert.equal(await page.evaluate(() => window.__xss || null), null);
    assert.deepEqual(offOrigin, [], "no request leaves the origin");
    assert.deepEqual(errors, []);
    await ctx.close();

    // stale: fetched more than 24 h ago -> the status, owner and open cells are marked
    const old = await reportWithContext({ fetchedAt: Math.floor(Date.now() / 1000) - 3 * 86400 });
    const o = await openUi(browser, srv);
    await o.page.click("#tab-data");
    await o.page.setInputFiles('[data-testid="file-input"]', { name: "ctx_old.json", mimeType: "application/json", buffer: Buffer.from(JSON.stringify(old)) });
    await o.page.waitForSelector(".wp-toast:has-text('Opened ctx_old.json')", { timeout: 120000 });
    await o.page.click("#tab-ips");
    await o.page.waitForSelector('[data-testid="ctx-asof"]', { timeout: 60000 });
    assert.match(await o.page.textContent('[data-testid="ctx-asof"]'), /days ago/);
    await settle(o.page);
    await o.page.locator(`${VT} .wp-vt-row[aria-rowindex="2"]`).focus();
    await o.page.keyboard.press("Enter");
    await o.page.waitForSelector('[data-testid="ctx-notables-table"]', { timeout: 60000 });
    assert.ok(await o.page.locator('[data-testid="ctx-notables-table"] .wp-stale').count() > 0);
    assert.deepEqual(o.offOrigin, []);
    assert.deepEqual(o.errors, []);
    await o.ctx.close();
  } finally { await browser.close(); await srv.close(); }
});

test("Splunk context: Assets marks on the address columns (chart, Table, detail, legend, toggle, forced colours, light/dark)", { skip, timeout: 900000 }, async () => {
  fs.mkdirSync(OUT, { recursive: true });
  const rep = await reportWithContext();
  const srv = await serve({ extraRoots: { "/demo-data/": DEMO_DATA } });
  const browser = await launch();
  try {
    const { ctx, page, errors, offOrigin } = await openUi(browser, srv);
    // the demo report without context: no toggle, no legend entry, no marks
    await page.click("#tab-assets");
    await page.waitForSelector('[data-testid="asset-chart"]', { timeout: 60000 });
    assert.equal(await page.locator('[data-testid="asset-es-toggle"]').count(), 0, "no report.context: no ES toggle");
    assert.equal(await page.locator('[data-testid="asset-legend-es"]').count(), 0);
    await page.click("#tab-data");
    await page.setInputFiles('[data-testid="file-input"]', { name: "ctx_assets.json", mimeType: "application/json", buffer: Buffer.from(JSON.stringify(rep)) });
    await page.waitForSelector(".wp-toast:has-text('Opened ctx_assets.json')", { timeout: 120000 });
    await page.click("#tab-assets");
    await page.waitForSelector('[data-testid="asset-es-toggle"]', { timeout: 60000 });
    // the 30 % rule: few of the visible address columns are marked, so the marks default on
    assert.equal(await page.isChecked('[data-testid="asset-es-toggle"]'), true);
    assert.equal(await page.locator('[data-testid="asset-es-note"]').count(), 0);
    const leg = await page.textContent('[data-testid="asset-legend-es"]');
    assert.match(leg, /ES \u25cf open notable \u00b7 \u25cb notable\(s\) \u00b7 TI threat intel/);
    await page.click('[data-testid="asset-legend-more"]');
    assert.match(await page.textContent('[data-testid="asset-legend-help"]'), /display only[\s\S]*never 0/);
    // the chart's labels carry fixed glyphs only (the canvas: the option's formatter)
    await page.waitForTimeout(500);
    await page.screenshot({ path: path.join(OUT, "context-assets-chart.png") });
    // the Table view: the header mark, its accessible text, the cell text
    await page.click('[data-testid="asset-skip"]');
    await page.waitForSelector('[data-testid="asset-table"]');
    const th = page.locator('[data-testid="asset-table"] thead th[data-es]').first();
    assert.ok(await page.locator('[data-testid="asset-table"] thead th[data-es]').count() >= 1);
    const marked = await page.$$eval('[data-testid="asset-table"] thead th[data-es]', (ths) => ths.map((t) => ({ col: t.dataset.col, title: t.title, text: t.textContent, mark: t.querySelector('[data-testid="asset-es-mark"]')?.textContent || "" })));
    const h150 = marked.find((x) => x.title.startsWith("203.0.113.150"));
    assert.ok(h150, JSON.stringify(marked.slice(0, 3)));
    assert.equal(h150.mark, "\u25cfTI");
    assert.match(h150.text, /, open ES notable, ES risk \d+, threat intel \d+ \(scored\)/, "the screen reader text of the mark");
    assert.match(h150.title, /open ES notable/);
    assert.equal(await th.locator(".wp-amark").getAttribute("aria-hidden"), "true");
    const td = page.locator(`[data-testid="asset-table"] td[data-col="${h150.col}"][data-outcome]`).first();
    assert.match(await td.getAttribute("aria-label"), /^[^,]+, 203\.0\.113\.150: .*, open ES notable, ES risk \d+, threat intel \d+ \(scored\)$/);
    // an unmarked address column: no mark, no ES words, never "0"
    const plain = await page.$$eval('[data-testid="asset-table"] thead th[data-col]:not([data-es])', (ths) => ths.map((t) => [t.dataset.col, t.textContent]));
    assert.ok(plain.length > 0);
    const pl = await page.$eval(`[data-testid="asset-table"] td[data-col="${plain[0][0]}"]`, (t) => t.getAttribute("aria-label"));
    assert.doesNotMatch(pl, /ES|threat intel|notable/);
    assert.ok(plain.every(([, t]) => !/\u25cf|\u25cb|TI$/.test(t)));
    // the pinned detail: the compact line, display only
    await td.click();
    await page.waitForSelector('[data-testid="asset-es-line"]');
    // the Kv key says "Splunk context": the line does not repeat "ES context:" (review F3)
    assert.match(await page.textContent('[data-testid="asset-es-line"]'), /^\d+ notables? \(\d+ open\) \u00b7 ES risk \d+ \u00b7 TI \d+ \(scored\)$/);
    assert.doesNotMatch(await page.textContent('[data-testid="asset-detail"]'), /ES context:/);
    assert.match(await page.textContent('[data-testid="asset-detail"]'), /display only/);
    await page.screenshot({ path: path.join(OUT, "context-assets-table.png") });
    // dark theme keeps the accent mark legible; forced colours draw it in CanvasText
    const dark = await page.evaluate(() => { document.querySelector(".wp-root").setAttribute("data-theme", "dark"); return getComputedStyle(document.querySelector('[data-testid="asset-es-mark"]')).color; });
    assert.ok(dark && dark !== "rgba(0, 0, 0, 0)", dark);
    await page.evaluate(() => document.querySelector(".wp-root").setAttribute("data-theme", "light"));
    await page.emulateMedia({ forcedColors: "active" });
    const fc = await page.$eval('[data-testid="asset-es-mark"]', (x) => { const cs = getComputedStyle(x); return { v: cs.visibility, fca: cs.forcedColorAdjust, c: cs.color }; });
    assert.ok(fc.v === "visible" && fc.fca === "none", JSON.stringify(fc));
    await page.screenshot({ path: path.join(OUT, "context-assets-forced.png") });
    await page.emulateMedia({ forcedColors: "none" });
    // the toggle off: no marks, no legend entry, the hash keeps it
    await page.uncheck('[data-testid="asset-es-toggle"]');
    await page.waitForFunction(() => !document.querySelector('[data-testid="asset-table"] thead th[data-es]'));
    assert.equal(await page.locator('[data-testid="asset-legend-es"]').count(), 0);
    assert.equal(await page.evaluate(() => location.hash), "#assets?es=0");
    assert.doesNotMatch(await td.getAttribute("aria-label"), /ES notable/);
    // a tab switch and back keeps the choice in the hash (a reload or a shared link keeps it; review F3)
    await page.click("#tab-overview");
    assert.equal(await page.evaluate(() => location.hash), "#overview");
    await page.click("#tab-assets");
    assert.equal(await page.evaluate(() => location.hash), "#assets?es=0");
    await page.waitForSelector('[data-testid="asset-es-toggle"]');
    assert.equal(await page.isChecked('[data-testid="asset-es-toggle"]'), false);
    if (!(await page.locator('[data-testid="asset-table"]').count())) await page.click('[data-testid="asset-skip"]');
    await page.waitForSelector('[data-testid="asset-table"]');
    await page.locator(`[data-testid="asset-table"] td[data-col="${h150.col}"][data-outcome]`).first().click();
    await page.waitForSelector('[data-testid="asset-es-line"]');
    // the detail still says the context (the toggle hides the marks only)
    assert.equal(await page.locator('[data-testid="asset-es-line"]').count(), 1);
    await page.check('[data-testid="asset-es-toggle"]');
    assert.equal(await page.evaluate(() => location.hash), "#assets?es=1");
    assert.deepEqual(offOrigin, []);
    assert.deepEqual(errors, []);
    await ctx.close();
  } finally { await browser.close(); await srv.close(); }
});

test("Splunk context: late arrival on the engine run, Incident Review link inside Splunk Web", { skip, timeout: 900000 }, async () => {
  const srv = await serve({ extraRoots: { "/demo-data/": DEMO_DATA } });
  const browser = await launch();
  try {
    const { ctx, page, errors } = await openUi(browser, srv, { splunk: true });
    await page.click("#tab-ips");
    await page.waitForSelector('[data-testid="ips-tiles"]', { timeout: 60000 });
    await settle(page);
    assert.equal(await page.locator('[data-testid="ctx-tile"]').count(), 0, "no context before it arrives");
    // the engine's own run: its report and config, then a display-mode input (no feed) applied after it was shown
    const ex = await page.evaluate(() => window.__webprint.client.call("exportRun", { format: "json" }));
    const cfgs = await page.evaluate(() => window.__webprint.client.call("getConfig", {}));
    const report = JSON.parse(ex.text);
    const inp = await inputFor(report, cfgs.state || cfgs.config, { mode: "display" });
    const res = await page.evaluate((a) => window.__webprint.client.call("ctxApply", { input: a }), inp);
    assert.equal(res.applied, true);
    await page.waitForSelector(".wp-toast:has-text('Splunk context loaded')", { timeout: 60000 });
    await page.waitForSelector('[data-testid="ctx-tile"]', { timeout: 60000 });
    // the rows already shown fill in place (no reload, no scroll reset)
    await page.waitForFunction((s) => /open/.test(document.querySelector(`${s} .wp-vt-row[aria-rowindex="2"] [data-testid="ctx-cell"]`)?.textContent || ""), VT, { timeout: 60000 });
    assert.equal(await page.locator(`${VT} [data-testid="ctx-ti-tag"]`).count(), 0, "display mode: no TI tag in the verdict");
    // Investigate: the Incident Review link is same-origin, validated and noopener
    await page.locator(`${VT} .wp-vt-row[aria-rowindex="2"]`).focus();
    await page.keyboard.press("Enter");
    await page.waitForSelector('[data-testid="ctx-ir-link"]', { timeout: 60000 });
    const links = await page.$$eval('[data-testid="ctx-ir-link"]', (as) => as.map((a) => ({ href: a.href, rel: a.rel, target: a.target })));
    const origin = new URL(srv.url).origin;
    for (const l of links) {
      const u = new URL(l.href);
      assert.equal(u.origin, origin);
      assert.equal(u.pathname, "/en-US/app/SplunkEnterpriseSecuritySuite/incident_review");
      assert.match(u.searchParams.get("search"), /^event_id=[A-Za-z0-9._:@-]+$/);
      assert.equal(l.rel, "noopener noreferrer");
      assert.equal(l.target, "_blank");
    }
    assert.ok(links.length >= 1);
    assert.equal(await page.locator('[data-testid="ctx-ti-display"]').count(), 1, "display-mode TI under Context only");
    assert.deepEqual(errors, []);
    await ctx.close();
  } finally { await browser.close(); await srv.close(); }
});
