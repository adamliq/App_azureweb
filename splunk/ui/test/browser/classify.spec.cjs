// The two-axis classification in Chromium (DESIGN.md 13.14 I) on the demo page: Overview,
// Anomalies, Threat IPs, Campaigns, Investigate and Assets show attack confidence and execution
// side by side; in light and dark there is no page error, overflow, spill, overlap, unnamed control
// or untitled ellipsis at 1280, 1440, 1920 and 1280 at 125% zoom; forced colours keep the tier and
// basis marks visible; the Overview matrix filters Anomalies to exactly its cell; the page shows
// the report's numbers (classification parity). Screenshots go to test/browser/out/classify-*.png.
"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const path = require("node:path");
const fs = require("node:fs");
const zlib = require("node:zlib");
const { pw, launch, serve } = require("./_pw.cjs");

const UI = path.join(__dirname, "..", "..");
const DEMO_DATA = path.join(UI, "..", "..", "docs", "demo", "data");
const OUT = path.join(__dirname, "out");
const skip = (!pw && "playwright unavailable") || (!fs.existsSync(DEMO_DATA) && "no demo data");
const demoReport = () => JSON.parse(zlib.gunzipSync(fs.readFileSync(path.join(DEMO_DATA, "report.py.json.gz"))).toString("utf8"));
const SCOPES = ".wp-header, [data-testid=cls-tiles], [data-testid=cls-matrix], [data-testid=cls-unknown], [data-testid=inv-summary], [data-testid=asset-cls], .wp-cls-boxes, [data-testid=coverage-fields]";
const SIZES = [["1280", 1280, 800], ["1440", 1440, 900], ["1920", 1920, 1080], ["1280z125", 1024, 640]];

async function openUi(browser, srv, { theme = "light", width = 1440, height = 900, forcedColors = null } = {}) {
  const ctx = await browser.newContext({ viewport: { width, height }, ...(forcedColors ? { forcedColors } : {}) });
  await ctx.addInitScript((t) => { try { localStorage.setItem("webprint:theme", t); if (window.name !== "wp-cls") { sessionStorage.clear(); window.name = "wp-cls"; } } catch { /* blocked */ } }, theme);
  const page = await ctx.newPage();
  const errors = [];
  page.on("pageerror", (e) => errors.push(`pageerror: ${e}`));
  page.on("console", (m) => { if (m.type() === "error") errors.push(`console: ${m.text()}`); });
  page.on("dialog", (d) => { errors.push(`dialog: ${d.message()}`); d.dismiss().catch(() => {}); });
  await page.goto(`${srv.url}/test/browser/dist/index.html`);
  await page.waitForFunction(() => window.__webprintReady || window.__webprintError, null, { timeout: 180000 });
  assert.equal(await page.evaluate(() => window.__webprintError || null), null);
  await page.waitForSelector('[data-testid="parity"]', { timeout: 300000 });
  return { ctx, page, errors };
}

async function search(page, q) {
  await page.evaluate(() => document.activeElement?.blur?.());
  await page.keyboard.press("/");
  const box = page.locator('[data-testid="ip-search"]');
  await box.fill(q);
  await box.press("Enter");
}

/** Layout problems (the checks of ips.spec.cjs): overflow, spill, overlaps, unnamed controls, untitled ellipses. */
function measure(scopes) {
  const root = document.querySelector(".wp-root");
  const vw = window.innerWidth;
  const visible = (el) => { const cs = getComputedStyle(el); if (cs.display === "none" || cs.visibility === "hidden" || +cs.opacity === 0) return false; const r = el.getBoundingClientRect(); return r.width > 0 && r.height > 0; };
  const name = (el) => { const s = el.tagName.toLowerCase(); return el.id ? `${s}#${el.id}` : `${s}.${[...el.classList].slice(0, 2).join(".")}`; };
  const clipped = (el, edge) => { for (let a = el.parentElement; a && a !== document.documentElement; a = a.parentElement) { const cs = getComputedStyle(a); if (cs.overflowX !== "visible" && a.getBoundingClientRect().right <= edge + 1) return true; } return false; };
  const out = { scroll: document.documentElement.scrollWidth - vw, beyond: [], spill: [], unnamed: [], untitled: [], overlaps: [] };
  for (const el of [...root.querySelectorAll("*")].filter(visible)) {
    const r = el.getBoundingClientRect();
    if (r.right > vw + 1 && !clipped(el, vw)) out.beyond.push(`${name(el)} right ${Math.round(r.right)}`);
    if (el.scrollWidth > el.clientWidth + 1 && el.textContent.trim() && getComputedStyle(el).textOverflow === "ellipsis" && !el.closest("[title]")) out.untitled.push(`${name(el)}: ${el.textContent.trim().slice(0, 40)}`);
  }
  for (const card of root.querySelectorAll("section.wp-card")) {
    const cr = card.getBoundingClientRect();
    for (const el of card.querySelectorAll("*")) {
      if (!visible(el)) continue;
      const r = el.getBoundingClientRect();
      if (r.right <= cr.right + 1 && r.left >= cr.left - 1) continue;
      let clip = false;
      for (let a = el.parentElement; a && a !== card; a = a.parentElement) if (getComputedStyle(a).overflowX !== "visible") { clip = true; break; }
      if (!clip) out.spill.push(`${name(el)} by ${Math.round(r.right - cr.right)}`);
    }
  }
  for (const el of root.querySelectorAll("button, input, select, a[href], [role=tab]")) {
    if (!visible(el) || el.type === "hidden") continue;
    const nm = (el.getAttribute("aria-label") || el.getAttribute("title") || "").trim() || (["BUTTON", "A"].includes(el.tagName) || el.getAttribute("role") ? el.textContent.trim() : "")
      || (el.labels && [...el.labels].map((l) => l.textContent.trim()).join(" ").trim());
    if (!nm) out.unnamed.push(name(el));
  }
  const boxes = [];
  for (const scope of root.querySelectorAll(scopes)) {
    const w = document.createTreeWalker(scope, NodeFilter.SHOW_TEXT);
    for (let n = w.nextNode(); n; n = w.nextNode()) {
      if (!n.nodeValue.trim() || !n.parentElement || !visible(n.parentElement)) continue;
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

/** Open each view and wait for its classification element */
const VIEWS = [
  ["overview", async (page) => { await page.click("#tab-overview"); await page.waitForSelector('[data-testid="cls-tiles"]'); }],
  ["anomalies", async (page) => { await page.click("#tab-anomalies"); await page.waitForSelector('.wp-vt [role="columnheader"][title="Attack"]'); await page.waitForSelector("abbr.wp-basis"); }],
  ["ips", async (page) => { await page.click("#tab-ips"); await page.waitForSelector(':text("Execution")'); }],
  ["campaigns", async (page) => { await page.click("#tab-campaigns"); await page.waitForSelector(':text("Execution")'); }],
  ["investigate", async (page) => { await search(page, "203.0.113.150"); await page.waitForSelector('[data-testid="inv-cls"]'); }],
  ["assets", async (page) => { await page.click("#tab-assets"); await page.waitForSelector('[data-testid="asset-cls"]'); }],
];

test("classification: both axes on every view, light and dark, 1280-1920 and 125%, no overlap", { skip, timeout: 1800000 }, async () => {
  fs.mkdirSync(OUT, { recursive: true });
  const srv = await serve({ extraRoots: { "/demo-data/": DEMO_DATA } });
  const browser = await launch();
  try {
    for (const theme of ["light", "dark"]) {
      const { ctx, page, errors } = await openUi(browser, srv, { theme });
      for (const [key, w, h] of SIZES) {
        await page.setViewportSize({ width: w, height: h });
        for (const [view, open] of VIEWS) {
          await open(page);
          await page.waitForTimeout(300);
          await page.evaluate(() => window.scrollTo(0, 0));
          const where = `${theme} ${key} ${view}`;
          assertClean(await page.evaluate(measure, SCOPES), where);
          if (key === "1440") await page.screenshot({ path: path.join(OUT, `classify-${theme}-${view}.png`), fullPage: true });
        }
      }
      assert.deepEqual(errors, [], theme);
      await ctx.close();
    }
  } finally { await browser.close(); await srv.close(); }
});

test("classification: parity with the report, the matrix filters Anomalies, forced colours", { skip, timeout: 900000 }, async () => {
  const r = demoReport();
  const cl = r.classify;
  const srv = await serve({ extraRoots: { "/demo-data/": DEMO_DATA } });
  const browser = await launch();
  try {
    const { ctx, page, errors } = await openUi(browser, srv, { theme: "light", width: 1440, height: 900 });
    await page.click("#tab-overview");
    await page.waitForSelector('[data-testid="cls-matrix"]');
    // the page's matrix is the report's (the in-browser run of the demo against the Python report)
    const cells = await page.$$eval('[data-testid="cls-matrix"] tbody tr', (trs) => trs.map((tr) => [...tr.querySelectorAll("td")].map((td) => Number(td.textContent.replace(/,/g, "")))));
    assert.deepEqual(cells, cl.counts.matrix.cells);
    assert.match(await page.textContent('[data-testid="cls-unknown-ge-medium"]'), new RegExp(`${cl.unknown.attack_ge_medium.pct}%`));
    assert.match(await page.textContent('[data-testid="cls-ai-tile"]'), /AI tooling recorded \(host telemetry\)0/);
    assert.match(await page.textContent('[data-testid="cls-tc"]'), new RegExp(`${cl.telemetry.tc_bands.ge_0_7.toLocaleString("en-US")} 0.7 or more`));
    // a matrix cell opens Anomalies (all sessions) filtered to exactly that cell
    let ri = -1, ci = -1;
    cl.counts.matrix.cells.forEach((row, i) => row.forEach((n, j) => { if (ri < 0 && n > 0 && cl.counts.matrix.rows[i] !== "none") { ri = i; ci = j; } }));
    await page.click(`[data-testid="cls-matrix"] tbody tr:nth-child(${ri + 1}) td:nth-of-type(${ci + 1}) button`);
    await page.waitForFunction(() => location.hash === "#anomalies");
    await page.waitForFunction((n) => new RegExp(`^Sessions \\(${n}\\)`).test(document.querySelector("main h2, main .wp-card h2, main section h2")?.textContent || ""), cl.counts.matrix.cells[ri][ci].toLocaleString("en-US"), { timeout: 20000 });
    assert.equal(await page.inputValue('[data-testid="anom-tier"]'), cl.counts.matrix.rows[ri]);
    assert.equal(await page.inputValue('[data-testid="anom-exec"]'), cl.counts.matrix.cols[ci]);
    // Investigate: the statement of the riskiest session: AI assistance suspected at low from the
    // reaction signals alone (behaviour only), never recorded or confirmed from web logs
    await search(page, "203.0.113.150");
    await page.waitForSelector('[data-testid="inv-statement"]');
    const st = await page.textContent('[data-testid="inv-statement"]');
    assert.match(st, /AI assistance suspected \(low: failure-conditioned reaction pattern: .*; behaviour only, observed, not proof\)/);
    assert.doesNotMatch(st, /recorded|confirmed/);
    // Settings: the thresholds and their basis
    await page.click("#tab-settings");
    await page.waitForSelector('[data-testid="cls-config"]');
    assert.match(await page.textContent('[data-testid="cls-config"]'), /exec_min_req/);
    // forced colours: the tier and basis marks stay visible in system colours
    await page.emulateMedia({ forcedColors: "active" });
    await page.click("#tab-anomalies");
    await page.waitForSelector("abbr.wp-basis");
    const fc = await page.$eval("abbr.wp-basis", (x) => { const cs = getComputedStyle(x); return { v: cs.visibility, fca: cs.forcedColorAdjust, b: cs.borderTopStyle }; });
    assert.equal(fc.v, "visible");
    assert.equal(fc.b, "solid");
    await page.click("#tab-overview");
    await page.waitForSelector('[data-testid="cls-tc"]');
    await page.screenshot({ path: path.join(OUT, "classify-forced.png"), fullPage: true });
    await page.emulateMedia({ forcedColors: "none" });
    assert.deepEqual(errors, []);
    await ctx.close();
  } finally { await browser.close(); await srv.close(); }
});
