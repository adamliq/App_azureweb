// The Assets tab in Chromium (DESIGN.md 27, design contract 10) on the demo page: it renders in
// light and dark with no page error, no overflow, spill or overlap at 1280, 1440, 1920 and 1280
// at 125% zoom, the strip rows line up with the chart rows, the cell colours keep 3:1 against
// the surface; the tab and the chart are keyboard-reachable (arrow keys, Enter pins, the live
// region speaks); the Table view holds exactly the chart's cells and the exact "other"; a cell
// opens Investigate filtered to its hosts and the Threat IPs row, "other" opens Threat IPs with
// the resource filter; resource names, rule labels and campaign samples with markup render as
// text; forced colours open the Table view; a targeted run hides bands. Screenshots (and a
// colour-vision-deficiency step) go to test/browser/out/assets-*.png.
"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const path = require("node:path");
const fs = require("node:fs");
const zlib = require("node:zlib");
const { pathToFileURL } = require("node:url");
const { execFileSync } = require("node:child_process");
const { pw, launch, serve } = require("./_pw.cjs");

const UI = path.join(__dirname, "..", "..");
const DEMO_DATA = path.join(UI, "..", "..", "docs", "demo", "data");
const OUT = path.join(__dirname, "out");
const skip = (!pw && "playwright unavailable") || (!fs.existsSync(DEMO_DATA) && "no demo data");
const manifest = () => JSON.parse(fs.readFileSync(path.join(DEMO_DATA, "manifest.json"), "utf8"));
const demoReport = () => JSON.parse(zlib.gunzipSync(fs.readFileSync(path.join(DEMO_DATA, "report.py.json.gz"))).toString("utf8"));
const model = () => import(pathToFileURL(path.join(UI, "src", "ui", "model", "assets.js")).href);
const XSS = "<img src=x onerror=\"window.__xss=1\">\"'{a|x}";

async function openUi(browser, srv, { theme = "light", width = 1440, height = 1000, dsf = 1, forcedColors = null } = {}) {
  const ctx = await browser.newContext({ viewport: { width, height }, deviceScaleFactor: dsf, ...(forcedColors ? { forcedColors } : {}) });
  // clear the session once per tab (window.name survives a reload, so a reload keeps the search)
  await ctx.addInitScript((t) => { try { localStorage.setItem("webprint:theme", t); if (window.name !== "wp-assets") { sessionStorage.clear(); window.name = "wp-assets"; } } catch { /* blocked */ } }, theme);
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

async function openAssets(page, view = "chart") {
  await page.click("#tab-assets");
  await page.waitForSelector(view === "chart" ? '[data-testid="asset-chart"]' : '[data-testid="asset-table"]', { timeout: 60000 });
  await page.waitForTimeout(500);
}

/** Layout problems (the checks of ips.spec.cjs): overflow, spill, overlaps, unnamed controls, untitled ellipses. */
function measure() {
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
  for (const scope of root.querySelectorAll(".wp-header, .wp-banners, .wp-assets .controls, [data-testid=asset-legend], [data-testid=asset-strip], [data-testid=asset-notes], [data-testid=asset-detail], [data-testid=asset-caption]")) {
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


/** The legend's chips and its disclosure button: their rows (one line when every top is equal). */
function legendLine() {
  const lg = document.querySelector('[data-testid="asset-legend"]');
  const kids = [...lg.children].map((c) => c.getBoundingClientRect());
  const tops = kids.map((r) => Math.round(r.top + r.height / 2));
  return { n: kids.length, h: lg.getBoundingClientRect().height, spread: Math.max(...tops) - Math.min(...tops), right: Math.max(...kids.map((r) => r.right)), box: lg.getBoundingClientRect().right };
}

/** The chart's column window against its box: fit, fill and no overlap of heatmap, other and sparklines. */
function chartLayout() {
  const b = document.querySelector('[data-testid="asset-chart-box"]');
  const d = Object.fromEntries(["fit", "shown", "colw", "x0", "gw", "xo", "xs", "other", "spark", "width"].map((k) => [k, Number(b.dataset[k])]));
  d.box = b.getBoundingClientRect().width;
  d.cap = document.querySelector('[data-testid="asset-caption"]').textContent;
  const head = b.querySelector(".sparkhead");
  d.sparkHeadLeft = head ? head.getBoundingClientRect().left - b.getBoundingClientRect().left : null;
  return d;
}

function assertChartLayout(d, where) {
  assert.ok(d.width <= d.box + 1 && d.box - d.width <= 4, `${where}: the layout width ${d.width} is not the box width ${d.box}`);
  assert.ok(d.colw >= 20 - 1e-6 && d.colw <= 44 + 1e-6, `${where}: column width ${d.colw}`);
  assert.ok(Math.abs(d.gw - d.colw * d.fit) < 0.006 * d.fit + 0.01, `${where}: the window is not fit x column width ${JSON.stringify(d)}`);
  assert.ok(d.x0 + d.gw + 6 <= d.xo, `${where}: the heatmap overlaps the other bar ${JSON.stringify(d)}`);
  if (d.other) assert.ok(d.xo + d.other + 6 <= d.xs, `${where}: the other bar overlaps the sparklines ${JSON.stringify(d)}`);
  if (d.spark) {
    assert.ok(d.xs + d.spark <= d.width + 1, `${where}: the sparklines leave the chart ${JSON.stringify(d)}`);
    assert.ok(d.sparkHeadLeft !== null && d.sparkHeadLeft >= d.xo + d.other, `${where}: the sparkline head overlaps the other bar ${JSON.stringify(d)}`);
  }
  // the window fills the width: either every column is shown or less than one column is left over
  const rightEnd = d.xs + (d.spark || 0);
  assert.ok(d.fit === d.shown || d.width - rightEnd < 20 + 12 + 6 + 1, `${where}: ${Math.round(d.width - rightEnd)}px unused ${JSON.stringify(d)}`);
  assert.match(d.cap, new RegExp(`^columns \\d+\u2013\\d+ of ${d.shown} shown`), where);
  const [, a, b] = d.cap.match(/^columns (\d+)\u2013(\d+)/);
  assert.equal(Number(b) - Number(a) + 1, Math.min(d.fit, d.shown), `${where}: caption ${d.cap} for fit ${d.fit}`);
}

/** The Table view's horizontal scroll: sticky Asset column, the last column reachable, no clipped cell text. */
function tableScroll(phase) {
  const w = document.querySelector('[data-testid="asset-table-scroll"]');
  const wr = w.getBoundingClientRect();
  const out = { sw: w.scrollWidth, cw: w.clientWidth, sl: w.scrollLeft, foot: !!document.querySelector('[data-testid="asset-table-foot"]'),
    fadeR: w.classList.contains("sr") && getComputedStyle(w).maskImage.includes("gradient"), fadeL: w.classList.contains("sl") && getComputedStyle(w).maskImage.includes("gradient") };
  const rowHeads = [...w.querySelectorAll('th[scope="row"]')].map((t) => t.getBoundingClientRect().left - wr.left);
  out.stickyOff = Math.max(...rowHeads.map((x) => Math.abs(x)));
  const stick = w.querySelector("thead th").getBoundingClientRect().width;
  const lastC = w.querySelector("thead tr").children.length - 1;
  const last = [...w.querySelectorAll("tr")].map((tr) => tr.children[lastC]).filter(Boolean);
  out.lastOut = phase === "end" ? last.filter((el) => { const r = el.getBoundingClientRect(); return r.left < wr.left + stick - 1 || r.right > wr.left + w.clientLeft + w.clientWidth + 1; }).map((el) => el.textContent.trim()) : [];
  // a cell whose own box cuts its text must carry the whole text in its title / accessible name
  out.cut = [...w.querySelectorAll("th, td")].filter((el) => el.scrollWidth > el.clientWidth + 1)
    .filter((el) => { const full = el.textContent.replace(/\s+/g, " ").trim(); const nm = `${el.getAttribute("title") || ""} ${el.getAttribute("aria-label") || ""}`; return !full.split(" ").every((wd) => nm.includes(wd)); })
    .map((el) => el.textContent.trim().slice(0, 40));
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

/** The strip's rows against the chart's rows (the header height is the chart's grid top; rows are 26 px). */
function alignment() {
  const wrap = document.querySelector(".wp-awrap").getBoundingClientRect();
  const strip = document.querySelector('[data-testid="asset-strip"] table');
  const head = strip.querySelector("thead tr").getBoundingClientRect();
  const chart = document.querySelector('[data-testid="asset-chart"]').getBoundingClientRect();
  const rows = [...strip.querySelectorAll("tbody tr")].map((r) => r.getBoundingClientRect());
  const labelH = head.height;
  return { chartTop: chart.top - wrap.top, stripTop: strip.getBoundingClientRect().top - wrap.top,
    off: rows.map((r, i) => Math.abs((r.top - head.top) - (labelH + 26 * i))), heights: rows.map((r) => r.height) };
}

/** Contrast of the cell tokens against --surface-1 (WCAG relative luminance). */
function contrast() {
  const cs = getComputedStyle(document.querySelector(".wp-root"));
  const rgb = (hex) => { const h = hex.trim().replace("#", ""); return [0, 2, 4].map((i) => parseInt(h.slice(i, i + 2), 16) / 255); };
  const lum = (c) => { const [r, g, b] = c.map((v) => (v <= 0.03928 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4)); return 0.2126 * r + 0.7152 * g + 0.0722 * b; };
  const ratio = (a, b) => { const x = lum(rgb(a)), y = lum(rgb(b)); return (Math.max(x, y) + 0.05) / (Math.min(x, y) + 0.05); };
  const s = cs.getPropertyValue("--surface-1");
  return Object.fromEntries(["--cell-seen", "--cell-denied", "--cell-through"].map((k) => [k, ratio(cs.getPropertyValue(k), s)]));
}

test("Assets renders in light and dark: no errors, overflow, spill or overlap at 1280-1920 and 125%; rows aligned; 3:1 cells", { skip, timeout: 1200000 }, async () => {
  execFileSync(process.execPath, [path.join(UI, "build.mjs"), "--harness"], { cwd: UI, stdio: "pipe" });
  fs.mkdirSync(OUT, { recursive: true });
  const srv = await serve({ extraRoots: { "/demo-data/": DEMO_DATA } });
  const browser = await launch();
  const sizes = [["1280", 1280, 800, 1], ["1440", 1440, 900, 1], ["1920", 1920, 1080, 1], ["1280z125", 1024, 640, 1.25]];
  const A = await model();
  const fits = { light: {}, dark: {} };
  try {
    for (const theme of ["light", "dark"]) {
      for (const [key, width, height, dsf] of sizes) {
        const { ctx, page, errors } = await openUi(browser, srv, { theme, width, height, dsf });
        await openAssets(page);
        const where = `assets ${theme} ${key}`;
        assertClean(await page.evaluate(measure), where);
        const al = await page.evaluate(alignment);
        assert.ok(Math.abs(al.chartTop - al.stripTop) <= 1, `${where}: chart and strip tops ${JSON.stringify(al)}`);
        assert.ok(al.off.every((d) => d <= 1.5) && al.heights.every((h) => Math.abs(h - 26) <= 0.5), `${where}: rows not aligned ${JSON.stringify(al)}`);
        const cr = await page.evaluate(contrast);
        for (const [k, v] of Object.entries(cr)) assert.ok(v >= 3, `${where}: ${k} contrast ${v.toFixed(2)}`);
        await page.screenshot({ path: path.join(OUT, `assets-${theme}-${key}.png`), fullPage: true });
        // the legend is one line at 1440 (and never wider than its box); the chart's column window
        // fills the width without overlapping the other bar or the sparklines
        const lg = await page.evaluate(legendLine);
        assert.ok(lg.right <= lg.box + 1, `${where}: legend wider than its box ${JSON.stringify(lg)}`);
        if (key === "1440" || key === "1920") assert.ok(lg.spread <= 2 && lg.h < 26, `${where}: the legend is not one line ${JSON.stringify(lg)}`);
        const cl = await page.evaluate(chartLayout);
        assertChartLayout(cl, where);
        fits[theme][key] = cl.fit;
        if (key === "1440") {
          // the disclosure: reached with Tab after the skip link, opened with the keyboard, the full explanations inside
          assert.equal(await page.isVisible('[data-testid="asset-legend-help"]'), false);
          await page.focus('[data-testid="asset-skip"]');
          await page.keyboard.press("Tab");
          assert.equal(await page.evaluate(() => document.activeElement?.dataset?.testid), "asset-legend-more");
          await page.keyboard.press("Enter");
          await page.waitForSelector('[data-testid="asset-legend-help"]', { state: "visible" });
          assert.equal(await page.getAttribute('[data-testid="asset-legend-more"]', "aria-expanded"), "true");
          const help = (await page.textContent('[data-testid="asset-legend-help"]')).replace(/\s+/g, " ");
          for (const [, t] of [...A.RED_REASONS, ...A.AMBER_REASONS]) assert.ok(help.includes(t), `${where}: the explanations miss "${t}"`);
          for (const t of ["Seen (no block)", "IOC reached (CISA)", "its status need not be 2xx", "weak, WAF-blocked or authorized", "never become cells", "5xx > 10%",
            "no WAF on a backend, no paths on WAF", "log scale in five steps", "the Table view lists every glyph", "WAF rows and cells partly from an older aggregate stop at Denied"]) assert.ok(help.includes(t), `${where}: the explanations miss "${t}"`);
          assertClean(await page.evaluate(measure), `${where} legend open`);
          await page.keyboard.press("Space");
          await page.waitForSelector('[data-testid="asset-legend-help"]', { state: "hidden" });
          // a resize recomputes the window: wider viewport, more columns, still clean
          await page.setViewportSize({ width: 1920, height: 1080 });
          await page.waitForFunction((f) => Number(document.querySelector('[data-testid="asset-chart-box"]')?.dataset.fit) > f, cl.fit, { timeout: 10000 });
          await page.waitForTimeout(300);
          assertChartLayout(await page.evaluate(chartLayout), `${where} resized to 1920`);
          await page.setViewportSize({ width, height });
          await page.waitForFunction((f) => Number(document.querySelector('[data-testid="asset-chart-box"]')?.dataset.fit) === f, cl.fit, { timeout: 10000 });
          await page.waitForTimeout(300);
        }
        // the Table view and a pinned detail have no layout problem either
        await page.click('.wp-assets .wp-seg[aria-label="View"] button:has-text("Table")');
        await page.waitForSelector('[data-testid="asset-table"]');
        // the Table scrolls sideways inside its card: the Asset column stays, a fade and the foot
        // say there is more, the last column is reachable and no cell cuts its text without a name
        await page.waitForTimeout(150);
        const t0 = await page.evaluate(tableScroll, "start");
        assert.ok(t0.sw > t0.cw && t0.foot && t0.fadeR && !t0.fadeL, `${where}: no scroll affordance ${JSON.stringify(t0)}`);
        assert.deepEqual(t0.cut, [], `${where}: clipped cell text`);
        await page.click('[aria-label="Scroll the table right"]');
        await page.waitForFunction(() => document.querySelector('[data-testid="asset-table-scroll"]').scrollLeft > 0);
        await page.$eval('[data-testid="asset-table-scroll"]', (w) => { w.scrollLeft = w.scrollWidth; });
        await page.waitForFunction(() => { const w = document.querySelector('[data-testid="asset-table-scroll"]'); return !w.classList.contains("sr") && w.classList.contains("sl"); }, null, { timeout: 5000 });
        const t1 = await page.evaluate(tableScroll, "end");
        assert.ok(t1.sl > 0 && t1.stickyOff <= 1.5, `${where}: the Asset column is not sticky ${JSON.stringify(t1)}`);
        assert.deepEqual(t1.lastOut, [], `${where}: the last column is not fully reachable`);
        assert.deepEqual(t1.cut, [], `${where}: clipped cell text at the end`);
        if (key === "1440") await page.screenshot({ path: path.join(OUT, `assets-${theme}-table-end.png`) });
        await page.$eval('[data-testid="asset-table-scroll"]', (w) => { w.scrollLeft = 0; });
        await page.locator('[data-testid="asset-table"] td[data-outcome]').first().click();
        await page.waitForSelector('[data-testid="asset-detail"]');
        await page.waitForTimeout(200);
        await page.evaluate(() => window.scrollTo(0, 0));     // text scrolled under the sticky header is not an overlap
        assertClean(await page.evaluate(measure), `${where} table`);
        if (key === "1440") await page.screenshot({ path: path.join(OUT, `assets-${theme}-table.png`), fullPage: true });
        // theme change rebuilds the chart option (no error)
        await page.click('.wp-assets .wp-seg[aria-label="View"] button:has-text("Chart")');
        await page.waitForSelector('[data-testid="asset-chart"]');
        await page.click('.wp-header button:has-text("' + (theme === "dark" ? "Light" : "Dark") + '")');
        await page.waitForTimeout(300);
        assert.deepEqual(errors, [], where);
        await ctx.close();
      }
    }
    // the column window grows with the viewport width
    for (const theme of ["light", "dark"]) {
      const f = fits[theme];
      assert.ok(f["1280"] < f["1440"] && f["1440"] < f["1920"], `${theme}: shown columns do not grow with the width ${JSON.stringify(f)}`);
      assert.ok(f["1280z125"] <= f["1280"], `${theme}: 125% zoom shows more columns than 100% ${JSON.stringify(f)}`);
    }
    // colour-vision-deficiency step: the dark and light charts through protan, deutan and tritan matrices
    const CVD = {
      protan: "0.152 1.053 -0.205 0 0 0.115 0.786 0.099 0 0 -0.004 -0.048 1.052 0 0 0 0 0 1 0",
      deutan: "0.367 0.861 -0.228 0 0 0.280 0.673 0.047 0 0 -0.012 0.043 0.969 0 0 0 0 0 1 0",
      tritan: "1.256 -0.077 -0.179 0 0 -0.078 0.931 0.148 0 0 0.005 0.691 0.304 0 0 0 0 0 1 0",
    };
    for (const theme of ["dark", "light"]) {
      const { ctx, page, errors } = await openUi(browser, srv, { theme, width: 1440, height: 900 });
      await openAssets(page);
      for (const [k, mx] of Object.entries(CVD)) {
        await page.evaluate(([id, v]) => {
          let svg = document.getElementById("wp-cvd");
          if (!svg) { svg = document.createElementNS("http://www.w3.org/2000/svg", "svg"); svg.id = "wp-cvd"; svg.setAttribute("width", "0"); svg.setAttribute("height", "0"); document.body.appendChild(svg); }
          svg.replaceChildren();
          const f = document.createElementNS("http://www.w3.org/2000/svg", "filter"); f.id = id;
          const c = document.createElementNS("http://www.w3.org/2000/svg", "feColorMatrix"); c.setAttribute("type", "matrix"); c.setAttribute("values", v);
          f.appendChild(c); svg.appendChild(f);
          document.querySelector(".wp-assets").style.filter = `url(#${id})`;
        }, [`cvd-${k}`, mx]);
        await page.waitForTimeout(150);
        await page.locator(".wp-assets").screenshot({ path: path.join(OUT, `assets-cvd-${k}-${theme}.png`) });
      }
      assert.deepEqual(errors, []);
      await ctx.close();
    }
  } finally { await browser.close(); await srv.close(); }
});

test("Assets: keyboard, find, Table equals the chart data, cell and other open Investigate and Threat IPs", { skip, timeout: 900000 }, async () => {
  const A = await model();
  const rep = demoReport();
  const m = A.assetsModel(rep);
  const shown = A.shownColumns(m, true);
  const other = A.otherColumn(m, shown);
  const srv = await serve({ extraRoots: { "/demo-data/": DEMO_DATA } });
  const browser = await launch();
  try {
    const { page, errors } = await openUi(browser, srv, { theme: "dark", width: 1440, height: 1000 });
    // the tab follows Threat IPs in the tab order
    await page.click("#tab-ips");
    await page.focus("#tab-ips");
    await page.keyboard.press("ArrowRight");
    await page.waitForFunction(() => document.querySelector("#tab-assets")?.getAttribute("aria-selected") === "true");
    await page.waitForFunction(() => document.activeElement?.id === "tab-assets", null, { timeout: 5000 });
    assert.equal(await page.evaluate(() => location.hash), "#assets");
    await page.waitForSelector('[data-testid="asset-chart"]', { timeout: 60000 });
    // every column is shown by default (the toggle starts unchecked, whatever defaults.anomalous_only says)
    assert.equal(m.defaults.anomalous_only, true, "the engine still writes the old default");
    assert.equal(await page.isChecked('[data-testid="asset-anomalous"]'), false);
    const all0 = A.shownColumns(m, false);
    assert.ok(all0.length > shown.length, `${all0.length} columns, ${shown.length} anomalous or CISA`);
    assert.match(await page.textContent('[data-testid="asset-caption"]'), new RegExp(`columns 1\\u2013\\d+ of ${all0.length} shown \\u00b7 ${m.cols.length} in report \\u00b7 rest in other`));
    assert.match(await page.textContent('[data-testid="asset-notes"]'), /addresses \(cut columns, and [\d,]+ thin-only addresses/);
    assert.doesNotMatch(await page.textContent('[data-testid="asset-notes"]'), /got through but are not anomalous/);
    assert.match(await page.textContent(".wp-assets .controls"), /Anomalous or CISA IPs only/);
    // checking the toggle narrows to the anomalous or CISA columns
    await page.check('[data-testid="asset-anomalous"]');
    await page.waitForFunction((n) => new RegExp(` of ${n} shown`).test(document.querySelector('[data-testid="asset-caption"]').textContent), shown.length, { timeout: 5000 });
    assert.match(await page.textContent('[data-testid="asset-caption"]'), new RegExp(`columns 1\\u2013\\d+ of ${shown.length} shown \\u00b7 ${m.cols.length} in report \\u00b7 rest in other`));
    assert.match(await page.textContent('[data-testid="asset-notes"]'), /addresses \(neither anomalous nor CISA, cut columns/);
    // strip: names as text, portal links with noopener in a new tab, backend "% blocked" as a dash
    const strip = await page.textContent('[data-testid="asset-strip"]');
    for (const x of m.rows) assert.ok(strip.includes(A.midEllipsis(x.display, 18)), x.display);
    const links = await page.$$eval('[data-testid="asset-strip"] a', (as) => as.map((a) => [a.href, a.rel, a.target]));
    assert.equal(links.length, m.rows.filter((x) => !x.virtual && !x.folded).length);
    assert.ok(links.every(([h, rel, t]) => h.startsWith("https://portal.azure.com/#resource/subscriptions/") && /noopener/.test(rel) && /noreferrer/.test(rel) && t === "_blank"), JSON.stringify(links));
    // canvas keyboard: arrows move a focus, the polite live region says the cell, Enter pins it
    await page.focus('[data-testid="asset-chart"]');
    await page.keyboard.press("ArrowRight");
    const first = m.cols[shown[0]].key;
    assert.ok(m.cells.some((c) => c.row === 0 && c.col === shown[0]), "the first shown column has a Front Door cell");
    await page.waitForFunction((k) => document.querySelector('[data-testid="asset-live"]')?.textContent.includes(k), first, { timeout: 5000 });
    assert.equal(await page.getAttribute('[data-testid="asset-live"]', "aria-live"), "polite");
    await page.keyboard.press("ArrowRight");
    await page.waitForFunction((k) => document.querySelector('[data-testid="asset-live"]')?.textContent.includes(k), m.cols[shown[1]].key, { timeout: 5000 });
    await page.keyboard.press("ArrowLeft");
    await page.keyboard.press("Enter");
    await page.waitForSelector('[data-testid="asset-detail"]');
    assert.match(await page.textContent('[data-testid="asset-detail"] h3'), new RegExp(`^${first.replace(/\./g, "\\.")}`));
    // End goes to "other"; zoom follows focus across the window
    await page.keyboard.press("End");
    await page.waitForFunction(() => /, other: /.test(document.querySelector('[data-testid="asset-live"]')?.textContent || ""), null, { timeout: 5000 });
    await page.keyboard.press("ArrowLeft");
    await page.waitForFunction((n) => new RegExp(`\\u2013${n} of ${n} shown`).test(document.querySelector('[data-testid="asset-caption"]').textContent), shown.length, { timeout: 5000 });
    await page.keyboard.press("Escape");
    // review A-2: a focus past the filtered grid is dropped (no TypeError on the next key)
    await page.uncheck('[data-testid="asset-anomalous"]');
    await page.focus('[data-testid="asset-chart"]');
    await page.keyboard.press("Home"); // the dropped focus: the first key only enters the grid
    await page.keyboard.press("End");
    await page.keyboard.press("ArrowLeft");
    const all = A.shownColumns(m, false);
    await page.waitForFunction((k) => document.querySelector('[data-testid="asset-live"]')?.textContent.includes(k), m.cols[all[all.length - 1]].key, { timeout: 5000 });
    await page.check('[data-testid="asset-anomalous"]');
    await page.focus('[data-testid="asset-chart"]');
    await page.keyboard.press("ArrowDown");
    await page.waitForFunction((keys) => keys.some((k) => (document.querySelector('[data-testid="asset-live"]')?.textContent || "").includes(`, ${k}: `)), shown.map((i) => m.cols[i].key), { timeout: 5000 });
    await page.keyboard.press("Escape");
    // find a column: shown, in a campaign group, filtered into other
    const kcol = m.cols[shown.find((i) => /^K\d{4}$/.test(m.cols[i].key))].key;   // a shown campaign column
    await page.fill('[data-testid="asset-find"]', kcol);
    await page.press('[data-testid="asset-find"]', "Enter");
    assert.match(await page.textContent('[data-testid="asset-find-msg"]'), new RegExp(`^${kcol} is column ${shown.findIndex((i) => m.cols[i].key === kcol) + 1}\\.`));
    const filtered = m.cols.find((c) => !c.passes);
    await page.fill('[data-testid="asset-find"]', filtered.key);
    await page.press('[data-testid="asset-find"]', "Enter");
    assert.match(await page.textContent('[data-testid="asset-find-msg"]'), /is in other \(its column does not pass the filter\)/);
    // the Table view holds exactly the chart's cells (shown columns) and the exact other
    const boxShown = Number(await page.getAttribute('[data-testid="asset-chart-box"]', "data-shown"));
    const capN = (await page.textContent('[data-testid="asset-caption"]')).match(/ of ([\d,]+) shown/)[1];
    await page.click('[data-testid="asset-skip"]');
    await page.waitForSelector('[data-testid="asset-table"]');
    assert.equal(await page.getAttribute('[data-testid="asset-table"]', "role"), "grid");
    // the footer counts the shown columns like the chart's caption ("other" is named, never
    // counted: 54 shown, not "of 55"); the grid's aria-colcount still holds Asset + shown + other
    const foot = await page.textContent('[data-testid="asset-table-foot-text"]');
    assert.match(foot, new RegExp(`^Columns 1\u2013\\d+ of ${shown.length} shown \u00b7 other at the end$`), foot);
    assert.equal(foot.match(/ of ([\d,]+) shown/)[1], capN, `${foot} | caption of ${capN}`);
    assert.equal(boxShown, shown.length);
    assert.equal(Number(await page.getAttribute('[data-testid="asset-table"]', "aria-colcount")), shown.length + 2);
    assert.equal(await page.locator('[data-testid="asset-es-toggle"]').count(), 0, "no report.context: no ES marks toggle");
    const got = await page.$$eval('[data-testid="asset-table"] td[data-outcome]', (tds) => tds.map((t) => [+t.dataset.row, +t.dataset.col, +t.dataset.outcome, +t.dataset.requests]).sort((a, b) => a[0] - b[0] || a[1] - b[1]));
    const want = m.cells.filter((c) => shown.includes(c.col)).map((c) => [c.row, c.col, c.outcome, c.requests]).sort((a, b) => a[0] - b[0] || a[1] - b[1]);
    assert.deepEqual(got, want);
    const heads = await page.$$eval('[data-testid="asset-table"] thead th[data-col]', (ths) => ths.map((t) => +t.dataset.col));
    assert.deepEqual(heads, shown);
    const oth = await page.$$eval('[data-testid="asset-table"] td[data-col="other"]', (tds) => tds.map((t) => [+t.dataset.row, +t.dataset.requests]));
    assert.deepEqual(oth, other.map((o, i) => [i, o.requests]));
    assert.equal(await page.$$eval('[data-testid="asset-table"] th[scope="row"]', (x) => x.length), m.rows.length);
    // roving tabindex: one tab stop; arrows move it
    assert.equal(await page.$$eval('[data-testid="asset-table"] td[tabindex="0"]', (x) => x.length), 1);
    assert.equal(await page.evaluate(() => document.activeElement?.dataset?.c), "0");
    await page.keyboard.press("ArrowRight");
    await page.keyboard.press("ArrowDown");
    assert.deepEqual(await page.evaluate(() => [document.activeElement.dataset.r, document.activeElement.dataset.c]), ["1", "1"]);
    assert.match(await page.evaluate(() => document.activeElement.getAttribute("aria-label")), /^WAF on contoso-fd, /);
    // review A-3: the filter shrinking the grid under the tab stop keeps exactly one tab stop
    await page.uncheck('[data-testid="asset-anomalous"]');
    await page.focus('[data-testid="asset-table"] td[tabindex="0"]');
    await page.keyboard.press("End");
    assert.equal(await page.evaluate(() => document.activeElement.dataset.col), "other");
    await page.keyboard.press("ArrowLeft");
    assert.ok(Number(await page.evaluate(() => document.activeElement.dataset.c)) >= shown.length);
    await page.check('[data-testid="asset-anomalous"]');
    assert.equal(await page.$$eval('[data-testid="asset-table"] td[tabindex="0"]', (x) => x.length), 1);
    // a cell: 203.0.113.150 on contoso-apim (red by CISA alone in the demo) -> Investigate on its hosts
    const apim = m.rows.find((x) => x.name === "contoso-apim").index;
    const c150 = m.cols.find((c) => c.key === "203.0.113.150").index;
    const cell = m.cells.find((c) => c.row === apim && c.col === c150);
    const td = page.locator(`[data-testid="asset-table"] td[data-row="${apim}"][data-col="${c150}"]`);
    // red by a CISA indicator alone (every request 404): "IOC reached", not "Got through" (A-1)
    assert.match(await td.getAttribute("aria-label"), /^contoso-apim, 203\.0\.113\.150: IOC reached \(CISA\), 60 requests/);
    await td.click();
    await page.waitForSelector('[data-testid="asset-detail"]');
    const det = await page.textContent('[data-testid="asset-detail"]');
    assert.match(det, /203\.0\.113\.150 × contoso-apim — IOC reached \(CISA\)/);
    assert.match(det, /404 60/);
    assert.match(det, new RegExp(`Hosts ${cell.hosts.join(", ").replace(/\./g, "\\.")}`));
    const portal = await page.$eval('[data-testid="asset-portal"]', (a) => [a.href, a.rel, a.target]);
    assert.ok(portal[0].startsWith("https://portal.azure.com/#resource/subscriptions/") && /noopener/.test(portal[1]) && portal[2] === "_blank", JSON.stringify(portal));
    await page.click('[data-testid="asset-investigate"]');
    await page.waitForFunction(() => location.hash.startsWith("#investigate?hosts="));
    await page.waitForSelector('[data-testid="inv-hosts"]', { timeout: 60000 });
    assert.match(await page.textContent('[data-testid="inv-hosts"]'), new RegExp(`^Resource contoso-apim \\(hosts? ${cell.hosts.join(", ").replace(/\./g, "\\.")}\\)`));
    const { ReportModel } = await import(pathToFileURL(path.join(UI, "src", "ui", "model", "report.js")).href);
    const rm = new ReportModel(rep, { runId: "x" });
    const sc = rm.lookup({ query: "203.0.113.150", hosts: cell.hosts, limit: 5000 }).sessions.columns.scope;
    const own = sc.filter((x) => x !== "net").length, net = sc.length - own;
    assert.ok(own >= 1);
    assert.match(await page.textContent('[data-testid="inv-sessions"]'), new RegExp(`^${own}${net ? ` \\(\\+${net} in its network\\)` : ""} `));
    // the hash keeps the filter over a reload
    await page.reload();
    await page.waitForSelector('[data-testid="inv-hosts"]', { timeout: 300000 });
    await page.click('[data-testid="inv-hosts"] button');
    await page.waitForFunction(() => location.hash === "#investigate");
    await page.waitForFunction(() => !document.querySelector('[data-testid="inv-hosts"]'));
    // the Threat IPs row
    await openAssets(page, "chart");
    await page.click('.wp-assets .wp-seg[aria-label="View"] button:has-text("Table")');
    await page.locator(`[data-testid="asset-table"] td[data-row="${apim}"][data-col="${c150}"]`).click();
    await page.click('[data-testid="asset-ips-row"]');
    await page.waitForSelector('[data-testid="ips-tiles"]', { timeout: 60000 });
    // an exact address filter (review A-5), not the substring text filter
    assert.equal(await page.inputValue('[data-testid="ips-filter"]'), "");
    assert.match(await page.textContent('[data-testid="ips-ip-chip"]'), /^address: 203\.0\.113\.150/);
    await page.waitForFunction(() => Number(document.querySelector('.wp-vt[aria-label="Top IPs"]')?.getAttribute("aria-rowcount")) - 1 === 1, null, { timeout: 60000 });
    // other on contoso-fd -> Threat IPs with the resource filter and "K of N"
    await openAssets(page, "chart");
    await page.click('.wp-assets .wp-seg[aria-label="View"] button:has-text("Table")');
    const fd = m.rows[0];
    await page.locator('[data-testid="asset-table"] td[data-row="0"][data-col="other"]').click();
    await page.waitForSelector('[data-testid="asset-ips"]');
    // reopening the tab starts with every column shown again, so "other" is the all-columns one
    assert.equal(await page.isChecked('[data-testid="asset-anomalous"]'), false);
    const otherAll = A.otherColumn(m, A.shownColumns(m, false));
    assert.match(await page.textContent('[data-testid="asset-detail"]'), new RegExp(`Addresses ${otherAll[0].ips.toLocaleString("en-US")}`));
    assert.match(await page.textContent('[data-testid="asset-other-what"]'), /^Engagement not represented by a shown column: columns cut by the report caps, and thin-only sessions/);
    await page.click('[data-testid="asset-ips"]');
    await page.waitForSelector('[data-testid="ips-resource-chip"]', { timeout: 60000 });
    const onFd = rep.ips.rows.filter((x) => x.resources.some((y) => y.id === fd.id)).length;
    await page.waitForFunction((k) => Number(document.querySelector('.wp-vt[aria-label="Top IPs"]')?.getAttribute("aria-rowcount")) - 1 === k, onFd, { timeout: 60000 });
    assert.match(await page.textContent('[data-testid="ips-resource-note"]'), new RegExp(`^Showing ${onFd.toLocaleString("en-US")} of ${fd.ips.toLocaleString("en-US")} addresses that engaged contoso-fd`));
    // the virtual WAF row maps to its Front Door profile with blocked > 0
    await openAssets(page, "chart");
    await page.click('.wp-assets .wp-seg[aria-label="View"] button:has-text("Table")');
    const vi = m.rows.find((x) => x.virtual).index;
    await page.locator(`[data-testid="asset-table"] td[data-row="${vi}"][data-col="other"]`).click();
    await page.click('[data-testid="asset-ips"]');
    const blk = rep.ips.rows.filter((x) => x.resources.some((y) => y.id === fd.id && y.blocked > 0)).length;
    await page.waitForFunction((k) => Number(document.querySelector('.wp-vt[aria-label="Top IPs"]')?.getAttribute("aria-rowcount")) - 1 === k, blk, { timeout: 60000 });
    assert.match(await page.textContent('[data-testid="ips-resource-chip"]'), /blocked on: WAF on contoso-fd/);
    // a campaign cell: Investigate its sample addresses, the campaign as the second action
    await openAssets(page, "chart");
    await page.click('.wp-assets .wp-seg[aria-label="View"] button:has-text("Table")');
    const k15 = m.cols.find((c) => c.key === "K0015");
    const kc = m.cells.find((c) => c.col === k15.index);
    await page.locator(`[data-testid="asset-table"] td[data-row="${kc.row}"][data-col="${k15.index}"]`).click();
    assert.match(await page.textContent('[data-testid="asset-campaign"]'), /^\+32 more, open campaign$/);
    await page.click('[data-testid="asset-investigate"]');
    await page.waitForFunction(() => location.hash.startsWith("#investigate?hosts="));
    await page.waitForSelector('[data-testid="inv-summary"]', { timeout: 60000 });
    assert.equal(await page.evaluate(() => sessionStorage.getItem("webprint:lookup")), k15.sample.join(" "));
    await page.screenshot({ path: path.join(OUT, "assets-investigate.png"), fullPage: true });
    assert.deepEqual(errors, []);
  } finally { await browser.close(); await srv.close(); }
});

test("Assets: markup in resource names, rule labels and campaign samples renders as text", { skip, timeout: 900000 }, async () => {
  const rep = demoReport();
  rep.assets.rows[0].name = XSS;
  rep.assets.cells.detail[0].rules[0][0] = XSS;
  rep.assets.cells.detail[0].hosts = [XSS, ...rep.assets.cells.detail[0].hosts];
  rep.assets.groups.K0015.sample[0] = XSS;
  const buf = Buffer.from(JSON.stringify(rep));
  const srv = await serve({ extraRoots: { "/demo-data/": DEMO_DATA } });
  const browser = await launch();
  try {
    for (const theme of ["light", "dark"]) {
      const { ctx, page, errors } = await openUi(browser, srv, { theme, width: 1440, height: 1000 });
      await page.click("#tab-data");
      await page.setInputFiles('[data-testid="file-input"]', { name: "xss_assets.json", mimeType: "application/json", buffer: buf });
      await page.waitForSelector(".wp-toast:has-text('Opened xss_assets.json')", { timeout: 120000 });
      await openAssets(page);
      // the strip: the name as text (middle ellipsis), the full name in the title
      const title = await page.$eval('[data-testid="asset-strip"] tbody tr td:nth-child(2) a, [data-testid="asset-strip"] tbody tr td:nth-child(2) span', (e) => e.getAttribute("title"));
      assert.ok(title.startsWith("/subscriptions/"), title);
      assert.match(await page.textContent('[data-testid="asset-strip"]'), /<img src=\u2026/);
      // the tooltip of the first cell: escaped text, no element from the data
      const box = await page.locator('[data-testid="asset-chart"]').boundingBox();
      const labelH = await page.$eval('[data-testid="asset-strip"] thead tr', (r) => r.getBoundingClientRect().height);
      await page.mouse.move(box.x + 18, box.y + labelH + 13);
      await page.waitForSelector(".wp-atip", { timeout: 10000 });
      const tip = await page.$eval(".wp-atip", (t) => ({ text: t.textContent, imgs: t.querySelectorAll("img").length }));
      assert.equal(tip.imgs, 0);
      assert.ok(tip.text.includes(XSS), tip.text);
      // the pinned detail: text nodes
      await page.mouse.click(box.x + 18, box.y + labelH + 13);
      await page.waitForSelector('[data-testid="asset-detail"]');
      const det = await page.$eval('[data-testid="asset-detail"]', (d) => ({ text: d.textContent, imgs: d.querySelectorAll("img").length }));
      assert.equal(det.imgs, 0);
      assert.ok(det.text.includes(`${XSS} (750)`) && det.text.includes(`Hosts ${XSS}`), det.text);
      // the Table view's row header
      await page.click('.wp-assets .wp-seg[aria-label="View"] button:has-text("Table")');
      assert.ok((await page.textContent('[data-testid="asset-table"] th[scope="row"]')).includes(XSS));
      // a campaign's invalid sample is never handed to Investigate
      const k15 = rep.assets.cols.data.findIndex((v) => v[1] === "K0015");
      const ci = rep.assets.cells.data.findIndex((v) => v[1] === k15);
      await page.locator(`[data-testid="asset-table"] td[data-row="${rep.assets.cells.data[ci][0]}"][data-col="${k15}"]`).click();
      assert.match(await page.textContent('[data-testid="asset-investigate"]'), /^Investigate 7 sample IPs$/);
      assert.equal(await page.evaluate(() => window.__xss ?? null), null);
      assert.equal(await page.$$eval(".wp-assets img", (x) => x.length), 0);
      assert.deepEqual(errors, []);
      await ctx.close();
    }
  } finally { await browser.close(); await srv.close(); }
});

test("Assets: forced colours open the Table view; an older report says re-run", { skip, timeout: 600000 }, async () => {
  const srv = await serve({ extraRoots: { "/demo-data/": DEMO_DATA } });
  const browser = await launch();
  try {
    const { ctx, page, errors } = await openUi(browser, srv, { theme: "dark", width: 1440, height: 900, forcedColors: "active" });
    assert.equal(await page.evaluate(() => matchMedia("(forced-colors: active)").matches), true);
    await openAssets(page, "table");
    assert.equal(await page.locator('[data-testid="asset-chart"]').count(), 0);
    assert.equal(await page.getAttribute('.wp-assets .wp-seg[aria-label="View"] button:has-text("Table")', "aria-pressed"), "true");
    await page.screenshot({ path: path.join(OUT, "assets-forced-colors.png"), fullPage: true });
    assert.deepEqual(errors, []);
    await ctx.close();
    const rep = demoReport();
    delete rep.assets;
    const o = await openUi(browser, srv, { theme: "light", width: 1280, height: 800 });
    await o.page.click("#tab-data");
    await o.page.setInputFiles('[data-testid="file-input"]', { name: "old.json", mimeType: "application/json", buffer: Buffer.from(JSON.stringify(rep)) });
    await o.page.waitForSelector(".wp-toast:has-text('Opened old.json')", { timeout: 120000 });
    await o.page.click("#tab-assets");
    await o.page.waitForSelector(".wp-empty");
    assert.match(await o.page.textContent(".wp-empty"), /not in this report.*re-run/s);
    assert.deepEqual(o.errors, []);
    await o.ctx.close();
  } finally { await browser.close(); await srv.close(); }
});

test("Assets in a targeted demo run: no bands, the targeted note, the target's column", { skip: skip || (!manifest().target_report && "no target_report"), timeout: 900000 }, async () => {
  const man = manifest();
  const srv = await serve({ extraRoots: { "/demo-data/": DEMO_DATA } });
  const browser = await launch();
  try {
    const { page, errors } = await openUi(browser, srv, { theme: "light", width: 1440, height: 1000 });
    await page.click("#tab-data");
    await page.locator('[data-testid="target-ips"]').fill(man.target_report.query.join(", "));
    await page.click('[data-testid="target-analyse"]');
    await page.waitForSelector('[data-testid="target-banner"]', { timeout: 300000 });
    await openAssets(page);
    assert.match(await page.textContent('[data-testid="asset-notes"]'), /Targeted run: the rows cover the targeted addresses only; risk is relative to the targeted addresses and bands are not shown/);
    const strip = await page.textContent('[data-testid="asset-strip"]');
    assert.doesNotMatch(strip, /\b(high|medium|low|none)\b/);
    assert.equal(await page.isChecked('[data-testid="asset-anomalous"]'), false);
    assert.match(await page.textContent('[data-testid="asset-caption"]'), /columns 1\u20131 of 1 shown/);
    assert.equal(await page.locator('[data-testid="target-banner"]').count(), 1);
    assertClean(await page.evaluate(measure), "assets targeted");
    await page.screenshot({ path: path.join(OUT, "assets-targeted.png"), fullPage: true });
    assert.deepEqual(errors, []);
  } finally { await browser.close(); await srv.close(); }
});
