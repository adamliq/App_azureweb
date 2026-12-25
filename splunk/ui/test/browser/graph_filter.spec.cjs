// Graph-page filtering in Chromium (splunk/DESIGN.md 13.5) on the demo page: the presets, Hide and
// Dim in the polite status line, the #graph?... hash (written, reloaded, and a forged one ignored
// with one notice), the Table view with Enter selecting, the Find combobox, "Lay out filtered set"
// (deterministic), the time range inputs, the canvas aria-label, hidden nodes that cannot be
// clicked, and forced colours opening the table. A second test checks the other presets (CISA,
// Confirmed outcome, Campaign and Resource with their counts and "n of N"), a full hash round trip
// (every key the link writes comes back unchanged after a reload) and invalid values (an
// out-of-range risk, a bad enum, a forged time lapse address) dropped with one notice, and the
// dark screenshots. Screenshots go to test/browser/out/.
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
const skip = (!pw && "playwright unavailable") || (!fs.existsSync(DEMO_DATA) && "no demo data");
const IP = "203.0.113.150";
const STATUS = '[data-testid="graph-status"]';

async function openUi(browser, srv, { theme = "light", width = 1440, height = 900, hash = "", media = null } = {}) {
  const ctx = await browser.newContext({ viewport: { width, height }, acceptDownloads: true });
  await ctx.addInitScript((t) => { try { localStorage.setItem("webprint:theme", t); sessionStorage.clear(); } catch { /* blocked */ } }, theme);
  const page = await ctx.newPage();
  if (media) await page.emulateMedia(media);
  const errors = [];
  page.on("pageerror", (e) => errors.push(`pageerror: ${e}`));
  page.on("console", (m) => { if (m.type() === "error") errors.push(`console: ${m.text()}`); });
  await page.goto(`${srv.url}/test/browser/dist/index.html${hash}`);
  await page.waitForFunction(() => window.__webprintReady || window.__webprintError, null, { timeout: 180000 });
  assert.equal(await page.evaluate(() => window.__webprintError || null), null);
  await page.waitForSelector('[data-testid="parity"]', { timeout: 300000 });
  return { ctx, page, errors };
}

/** "Showing 1,204 of 4,980 nodes and 2,310 of 9,877 links · 312 of 1,950 drawn sessions match" -> numbers */
async function counts(page) {
  const t = await page.textContent(STATUS);
  const m = /^(Showing|Highlighting) ([\d,]+) of ([\d,]+) nodes and ([\d,]+) of ([\d,]+) links \u00b7 ([\d,]+) of ([\d,]+) drawn sessions match/.exec(t || "");
  assert.ok(m, `status line: ${t}`);
  const n = (s) => Number(s.replace(/,/g, ""));
  return { verb: m[1], nodes: n(m[2]), nodesTotal: n(m[3]), edges: n(m[4]), edgesTotal: n(m[5]), matched: n(m[6]), sessions: n(m[7]) };
}
const waitStatus = (page, re) => page.waitForFunction(([sel, src]) => new RegExp(src).test(document.querySelector(sel)?.textContent || ""), [STATUS, re.source], { timeout: 60000 });

/** The centre of the pixels of one colour (within 24 per channel) in a screenshot of a box: [x, y, n] in CSS px, or null. */
async function findColor(page, box, rgb) {
  const buf = await page.screenshot({ clip: box });
  return page.evaluate(async ([b64, c]) => {
    const img = new Image();
    img.src = `data:image/png;base64,${b64}`;
    await img.decode();
    const cv = document.createElement("canvas");
    cv.width = img.width; cv.height = img.height;
    const x = cv.getContext("2d");
    x.drawImage(img, 0, 0);
    const d = x.getImageData(0, 0, cv.width, cv.height).data;
    let sx = 0, sy = 0, n = 0;
    for (let i = 0; i < d.length; i += 4) {
      if (Math.abs(d[i] - c[0]) < 24 && Math.abs(d[i + 1] - c[1]) < 24 && Math.abs(d[i + 2] - c[2]) < 24) { const p = i / 4; sx += p % cv.width; sy += Math.floor(p / cv.width); n++; }
    }
    return n ? [sx / n, sy / n, n] : null;
  }, [buf.toString("base64"), rgb]);
}

test("graph filters: presets, hide and dim, hash, table, find, filtered layout, time range, aria, hidden nodes", { skip, timeout: 900000 }, async () => {
  execFileSync(process.execPath, [path.join(UI, "build.mjs"), "--harness"], { cwd: UI, stdio: "pipe" });
  fs.mkdirSync(OUT, { recursive: true });
  const srv = await serve({ extraRoots: { "/demo-data/": DEMO_DATA } });
  const browser = await launch();
  try {
    const { page, errors } = await openUi(browser, srv, { width: 1024, height: 640 });
    await page.click("#tab-graph");
    await page.waitForSelector(".wp-graph canvas", { timeout: 120000 });
    await waitStatus(page, /^Showing/);
    // the canvas: an image with a keyboard route named in its label
    assert.equal(await page.getAttribute('[data-testid="graph"]', "role"), "img");
    assert.equal(await page.getAttribute('[data-testid="graph"]', "tabindex"), "0");
    assert.match(await page.getAttribute('[data-testid="graph"]', "aria-label"), /^Graph of [\d,]+ nodes and [\d,]+ links\. Use Find or the Table view to reach nodes by keyboard\.$/);
    assert.equal(await page.getAttribute(STATUS, "aria-live"), "polite");
    const all = await counts(page);
    assert.equal(all.nodes, all.nodesTotal);
    assert.equal(all.matched, all.sessions);
    // a preset: fewer nodes, the same totals
    await page.click('[data-testid="graph-preset-malicious"]');
    await page.waitForFunction(([sel, n]) => !(document.querySelector(sel)?.textContent || "").startsWith(`Showing ${n} of`), [STATUS, all.nodesTotal.toLocaleString("en-US")]);
    const mal = await counts(page);
    assert.ok(mal.nodes < all.nodes && mal.matched < all.matched && mal.matched > 0);
    assert.equal(mal.nodesTotal, all.nodesTotal);
    assert.equal(await page.getAttribute('[data-testid="graph-preset-malicious"]', "aria-pressed"), "true");
    assert.match(await page.textContent('[data-testid="graph-filters-toggle"]'), /Filters \(1 active\)/);
    await page.screenshot({ path: path.join(OUT, "graph-filter-light-1024-hide.png") });
    // the panel, and Dim: the same counts, said as highlighting
    await page.click('[data-testid="graph-filters-toggle"]');
    assert.equal(await page.getAttribute('[data-testid="graph-filters-toggle"]', "aria-expanded"), "true");
    assert.equal(await page.getAttribute('[data-testid="graph-filters-toggle"]', "aria-controls"), "wp-graph-filters");
    await page.waitForSelector("#wp-graph-filters");
    await page.screenshot({ path: path.join(OUT, "graph-filter-light-1024-panel.png"), fullPage: true });
    await page.click('#wp-graph-filters .wp-seg[aria-label="Filtered-out nodes"] button:has-text("Dim")');
    await waitStatus(page, /^Highlighting/);
    const dim = await counts(page);
    assert.deepEqual({ ...dim, verb: "" }, { ...mal, verb: "" });
    await page.screenshot({ path: path.join(OUT, "graph-filter-light-1024-dim.png") });
    // the hash carries the filter and the view, 300 ms later
    await page.waitForFunction(() => /[?&]v=likely_malicious\b/.test(location.hash) && /[?&]mode=dim\b/.test(location.hash), null, { timeout: 5000 });
    const hash = await page.evaluate(() => location.hash);
    assert.ok(!hash.includes(IP), "no log-derived label in the hash");
    await page.click('#wp-graph-filters .wp-seg[aria-label="Filtered-out nodes"] button:has-text("Hide")');
    await waitStatus(page, /^Showing/);
    // the time range inputs: keyboard only, UTC value text, fewer sessions
    const from = page.locator('[data-testid="graph-from"]');
    await from.focus();
    for (let i = 0; i < 24; i++) await page.keyboard.press("ArrowRight");
    assert.match(await from.getAttribute("aria-valuetext"), /^\d{4}-\d\d-\d\d \d\d:\d\d UTC$/);
    await page.waitForFunction(([sel, n]) => {
      const m = /([\d,]+) of [\d,]+ drawn sessions match/.exec(document.querySelector(sel)?.textContent || "");
      return m && Number(m[1].replace(/,/g, "")) < n;
    }, [STATUS, mal.matched], { timeout: 10000 });
    await page.waitForFunction(() => /[?&]from=\d+/.test(location.hash), null, { timeout: 5000 });
    await from.focus();
    await page.keyboard.press("Home");
    await page.waitForFunction(() => !/[?&]from=/.test(location.hash), null, { timeout: 5000 });
    await waitStatus(page, new RegExp(`${mal.matched.toLocaleString("en-US")} of [\\d,]+ drawn sessions match`));

    // Find: type, ArrowDown, Enter selects a shown node
    const find = page.locator('[data-testid="graph-find"]');
    assert.equal(await find.getAttribute("role"), "combobox");
    await find.fill("contoso");
    await page.waitForSelector("#wp-graph-find-list [role=option]");
    await page.keyboard.press("ArrowDown");
    assert.ok(await find.getAttribute("aria-activedescendant"));
    await page.keyboard.press("Enter");
    await page.waitForSelector('[data-testid="graph-node-info"]');
    await page.click('[data-testid="graph-node-info"] button[aria-label="Close"]');

    // Lay out the filtered set: the same nodes twice
    await page.click('[data-testid="graph-layout-filtered"]');
    await page.waitForFunction(() => /Layout of the filtered set/.test(document.querySelector('[data-testid="graph-footer"]')?.textContent || ""), null, { timeout: 120000 });
    await waitStatus(page, /^Showing/);
    const lf1 = await counts(page);
    assert.equal(lf1.nodes, lf1.nodesTotal, "every node of a filtered layout passes the filter");
    assert.equal(lf1.matched, mal.matched);
    const foot1 = await page.textContent('[data-testid="graph-footer"]');
    await page.click('button:has-text("Redraw")');
    await page.waitForTimeout(500);
    await page.waitForFunction(() => /Layout of the filtered set/.test(document.querySelector('[data-testid="graph-footer"]')?.textContent || ""), null, { timeout: 120000 });
    assert.equal(await page.textContent('[data-testid="graph-footer"]'), foot1);
    assert.deepEqual(await counts(page), lf1);
    await page.click('button:has-text("Lay out whole scope")');
    await page.waitForFunction(() => /Layout of the whole scope/.test(document.querySelector('[data-testid="graph-footer"]')?.textContent || ""), null, { timeout: 120000 });

    // the Table view: shown nodes; Enter on a row selects it
    await page.click('.wp-seg[aria-label="Show as"] button:has-text("Table")');
    await page.waitForSelector('.wp-vt[aria-label="Graph nodes"] .wp-vt-row');
    const tableNote = await counts(page);
    const total = await page.getAttribute('.wp-vt[aria-label="Graph nodes"]', "aria-rowcount").catch(() => null);
    if (total) assert.equal(Number(total) - 1, tableNote.nodes);
    await page.locator('.wp-vt[aria-label="Graph nodes"] .wp-vt-row').nth(1).focus();
    await page.keyboard.press("Enter");
    await page.waitForSelector('[data-testid="graph-node-info"]');
    assert.equal(await page.locator('.wp-vt[aria-label="Graph nodes"] .wp-vt-row[aria-selected="true"]').count(), 1);
    await page.screenshot({ path: path.join(OUT, "graph-table-1024.png") });
    const [dl] = await Promise.all([page.waitForEvent("download"), page.click('[data-testid="graph-csv"]')]);
    assert.match(dl.suggestedFilename(), /^[A-Za-z0-9._-]+\.graph-nodes\.csv$/);
    await page.click('.wp-seg[aria-label="Show as"] button:has-text("Graph")');
    await page.waitForSelector(".wp-graph canvas", { timeout: 60000 });
    await page.click('[data-testid="graph-clear"]');
    await waitStatus(page, new RegExp(`^Showing ${all.nodesTotal.toLocaleString("en-US")} of`));

    // hidden nodes cannot be clicked: one entity, its OUTLIER session found by colour, then hidden
    await page.setViewportSize({ width: 1024, height: 900 });
    await page.click('[data-testid="graph-filters-toggle"]');
    await page.waitForSelector("#wp-graph-filters", { state: "detached" });
    await page.click('.wp-seg[aria-label="Scope"] button:has-text("One entity")');
    await page.fill('input[aria-label="Scope id"]', `ip:${IP}`);
    await page.click('button:has-text("Draw")');
    await page.waitForFunction(() => /1 client \u00b7 1 session/.test(document.querySelector("main")?.textContent || ""), null, { timeout: 60000 });
    await page.waitForTimeout(1500);
    const canvasBox = async () => { await page.locator(".wp-graph").scrollIntoViewIfNeeded(); return page.locator(".wp-graph").boundingBox(); };
    let box = await canvasBox();
    const at = await findColor(page, box, [0xb4, 0x53, 0x2a]);
    assert.ok(at, "the session node is drawn");
    await page.click('[data-testid="graph-filters-toggle"]');
    await page.click('#wp-graph-filters [data-testid="graph-f-verdict"] label:has-text("Benign") input');
    await waitStatus(page, /^Showing 0 of/);
    await page.click('[data-testid="graph-filters-toggle"]');
    await page.waitForSelector("#wp-graph-filters", { state: "detached" });
    await page.waitForTimeout(500);
    box = await canvasBox();
    await page.mouse.click(box.x + at[0], box.y + at[1]);
    await page.waitForTimeout(600);
    assert.equal(await page.locator('[data-testid="graph-node-info"]').count(), 0, "a hidden node is not picked");
    assert.equal(await findColor(page, box, [0xb4, 0x53, 0x2a]), null, "and not drawn");
    assert.deepEqual(errors, []);
    await page.context().close();

    // a reload keeps the filter and the view
    const r2 = await openUi(browser, srv, { hash, theme: "dark", width: 1024, height: 640 });
    await r2.page.waitForSelector(".wp-graph canvas", { timeout: 120000 });
    await waitStatus(r2.page, /^Highlighting/);
    assert.equal(await r2.page.getAttribute('[data-testid="graph-preset-malicious"]', "aria-pressed"), "true");
    const re = await counts(r2.page);
    assert.equal(re.matched, mal.matched);
    await r2.page.screenshot({ path: path.join(OUT, "graph-filter-dark-1024-dim.png") });
    assert.deepEqual(r2.errors, []);
    await r2.page.context().close();

    // a forged link: the bad values are dropped with one notice; forced colours open the table
    const forged = `#graph?scope=entity&id=ip%3A999.1.1.1&q=${"x".repeat(500)}&v=benign`;
    const r3 = await openUi(browser, srv, { hash: forged, media: { forcedColors: "active" } });
    await r3.page.waitForSelector(".wp-toast", { timeout: 20000 });
    assert.match(await r3.page.textContent(".wp-toasts"), /Some graph filters in the link were not valid and were ignored\./);
    assert.equal(await r3.page.locator(".wp-toast").count(), 1);
    await r3.page.waitForSelector('[data-testid="graph-forced"]', { timeout: 60000 });
    assert.equal(await r3.page.getAttribute('.wp-seg[aria-label="Show as"] button:has-text("Table")', "aria-pressed"), "true");
    assert.equal(await r3.page.getAttribute('.wp-seg[aria-label="Scope"] button:has-text("Flagged entities")', "aria-pressed"), "true");
    await waitStatus(r3.page, /^Showing/);
    assert.ok(!(await r3.page.evaluate(() => location.hash)).includes("999.1.1.1"));
    await r3.page.context().close();
  } finally {
    await browser.close();
    await srv.close();
  }
});

const hashParams = (h) => [...new URLSearchParams(h.replace(/^#graph\??/, "")).entries()].sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));

test("graph filters: the other presets with counts, a full hash round trip, invalid values dropped", { skip, timeout: 900000 }, async () => {
  fs.mkdirSync(OUT, { recursive: true });
  const srv = await serve({ extraRoots: { "/demo-data/": DEMO_DATA } });
  const browser = await launch();
  try {
    const { page, errors } = await openUi(browser, srv, { theme: "dark", width: 1024, height: 640 });
    await page.click("#tab-graph");
    await page.waitForSelector(".wp-graph canvas", { timeout: 120000 });
    await waitStatus(page, /^Showing/);
    const all = await counts(page);
    // Confirmed outcome, then CISA (when the report has its table): each narrows, each is a toggle
    for (const id of ["graph-preset-confirmed", "graph-preset-cisa"]) {
      if (!(await page.locator(`[data-testid="${id}"]`).count())) continue;
      await page.click(`[data-testid="${id}"]`);
      await page.waitForFunction(([sel]) => /^(Showing|Highlighting) /.test(document.querySelector(sel)?.textContent || ""), [STATUS]);
      await page.waitForTimeout(200);
      const c = await counts(page);
      assert.ok(c.matched <= all.matched, `${id}: ${c.matched} of ${all.matched}`);
      assert.equal(c.nodesTotal, all.nodesTotal, "the drawn graph is unchanged");
      assert.equal(await page.getAttribute(`[data-testid="${id}"]`, "aria-pressed"), "true");
      await page.click(`[data-testid="${id}"]`);
      await waitStatus(page, new RegExp(`^Showing ${all.nodesTotal.toLocaleString("en-US")} of`));
    }
    // Campaign and Resource: options carry counts; a long resource list says "n of N"
    for (const id of ["graph-preset-campaign", "graph-preset-resource"]) {
      const opts = await page.$$eval(`[data-testid="${id}"] option`, (os) => os.map((o) => [o.value, o.textContent]));
      assert.equal(opts[0][0], "", "Any first");
      for (const [, t] of opts.slice(1)) assert.match(t, /\([\d,]+\)$/, `a count: ${t}`);
      const note = await page.locator(`[data-testid="${id}"]`).evaluate((el) => el.closest("label").textContent);
      const m = /([\d,]+) of ([\d,]+)$/.exec(note.trim());
      if (m) assert.equal(Number(m[1].replace(/,/g, "")), opts.length - 1);
      if (opts.length > 1) {
        await page.selectOption(`[data-testid="${id}"]`, opts[1][0]);
        await page.waitForFunction(([sel, n]) => {
          const t = document.querySelector(sel)?.textContent || "";
          return /drawn sessions match/.test(t) && !t.startsWith(`Showing ${n} of ${n} nodes`);
        }, [STATUS, all.nodesTotal.toLocaleString("en-US")], { timeout: 20000 });
        const c = await counts(page);
        assert.ok(c.matched < all.matched, `${id} narrows (${c.matched} of ${all.matched})`);
        await page.selectOption(`[data-testid="${id}"]`, "");
        await waitStatus(page, new RegExp(`^Showing ${all.nodesTotal.toLocaleString("en-US")} of`));
      }
    }
    // a full state: preset, min risk, Dim, kinds, isolated, max nodes; the hash follows 300 ms later
    await page.click('[data-testid="graph-preset-malicious"]');
    await page.click('[data-testid="graph-filters-toggle"]');
    await page.waitForSelector("#wp-graph-filters");
    await page.locator('[data-testid="graph-f-risk"]').fill("6");
    await page.click('#wp-graph-filters .wp-seg[aria-label="Filtered-out nodes"] button:has-text("Dim")');
    await page.check('[data-testid="graph-isolated"]');
    await page.screenshot({ path: path.join(OUT, "graph-filter-dark-1024-panel.png"), fullPage: true });
    await page.waitForFunction(() => /[?&]risk=6\b/.test(location.hash) && /[?&]mode=dim\b/.test(location.hash) && /[?&]iso=1\b/.test(location.hash) && /[?&]v=likely_malicious\b/.test(location.hash), null, { timeout: 5000 });
    await waitStatus(page, /^Highlighting/);
    const before = await counts(page);
    const hash = await page.evaluate(() => location.hash);
    assert.ok(!/(\d{1,3}\.){3}\d{1,3}/.test(hash), "no address in the hash");
    await page.click('#wp-graph-filters .wp-seg[aria-label="Filtered-out nodes"] button:has-text("Hide")');
    await waitStatus(page, /^Showing/);
    await page.screenshot({ path: path.join(OUT, "graph-filter-dark-1024-hide.png") });
    assert.deepEqual(errors, []);
    await page.context().close();

    // the reload: the same controls, the same counts, the same hash
    const r2 = await openUi(browser, srv, { hash, width: 1024, height: 640 });
    await r2.page.waitForSelector(".wp-graph canvas", { timeout: 120000 });
    await waitStatus(r2.page, /^Highlighting/);
    assert.deepEqual(await counts(r2.page), before);
    assert.equal(await r2.page.getAttribute('[data-testid="graph-preset-malicious"]', "aria-pressed"), "true");
    assert.match(await r2.page.textContent('[data-testid="graph-filters-toggle"]'), /Filters \(2 active\)/);
    await r2.page.click('[data-testid="graph-filters-toggle"]');
    assert.equal(await r2.page.inputValue('[data-testid="graph-f-risk"]'), "6");
    assert.equal(await r2.page.isChecked('[data-testid="graph-isolated"]'), true);
    await r2.page.waitForTimeout(600);
    assert.deepEqual(hashParams(await r2.page.evaluate(() => location.hash)), hashParams(hash), "the hash round-trips");
    assert.equal(await r2.page.locator(".wp-toast").count(), 0, "a valid link gives no notice");
    assert.deepEqual(r2.errors, []);
    await r2.page.context().close();

    // invalid values: each dropped, the valid ones kept, one notice
    const r3 = await openUi(browser, srv, { hash: "#graph?risk=500&tier=bogus&tl=1.2.3.999&v=likely_malicious&d=9&max=99999&zz=1", width: 1024, height: 640 });
    await r3.page.waitForSelector(".wp-toast", { timeout: 20000 });
    assert.match(await r3.page.textContent(".wp-toasts"), /Some graph filters in the link were not valid and were ignored\./);
    assert.equal(await r3.page.locator(".wp-toast").count(), 1);
    await r3.page.waitForSelector(".wp-graph canvas", { timeout: 120000 });
    await waitStatus(r3.page, /^Showing/);
    assert.equal(await r3.page.getAttribute('[data-testid="graph-preset-malicious"]', "aria-pressed"), "true");
    assert.equal(await r3.page.locator('[data-testid="ip-drawer"]').count(), 0, "no time lapse for a forged address");
    await r3.page.waitForTimeout(600);
    const h3 = await r3.page.evaluate(() => location.hash);
    assert.ok(!/risk=|tier=|tl=|d=|max=|zz=/.test(h3), `invalid keys dropped: ${h3}`);
    assert.match(h3, /v=likely_malicious/);
    assert.deepEqual(r3.errors, []);
    await r3.page.context().close();
  } finally {
    await browser.close();
    await srv.close();
  }
});
