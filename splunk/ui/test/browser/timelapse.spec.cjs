// The per-IP time lapse in Chromium (time lapse design 1.3) on the demo page: the drawer opens
// from a Threat IPs row and from the Graph selection panel, it is a modal dialog with its own focus
// trap (Esc closes it and focus goes back to the opener), the hash carries only a validated
// address, the chart and the table toggle, playback steps by keyboard and the scrubber says where
// it is, the CSV has a safe name, the Investigate card shows it, reduced motion slows the ticks to
// at least 1.5 s and forced colours open the table first. A second test takes the 1024 x 640 shots
// in light and dark, picks an address of a range in Investigate ("n of N"), reaches the Graph
// panel's button through the Table view (keyboard only), and checks the CSV quoting; a third runs a
// targeted run without a baseline and checks the "not compared" wording. Screenshots go to
// test/browser/out/.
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
const VT = '.wp-vt[aria-label="Top IPs"]';

async function openUi(browser, srv, { theme = "light", width = 1400, height = 1000, hash = "", media = null } = {}) {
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

const settle = (page) => page.waitForFunction((vt) => {
  const rows = [...document.querySelectorAll(`${vt} .wp-vt-row`)];
  return rows.length > 0 && rows.every((r) => !r.textContent.startsWith("\u2026"));
}, VT, { timeout: 60000 });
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
function manifest() { try { return JSON.parse(fs.readFileSync(path.join(DEMO_DATA, "manifest.json"), "utf8")); } catch { return {}; } }
async function search(page, q) {
  await page.evaluate(() => document.activeElement?.blur?.());
  await page.keyboard.press("/");
  const box = page.locator('[data-testid="ip-search"]');
  await box.fill(q);
  await box.press("Enter");
}
/** A minimal RFC 4180 parser: rows of cells */
function parseCsv(t) {
  const rows = []; let row = [], cell = "", q = false;
  for (let i = 0; i < t.length; i++) {
    const c = t[i];
    if (q) { if (c === '"' && t[i + 1] === '"') { cell += '"'; i++; } else if (c === '"') q = false; else cell += c; continue; }
    if (c === '"') q = true; else if (c === ",") { row.push(cell); cell = ""; } else if (c === "\n") { row.push(cell); rows.push(row); row = []; cell = ""; } else if (c !== "\r") cell += c;
  }
  if (cell || row.length) { row.push(cell); rows.push(row); }
  return rows;
}
const inDrawer = (page) => page.evaluate(() => !!document.activeElement?.closest('[data-testid="ip-drawer"]'));

test("time lapse: drawer from Threat IPs, focus trap, hash, chart and table, playback, CSV, Investigate, Graph", { skip, timeout: 900000 }, async () => {
  execFileSync(process.execPath, [path.join(UI, "build.mjs"), "--harness"], { cwd: UI, stdio: "pipe" });
  fs.mkdirSync(OUT, { recursive: true });
  const srv = await serve({ extraRoots: { "/demo-data/": DEMO_DATA } });
  const browser = await launch();
  try {
    const { page, errors } = await openUi(browser, srv);
    await page.click("#tab-ips");
    await settle(page);
    // the row's time lapse button opens the drawer (not Investigate)
    const opener = page.locator(`${VT} .wp-vt-row[aria-rowindex="2"] [data-testid="ips-timelapse"]`);
    assert.equal(await opener.getAttribute("aria-label"), `Time lapse of ${IP}`);
    await opener.click();
    await page.waitForSelector('[data-testid="ip-drawer"] [data-testid="tl-chart"]', { timeout: 60000 });
    assert.equal(await page.evaluate(() => location.hash), `#ips?tl=${IP}`);
    assert.equal(await page.getAttribute('[data-testid="ip-drawer"]', "role"), "dialog");
    assert.equal(await page.getAttribute('[data-testid="ip-drawer"]', "aria-modal"), "true");
    assert.match(await page.textContent("#wp-drawer-title"), new RegExp(`Time lapse ${IP.replace(/\./g, "\\.")}`));
    const tl = page.locator('[data-testid="ip-drawer"] [data-testid="timelapse"]');
    assert.equal(await tl.getAttribute("data-source"), "engine");
    assert.match(await page.getAttribute('[data-testid="tl-chart"]', "aria-label"),
      /^Time lapse of 203\.0\.113\.150: \d+ buckets of 1 minute, [\d,]+ requests, [\d,]+ blocked; the table lists every bucket\.$/);
    assert.match(await page.textContent('[data-testid="ip-drawer"] [data-testid="tl-summary"]'), /801 requests in 1 session/);
    assert.match(await page.textContent('[data-testid="ip-drawer"] [data-testid="tl-notes"]'), /A session counts in the bucket it started in/);
    assert.ok(await inDrawer(page), "focus starts inside the drawer");
    // the focus trap: Tab and Shift+Tab never leave the dialog
    for (let i = 0; i < 30; i++) { await page.keyboard.press("Tab"); assert.ok(await inDrawer(page), `Tab ${i}`); }
    for (let i = 0; i < 6; i++) { await page.keyboard.press("Shift+Tab"); assert.ok(await inDrawer(page), `Shift+Tab ${i}`); }
    // keyboard playback: Step forward twice; the scrubber and the live region say where it is
    await page.locator('[data-testid="ip-drawer"] button[aria-label="Step forward"]').focus();
    await page.keyboard.press("Enter");
    await page.keyboard.press("Enter");
    await page.waitForFunction(() => document.querySelector('[data-testid="ip-drawer"] [data-testid="tl-scrubber"]')?.value === "1", null, { timeout: 10000 });
    const vt = await page.getAttribute('[data-testid="ip-drawer"] [data-testid="tl-scrubber"]', "aria-valuetext");
    assert.match(vt, /^\d\d:\d\d\u2013\d\d:\d\d UTC: [\d,]+ requests, [\d,]+ blocked, \d+ sessions? active$/);
    assert.equal(await page.textContent('[data-testid="ip-drawer"] [data-testid="tl-live"]'), vt);
    assert.equal(await page.inputValue('[data-testid="ip-drawer"] [data-testid="tl-scrubber"]'), "1");
    // Play moves the cursor and Pause stops it
    await page.click('[data-testid="ip-drawer"] [data-testid="tl-play"]');
    // (TL-3) a name that changes (Play / Pause), not a toggle: no aria-pressed
    assert.equal(await page.textContent('[data-testid="ip-drawer"] [data-testid="tl-play"]'), "Pause");
    assert.equal(await page.getAttribute('[data-testid="ip-drawer"] [data-testid="tl-play"]', "aria-pressed"), null);
    await page.waitForFunction(() => Number(document.querySelector('[data-testid="ip-drawer"] [data-testid="tl-scrubber"]')?.value) >= 3, null, { timeout: 20000 });
    await page.click('[data-testid="ip-drawer"] [data-testid="tl-play"]');
    assert.equal(await page.textContent('[data-testid="ip-drawer"] [data-testid="tl-play"]'), "Play");
    assert.match(await page.textContent('[data-testid="ip-drawer"] [data-testid="tl-live"]'), /^Paused at /);
    await page.screenshot({ path: path.join(OUT, "timelapse-light-1440-playing.png") });
    // the bucket size: a coarser step rebins
    await page.selectOption('[data-testid="ip-drawer"] [data-testid="tl-step"]', "3600");
    await page.waitForFunction(() => document.querySelector('[data-testid="ip-drawer"] [data-testid="timelapse"]')?.getAttribute("data-step") === "3600", null, { timeout: 20000 });
    assert.match(await page.textContent('[data-testid="ip-drawer"] [data-testid="tl-notes"]'), /Sessions active is the peak within each bucket/);
    // the table: every bucket with activity; the cursor row is aria-current
    await page.click('[data-testid="ip-drawer"] .wp-seg[aria-label="Time lapse view"] button:has-text("Table")');
    await page.waitForSelector(`[data-testid="ip-drawer"] .wp-vt[aria-label="Time lapse buckets of ${IP}"] .wp-vt-row`);
    await page.locator('[data-testid="ip-drawer"] button[aria-label="Step forward"]').click();
    await page.waitForSelector('[data-testid="ip-drawer"] .wp-vt-row[aria-current="true"]');
    await page.screenshot({ path: path.join(OUT, "timelapse-light-1440-table.png") });
    // CSV: a safe file name, the header row first
    const [dl] = await Promise.all([page.waitForEvent("download"), page.click('[data-testid="ip-drawer"] [data-testid="tl-csv"]')]);
    assert.match(dl.suggestedFilename(), /^[A-Za-z0-9._-]+\.203\.0\.113\.150\.timelapse\.csv$/);
    const csv = fs.readFileSync(await dl.path(), "utf8");
    assert.match(csv, /^Time \(UTC\),Bucket start \(epoch s\),Requests,Blocked,/);
    // Esc closes; focus goes back to the opener; the hash drops tl
    await page.keyboard.press("Escape");
    await page.waitForSelector('[data-testid="ip-drawer"]', { state: "detached" });
    assert.equal(await page.evaluate(() => location.hash), "#ips");
    assert.equal(await page.evaluate(() => document.activeElement?.getAttribute("data-testid")), "ips-timelapse");
    // the Investigate card
    await page.locator(`${VT} .wp-vt-row[aria-rowindex="2"]`).click();
    await page.waitForSelector('#ip-timelapse [data-testid="tl-chart"]', { timeout: 60000 });
    assert.match(await page.textContent("#ip-timelapse"), /Requests and sessions of 203\.0\.113\.150 by the bucket each session started in, 1-minute buckets \(UTC\)\./);
    // the Graph selection panel: a client or session node of the address
    await page.click("#tab-graph");
    await page.waitForSelector(".wp-graph canvas", { timeout: 120000 });
    await page.click('.wp-seg[aria-label="Scope"] button:has-text("One entity")');
    await page.fill('input[aria-label="Scope id"]', `ip:${IP}`);
    await page.click('button:has-text("Draw")');
    await page.waitForFunction(() => /1 client \u00b7 1 session/.test(document.querySelector("main")?.textContent || ""), null, { timeout: 60000 });
    await page.waitForTimeout(1500);
    // the address's one session is the only OUTLIER diamond (--series-2): find it on a screenshot of the canvas and click it
    const box = await page.locator(".wp-graph").boundingBox();
    const at = await findColor(page, box, [0xb4, 0x53, 0x2a]);
    assert.ok(at, "the session node is drawn");
    await page.mouse.click(box.x + at[0], box.y + at[1]);
    const found = await page.waitForSelector('[data-testid="graph-timelapse"]', { timeout: 10000 }).then(() => true, () => false);
    assert.ok(found, "a node of the address offers the time lapse");
    await page.click('[data-testid="graph-timelapse"]');
    await page.waitForSelector('[data-testid="ip-drawer"] [data-testid="timelapse"]', { timeout: 60000 });
    // the graph's own state (its scope) rides along; tl is the one validated address
    assert.equal(await page.evaluate(() => location.hash), `#graph?scope=entity&id=ip%3A${IP}&tl=${IP}`);
    await page.click('[data-testid="ip-drawer-close"]');
    await page.waitForSelector('[data-testid="ip-drawer"]', { state: "detached" });
    assert.equal(await page.evaluate(() => document.activeElement?.getAttribute("data-testid")), "graph-timelapse");
    assert.deepEqual(errors, []);
    await page.context().close();

    // a reload keeps the drawer; a forged address is dropped with one toast
    const r2 = await openUi(browser, srv, { hash: `#ips?tl=${IP}` });
    await r2.page.waitForSelector('[data-testid="ip-drawer"] [data-testid="tl-chart"]', { timeout: 60000 });
    await r2.page.context().close();
    const r3 = await openUi(browser, srv, { hash: "#ips?tl=999.1.1.1" });
    await r3.page.waitForSelector(".wp-toast", { timeout: 20000 });
    assert.match(await r3.page.textContent(".wp-toasts"), /time lapse address in the link was not a valid IP address/);
    assert.equal(await r3.page.locator('[data-testid="ip-drawer"]').count(), 0);
    await r3.page.context().close();

    // reduced motion: ticks of at least 1.5 s, no animation; forced colours: the table first; a narrow window: a full-width sheet
    const r4 = await openUi(browser, srv, { hash: `#ips?tl=${IP}`, media: { reducedMotion: "reduce", forcedColors: "active" }, width: 819, height: 512, theme: "dark" });
    await r4.page.waitForSelector('[data-testid="ip-drawer"] [data-testid="timelapse"]', { timeout: 60000 });
    const t4 = r4.page.locator('[data-testid="ip-drawer"] [data-testid="timelapse"]');
    assert.ok(Number(await t4.getAttribute("data-tick-ms")) >= 1500);
    assert.equal(await t4.getAttribute("data-animation"), "false");
    assert.equal(await r4.page.getAttribute('[data-testid="ip-drawer"] .wp-seg[aria-label="Time lapse view"] button:has-text("Table")', "aria-pressed"), "true");
    const w = await r4.page.evaluate(() => document.querySelector('[data-testid="ip-drawer"]').getBoundingClientRect().width);
    assert.ok(Math.abs(w - 819) <= 1, `full-width sheet below 900 px (${w})`);
    await r4.page.screenshot({ path: path.join(OUT, "timelapse-forced.png") });
    assert.deepEqual(r4.errors, []);
    await r4.page.context().close();
  } finally {
    await browser.close();
    await srv.close();
  }
});

test("time lapse at 1024 x 640 (light and dark), a range in Investigate, the Graph button by keyboard, CSV cells", { skip, timeout: 900000 }, async () => {
  fs.mkdirSync(OUT, { recursive: true });
  const srv = await serve({ extraRoots: { "/demo-data/": DEMO_DATA } });
  const browser = await launch();
  try {
    for (const theme of ["light", "dark"]) {
      for (const [width, height] of [[1024, 640], [1440, 900]]) {
        const { page, errors } = await openUi(browser, srv, { theme, width, height });
        await page.click("#tab-ips");
        await settle(page);
        const opener = page.locator(`${VT} .wp-vt-row[aria-rowindex="2"] [data-testid="ips-timelapse"]`);
        await opener.click();
        await page.waitForSelector('[data-testid="ip-drawer"] [data-testid="tl-chart"] canvas', { timeout: 60000 });
        await page.waitForTimeout(400);
        // below 900 CSS px a full-width sheet; at or above, a 720 px right drawer
        const w = await page.evaluate(() => document.querySelector('[data-testid="ip-drawer"]').getBoundingClientRect().width);
        if (width < 900) assert.ok(Math.abs(w - width) <= 1, `full width (${w})`);
        else assert.ok(w <= 721, `a right drawer (${w})`);
        await page.screenshot({ path: path.join(OUT, `timelapse-${theme}-${width}-chart.png`) });
        await page.locator('[data-testid="ip-drawer"] button[aria-label="Step forward"]').click();
        await page.locator('[data-testid="ip-drawer"] button[aria-label="Step forward"]').click();
        await page.screenshot({ path: path.join(OUT, `timelapse-${theme}-${width}-playing.png`) });
        await page.click('[data-testid="ip-drawer"] .wp-seg[aria-label="Time lapse view"] button:has-text("Table")');
        await page.waitForSelector(`[data-testid="ip-drawer"] .wp-vt[aria-label="Time lapse buckets of ${IP}"] .wp-vt-row`);
        await page.screenshot({ path: path.join(OUT, `timelapse-${theme}-${width}-table.png`) });
        // the CSV: every row has the header's cell count, numbers stay numbers, no cell starts a formula
        if (theme === "light" && width === 1024) {
          const [dl] = await Promise.all([page.waitForEvent("download"), page.click('[data-testid="ip-drawer"] [data-testid="tl-csv"]')]);
          const rows = parseCsv(fs.readFileSync(await dl.path(), "utf8"));
          assert.ok(rows.length > 1, "a header and at least one bucket");
          for (const r of rows) assert.equal(r.length, rows[0].length, `cells: ${r.join("|")}`);
          for (const r of rows.slice(1)) for (const c of r) assert.ok(!/^[=+@\t\r]/.test(c) && !/^-[^\d]/.test(c), `a safe cell: ${c}`);
          const iReq = rows[0].indexOf("Requests");
          assert.ok(iReq > 0);
          assert.ok(rows.slice(1).every((r) => /^(\u2265)?\d+$/.test(r[iReq])), "requests are counts");
        }
        await page.keyboard.press("Escape");
        await page.waitForSelector('[data-testid="ip-drawer"]', { state: "detached" });
        assert.equal(await page.evaluate(() => document.activeElement?.getAttribute("data-testid")), "ips-timelapse");
        assert.deepEqual(errors, []);
        await page.context().close();
      }
    }

    const { page, errors } = await openUi(browser, srv, { width: 1024, height: 640 });
    // Investigate on a range: one address of the range at a time, "n of N listed addresses"
    await search(page, "203.0.113.0/24");
    await page.waitForSelector('#ip-timelapse [data-testid="tl-address"]', { timeout: 60000 });
    const opts = await page.$$eval('#ip-timelapse [data-testid="tl-address"] option', (os) => os.map((o) => o.value));
    assert.ok(opts.length >= 1 && opts.length <= 50);
    for (const a of opts) assert.match(a, /^203\.0\.113\.\d{1,3}$/);
    assert.match(await page.textContent("#ip-timelapse"), new RegExp(`${opts.length} of [\\d,]+ listed addresses in the range`));
    await page.waitForSelector('#ip-timelapse [data-testid="timelapse"]', { timeout: 60000 });
    if (opts.length > 1) {
      await page.selectOption('#ip-timelapse [data-testid="tl-address"]', opts[1]);
      await page.waitForFunction((a) => (document.querySelector('#ip-timelapse [data-testid="tl-chart"]')?.getAttribute("aria-label") || "").startsWith(`Time lapse of ${a}:`), opts[1], { timeout: 60000 });
    }
    // the Graph selection panel, by keyboard: one entity, the Table view, Enter on its session row
    await page.click("#tab-graph");
    await page.waitForSelector('[data-testid="graph-status"]', { timeout: 120000 });
    await page.click('.wp-seg[aria-label="Scope"] button:has-text("One entity")');
    await page.fill('input[aria-label="Scope id"]', `ip:${IP}`);
    await page.click('button:has-text("Draw")');
    await page.waitForFunction(() => /1 client \u00b7 1 session/.test(document.querySelector("main")?.textContent || ""), null, { timeout: 60000 });
    await page.click('.wp-seg[aria-label="Show as"] button:has-text("Table")');
    await page.waitForSelector('.wp-vt[aria-label="Graph nodes"] .wp-vt-row');
    const rows = page.locator('.wp-vt[aria-label="Graph nodes"] .wp-vt-row');
    const n = await rows.count();
    let found = false;
    for (let i = 0; i < n && !found; i++) {
      await rows.nth(i).focus();
      await page.keyboard.press("Enter");
      found = await page.waitForSelector('[data-testid="graph-timelapse"]', { timeout: 1500 }).then(() => true, () => false);
    }
    assert.ok(found, "a node of the address offers the time lapse");
    assert.equal(await page.getAttribute('[data-testid="graph-timelapse"]', "aria-label"), `Time lapse of ${IP}`);
    await page.focus('[data-testid="graph-timelapse"]');
    await page.keyboard.press("Enter");
    await page.waitForSelector('[data-testid="ip-drawer"] [data-testid="timelapse"]', { timeout: 60000 });
    assert.ok(await inDrawer(page), "focus moves into the drawer");
    await page.keyboard.press("Escape");
    await page.waitForSelector('[data-testid="ip-drawer"]', { state: "detached" });
    assert.equal(await page.evaluate(() => document.activeElement?.getAttribute("data-testid")), "graph-timelapse");
    assert.ok(!/tl=/.test(await page.evaluate(() => location.hash)), "closing drops tl from the hash");
    assert.deepEqual(errors, []);
    await page.context().close();
  } finally {
    await browser.close();
    await srv.close();
  }
});

test("time lapse in a targeted run without a baseline: seen before is not compared", { skip: skip || (!manifest().target_report_cold && "the demo data has no target_report_cold"), timeout: 900000 }, async () => {
  const man = manifest();
  const srv = await serve({ extraRoots: { "/demo-data/": DEMO_DATA } });
  const browser = await launch();
  try {
    const ctx = await browser.newContext({ viewport: { width: 1400, height: 1000 } });
    await ctx.addInitScript(() => { try { localStorage.setItem("webprint:theme", "light"); sessionStorage.clear(); } catch { /* blocked */ } });
    await ctx.route(/baseline(_extras)?\.wpir\.csv\.gz$/, (route) => route.abort());
    const page = await ctx.newPage();
    const errors = [];
    page.on("pageerror", (e) => errors.push(`pageerror: ${e}`));
    page.on("console", (m) => { if (m.type() === "error" && !/Failed to load resource|ERR_FAILED/.test(m.text())) errors.push(`console: ${m.text()}`); });
    await page.goto(`${srv.url}/test/browser/dist/index.html`);
    await page.waitForFunction(() => window.__webprintReady || window.__webprintError, null, { timeout: 180000 });
    await page.waitForSelector('[data-testid="parity"]', { timeout: 300000 });
    await page.click("#tab-data");
    const card = page.locator('[data-testid="target-card"]');
    await card.waitFor();
    await card.locator('[data-testid="target-ips"]').fill(man.target_report_cold.query.join(", "));
    await card.locator('[data-testid="target-analyse"]').click();
    await page.waitForSelector('[data-testid="target-banner-nobaseline"]', { timeout: 300000 });
    await page.click("#tab-ips");
    await settle(page);
    await page.locator(`${VT} .wp-vt-row[aria-rowindex="2"] [data-testid="ips-timelapse"]`).click();
    await page.waitForSelector('[data-testid="ip-drawer"] [data-testid="timelapse"]', { timeout: 60000 });
    assert.equal(await page.getAttribute('[data-testid="ip-drawer"] [data-testid="timelapse"]', "data-source"), "engine");
    assert.match(await page.textContent('[data-testid="ip-drawer"] [data-testid="tl-notes"]'), /Seen before: not compared \(run without a baseline\)\./);
    await page.screenshot({ path: path.join(OUT, "timelapse-light-1400-nobaseline.png") });
    await page.keyboard.press("Escape");
    await page.waitForSelector('[data-testid="ip-drawer"]', { state: "detached" });
    assert.deepEqual(errors, []);
    await ctx.close();
  } finally {
    await browser.close();
    await srv.close();
  }
});
