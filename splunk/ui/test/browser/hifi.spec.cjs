// High-fidelity Threat IPs and the per-IP AI fidelity in Chromium (DESIGN.md 30, splunk/DESIGN.md
// 28) on the demo page: the Threat IPs "High fidelity" preset (its note, the Why column, the three
// downloads byte for byte against the Python CLI's exports of the demo report, the disabled state
// with zero rows), the AI fidelity column, the Investigate AI-fidelity card of 198.51.100.160 and
// 203.0.113.150, the Anomalies session panel's "Reaction to failures" lines, the Overview line and
// its Anomalies filter; light, dark and forced colours at 1280, 1440, 1920 and 1280 at 125 % with
// no overflow, spill, overlap, unnamed control or untitled ellipsis; keyboard-only operation of the
// preset and the exports; toasts and localStorage hold no address.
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
const OUT = path.join(__dirname, "out");
const skip = (!pw && "playwright unavailable") || (!fs.existsSync(DEMO_DATA) && "no demo data");
const SIZES = [["1280", 1280, 800], ["1440", 1440, 900], ["1920", 1920, 1080], ["1280z125", 1024, 640]];
const SCOPES = "[data-testid=ips-hifi], [data-testid=inv-aifid], [data-testid=session-react], [data-testid=cls-react]";
const IPV4 = /\b\d{1,3}(?:\.\d{1,3}){3}\b/;
const IPV6 = /\b[0-9a-f]{1,4}(?::[0-9a-f]{0,4}){2,7}\b/i;

/** The Python CLI's export of the demo report (null when Python cannot run here) */
function pyExport(format) {
  for (const py of [process.env.PYTHON, "python3", "python"].filter(Boolean)) {
    try {
      return execFileSync(py, ["-m", "webprint", "ips", "--report", path.join(DEMO_DATA, "report.py.json.gz"), "--config", path.join(DEMO_DATA, "config.json"),
        "--format", format], { cwd: ROOT, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"], timeout: 300000 });
    } catch { /* next */ }
  }
  return null;
}

async function openUi(browser, srv, { theme = "light", width = 1440, height = 900 } = {}) {
  const ctx = await browser.newContext({ viewport: { width, height }, acceptDownloads: true });
  await ctx.addInitScript((t) => { try { localStorage.setItem("webprint:theme", t); if (window.name !== "wp-hifi") { sessionStorage.clear(); window.name = "wp-hifi"; } } catch { /* blocked */ } }, theme);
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

async function hifiPreset(page) {
  await page.click("#tab-ips");
  await page.waitForSelector('[data-testid="ips-view"]');
  await page.click('.wp-seg[aria-label="Show"] button:has-text("High fidelity")');
  await page.waitForSelector('[data-testid="ips-hifi-note"]');
  await page.waitForSelector('[data-testid="ips-why"]');
}

/** Layout problems (as classify.spec.cjs): overflow, spill, overlaps, unnamed controls, untitled ellipses. */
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
  for (const el of root.querySelectorAll("button, input, select, a[href], [role=tab], summary")) {
    if (!visible(el) || el.type === "hidden") continue;
    const nm = (el.getAttribute("aria-label") || el.getAttribute("title") || "").trim() || (["BUTTON", "A", "SUMMARY"].includes(el.tagName) || el.getAttribute("role") ? el.textContent.trim() : "")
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

/** The contrast of an element's text against its first opaque background (WCAG ratio) */
function contrastOf(sel) {
  const el = document.querySelector(sel);
  const rgb = (s) => (s.match(/[\d.]+/g) || []).map(Number);
  const lum = ([r, g, b]) => { const f = (c) => { c /= 255; return c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4; }; return 0.2126 * f(r) + 0.7152 * f(g) + 0.0722 * f(b); };
  let bg = null;
  for (let a = el; a; a = a.parentElement) { const c = rgb(getComputedStyle(a).backgroundColor); if (c.length >= 3 && (c.length < 4 || c[3] > 0.95)) { bg = c; break; } }
  bg = bg || [255, 255, 255];
  const fg = rgb(getComputedStyle(el).color);
  const [l1, l2] = [lum(fg), lum(bg)].sort((x, y) => y - x);
  return (l1 + 0.05) / (l2 + 0.05);
}

const VIEWS = [
  ["ips", hifiPreset],
  ["investigate", async (page) => { await search(page, "203.0.113.150"); await page.waitForSelector('[data-testid="inv-aifid"]'); }],
  ["anomalies", async (page) => {
    await page.click("#tab-anomalies");
    await page.fill('input[aria-label="Filter text"]', "203.0.113.150");
    await page.waitForFunction(() => document.querySelector(".wp-vt .wp-vt-row [role=cell]") && !document.querySelector(".wp-vt .wp-vt-row")?.textContent.startsWith("\u2026"));
    await page.locator(".wp-vt .wp-vt-row").first().click();
    await page.waitForSelector('[data-testid="session-react"]');
  }],
  ["overview", async (page) => { await page.click("#tab-overview"); await page.waitForSelector('[data-testid="cls-react"]'); }],
];

test("High fidelity: preset, Why and AI fidelity columns, downloads equal Python's, card, session lines, Overview link", { skip, timeout: 1800000 }, async () => {
  execFileSync(process.execPath, [path.join(UI, "build.mjs"), "--harness"], { cwd: UI, stdio: "pipe" });
  fs.mkdirSync(OUT, { recursive: true });
  const srv = await serve({ extraRoots: { "/demo-data/": DEMO_DATA } });
  const browser = await launch();
  try {
    const { ctx, page, errors } = await openUi(browser, srv);
    await hifiPreset(page);
    assert.match(await page.textContent('[data-testid="ips-hifi-note"]'), /^1 of \d+ listed addresses have at least two independent strong signal families \(\d+ have one\)\.$/);   // no allow-list applied: no allow-list sentence
    assert.equal(await page.getAttribute(".wp-vt", "aria-rowcount"), "2");
    assert.equal(await page.textContent('[data-testid="ips-why"]'), "telemetryweb");
    const whyTitle = await page.getAttribute('.wp-vt-row [role=cell]:has([data-testid="ips-why"])', "title");
    assert.match(whyTitle, /^Post-compromise telemetry: outcome confirmed by host telemetry on 1 session \(campaign K0020\)\nWeb attack evidence: likely malicious/);
    assert.match(await page.textContent('[data-testid="ips-aifid"]'), /^suspected · low, behaviour only$/);
    // the three downloads, byte for byte against the Python CLI (the run id is the page's in the lookup)
    const got = {};
    for (const f of ["csv", "txt", "lookup"]) {
      const [dl] = await Promise.all([page.waitForEvent("download"), page.click(`[data-testid="ips-hifi-${f}"]`)]);
      const file = path.join(OUT, `hifi-${dl.suggestedFilename()}`);
      await dl.saveAs(file);
      got[f] = { name: dl.suggestedFilename(), text: fs.readFileSync(file, "utf8") };
      await page.waitForSelector(".wp-toast");
      const toasts = await page.$$eval(".wp-toast", (xs) => xs.map((x) => x.textContent));
      assert.ok(toasts.some((t) => /^Exported 1 address/.test(t)), toasts.join(" | "));
      for (const t of toasts) assert.doesNotMatch(t, IPV4, "a toast holds no address");
    }
    const run = got.csv.name.replace(/\.hifi_ips\.csv$/, "");
    assert.match(run, /^[A-Za-z0-9_.:-]+$/);
    assert.equal(got.txt.name, `${run}.hifi_ips.txt`);
    assert.equal(got.lookup.name, "webprint_hifi_ips.csv");
    assert.equal(got.txt.text, "203.0.113.150\n");
    const py = { csv: pyExport("csv"), txt: pyExport("txt"), lookup: pyExport("lookup") };
    if (py.csv !== null) {
      assert.equal(got.csv.text, py.csv, "csv equals the Python export");
      assert.equal(got.txt.text, py.txt, "txt equals the Python export");
      assert.equal(got.lookup.text, py.lookup.replace(/,report,(\S+)\r\n/g, `,${run},$1\r\n`), "lookup equals the Python export (run id aside)");
    } else test.diagnostic("python not available: byte check against the CLI skipped");
    // reasons list (keyboard path) and the caveats
    await page.focus('[data-testid="ips-hifi-reasons"] summary');
    await page.keyboard.press("Enter");
    // the body renders on the toggle event (only an open disclosure is laid out)
    await page.waitForSelector('[data-testid="ips-hifi-reasons"] [data-testid="ips-why-list"]');
    assert.match(await page.textContent('[data-testid="ips-hifi-reasons"]'), /203\.0\.113\.150.*IP list: on the IP list.*Note: CISA hits in client-written categories/s);

    // Investigate: the AI-fidelity card of the two adaptive addresses
    await search(page, "198.51.100.160");
    await page.waitForSelector('[data-testid="inv-aifid"]');
    assert.equal(await page.textContent('[data-testid="aif-head"]'), "AI assistance suspected (low, behaviour only) \u00b7 highest reachable from web logs: medium");
    assert.equal(await page.locator('[data-testid="inv-aifid"] [data-testid="aif-fired"]').count(), 3);
    assert.match(await page.textContent('[data-testid="inv-aifid"]'), /fired.*Pause after failures: median pause 2-4 s after 67 WAF blocks or 403s/s);
    assert.match(await page.textContent('[data-testid="aif-next"]'), /^Next: Medium needs one external corroborator, one of: /);
    assert.match(await page.textContent('[data-testid="inv-aifid"]'), /missing.*AI tooling recorded needs Defender process telemetry/s);
    assert.match(await page.textContent('[data-testid="aif-hifi"]'), /^High fidelity: Does not qualify: [01] of 2 families/);
    assert.match(await page.textContent('[data-testid="aif-note"]'), /^Observed client behaviour; not proof of AI involvement\.$/);
    assert.equal(await page.textContent('[data-testid="aif-tooling"]'), "AI tooling recorded needs host telemetry (Defender) joined to the campaign.");
    await search(page, "203.0.113.150");
    await page.waitForFunction(() => /Qualifies: telemetry, web/.test(document.querySelector('[data-testid="aif-hifi"]')?.textContent || ""));
    assert.match(await page.textContent('[data-testid="aif-hifi"]'), /client-written categories \(string, ua\)/);
    // Defender process telemetry is joined to this address's campaign and recorded no AI tooling
    assert.equal(await page.textContent('[data-testid="aif-tooling"]'), "Host process telemetry is joined for this campaign and recorded no AI tooling.");

    // Anomalies: the session panel's reaction lines
    await VIEWS[2][1](page);
    const sr = await page.textContent('[data-testid="session-react"]');
    assert.match(sr, /Reaction to failures/);
    assert.match(sr, /fired.*Pause after failures: Median pause 2\u20134 s \(74 WAF blocks or 403s/s);
    assert.match(sr, /AI assistance suspected at low from this pattern alone \(behaviour only\)/);
    assert.match(sr, /Rephrased after a WAF block: Rephrased 16 of 35 blocked attempts on 5 routes/);
    assert.match(sr, /Followed an error: Added a new parameter after 6 of 6/);
    assert.match(sr, /not proof of AI involvement/);

    // Overview: the reaction line opens Anomalies filtered to the sessions whose family fired
    await page.click("#tab-overview");
    await page.waitForSelector('[data-testid="cls-react"]');
    assert.match(await page.textContent('[data-testid="cls-react"]'), /^Reaction pattern: \d+ of \d+ assessed sessions \(pause \d+, rephrase \d+, follow \d+\); raised AI suspicion in \d+; AI suspected at low from behaviour only in 2 /);
    await page.click('[data-testid="cls-react-open"]');
    await page.waitForSelector('[data-testid="anom-react-chip"]');

    // localStorage holds no address (every key and value)
    const ls = await page.evaluate(() => Object.entries(localStorage).map(([k, v]) => `${k}=${v}`).join("\n"));
    assert.doesNotMatch(ls, IPV4);
    assert.doesNotMatch(ls, IPV6);
    assert.deepEqual(errors, []);
    await ctx.close();
  } finally { await browser.close(); await srv.close(); }
});

test("High fidelity: keyboard only, zero rows disable the exports", { skip, timeout: 900000 }, async () => {
  fs.mkdirSync(OUT, { recursive: true });
  const srv = await serve({ extraRoots: { "/demo-data/": DEMO_DATA } });
  const browser = await launch();
  try {
    const { ctx, page, errors } = await openUi(browser, srv);
    await page.click("#tab-ips");
    await page.waitForSelector('[data-testid="ips-view"]');
    // keyboard: the Show group's button, then an export button, by Enter and Space only
    await page.focus('.wp-seg[aria-label="Show"] button:has-text("High fidelity")');
    await page.keyboard.press("Enter");
    await page.waitForSelector('[data-testid="ips-hifi-csv"]:not([disabled])');
    assert.equal(await page.getAttribute('.wp-seg[aria-label="Show"] button:has-text("High fidelity")', "aria-pressed"), "true");
    await page.focus('[data-testid="ips-hifi-txt"]');
    const [dl] = await Promise.all([page.waitForEvent("download"), page.keyboard.press("Space")]);
    assert.match(dl.suggestedFilename(), /\.hifi_ips\.txt$/);
    await page.focus('[data-testid="ips-hifi-caveats"] summary');
    await page.keyboard.press("Enter");
    await page.waitForSelector('[data-testid="ips-hifi-caveats"] li');
    assert.equal(await page.$eval('[data-testid="ips-hifi-caveats"]', (d) => d.open), true);
    // a report where no address qualifies: header-only exports, the buttons disabled with the reason
    const rep = JSON.parse(zlib.gunzipSync(fs.readFileSync(path.join(DEMO_DATA, "report.py.json.gz"))).toString("utf8"));
    delete rep.results;
    rep.anomalies = [];
    rep.ips.rows = rep.ips.rows.map((x) => ({ ...x, verdict: null }));
    const file = path.join(OUT, "hifi-none.report.json");
    fs.writeFileSync(file, JSON.stringify(rep));
    await page.click("#tab-data");
    await page.setInputFiles('[data-testid="file-input"]', file);
    await page.waitForFunction(() => /\(read-only\)/.test(document.body.textContent), null, { timeout: 120000 });
    await page.click("#tab-ips");
    await page.click('.wp-seg[aria-label="Show"] button:has-text("High fidelity")');
    await page.waitForSelector('[data-testid="ips-hifi-none"]');
    assert.match(await page.textContent('[data-testid="ips-hifi-note"]'), /^0 of \d+ listed addresses/);
    for (const f of ["csv", "txt", "lookup"]) {
      assert.equal(await page.$eval(`[data-testid="ips-hifi-${f}"]`, (b) => b.disabled), true, f);
      assert.equal(await page.getAttribute(`[data-testid="ips-hifi-${f}"]`, "title"), "no address qualifies");
    }
    assert.deepEqual(errors, []);
    await ctx.close();
  } finally { await browser.close(); await srv.close(); }
});

test("High fidelity and AI fidelity: light, dark and forced colours at 1280-1920 and 125 %, contrast", { skip, timeout: 1800000 }, async () => {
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
          assertClean(await page.evaluate(measure, SCOPES), `${theme} ${key} ${view}`);
          if (key === "1440") await page.screenshot({ path: path.join(OUT, `hifi-${theme}-${view}.png`), fullPage: true });
        }
      }
      // text contrast of the new marks (WCAG AA for small text)
      await VIEWS[1][1](page);
      for (const sel of ['[data-testid="inv-aifid"] .wp-aif-st.fired', '[data-testid="inv-aifid"] .wp-aif-st.missing', '[data-testid="aif-head"] b']) {
        const c = await page.evaluate(contrastOf, sel);
        assert.ok(c >= 4.5, `${theme} ${sel}: contrast ${c.toFixed(2)}`);
      }
      await VIEWS[0][1](page);
      const c = await page.evaluate(contrastOf, ".wp-tag.wp-hifi-fam");
      assert.ok(c >= 4.5, `${theme} family chip: contrast ${c.toFixed(2)}`);
      // forced colours: the state words and family chips keep a visible border in system colours
      if (theme === "light") {
        await page.emulateMedia({ forcedColors: "active" });
        await VIEWS[0][1](page);
        const fc = await page.$eval(".wp-tag.wp-hifi-fam", (x) => { const cs = getComputedStyle(x); return { v: cs.visibility, b: cs.borderTopStyle, w: parseFloat(cs.borderTopWidth) }; });
        assert.equal(fc.v, "visible");
        assert.notEqual(fc.b, "none");
        assert.ok(fc.w >= 1);
        await VIEWS[1][1](page);
        const st = await page.$eval('[data-testid="inv-aifid"] .wp-aif-st', (x) => getComputedStyle(x).borderTopStyle);
        assert.notEqual(st, "none");
        await page.screenshot({ path: path.join(OUT, "hifi-forced.png"), fullPage: true });
        await page.emulateMedia({ forcedColors: "none" });
      }
      assert.deepEqual(errors, [], theme);
      await ctx.close();
    }
  } finally { await browser.close(); await srv.close(); }
});
