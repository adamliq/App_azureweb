// The Workers view and the ARTEX pivots in Chromium (design 0.1.7 section 14, R7, R28, R43) on
// the second demo report (docs/demo/data/agw, synthetic: contoso names, documentation
// addresses): the AGW + ARTEX demo run from the Data tab (parity with the Python report), the
// Workers table, confidence chips with their reasons, the detail, loot and names tables, the
// address filter, the Investigate pivots worker: and name: (addresses, sessions, campaigns, the
// CISA note next to the marks), the Campaigns and Overview entries, "KQL for these workers"
// byte for byte against `webprint kql`, light at 1280, 1440, 1920 and 1280 at 125 %, dark and
// forced colours at 1440, without overflow or unnamed controls, and the canaries: no address or token in
// localStorage, no address in toasts, the URL or the breadcrumbs.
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
const SIZES = [["1280", 1280, 800], ["1440", 1440, 900], ["1920", 1920, 1080], ["1280z125", 1024, 640]];
const IPV4 = /\b\d{1,3}(?:\.\d{1,3}){3}\b/;
const IPV6 = /\b[0-9a-f]{1,4}(?::[0-9a-f]{0,4}){2,7}\b/i;

const agwReport = () => {
  const man = JSON.parse(fs.readFileSync(path.join(AGW, "manifest.json"), "utf8"));
  return { man, text: zlib.gunzipSync(fs.readFileSync(path.join(AGW, man.report.file))).toString("utf8") };
};

async function openUi(browser, srv, { theme = "light", width = 1440, height = 900, forced = false } = {}) {
  const ctx = await browser.newContext({ viewport: { width, height }, acceptDownloads: true, ...(forced ? { forcedColors: "active" } : {}) });
  await ctx.addInitScript((t) => { try { localStorage.setItem("webprint:theme", t); if (window.name !== "wp-workers") { sessionStorage.clear(); window.name = "wp-workers"; } } catch { /* blocked */ } }, theme);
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

/** Run the AGW + ARTEX demo from the Data tab and wait for its parity badge */
async function agwDemo(page) {
  await page.click("#tab-data");
  await page.click('[data-testid="demo-agw"]');
  await page.waitForFunction(() => /AGW \+ ARTEX demo/.test(document.querySelector('[data-testid="parity"]')?.textContent || ""), null, { timeout: 300000 });
  return page.textContent('[data-testid="parity"]');
}

async function search(page, q) {
  await page.evaluate(() => document.activeElement?.blur?.());
  await page.keyboard.press("/");
  const box = page.locator('[data-testid="ip-search"]');
  await box.fill(q);
  await box.press("Enter");
}

/** Overflow, spill and unnamed controls (the classify.spec.cjs checks, without text overlaps) */
function measure() {
  const root = document.querySelector(".wp-root");
  const vw = window.innerWidth;
  const visible = (el) => { const cs = getComputedStyle(el); if (cs.display === "none" || cs.visibility === "hidden" || +cs.opacity === 0) return false; const r = el.getBoundingClientRect(); return r.width > 0 && r.height > 0; };
  const name = (el) => { const s = el.tagName.toLowerCase(); return el.id ? `${s}#${el.id}` : `${s}.${[...el.classList].slice(0, 2).join(".")}`; };
  const clipped = (el, edge) => { for (let a = el.parentElement; a && a !== document.documentElement; a = a.parentElement) { const cs = getComputedStyle(a); if (cs.overflowX !== "visible" && a.getBoundingClientRect().right <= edge + 1) return true; } return false; };
  const out = { scroll: document.documentElement.scrollWidth - vw, beyond: [], unnamed: [] };
  for (const el of [...root.querySelectorAll("*")].filter(visible)) {
    const r = el.getBoundingClientRect();
    if (r.right > vw + 1 && !clipped(el, vw)) out.beyond.push(`${name(el)} right ${Math.round(r.right)}`);
  }
  for (const el of root.querySelectorAll("button, input, select, a[href], [role=tab], summary")) {
    if (!visible(el) || el.type === "hidden") continue;
    const nm = (el.getAttribute("aria-label") || el.getAttribute("title") || "").trim() || (["BUTTON", "A", "SUMMARY"].includes(el.tagName) || el.getAttribute("role") ? el.textContent.trim() : "")
      || (el.labels && [...el.labels].map((l) => l.textContent.trim()).join(" ").trim());
    if (!nm) out.unnamed.push(name(el));
  }
  return out;
}

/** Everything the page keeps outside its memory, for the canary checks */
const stored = (page) => page.evaluate(() => ({
  local: Object.entries(localStorage).map(([k, v]) => `${k}=${v}`).join("\n"),
  session: Object.entries(sessionStorage).filter(([k]) => k !== "webprint:lookup").map(([k, v]) => `${k}=${v}`).join("\n"),
  url: location.href, crumbs: [...document.querySelectorAll(".wp-crumbs, [aria-label=Breadcrumb]")].map((x) => x.textContent).join(" "),
  toasts: [...document.querySelectorAll(".wp-toast")].map((x) => x.textContent).join(" | "),
}));

test("Workers: the AGW demo, the table, filters, pivots, CISA note, KQL bytes equal the CLI, no address stored", { skip, timeout: 1800000 }, async () => {
  execFileSync(process.execPath, [path.join(UI, "build.mjs"), "--harness"], { cwd: UI, stdio: "pipe" });
  fs.mkdirSync(OUT, { recursive: true });
  const { text } = agwReport();
  const report = JSON.parse(text);
  const w0 = report.artex.workers[0];
  const srv = await serve({ extraRoots: { "/demo-data/": DEMO_DATA } });
  const browser = await launch();
  try {
    const { ctx, page, errors } = await openUi(browser, srv);
    const badge = await agwDemo(page);
    assert.match(badge, /identical to the Python engine|Python engine report \(verified\)/, badge);

    // Overview: the ARTEX marks card and the Application Gateway coverage lines
    await page.click("#tab-overview");
    await page.waitForSelector('[data-testid="ov-artex"]');
    assert.match(await page.textContent('[data-testid="ov-artex"]'), new RegExp(`Worker IDs: ${report.artex.workers.length}`));
    assert.match(await page.textContent('[data-testid="coverage-agw-lines"]'), /AGWAccessLogs.*join rate.*Detection: matches were not blocked.*whole seconds/s);
    assert.match(await page.textContent('[data-testid="coverage-smb"]'), /not readable: gap/);

    // the Workers tab after Campaigns
    const tabs = await page.$$eval("[role=tab]", (xs) => xs.map((x) => x.id));
    assert.equal(tabs[tabs.indexOf("tab-campaigns") + 1], "tab-workers");
    await page.click("#tab-workers");
    await page.waitForSelector('[data-testid="workers-table"]');
    const rows = page.locator('[data-testid="workers-table"] tbody tr');
    assert.equal(await rows.count(), report.artex.workers.length);
    assert.match(await rows.first().textContent(), new RegExp(w0.id));
    assert.match(await page.textContent('[data-testid="workers-counts"]'), /worker IDs? \(\d+ strong leads, \d+ leads\)/);
    assert.ok(await page.locator('[data-testid="workers-table"] [data-testid="mark-conf"]').count() >= 1);
    assert.match(await page.textContent('[data-testid="workers-view"]'), /CISA indicators are rule-based and can raise a score; ARTEX marks beside them are leads only/);
    assert.match(await page.textContent('[data-testid="workers-sources"]'), /Application Gateway access \(web\)/);
    assert.ok(await page.locator('[data-testid="names-table"] tbody tr').count() >= 1);
    // select a row (keyboard): the detail
    await rows.first().focus();
    await page.keyboard.press("Enter");
    await page.waitForSelector('[data-testid="workers-detail"]');
    assert.match(await page.textContent('[data-testid="workers-detail"]'), /score \d+:/);

    // the address filter
    await page.fill('[data-testid="workers-ip"]', w0.ips[0]);
    await page.press('[data-testid="workers-ip"]', "Enter");
    await page.waitForSelector('[data-testid="workers-clear"]');
    for (const t of await page.$$eval('[data-testid="workers-table"] tbody tr', (xs) => xs.map((x) => x.textContent))) assert.ok(t.includes(w0.ips[0]) || /\+\d/.test(t), t);
    await page.fill('[data-testid="workers-ip"]', "not-an-ip");
    await page.press('[data-testid="workers-ip"]', "Enter");
    await page.waitForSelector("#workers-ip-err");
    await page.click('[data-testid="workers-clear"]');

    // KQL for these workers, byte for byte against the CLI on the same report
    const [dl] = await Promise.all([page.waitForEvent("download"), page.click('[data-testid="workers-kql-download"]')]);
    const name = dl.suggestedFilename();
    assert.match(name, /^[A-Za-z0-9_.:-]+\.webprint\.kql$/);
    const file = path.join(OUT, `workers-${name}`);
    await dl.saveAs(file);
    await page.waitForFunction(() => [...document.querySelectorAll(".wp-toast")].some((x) => /^KQL file with \d+ quer/.test(x.textContent)));
    const run = name.replace(/\.webprint\.kql$/, "");
    const rp = path.join(OUT, `${run}.json`);
    fs.writeFileSync(rp, text);
    let py = null;
    for (const exe of [process.env.PYTHON, "python3", "python"].filter(Boolean)) {
      try {
        const o = path.join(OUT, `workers-cli-${run}.kql`);
        execFileSync(exe, ["-m", "webprint", "kql", "--report", rp, "--what", "workers", "--tables", "all", "--lookback", "run", "--out", o], { cwd: ROOT, stdio: ["ignore", "ignore", "pipe"], timeout: 300000 });
        py = fs.readFileSync(o, "utf8");
        break;
      } catch { /* next */ }
    }
    if (py !== null) assert.equal(fs.readFileSync(file, "utf8"), py, "the KQL download equals `webprint kql`");
    else test.diagnostic("python not available: KQL byte check skipped");

    // the worker: pivot, from the keyboard (review: Enter on the button pivots, it does not
    // toggle the row)
    await page.locator('[data-testid="workers-pivot"]').first().focus();
    await page.keyboard.press("Enter");
    await page.waitForSelector('[data-testid="inv-mark"]');
    assert.match(await page.textContent('[data-testid="inv-mark-summary"]'), /score \d+/);
    assert.equal(await page.locator('[data-testid="inv-mark-ips"] tbody tr').count(), w0.ips.length);
    assert.ok(await page.locator('[data-testid="inv-mark-sessions"] tbody tr').count() >= 1);
    assert.match(await page.textContent('[data-testid="inv-mark"]'), /CISA indicators are rule-based/);
    // an address from there: its IP card shows the marks and the CISA note
    await page.locator('[data-testid="inv-mark-ip"]').first().click();
    await page.waitForSelector('[data-testid="inv-artex"]');
    assert.match(await page.textContent('[data-testid="inv-artex"]'), new RegExp(w0.id));
    assert.match(await page.textContent('[data-testid="inv-artex"]'), /CISA indicators are rule-based/);
    // the name: pivot and a malformed worker: query
    const cls = report.artex.names.tokens[0].class;
    await search(page, `name:${cls}`);
    await page.waitForSelector('[data-testid="inv-mark"]');
    assert.match(await page.textContent('[data-testid="inv-mark"]'), /Most of an agent's requests carry no name/);
    await search(page, "worker:i386");
    await page.waitForSelector('[data-testid="ip-search-error"]');
    assert.match(await page.textContent('[data-testid="ip-search-error"]'), /common size or CPU name/);

    // the canaries (R7): nothing of the marks or addresses left the page memory
    const s = await stored(page);
    for (const [k, v] of Object.entries(s)) {
      if (k === "url") { assert.doesNotMatch(v.replace(/^https?:\/\/[^/]+/, ""), IPV4, "url"); continue; }
      assert.doesNotMatch(v, IPV4, k);
      if (k === "local") assert.doesNotMatch(v, IPV6, k);
    }
    for (const x of [w0.id, cls]) { assert.ok(!s.local.includes(x), `localStorage holds ${x}`); assert.ok(!s.url.includes(x), `the URL holds ${x}`); }
    assert.deepEqual(errors, []);
    await ctx.close();

    // light, dark and forced colours at four sizes: the Workers view without overflow or unnamed controls
    for (const [theme, forced] of [["light", false], ["dark", false], ["light", true]]) {
      for (const [tag, w, h] of theme === "light" && !forced ? SIZES : SIZES.filter(([t]) => t === "1440")) {
        const o = await openUi(browser, srv, { theme, width: w, height: h, forced });
        await agwDemo(o.page);
        await o.page.click("#tab-workers");
        await o.page.waitForSelector('[data-testid="workers-table"]');
        const m = await o.page.evaluate(measure);
        const where = `workers ${theme}${forced ? " forced" : ""} ${tag}`;
        assert.ok(m.scroll <= 1, `${where}: the page scrolls sideways by ${m.scroll}px`);
        assert.deepEqual(m.beyond, [], `${where}: beyond the viewport`);
        assert.deepEqual(m.unnamed, [], `${where}: controls without a name`);
        if (tag === "1440") await o.page.screenshot({ path: path.join(OUT, `workers-${theme}${forced ? "-forced" : ""}.png`), fullPage: true });
        assert.deepEqual(o.errors, [], where);
        await o.ctx.close();
      }
    }
  } finally { await browser.close(); await srv.close(); }
});
