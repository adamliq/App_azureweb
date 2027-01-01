// UI audit capture: every view of the installed app in Splunk Web, in light and dark, at the
// analysts' window sizes (and 125% zoom), plus the interesting states, with DOM measurements
// (clipped text, horizontal overflow, overlapping text, unnamed controls, console errors).
//
//   OUT=<dir> REPORT=<report.json> CONFIG=<config.json> node splunk/ui/test/browser/ui_audit.cjs
//
// Environment: BASE (https://localhost:8000), SPLUNK_USER (admin), SPLUNK_PASSWORD
// (Webprint-test-1), VIEWPORTS (comma list of keys, default all: 1920x1080,1440x900,1280x720,
// 1280x720z125), THEMES (light,dark; add forced for forced colours over light), ONLY (comma list of view names to capture), NO_BUMP=1 to
// skip the Splunk Web static cache bump. Writes OUT/<view>-<state>-<theme>-<WxH>.png,
// OUT/dom.json (all measurements), OUT/dom_summary.txt and OUT/shots.json.
"use strict";
const fs = require("node:fs");
const path = require("node:path");

const UI = path.join(__dirname, "..", "..");
const pw = require(path.join(UI, "node_modules/playwright"));

const SCRATCH = "/tmp/claude-0/s/345889105001/scratchpad";
const BASE = process.env.BASE || "https://localhost:8000";
const OUT = process.env.OUT || process.argv[2] || path.join(SCRATCH, "uiaudit/before");
const REPORT = process.env.REPORT || path.join(SCRATCH, "wp/e2e/report_spl_py.json");
const CONFIG = process.env.CONFIG || path.join(SCRATCH, "wp/e2e/synth/config.json");
const APP = `${BASE}/en-US/app/webprint/webprint`;
const ALL_VP = {
  "1920x1080": { width: 1920, height: 1080, dsf: 1 },
  "1440x900": { width: 1440, height: 900, dsf: 1 },
  "1280x720": { width: 1280, height: 720, dsf: 1 },
  "1280x720z125": { width: 1024, height: 576, dsf: 1.25 },
};
const VPS = (process.env.VIEWPORTS || Object.keys(ALL_VP).join(",")).split(",").filter((k) => ALL_VP[k]);
const THEMES = (process.env.THEMES || "light,dark").split(",").filter(Boolean);
const ONLY = process.env.ONLY ? new Set(process.env.ONLY.split(",")) : null;
fs.mkdirSync(OUT, { recursive: true });

const shots = [];
const dom = [];
const consoleErrors = [];
const log = (...a) => console.log("[ui_audit]", ...a);

async function login(ctx) {
  const page = await ctx.newPage();
  await page.goto(`${BASE}/en-US/account/login`);
  await page.fill("#username", process.env.SPLUNK_USER || "admin");
  await page.fill("#password", process.env.SPLUNK_PASSWORD || "Webprint-test-1");
  await Promise.all([page.waitForNavigation(), page.click("input[type=submit]")]);
  if (!process.env.NO_BUMP) {
    // Splunk Web caches static files per app build; bump so a freshly copied bundle is served
    await page.goto(`${BASE}/en-US/_bump`);
    if (await page.locator("input[type=submit]").count()) await Promise.all([page.waitForLoadState(), page.click("input[type=submit]")]);
  }
  await page.close();
}

function watch(page, label) {
  page.on("pageerror", (e) => consoleErrors.push({ ctx: label, text: `pageerror: ${e.message}` }));
  page.on("console", (m) => {
    if (m.type() === "error" && !/favicon/i.test(m.text())) consoleErrors.push({ ctx: label, text: `console: ${m.text().slice(0, 300)}` });
  });
}

async function openApp(page) {
  await page.goto(`${APP}?audit=${Date.now()}#overview`);
  await page.waitForFunction(() => window.__webprintReady || window.__webprintError, null, { timeout: 180000 });
  const err = await page.evaluate(() => window.__webprintError || null);
  if (err) throw new Error(`the page did not start: ${err}`);
}

async function setTheme(page, theme0) {
  // "forced": forced colours (Windows high contrast) over the light theme (design 0.1.7 R43)
  const theme = theme0 === "forced" ? "light" : theme0;
  await page.emulateMedia({ forcedColors: theme0 === "forced" ? "active" : "none" });
  const cur = await page.evaluate(() => document.querySelector(".wp-root")?.getAttribute("data-theme"));
  if (cur !== theme) await page.click('button[title="Light or dark theme"]');
  await page.waitForFunction((t) => document.querySelector(".wp-root")?.getAttribute("data-theme") === t, theme);
  await page.waitForTimeout(300);
}

async function quiet(page, ms = 900) {
  await page.waitForFunction(() => !document.querySelector("main")?.textContent.includes("Loading\u2026"), null, { timeout: 120000 }).catch(() => {});
  await page.waitForFunction(() => !document.querySelector(".wp-progress:not(.end)"), null, { timeout: 300000 }).catch(() => {});
  await page.waitForTimeout(ms);
}

async function dismissToasts(page) {
  for (let i = 0; i < 5; i++) {
    const n = await page.evaluate(() => { const t = document.querySelectorAll(".wp-toast"); t.forEach((el) => el.click()); return t.length; });
    if (!n) break;
    await page.waitForTimeout(120);
  }
}

/** Measurements of the current page (runs in the browser). */
function measure() {
  const root = document.querySelector(".wp-root") || document.body;
  const vw = window.innerWidth;
  const sel = (el) => {
    const one = (e) => {
      if (!e || e.nodeType !== 1) return "";
      let s = e.tagName.toLowerCase();
      if (e.id) return `${s}#${e.id}`;
      const cls = [...e.classList].filter((c) => !/^(on|active)$/.test(c)).slice(0, 2);
      if (cls.length) s += `.${cls.join(".")}`;
      const al = e.getAttribute("aria-label");
      if (al) s += `[aria-label="${al.slice(0, 30)}"]`;
      return s;
    };
    const parts = [];
    let e = el;
    for (let i = 0; i < 3 && e && e !== root; i++) { parts.unshift(one(e)); e = e.parentElement; }
    return parts.join(" > ");
  };
  const txt = (el) => (el.textContent || "").replace(/\s+/g, " ").trim().slice(0, 60);
  const visible = (el) => {
    const cs = getComputedStyle(el);
    if (cs.display === "none" || cs.visibility === "hidden" || +cs.opacity === 0) return false;
    const r = el.getBoundingClientRect();
    return r.width > 0 && r.height > 0;
  };
  /** Visible rect of el after its overflow-clipping ancestors (null when fully clipped). */
  const clipRect = (el, r, self = false) => {
    let x0 = r.left, y0 = r.top, x1 = r.right, y1 = r.bottom;
    for (let a = self ? el : el.parentElement; a && a !== document.documentElement; a = a.parentElement) {
      const cs = getComputedStyle(a);
      if (cs.overflowX !== "visible" || cs.overflowY !== "visible") {
        const ar = a.getBoundingClientRect();
        if (cs.overflowX !== "visible") { x0 = Math.max(x0, ar.left); x1 = Math.min(x1, ar.right); }
        if (cs.overflowY !== "visible") { y0 = Math.max(y0, ar.top); y1 = Math.min(y1, ar.bottom); }
      }
      if (x1 <= x0 || y1 <= y0) return null;
    }
    return { left: x0, top: y0, right: x1, bottom: y1 };
  };
  const out = { vw, docScrollWidth: document.documentElement.scrollWidth, clipped: [], beyond: [], overlaps: [], unnamed: [] };
  const all = [...root.querySelectorAll("*")].filter(visible);
  // clipped text
  for (const el of all) {
    if (el.scrollWidth <= el.clientWidth + 1 || !el.textContent.trim()) continue;
    const cs = getComputedStyle(el);
    const ell = cs.textOverflow === "ellipsis";
    if (!(ell || cs.overflowX === "hidden" || cs.overflowX === "clip")) continue;
    if (el.classList.contains("wp-vt")) continue;
    out.clipped.push({ sel: sel(el), text: txt(el), scrollW: el.scrollWidth, clientW: el.clientWidth, ellipsis: ell, title: !!el.getAttribute("title") || !!el.closest("[title]") });
  }
  // beyond the viewport, not clipped by an ancestor (outermost only)
  const flagged = new Set();
  for (const el of all) {
    const r = el.getBoundingClientRect();
    if (r.right <= vw + 1) continue;
    const c = clipRect(el, r);
    if (!c || c.right <= vw + 1) continue;
    if (el.parentElement && flagged.has(el.parentElement)) { flagged.add(el); continue; }
    flagged.add(el);
    out.beyond.push({ sel: sel(el), right: Math.round(r.right), width: Math.round(r.width), text: txt(el).slice(0, 40) });
  }
  // content spilling out of its card (not clipped by anything up to the card)
  out.spill = [];
  for (const cardEl of root.querySelectorAll("section.wp-card")) {
    const cr = cardEl.getBoundingClientRect();
    const seen = new Set();
    for (const el of cardEl.querySelectorAll("*")) {
      if (out.spill.length >= 30) break;
      if ([...seen].some((x) => x.contains(el)) || !visible(el)) continue;
      const r = el.getBoundingClientRect();
      if (r.right <= cr.right + 1 && r.left >= cr.left - 1) continue;
      let clipped = false;
      for (let a = el.parentElement; a && a !== cardEl; a = a.parentElement) {
        const cs = getComputedStyle(a);
        if (cs.overflowX !== "visible") { const ar = a.getBoundingClientRect(); if (ar.right <= cr.right + 1) { clipped = true; break; } }
      }
      if (clipped) continue;
      seen.add(el);
      out.spill.push({ sel: sel(el), card: (cardEl.querySelector("h2")?.textContent || "").slice(0, 40), by: Math.round(r.right - cr.right), width: Math.round(r.width), cardWidth: Math.round(cr.width) });
    }
  }
  // overlapping text (leaf text nodes)
  const boxes = [];
  const walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT);
  for (let n = walker.nextNode(); n && boxes.length < 4000; n = walker.nextNode()) {
    if (!n.nodeValue.trim()) continue;
    const p = n.parentElement;
    if (!p || !visible(p) || p.closest("svg, canvas, option, select, script, style")) continue;
    // the body of a closed <details> is not painted
    const det = p.closest("details");
    if (det && !det.open && !p.closest("summary")) continue;
    const range = document.createRange();
    range.selectNodeContents(n);
    for (const r of range.getClientRects()) {
      if (r.width < 2 || r.height < 2) continue;
      const c = clipRect(p, r, true);
      if (!c || c.right - c.left < 2 || c.bottom - c.top < 2) continue;
      if (c.bottom < 0 || c.top > window.innerHeight) continue;
      // covered by something else (a sticky header, a dialog): not visible, so it cannot collide
      const hit = document.elementFromPoint((c.left + c.right) / 2, (c.top + c.bottom) / 2);
      if (hit && !(p.contains(hit) || hit.contains(p))) continue;
      boxes.push({ n, p, r: c, t: n.nodeValue.trim().slice(0, 40) });
    }
  }
  boxes.sort((a, b) => a.r.top - b.r.top);
  for (let i = 0; i < boxes.length && out.overlaps.length < 40; i++) {
    const a = boxes[i];
    for (let j = i + 1; j < boxes.length && boxes[j].r.top < a.r.bottom; j++) {
      const b = boxes[j];
      if (a.n === b.n) continue;
      const w = Math.min(a.r.right, b.r.right) - Math.max(a.r.left, b.r.left);
      const h = Math.min(a.r.bottom, b.r.bottom) - Math.max(a.r.top, b.r.top);
      if (w < 2 || h < 3) continue;
      // which one paints on top at the intersection; skip when a covers b completely (e.g. a popup over the page)
      const cx = Math.max(a.r.left, b.r.left) + w / 2, cy = Math.max(a.r.top, b.r.top) + h / 2;
      const top = document.elementFromPoint(cx, cy);
      if (top && !(a.p.contains(top) || b.p.contains(top) || top.contains(a.p) || top.contains(b.p))) continue;
      out.overlaps.push({ a: sel(a.p), at: a.t, b: sel(b.p), bt: b.t, w: Math.round(w), h: Math.round(h), x: Math.round(cx), y: Math.round(cy) });
      if (out.overlaps.length >= 40) break;
    }
  }
  // controls without accessible names
  for (const el of root.querySelectorAll("button, input, select, textarea, [role=button], [role=tab], a[href]")) {
    if (!visible(el) || el.type === "hidden") continue;
    const name = (el.getAttribute("aria-label") || "").trim() || (el.getAttribute("title") || "").trim()
      || (el.getAttribute("aria-labelledby") && document.getElementById(el.getAttribute("aria-labelledby"))?.textContent.trim())
      || (["BUTTON", "A"].includes(el.tagName) || el.getAttribute("role") ? el.textContent.trim() : "")
      || (el.labels && [...el.labels].map((l) => l.textContent.trim()).join(" ").trim())
      || (el.type === "submit" || el.type === "button" ? el.value : "");
    if (!name) out.unnamed.push({ sel: sel(el), placeholder: el.getAttribute("placeholder") || "" });
  }
  return out;
}

async function shoot(page, { view, state = "default", theme, vp, fullPage = false, measureIt = true }) {
  await dismissToasts(page);
  await page.waitForTimeout(150);
  const file = `${view}-${state}-${theme}-${vp}${fullPage ? "-full" : ""}.png`;
  await page.screenshot({ path: path.join(OUT, file), fullPage });
  const v = ALL_VP[vp] || {};
  shots.push({ file, view, state, theme, viewport: `${vp}${v.dsf && v.dsf !== 1 ? ` (${v.width}x${v.height} CSS @${v.dsf})` : ""}${fullPage ? " fullPage" : ""}` });
  if (measureIt && !fullPage) {
    try {
      const m = await page.evaluate(measure);
      dom.push({ view, state, theme, vp, ...m });
    } catch (e) { dom.push({ view, state, theme, vp, error: e.message }); }
  }
  log(file);
}

const want = (v) => !ONLY || ONLY.has(v);
const card = (page, re) => page.locator("section.wp-card", { has: page.locator("h2", { hasText: re }) });

async function loadReport(page, onProgress) {
  await page.click("#tab-data");
  await page.setInputFiles('[data-testid="file-input"]', { name: "webprint-config.json", mimeType: "application/json", buffer: fs.readFileSync(CONFIG) });
  await page.waitForSelector(".wp-toast:has-text('webprint-config.json')", { timeout: 30000 }).catch(() => {});
  await page.setInputFiles('[data-testid="file-input"]', { name: path.basename(REPORT), mimeType: "application/json", buffer: fs.readFileSync(REPORT) });
  if (onProgress) {
    const p = await page.waitForSelector(".wp-progress", { timeout: 1500 }).catch(() => null);
    if (p) await onProgress().catch((e) => log("progress shot failed", e.message));
    else log("the import finished before a progress panel could be captured");
  }
  const name = path.basename(REPORT);
  await page.waitForFunction((n) => (document.querySelector('[data-testid="pills"]')?.textContent || "").includes(n), name, { timeout: 300000 });
  await quiet(page, 500);
}

/** Click (real pointer input) on a spiral from the graph's centre until sigma reports a node. */
async function selectGraphNode(page) {
  const box = await page.locator(".wp-graph").boundingBox();
  if (!box) return false;
  const cx = box.x + box.width / 2, cy = box.y + Math.min(box.height, 576) / 2;
  const pts = [[cx, cy]];
  for (let d = 12; pts.length < 160 && d < Math.max(box.width, box.height) / 2; d += 12) {
    const n = Math.max(6, Math.round((2 * Math.PI * d) / 24));
    for (let k = 0; k < n; k++) {
      const x = cx + d * Math.cos((2 * Math.PI * k) / n), y = cy + d * Math.sin((2 * Math.PI * k) / n);
      if (x > box.x + 6 && x < box.x + box.width - 6 && y > box.y + 6 && y < box.y + box.height - 6) pts.push([x, y]);
    }
  }
  for (const [x, y] of pts.slice(0, 160)) {
    await page.mouse.click(x, y);
    // past sigma's double-click window, so two clicks never open a session
    await page.waitForTimeout(330);
    if (await page.locator(".wp-graph-info").count()) { await page.mouse.move(box.x + 2, box.y + 2); return true; }
  }
  return false;
}

async function captureAll(page, theme, vp) {
  const s = (view, state, extra = {}) => shoot(page, { view, state, theme, vp, ...extra });
  if (want("overview")) { await page.click("#tab-overview"); await quiet(page, 1500); await s("overview", "default"); }
  if (want("anomalies")) {
    await page.click("#tab-anomalies"); await quiet(page);
    await page.locator(".wp-vt .wp-vt-row").first().click();
    await page.waitForFunction(() => /Fingerprint|Signals|Recommended/.test(document.querySelector("main")?.textContent || ""), null, { timeout: 60000 }).catch(() => {});
    await page.evaluate(() => document.querySelectorAll(".wp-vt").forEach((el) => { el.scrollLeft = 0; }));
    await quiet(page, 700);
    await s("anomalies", "toprow");
    for (const [state, q] of [["apim", "contoso-apim"], ["appservice", "192.0.2.150"]]) {
      await page.fill('input[aria-label="Filter text"]', q);
      await page.waitForTimeout(600);
      const row = page.locator(".wp-vt .wp-vt-row").first();
      if (await row.count()) {
        await row.click();
        await quiet(page, 900);
        await s("anomalies", state);
      } else log(`no ${state} row`);
    }
    await page.fill('input[aria-label="Filter text"]', "");
  }
  if (want("patterns")) {
    await page.click("#tab-patterns"); await quiet(page);
    await s("patterns", "library");
    // select the first library row by a non-link cell, then its first matching session
    const row = page.locator(".wp-vt[aria-label='Pattern library'] .wp-vt-row").first();
    if (await row.count()) {
      await row.locator("[role=cell]").nth(2).click();
      await quiet(page, 800);
      const srow = page.locator(".wp-vt[aria-label='Matching sessions'] .wp-vt-row").first();
      if (await srow.count()) { await srow.click(); await quiet(page, 800); }
      await s("patterns", "library-selected");
    }
    await page.click('.wp-seg button:has-text("Archetype map")');
    await page.waitForSelector(".wp-mapwrap canvas", { timeout: 120000 }).catch(() => {});
    await quiet(page, 2500);
    await s("patterns", "archetype-map");
    await page.click('.wp-seg button:has-text("Emerging, vanished, drift")'); await quiet(page);
    await s("patterns", "emerging");
    await page.click('.wp-seg button:has-text("Motifs")'); await quiet(page);
    await s("patterns", "motifs");
  }
  if (want("campaigns")) {
    await page.click("#tab-campaigns"); await quiet(page, 1500);
    await s("campaigns", "list");
    const id = BEST_CAMPAIGN;
    if (id) {
      await page.locator(".wp-vt .wp-vt-row", { hasText: id }).first().click();
      const kc = card(page, new RegExp(`Campaign ${id}`));
      await kc.waitFor({ timeout: 30000 });
      await kc.scrollIntoViewIfNeeded();
      await page.evaluate(() => window.scrollBy(0, -80));
      await quiet(page, 900);
      await s("campaigns", "detail");
      await page.evaluate(() => window.scrollTo(0, 0));
    }
  }
  if (want("workers")) {
    // Workers (design 0.1.7 section 14): the nav entry after Campaigns, the table or its empty
    // state, a selected worker's detail
    await page.click("#tab-workers"); await quiet(page, 1200);
    await s("workers", (await page.locator('[data-testid="workers-empty"]').count()) ? "empty-marks" : "list");
    const row = page.locator('[data-testid="workers-table"] tbody tr').first();
    if (await row.count()) { await row.click(); await quiet(page, 500); await s("workers", "detail"); }
    await page.evaluate(() => window.scrollTo(0, 0));
  }
  if (want("ips")) {
    // Threat IPs (splunk/DESIGN.md 23.10): the tab, a filtered table, the Azure resources card
    await page.click("#tab-ips"); await quiet(page, 1500);
    await page.waitForSelector('[data-testid="ips-tiles"]', { timeout: 60000 }).catch(() => {});
    await s("ips", "default");
    await page.click('.wp-ips .wp-seg button:has-text("Likely malicious")').catch(() => {});
    await quiet(page, 700);
    await s("ips", "malicious");
    await page.click('.wp-ips .wp-seg button:has-text("All")').catch(() => {});
    const res = page.locator("#ips-resources");
    if (await res.count()) {
      await res.scrollIntoViewIfNeeded(); await page.evaluate(() => window.scrollBy(0, -80)); await quiet(page, 700);
      await s("ips", "resources");
    } else log("no Azure resources card");
    await page.evaluate(() => window.scrollTo(0, 0));
  }
  if (want("graph")) {
    await page.click("#tab-graph"); await quiet(page, 1000);
    await page.waitForFunction(() => document.querySelector("main canvas, main table"), null, { timeout: 120000 }).catch(() => {});
    await page.waitForTimeout(4000);
    await s("graph", "default");
    if (await selectGraphNode(page)) { await page.waitForTimeout(500); await s("graph", "node-selected"); } else log("no graph node hit");
  }
  if (want("investigate")) {
    // the header search (splunk/DESIGN.md 22.8): an attacker of the synthetic estate, then a bad query
    const q = process.env.INVESTIGATE || "203.0.113.150";
    await page.evaluate(() => document.activeElement?.blur?.());
    await page.keyboard.press("/");
    await page.fill('[data-testid="ip-search"]', q);
    await page.press('[data-testid="ip-search"]', "Enter");
    await page.waitForSelector('[data-testid="inv-summary"], [data-testid="inv-notfound"]', { timeout: 60000 }).catch(() => {});
    await quiet(page, 900);
    await s("investigate", "ip");
    const met = page.locator('[data-testid="ip-metrics"]');
    if (await met.count()) {
      await met.scrollIntoViewIfNeeded(); await page.evaluate(() => window.scrollBy(0, -80)); await quiet(page, 500);
      await s("investigate", "metrics");
      await page.evaluate(() => window.scrollTo(0, 0));
    } else log("no Metrics card");
    const row = page.locator('.wp-vt[aria-label="Sessions of the search"] .wp-vt-row').first();
    if (await row.count()) { await row.click(); await quiet(page, 900); await s("investigate", "session"); }
    await page.fill('[data-testid="ip-search"]', "999.1.1.1");
    await page.press('[data-testid="ip-search"]', "Enter");
    await page.waitForTimeout(300);
    await s("investigate", "invalid");
    await page.press('[data-testid="ip-search"]', "Escape");
  }
  if (want("data")) { await page.click("#tab-data"); await quiet(page); await s("data", "default"); }
  if (want("settings")) {
    await page.click("#tab-settings"); await quiet(page); await page.evaluate(() => window.scrollTo(0, 0)); await s("settings", "default");
    // a long-running job panel: the benchmark re-run (only once, at 1440 light)
    if (vp === "1440x900" && theme === "light") {
      const b = page.locator("button:has-text('Re-run benchmark')");
      if (await b.count() && await b.isEnabled()) {
        await b.click();
        if (await page.waitForSelector(".wp-progress", { timeout: 3000 }).catch(() => null)) {
          await page.waitForTimeout(400);
          await shoot(page, { view: "settings", state: "progress", theme, vp });
        } else log("no progress panel for the benchmark");
        await quiet(page, 500);
      }
    }
  }
}

let BEST_CAMPAIGN = null;

(async () => {
  const report = JSON.parse(fs.readFileSync(REPORT, "utf8"));
  BEST_CAMPAIGN = (report.campaigns || []).map((c) => ({ id: c.id, n: (c.kill_chain?.stages || []).length, full: !!c.kill_chain?.full_chain }))
    .sort((a, b) => (b.full - a.full) || (b.n - a.n))[0]?.id || null;
  const browser = await pw.chromium.launch({ headless: true });
  const groups = [...new Set(VPS.map((k) => ALL_VP[k].dsf))];
  for (const dsf of groups) {
    const keys = VPS.filter((k) => ALL_VP[k].dsf === dsf);
    const first = ALL_VP[keys.includes("1440x900") ? "1440x900" : keys[0]];
    const ctx = await browser.newContext({ ignoreHTTPSErrors: true, viewport: { width: first.width, height: first.height }, deviceScaleFactor: dsf, colorScheme: "light" });
    await login(ctx);
    const page = await ctx.newPage();
    watch(page, `dsf${dsf}`);
    await openApp(page);
    await setTheme(page, "light");
    await loadReport(page, dsf === 1 ? () => shoot(page, { view: "data", state: "progress", theme: "light", vp: keys.includes("1440x900") ? "1440x900" : keys[0] }) : null);
    // full-page captures of the long views at 1440 light
    if (keys.includes("1440x900") && THEMES.includes("light")) {
      await page.setViewportSize({ width: 1440, height: 900 });
      if (want("overview")) { await page.click("#tab-overview"); await quiet(page, 1500); await shoot(page, { view: "overview", state: "default", theme: "light", vp: "1440x900", fullPage: true }); }
      if (want("anomalies")) {
        await page.click("#tab-anomalies"); await quiet(page);
        await page.locator(".wp-vt .wp-vt-row").first().click(); await quiet(page, 900);
        await page.evaluate(() => document.querySelectorAll(".wp-vt").forEach((el) => { el.scrollLeft = 0; }));
        await page.waitForTimeout(300);
        await shoot(page, { view: "anomalies", state: "toprow", theme: "light", vp: "1440x900", fullPage: true });
      }
      if (want("ips")) {
        await page.click("#tab-ips"); await quiet(page, 1500);
        await shoot(page, { view: "ips", state: "default", theme: "light", vp: "1440x900", fullPage: true });
      }
      if (want("campaigns") && BEST_CAMPAIGN) {
        await page.click("#tab-campaigns"); await quiet(page, 1000);
        await page.locator(".wp-vt .wp-vt-row", { hasText: BEST_CAMPAIGN }).first().click(); await quiet(page, 1200);
        await shoot(page, { view: "campaigns", state: "detail", theme: "light", vp: "1440x900", fullPage: true });
      }
    }
    for (const theme of THEMES) {
      await setTheme(page, theme);
      for (const vp of keys) {
        await page.setViewportSize({ width: ALL_VP[vp].width, height: ALL_VP[vp].height });
        await page.evaluate(() => window.scrollTo(0, 0));
        await page.waitForTimeout(400);
        try { await captureAll(page, theme, vp); } catch (e) {
          log(`capture failed ${theme} ${vp}: ${e.message}`);
          await page.screenshot({ path: path.join(OUT, `failed-${theme}-${vp}.png`) }).catch(() => {});
        }
      }
    }
    await ctx.close();
  }
  // empty states: a fresh browser context, nothing loaded
  if (VPS.includes("1440x900")) {
    const ctx = await browser.newContext({ ignoreHTTPSErrors: true, viewport: { width: 1440, height: 900 }, deviceScaleFactor: 1, colorScheme: "light" });
    await login(ctx);
    const page = await ctx.newPage();
    watch(page, "empty");
    await openApp(page);
    for (const theme of THEMES) {
      await setTheme(page, theme);
      for (const v of ["overview", "anomalies", "workers", "data"]) {
        if (!want(v)) continue;
        await page.click(`#tab-${v}`); await quiet(page, 700);
        await shoot(page, { view: v, state: "empty", theme, vp: "1440x900" });
      }
    }
    await ctx.close();
  }
  await browser.close();
  fs.writeFileSync(path.join(OUT, "dom.json"), JSON.stringify({ dom, consoleErrors }, null, 1));
  fs.writeFileSync(path.join(OUT, "shots.json"), JSON.stringify(shots, null, 1));
  fs.writeFileSync(path.join(OUT, "dom_summary.txt"), summarize());
  log(`${shots.length} shots, summary in ${path.join(OUT, "dom_summary.txt")}`);
})().catch((e) => { console.error(e); process.exit(1); });

/** Group the measurements by view/state; theme duplicates collapse (same layout). */
function summarize() {
  const lines = [];
  const groups = new Map();
  for (const d of dom) {
    const k = `${d.view}/${d.state}`;
    if (!groups.has(k)) groups.set(k, []);
    groups.get(k).push(d);
  }
  for (const [k, list] of groups) {
    const parts = [];
    const uniq = (arr, key) => { const m = new Map(); for (const x of arr) { const kk = key(x); if (!m.has(kk)) m.set(kk, { ...x, where: [] }); m.get(kk).where.push(x.__vp); } return [...m.values()]; };
    const tag = (field) => list.flatMap((d) => (d[field] || []).map((x) => ({ ...x, __vp: `${d.vp}${d.theme === "dark" ? "/d" : ""}` })));
    const hs = list.filter((d) => d.docScrollWidth > d.vw + 1).map((d) => `${d.vp}/${d.theme}: doc ${d.docScrollWidth} > ${d.vw}`);
    if (hs.length) parts.push(`  page h-scroll: ${[...new Set(hs)].join("; ")}`);
    const by = uniq(tag("beyond"), (x) => x.sel);
    if (by.length) parts.push(`  beyond viewport: ${by.slice(0, 8).map((x) => `${x.sel} right=${x.right} w=${x.width} "${x.text}" [${[...new Set(x.where)].join(",")}]`).join(" | ")}`);
    const sp = uniq(tag("spill"), (x) => `${x.card}|${x.sel}`);
    if (sp.length) parts.push(`  spills out of its card: ${sp.slice(0, 8).map((x) => `${x.sel} in "${x.card}" +${x.by}px (w=${x.width} card=${x.cardWidth}) [${[...new Set(x.where)].join(",")}]`).join(" | ")}`);
    const cl = uniq(tag("clipped"), (x) => `${x.sel}|${x.text}`);
    if (cl.length) parts.push(`  clipped (${cl.length}): ${cl.slice(0, 12).map((x) => `${x.sel} "${x.text.slice(0, 30)}" ${x.scrollW}/${x.clientW}${x.ellipsis ? " ellipsis" : ""}${x.title ? " +title" : " NO-title"} [${[...new Set(x.where)].slice(0, 4).join(",")}]`).join(" | ")}`);
    const ov = uniq(tag("overlaps"), (x) => `${x.a}|${x.b}|${x.at}|${x.bt}`);
    if (ov.length) parts.push(`  text overlaps (${ov.length}): ${ov.slice(0, 10).map((x) => `"${x.at}" (${x.a}) x "${x.bt}" (${x.b}) ${x.w}x${x.h} [${[...new Set(x.where)].slice(0, 4).join(",")}]`).join(" | ")}`);
    const un = uniq(tag("unnamed"), (x) => x.sel);
    if (un.length) parts.push(`  unnamed controls: ${un.map((x) => `${x.sel}${x.placeholder ? ` (placeholder "${x.placeholder}")` : ""}`).join(" | ")}`);
    const er = list.filter((d) => d.error).map((d) => d.error);
    if (er.length) parts.push(`  measure errors: ${er[0]}`);
    lines.push(`${k}:${parts.length ? "\n" + parts.join("\n") : " clean"}`);
  }
  const ce = [...new Set(consoleErrors.map((c) => `${c.ctx}: ${c.text}`))];
  lines.push(`console errors (${ce.length}): ${ce.slice(0, 15).join(" || ") || "none"}`);
  return lines.join("\n") + "\n";
}
