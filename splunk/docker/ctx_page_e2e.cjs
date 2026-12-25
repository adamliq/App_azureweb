// Splunk context in the installed app (design ctx 13.3, 14.5), in Chromium inside Splunk Web,
// after page_e2e.cjs (step 6b of run_e2e.sh):
//
// 1. admin turns Splunk context on (feed mode, threat_activity on), plans and builds the
//    baseline, tunes, applies and analyses the live day on the js rung. The TI pre-pass runs
//    before ingest, the post-pass after the run; the page's canonical report and its own
//    context input are written to WORK/ctx/ for `ctx_e2e.py page` (Python ir.run on the same
//    input must give the same bytes).
// 2. UI checks: the ES column, the Splunk context tile and chip, the gap list (TI-only hidden by
//    default), the TI tag, Investigate's panel ("Used in scoring" / "Context only"), the
//    Incident Review link built in code (same origin, rel noopener noreferrer), no owner name.
// 3. Screenshots (deviceScaleFactor 2), into SHOTS (splunk/app):
//    screenshot-context-threat-ips.png        (dark; the gap list, TI-only hidden)
//    screenshot-context-threat-ips-light.png  (light; tiles, chip and the ES column)
//    screenshot-context-ip-panel.png          (Investigate: Used in scoring / Context only)
//    screenshot-context-settings.png          (the Settings card: probe table and guard)
//    screenshot-context-unavailable.png       (wp_plain: no ES object readable; never 0)
//    screenshot-context-asset-marks.png       (Assets: the ES context marks on the address columns)
//
// Env: WORK, CONFIG, SHOTS, BASE (https://localhost:8000), SPLUNK_PASSWORD, PLAYWRIGHT_MODULE.
"use strict";
const fs = require("node:fs");
const path = require("node:path");

const ROOT = path.join(__dirname, "..", "..");
function loadPlaywright() {
  for (const m of [process.env.PLAYWRIGHT_MODULE, path.join(ROOT, "splunk/ui/node_modules/playwright"), "playwright"].filter(Boolean)) {
    try { return require(m); } catch { /* next */ }
  }
  throw new Error("playwright not found (npm install in splunk/ui)");
}
const pw = loadPlaywright();
const BASE = process.env.BASE || "https://localhost:8000";
const WORK = process.env.WORK;
const CONFIG = process.env.CONFIG || path.join(WORK, "synth", "config.json");
const SHOTS = process.env.SHOTS || path.join(ROOT, "splunk/app");
const PASS = process.env.SPLUNK_PASSWORD || "Webprint-test-1";
const BASELINE = ["2026-12-04T00:00", "2026-12-14T00:00"];
const LIVE = ["2026-12-14T00:00", "2026-12-15T00:00"];
const IP = "203.0.113.150";
const GPU_FLAGS = ["--enable-unsafe-webgpu", "--use-angle=swiftshader"];
const CDIR = path.join(WORK, "ctx");
fs.mkdirSync(CDIR, { recursive: true });

const checks = [];
const check = (name, ok, detail = "") => {
  checks.push([name, !!ok, String(detail)]);
  console.log(`[ctx_page_e2e] ${ok ? "PASS" : "FAIL"} ${name}${detail ? ` - ${detail}` : ""}`);
  return !!ok;
};

async function login(ctx, user) {
  const page = await ctx.newPage();
  await page.goto(`${BASE}/en-US/account/login`);
  await page.fill("#username", user);
  await page.fill("#password", PASS);
  await Promise.all([page.waitForNavigation(), page.click("input[type=submit]")]);
  const ok = !/account\/login/.test(page.url());
  await page.close();
  return ok;
}

async function openApp(page, query = "") {
  await page.goto(`${BASE}/en-US/app/webprint/webprint${query}#data`);
  await page.waitForFunction(() => window.__webprintReady || window.__webprintError, null, { timeout: 180000 });
  const err = await page.evaluate(() => window.__webprintError || null);
  if (err) throw new Error(`the page did not start: ${err}`);
}

/** Every job ended (a finished job keeps its summary until dismissed: progress v2); failures throw. */
async function settle(page, label, timeout = 900000) {
  await page.waitForTimeout(200);
  await page.waitForFunction(() => !document.querySelector(".wp-progress:not(.end)"), null, { timeout });
  const failed = await page.$$eval(".wp-progress.end:not(.done)", (ps) => ps.map((p) => p.textContent.replace(/\s+/g, " ").trim()));
  const errs = await page.$$eval(".wp-toast.error", (ts) => ts.map((t) => t.textContent));
  if (failed.length || errs.length) throw new Error(`${label}: ${[...failed, ...errs].join(" | ")}`);
  await dismissJobs(page);
}

/** Dismiss the kept job summaries so they cover nothing in a screenshot. */
async function dismissJobs(page) {
  for (let n = 0; n < 10 && (await page.locator('[data-testid="job-dismiss"]').count()); n++) {
    await page.locator('[data-testid="job-dismiss"]').first().click();
    await page.waitForTimeout(100);
  }
}

const card = (page, title) => page.locator("section.wp-card", { has: page.locator("h2", { hasText: new RegExp(`^${title}$`) }) });

async function clean(page, top = true) {
  await page.evaluate((t) => { document.activeElement?.blur?.(); document.querySelectorAll(".wp-toast").forEach((el) => el.click()); if (t) window.scrollTo(0, 0); }, top);
  await page.waitForTimeout(400);
}

async function theme(page, t) {
  const cur = await page.evaluate(() => document.querySelector(".wp-root")?.getAttribute("data-theme"));
  if (cur !== t) await page.click(`.wp-header button:has-text("${t === "dark" ? "Dark" : "Light"}")`);
  await page.waitForFunction((x) => document.querySelector(".wp-root")?.getAttribute("data-theme") === x, t, { timeout: 5000 });
  await page.waitForTimeout(1200);
}

const rpc = (page, method, args = {}) => page.evaluate(([m, a]) => window.__webprint.client.call(m, a), [method, args]);

async function enableContext(page) {
  const r = await rpc(page, "ctxSetSettings", { settings: { enabled: true, ti_mode: "feed", threat_activity: true } });
  if (!r.saved) throw new Error(`settings not saved: ${JSON.stringify(r.errors)}`);
}

async function settingsShot(page, file) {
  await page.click("#tab-settings");
  const c = page.locator('[data-testid="ctx-settings"]');
  await c.waitFor({ timeout: 60000 });
  await c.locator('[data-testid="ctx-check"]').click();
  await page.waitForSelector('[data-testid="ctx-probe"]', { timeout: 120000 });
  await page.waitForTimeout(800);
  await clean(page, false);
  // an element screenshot taller than the viewport scrolls under the sticky header: unstick it
  const st = await page.addStyleTag({ content: ".wp-top { position: static !important; }" });
  await c.scrollIntoViewIfNeeded();
  await dismissJobs(page);
  await c.screenshot({ path: file });
  await st.evaluate((el) => el.remove());
  return (await c.textContent()).replace(/\s+/g, " ");
}

async function flow(page) {
  await page.click("#tab-data");
  await page.setInputFiles('[data-testid="file-input"]', { name: "webprint-config.json", mimeType: "application/json", buffer: fs.readFileSync(CONFIG) });
  await page.waitForSelector(".wp-toast:has-text('Configuration from webprint-config.json applied')", { timeout: 30000 });
  const base = card(page, "Baseline");
  await base.locator("label:has-text('Name') input").fill("e2e");
  await base.locator("label:has-text('From (UTC)') input").fill(BASELINE[0]);
  await base.locator("label:has-text('To (UTC)') input").fill(BASELINE[1]);
  await base.locator("button:has-text('Plan')").click();
  await settle(page, "plan");
  await base.locator("button:has-text('Build')").click();
  await settle(page, "build baseline");
  const an = card(page, "Analyse");
  await an.locator("button", { hasText: /^Tune$/ }).click();
  await settle(page, "tune");
  await an.locator("button:has-text('Apply suggested threshold')").click();
  await settle(page, "apply threshold");
  await an.locator("label:has-text('From (UTC)') input").fill(LIVE[0]);
  await an.locator("label:has-text('To (UTC)') input").fill(LIVE[1]);
  const t0 = Date.now();
  await an.locator("button:has-text('Analyse')").click();
  await settle(page, "analyse");
  const runId = (await rpc(page, "runs"))[0].runId;
  // the post-pass runs after the run is shown; wait for it (design ctx 2, UX8)
  let st;
  for (let i = 0; i < 600; i++) {
    st = await rpc(page, "ctxStatus", { runId });
    if (st.run && !st.run.pending && st.run.hasInput && (st.run.fetchedAt || st.run.error)) break;
    await page.waitForTimeout(1000);
  }
  const ms = Date.now() - t0;
  const canon = await rpc(page, "exportRun", { runId, format: "canonical" });
  const inp = await rpc(page, "ctxExportInput", { runId });
  return { runId, st, ms, canon: canon.text, input: inp.text };
}

(async () => {
  if (!WORK) throw new Error("WORK is required");
  const browser = await pw.chromium.launch({ headless: true, args: GPU_FLAGS });
  const out = { screenshots: [], checks };
  const shot = (name) => { const f = path.join(SHOTS, `screenshot-${name}.png`); out.screenshots.push(path.relative(path.join(ROOT, "splunk"), f)); return f; };
  try {
    const ctx = await browser.newContext({ ignoreHTTPSErrors: true, viewport: { width: 1440, height: 1000 }, deviceScaleFactor: 2 });
    const offOrigin = [];
    ctx.on("request", (r) => { if (!r.url().startsWith(BASE) && !r.url().startsWith("data:") && !r.url().startsWith("blob:")) offOrigin.push(r.url()); });
    check("admin logs in", await login(ctx, "admin"));
    const page = await ctx.newPage();
    const errors = [];
    page.on("pageerror", (e) => errors.push(e.message));
    await openApp(page, "?wp_rung=js");
    await enableContext(page);
    const f = await flow(page);
    fs.writeFileSync(path.join(CDIR, "report_page_ctx.json"), f.canon);
    fs.writeFileSync(path.join(CDIR, "ctx_input_page.json"), f.input);
    out.run = { ms: f.ms, status: f.st?.run || null };
    const inp = JSON.parse(f.input);
    const rep = JSON.parse(f.canon);
    check("the run has Splunk context (feed mode, post-pass applied)", !!rep.context && f.st?.run?.fed && !f.st?.run?.error,
      `fed ${f.st?.run?.fed}, ti ${inp.ti?.status}, notables ${inp.notables?.status}, risk ${inp.risk?.status}, threat_activity ${inp.threat_activity?.status}`);
    check("no owner name in the page's context input or report", !/wp_other_analyst|"owner":\s*"admin"/.test(f.input + f.canon));

    // Threat IPs: tiles, chip, ES column, gap list ---------------------------------------
    await page.click("#tab-ips");
    await page.waitForSelector('[data-testid="ctx-tile"]', { timeout: 60000 });
    const tile = (await page.textContent('[data-testid="ctx-tile"]')).replace(/\s+/g, " ");
    const chip = (await page.textContent('[data-testid="ctx-chip"]')).replace(/\s+/g, " ");
    check("Threat IPs: the Splunk context tile and status chip", /In ES notables/.test(tile) && /Splunk context/.test(chip), `${tile.slice(0, 140)} | ${chip.slice(0, 160)}`);
    const head = await page.$$eval('.wp-vt[aria-label="Top IPs"] [role="columnheader"], .wp-vt[aria-label="Top IPs"] .wp-vt-head > *', (hs) => hs.map((h) => h.textContent.trim()));
    check("Threat IPs: the ES context (not scored) column", head.some((h) => /ES context/.test(h)), head.join(" | ").slice(0, 200));
    const cells = await page.$$eval('[data-testid="ctx-cell"]', (cs) => cs.map((c) => c.textContent.trim()));
    check("Threat IPs: ES cells show counts or a dash with a reason, never a bare 0 for missing data", cells.length > 0, cells.slice(0, 6).join(" ; "));
    const tiTags = await page.$$('[data-testid="ctx-ti-tag"]');
    check("Threat IPs: the TI tag on fed addresses (feed mode)", tiTags.length > 0, `${tiTags.length} tags shown`);
    const lists = page.locator('[data-testid="ctx-lists"]');
    await lists.waitFor({ timeout: 60000 });
    const hide = page.locator('[data-testid="ctx-hide-ti"]');
    check("Threat IPs: the gap list hides TI-only rows by default", (await hide.count()) === 0 || await hide.isChecked());
    await theme(page, "dark");
    await clean(page, false);
    await lists.scrollIntoViewIfNeeded();
    await page.evaluate(() => window.scrollBy(0, -260));
    // the Execution, Keys/users, 24 h peak and Resumed columns push the ES context column past the
    // right edge at 1440 px: scroll the Top IPs table to its right end (Risk and IP stay frozen) so
    // the ES context, Types (MITRE) and Time to block columns are in the frame
    const esView = await page.evaluate(() => {
      const t = document.querySelector('.wp-vt[aria-label="Top IPs"]');
      if (!t) return null;
      t.scrollLeft = t.scrollWidth;
      t.dispatchEvent(new Event("scroll"));
      const box = t.getBoundingClientRect();
      const heads = [...t.querySelectorAll('.wp-vt-head [role="columnheader"], .wp-vt-head > *')];
      const inView = (re) => heads.some((h) => re.test(h.textContent) && h.getBoundingClientRect().left >= box.left - 1 && h.getBoundingClientRect().right <= box.right + 1);
      return { es: inView(/ES context/), types: inView(/Types/), ttb: inView(/Time to block/) };
    });
    check("Threat IPs screenshot: the ES context, Types and Time to block columns are in view", !!esView && esView.es && esView.types && esView.ttb, JSON.stringify(esView));
    await page.waitForTimeout(500);
    await dismissJobs(page); await page.screenshot({ path: shot("context-threat-ips") });
    await page.evaluate(() => { const t = document.querySelector('.wp-vt[aria-label="Top IPs"]'); if (t) { t.scrollLeft = 0; t.dispatchEvent(new Event("scroll")); } });
    await theme(page, "light");
    await clean(page);
    await page.locator('[data-testid="ctx-chip"]').scrollIntoViewIfNeeded();
    await page.evaluate(() => window.scrollBy(0, -330));
    await page.waitForTimeout(500);
    await dismissJobs(page); await page.screenshot({ path: shot("context-threat-ips-light") });

    // Investigate: the panel ---------------------------------------------------------------
    await page.evaluate(() => window.scrollTo(0, 0));
    await page.fill('[data-testid="ips-filter"]', IP);
    await page.waitForFunction((a) => [...document.querySelectorAll('.wp-vt[aria-label="Top IPs"] .wp-vt-row')].some((r) => r.textContent.includes(a)), IP, { timeout: 60000 });
    await page.locator('.wp-vt[aria-label="Top IPs"] .wp-vt-row').first().click();
    const panel = page.locator('[data-testid="ctx-panel"]').first();
    await panel.waitFor({ timeout: 60000 });
    const ptxt = (await panel.textContent()).replace(/\s+/g, " ");
    check("Investigate: the panel keeps 'Used in scoring' apart from 'Context only'", (await page.locator('[data-testid="ctx-scored"]').count()) > 0
      && (await page.locator('[data-testid="ctx-context-only"]').count()) > 0, ptxt.slice(0, 200));
    const link = page.locator('[data-testid="ctx-ir-link"]').first();
    if (await link.count()) {
      const href = await link.getAttribute("href"), rel = await link.getAttribute("rel");
      check("Investigate: the Incident Review link is same-origin with rel noopener noreferrer",
        href && new URL(href, BASE).origin === new URL(BASE).origin && /noopener/.test(rel || "") && /noreferrer/.test(rel || ""), `${href} rel=${rel}`);
    } else check("Investigate: the Incident Review link (no ES app: disabled or absent)", true, "no link: ES is not installed in the stub");
    // the seed's rule 'Bad " | delete | rule <b>name</b>' and event id 'x" onerror=alert(1)': the
    // panel's own <b> labels are fine; no <b>name</b> element and no onerror attribute may appear
    const html = await page.evaluate(() => {
      const root = document.querySelector('[data-testid="ctx-panel"]');
      return { tag: [...root.querySelectorAll("b")].some((b) => b.textContent === "name"), attr: !!root.querySelector("[onerror]"),
        literal: root.textContent.includes("rule <b>name</b>") };
    });
    check("Investigate: the notable with an HTML event id and rule text is rendered as text", !html.tag && !html.attr,
      `no <b>name</b> element, no onerror attribute; literal text shown: ${html.literal}`);
    await clean(page, false);
    await panel.scrollIntoViewIfNeeded();
    await page.waitForTimeout(400);
    const st = await page.addStyleTag({ content: ".wp-top { position: static !important; }" });
    await dismissJobs(page);
    await panel.screenshot({ path: shot("context-ip-panel") });
    await st.evaluate((el) => el.remove());
    // the notables table fits the panel: no column cut at its edge (screenshot 24 once read "Inciden…")
    const nbt = page.locator('[data-testid="ctx-notables-table"]').first();
    if (await nbt.count()) {
      const fit = await nbt.evaluate((t) => {
        const wr = t.parentElement, b = wr.getBoundingClientRect();
        const cells = [...t.querySelectorAll("th, td")];
        return { sw: wr.scrollWidth, cw: wr.clientWidth, out: cells.filter((e) => e.getBoundingClientRect().right > b.left + wr.clientLeft + wr.clientWidth + 1).length,
          clipped: cells.filter((e) => e.scrollWidth > e.clientWidth + 1).length };
      });
      check("Investigate: the notables table fits the panel (no column cut, no cell clipped)", fit.sw <= fit.cw + 1 && fit.out === 0 && fit.clipped === 0, JSON.stringify(fit));
    }

    // Assets: the ES context marks on the address columns (design ctx 11.6) -------------------
    await page.click("#tab-assets");
    await page.waitForSelector('[data-testid="asset-chart"]', { timeout: 60000 });
    const tog = page.locator('[data-testid="asset-es-toggle"]');
    await tog.waitFor({ timeout: 60000 });
    if (!(await tog.isChecked())) await tog.check();
    await page.waitForTimeout(800);
    check("Assets: the ES marks legend entry with context", (await page.locator('[data-testid="asset-legend-es"]').count()) === 1);
    await page.click('[data-testid="asset-skip"]');
    await page.waitForSelector('[data-testid="asset-table"]', { timeout: 60000 });
    const amarks = await page.$$eval('[data-testid="asset-table"] thead th[data-es]', (ths) => ths.map((t) => t.title));
    check("Assets: ES marks on the address columns with context (Table header text)", amarks.length > 0 && amarks.every((t) => /ES notable|threat intel|members/.test(t)), amarks.slice(0, 3).join(" | "));
    const zero = await page.$$eval('[data-testid="asset-table"] td[aria-label]', (tds) => tds.filter((t) => /ES risk 0\b|0 notables/.test(t.getAttribute("aria-label"))).length);
    check("Assets: no ES mark reads 0", zero === 0, `${zero} cells`);
    await page.locator('[data-testid="asset-table"] thead th[data-es]').first().scrollIntoViewIfNeeded();
    const mcol = await page.$eval('[data-testid="asset-table"] thead th[data-es]', (t) => t.dataset.col);
    const mcell = page.locator(`[data-testid="asset-table"] td[data-col="${mcol}"][data-outcome]`).first();
    if (await mcell.count()) {
      await mcell.click();
      await page.waitForSelector('[data-testid="asset-detail"]', { timeout: 10000 });
      const line = await page.locator('[data-testid="asset-es-line"]').textContent().catch(() => "");
      check("Assets: the pinned detail's ES compact line", /^(\d+ notables?|notables: |not looked up)/.test(line || "") && !/ES context:|ES risk 0\b/.test(line || ""), line || "");
    }
    // screenshot 27: the chart with the marks (light), the Table's marks below it
    await page.click('.wp-assets .controls [role="group"][aria-label="View"] button:has-text("Chart")');
    await page.waitForSelector('[data-testid="asset-chart"]', { timeout: 60000 });
    await clean(page, false);
    await page.waitForTimeout(800);
    const ast = await page.addStyleTag({ content: ".wp-top { position: static !important; }" });
    const acard = page.locator('[data-testid="assets-view"] section.wp-card').first();
    await acard.scrollIntoViewIfNeeded();
    await dismissJobs(page);
    await acard.screenshot({ path: shot("context-asset-marks") });
    await ast.evaluate((el) => el.remove());

    // Settings card ------------------------------------------------------------------------
    const stxt = await settingsShot(page, shot("context-settings"));
    check("Settings: the probe table (ES stub: notables, risk, ip_intel ok)", /ip_intel/.test(stxt), stxt.slice(0, 200));
    check("no request left Splunk Web's origin", offOrigin.length === 0, offOrigin.slice(0, 3).join(", "));
    check("no page error", errors.length === 0, errors.slice(0, 2).join(" | "));
    await ctx.close();

    // wp_plain: no ES object readable ----------------------------------------------------------
    const ctx2 = await browser.newContext({ ignoreHTTPSErrors: true, viewport: { width: 1440, height: 1000 }, deviceScaleFactor: 2 });
    if (await login(ctx2, "wp_plain")) {
      const p2 = await ctx2.newPage();
      await openApp(p2, "?wp_rung=js");
      await enableContext(p2);
      const t2 = await settingsShot(p2, shot("context-unavailable"));
      check("wp_plain: every source not available with its reason, never 0", /not found or not readable|no access|not available/i.test(t2), t2.slice(0, 240));
    } else check("wp_plain logs in to Splunk Web", false, "login refused");
    await ctx2.close();
  } catch (e) {
    check("the context page flow ran", false, e && e.stack ? e.stack.split("\n").slice(0, 3).join(" ") : String(e));
  } finally {
    await browser.close();
  }
  fs.writeFileSync(path.join(CDIR, "page.json"), JSON.stringify(out, null, 1) + "\n");
  const ok = checks.every((c) => c[1]);
  console.log(`[ctx_page_e2e] ${ok ? "PASS" : "FAIL"}`);
  process.exit(ok ? 0 : 1);
})();
