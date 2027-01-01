// The memory guard in Chromium (splunk/PERFORMANCE.md "Memory guard") on the UI spec page inside
// a mock Splunk Web ($C set, ?source=splunk): the test server answers splunkd's export endpoint
// (and the search jobs the IR slices run as) with a census of Event Hub EVENTS that each hold k > 1 records (the k probe measures them).
//  1. Analyse one IP without a baseline on an over-limit window: the choices without "Analyse one
//     IP", the k-adjusted row count, nothing fetched.
//  2. Analyse on an over-limit window: the probe ran before the census; the choices (Split into
//     consecutive runs among them); Shorten
//     sets the window; "Analyse one IP" fills that card's window; Run anyway needs the typed
//     confirmation; nothing fetched.
//  3. A plan that looks small but whose slices are not (the census undercounts): the watchdog stops
//     the fetch; the panel says "Stopped before running out of memory"; the breadcrumb (no
//     addresses) is cleared when the job ends.
//  4. A breadcrumb left by a job that never ended: the banner at load; dismiss removes it.
"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const path = require("node:path");
const fs = require("node:fs");
const { pathToFileURL } = require("node:url");
const { pw, launch, serve } = require("./_pw.cjs");

const UI = path.join(__dirname, "..", "..");
const DEMO_DATA = path.join(UI, "..", "..", "docs", "demo", "data");
const OUT = path.join(__dirname, "out");
const skip = (!pw && "playwright unavailable") || (!fs.existsSync(DEMO_DATA) && "no demo data")
  || (!fs.existsSync(path.join(__dirname, "dist", "index.html")) && "run node build.mjs --harness first");

/** The mock splunkd: `mock` is changed by the test between scenarios. */
function splunkd(mock, HEADER, SENTINEL) {
  const row = (i, cat) => `${cat},2026-12-15T10:00:${String(i % 60).padStart(2, "0")}Z,r${i}` + ",".repeat(HEADER.length - 3);
  return (req, res, url, body) => {
    if (!url.pathname.startsWith("/en-US/splunkd/")) return false;
    const form = Object.fromEntries(new URLSearchParams(body));
    const m = /^\/en-US\/splunkd\/__raw\/servicesNS\/[^/]+\/webprint\/(.*)$/.exec(url.pathname);
    const rel = m ? m[1] : url.pathname;
    const json = (code, o) => { res.writeHead(code, { "content-type": "application/json" }).end(JSON.stringify(o)); return true; };
    // the IR slices run as search jobs (0.1.8): POST search/jobs with our sid, the status, CSV
    // pages of the results, DELETE; the job's rows are made at dispatch (the mock holds them)
    mock.jobs ??= new Map();
    // the role quota (an admin's: the slices' max_count is far above the 400 000 rows of step 3)
    if (rel === "authentication/current-context") return json(200, { entry: [{ content: { username: "analyst", roles: ["admin"] } }] });
    if (rel === "authorization/roles/admin") return json(200, { entry: [{ name: "admin", content: { srchDiskQuota: 10000, srchJobsQuota: 50, imported_roles: [] } }] });
    if (/\/servicesNS\/[^/]+\/-\/search\/jobs$/.test(rel)) return json(200, { entry: [] });
    const jm = /^search\/(?:v2\/)?jobs\/([^/]+)(\/results|\/control)?$/.exec(rel);
    if (jm && jm[1] !== "export") {
      const j = mock.jobs.get(decodeURIComponent(jm[1]));
      if (!j) return json(404, { messages: [{ type: "FATAL", text: "Unknown sid." }] });
      if (req.method === "DELETE") { mock.jobs.delete(j.sid); return json(200, {}); }
      if (jm[2] === "/control") return json(200, {});
      if (jm[2] === "/results") {
        const off = Number(url.searchParams.get("offset") || 0), n = Number(url.searchParams.get("count") || 50000);
        res.writeHead(200, { "content-type": "text/csv" }).end([j.header, ...j.rows.slice(off, off + n)].join("\n") + "\n");
        return true;
      }
      return json(200, { entry: [{ content: { sid: j.sid, dispatchState: "DONE", isDone: true, isFailed: false, isFinalized: false, resultCount: j.rows.length, doneProgress: 1, messages: [] } }] });
    }
    const isJob = rel === "search/jobs" && req.method === "POST";
    if (!isJob && (rel !== "search/v2/jobs/export" || req.method !== "POST")) { res.writeHead(404, { "content-type": "text/plain" }).end("not found"); return true; }
    const q = form.search || "";
    mock.searches.push(q);
    const a = Math.floor(Number(form.earliest_time) / 3600) * 3600, b = Math.ceil(Number(form.latest_time) / 3600) * 3600;
    const hours = (n) => { const out = ["t,count"]; for (let t = a; t < b; t += 3600) out.push(`${t},${n}`); return out.join("\n") + "\n"; };
    let text;
    if (/streamstats count as wp_ev/.test(q)) text = `records,events\n${2000 * mock.k},2000\n`;
    else if (/webprint_extras_census/.test(q)) text = hours(Math.round(mock.events / 20));
    else if (/tstats|webprint_census/.test(q)) text = hours(mock.events);
    else if (/webprint_skew|stats count p1/.test(q)) text = "count,p01,p99,max,min\n100,-3,200,400,-5\n";
    else {
      mock.fetched.push(q);
      const cat = /webprint_ir_extras/.test(q) ? "kv" : "afd";
      const n = cat === "kv" ? 10 : mock.rows;
      const lines = [HEADER.join(",")];
      for (let i = 0; i < n; i++) lines.push(row(i, cat));
      lines.push(SENTINEL + ",".repeat(HEADER.length - 1));
      text = lines.join("\n") + "\n";
    }
    if (isJob) {
      const sid = form.id || `mock_${mock.jobs.size + 1}`;
      const [header, ...rows] = text.replace(/\n$/, "").split("\n");
      const cap = Number(form.max_count) > 0 ? Number(form.max_count) : 500000;    // Splunk keeps at most max_count
      mock.jobs.set(sid, { sid, header, rows: rows.slice(0, cap) });
      return json(201, { sid });
    }
    res.writeHead(200, { "content-type": "text/csv" }).end(text);
    return true;
  };
}

async function openUi(browser, srv, { crumb = null } = {}) {
  const ctx = await browser.newContext({ viewport: { width: 1400, height: 1000 } });
  await ctx.addInitScript((c) => {
    try {
      if (window.name !== "wp-mem") {
        localStorage.clear(); sessionStorage.clear(); window.name = "wp-mem";
        localStorage.setItem("webprint:theme", "light");
        if (c) localStorage.setItem("webprint:lastJob", c);
      }
    } catch { /* blocked */ }
    window.$C = { LOCALE: "en-US", USERNAME: "analyst", APP: "webprint" };
  }, crumb);
  const page = await ctx.newPage();
  const errors = [];
  page.on("pageerror", (e) => errors.push(`pageerror: ${e}`));
  await page.goto(`${srv.url}/test/browser/dist/index.html?source=splunk`);
  await page.waitForFunction(() => window.__webprintReady || window.__webprintError, null, { timeout: 180000 });
  assert.equal(await page.evaluate(() => window.__webprintError || null), null);
  return { ctx, page, errors };
}

const iso = (t) => new Date(t * 1000).toISOString().slice(0, 16);
const H = 3600;

test("memory guard: refusal before the fetch with k > 1, the choices, Shorten, Analyse one IP, Run anyway, the watchdog, the breadcrumb", { skip, timeout: 900000 }, async () => {
  fs.mkdirSync(OUT, { recursive: true });
  const { HEADER, SENTINEL } = await import(pathToFileURL(path.join(UI, "src", "engine", "ir.js")).href);
  const mock = { events: 8000, k: 25, rows: 50, searches: [], fetched: [] };
  const srv = await serve({ extraRoots: { "/demo-data/": DEMO_DATA + path.sep }, routes: splunkd(mock, HEADER, SENTINEL) });
  const browser = await launch();
  try {
    const { ctx, page, errors } = await openUi(browser, srv);
    await page.click("#tab-data");
    const t1 = Math.floor(Date.now() / 1000 / H) * H, t0 = t1 - 8 * H;

    // 1. Analyse one IP, no baseline loaded (cold), 8 h at 8 000 events x 25 records per hour
    const card = page.locator('[data-testid="target-card"]');
    await page.fill('[data-testid="target-ips"]', "203.0.113.150");
    await card.locator('input[type="datetime-local"]').nth(0).fill(iso(t0));
    await card.locator('input[type="datetime-local"]').nth(1).fill(iso(t1));
    await page.click('[data-testid="target-analyse"]');
    await page.waitForSelector('[data-testid="target-card"] [data-testid="mem-guard"]', { timeout: 60000 }).catch(async (e) => {
      await page.screenshot({ path: path.join(OUT, "mem-debug.png") });
      throw new Error(`${e.message}\nsearches: ${JSON.stringify(mock.searches.map((q) => q.slice(0, 60)))}\npanel: ${await page.locator('[data-testid="job-panel"]').allTextContents()}\nerrors: ${errors.join(" | ")}`);
    });
    const why1 = await card.locator('[data-testid="mem-guard-why"]').textContent();
    // k x events x hours: 25 x 8 000 x 8 web rows, plus the extras it fetches whole (25 x 400 x 8)
    assert.match(why1, /1,680,000 rows/, why1);
    assert.equal(await card.locator('[data-testid="mem-opt-target"]').count(), 0, "no 'Analyse one IP' on a targeted run");
    assert.match(await card.locator('[data-testid="mem-cli"]').textContent(), /--no-baseline .*--target-ip 203\.0\.113\.150\/32/);
    assert.equal(mock.fetched.length, 0, "nothing fetched");
    await card.locator('[data-testid="mem-close"]').click();

    // a baseline (the demo's IR, through the engine), so the Analyse card runs
    await page.evaluate(async () => {
      const man = await (await fetch("/demo-data/manifest.json")).json();
      const cfg = await (await fetch(`/demo-data/${man.config}`)).json();
      const files = await Promise.all(man.baseline.map(async (n) => ({ name: n, data: await (await fetch(`/demo-data/${n}`)).arrayBuffer() })));
      const c = window.__webprint.client;
      await c.call("setConfig", { config: cfg });
      await c.call("buildBaseline", { files, name: "demo" });
    });
    await page.click("#tab-overview");
    await page.click("#tab-data");
    await page.waitForSelector('[data-testid="current-baseline"]', { timeout: 60000 });

    // 2. Analyse, 8 h: over the live limit
    mock.searches.length = 0;
    await page.fill('[data-testid="live-earliest"]', iso(t0));
    await page.fill('[data-testid="live-latest"]', iso(t1));
    await page.click('[data-testid="live-analyse"]');
    const g = page.locator('[data-testid="mem-guard"]').first();
    await g.waitFor({ timeout: 120000 });
    assert.match(mock.searches[0], /streamstats count as wp_ev/, "the k probe ran before the census");
    assert.ok(mock.searches.findIndex((q) => /webprint_census|tstats/.test(q)) > 0);
    for (const id of ["mem-opt-shorten", "mem-opt-target", "mem-opt-cli", "mem-opt-override"]) assert.equal(await g.locator(`[data-testid="${id}"]`).count(), 1, id);
    assert.match(await g.locator('[data-testid="mem-guard-why"]').textContent(), /1,600,000 rows, more than the 750,000/);
    // Split (O8): consecutive parts, learn off, kept in this browser's storage (OPFS here)
    const split = g.locator('[data-testid="mem-opt-split"]');
    assert.equal(await split.count(), 1, "the split option");
    assert.match(await split.textContent(), /Split into \d+ consecutive runs.*learn off.*kept in this browser's storage/s);
    assert.match(await g.locator('[data-testid="mem-split"]').textContent(), /^Run \d+ parts$/);
    assert.equal(await g.locator('[data-testid="mem-split-download"]').isDisabled(), false);
    assert.equal(mock.fetched.length, 0, "refused before any fetch");
    await page.screenshot({ path: path.join(OUT, "mem-guard.png"), fullPage: false });
    // Run anyway needs the typed confirmation
    assert.equal(await g.locator('[data-testid="mem-override"]').isDisabled(), true);
    await g.locator('[data-testid="mem-confirm"]').fill("run anyway");
    assert.equal(await g.locator('[data-testid="mem-override"]').isDisabled(), false);
    // Shorten: the newest hours that fit (750 000 rows: 3 h of 200 000) set the window in one click
    const newest = g.locator('[data-testid="mem-shorten-newest"]');
    assert.match(await newest.textContent(), /Newest 3 h/);
    await newest.click();
    assert.equal(await page.inputValue('[data-testid="live-earliest"]'), iso(t1 - 3 * H));
    assert.equal(await page.inputValue('[data-testid="live-latest"]'), iso(t1));
    assert.equal(await page.locator('[data-testid="mem-guard"]').count(), 0, "the dialog closed");
    const focused = () => page.evaluate(() => document.activeElement?.getAttribute("data-testid") || document.activeElement?.tagName);
    // the panel gives focus back in its unmount effect, a render after it closes: wait for it
    const focusBack = (id) => page.waitForFunction((x) => document.activeElement?.getAttribute("data-testid") === x, id, { timeout: 5000 }).catch(() => {});
    await focusBack("live-analyse");
    assert.equal(await focused(), "live-analyse", "focus goes back to Analyse when the panel closes");
    // a non-modal panel: its heading has focus when it opens, Escape closes it, focus goes back
    await page.fill('[data-testid="live-earliest"]', iso(t0));
    await page.focus('[data-testid="live-analyse"]');
    await page.keyboard.press("Enter");
    await page.locator('[data-testid="mem-guard"]').first().waitFor({ timeout: 120000 });
    assert.equal(await page.locator('[data-testid="mem-guard"][role="region"]').count(), 1);
    assert.equal(await page.evaluate(() => document.activeElement?.id), "wp-memguard-h");
    await page.keyboard.press("Escape");
    assert.equal(await page.locator('[data-testid="mem-guard"]').count(), 0, "Escape closed it");
    await focusBack("live-analyse");
    assert.equal(await focused(), "live-analyse");
    // Analyse one IP: that card gets the window
    await page.fill('[data-testid="live-earliest"]', iso(t0));
    await page.click('[data-testid="live-analyse"]');
    await page.locator('[data-testid="mem-target"]').click();
    await page.waitForFunction((v) => document.querySelectorAll('[data-testid="target-card"] input[type="datetime-local"]')[0]?.value === v, iso(t0), { timeout: 30000 });
    assert.equal(mock.fetched.length, 0);

    // 3. the watchdog: a 1 h window whose census says 10 events (k = 1) but whose slices hold 400 000 rows (MEM version 2 charges a row less than version 1 did)
    Object.assign(mock, { events: 10, k: 1, rows: 400_000 });
    const est = await page.evaluate(() => window.__webprint.client.call("memEstimate", { plan: { purpose: "live", estRows: 30, fetchEstRows: 90, limitRows: 750000 } }));
    await page.evaluate((gb) => window.__webprint.client.call("setMemBudget", { budgetGB: gb }), est.est / 0.6 / 2 ** 30);
    await page.fill('[data-testid="live-earliest"]', iso(t1 - H));
    await page.fill('[data-testid="live-latest"]', iso(t1));
    let crumbSeen = null;
    const poll = setInterval(() => { page.evaluate(() => localStorage.getItem("webprint:lastJob")).then((c) => { if (c) crumbSeen = c; }, () => {}); }, 100);
    await page.click('[data-testid="live-analyse"]');
    await page.waitForSelector('[data-testid="job-panel"][data-status="failed"]', { timeout: 180000 });
    clearInterval(poll);
    const sum = await page.locator('[data-testid="job-summary"]').textContent();
    assert.match(sum, /Stopped before running out of memory during Fetching from Splunk/, sum);
    await page.waitForSelector('[data-testid="mem-guard"] h3:has-text("Stopped before running out of memory")', { timeout: 30000 });
    assert.ok(mock.fetched.length >= 1 && mock.fetched.length <= 3, `stopped during the fetch (${mock.fetched.length} slice requests)`);
    if (crumbSeen) assert.doesNotMatch(crumbSeen, /203\.0\.113|\/32/, "the breadcrumb holds no address");
    assert.equal(await page.evaluate(() => localStorage.getItem("webprint:lastJob")), null, "cleared at the end");
    await page.screenshot({ path: path.join(OUT, "mem-stopped.png"), fullPage: false });
    assert.deepEqual(errors, []);
    await ctx.close();

    // 4. the breadcrumb of a tab that died
    const crumb = JSON.stringify({ op: "detect", stage: "fingerprint", rows: 1234567, sessions: 40000, window: [t0, t1], est: 3e9, at: t1 });
    const two = await openUi(browser, srv, { crumb });
    const ban = two.page.locator('[data-banner="crashed"]');
    await ban.waitFor({ timeout: 60000 });
    assert.match(await ban.textContent(), /did not finish during Fingerprinting sessions with 1,234,567 rows/);
    await ban.locator('button[aria-label="Dismiss"]').click();
    assert.equal(await two.page.evaluate(() => localStorage.getItem("webprint:lastJob")), null);
    await two.ctx.close();
  } finally { await browser.close(); await srv.close(); }
});
