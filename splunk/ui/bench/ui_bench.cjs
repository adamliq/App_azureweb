// UI responsiveness benchmark (splunk/PERFORMANCE.md): the real page (test/browser/dist, the
// same bundle as the app) runs its demo flow on a large estate (build baseline, tune, detect
// in the engine worker), then a scripted analyst walks the tabs. Measured on the page thread:
// Long Animation Frames, the Event Timing duration of every click (the INP the analyst feels),
// the time from a click to the view's content, anomaly-table scrolling, the session panel, the
// archetype map (PCA in the render worker) and the graph (layout in the render worker, sigma
// on WebGL2).
//
//   node build.mjs --harness && node bench/ui_bench.cjs --data DIR [--json OUT]
//
// DIR: as for pipeline_bench.cjs. A manifest.json for the demo flow is written into DIR.
"use strict";
const fs = require("node:fs");
const path = require("node:path");
const { launch, serve, pw } = require("../test/browser/_pw.cjs");

const argv = process.argv.slice(2);
const arg = (k, d) => { const i = argv.indexOf(`--${k}`); return i >= 0 ? argv[i + 1] : d; };
const DATA = arg("data");
if (!DATA) { console.error("usage: ui_bench.cjs --data DIR [--json OUT]"); process.exit(2); }

function writeManifest(dir) {
  const have = (n) => fs.existsSync(path.join(dir, n));
  const man = { baseline: ["baseline.wpir.csv.gz", "baseline_extras.wpir.csv.gz"].filter(have),
    live: ["live.wpir.csv.gz", "live_extras.wpir.csv.gz"].filter(have), config: have("config.json") ? "config.json" : undefined,
    flow: { tune_apply: true, learn: false, detail: true }, report: { canonical_sha256: arg("sha", "") } };
  fs.writeFileSync(path.join(dir, "manifest.json"), JSON.stringify(man, null, 1));
}

(async () => {
  if (!pw) throw new Error("playwright unavailable");
  writeManifest(DATA);
  const srv = await serve({ extraRoots: { "/demo-data/": path.resolve(DATA) + path.sep } });
  const browser = await launch();   // default V8 heap limits, as an analyst has them
  const res = { data: path.resolve(DATA), browser: browser.version(), steps: [] };
  try {
    const ctx = await browser.newContext({ viewport: { width: 1400, height: 1000 } });
    await ctx.addInitScript(() => {
      const w = (window.__perf = { loaf: [], events: [] });
      try {
        new PerformanceObserver((l) => { for (const e of l.getEntries()) w.loaf.push({ start: e.startTime, d: e.duration, block: e.blockingDuration }); })
          .observe({ type: "long-animation-frame", buffered: true });
      } catch { /* unsupported */ }
      try {
        new PerformanceObserver((l) => { for (const e of l.getEntries()) w.events.push({ name: e.name, start: e.startTime, d: e.duration, id: e.interactionId }); })
          .observe({ type: "event", durationThreshold: 16, buffered: true });
      } catch { /* unsupported */ }
    });
    const page = await ctx.newPage();
    const errors = [];
    page.on("pageerror", (e) => errors.push(String(e)));
    const t0 = Date.now();
    await page.goto(`${srv.url}/test/browser/dist/index.html`);
    await page.waitForFunction(() => window.__webprintReady || window.__webprintError, null, { timeout: 900000, polling: 500 });
    res.bootMs = Date.now() - t0;
    const err = await page.evaluate(() => window.__webprintError || null);
    if (err) throw new Error(err);
    const perfNow = () => page.evaluate(() => performance.now());
    const window_ = async (name, f) => {
      const a = await perfNow();
      const w0 = Date.now();
      await f();
      const wall = Date.now() - w0;
      const b = await perfNow();
      const p = await page.evaluate(([x, y]) => ({
        loaf: window.__perf.loaf.filter((e) => e.start >= x && e.start <= y),
        events: window.__perf.events.filter((e) => e.start >= x && e.start <= y && e.id) }), [a, b]);
      const step = { step: name, ms: wall, loafCount: p.loaf.length, loafMaxMs: Math.round(Math.max(0, ...p.loaf.map((e) => e.d))),
        loafBlockingMs: Math.round(p.loaf.reduce((n, e) => n + (e.block || 0), 0)),
        inpMs: Math.round(Math.max(0, ...p.events.map((e) => e.d))), domNodes: await page.evaluate(() => document.getElementsByTagName("*").length) };
      res.steps.push(step);
      console.error(`${name.padEnd(30)} ${String(wall).padStart(7)} ms   LoAF ${step.loafCount} (max ${step.loafMaxMs} ms, blocking ${step.loafBlockingMs} ms)   interaction ${step.inpMs} ms   DOM ${step.domNodes}`);
    };
    const ready = () => page.waitForFunction(() => {
      const m = document.querySelector("main");
      return m && !/Loading\u2026|Projecting\u2026|Laying out/.test(m.textContent) && m.textContent.trim().length > 50;
    }, null, { timeout: 600000, polling: 50 });
    res.summary = await page.evaluate(async () => { const r = await window.__webprint.api.runs(); return r[0] || null; });
    res.badge = await page.evaluate(() => document.querySelector("[data-testid=parity]")?.textContent || null);
    if (!res.summary) throw new Error(`the demo flow opened no run: ${await page.evaluate(() => document.querySelector("[data-testid=parity]")?.outerHTML)}`);
    for (const tab of ["overview", "anomalies", "patterns", "campaigns", "data", "settings"]) {
      await window_(`tab ${tab}`, async () => { await page.click(`#tab-${tab}`); await ready(); });
    }
    await page.click("#tab-anomalies");
    await ready();
    const table = page.locator('.wp-vt[aria-label="Anomalies"]').first();
    await table.waitFor();
    await page.waitForFunction(() => Number(document.querySelector('.wp-vt[aria-label="Anomalies"]')?.getAttribute("aria-rowcount")) > 1
      && document.querySelectorAll(".wp-vt .wp-vt-row [role=cell]").length > 0, null, { timeout: 600000 });
    res.anomalyRows = Number(await table.getAttribute("aria-rowcount")) - 1;
    await window_("anomaly table: 40 scroll steps", async () => {
      for (let i = 1; i <= 40; i++) {
        await table.evaluate((el, k) => { el.scrollTop = k * 30 * 250; el.dispatchEvent(new Event("scroll")); }, i);
        await page.waitForFunction((k) => Number(document.querySelector('.wp-vt[aria-label="Anomalies"] .wp-vt-row')?.getAttribute("aria-rowindex")) > k * 200
          && [...document.querySelectorAll(".wp-vt .wp-vt-row")].every((r) => !r.textContent.startsWith("\u2026")), i, { timeout: 60000, polling: 16 });
      }
    });
    await table.evaluate((el) => { el.scrollTop = 0; el.dispatchEvent(new Event("scroll")); });
    await page.waitForTimeout(300);
    const head = page.locator(".wp-vt .wp-vt-head [role=columnheader]", { hasText: "Requests" }).first();
    if (await head.count()) await window_("anomaly table: sort by requests", async () => { await head.click(); await page.waitForTimeout(200); await ready(); });
    await window_("open a session", async () => {
      await page.locator(".wp-vt .wp-vt-row").first().click();
      await page.waitForFunction(() => /Signals|Fingerprint|Triage/.test(document.querySelector("main")?.textContent || ""), null, { timeout: 60000, polling: 16 });
    });
    await page.click("#tab-patterns");
    await ready();
    const seg = page.locator('.wp-seg button:has-text("Archetype map")');
    if (await seg.count()) {
      await window_("archetype map (PCA, render worker)", async () => {
        await seg.click();
        await page.waitForSelector(".wp-mapwrap canvas", { timeout: 600000 });
        await ready();
      });
      res.mapPoints = await page.evaluate(() => (document.querySelector("main")?.textContent.match(/\(([\d,]+)\)/g) || []).length);
    }
    await window_("tab graph (layout + sigma)", async () => {
      await page.click("#tab-graph");
      await page.waitForFunction(() => document.querySelector("main canvas") || /adjacency|no WebGL/i.test(document.querySelector("main")?.textContent || ""), null, { timeout: 600000, polling: 50 });
      await ready();
    });
    const cs = await ctx.newCDPSession(page);
    await cs.send("Performance.enable");
    const m = await cs.send("Performance.getMetrics");
    const get = (n) => m.metrics.find((x) => x.name === n)?.value;
    res.page = { jsHeapUsedMB: Math.round(get("JSHeapUsedSize") / 2 ** 20), nodes: get("Nodes"), layoutCount: get("LayoutCount") };
    res.errors = errors;
    console.error(`boot (pipeline + first render) ${res.bootMs} ms; anomalies ${res.anomalyRows}; page heap ${res.page.jsHeapUsedMB} MB, DOM nodes ${res.page.nodes}; errors ${errors.length}`);
  } finally { await browser.close(); await srv.close(); }
  if (arg("json")) fs.writeFileSync(arg("json"), JSON.stringify(res, null, 1) + "\n");
})().catch((e) => { console.error(e); process.exit(1); });
