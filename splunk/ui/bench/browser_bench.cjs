// Browser benchmark (DESIGN.md 18.2): the harness page in headless Chromium with SwiftShader
// WebGPU, per rung: start-up, batch search, cluster links; once: interactive queries and store
// reload at 1M rows. Writes bench/results/<date>.json and prints a Markdown table.
//   node bench/browser_bench.cjs [--rows 100000] [--queries 2000] [--big 1000000] [--links 20000]
"use strict";
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { launch, openHarness, call, serve, pw, GPU_FLAGS } = require("../test/browser/_pw.cjs");

const arg = (k, d) => { const i = process.argv.indexOf(`--${k}`); return i > 0 ? Number(process.argv[i + 1]) : d; };
const ROWS = arg("rows", 100000), QUERIES = arg("queries", 2000), BIG = arg("big", 1000000), LINKS = arg("links", 20000);

(async () => {
  if (!pw) throw new Error("playwright unavailable");
  const srv = await serve();
  const browser = await launch();
  const results = { machine: { cpus: os.cpus().length, model: os.cpus()[0].model, memGB: Math.round(os.totalmem() / 2 ** 30), node: process.version },
    browser: browser.version(), flags: GPU_FLAGS, command: `node bench/browser_bench.cjs --rows ${ROWS} --queries ${QUERIES} --big ${BIG} --links ${LINKS}`, rungs: [] };
  try {
    // cold start (no cached decision): capabilities + benchmark
    {
      const ctx = await browser.newContext();
      const t0 = Date.now();
      const { page } = await openHarness(browser, srv.url, "", { context: ctx });
      const wall = Date.now() - t0;
      const init = await page.evaluate(() => window.__webprint.init);
      const st = await call(page, "status");
      await page.close();
      const t1 = Date.now();
      const b = await openHarness(browser, srv.url, "", { context: ctx });
      const wall2 = Date.now() - t1;
      const init2 = await b.page.evaluate(() => window.__webprint.init);
      results.startup = { coldInitMs: init.ms, coldWallMs: wall, decision: st.ladder.decision, cachedInitMs: init2.ms, cachedWallMs: wall2, jit: init.caps.jit };
      await ctx.close();
    }
    for (const rung of ["gpu", "wasm", "js", "single"]) {
      const { page, ctx } = await openHarness(browser, srv.url, `?wp_rung=${rung}&wp_storage=memory`);
      const s = await call(page, "benchSearch", { rows: ROWS, queries: QUERIES, k: 5 });
      const l = await call(page, "benchLinks", { n: LINKS });
      results.rungs.push({ rung, search: s, links: l });
      console.error(`${rung}: search ${s.ms.toFixed(0)} ms (${s.qps.toFixed(0)} q/s), links ${l.ms.toFixed(0)} ms`);
      await ctx.close();
    }
    const digests = new Set(results.rungs.map((r) => r.search.digest));
    const ldigests = new Set(results.rungs.map((r) => r.links.digest));
    results.identical = digests.size === 1 && ldigests.size === 1;
    {
      const { page, ctx } = await openHarness(browser, srv.url, "?wp_rung=js&wp_storage=opfs-sync");
      results.interactive = await call(page, "benchInteractive", { rows: BIG });
      results.reload = await call(page, "benchReload", { rows: BIG });
      const mem = await call(page, "status");
      results.memory = mem.memory;
      await ctx.close();
    }
    // the same reload on the other storage rungs (OPFS without sync handles, IndexedDB)
    results.reloads = [results.reload];
    for (const storage of ["opfs", "idb"]) {
      const { page, ctx } = await openHarness(browser, srv.url, `?wp_rung=js&wp_storage=${storage}`);
      const r = await call(page, "benchReload", { rows: BIG });
      results.reloads.push(r);
      console.error(`reload ${r.storage}: save ${r.saveMs.toFixed(0)} ms, write ${r.writeMs.toFixed(0)} ms, load ${r.loadMs.toFixed(0)} ms, first query ${r.firstQueryMs.toFixed(0)} ms`);
      await ctx.close();
    }
  } finally { await browser.close(); await srv.close(); }
  const dir = path.join(__dirname, "results");
  fs.mkdirSync(dir, { recursive: true });
  const file = path.join(dir, `${new Date().toISOString().slice(0, 10)}.json`);
  fs.writeFileSync(file, JSON.stringify(results, null, 1));
  const L = [`| Rung | P | kernel | searchMany ${ROWS} x ${QUERIES}, k=5 | queries/s | links ${LINKS} near-identical |`, "|---|---|---|---|---|---|"];
  for (const r of results.rungs) L.push(`| ${r.rung} | ${r.search.P} | ${r.search.kernel} | ${r.search.ms.toFixed(0)} ms | ${r.search.qps.toFixed(0)} | ${r.links.ms.toFixed(0)} ms |`);
  console.log(L.join("\n"));
  console.log(JSON.stringify({ identical: results.identical, startup: results.startup, interactive: results.interactive, reloads: results.reloads }, null, 1));
  console.log(`wrote ${file}`);
})().catch((e) => { console.error(e); process.exit(1); });
