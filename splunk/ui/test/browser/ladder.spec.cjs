// Builder C (DESIGN.md 16.4): the ladder's choices and fallbacks never change an answer.
"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const { pw, launch, openHarness, call, serve, referenceSelftest, record } = require("./_pw.cjs");

const PARAMS = { rows: 6000, queries: 300, k: 5 };
let REF = null;
const ref = async () => (REF ||= await referenceSelftest(PARAMS));
const skip = !pw && "playwright unavailable";

test("auto: the benchmark runs and picks a rung whose correctness check passed", { skip, timeout: 600000 }, async () => {
  const srv = await serve(); const browser = await launch();
  try {
    const { page, ctx } = await openHarness(browser, srv.url, "?wp_storage=memory");
    const st = await call(page, "status");
    const d = st.ladder.decision;
    assert.ok(!d.forced && Array.isArray(d.timings), JSON.stringify(d));
    const chosen = d.timings.find((x) => x.name === d.rung);
    assert.ok(chosen && chosen.ok, `chosen rung ${d.rung} passed its check`);
    for (const x of d.timings) assert.ok(x.ok, `${x.name}: ${x.error}`);
    assert.equal(st.ladder.rung, d.rung);
    record("ladder", { what: "auto", decision: d });
    const again = await call(page, "bench", { force: true });
    assert.ok(again.timings.every((x) => x.ok));
    assert.equal((await call(page, "selftest", PARAMS)).digest, (await ref()).digest);
    await ctx.close();
  } finally { await browser.close(); await srv.close(); }
});

test("a decision cached in storage is reused on the next start", { skip, timeout: 600000 }, async () => {
  const srv = await serve(); const browser = await launch();
  try {
    const ctx = await browser.newContext();
    const a = await openHarness(browser, srv.url, "", { context: ctx });
    const d1 = (await call(a.page, "status")).ladder.decision;
    await a.page.close();
    const b = await openHarness(browser, srv.url, "", { context: ctx });
    const st = await call(b.page, "status");
    assert.equal(st.ladder.decision.cached, true);
    assert.equal(st.ladder.decision.rung, d1.rung);
    const init = await b.page.evaluate(() => window.__webprint.init);
    record("ladder", { what: "cached-start", initMs: init.ms });
    await ctx.close();
  } finally { await browser.close(); await srv.close(); }
});

test("device lost mid-run: falls to the WASM rung and the results are unchanged", { skip, timeout: 600000 }, async () => {
  const srv = await serve(); const browser = await launch();
  try {
    const { page, ctx } = await openHarness(browser, srv.url, "?wp_rung=gpu&wp_storage=memory");
    assert.equal((await call(page, "status")).ladder.rung, "gpu");
    const got = await page.evaluate(async (params) => {
      const c = window.__webprint.client;
      const run = c.call("selftest", params);
      await new Promise((r) => setTimeout(r, 150));
      await c.call("loseDevice");
      return run;
    }, { ...PARAMS, rows: 20000, queries: 1500 });
    const st = await call(page, "status");
    assert.equal(st.ladder.rung, "wasm", JSON.stringify(st.ladder));
    assert.match(st.ladder.disabled.gpu, /lost/);
    const events = await page.evaluate(() => window.__webprintEvents.filter((e) => e.type === "capsChanged"));
    assert.ok(events.some((e) => /lost/.test(e.reason || "")), "capsChanged told the page");
    // the same workload, uninterrupted, on the JS reference
    const want = await referenceSelftest({ ...PARAMS, rows: 20000, queries: 1500 });
    assert.deepEqual({ ...got.parts, files: null, reload: null, tar: null }, { ...want.parts, files: null, reload: null, tar: null });
    await ctx.close();
  } finally { await browser.close(); await srv.close(); }
});

test("no WebGPU adapter (VDI): gpu unavailable, same results", { skip, timeout: 600000 }, async () => {
  const srv = await serve(); const browser = await launch({ gpu: false });
  try {
    const { page, ctx } = await openHarness(browser, srv.url, "?wp_rung=gpu");
    const st = await call(page, "status");
    const caps = await call(page, "caps");
    assert.equal(caps.gpu, null);
    assert.ok(caps.gpuReason);
    assert.notEqual(st.ladder.rung, "gpu");
    assert.equal(st.ladder.available.gpu, false);
    assert.equal((await call(page, "selftest", PARAMS)).digest, (await ref()).digest);
    await ctx.close();
  } finally { await browser.close(); await srv.close(); }
});

test("CSP without wasm-unsafe-eval: WASM disabled, JS kernels, same results", { skip, timeout: 600000 }, async () => {
  const srv = await serve({ headers: { "Content-Security-Policy": "default-src 'self'; script-src 'self'; worker-src 'self'" } });
  const browser = await launch();
  try {
    const { page, ctx, errors } = await openHarness(browser, srv.url, "?wp_rung=wasm");
    const caps = await call(page, "caps");
    assert.equal(caps.wasmCompileAllowed, false, "CSP blocked WebAssembly.compile");
    assert.equal(caps.wasmSimd, false);
    const st = await call(page, "status");
    assert.equal(st.ladder.rung, "js");
    assert.equal(st.ladder.kernel, "js");
    assert.equal((await call(page, "selftest", PARAMS)).digest, (await ref()).digest);
    record("ladder", { what: "csp", wasmError: caps.wasmError, errors: errors.slice(0, 3) });
    await ctx.close();
  } finally { await browser.close(); await srv.close(); }
});

test("storage rungs (OPFS sync, OPFS async, IndexedDB, memory) give the same results", { skip, timeout: 600000 }, async () => {
  const srv = await serve(); const browser = await launch();
  try {
    for (const s of ["opfs-sync", "opfs", "idb", "memory"]) {
      const { page, ctx } = await openHarness(browser, srv.url, `?wp_rung=js&wp_storage=${s}`);
      const st = await call(page, "status");
      assert.equal(st.storage, s);
      const got = await call(page, "selftest", PARAMS);
      assert.equal(got.digest, (await ref()).digest, `storage ${s}`);
      record("ladder", { what: "storage", storage: s, timings: got.timings });
      await ctx.close();
    }
  } finally { await browser.close(); await srv.close(); }
});

test("pool variants: P = 0 and a page-created pool give the same results", { skip, timeout: 600000 }, async () => {
  const srv = await serve(); const browser = await launch();
  try {
    for (const q of ["?wp_pool=0", "?wp_pool=page&wp_rung=js"]) {
      const { page, ctx } = await openHarness(browser, srv.url, q);
      const st = await call(page, "status");
      if (q.includes("=0")) assert.equal(st.ladder.P, 0);
      else { assert.equal(st.ladder.rung, "js"); assert.equal(st.ladder.P, 2); }
      assert.equal((await call(page, "selftest", PARAMS)).digest, (await ref()).digest, q);
      await ctx.close();
    }
  } finally { await browser.close(); await srv.close(); }
});
