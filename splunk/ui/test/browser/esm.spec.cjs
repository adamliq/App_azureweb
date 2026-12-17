// Builder C (DESIGN.md 16.4, 10.6): without a JIT (Edge enhanced security mode; here
// --js-flags=--jitless with an Edge user agent) the probe fails, the banner shows, and the
// results do not change.
"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const { pw, launch, openHarness, call, serve, referenceSelftest, record } = require("./_pw.cjs");

const EDGE_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/147.0.0.0 Safari/537.36 Edg/147.0.0.0";
const PARAMS = { rows: 3000, queries: 120, k: 5 };

test("jitless + Edge: JIT probe fails, ESM banner shown, results unchanged", { skip: !pw && "playwright unavailable", timeout: 600000 }, async () => {
  const srv = await serve(); const browser = await launch({ args: ["--js-flags=--jitless"] });
  try {
    const { page, ctx } = await openHarness(browser, srv.url, "", { userAgent: EDGE_UA });
    const caps = await call(page, "caps");
    assert.equal(caps.ua.brand, "Edge");
    assert.equal(caps.jit.ok, false, `probe ${caps.jit.ms} ms`);
    const banner = await page.textContent("#banner");
    assert.match(banner, /enhanced security mode/);
    assert.match(banner, /JavaScriptJitAllowedForSites/);
    const got = await call(page, "selftest", PARAMS);
    assert.equal(got.digest, (await referenceSelftest(PARAMS)).digest);
    const st = await call(page, "status");
    record("esm", { jit: caps.jit, wasm: caps.wasmSimd, wasmError: caps.wasmError, rung: st.ladder.rung, decision: st.ladder.decision, timings: got.timings });
    await ctx.close();
  } finally { await browser.close(); await srv.close(); }
});

test("with a JIT the probe passes and no banner shows", { skip: !pw && "playwright unavailable", timeout: 300000 }, async () => {
  const srv = await serve(); const browser = await launch({ gpu: false });
  try {
    const { page, ctx } = await openHarness(browser, srv.url, "?wp_rung=js", { userAgent: EDGE_UA });
    const caps = await call(page, "caps");
    assert.equal(caps.jit.ok, true, `probe ${caps.jit.ms} ms`);
    assert.doesNotMatch(await page.textContent("#banner"), /enhanced security mode/);
    record("esm", { jit: caps.jit, withJit: true });
    await ctx.close();
  } finally { await browser.close(); await srv.close(); }
});
