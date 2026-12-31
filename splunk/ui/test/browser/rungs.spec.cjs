// Builder C (DESIGN.md 16.4): every forced rung gives the same answer. The runtime self-test
// (search, loo, links, a spilled plan, store save/load and state tar round trip) must produce
// the digest that Node computes with the JS reference; on the GPU rung the GPU must actually
// nominate the candidates. When builder B's pipeline is registered, the full analysis on the
// demo IR must also be equal on every rung (skipped until then).
"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const { pw, launch, openHarness, call, serve, referenceSelftest, record, ROOT, assertParityDigest } = require("./_pw.cjs");

const PARAMS = { rows: 6000, queries: 300, k: 5 };
const RUNGS = ["gpu", "wasm", "js", "single", "main"];

test("every rung returns the JS reference results", { skip: !pw && "playwright unavailable", timeout: 900000 }, async (t) => {
  const ref = await referenceSelftest(PARAMS);
  const srv = await serve();
  const browser = await launch();
  try {
    for (const rung of RUNGS) {
      await t.test(rung, async () => {
        const { page, ctx, errors } = await openHarness(browser, srv.url, `?wp_rung=${rung}`);
        try {
          const st = await call(page, "status");
          assert.equal(st.ladder.rung, rung, `rung ${rung} was not taken: ${JSON.stringify(st.ladder.disabled)}`);
          if (rung === "main") assert.equal(await page.evaluate(() => window.__webprintMode), "main-thread");
          const got = await call(page, "selftest", PARAMS);
          assert.deepEqual(got.parts, ref.parts, `rung ${rung}`);
          assert.equal(got.digest, ref.digest);
          const after = await call(page, "status");
          if (rung === "gpu") {
            const g = after.ladder.gpuStats;
            assert.ok(g.queries > 0, "the GPU scored queries");
            assert.ok(g.cpuFallback < g.queries, `every GPU query fell back to the CPU (${JSON.stringify(g)})`);
          }
          record("rungs", { rung, P: got.P, kernel: got.kernel, storage: st.storage, timings: got.timings, gpuStats: after.ladder.gpuStats, gpu: st.ladder.gpu && { vendor: st.ladder.gpu.vendor, architecture: st.ladder.gpu.architecture, isFallback: st.ladder.gpu.isFallback } });
          assert.deepEqual(errors.filter((e) => !/favicon/.test(e)), []);
        } finally { await ctx.close(); }
      });
    }
  } finally { await browser.close(); await srv.close(); }
});

test("full analysis on the demo IR is identical on every rung and equals the Python report", { skip: !pw && "playwright unavailable", timeout: 1800000 }, async (t) => {
  const demo = path.join(ROOT, "..", "..", "docs", "demo", "data");
  if (!fs.existsSync(path.join(demo, "manifest.json"))) { t.skip("no demo IR"); return; }
  const man = JSON.parse(fs.readFileSync(path.join(demo, "manifest.json"), "utf8"));
  const srv = await serve({ extraRoots: { "/demo/": demo } });
  const browser = await launch();
  try {
    const digests = new Map();
    for (const rung of RUNGS) {
      const { page, ctx, errors } = await openHarness(browser, srv.url, `?wp_rung=${rung}`);
      try {
        // the demo flow (src/ui/demo.js): config, baseline files, tune --apply, detect --detail
        const out = await page.evaluate(async (m) => {
          const c = window.__webprint.client;
          const bytes = async (n) => (await fetch(`/demo/${n}`)).arrayBuffer();
          const files = async (names) => Promise.all(names.map(async (n) => ({ name: n, data: await bytes(n) })));
          if (m.config) await c.call("setConfig", { config: await (await fetch(`/demo/${m.config}`)).json() });
          await c.call("buildBaseline", { files: await files(m.baseline), name: "rungs", mode: "replace" });
          await c.call("tune", { apply: true });
          const run = await c.call("detect", { files: await files(m.live), detail: true });
          const canon = await c.call("exportRun", { runId: run.runId, format: "canonical" });
          const d = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(canon.text));
          const st = await c.call("status");
          return { sha: [...new Uint8Array(d)].map((b) => b.toString(16).padStart(2, "0")).join(""), rung: st.ladder.rung, gpu: st.ladder.gpuStats };
        }, man);
        assert.equal(out.rung, rung);
        if (rung === "gpu") assert.ok(out.gpu && out.gpu.queries > 0, `the GPU scored no queries: ${JSON.stringify(out.gpu)}`);
        digests.set(rung, out.sha);
        record("rungs", { test: "demo-analysis", rung, sha: out.sha, gpu: out.gpu || null });
        assert.deepEqual(errors, []);
      } finally { await ctx.close(); }
    }
    assert.equal(new Set(digests.values()).size, 1, `reports differ across rungs: ${JSON.stringify([...digests])}`);
    assertParityDigest(assert, [...digests.values()][0], man.report.canonical_sha256, "the browser report equals the Python engine's");
  } finally { await browser.close(); await srv.close(); }
});
