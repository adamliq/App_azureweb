// Builder C (DESIGN.md 16.4, 11.5): sleeping tabs and reloads never change a job's result.
"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const { pw, launch, openHarness, call, serve } = require("./_pw.cjs");

const skip = !pw && "playwright unavailable";
const N = 6;
// the test job's result: step i returns prev * 31 + i + 1 (deterministic)
const WANT = Array.from({ length: N }, (_, i) => i).reduce((p, i) => p * 31 + i + 1, 0);

test("frozen and resumed (CDP Page.setWebLifecycleState) mid-job: same result", { skip, timeout: 300000 }, async () => {
  const srv = await serve(); const browser = await launch({ gpu: false });
  try {
    const { page, ctx } = await openHarness(browser, srv.url, "?wp_rung=js");
    const cdp = await ctx.newCDPSession(page);
    await page.evaluate((n) => { window.__job = window.__webprint.client.call("testJob", { n, ms: 250 }); }, N);
    await page.waitForFunction(() => window.__webprintEvents.some((e) => e.type === "progress" && e.done >= 2), null, { timeout: 60000 });
    await cdp.send("Page.setWebLifecycleState", { state: "frozen" });
    await new Promise((r) => setTimeout(r, 1200));
    await cdp.send("Page.setWebLifecycleState", { state: "active" });
    const res = await page.evaluate(() => window.__job);
    assert.equal(res.result, WANT);
    assert.ok(res.steps.every(Boolean));
    await ctx.close();
  } finally { await browser.close(); await srv.close(); }
});

test("reload mid-job: the job is offered for resume and finishes with the same result", { skip, timeout: 300000 }, async () => {
  const srv = await serve(); const browser = await launch({ gpu: false });
  try {
    const ctx = await browser.newContext();
    const a = await openHarness(browser, srv.url, "?wp_rung=js&wp_storage=opfs", { context: ctx });
    await a.page.evaluate((n) => { window.__webprint.client.call("testJob", { n, ms: 300 }).catch(() => {}); }, N);
    await a.page.waitForFunction(() => window.__webprintEvents.some((e) => e.type === "progress" && e.done >= 3), null, { timeout: 60000 });
    await a.page.reload();
    await a.page.waitForFunction(() => window.__webprintReady || window.__webprintError, null, { timeout: 120000 });
    const init = await a.page.evaluate(() => window.__webprint.init);
    const left = init.jobs.filter((j) => j.kind === "test");
    assert.equal(left.length, 1, JSON.stringify(init.jobs));
    const done = left[0].steps.filter((s) => s.done).length;
    assert.ok(done >= 2 && done < N, `steps done before the reload: ${done}`);   // the 3rd may be mid-save
    const res = await call(a.page, "testJob", { jobId: left[0].id });
    assert.equal(res.result, WANT);
    const after = await call(a.page, "jobs");
    assert.equal(after.find((j) => j.id === left[0].id).status, "done");
    await call(a.page, "discard", { jobId: left[0].id });
    await ctx.close();
  } finally { await browser.close(); await srv.close(); }
});

test("storage quota exhausted: a clear error, not a hang", { skip, timeout: 300000 }, async () => {
  const srv = await serve(); const browser = await launch({ gpu: false });
  try {
    for (const storage of ["opfs", "idb"]) {
      const { page, ctx } = await openHarness(browser, srv.url, `?wp_rung=js&wp_storage=${storage}`);
      const cdp = await ctx.newCDPSession(page);
      await cdp.send("Storage.overrideQuotaForOrigin", { origin: new URL(srv.url).origin, quotaSize: 2 * 1024 * 1024 });
      const err = await page.evaluate(() => window.__webprint.client.call("diagWrite", { bytes: 16 * 1024 * 1024 }).then(() => null, (e) => `${e.name}: ${e.message}`));
      assert.match(err || "", /QuotaError: browser storage is full/, storage);
      await cdp.send("Storage.overrideQuotaForOrigin", { origin: new URL(srv.url).origin });
      const ok = await call(page, "diagWrite", { bytes: 1024 });
      assert.equal(ok.ok, true);
      await ctx.close();
    }
  } finally { await browser.close(); await srv.close(); }
});
