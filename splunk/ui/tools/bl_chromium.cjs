"use strict";
// 0.1.8 stage B: a baseline build in Chromium (the real engine worker) through the Splunk fetch
// path against the mock splunkd (test/mock/mocksplunk.mjs, served on the page's origin). Samples
// the worker heaps (CDP Runtime.getHeapUsage) and this run's renderer RSS; records the plan, the
// sample, the refusal or the stop, and greps the progress events and the page's storage for
// IPv4 literals. Build the harness first (node build.mjs --harness).
//   node tools/bl_chromium.cjs [--events 5000000] [--k 10] [--kprobe 1] [--mem-gb 2] [--min-pct 2] [--json out]
//     0.1.9: [--storage memory|opfs|opfs-sync] (opfs: the stored cells; default memory) [--twice]
//     (a second build of the same window: the reuse) [--unique] (unique references) [--days 7]
const fs = require("node:fs");
const path = require("node:path");
const http = require("node:http");
const argv = process.argv.slice(2);
const arg = (k, d) => { const i = argv.indexOf(`--${k}`); return i >= 0 ? argv[i + 1] : d; };
const UI = path.join(__dirname, "..");
const { launch, serve } = require(path.join(UI, "test", "browser", "_pw.cjs"));

function ppidOf(pid) { try { return Number(/PPid:\s+(\d+)/.exec(fs.readFileSync(`/proc/${pid}/status`, "utf8"))[1]); } catch { return 0; } }
function mine(pid) { for (let p = pid, n = 0; p > 1 && n < 12; p = ppidOf(p), n++) if (p === process.pid) return true; return false; }
function rendererRss() {
  let r = 0;
  for (const pid of fs.readdirSync("/proc")) {
    if (!/^\d+$/.test(pid)) continue;
    let cmd; try { cmd = fs.readFileSync(`/proc/${pid}/cmdline`, "utf8"); } catch { continue; }
    if (!cmd.includes("chrom") || !cmd.includes("--type=renderer") || !mine(Number(pid))) continue;
    try { const m = fs.readFileSync(`/proc/${pid}/status`, "utf8").match(/VmRSS:\s+(\d+)/); if (m) r += Number(m[1]) / 1024; } catch { /* gone */ }
  }
  return r;
}
async function workerHeaps(browser) {
  const cdp = await browser.newBrowserCDPSession();
  const sessions = new Map(), waiting = new Map();
  let seq = 0;
  cdp.on("Target.receivedMessageFromTarget", ({ sessionId, message }) => {
    const m = JSON.parse(message); const w = waiting.get(`${sessionId}:${m.id}`);
    if (w) { waiting.delete(`${sessionId}:${m.id}`); w(m.result || null); }
  });
  const send = (sessionId, method, params = {}) => new Promise((resolve) => {
    const id = ++seq; waiting.set(`${sessionId}:${id}`, resolve);
    cdp.send("Target.sendMessageToTarget", { sessionId, message: JSON.stringify({ id, method, params }) }).catch(() => resolve(null));
    setTimeout(() => { if (waiting.delete(`${sessionId}:${id}`)) resolve(null); }, 2000);
  });
  return {
    async sample() {
      const { targetInfos } = await cdp.send("Target.getTargets");
      let sum = 0;
      for (const t of targetInfos) {
        if (t.type !== "worker") continue;
        if (!sessions.has(t.targetId)) { try { const { sessionId } = await cdp.send("Target.attachToTarget", { targetId: t.targetId, flatten: false }); sessions.set(t.targetId, sessionId); } catch { continue; } }
        const h = await send(sessions.get(t.targetId), "Runtime.getHeapUsage");
        if (h) sum += h.usedSize / 2 ** 20;
      }
      return sum;
    },
    close: () => cdp.detach().catch(() => {}),
  };
}

(async () => {
  const { startMock } = await import(path.join(UI, "test", "mock", "mocksplunk.mjs"));
  const events = Number(arg("events", 5e6)), k = Number(arg("k", 10));
  const mock = await startMock({ events, k, ...(argv.includes("--unique") ? { uniqueRefs: true } : {}), ...(arg("days") ? { days: Number(arg("days")) } : {}), user: { name: "admin", roles: ["admin"] }, jobRate: 1_500_000,
    ...(arg("kprobe") ? { kprobeK: Number(arg("kprobe")) } : {}) });
  // the page's origin forwards splunkd to the mock
  const routes = (req, res, url, body) => {
    if (!url.pathname.startsWith("/en-US/splunkd/")) return false;
    const up = http.request({ host: "127.0.0.1", port: mock.port, path: url.pathname + url.search, method: req.method,
      headers: { "content-type": req.headers["content-type"] || "application/x-www-form-urlencoded" } }, (r) => { res.writeHead(r.statusCode, r.headers); r.pipe(res); });
    up.on("error", () => { try { res.writeHead(502).end(); } catch { /* closed */ } });
    res.on("close", () => up.destroy());
    up.end(body);
    return true;
  };
  const srv = await serve({ routes });
  const browser = await launch({ gpu: false });
  const heaps = await workerHeaps(browser);
  let peakHeap = 0, peakRss = 0, sampling = true, crashed = false;
  const sampler = (async () => { while (sampling) { const h = await heaps.sample().catch(() => 0); peakHeap = Math.max(peakHeap, h); peakRss = Math.max(peakRss, rendererRss()); await new Promise((r) => setTimeout(r, 250)); } })();
  const res = { events, k, kprobe: arg("kprobe") ? Number(arg("kprobe")) : k, rowsInWeek: mock.week.totalRows, memGB: arg("mem-gb") ? Number(arg("mem-gb")) : null, minPct: arg("min-pct") ? Number(arg("min-pct")) : null };
  const t0 = Date.now();
  try {
    const ctx = await browser.newContext();
    const page = await ctx.newPage();
    page.on("crash", () => { crashed = true; });
    await page.goto(`${srv.url}/test/browser/harness.html?wp_rung=js&wp_storage=${arg("storage", "memory")}&wp_source=splunk${arg("base") ? `&wp_base=${arg("base")}` : ""}`);
    await page.waitForFunction(() => window.__webprintReady || window.__webprintError, null, { timeout: 180000 });
    const err = await page.evaluate(() => window.__webprintError || null);
    if (err) throw new Error("harness: " + err);
    const one = () => page.evaluate(async ({ a, b, minPct, memGB }) => {
      const { client } = window.__webprint;
      if (memGB) await client.call("setMemBudget", { budgetGB: memGB }).catch(() => null);
      const t = performance.now();
      try {
        const r = await client.call("buildBaseline", { plan: { earliest: a, latest: b }, name: "scale", ...(minPct ? { minPct } : {}) });
        const digest = await client.call("stateDigest").catch(() => null);
        return { ok: true, ms: Math.round(performance.now() - t), summary: r, sliced: await client.call("lastSliced").catch(() => null), digest };
      } catch (e) {
        return { ok: false, ms: Math.round(performance.now() - t), error: { name: e?.name, message: String(e?.message || e).slice(0, 400), code: e?.detail?.code ?? e?.code ?? null, stage: e?.detail?.stage ?? null } };
      }
    }, { a: mock.week.t0, b: mock.week.t0 + Number(arg("days", 7)) * 86400, minPct: res.minPct, memGB: res.memGB });
    Object.assign(res, await one());
    if (argv.includes("--twice")) {
      const p0 = peakHeap;
      peakHeap = 0;
      const again = await one();
      res.second = { ok: again.ok, ms: again.ms, sliced: again.sliced, summary: again.summary, sameDigest: JSON.stringify(again.digest) === JSON.stringify(res.digest), digestDiff: Object.keys(res.digest || {}).filter((k) => again.digest?.[k] !== res.digest[k]), peakWorkerHeapMB: null, error: again.error };
      res.second.peakWorkerHeapMB = Math.round(peakHeap);
      peakHeap = Math.max(p0, peakHeap);
    }
    const dump = await page.evaluate(() => JSON.stringify({ ev: window.__webprintEvents, ls: { ...localStorage }, ss: { ...sessionStorage } }));
    const ips = (dump.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g) || []).filter((x) => x.split(".").every((p) => +p <= 255));
    res.ipHits = ips.length;
    const evs = JSON.parse(dump).ev;
    res.warns = [...new Set(evs.map((e) => e.warn?.code ?? e.data?.warn?.code ?? null).filter(Boolean))];
  } catch (e) {
    res.ok = false; res.error = { message: String(e?.message || e).slice(0, 300) };
  }
  res.crashed = crashed;
  res.wallS = (Date.now() - t0) / 1000;
  sampling = false; await sampler;
  res.peakWorkerHeapMB = Math.round(peakHeap); res.peakRendererMB = Math.round(peakRss);
  const s = mock.stats;
  res.mock = { jobs: s.jobs, exports: s.exports, irMB: Math.round(s.irBytesSent / 2 ** 20), irRows: s.irRowsSent, pushdown: s.pushdown || 0, refused429: s.refused429, refused408: s.refused408, left: mock.leftJobs().length };
  console.log(JSON.stringify(res));
  if (arg("json")) fs.writeFileSync(arg("json"), JSON.stringify(res, null, 1));
  await heaps.close().catch(() => {}); await browser.close().catch(() => {}); await srv.close(); await mock.close();
  process.exit(0);
})();
