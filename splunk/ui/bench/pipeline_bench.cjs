// End-to-end engine benchmark in Chromium (splunk/PERFORMANCE.md): the harness page boots the
// engine worker from a built bundle (or src/), then build baseline -> tune -> detect -> the view
// queries run on IR files served by a local server, exactly as the Data view runs them on
// uploaded files. Per stage: wall time from the engine's progress events; memory: the heap of
// every worker (CDP Runtime.getHeapUsage through the browser session) and the renderer
// processes' RSS (/proc), sampled every 250 ms; the page thread's long tasks.
//
//   node bench/pipeline_bench.cjs --data DIR [--rung auto|gpu|wasm|js|single|main]
//        [--base dist-dir-url-path/] [--label x] [--json OUT] [--no-gpu] [--no-export] [--detects N] [--gc]
//        [--export-format canonical|json|jsonl] [--export-as text|blob|sha256]
//
// --no-export skips the canonical export (bench and demo path only; Analyse alone is the user
// path); --detects N runs Analyse N times in a row (earlier runs are released, PERFORMANCE.md
// "Memory guard"); --gc collects garbage in every worker (CDP) before and after each Analyse and
// reports the retained heap (retainedMB). The per-stage peaks name the engine's last stage.
// --export-format picks the export (default canonical; json and jsonl are the Anomalies view's
// user path) and --export-as how it comes back: text (one string, the default and the only form
// before the streamed exports), blob (streamed into a Blob in the worker) or sha256 (canonical
// only: digested in the worker, as the demo badge does). The digest is the same in every form.
//
// DIR holds baseline.wpir.csv.gz, baseline_extras.wpir.csv.gz, live.wpir.csv.gz,
// live_extras.wpir.csv.gz and config.json (bench/gen_ir.sh --split). --base is the folder the
// worker loads engine.host.mjs from: default the built app (app/webprint/appserver/static/pages/,
// run `node build.mjs` first); "dev" for src/; any other directory is served as /alt/.
"use strict";
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const crypto = require("node:crypto");
const { launch, openHarness, call, serve, pw, GPU_FLAGS } = require("../test/browser/_pw.cjs");

const argv = process.argv.slice(2);
const arg = (k, d) => { const i = argv.indexOf(`--${k}`); return i >= 0 ? argv[i + 1] : d; };
const DATA = arg("data");
if (!DATA) { console.error("usage: pipeline_bench.cjs --data DIR [--rung R] [--base DIR] [--json OUT]"); process.exit(2); }
const RUNG = arg("rung", "auto");
const LABEL = arg("label", "");
const PAGES = path.join(__dirname, "..", "..", "app", "webprint", "appserver", "static", "pages");
const BASE = arg("base", PAGES);

/** RSS (MB) of this run's Chromium renderer and GPU processes */
function chromiumRss() {
  const out = { renderer: 0, gpu: 0 };
  for (const pid of fs.readdirSync("/proc")) {
    if (!/^\d+$/.test(pid)) continue;
    let cmd;
    try { cmd = fs.readFileSync(`/proc/${pid}/cmdline`, "utf8"); } catch { continue; }
    if (!cmd.includes("chrom") || !cmd.includes("--type=")) continue;
    const kind = cmd.includes("--type=renderer") ? "renderer" : cmd.includes("--type=gpu-process") ? "gpu" : null;
    if (!kind) continue;
    try {
      const m = fs.readFileSync(`/proc/${pid}/status`, "utf8").match(/VmRSS:\s+(\d+)/);
      if (m) out[kind] += Number(m[1]) / 1024;
    } catch { /* gone */ }
  }
  return out;
}

/** Heap of every worker target, through a browser CDP session (non-flat sessions) */
async function workerHeaps(browser) {
  const cdp = await browser.newBrowserCDPSession();
  const sessions = new Map();          // targetId -> {sessionId, url}
  const waiting = new Map();
  let seq = 0;
  cdp.on("Target.receivedMessageFromTarget", ({ sessionId, message }) => {
    const m = JSON.parse(message);
    const w = waiting.get(`${sessionId}:${m.id}`);
    if (w) { waiting.delete(`${sessionId}:${m.id}`); w(m.result || null); }
  });
  const send = (sessionId, method, params = {}) => new Promise((resolve) => {
    const id = ++seq;
    waiting.set(`${sessionId}:${id}`, resolve);
    cdp.send("Target.sendMessageToTarget", { sessionId, message: JSON.stringify({ id, method, params }) }).catch(() => resolve(null));
    setTimeout(() => { if (waiting.delete(`${sessionId}:${id}`)) resolve(null); }, 2000);
  });
  return {
    async sample() {
      const { targetInfos } = await cdp.send("Target.getTargets");
      const res = {};
      for (const t of targetInfos) {
        if (t.type !== "worker") continue;
        if (!sessions.has(t.targetId)) {
          try {
            const { sessionId } = await cdp.send("Target.attachToTarget", { targetId: t.targetId, flatten: false });
            sessions.set(t.targetId, { sessionId, name: t.title || t.url });
          } catch { continue; }
        }
        const s = sessions.get(t.targetId);
        const h = await send(s.sessionId, "Runtime.getHeapUsage");
        if (h) res[t.targetId] = h.usedSize / 2 ** 20;
      }
      return res;
    },
    /** collect garbage in every worker, then the heap in use (MB, summed): the retained heap */
    async gc() {
      for (const s of sessions.values()) await send(s.sessionId, "HeapProfiler.collectGarbage");
      return Object.values(await this.sample()).reduce((a, b) => a + b, 0);
    },
    close: () => cdp.detach().catch(() => {}),
  };
}

(async () => {
  if (!pw) throw new Error("playwright unavailable");
  const extraRoots = { "/data/": path.resolve(DATA) + path.sep };
  let baseUrl;
  if (BASE === "dev") baseUrl = "./dev/";
  else { extraRoots["/alt/"] = path.resolve(BASE) + path.sep; baseUrl = "/alt/"; }
  const srv = await serve({ extraRoots });
  const browser = await launch({ gpu: !argv.includes("--no-gpu") });   // default V8 heap limits, as an analyst has them
  const heaps = await workerHeaps(browser);
  const cfg = fs.existsSync(path.join(DATA, "config.json")) ? JSON.parse(fs.readFileSync(path.join(DATA, "config.json"), "utf8")) : {};
  const files = (p) => ["", "_extras"].map((x) => `${p}${x}.wpir.csv.gz`).filter((n) => fs.existsSync(path.join(DATA, n)));
  const res = { label: LABEL, data: path.resolve(DATA), rung: RUNG, base: BASE, browser: browser.version(), flags: GPU_FLAGS,
    machine: { cpus: os.cpus().length, model: os.cpus()[0].model, memGB: Math.round(os.totalmem() / 2 ** 30) },
    inputBytes: [...files("baseline"), ...files("live")].reduce((n, f) => n + fs.statSync(path.join(DATA, f)).size, 0) };
  let peak = { workerHeapMB: 0, rendererMB: 0, gpuMB: 0 }, sampling = true, livePage = null;
  const samples = [];
  const sampler = (async () => {
    while (sampling) {
      const h = await heaps.sample().catch(() => ({}));
      const sum = Object.values(h).reduce((a, b) => a + b, 0);
      const r = chromiumRss();
      // the engine's last progress stage, so a crash (heap limit) can be placed
      const stage = livePage ? await livePage.evaluate(() => { const p = (window.__webprintEvents || []).filter((e) => e.type === "progress"); const e = p[p.length - 1]; return e ? `${e.op ? `${e.op}/` : ""}${e.stage ?? e.cur?.id}` : null; }).catch(() => null) : null;
      samples.push({ t: Date.now(), workerHeapMB: Math.round(sum), rendererMB: Math.round(r.renderer), gpuMB: Math.round(r.gpu), stage });
      peak = { workerHeapMB: Math.max(peak.workerHeapMB, sum), rendererMB: Math.max(peak.rendererMB, r.renderer), gpuMB: Math.max(peak.gpuMB, r.gpu) };
      await new Promise((r2) => setTimeout(r2, 250));
    }
  })();
  try {
    const q = `?wp_rung=${RUNG}&wp_storage=memory&wp_base=${encodeURIComponent(baseUrl)}`;
    const t0 = Date.now();
    const { page } = await openHarness(browser, srv.url, q, { timeout: 180000 });
    res.bootMs = Date.now() - t0;
    livePage = page;
    // --gc: the retained worker heap after each Analyse (garbage collected through CDP)
    if (argv.includes("--gc")) await page.exposeFunction("__wpBenchGc", async () => Math.round(await heaps.gc()));
    res.init = await page.evaluate(() => ({ ms: window.__webprint.init.ms, rung: window.__webprint.init.ladder.rung, P: window.__webprint.init.ladder.P,
      decision: window.__webprint.init.ladder.decision || null, mode: window.__webprintMode }));
    const out = await page.evaluate(async ({ cfg, bfiles, lfiles, noExport, expFormat, expAs, nDetect }) => {
      const { client } = window.__webprint;
      const ev = window.__webprintEvents;
      const long = [];
      try {
        new PerformanceObserver((l) => { for (const e of l.getEntries()) long.push({ type: e.entryType, d: e.duration }); })
          .observe({ type: "long-animation-frame", buffered: false });
      } catch { /* LoAF unsupported */ }
      try {
        new PerformanceObserver((l) => { for (const e of l.getEntries()) long.push({ type: "longtask", d: e.duration }); })
          .observe({ type: "longtask", buffered: false });
      } catch { /* unsupported */ }
      // a 50 ms heartbeat on the page thread: its worst lateness is the INP-like stall a click would see
      let worst = 0, last = performance.now();
      const hb = setInterval(() => { const n = performance.now(); worst = Math.max(worst, n - last - 50); last = n; }, 50);
      const get = async (n) => ({ name: n, data: await (await fetch(`/data/${n}`)).arrayBuffer() });
      const stages = [];
      const timed = async (name, f) => {
        const from = ev.length, a = performance.now();
        const r = await f();
        const b = performance.now();
        // split the call by the engine's progress events
        // (progress v2 snapshots: the current stage id, at each change only)
        const sid = (e) => e.stage ?? e.cur?.id ?? null;
        const pe = ev.slice(from).filter((e) => e.type === "progress" && sid(e) && !String(sid(e)).startsWith("ingest"))
          .filter((e, i, all) => i === 0 || sid(all[i - 1]) !== sid(e)).map((e) => ({ ...e, stage: sid(e) }));
        let prev = a, prevName = `${name}:start`;
        const sub = [];
        for (const e of pe) { sub.push([prevName, Math.round(e.t - prev)]); prev = e.t; prevName = `${name}:${e.stage}`; }
        sub.push([prevName, Math.round(b - prev)]);
        stages.push({ stage: name, ms: Math.round(b - a), sub });
        return r;
      };
      await client.call("setConfig", { config: cfg });
      const bf = await timed("fetch baseline", () => Promise.all(bfiles.map(get)));
      const base = await timed("buildBaseline", () => client.call("buildBaseline", { files: bf }));
      const tune = await timed("tune", () => client.call("tune", { apply: true }));
      const lf = await timed("fetch live", () => Promise.all(lfiles.map(get)));
      let det = null;
      const retained = [];
      if (window.__wpBenchGc) retained.push(await window.__wpBenchGc());
      for (let i = 0; i < nDetect; i++, window.__wpBenchGc && retained.push(await window.__wpBenchGc())) det = await timed(i ? `detect ${i + 1}` : "detect", () => client.call("detect", { files: nDetect > 1 ? lf.map((f) => ({ name: f.name, data: f.data.slice(0) })) : lf, detail: true }));
      await timed("view overview", () => client.call("overview", {}));
      await timed("view anomalies (page 1)", () => client.call("anomalies", { offset: 0, limit: 100 }));
      await timed("view patterns", () => client.call("patterns", {}));
      await timed("view campaigns", () => client.call("campaigns", {}));
      await timed("view graph", () => client.call("graph", {}));
      const exp = noExport ? null : await timed(`export ${expFormat}${expAs === "text" ? "" : ` (${expAs})`}`, () => client.call("exportRun", { format: expFormat, as: expAs }));
      clearInterval(hb);
      const longs = long.slice();               // the bench's own digest below is not counted
      const hex = (d) => Array.from(new Uint8Array(d), (x) => x.toString(16).padStart(2, "0")).join("");
      // an engine without the streamed exports ignores `as` and returns text
      const digest = !exp ? null : exp.sha256 ? exp.sha256 : exp.blob ? hex(await crypto.subtle.digest("SHA-256", await exp.blob.arrayBuffer()))
        : hex(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(exp.text)));
      const expBytes = !exp ? null : exp.bytes ?? exp.blob?.size ?? new TextEncoder().encode(exp.text).length;
      const st = await client.call("status");
      return { stages, retainedMB: retained, baseline: base, tune: { queries: tune.queries, threshold: tune.suggested_outlier_threshold }, sessions: det.sessions,
        anomalies: det.anomalies, report_sha256: digest, reportBytes: expBytes, exportForm: exp ? (exp.sha256 ? "sha256" : exp.blob ? "blob" : "text") : null, ladder: st.ladder,
        page: { longTasks: longs.filter((x) => x.type === "longtask").length, longestTaskMs: Math.round(Math.max(0, ...longs.map((x) => x.d))),
          loaf: longs.filter((x) => x.type === "long-animation-frame").length, heartbeatWorstLateMs: Math.round(worst) } };
    }, { cfg, bfiles: files("baseline"), lfiles: files("live"), noExport: argv.includes("--no-export"), expFormat: arg("export-format", "canonical"), expAs: arg("export-as", "text"), nDetect: Math.max(1, Number(arg("detects", 1)) || 1) });
    Object.assign(res, out);
    const cs = await page.context().newCDPSession(page);
    await cs.send("Performance.enable").catch(() => {});
    const m = await cs.send("Performance.getMetrics").catch(() => null);
    const h = m && m.metrics.find((x) => x.name === "JSHeapUsedSize");
    if (h) res.pageJsHeapMB = Math.round(h.value / 2 ** 20);
  } catch (e) {
    res.error = String(e.message || e).split("\n")[0];
    const last = samples.filter((x) => x.stage).slice(-1)[0] || null;
    console.error(`FAILED: ${res.error}; last stage ${last && last.stage}; last samples ${JSON.stringify(samples.slice(-4))}`);
  } finally {
    sampling = false;
    await sampler;
    res.peak = { workerHeapMB: Math.round(peak.workerHeapMB), rendererRssMB: Math.round(peak.rendererMB), gpuRssMB: Math.round(peak.gpuMB) };
    res.samples = samples.length;
    const per = {};
    for (const x of samples) {
      const k = x.stage || "(none)";
      const q = per[k] || (per[k] = { n: 0, workerHeapMB: 0, rendererMB: 0 });
      q.n++; q.workerHeapMB = Math.max(q.workerHeapMB, x.workerHeapMB); q.rendererMB = Math.max(q.rendererMB, x.rendererMB);
    }
    res.perStagePeak = per;
    await heaps.close();
    await browser.close();
    await srv.close();
  }
  if (res.error) {
    if (arg("json")) fs.writeFileSync(arg("json"), JSON.stringify({ ...res, samplesList: samples }, null, 1) + "\n");
    process.exit(3);
  }
  const total = res.stages.reduce((n, s) => n + s.ms, 0);
  res.totalMs = total;
  for (const s of res.stages) console.error(`${s.stage.padEnd(26)} ${String(s.ms).padStart(8)} ms   ${s.sub.length > 1 ? s.sub.map(([k, v]) => `${k.split(":")[1]} ${v}`).join(", ") : ""}`);
  console.error(`total ${total} ms  rung ${res.ladder?.rung} P=${res.ladder?.P}  sessions ${res.sessions}  anomalies ${res.anomalies}  sha ${res.report_sha256}`);
  for (const [k, v] of Object.entries(res.perStagePeak)) console.error(`  peak in ${k.padEnd(14)} worker heap ${String(v.workerHeapMB).padStart(6)} MB, renderer RSS ${String(v.rendererMB).padStart(6)} MB (${v.n} samples)`);
  if (res.retainedMB?.length) console.error(`retained worker heap after baseline+tune and each Analyse: ${res.retainedMB.join(", ")} MB`);
  console.error(`peak worker heap ${res.peak.workerHeapMB} MB, renderer RSS ${res.peak.rendererRssMB} MB, page: ${JSON.stringify(res.page)}`);
  if (arg("json")) fs.writeFileSync(arg("json"), JSON.stringify(res, null, 1) + "\n");
  void crypto;
})().catch((e) => { console.error(e); process.exit(1); });
