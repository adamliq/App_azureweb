// Baseline fetch at scale against the mock splunkd (0.1.8 design 11.4; not part of npm test).
//
//   node tools/bl_scale.mjs --events 10000000 [--k 1] [--days 7] [--role admin|user|q1]
//        [--faults] [--budget ROWS] [--build] [--check] [--src DIR] [--job-rate R] [--export]
//
// The mock runs in its own process (test/mock/serve.mjs) and makes every row when it is sent,
// so nothing is written to disk. Without --budget the whole window is fetched (the job path at
// full volume); --build runs the engine's buildBaseline on the fetch (the planner's budget then
// applies). --src runs another tree's splunk/ui/src (e.g. a 0.1.7 worktree: the "before"
// numbers); --export forces today's export path (irJobs off, pad per slice). --faults turns on
// 408s at dispatch and on pages, mid-body resets, idle stalls, a 60 s 429 storm and two lost jobs.
// Prints one JSON line: plan, jobs, rows, bytes, re-sent rows, kept rows (and the expected count
// with --check), peak RSS and heap, retries, waits, finalized / truncated / re-queued slices,
// jobs left, and the elapsed time.
import { spawn } from "node:child_process";
import { fileURLToPath, pathToFileURL } from "node:url";
import { dirname, join, resolve } from "node:path";
import { createInterface } from "node:readline";

const HERE = dirname(fileURLToPath(import.meta.url));
const args = process.argv.slice(2);
const opt = (name, d = null) => { const i = args.indexOf(`--${name}`); return i < 0 ? d : args[i + 1]; };
const flag = (name) => args.includes(`--${name}`);
const events = Number(opt("events", 1_000_000)), k = Number(opt("k", 1)), days = Number(opt("days", 7));
const role = opt("role", "admin");
const SRC = resolve(opt("src", join(HERE, "..", "src")));
const ROLES = {
  admin: { user: { name: "admin", roles: ["admin"] } },
  user: { user: { name: "analyst@example.com", roles: ["user"] } },
  q1: { user: { name: "q1", roles: ["wp_q1"] }, roles: { wp_q1: { srchDiskQuota: 20, srchJobsQuota: 1 } } },
};
const faults = flag("faults") ? { d408: 0.03, p408: 0.02, reset: 0.02, stall: 0.005, stallMs: 30000, kill: 2 } : {};
const mockOpts = { events, k, days, jobRate: Number(opt("job-rate", 1_500_000)), exportIdleCut: true, faults, ...ROLES[role],
  ...(opt("kprobe") ? { kprobeK: Number(opt("kprobe")) } : {}), ...(opt("burst") ? { burstS: Number(opt("burst")) } : {}),
  ...(flag("faults") ? { stormFromMs: 20000, stormMs: 60000 } : {}) };

const child = spawn(process.execPath, [join(HERE, "..", "test", "mock", "serve.mjs"), JSON.stringify(mockOpts)], { stdio: ["ignore", "pipe", "inherit"] });
const info = await new Promise((res) => createInterface({ input: child.stdout }).once("line", (l) => res(JSON.parse(l))));
const stats = async () => (await fetch(info.url + "/__stats")).json();

const imp = (p) => import(pathToFileURL(join(SRC, p)).href);
const { SplunkSource } = await imp("ingest/splunk.js");
const { SplunkClient } = await imp("ingest/rest.js");
const { collect } = await imp("ingest/collect.js");

let peakRss = 0, peakHeap = 0, peakExt = 0;
const sampler = setInterval(() => {
  const m = process.memoryUsage();
  peakRss = Math.max(peakRss, m.rss); peakHeap = Math.max(peakHeap, m.heapUsed); peakExt = Math.max(peakExt, m.external + m.arrayBuffers);
}, 250);
const fetchImpl = (u, x) => fetch(info.url + u, x);
const exportPath = flag("export");
const client = new SplunkClient({ splunkdPath: "/en-US/splunkd/__raw", fetchImpl });
const source = new SplunkSource({ client, ...(exportPath ? { irJobs: false, edgePad: false } : {}) });
const a = info.t0, b = info.t0 + days * 86400;
const budget = opt("budget") ? Number(opt("budget")) : null;
const t0 = Date.now();
let kept = 0, lastFetch = null, warns = {}, err = null, got = null, summary = null;
let lastMem = null;
const progress = (e) => { if (e.sub?.mem) lastMem = e.sub.mem; if (e.sub?.fetch) lastFetch = e.sub.fetch; if (e.warn) warns[e.warn.code] = (warns[e.warn.code] || 0) + 1; };
// kept rows: those of each chunk whose record time (f00) is in its window
const onText = async (t) => {
  const nl = t.indexOf("\n");
  const w = JSON.parse(t.slice(4, nl)).window;
  const lo = new Date(w[0] * 1000).toISOString().slice(0, 23), hi = new Date(w[1] * 1000).toISOString().slice(0, 23);
  let p = nl + 1;
  while (p < t.length) {
    const e = t.indexOf("\n", p);
    const end = e < 0 ? t.length : e;
    const c = t.indexOf(",", p);
    if (c > 0 && c < end) {
      const cat = t.slice(p, c);
      if (cat !== "cat" && cat !== "~end") { const f = t.slice(c + 1, c + 24); if (f >= lo && f < hi) kept++; }
    }
    p = end + 1;
  }
};
try {
  if (flag("build")) {
    const { EngineSession } = await imp("engine/index.js");
    const s = new EngineSession();
    if (opt("mem-gb")) s.memEnv = { budgetGB: Number(opt("mem-gb")) };
    summary = await s.buildBaseline({ plan: { earliest: a, latest: b, ...(budget ? { budgetRows: budget } : {}) }, name: "scale",
      ...(opt("min-pct") ? { minPct: Number(opt("min-pct")) } : {}) }, { source, step: progress });
    got = { plan: s.lastFetch.plan, rows: s.lastFetch.rows, bytes: s.lastFetch.bytes };
  } else {
    got = await collect(source, { earliest: a, latest: b, budgetRows: budget ?? 1e15 }, { purpose: "baseline", onText, progress });
  }
} catch (e) { err = String(e?.message || e).slice(0, 300); }
const elapsed = (Date.now() - t0) / 1000;
clearInterval(sampler);
await new Promise((r) => setTimeout(r, 300));
const st = await stats();
let expected = null;
if (flag("check") && got?.plan && !flag("build")) {
  const { Week } = await import(pathToFileURL(join(HERE, "..", "test", "mock", "mocksplunk.mjs")).href);
  const wk = new Week({ events, k, days });
  expected = 0;
  for (const [x, y] of got.plan.blocks || [got.plan.window]) expected += wk.expected(x - got.plan.pad, y + got.plan.pad, x, y);
}
child.kill("SIGTERM");
const MB = (x) => Math.round(x / 2 ** 20);
console.log(JSON.stringify({
  src: SRC.endsWith(join("splunk", "ui", "src")) && !opt("src") ? "this tree" : SRC, events, k, days, role, faults: flag("faults"), path: exportPath ? "export" : "jobs",
  ok: !err, error: err, elapsedS: Math.round(elapsed), totalRows: info.totalRows,
  plan: got?.plan ? { slices: got.plan.slices.length, estRows: got.plan.estRows, sampled: !!got.plan.sampled, concurrency: got.plan.concurrency ?? null, quota: got.plan.quota ?? null } : null,
  rows: got?.rows ?? null, mbFetched: got ? MB(got.bytes) : null, kept: flag("build") ? null : kept, expected,
  sessions: summary?.added ?? null, sampling: summary?.sampling ? { ...summary.sampling, blocks: summary.sampling.blocks.length } : null,
  replanned: summary?.replanned ?? null, memModel: lastMem,
  mock: { jobs: st.jobs, exports: st.exports, irMB: MB(st.irBytesSent), irRows: st.irRowsSent, resentRows: st.dupRows, resentPct: st.irRowsSent ? +(100 * st.dupRows / st.irRowsSent).toFixed(3) : 0,
    refused429: st.refused429, refused503: st.refused503, refused408: st.refused408, page408: st.page408, resets: st.resetsInjected, stalls: st.stallsInjected, killed: st.killed || 0,
    finalized: st.finalized, truncated: st.truncated, idleCuts: st.idleCuts || 0, peakRunning: st.peakRunning, peakDiskMB: Math.round(st.peakDiskMB), deletes: st.deletes, left: st.left.length },
  client: { peakRssMB: MB(peakRss), peakHeapMB: MB(peakHeap), peakExternalMB: MB(peakExt), retries: client.retryCount ?? null },
  fetch: lastFetch ? { slice: lastFetch.slice, retries: lastFetch.retries, finalized: lastFetch.finalized, truncated: lastFetch.truncated, requeued: lastFetch.requeued, limit: lastFetch.jobs?.limit } : null,
  warns,
}));
process.exit(err ? 1 : 0);
