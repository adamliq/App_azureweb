// 0.1.9 stage C: a Splunk baseline through the engine in Node against the mock splunkd
// (test/mock/mocksplunk.mjs), sliced with a stored cache (a MemoryFs in the place of OPFS) and,
// where it fits, the one-shot over the same plan. Prints one JSON line: the rows, the time, the
// peak heap (heapUsed + arrayBuffers, sampled every 100 ms), the stored bytes, the cell facts and
// the state digests, and for --stop N a stopped build's resume (the cells and rows fetched again).
//   node --expose-gc tools/bl_sliced.mjs [--events 100000] [--k 10] [--days 7] [--unique]
//     [--oneshot] [--twice] [--stop N] [--nostore] (the memory store) [--budget-gb 2] [--json out]
import { writeFileSync } from "node:fs";
import { SplunkClient } from "../src/ingest/rest.js";
import { SplunkSource } from "../src/ingest/splunk.js";
import { EngineSession } from "../src/engine/index.js";
import { stateDigests } from "../src/engine/statedigest.js";
import { MemoryFs, SubFs } from "../src/vdb/fs.js";
import { Jobs } from "../src/compute/jobs.js";
import { startMock } from "../test/mock/mocksplunk.mjs";

const argv = process.argv.slice(2);
const arg = (k, d) => { const i = argv.indexOf(`--${k}`); return i >= 0 ? argv[i + 1] : d; };
const has = (k) => argv.includes(`--${k}`);
const DAY = 86400;

const events = Number(arg("events", 100000)), k = Number(arg("k", 10)), days = Number(arg("days", 7));
const m = await startMock({ events, k, days, uniqueRefs: has("unique"), jobRate: 3_000_000, user: { name: "admin", roles: ["admin"] } });
const client = () => new SplunkClient({ splunkdPath: "/x", fetchImpl: m.fetchImpl, backoffMs: 5, pollMs: 5, pollMaxMs: 20 });
const root = new MemoryFs();
const ufs = new SubFs(root, "u-bench");
const env = { ufs, jobs: new Jobs(ufs), persistent: true, ttlH: 48, now: () => Date.now() };
const window = [m.week.t0, m.week.t0 + days * DAY];

function sampler() {
  let peak = 0, on = true;
  const tick = () => { const u = process.memoryUsage(); peak = Math.max(peak, u.heapUsed + u.arrayBuffers); if (on) setTimeout(tick, 100).unref(); };
  globalThis.gc?.();
  tick();
  return { stop: () => { on = false; const u = process.memoryUsage(); return Math.round(Math.max(peak, u.heapUsed + u.arrayBuffers) / 2 ** 20); } };
}

async function build({ sliced = true, plan = null, stopAfter = null, resumeJob = null } = {}) {
  const eng = new EngineSession();
  eng.sliced = sliced;
  if (sliced && !has("nostore")) eng.cacheEnv = env;
  if (arg("budget-gb")) eng.memEnv = { budgetGB: Number(arg("budget-gb")) };
  if (plan) eng.memGuard = false;
  const ac = new AbortController();
  const warns = [];
  const step = (e) => { if (e?.warn) warns.push(e.warn.code); if (stopAfter !== null && e?.sub?.build?.cells?.[0] >= stopAfter) ac.abort(); };
  const rows0 = m.stats.irRowsSent, s = sampler(), t = performance.now();
  let sum = null, err = null;
  try {
    sum = await eng.buildBaseline({ plan: plan || { earliest: window[0], latest: window[1] }, name: "bench", resumeJob }, { source: new SplunkSource({ client: client() }), step, signal: ac.signal });
  } catch (e) { err = { name: e?.name, code: e?.detail?.code ?? e?.code ?? null, message: String(e?.message || e).slice(0, 200) }; }
  const out = { ms: Math.round(performance.now() - t), peakMB: s.stop(), rowsFetched: m.stats.irRowsSent - rows0, warns: [...new Set(warns)], err,
    sessions: sum?.added ?? null, sampling: sum?.sampling ?? null, facts: eng.lastSliced, digest: eng.state ? stateDigests(eng.state).state : null };
  return { out, plan: eng.lastFetch?.plan || null };
}

const res = { events, k, days, rows: m.week.totalRows, unique: has("unique") };
try {
  const a = await build();
  res.sliced = a.out;
  if (has("twice")) res.again = (await build()).out;
  if (has("oneshot") && a.plan) res.oneshot = (await build({ sliced: false, plan: a.plan })).out;
  if (has("oneshot")) res.sameDigest = res.oneshot?.digest === res.sliced.digest;
  if (arg("stop")) {
    await root.remove("");
    const stopped = (await build({ stopAfter: Number(arg("stop")) })).out;
    const [job] = await env.jobs.unfinished();
    const resumed = job ? (await build({ resumeJob: job.id })).out : null;
    res.resume = { stoppedAfterCells: Number(arg("stop")), stopped: { ms: stopped.ms, rowsFetched: stopped.rowsFetched, err: stopped.err?.name || null },
      resumed: resumed && { ms: resumed.ms, rowsFetched: resumed.rowsFetched, reused: resumed.facts?.reused, built: resumed.facts?.built, peakMB: resumed.peakMB,
        sameDigest: resumed.digest === res.sliced.digest } };
  }
} finally { await m.close(); }
console.log(JSON.stringify(res));
if (arg("json")) writeFileSync(arg("json"), JSON.stringify(res, null, 1));
