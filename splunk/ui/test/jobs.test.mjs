// 0.1.8 stage A: the quota-aware, time-out-safe Splunk job path (design sections 6 and 7, review
// corrections R13-R21), against the mock splunkd (test/mock/mocksplunk.mjs: a streamed
// synthetic week with per-user role quotas). Timings are scaled down (ms instead of s).
import test from "node:test";
import assert from "node:assert/strict";
import { getEventListeners } from "node:events";
import { RowCut, SplunkClient, SplunkError, idleGuard, retryWait, sleep, SID_RE } from "../src/ingest/rest.js";
import { Semaphore } from "../src/ingest/context.js";
import { SplunkSource } from "../src/ingest/splunk.js";
import { collect } from "../src/ingest/collect.js";
import { Adaptive, splitSlice } from "../src/ingest/source.js";
import { makePlan } from "../src/ingest/plan.js";
import { hasAddress } from "../src/ingest/scrub.js";
import { startMock } from "./mock/mocksplunk.mjs";

const enc = new TextEncoder(), dec = new TextDecoder();
const DAY = 86400;

const clientFor = (m, o = {}) => new SplunkClient({ splunkdPath: "/x", fetchImpl: m.fetchImpl, backoffMs: 5, pollMs: 5, pollMaxMs: 20, ...o });
const sourceFor = (m, o = {}, c = {}) => new SplunkSource({ client: clientFor(m, c), ...o });

/** the rows reaching the engine: those of each chunk whose record time is in its window */
function keptSet() {
  const kept = new Map();
  let total = 0;
  return {
    kept,
    get total() { return total; },
    get dups() { let n = 0; for (const v of kept.values()) if (v > 1) n += v - 1; return n; },
    reset(n) { total = n; },
    onText: async (t) => {
      const nl = t.indexOf("\n");
      const w = JSON.parse(t.slice(4, nl)).window;
      for (const l of t.slice(nl + 1).split("\n")) {
        if (!l || l.startsWith("cat,") || l.startsWith("~end")) continue;
        const c = l.indexOf(",");
        const ms = Date.parse(l.slice(c + 1, c + 24) + "Z");
        if (ms >= w[0] * 1000 && ms < w[1] * 1000) { kept.set(l, (kept.get(l) || 0) + 1); total++; }
      }
    },
  };
}

async function build(m, { days = 1, src = null, k = keptSet(), onText = null, ...o } = {}) {
  const events = [];
  const source = src || sourceFor(m);
  const a = m.week.t0, b = m.week.t0 + days * DAY;
  const got = await collect(source, { earliest: a, latest: b, budgetRows: 1e12 }, { purpose: "baseline", onText: onText || k.onText,
    progress: (e) => events.push(e), ...o });
  const pad = got.plan.pad;
  return { got, k, events, expected: m.week.expected(a - pad, b + pad, a, b), source };
}

// ------------------------------------------------------------------------------ pieces

test("RowCut: whole rows only, at any byte boundary, quoted newlines kept, header dropped on resume", () => {
  const text = 'cat,f00\nafd,"a\nb"\nafd,"x""y"\r\nafd,z';
  const bytes = enc.encode(text);
  for (let cut = 1; cut < bytes.length; cut++) {
    const rc = new RowCut();
    const a = rc.push(bytes.slice(0, cut)), b = rc.push(bytes.slice(cut)), c = rc.end();
    assert.equal(dec.decode(a) + dec.decode(b) + dec.decode(c), text + "\n", `cut ${cut}`);
    assert.equal(rc.rowsSeen, 3);
  }
  // a header split across chunks, then dropped
  const rs = new RowCut({ skipHeader: true });
  assert.equal(dec.decode(rs.push(enc.encode("cat,f"))), "");
  assert.equal(dec.decode(rs.push(enc.encode("00\nafd,1\nafd,"))), "afd,1\n");
  assert.equal(rs.takeRows(), 1);
});

test("idleGuard: a silent body is cut after ms (code idle, transient); an outer abort stays an abort", async () => {
  const g = idleGuard(null, 50);
  const body = new ReadableStream({ start(c) { c.enqueue(enc.encode("a")); }, pull() { return new Promise(() => {}); } });
  const r = g.wrap(body).getReader();
  await r.read();
  g.signal.addEventListener("abort", () => {});
  await new Promise((res) => setTimeout(res, 120));
  assert.equal(g.signal.aborted, true);
  const e = g.why(new DOMException("x", "AbortError"));
  assert.equal(e.code, "idle");
  assert.equal(e.transient, true);
  const outer = new AbortController();
  const g2 = idleGuard(outer.signal, 50);
  outer.abort();
  assert.equal(g2.why(new DOMException("x", "AbortError")).name, "AbortError");
  g2.done();
});

test("retryWait: Retry-After in seconds and as an HTTP date (capped), else back-off with jitter", () => {
  const mid = () => 0.5;            // jitter 1.0
  assert.equal(retryWait({ retryAfter: "3" }, 0, { rand: mid }), 3000);
  assert.equal(retryWait({ retryAfter: "600" }, 0, { rand: mid, capMs: 1e9 }), 120000, "Retry-After capped at 120 s");
  const now = () => Date.parse("2027-01-01T00:00:00Z");
  assert.equal(retryWait({ retryAfter: "Fri, 01 Jan 2027 00:00:07 GMT" }, 0, { rand: mid, now }), 7000);
  assert.equal(retryWait({}, 3, { rand: mid, backoffMs: 1000 }), 8000);
  assert.equal(retryWait({ retryAfter: "1" }, 3, { rand: mid, backoffMs: 1000 }), 8000, "Retry-After is a floor: the back-off still grows");
  assert.equal(retryWait({}, 9, { rand: mid, backoffMs: 1000 }), 30000, "2^5 s, capped at 30 s");
  const lo = retryWait({}, 0, { rand: () => 0, backoffMs: 1000 }), hi = retryWait({}, 0, { rand: () => 0.999999, backoffMs: 1000 });
  assert.ok(lo === 750 && hi === 1250, `${lo} ${hi}`);
});

test("sleep and Semaphore waits leave no abort listener on the build's signal (memory bound)", async () => {
  const ctl = new AbortController();
  for (let i = 0; i < 50; i++) await sleep(0, ctl.signal);
  const sem = new Semaphore(1);
  const rel = await sem.acquire(ctl.signal);
  const waits = Array.from({ length: 20 }, () => sem.run(async () => {}, ctl.signal));
  rel();
  await Promise.all(waits);
  assert.equal(getEventListeners(ctl.signal, "abort").length, 0);
  const p = sleep(10000, ctl.signal);
  ctl.abort();
  await assert.rejects(p, /abort/i);
});

test("Adaptive: down by one on a busy search head (one step per burst), up after 5 clean slices and the hold", () => {
  let t = 0;
  const a = new Adaptive(4, { holdMs: 60000, now: () => t });
  assert.equal(a.limit(), 4);
  a.down(); a.down();
  assert.equal(a.limit(), 3, "one step per burst");
  t += 3000; a.down();
  assert.equal(a.limit(), 2);
  for (let i = 0; i < 5; i++) a.ok();
  assert.equal(a.limit(), 2, "still held");
  t += 61000;
  assert.equal(a.limit(), 3);
  for (let i = 0; i < 20; i++) { a.ok(); a.limit(); }
  assert.equal(a.limit(), 4, "never above the start");
  for (let i = 0; i < 10; i++) { t += 3000; a.down(); }
  assert.equal(a.limit(), 1, "never below 1");
});

test("splitSlice: an edge-padded slice halves its _time range and keeps the block as its window", () => {
  const s = { id: "web-00001", kind: "web", earliest: 1000, latest: 5000, window: [0, 9000], estRows: 10, edgePad: true };
  const [x, y] = splitSlice(s);
  assert.deepEqual([x.earliest, x.latest, y.earliest, y.latest], [1000, 3000, 3000, 5000]);
  assert.deepEqual(x.window, [0, 9000]);
  assert.equal(splitSlice({ ...s, earliest: 0, latest: 15 }), null);
});

// ------------------------------------------------------------------------------ the job path

test("jobStream: 30 % of pages cut mid-body; every row once, one job, the search never re-run", async () => {
  const m = await startMock({ events: 100000, faults: { reset: 0.3 } });
  try {
    const c = clientFor(m, { pageSize: 2000 });
    const a = m.week.t0, b = a + DAY;
    const st = c.jobStream("`webprint_ir_web`", { earliest: a, latest: b, sid: "webprint_ir_test0001_1_0" });
    const text = dec.decode(new Uint8Array(await new Response(st).arrayBuffer()));
    const lines = text.trimEnd().split("\n");
    assert.equal(lines.filter((l) => l.startsWith("cat,")).length, 1, "one header");
    assert.ok(lines[lines.length - 1].startsWith("~end"));
    const { rows } = m.week.segments(a, b);
    assert.equal(lines.length - 2, rows);
    assert.equal(new Set(lines).size, lines.length, "no row twice");
    assert.equal(m.stats.jobs, 1, "the search ran once");
    assert.ok(m.stats.resetsInjected > 0);
    assert.ok(st.info.pageRetries > 0);
    assert.ok(m.stats.dupBytes < 0.1 * m.stats.irBytesSent, "a reset costs little more than the partial rows");
    assert.deepEqual(m.leftJobs(), [], "deleted after the last page");
  } finally { await m.close(); }
});

test("createJob: 429 / 503 refusals are retried with Retry-After (no job made), 401 is not, invalid sids are refused", async () => {
  const m = await startMock({ events: 100000, jobRate: 20000, roles: { user: { srchDiskQuota: 100, srchJobsQuota: 1 } } });
  try {
    const c = clientFor(m, { backoffMs: 20, dispatchRetries: 40 });
    const s1 = await c.createJob("`webprint_ir_web`", { earliest: m.week.t0, latest: m.week.t0 + DAY, sid: "webprint_ir_aaaaaaaa_1_0" });
    // the only slot is busy until s1 is done: the next dispatches are refused, then admitted
    const s2 = await c.createJob("`webprint_ir_web`", { earliest: m.week.t0, latest: m.week.t0 + 60, sid: "webprint_ir_aaaaaaaa_2_0" });
    assert.notEqual(s1, s2);
    assert.ok(m.stats.refused429 + m.stats.refused503 > 0);
    assert.ok(c.retryCount > 0 && c.lastWait, "the waits are counted and shown");
    await assert.rejects(c.createJob("x", { sid: "bad sid; | delete" }), /invalid sid/);
    let calls = 0;
    const c401 = new SplunkClient({ splunkdPath: "/x", backoffMs: 1, fetchImpl: async () => { calls++; return new Response('{"messages":[{"type":"ERROR","text":"no"}]}', { status: 401 }); } });
    await assert.rejects(c401.createJob("x", { sid: "webprint_ir_aaaaaaaa_3_0" }), (e) => e.status === 401 && /log in again/.test(e.message));
    assert.equal(calls, 1, "401 is not retried");
    await c.cleanupJobs();
    assert.deepEqual(m.leftJobs(), []);
  } finally { await m.close(); }
});

test("createJob: a lost reply (408 after the job was made) or \"already exists\" finds the job by its sid: no second job (R19)", async () => {
  const m = await startMock({ events: 1000 });
  try {
    let n = 0;
    const lossy = async (u, x) => {
      const r = await m.fetchImpl(u, x);
      // the first POST's reply is lost on the way back
      if (x?.method === "POST" && /search\/jobs$/.test(u) && n++ === 0) return new Response("Request Timeout", { status: 408 });
      return r;
    };
    const c = new SplunkClient({ splunkdPath: "/x", fetchImpl: lossy, backoffMs: 5, pollMs: 5 });
    const sid = await c.createJob("`webprint_ir_web`", { earliest: m.week.t0, latest: m.week.t0 + 3600, sid: "webprint_ir_bbbbbbbb_1_0" });
    assert.equal(sid, "webprint_ir_bbbbbbbb_1_0");
    assert.equal(m.stats.jobs, 1, "one job");
    // a second POST with the same sid: "already exists" is a success
    const again = await c.createJob("`webprint_ir_web`", { earliest: m.week.t0, latest: m.week.t0 + 3600, sid });
    assert.equal(again, sid);
    assert.equal(m.stats.alreadyExists, 1);
    assert.equal(m.stats.jobs, 1);
    await c.cleanupJobs();
    assert.deepEqual(m.leftJobs(), []);
  } finally { await m.close(); }
});

test("sids: webprint_ir_<random>_<n>_<attempt>, a new nonce per build, no hash of the plan (R19)", async () => {
  const m = await startMock({ events: 20000 });
  try {
    const src = sourceFor(m);
    const r1 = await build(m, { src });
    const sids1 = m.stats.sids.filter((s) => s.startsWith("webprint_ir_"));
    m.stats.sids.length = 0;
    await build(m, { src });
    const sids2 = m.stats.sids.filter((s) => s.startsWith("webprint_ir_"));
    const re = /^webprint_ir_([0-9a-f]{8})_\d+_\d+(?:_\d+)?$/;
    for (const s of [...sids1, ...sids2]) { assert.match(s, re); assert.ok(SID_RE.test(s)); }
    const n1 = new Set(sids1.map((s) => re.exec(s)[1])), n2 = new Set(sids2.map((s) => re.exec(s)[1]));
    assert.equal(n1.size, 1); assert.equal(n2.size, 1);
    assert.notDeepEqual([...n1], [...n2], "a new nonce per build");
    assert.ok(!sids1.some((s) => s.includes(r1.got.plan.id.split("-").pop())), "no plan hash in a sid");
    const sidsInProgress = r1.events.map((e) => e.sub?.splunk?.sid).filter(Boolean);
    assert.ok(sidsInProgress.every((s) => re.test(s)));
  } finally { await m.close(); }
});

test("a user-role build (100 MB, 3 searches): C = 2, quota-sized slices, exact kept set, 0 jobs left", async () => {
  const m = await startMock({ events: 400000, faults: { reset: 0.05, d408: 0.1, p408: 0.05 } });
  try {
    const { got, k, expected, events } = await build(m, { days: 2 });
    assert.equal(got.plan.quota.source, "roles");
    assert.equal(got.plan.concurrency, 2);
    assert.equal(got.plan.quota.sliceRows, 69905, "0.8 x 100 MB / 2 / 600 B");
    assert.ok(got.plan.slices.filter((s) => s.kind === "web").every((s) => s.estRows <= 69905 && s.edgePad));
    assert.equal(k.total, expected, "the kept set is exact");
    assert.equal(k.dups, 0);
    assert.ok(m.stats.peakRunning <= 3);
    assert.ok(m.stats.peakDiskMB < 100, `${m.stats.peakDiskMB} MB`);
    assert.equal(m.stats.finalized, 0, "sized under the disk quota");
    assert.deepEqual(m.leftJobs(), []);
    const f = events.filter((e) => e.sub?.fetch).at(-1).sub.fetch;
    assert.equal(f.slice[0], f.slice[1]);
    assert.ok(f.rows > 0 && f.bytes > 0 && f.jobs.limit >= 1);
  } finally { await m.close(); }
});

test("an admin build reads 10000 MB / 50 searches: C = 4, slices capped by the 64 MiB hold", async () => {
  const m = await startMock({ events: 200000, user: { name: "admin", roles: ["admin"] } });
  try {
    const { got, k, expected } = await build(m, { days: 3 });
    assert.deepEqual([got.plan.quota.diskMB, got.plan.quota.jobs, got.plan.concurrency], [10000, 50, 4]);
    assert.equal(got.plan.quota.sliceRows, Math.floor(64 * 2 ** 20 / 600));
    assert.equal(k.total, expected);
    assert.deepEqual(m.leftJobs(), []);
  } finally { await m.close(); }
});

test("max_count: a truncated job is split and re-run, never cut silently (R13)", async () => {
  const m = await startMock({ events: 60000 });
  try {
    const src = sourceFor(m);
    const a = m.week.t0, b = a + DAY;
    const plan = await src.plan({ purpose: "baseline", earliest: a, latest: b, budgetRows: 1e12, extras: false });
    plan.maxCount = 4000;               // far below a slice: every job reaches it
    const k = keptSet();
    const warns = [];
    const got = await collect(src, plan, { purpose: "baseline", onText: k.onText, progress: (e) => e.warn && warns.push(e.warn.code) });
    assert.ok(m.stats.truncated > 0 && warns.includes("truncated"));
    assert.equal(k.total, m.week.expected(a - plan.pad, b + plan.pad, a, b));
    assert.equal(k.dups, 0);
    assert.ok(got.slices.length > plan.slices.length);
    assert.deepEqual(m.leftJobs(), []);
  } finally { await m.close(); }
});

test("a job lost after 60 % of its pages is run again: 0 duplicates reach the engine (R14)", async () => {
  const m = await startMock({ events: 100000, faults: { kill: 2 } });
  try {
    const src = sourceFor(m, {}, { pageSize: 3000 });
    const { k, expected } = await build(m, { src });
    assert.equal(m.stats.killed, 2);
    assert.equal(k.total, expected);
    assert.equal(k.dups, 0);
    assert.deepEqual(m.leftJobs(), []);
  } finally { await m.close(); }
});

test("0.1.9: the same lost jobs with the head slice streaming to a consumer that rolls back: 0 duplicates, exact (R14 amended)", async () => {
  // one block (cells: false), as in 0.1.8: the kills then land on the head slice while it pages
  // (with the 0.1.9 cell plan this window is four small cells, which finish before 60 % of a
  // kill; the sliced engine build under kills is in test/sliced_mock.test.mjs)
  const m = await startMock({ events: 100000, faults: { kill: 2, reset: 0.03 } });
  try {
    const src = sourceFor(m, { cells: false }, { pageSize: 3000 });
    const k = keptSet();
    let kept = k.kept, total = 0;
    const onText = async (t) => { await k.onText(t); total = k.total; };
    const rollback = {
      mark: () => ({ kept: new Map(k.kept), total: k.total }),
      undo: (mk) => { k.kept.clear(); for (const [l, n] of mk.kept) k.kept.set(l, n); k.reset(mk.total); },
    };
    const { got, expected } = await build(m, { src, onText, rollback, k });
    assert.equal(m.stats.killed, 2);
    assert.ok(got.stream.streamedChunks > 0, "the head slice streamed");
    assert.ok(got.stream.undone >= 1, "a streamed slice was taken back");
    assert.equal(k.total, expected);
    assert.equal(kept.size, expected);
    assert.equal(k.dups, 0);
    assert.ok(total > 0);
    assert.deepEqual(m.leftJobs(), []);
  } finally { await m.close(); }
});

test("a dispatch refused for the disk quota used by other searches fails clearly (no names), 0 jobs left (R17)", async () => {
  const m = await startMock({ events: 20000, otherJobs: [{ owner: "analyst@example.com", running: false, diskMB: 100.5 }, { owner: "someone-else", running: true, diskMB: 5000 }] });
  try {
    const events = [];
    await assert.rejects(build(m, { progress: (e) => events.push(e) }), (e) => {
      assert.match(e.message, /Your Splunk search disk quota \(100 MB\) is used by other searches/);
      assert.ok(!/analyst|example\.com/.test(e.message));
      return true;
    });
    // review F3: the plan applies the recovery's test, so the build stops before any job
    assert.equal(m.stats.jobs, 0);
    assert.deepEqual(m.leftJobs(), []);
  } finally { await m.close(); }
});

test("review F3: a quota too full for the smallest slice is refused at plan time, the same test as the recovery", async () => {
  for (const [diskMB, ok] of [[98.5, false], [99.7, false], [96, true]]) {
    const m = await startMock({ events: 20000, otherJobs: [{ owner: "analyst@example.com", running: false, diskMB }] });
    try {
      const src = sourceFor(m);
      const p = src.plan({ purpose: "baseline", earliest: m.week.t0, latest: m.week.t0 + DAY, budgetRows: 1e12 });
      if (ok) assert.ok((await p).slices.length > 0, `${diskMB} MB used: planned`);
      else await assert.rejects(p, (e) => e.code === "disk_quota_full" && /disk quota \(100 MB\)/.test(e.message), `${diskMB} MB used`);
      assert.equal(m.stats.jobs, 0, "no IR job before the refusal");
    } finally { await m.close(); }
  }
});

test("the quota listing counts only the user's own jobs; another owner's jobs do not lower C (R16)", async () => {
  const m = await startMock({ events: 20000, user: { name: "admin", roles: ["admin"] },
    otherJobs: [...Array.from({ length: 60 }, () => ({ owner: "someone-else", running: true, diskMB: 500 })), { owner: "admin", running: true, diskMB: 10 }] });
  try {
    const src = sourceFor(m);
    const plan = await src.plan({ purpose: "baseline", earliest: m.week.t0, latest: m.week.t0 + DAY, budgetRows: 1e12 });
    assert.equal(plan.quota.running, 1);
    assert.equal(plan.quota.usedMB, 10);
    assert.equal(plan.concurrency, 4);
    assert.ok(!JSON.stringify(plan).includes("admin\""), "no user name in the plan");
  } finally { await m.close(); }
});

test("a 429 storm: one shared cool-down, at most C + 5 requests to dispatch or page while it lasts (R18)", async () => {
  const t = Date.now();
  const m = await startMock({ events: 50000, user: { name: "admin", roles: ["admin"] }, faults: { storm: [t + 300, t + 3300] } });
  try {
    const src = sourceFor(m, {}, { backoffMs: 200, backoffCapMs: 2000 });
    const { k, expected, got } = await build(m, { src, days: 2 });
    assert.equal(k.total, expected);
    const C = got.plan.concurrency;
    const inStorm = m.stats.reqLog.filter(([ts, method, path]) => ts >= t + 300 && ts < t + 3300 && (method === "POST" || /results/.test(path))).length;
    assert.ok(inStorm <= C + 5, `${inStorm} requests during the storm (C = ${C})`);
    assert.deepEqual(m.leftJobs(), []);
  } finally { await m.close(); }
});

test("a storm answering Retry-After: 0.1 to every request: the shared cool-down still grows, one probe per cool-down (R18)", async () => {
  const t = Date.now();
  const m = await startMock({ events: 50000, user: { name: "admin", roles: ["admin"] }, faults: { storm: [t + 300, t + 3300], stormRetryAfter: "0.1" } });
  try {
    const src = sourceFor(m, {}, { backoffMs: 100, backoffCapMs: 2000 });
    const { k, expected, got } = await build(m, { src, days: 2 });
    assert.equal(k.total, expected);
    const C = got.plan.concurrency;
    const inStorm = m.stats.reqLog.filter(([ts, method, path]) => ts >= t + 300 && ts < t + 3300 && (method === "POST" || /results/.test(path))).length;
    assert.ok(inStorm <= C + 6, `${inStorm} requests during the storm (C = ${C})`);
    assert.deepEqual(m.leftJobs(), []);
  } finally { await m.close(); }
});

test("the retry budget fails a build cleanly instead of retrying C x 12 times (R18)", async () => {
  const m = await startMock({ events: 20000 });
  try {
    let posts = 0;
    const never = async (u, x) => {
      if (x?.method === "POST" && /search\/jobs$/.test(u) && /webprint_ir_web/.test(String(x.body))) { posts++; return new Response("{}", { status: 429, headers: { "retry-after": "0" } }); }
      return m.fetchImpl(u, x);
    };
    const src = new SplunkSource({ client: new SplunkClient({ splunkdPath: "/x", fetchImpl: never, backoffMs: 1, backoffCapMs: 2, pollMs: 5, retryBudget: 10 }) });
    await assert.rejects(build(m, { src, backoffMs: 1 }), /kept refusing or dropping/);
    assert.ok(posts <= 13, `${posts} dispatches`);
    assert.deepEqual(m.leftJobs(), []);
  } finally { await m.close(); }
});

test("the retry budget bounds retries without progress: sporadic faults over many slices are refunded by completed slices (R18)", async () => {
  // every 4th IR dispatch is refused once (25 % of slices, far more retries than a budget of 5)
  const m = await startMock({ events: 150000 });
  try {
    let n = 0;
    const flaky = async (u, x) => {
      if (x?.method === "POST" && /search\/jobs$/.test(u) && /webprint_ir_web/.test(String(x.body)) && n++ % 4 === 0) return new Response("{}", { status: 503, headers: { "retry-after": "0" } });
      return m.fetchImpl(u, x);
    };
    const src = new SplunkSource({ client: new SplunkClient({ splunkdPath: "/x", fetchImpl: flaky, backoffMs: 1, backoffCapMs: 2, pollMs: 5, retryBudget: 5 }), sliceRows: 5000, minSlice: 60 });
    const { k, expected, got } = await build(m, { src, days: 7, backoffMs: 1 });
    assert.equal(k.total, expected);
    assert.ok(src.client.retryCount > 5, `${src.client.retryCount} retries over ${got.plan.slices.length} slices`);
    assert.deepEqual(m.leftJobs(), []);
  } finally { await m.close(); }
});

test("touch keeps a job alive while the consumer pauses; without it the job expires (R20)", async () => {
  const m = await startMock({ events: 300000, ttlScale: 0.001 });      // ttl 600 s -> 0.6 s
  try {
    const read = async (touchS) => {
      const c = clientFor(m, { pageSize: 2000, touchS });
      const st = c.jobStream("`webprint_ir_web`", { earliest: m.week.t0, latest: m.week.t0 + 6 * 3600, sid: `webprint_ir_cccccccc_${touchS ? 1 : 2}_0` });
      const r = st.getReader();
      await r.read();
      await new Promise((res) => setTimeout(res, 1500));                // the consumer is busy
      for (;;) { const { done } = await r.read(); if (done) break; }
    };
    await read(0.1);
    assert.ok(m.stats.touches > 0);
    assert.equal(m.stats.expired, 0);
    await assert.rejects(read(0), (e) => e.code === "job_expired");
    // the slice runner runs an expired job again (not a fault), so a build still completes
    const src = sourceFor(m, {}, { touchS: 0, pageSize: 2000 });
    let pauses = 2;
    const k = keptSet();
    const got = await collect(src, { earliest: m.week.t0, latest: m.week.t0 + DAY, budgetRows: 1e12 }, { purpose: "baseline",
      onText: async (t) => { if (pauses-- > 0) await new Promise((res) => setTimeout(res, 1200)); await k.onText(t); } });
    assert.equal(k.total, m.week.expected(m.week.t0 - got.plan.pad, m.week.t0 + DAY + got.plan.pad, m.week.t0, m.week.t0 + DAY));
    assert.deepEqual(m.leftJobs(), []);
  } finally { await m.close(); }
});

test("a slow census runs as a job after the idle guard (no warning); a stalled job is cancelled and run again (R21)", async () => {
  const m = await startMock({ events: 30000, censusDelayMs: 600, faults: { stallJobs: 1 } });
  try {
    const src = sourceFor(m, {}, { idleMs: 200, stallS: 0.3 });
    const warns = [];
    const { k, expected, events } = await build(m, { src, progress: (e) => { if (e.warn) warns.push(e.warn.code); } });
    void events;
    assert.equal(k.total, expected);
    assert.equal(src.mode, "export", "the session stays on export");
    assert.ok(!warns.includes("fallback"), warns.join(","));
    assert.ok(m.stats.cancels >= 1, "the stalled job was cancelled");
    assert.deepEqual(m.leftJobs(), []);
  } finally { await m.close(); }
});

test("QUEUED jobs (srchJobsQuota reached, queue mode) wait for a slot; too long a wait re-queues the slice", async () => {
  const m = await startMock({ events: 60000, jobsMode: "queue", jobRate: 200000, roles: { user: { srchDiskQuota: 100, srchJobsQuota: 1 } } });
  try {
    // the quota read says 3 searches (a stale read): C = 2, the second job waits in Splunk's queue
    const src = sourceFor(m, { quota: { source: "roles", diskMB: 100, jobs: 3, running: 0, usedMB: 0, readAt: Date.now() } }, { queueMaxS: 0.15 });
    const { k, expected, events } = await build(m, { src, days: 2 });
    assert.equal(k.total, expected);
    assert.ok(m.stats.queuedMax >= 1);
    const waits = events.map((e) => e.sub?.fetch?.waits?.code).filter(Boolean);
    assert.ok(waits.includes("queued"), waits.join(","));
    assert.deepEqual(m.leftJobs(), []);
  } finally { await m.close(); }
});

test("a re-queued slice keeps plan order; a slice that keeps failing fails the build after SLICE_RETRIES (no single 429 aborts it)", async () => {
  const m = await startMock({ events: 40000 });
  try {
    let bad = 5;
    const flaky = async (u, x) => {
      if (x?.method === "POST" && /search\/jobs$/.test(u) && /webprint_ir_web/.test(String(x.body)) && bad-- > 0) return new Response("{}", { status: 502 });
      return m.fetchImpl(u, x);
    };
    const src = new SplunkSource({ client: new SplunkClient({ splunkdPath: "/x", fetchImpl: flaky, backoffMs: 1, pollMs: 5, dispatchRetries: 0 }) });
    const order = [];
    const k = keptSet();
    const warns = [];
    const got = await collect(src, { earliest: m.week.t0, latest: m.week.t0 + 2 * DAY, budgetRows: 1e12 }, { purpose: "baseline", backoffMs: 1,
      progress: (e) => e.warn && warns.push(e.warn.code),
      onText: async (t, slice) => { if (order.at(-1) !== slice.id) order.push(slice.id); await k.onText(t); } });
    assert.ok(warns.includes("requeued"));
    assert.deepEqual(order, [...order].sort(), "plan order");
    assert.equal(k.total, m.week.expected(m.week.t0 - got.plan.pad, m.week.t0 + 2 * DAY + got.plan.pad, m.week.t0, m.week.t0 + 2 * DAY));
    // always refused: the build fails with the slice and the status, and deletes its jobs
    const never = async (u, x) => (x?.method === "POST" && /search\/jobs$/.test(u) && /webprint_ir_web/.test(String(x.body)) ? new Response("{}", { status: 429 }) : m.fetchImpl(u, x));
    const s2 = new SplunkSource({ client: new SplunkClient({ splunkdPath: "/x", fetchImpl: never, backoffMs: 1, pollMs: 5, dispatchRetries: 1 }) });
    await assert.rejects(collect(s2, { earliest: m.week.t0, latest: m.week.t0 + DAY, budgetRows: 1e12 }, { purpose: "baseline", backoffMs: 1, onText: async () => {} }),
      /Splunk kept refusing or dropping the search for slice \d+ of \d+ \(last: HTTP 429\)/);
    assert.deepEqual(m.leftJobs(), []);
  } finally { await m.close(); }
});

test("cancel mid-fetch deletes every job of the build (jobs left: 0)", async () => {
  const m = await startMock({ events: 300000, jobRate: 100000, user: { name: "admin", roles: ["admin"] } });
  try {
    const ctl = new AbortController();
    const src = sourceFor(m);
    const p = build(m, { src, days: 3, signal: ctl.signal });
    await new Promise((r) => setTimeout(r, 400));
    assert.ok(m.leftJobs().length > 0, "jobs were running");
    ctl.abort();
    await assert.rejects(p, (e) => e.name === "AbortError");
    await new Promise((r) => setTimeout(r, 50));
    assert.deepEqual(m.leftJobs(), []);
  } finally { await m.close(); }
});

test("edge pad: a record further than the pad from its event's _time is kept by the cell set (0.1.9 D1; 0.1.8 R3 rewritten, review R8)", async () => {
  // skew up to 900 s, pad 300 s. 0.1.9 (D1): every baseline plan keeps, per 6 h cell, the records
  // whose time is in the cell and whose event is within the pad of it; 0.1.8's one-block plan
  // kept every record whose event was in [a - pad, b + pad), a superset only for records more
  // than the pad from their event, at an internal 6 h line
  const m = await startMock({ events: 200000, skewMax: 900 });
  try {
    const a = m.week.t0 + 2 * 3600, b = a + 12 * 3600;
    const run = async (o) => {
      const src = sourceFor(m, { padOverride: 300, sliceRows: 5000, ...o });
      const k = keptSet();
      const got = await collect(src, { earliest: a, latest: b, budgetRows: 1e12 }, { purpose: "baseline", onText: k.onText });
      return { k, got };
    };
    const cell = await run({});
    const cells = cell.got.plan.cells;
    assert.ok(cells.length >= 3, "the window crosses 6 h lines");
    assert.ok(cell.got.plan.slices.filter((s) => s.kind === "web").length > 3);
    const want = cells.reduce((n, c) => n + c.pieces.reduce((q, [p0, p1]) => q + m.week.expected(p0 - 300, p1 + 300, p0, p1), 0), 0);
    assert.equal(cell.k.total, want, "the union of each cell's [p0 - pad, p1 + pad) with its own window");
    assert.equal(cell.k.dups, 0);
    const block = await run({ cells: false });
    assert.equal(block.got.plan.cells, undefined);
    assert.equal(block.k.total, m.week.expected(a - 300, b + 300, a, b), "0.1.8: a single fetch of [a - pad, b + pad)");
    assert.ok(cell.k.total < block.k.total, `${cell.k.total} < ${block.k.total}: the skew above the pad is dropped at 6 h lines`);
    for (const l of cell.k.kept.keys()) assert.ok(block.k.kept.has(l), "the cell set is a subset of 0.1.8's");
    const padded = await run({ edgePad: false, irJobs: false });
    assert.ok(padded.k.total < block.k.total, `${padded.k.total} < ${block.k.total}`);
    // the plan: per cell piece, disjoint, consecutive _time ranges covering [p0 - pad, p1 + pad)
    const p = makePlan({ purpose: "baseline", earliest: a, latest: b, budgetRows: 1e12 }, { census: m.week.census(a - 3600, b + 3600), pad: 300, sliceRows: 5000, edgePad: true, minSlice: 10 });
    for (const c of p.cells) {
      const web = p.slices.filter((s) => s.kind === "web" && s.cell === c.i);
      assert.equal(web[0].earliest, c.s0 - 300);
      assert.equal(web.at(-1).latest, c.s1 + 300);
      for (let i = 1; i < web.length; i++) assert.equal(web[i].earliest, web[i - 1].latest);
      assert.ok(web.every((s) => s.window[0] === c.s0 && s.window[1] === c.s1 && s.pushdown), "the window clause on (D2)");
    }
    assert.equal(p.cells[0].s0, a);
    assert.equal(p.cells.at(-1).s1, b);
  } finally { await m.close(); }
});

test("progress privacy: no address, no user name, no search text in any event of a build with faults (R25)", async () => {
  const m = await startMock({ events: 60000, user: { name: "jane.doe@example.com", roles: ["user"] },
    faults: { reset: 0.1, p408: 0.05, kill: 1, peerMsg: "[idx-10.0.0.5] [2001:db8::17]:8089" } });
  try {
    const src = sourceFor(m, {}, { pageSize: 3000 });
    const plan = await src.plan({ purpose: "baseline", earliest: m.week.t0, latest: m.week.t0 + DAY, budgetRows: 1e12 });
    plan.maxCount = 20000;
    const events = [];
    const k = keptSet();
    await collect(src, plan, { purpose: "baseline", onText: k.onText, progress: (e) => events.push(e) });
    for (const e of events) {
      const text = JSON.stringify(e);
      assert.ok(!hasAddress(text), text);
      assert.ok(!/jane|example\.com/.test(text), text);
      assert.ok(!/webprint_ir_web|cidrmatch|TERM\(/.test(text), text);
    }
    assert.ok(!hasAddress(JSON.stringify(plan.quota)));
  } finally { await m.close(); }
});

test("a role quota of 1 search and 20 MB: the build completes with C = 1 and no job left", async () => {
  const m = await startMock({ events: 150000, roles: { wp_q1: { srchDiskQuota: 20, srchJobsQuota: 1 } }, user: { name: "q1", roles: ["wp_q1"] } });
  try {
    const { got, k, expected } = await build(m, { days: 2 });
    assert.equal(got.plan.concurrency, 1);
    assert.equal(got.plan.quota.sliceRows, Math.floor(0.8 * 20 * 2 ** 20 / 600));
    assert.equal(k.total, expected);
    assert.ok(m.stats.peakRunning <= 1);
    assert.deepEqual(m.leftJobs(), []);
  } finally { await m.close(); }
});

test("SplunkError texts: Splunk's messages are scrubbed and a user's listing path is not shown", async () => {
  const c = new SplunkClient({ splunkdPath: "/x", retries: 0, fetchImpl: async () => new Response(JSON.stringify({ messages: [{ type: "ERROR", text: "peer 192.0.2.44 failed" }] }), { status: 400 }) });
  await assert.rejects(c.request("/x/servicesNS/jane%40example.com/-/search/jobs"), (e) => {
    assert.ok(e instanceof SplunkError);
    assert.ok(!hasAddress(e.message) && !/jane/.test(e.message), e.message);
    return true;
  });
});

// review F2: a results response that ends cleanly inside a row (a close-delimited response cut
// by a proxy) must not pass the cut row on as complete; the rest of the page is re-read
test("jobStream: a clean early end inside a row drops the cut row and re-reads it (no mangled, no lost row)", async () => {
  const rows = ["cat,f00", "afd,row-one-complete", "afd,row-two-complete", "afd,row-three-complete"];
  const calls = [];
  const body = (text) => new ReadableStream({ start(c) { c.enqueue(enc.encode(text)); c.close(); } });
  const json = (o) => new Response(JSON.stringify(o), { status: 200, headers: { "content-type": "application/json" } });
  const sid = "webprint_ir_aaaa_1_0";
  for (const cutAt of ["row-two", "cat,f", "row-three-comp", "no-newline"]) {
    calls.length = 0;
    const fetchImpl = async (url, init) => {
      const u = new URL(url, "http://x");
      if (u.pathname.endsWith("/search/jobs") && init.method === "POST") return json({ sid });
      if (/\/results$/.test(u.pathname)) {
        const off = Number(u.searchParams.get("offset"));
        calls.push(off);
        const all = [rows[0], ...rows.slice(1 + off)].join("\n") + (cutAt === "no-newline" ? "" : "\n");
        const i = all.indexOf(cutAt);
        return new Response(body(calls.length === 1 && i >= 0 ? all.slice(0, i + 5) : all), { status: 200 });
      }
      if (init.method === "DELETE") return json({});
      if (/search\/jobs\/[^/]+$/.test(u.pathname)) return json({ entry: [{ content: { dispatchState: "DONE", isDone: true, resultCount: 3 } }] });
      return json({});
    };
    const c = new SplunkClient({ splunkdPath: "/x", fetchImpl, touchS: 0, backoffMs: 1 });
    const r = c.jobStream("| makeresults", { earliest: 0, latest: 1, sid }).getReader();
    let out = "";
    for (;;) { const { value, done } = await r.read(); if (done) break; out += dec.decode(value); }
    assert.equal(out, rows.join("\n") + "\n", `cut at ${cutAt}`);
    // (a server that never ends its last row: that row read the same way twice is taken)
    assert.equal(calls.length, 2, `one re-read after the cut at ${cutAt}`);
  }
});

test("RowCut.end: the carry is the last row only for a whole response", () => {
  const c = new RowCut();
  c.push(enc.encode("h\nr1\nr2"));
  assert.equal(c.takeRows(), 1);
  assert.equal(c.end(false).length, 0);
  assert.equal(c.takeRows(), 0);
  const d = new RowCut();
  d.push(enc.encode("h\nr1\nr2"));
  d.takeRows();
  assert.equal(dec.decode(d.end()), "r2\n");
  assert.equal(d.takeRows(), 1);
});

// review F4: a cancel while the dispatch POST is in flight; the search head made the job already
test("createJob: a dispatch cancelled in flight keeps its sid, so the build's cleanup deletes the job", async () => {
  const server = new Set(), deletes = [];
  const json = (o) => new Response(JSON.stringify(o), { status: 200 });
  const fetchImpl = (url, init) => new Promise((resolve, reject) => {
    const u = new URL(url, "http://x");
    if (u.pathname.endsWith("/search/jobs") && init.method === "POST") {
      const sid = new URLSearchParams(init.body).get("id");
      server.add(sid);
      const t = setTimeout(() => resolve(json({ sid })), 2000);
      init.signal?.addEventListener("abort", () => { clearTimeout(t); reject(new DOMException("aborted", "AbortError")); });
      return;
    }
    if (init.method === "DELETE") { const sid = decodeURIComponent(u.pathname.split("/").pop()); deletes.push(sid); server.delete(sid); resolve(json({})); return; }
    resolve(new Response("{}", { status: 404 }));
  });
  const c = new SplunkClient({ splunkdPath: "/x", fetchImpl });
  const ctl = new AbortController();
  setTimeout(() => ctl.abort(), 50);
  await assert.rejects(c.createJob("| makeresults", { sid: "webprint_ir_deadbeef_1_0", signal: ctl.signal }), (e) => e.name === "AbortError");
  assert.equal(await c.cleanupJobs({ prefix: "webprint_ir_deadbeef_" }), 1);
  assert.deepEqual([...server], []);
  assert.deepEqual(deletes, ["webprint_ir_deadbeef_1_0"]);
  assert.equal(c.jobs.size, 0);
});
