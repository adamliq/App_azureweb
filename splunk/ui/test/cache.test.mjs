// 0.1.9 stage C (design 8-12, 16.2; review R5, R12-R18, R21): the stored cells of a sliced
// baseline build through the Splunk path (mock splunkd) and a persistent store (a MemoryFs in the
// place of OPFS): the same build again reuses every cell, a build stopped after some cells
// resumes from them, the next day's window reuses the overlap, a late insert misses its cell,
// unreadable macros keep the cells to this build, a full store keeps the rest in memory, the TTL
// expires them; every state equals the build without a store.
import { test } from "node:test";
import assert from "node:assert/strict";
import { SplunkClient } from "../src/ingest/rest.js";
import { SplunkSource } from "../src/ingest/splunk.js";
import { EngineSession } from "../src/engine/index.js";
import { stateDigests } from "../src/engine/statedigest.js";
import { MemoryFs, SubFs } from "../src/vdb/fs.js";
import { Jobs } from "../src/compute/jobs.js";
import { cacheNames, openStore, deleteCaches, noteSavedAs, sweepCaches, cacheSummary, decodeHeader, CELL_BLOCKS } from "../src/engine/partials.js";
import { startMock } from "./mock/mocksplunk.mjs";

const HOUR = 3600, DAY = 86400;
const T0 = Date.UTC(2026, 11, 7) / 1000;
const clientFor = (m) => new SplunkClient({ splunkdPath: "/x", fetchImpl: m.fetchImpl, backoffMs: 5, pollMs: 5, pollMaxMs: 20, pageSize: 5000 });

/** a user's storage as the host sets it up (a persistent rung) */
function envOf({ quota = null, persistent = true, ttlH = 48, clock = null } = {}) {
  const root = new MemoryFs({ quota });
  const ufs = new SubFs(root, "u-test");
  const c = clock || { ms: Date.UTC(2027, 0, 2) };
  return { root, ufs, jobs: new Jobs(ufs), persistent, ttlH, now: () => c.ms, clock: c };
}

async function build(m, window, env, { name = "b", signal = null, stopAfter = null, resumeJob = null, source = null } = {}) {
  const eng = new EngineSession();
  if (env) eng.cacheEnv = env;
  const warns = [];
  const ac = new AbortController();
  const step = (e) => {
    if (e?.warn) warns.push(e.warn.code);
    const b = e?.sub?.build;
    if (stopAfter !== null && b && b.cells[0] >= stopAfter) ac.abort();
  };
  const src = source || new SplunkSource({ client: clientFor(m) });
  const before = m.stats.dispatched;
  let err = null, sum = null;
  try {
    sum = await eng.buildBaseline({ plan: { earliest: window[0], latest: window[1] }, name, resumeJob }, { source: src, step, signal: signal || ac.signal });
  } catch (e) { err = e; }
  const after = m.stats.dispatched;
  return { eng, sum, err, warns, facts: eng.lastSliced, digest: eng.state ? JSON.stringify(stateDigests(eng.state)) : null, exports: after - before };
}

const W = [T0 + DAY, T0 + 4 * DAY];

test("a stored build: the same window again reuses every cell; the state equals the build without a store", { timeout: 900_000 }, async (t) => {
  const m = await startMock({ events: 90_000, uniqueRefs: true, user: { name: "admin", roles: ["admin"] } });
  try {
    const plain = await build(m, W, null);
    assert.ifError(plain.err);
    const env = envOf();
    const a = await build(m, W, env);
    assert.ifError(a.err);
    assert.equal(a.digest, plain.digest);
    assert.equal(a.facts.store, 1);
    assert.equal(a.facts.reused, 0);
    const cells = a.facts.cells;
    assert.ok(cells >= 12, `cells ${cells}`);
    assert.deepEqual(await cacheNames(env.ufs), ["b"]);
    const st = await openStore(env.ufs, "b");
    assert.ok(Object.values(st.manifest.entries).every((e) => e.sealed && e.kind === "cell"));
    // the stored paths: hashes and fixed words only
    for (const p of await env.ufs.list("blcache")) assert.match(p, /^blcache\/b\/(manifest\.json|[ck]\/c1-[0-9a-f]{40}\.[0-9a-f]{16}\.wp[pk])$/, p);
    // the job finished
    const jobs = await env.jobs.list();
    assert.equal(jobs.length, 1);
    assert.equal(jobs[0].status, "done");

    const b = await build(m, W, env);
    assert.ifError(b.err);
    assert.equal(b.digest, plain.digest);
    assert.equal(b.facts.reused, cells, JSON.stringify(b.facts));
    assert.equal(b.facts.built, 0);
    assert.ok(b.exports < a.exports, `exports ${b.exports} vs ${a.exports}`);

    // a stored file altered: that cell is fetched again (counted), the state the same
    const name = Object.keys(st.manifest.entries).sort()[3];
    const path = `blcache/b/c/${name}.wpp`;
    const bytes = await env.ufs.read(path);
    const h = decodeHeader("wpp", bytes);
    bytes[h.bodyAt + h.header.blocks[CELL_BLOCKS.parts][0] + 7] ^= 0xff;     // a partition block
    await env.ufs.write(path, bytes);
    const c = await build(m, W, env);
    assert.ifError(c.err);
    assert.equal(c.digest, plain.digest);
    assert.ok(c.facts.corrupt >= 1 && c.facts.built >= 1, JSON.stringify(c.facts));

    // saved as another name, then Delete baseline of that name removes the cache (R17)
    await noteSavedAs(env.ufs, "b", "weekly");
    assert.deepEqual(await deleteCaches(env.ufs, "weekly"), ["b"]);
    assert.deepEqual(await cacheNames(env.ufs), []);
  } finally { await m.close(); }
});

test("a build stopped after some cells resumes from them; only the rest is fetched (kill-and-resume)", { timeout: 900_000 }, async (t) => {
  const m = await startMock({ events: 90_000, uniqueRefs: true, user: { name: "admin", roles: ["admin"] } });
  try {
    const plain = await build(m, W, null);
    const env = envOf({ ttlH: 0 });       // TTL 0: the cells serve only this build's resume
    const a = await build(m, W, env, { stopAfter: 5 });
    assert.ok(a.err && a.err.name === "AbortError", String(a.err));
    const [job] = await env.jobs.unfinished();
    assert.ok(job && job.kind === "baseline" && job.status === "stopped", JSON.stringify(job));
    const done = job.steps.filter((s) => s.name.startsWith("cell:") && s.done).length;
    assert.ok(done >= 5, `cells done ${done}`);
    assert.ok(!JSON.stringify(job).match(/\d+\.\d+\.\d+\.\d+/), "no address in the job");
    const r = await build(m, W, env, { resumeJob: job.id });
    assert.ifError(r.err);
    assert.equal(r.digest, plain.digest);
    t.diagnostic(`stopped after ${done} of ${r.facts.cells} cells; resume: ${JSON.stringify({ reused: r.facts.reused, built: r.facts.built, rebased: r.facts.rebased, searches: r.exports, firstSearches: a.exports })}`);
    assert.ok(r.facts.reused >= 5, JSON.stringify(r.facts));
    assert.equal(r.facts.reused + r.facts.built + r.facts.rebased, r.facts.cells);
    // TTL 0: the finished build removed its cells
    assert.deepEqual(await cacheNames(env.ufs), []);
    // another build of the same name does not see a TTL-0 job's cells
    const again = await build(m, W, env);
    assert.equal(again.facts.reused, 0);
  } finally { await m.close(); }
});

test("the next day's window reuses the overlap; a late insert misses its cell; the TTL expires the cells", { timeout: 900_000 }, async (t) => {
  const m = await startMock({ events: 90_000, uniqueRefs: true, days: 7, user: { name: "admin", roles: ["admin"] } });
  try {
    const env = envOf();
    const a = await build(m, W, env);
    assert.ifError(a.err);
    const W2 = [W[0] + DAY, W[1] + DAY];
    const plain2 = await build(m, W2, null);
    const b = await build(m, W2, env);
    assert.ifError(b.err);
    assert.equal(b.digest, plain2.digest);
    t.diagnostic(`next day: ${JSON.stringify({ cells: b.facts.cells, reused: b.facts.reused, rebased: b.facts.rebased, built: b.facts.built, fresh: b.facts.fresh, searches: b.exports, plainSearches: plain2.exports })}`);
    // the first day's cells are new; the overlap (8 cells) comes from the store (fresh variants
    // for the day start, then the chain)
    assert.ok(b.facts.reused + b.facts.rebased >= 6, JSON.stringify(b.facts));
    assert.ok(b.facts.built <= b.facts.cells - 6, JSON.stringify(b.facts));

    // a window that starts mid-day (not aligned): still the same state
    const W3 = [W[0] + DAY + 3 * HOUR, W[1] + DAY];
    const plain3 = await build(m, W3, null);
    const c = await build(m, W3, env);
    assert.equal(c.digest, plain3.digest);
    t.diagnostic(`mid-day start: ${JSON.stringify({ cells: c.facts.cells, reused: c.facts.reused, rebased: c.facts.rebased, built: c.facts.built })}`);

    // a late insert into one hour: the census changes and that cell is fetched again
    const h = 2 * 24 + 14;
    m.week.count[h] += 3;
    for (let i = h + 1; i <= m.week.hours; i++) m.week.rowStart[i] += 3 * m.week.k;
    m.week.totalRows += 3 * m.week.k;
    const plainL = await build(m, W2, null);
    const d = await build(m, W2, env);
    assert.equal(d.digest, plainL.digest);
    assert.notEqual(d.digest, b.digest);
    t.diagnostic(`late insert: ${JSON.stringify({ cells: d.facts.cells, reused: d.facts.reused, rebased: d.facts.rebased, built: d.facts.built })}`);
    assert.ok(d.facts.built >= 1 && d.facts.reused >= 1, JSON.stringify(d.facts));

    // 49 h later every cell has expired: the sweep removes them, the build fetches all
    env.clock.ms += 49 * HOUR * 1000;
    const sw = await sweepCaches(env.ufs, { now: env.now, ttlH: 48 });
    assert.deepEqual(sw.removed, ["b"]);
    assert.deepEqual(await cacheSummary(env.ufs, { now: env.now }), []);
  } finally { await m.close(); }
});

test("macros unreadable: the cells serve only this build (cache_off_macros); read from conf-macros when data/macros is refused; a changed macro misses", { timeout: 900_000 }, async (t) => {
  const m = await startMock({ events: 60_000, uniqueRefs: true, macrosRead: false, user: { name: "admin", roles: ["admin"] } });
  try {
    const env = envOf();
    const a = await build(m, W, env);
    assert.ifError(a.err);
    assert.ok(a.warns.includes("cache_off_macros"));
    const b = await build(m, W, env);
    assert.equal(b.digest, a.digest);
    assert.equal(b.facts.reused, 0);
    m.cfg.macrosRead = "conf";
    const c = await build(m, W, env);
    assert.ok(!c.warns.includes("cache_off_macros"));
    const d = await build(m, W, env);
    assert.equal(d.facts.reused, d.facts.cells);
    m.cfg.macros = { webprint_index: "index=other" };
    const e = await build(m, W, env);
    assert.equal(e.facts.reused, 0);
    // R15: a macro a webprint definition names (not itself webprint*) is part of the digest
    m.cfg.macros = { webprint_index: "index=other `site_filter`" };
    m.cfg.otherMacros = { site_filter: "host=a" };
    const src = () => new SplunkSource({ client: clientFor(m) });
    const d1 = await src().macroDigest();
    assert.equal(await src().macroDigest(), d1);
    m.cfg.otherMacros = { site_filter: "host=b" };
    assert.notEqual(await src().macroDigest(), d1);
  } finally { await m.close(); }
});

test("a full store keeps the rest of the build in memory (cache_full); no OPFS: the memory store (D3); both give the same state", { timeout: 900_000 }, async (t) => {
  const m = await startMock({ events: 60_000, uniqueRefs: true, user: { name: "admin", roles: ["admin"] } });
  try {
    const plain = await build(m, W, null);
    const small = envOf({ quota: 600_000 });
    const a = await build(m, W, small);
    assert.ifError(a.err);
    assert.equal(a.digest, plain.digest);
    assert.ok(a.warns.includes("cache_full"), a.warns.join(","));
    const mem = envOf({ persistent: false });
    const b = await build(m, W, mem);
    assert.ifError(b.err);
    assert.equal(b.digest, plain.digest);
    assert.equal(b.facts.store, 0);
    assert.deepEqual(await mem.root.list(""), []);
  } finally { await m.close(); }
});

test("the sliced watchdog (design 5.4): no session projection before 10 % of the cells, sessions_replan between 10 % and 25 %, mem_finalize on the real count", async () => {
  const { Watchdog } = await import("../src/engine/watchdog.js");
  const budget = { bytes: 1 * 2 ** 30, source: "setting" };
  const plan = { estRows: 1_000_000, cells: Array.from({ length: 20 }, (_, i) => ({ i, estRows: 50_000 })), window: [0, 1] };
  const wd = () => { const w = new Watchdog({ budget, base: { store: "opfs" }, kind: "baseline" }); w.kind = "sliced"; w.plan = plan; return w; };
  // 2 rows a session (a scanner-heavy window): the finalize of 500 000 sessions is over 1 GB
  const a = wd();
  a.cellDone({ i: 0, rows: 50_000, sessions: 25_000 });
  assert.throws(() => a.cellDone({ i: 1, rows: 50_000, sessions: 25_000 }), (e) => e.detail?.code === "sessions_replan" && e.detail.rowsPerSession === 2);
  // cell 1 again (a restart) replaces it: the counts do not double
  const b = wd();
  b.noReplan = true;
  b.cellDone({ i: 0, rows: 50_000, sessions: 1000 });
  b.cellDone({ i: 0, rows: 50_000, sessions: 1000 });
  assert.equal(b.s.rowsDone, 50_000);
  assert.throws(() => b.finalizeCheck(5_000_000), (e) => e.detail?.code === "mem_finalize");
  assert.ok(b.finalizeCheck(10_000));
});
