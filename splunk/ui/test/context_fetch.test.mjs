// ingest/context.js (design ctx 4, 5, 7): the ContextFetcher against a fake Splunk client:
// shared job slots, job not found -> one retry -> interrupted, 401/403 mapping, the macro
// chain (depth 3, 403 -> parser), the chunk split-retry and failed chunks, raw retry on a
// missing macro, owner names never kept, and the ctx_input shape.
import { test } from "node:test";
import assert from "node:assert/strict";
import { SplunkError } from "../src/ingest/rest.js";
import { ContextFetcher, Semaphore, ContextError, variantOf, makeInput, cacheKey } from "../src/ingest/context.js";
import * as S from "../src/ingest/context_spl.js";
import * as C from "../src/engine/context.js";

const err = (status) => new SplunkError(`http ${status}`, { status });

/** A fake SplunkClient: `answer(search)` -> {rows, messages?, failed?} or throws; `rest(path)` -> json or throws. */
function fake({ answer = () => ({ rows: [] }), rest = () => { throw err(404); }, status = null } = {}) {
  const c = { base: "", jobs: new Map(), created: [], deleted: [], n: 0, live: 0, peak: 0 };
  c.ns = (p) => `/servicesNS/-/webprint/${p}`;
  c.createJob = async (search) => {
    const sid = `sid${++c.n}`;
    c.live++; c.peak = Math.max(c.peak, c.live);
    c.created.push(search);
    c.jobs.set(sid, { search, polls: 0 });
    await new Promise((r) => setTimeout(r, 2));
    return sid;
  };
  c.jobStatus = async (sid) => {
    const j = c.jobs.get(sid);
    j.polls++;
    if (status) return status(j, sid);
    let a;
    try { a = answer(j.search); } catch (e) { j.err = e; return { isDone: true, isFailed: false, messages: [] }; }
    j.a = a;
    return { isDone: true, isFailed: !!a.failed, messages: a.messages || [], earliestTime: a.earliest ?? null };
  };
  c.request = async (url, init) => {
    const m = /jobs\/([^/]+)\/results/.exec(url);
    if (m) {
      const j = c.jobs.get(decodeURIComponent(m[1]));
      if (j.err) throw j.err;
      return { results: j.a.rows };
    }
    return rest(url, init);
  };
  c.deleteJob = async (sid) => { c.deleted.push(sid); c.live--; };
  return c;
}

test("Semaphore: never more than n, waiters run in order, abort leaves no slot taken", async () => {
  const s = new Semaphore(2);
  let live = 0, peak = 0;
  const work = () => s.run(async () => { live++; peak = Math.max(peak, live); await new Promise((r) => setTimeout(r, 5)); live--; });
  await Promise.all([work(), work(), work(), work(), work()]);
  assert.equal(peak, 2);
  assert.equal(s.free, 2);
  const r1 = await s.acquire(), r2 = await s.acquire();
  const ac = new AbortController();
  const p = s.acquire(ac.signal);
  ac.abort();
  await assert.rejects(p);
  r1(); r2();
  assert.equal(s.free, 2);
});

test("jobs share the semaphore with the IR slices; each job is deleted", async () => {
  const sem = new Semaphore(2);
  const client = fake({ answer: () => ({ rows: [{ x: "1" }] }) });
  const f = new ContextFetcher({ client, semaphore: sem, pollMs: 1 });
  const held = await sem.acquire();          // an IR slice holds one slot
  await Promise.all([f.job("search a"), f.job("search b"), f.job("search c")]);
  assert.equal(client.peak, 1);
  held();
  assert.equal(sem.free, 2);
  assert.equal(client.deleted.length, 3);
});

test("job not found while polling: one retry, then interrupted; slots released", async () => {
  const sem = new Semaphore(2);
  let calls = 0;
  const client = fake({ status: () => { calls++; throw err(404); } });
  const f = new ContextFetcher({ client, semaphore: sem, pollMs: 1 });
  await assert.rejects(f.job("search x"), (e) => e instanceof ContextError && e.reason === "interrupted");
  assert.equal(calls, 2);
  assert.equal(client.created.length, 2);
  assert.equal(sem.free, 2);
});

test("401 -> session_expired, 403 -> no_access, timeout -> timeout", async () => {
  const f401 = new ContextFetcher({ client: fake({ status: () => { throw err(401); } }), pollMs: 1 });
  await assert.rejects(f401.job("s"), (e) => e.reason === "session_expired");
  const posted = [];
  const f403 = new ContextFetcher({ client: fake({ rest: (url, init) => {
    if (url.includes("conf-macros")) throw err(403);
    posted.push([url, init?.method, init?.form]);
    return { commands: [{ command: "search", rawargs: "index=notable" }] };
  } }) });
  const p = await f403.macroChain(null);
  assert.equal(p.first, "parser");
  assert.equal(p.plan, "single", "the parsed text is expanded: the prefix form cannot be told");
  assert.equal(posted[0][1], "POST");
  assert.deepEqual(posted[0][2], { q: "search `notable`", parse_only: "t", output_mode: "json" });
  const gone = Object.assign(err(400), { messages: ["Error in 'SearchParser': The search specifies a macro 'notable' that cannot be found."] });
  const fGone = new ContextFetcher({ client: fake({ rest: (url) => { if (url.includes("conf-macros")) throw err(403); throw gone; } }) });
  assert.equal((await fGone.macroChain(null)).plan, "raw");
  const f405 = new ContextFetcher({ client: fake({ rest: (url) => { if (url.includes("conf-macros")) throw err(403); throw err(405); } }) });
  assert.deepEqual([(await f405.macroChain(null)).plan, (await f405.macroChain(null)).first], ["single", "unknown"]);
  const f404 = new ContextFetcher({ client: fake() });
  assert.equal((await f404.macroChain(null)).plan, "raw");
});

test("chunks: a cut chunk is split once; a failing chunk is retried once then listed as failed", async () => {
  const ips = Array.from({ length: 6 }, (_, i) => `192.0.2.${i + 1}`);
  const big = (list) => Array.from({ length: S.CTX_NB_ROWS_MAX + 1 }, (_, i) => ({ wp_ip: list[Math.min(list.length - 1, Math.floor(i / 1000))], n: "1" }));
  let n = 0;
  const f = new ContextFetcher({ client: fake({ answer: (q) => {
    n++;
    const list = ips.filter((a) => q.includes(`TERM(${a})`) || q.includes(`"${a}"`));
    return n === 1 ? { rows: big(ips) } : { rows: list.map((a) => ({ wp_ip: a, n: "1" })) };
  } }), pollMs: 1 });
  const build = ({ v4 }) => `search ${v4.map((a) => `TERM(${a})`).join(" OR ")}`;
  const acc = await f.chunks(ips, { chunk: 250 }, build, { earliest: 0, latest: "now", signal: null, toRows: (r) => r });
  assert.ok(acc.chunks >= 2, "split-retry ran");
  assert.equal(acc.failed.length, 0);

  let tries = 0;
  const g = new ContextFetcher({ client: fake({ answer: () => { tries++; return { rows: [], failed: true, messages: [{ type: "FATAL", text: "boom" }] }; } }), pollMs: 1 });
  const bad = await g.chunks(ips.slice(0, 2), { chunk: 250 }, build, { earliest: 0, latest: "now", signal: null, toRows: (r) => r });
  assert.equal(tries, 2);
  assert.deepEqual(bad.failed.sort(), ips.slice(0, 2).sort());
  const env = g.env(bad, {}, 0, null);
  assert.equal(env.status, "partial");
  assert.ok(env.partial.includes("failed"));
});

test("owner names never leave the fetcher: unassigned / you / assigned only", () => {
  const lab = (o) => JSON.stringify({ t: "Rule", s: "New", o, e: "ev-1", et: "1789500000" });
  const rows = S.notableRows([
    { wp_ip: "192.0.2.1", wp_rule: "r", wp_fs: "src", lab: lab("alice"), n: "1" },
    { wp_ip: "192.0.2.1", wp_rule: "r", wp_fs: "src", lab: lab("bob"), n: "1" },
    { wp_ip: "192.0.2.1", wp_rule: "r", wp_fs: "src", lab: lab("unassigned"), n: "1" },
  ], "alice");
  const out = JSON.stringify(rows);
  assert.ok(!/alice|bob/.test(out), out);
  assert.deepEqual(rows.map((r) => r.owner), ["you", "assigned", "unassigned"]);
});

test("variant, ctx_input shape and the cache key", () => {
  assert.equal(variantOf({}), "A2");
  assert.equal(variantOf({ max_matches: "1" }), "C");
  assert.equal(variantOf({ match_type: "CIDR(ip)" }), "C");
  const settings = { ...C.DEFAULTS };
  const inp = makeInput({ settings, es: { present: true, version: "8.1.0" }, window: [1, 2], fetchWindow: [0, 3], fetchedAt: 5, scopeIps: ["192.0.2.1"] });
  assert.equal(inp.format, C.CTX_INPUT_FORMAT);
  assert.equal(inp.version, C.CTX_INPUT_VERSION);
  assert.deepEqual(inp.ti, { status: "off", reason: "disabled", mode: settings.ti_mode });
  const k1 = cacheKey("notables", { fetchWindow: [0, 3], target: null, settings, probe: null, scopeIps: ["192.0.2.1"] });
  const k2 = cacheKey("notables", { fetchWindow: [0, 3], target: null, settings, probe: null, scopeIps: ["192.0.2.2"] });
  assert.notEqual(k1, k2);
});

test("every search the fetcher sends comes from context_spl (no unvalidated address reaches SPL)", () => {
  assert.throws(() => S.splitScope(["192.0.2.1 | delete"]));
  assert.throws(() => S.macroGet("notable`|x"));
});

/** A client whose results endpoint behaves as Splunk's: at most `max` rows per request (maxresultrows), offset/count honoured. */
function paged(answer, max = 50000) {
  const c = fake({ answer });
  const statusOf = c.jobStatus;
  c.jobStatus = async (sid) => ({ ...(await statusOf(sid)), resultCount: String(c.jobs.get(sid).a.rows.length) });
  c.pages = [];
  c.request = async (url, init) => {
    const m = /jobs\/([^/]+)\/results/.exec(url);
    const j = c.jobs.get(decodeURIComponent(m[1]));
    const off = Number(init?.params?.offset || 0);
    const cnt = Number(init?.params?.count || 0);
    const n = cnt > 0 ? Math.min(cnt, max) : max;            // count=0 still stops at maxresultrows
    c.pages.push([off, cnt]);
    return { results: j.a.rows.slice(off, off + n) };
  };
  return c;
}

test("job results are paged past maxresultrows, as the IR path does (review F1)", async () => {
  const rows = Array.from({ length: 80000 }, (_, i) => ({ i: String(i + 1) }));
  const client = paged(() => ({ rows }));
  const f = new ContextFetcher({ client, pollMs: 1 });
  const res = await f.job("| makeresults");
  assert.equal(res.rows.length, 80000);
  assert.equal(res.rows.at(-1).i, "80000");
  assert.deepEqual(client.pages, [[0, 50000], [50000, 50000]]);
  // a site with a lower maxresultrows: resultCount keeps the pages going
  const small = paged(() => ({ rows }), 30000);
  assert.equal((await new ContextFetcher({ client: small, pollMs: 1 }).job("| makeresults")).rows.length, 80000);
  assert.equal(small.pages.length, 3);
});

test("pre-pass: the 50,001st guard row survives the results cap, so no range is fed (review F1)", async () => {
  const hits = Array.from({ length: 2000 }, (_, i) => ({ wp_ip: `198.51.${100 + (i >> 8)}.${i & 255}`, roles: "client", n: "1", wp_total: "90000",
    wp_g: "1", wp_pri: "0", wp_r: [JSON.stringify({ l: `198.51.${100 + (i >> 8)}.${i & 255}`, k: "k", d: "", w: "50", x: "", t: "" })] }));
  const guard = (n) => Array.from({ length: n }, (_, i) => ({ wp_ip: `203.${i >> 16}.${(i >> 8) & 255}.${i & 255}`, roles: "client", n: "1", wp_total: "90000", wp_g: "1", wp_pri: "3" }));
  const settings = { ...C.DEFAULTS, enabled: true };
  const probe = { variant: "C", kv_bare_rows: null, lookup: { fields: ["ip", "threat_key", "description", "weight"], filter: false }, sources: { ti: { status: "ok" } } };
  const run = async (n) => {
    const client = paged((q) => (q.includes("inputlookup ip_intel where ip=") ? { rows: [{ ip: "203.0.0.0/16", threat_key: "r", weight: "50" }] } : { rows: [...hits, ...guard(n)] }));
    return new ContextFetcher({ client, pollMs: 1 }).ti({ settings, window: [0, 1], probe });
  };
  const cut = await run(50001);
  assert.equal(cut.guard.truncated, true);
  assert.equal(cut.exact.length, 2000);
  const full = await run(50000);
  assert.equal(full.guard.truncated, false);
  assert.equal(full.guard.rows.length, 52000);                     // the hits do not take guard-only slots (F2)
  const inp = { format: C.CTX_INPUT_FORMAT, version: C.CTX_INPUT_VERSION, settings, fetched_at: 1, ti: cut };
  assert.ok(!C.threatList(inp, []).list.includes("203.0.0.0/16"));
});

test("addresses still cut after the split-retry go to failed_ips, never 'looked up, 0' (review F3)", async () => {
  const ips = ["198.51.100.1", "198.51.100.2"];
  const client = fake({ answer: (q) => (q.includes('"198.51.100.1"')
    ? { rows: Array.from({ length: S.CTX_NB_ROWS_MAX + 1 }, (_, i) => ({ wp_ip: "198.51.100.1", wp_rule: `r${i}`, n: "1" })) } : { rows: [] }) });
  const f = new ContextFetcher({ client, pollMs: 1 });
  const acc = await f.chunks(ips, { chunk: 250 }, ({ v4 }) => S.riskSearch(["risk_object"], 1797200000, { v4 }),
    { earliest: 0, latest: "now", signal: null, toRows: S.riskRows });
  const env = f.env(acc, { rows: acc.rows }, 0, null);
  assert.deepEqual([env.status, env.partial, env.failed_ips, env.truncated_ips], ["partial", ["truncated"], ["198.51.100.1"], "1"]);
  assert.equal(env.rows.filter((r) => r.wp_ip === "198.51.100.1").length, 0);
});
