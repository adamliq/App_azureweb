// 0.1.9 stage B: the sliced baseline build against the docker Splunk (design 16.3 step 5g).
// Local test container only (the test password is Webprint-test-1). Run by run_e2e.sh after the
// data is indexed, or alone:
//
//   node splunk/docker/sliced_e2e.mjs [--api https://localhost:8089] [--out results.json] [--inline-macros] [--steps 5g-2,5g-3]
//
//   5g-1  the cell plan with the window clause (D1, D2): the kept records of the synth week equal
//         0.1.8's edge-pad set (cells: false) as a multiset, web and extras (the skew is within
//         the pad); every web cell slice carries the clause; no job is left
//   5g-5  the engine's sliced baseline build over the week equals the one-shot over the same
//         plan: the state digest (and no fallback, no restart)
//   5g-2  (stage C, R15) the app's webprint* macros read from data/macros (conf-macros the
//         fallback) as admin and as wp_plain, over port 8089 and through the Splunk Web proxy path
//         (/en-US/splunkd/__raw with a Splunk Web session) where the login works; the digest
//         changes after a probe macro is edited (created and deleted by the step)
//   5g-3  (stage C) late data: events copied with their old _time into the test index after a
//         cached build (| collect, source wp_late_e2e, deleted after): the census changes, that
//         cell is fetched again, the others come from the store, and the state equals a build
//         without a store (and the one-shot's)
//   5g-4  (stage C, R9) the census, the cells and the plan key are the same for a UTC user, an
//         Asia/Kolkata user and an America/New_York user, over the synth week and over a week
//         across the US DST change (2026-11-01)
//   5g-5  (stage C) also: the same build again with a store reuses every cell, the same state
import { writeFileSync, readFileSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { SplunkClient } from "../ui/src/ingest/rest.js";
import { SplunkSource } from "../ui/src/ingest/splunk.js";
import { collect } from "../ui/src/ingest/collect.js";
import { readIr } from "../ui/src/engine/ir.js";
import { EngineSession } from "../ui/src/engine/index.js";
import { stateDigests } from "../ui/src/engine/statedigest.js";
import { MemoryFs, SubFs } from "../ui/src/vdb/fs.js";
import { Jobs } from "../ui/src/compute/jobs.js";

const args = process.argv.slice(2);
const opt = (k, d = null) => { const i = args.indexOf(k); return i >= 0 ? args[i + 1] : d; };
const API = opt("--api", "https://localhost:8089");
const PASS = process.env.SPLUNK_PASSWORD || "Webprint-test-1";
const OUT = opt("--out", null);
const INLINE = args.includes("--inline-macros");
const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..", "..");
function macros() {
  const defs = {};
  let name = null;
  for (const line of readFileSync(join(ROOT, "splunk/app/webprint/default/macros.conf"), "utf8").split("\n")) {
    const m = /^\[(.+)\]$/.exec(line);
    if (m) name = m[1];
    else if (name && line.startsWith("definition = ")) defs[name] = line.slice(13);
  }
  return defs;
}
const MACROS = INLINE ? macros() : null;
process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0";     // the container's self-signed certificate
const BASE = "/en-US/splunkd/__raw";
const auth = "Basic " + Buffer.from(`admin:${PASS}`).toString("base64");
const authOf = (user) => "Basic " + Buffer.from(`${user}:${PASS}`).toString("base64");
const fetchFor = (user) => (url, init = {}) => fetch(API + url.slice(BASE.length), { ...init, headers: { ...(init.headers || {}), Authorization: authOf(user) } });
const fetchImpl = fetchFor("admin");
const client = (user = "admin") => new SplunkClient({ splunkdPath: BASE, app: INLINE ? "search" : "webprint", user, fetchImpl: fetchFor(user) });
const WEB = opt("--web", API.replace(/:8089$/, ":8000"));
const post = async (path, form, user = "admin", method = "POST") => {
  const r = await fetch(`${API}${path}${path.includes("?") ? "&" : "?"}output_mode=json`, { method, headers: { Authorization: authOf(user), "Content-Type": "application/x-www-form-urlencoded" },
    body: method === "DELETE" ? undefined : new URLSearchParams(form || {}).toString() });
  const t = await r.text();
  let j = null; try { j = JSON.parse(t); } catch { /* not json */ }
  return { status: r.status, json: j };
};
/** a Splunk Web session (cookies) for the proxy path, or null where the login does not work */
async function webSession(user) {
  try {
    const r0 = await fetch(`${WEB}/en-US/account/login`, { redirect: "manual" });
    const jar = new Map();
    const take = (r) => { for (const c of r.headers.getSetCookie?.() || []) { const [kv] = c.split(";"); const i = kv.indexOf("="); jar.set(kv.slice(0, i), kv.slice(i + 1)); } };
    take(r0);
    const r1 = await fetch(`${WEB}/en-US/account/login`, { method: "POST", redirect: "manual", headers: { "Content-Type": "application/x-www-form-urlencoded", Cookie: [...jar].map(([k, v]) => `${k}=${v}`).join("; ") },
      body: new URLSearchParams({ username: user, password: PASS, cval: jar.get("cval") || "", return_to: "/en-US/" }).toString() });
    take(r1);
    if (![...jar.keys()].some((k) => k.startsWith("splunkd_"))) return null;
    const cookie = [...jar].map(([k, v]) => `${k}=${v}`).join("; ");
    return (url, init = {}) => fetch(WEB + url, { ...init, headers: { ...(init.headers || {}), Cookie: cookie } });
  } catch { return null; }
}
const src = (o = {}) => new SplunkSource({ macros: MACROS, client: client(), ...o });
const admin = async (path) => {
  const r = await fetch(`${API}${path}${path.includes("?") ? "&" : "?"}output_mode=json`, { headers: { Authorization: auth } });
  try { return await r.json(); } catch { return null; }
};

const out = { ok: true, steps: {} };
// --steps 5g-2,5g-3: only those steps
const STEPS = opt("--steps", null)?.split(",") || null;
const want = (k) => !STEPS || STEPS.includes(k);
const check = (name, cond, facts) => { out.steps[name] = { pass: !!cond, ...facts }; out.ok &&= !!cond; console.log(`[sliced_e2e] ${cond ? "PASS" : "FAIL"} ${name} ${JSON.stringify(facts)}`); };
// the indexed synth week (run_e2e step 2): seed 7
const W = [Date.UTC(2026, 11, 7) / 1000, Date.UTC(2026, 11, 14) / 1000];

const key = (rec) => {
  const sort = (v) => Array.isArray(v) ? v.map(sort) : v && typeof v === "object" ? Object.fromEntries(Object.keys(v).sort().map((k) => [k, sort(v[k])])) : v;
  return JSON.stringify(sort(rec));
};
const multiset = (recs) => { const m = new Map(); for (const r of recs) { const k = key(r); m.set(k, (m.get(k) || 0) + 1); } return m; };
const diff = (a, b) => {
  let missing = 0, extra = 0;
  for (const [k, n] of b) missing += Math.max(0, n - (a.get(k) || 0));
  for (const [k, n] of a) extra += Math.max(0, n - (b.get(k) || 0));
  return { missing, extra };
};
async function fetchRecords(s) {
  const texts = [];
  const got = await collect(s, { earliest: W[0], latest: W[1], budgetRows: 1e12 }, { purpose: "baseline", onText: async (t) => { texts.push(t); } });
  return { got, recs: readIr(texts, {}) };
}
const ourJobs = async () => ((await admin(`/servicesNS/admin/-/search/jobs?count=200&search=${encodeURIComponent("webprint_ir_")}`))?.entry || [])
  .filter((e) => /^webprint_ir_/.test(String(e.content?.sid || ""))).length;

// 5g-1 ----------------------------------------------------------------------------------------
if (want("5g-1")) {
  const t0 = performance.now();
  const cells = await fetchRecords(src());
  const t1 = performance.now();
  const block = await fetchRecords(src({ cells: false }));
  const t2 = performance.now();
  const d = diff(multiset(cells.recs), multiset(block.recs));
  const p = cells.got.plan;
  const web = p.slices.filter((s) => s.kind === "web");
  const left = await ourJobs();
  check("5g-1 the cell plan with the window clause keeps 0.1.8's edge-pad set", p.build === "sliced" && d.missing === 0 && d.extra === 0 && web.every((s) => s.pushdown) && left === 0,
    { records: cells.recs.length, blockRecords: block.recs.length, ...d, cells: p.cells?.length ?? 0, slices: p.slices.length, blockSlices: block.got.plan.slices.length,
      rowsFetched: cells.got.rows, blockRowsFetched: block.got.rows, cellsS: +((t1 - t0) / 1000).toFixed(1), blockS: +((t2 - t1) / 1000).toFixed(1), jobsLeft: left });
}

// 5g-2 ----------------------------------------------------------------------------------------
if (want("5g-2")) {
  const digest = async (c) => new SplunkSource({ client: c }).macroDigest();
  const res = {};
  for (const user of ["admin", "wp_plain"]) {
    res[user] = { api: await digest(new SplunkClient({ splunkdPath: BASE, app: "webprint", user, fetchImpl: fetchFor(user) })).catch((e) => `error ${e.status || e.message}`) };
    const web = await webSession(user);
    res[user].proxy = web ? await digest(new SplunkClient({ splunkdPath: BASE, app: "webprint", user, fetchImpl: web })).catch((e) => `error ${e.status || e.message}`) : "no web session";
  }
  // a probe macro (webprint_e2e_probe) created, digested, edited, digested, deleted
  const mk = await post("/servicesNS/nobody/webprint/data/macros", { name: "webprint_e2e_probe", definition: "index=azure" });
  const wc = () => new SplunkClient({ splunkdPath: BASE, app: "webprint", user: "admin", fetchImpl: fetchFor("admin") });
  const d1 = await digest(wc());
  await post("/servicesNS/nobody/webprint/data/macros/webprint_e2e_probe", { definition: "index=azure sourcetype=changed" });
  const d2 = await digest(wc());
  const rm = await post("/servicesNS/nobody/webprint/data/macros/webprint_e2e_probe", null, "admin", "DELETE");
  const d3 = await digest(wc());
  const hex = (x) => typeof x === "string" && /^[0-9a-f]{64}$/.test(x);
  const proxyOk = ["admin", "wp_plain"].every((u) => res[u].proxy === "no web session" || res[u].proxy === res[u].api || res[u].proxy === null);
  check("5g-2 the macros digest (data/macros as admin and wp_plain, API and proxy path) changes after a macro edit",
    hex(res.admin.api) && (hex(res.wp_plain.api) || res.wp_plain.api === null) && proxyOk && hex(d1) && hex(d2) && d1 !== d2 && d3 === res.admin.api && mk.status < 300 && rm.status < 300,
    { admin: { api: String(res.admin.api).slice(0, 16), proxy: String(res.admin.proxy).slice(0, 16) }, wp_plain: { api: String(res.wp_plain.api).slice(0, 16), proxy: String(res.wp_plain.proxy).slice(0, 16) },
      sameUsers: res.admin.api === res.wp_plain.api, probeCreate: mk.status, probeDelete: rm.status, changed: d1 !== d2, restored: d3 === res.admin.api });
}

// 5g-3 and 5g-5 share a store (a MemoryFs in the place of OPFS) ---------------------------------
const cfgDemo = JSON.parse(readFileSync(join(ROOT, "docs/demo/data/config.json"), "utf8"));
const cacheRoot = new MemoryFs();
const cacheEnv = () => { const ufs = new SubFs(cacheRoot, "u-e2e"); return { ufs, jobs: new Jobs(ufs), persistent: true, ttlH: 48, now: () => Date.now() }; };
async function engineBuild(sliced, { cache = false, window = W } = {}) {
  const eng = new EngineSession();
  eng.setConfig({ config: cfgDemo });
  eng.sliced = sliced;
  if (cache) eng.cacheEnv = cacheEnv();
  const warns = [];
  const t = performance.now();
  const sum = await eng.buildBaseline({ plan: { earliest: window[0], latest: window[1] }, name: "e2e" }, { source: src(), step: (e) => { if (e.warn) warns.push(e.warn.code); } });
  return { sum, warns, facts: eng.lastSliced, s: +((performance.now() - t) / 1000).toFixed(1), digest: stateDigests(eng.state), plan: eng.lastFetch?.plan };
}

// 5g-4 ----------------------------------------------------------------------------------------
if (want("5g-4")) {
  const u = await admin("/services/authentication/users/wp_plain");
  const tz0 = u?.entry?.[0]?.content?.tz ?? "";
  const DST = [Date.UTC(2026, 9, 28) / 1000, Date.UTC(2026, 10, 4) / 1000];
  const rows = [];
  let ok = true, err = null;
  try {
    for (const win of [W, DST]) {
      const req = { purpose: "baseline", earliest: win[0], latest: win[1], extras: true };
      const pa = await new SplunkSource({ macros: MACROS, client: client("admin") }).plan(req);
      for (const tz of ["Asia/Kolkata", "America/New_York"]) {
        await post("/services/authentication/users/wp_plain", { tz });
        const pp = await new SplunkSource({ macros: MACROS, client: client("wp_plain") }).plan(req);
        const same = JSON.stringify(pa.census) === JSON.stringify(pp.census) && JSON.stringify(pa.cells) === JSON.stringify(pp.cells) && pa.key === pp.key;
        ok &&= same;
        rows.push({ window: win === W ? "synth week" : "DST week", tz, same, cells: pa.cells?.length ?? 0, censusBins: pa.census?.length ?? 0 });
      }
    }
  } catch (e) { err = String(e.message || e).slice(0, 300); ok = false; }
  await post("/services/authentication/users/wp_plain", { tz: tz0 });
  check("5g-4 census, cells and plan key are the same for UTC, Asia/Kolkata and America/New_York users (incl. across DST)", ok && !err, { error: err, rows });
}

// 5g-3 ----------------------------------------------------------------------------------------
if (want("5g-3")) {
  let err = null, a = null, b = null, c = null, del = null;
  const LATE = [Date.UTC(2026, 11, 10, 14) / 1000, Date.UTC(2026, 11, 10, 14, 10) / 1000];
  const spl = async (search) => {
    const r = await fetch(`${API}/servicesNS/admin/search/search/jobs/export`, { method: "POST", headers: { Authorization: auth, "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ search, output_mode: "json", earliest_time: "0", latest_time: "now" }).toString() });
    return r.text();
  };
  try {
    a = await engineBuild(true, { cache: true });
    // the copies keep their _time (collect re-reads the timestamp from _raw), one hour of day 4
    await spl(`search index=azure earliest=${LATE[0]} latest=${LATE[1]} | head 20 | collect index=azure sourcetype="mscs:azure:eventhub" source="wp_late_e2e"`);
    await new Promise((r) => setTimeout(r, 8000));
    b = await engineBuild(true, { cache: true });
    c = await engineBuild(true, { cache: false });
    var c2 = await engineBuild(false, { cache: false });
  } catch (e) { err = String(e.message || e).slice(0, 300); }
  // the copies go (admin gets can_delete for the delete, then not)
  try {
    const u = await admin("/services/authentication/users/admin");
    const roles = u?.entry?.[0]?.content?.roles || ["admin"];
    await post("/services/authentication/users/admin", new URLSearchParams([...roles.map((r) => ["roles", r]), ["roles", "can_delete"]]));
    del = await spl(`search index=azure source="wp_late_e2e" | delete`);
    await post("/services/authentication/users/admin", new URLSearchParams(roles.map((r) => ["roles", r])));
  } catch (e) { err ??= String(e.message || e).slice(0, 300); }
  // the copies are exact duplicates: 20 more records, which the state (like the one-shot's)
  // folds into the same sessions, so the check is the build without a store, not a new state
  const okB = b && c && JSON.stringify(b.digest) === JSON.stringify(c.digest) && b.facts.records === c.facts.records && b.facts.records > a.facts.records;
  check("5g-3 late data: the census changes, its cell is fetched again, the rest reused; the state = a build without a store",
    !err && okB && b.facts.built >= 1 && b.facts.reused >= 1,
    { error: err, first: a?.facts && { built: a.facts.built, reused: a.facts.reused }, late: b?.facts && { built: b.facts.built, reused: b.facts.reused, rebased: b.facts.rebased },
      sameAsNoStore: !!okB, parts: b && c ? Object.keys(b.digest).filter((k) => b.digest[k] !== c.digest[k]) : null, oneshotParts: c2 && c ? Object.keys(c.digest).filter((k) => c2.digest[k] !== c.digest[k]) : null,
      sessions: [a?.sum.rows, b?.sum.rows, c?.sum.rows, c2?.sum.rows], records: [a?.facts?.records, b?.facts?.records, c?.facts?.records], deleted: del ? /"deleted"|"result"/.test(del) : false, lateS: b?.s ?? null, noStoreS: c?.s ?? null });
}

// 5g-5 ----------------------------------------------------------------------------------------
if (want("5g-5")) {
  const cfg = JSON.parse(readFileSync(join(ROOT, "docs/demo/data/config.json"), "utf8"));
  const build = async (sliced) => {
    const eng = new EngineSession();
    eng.setConfig({ config: cfg });
    eng.sliced = sliced;
    const warns = [];
    const t = performance.now();
    const sum = await eng.buildBaseline({ plan: { earliest: W[0], latest: W[1] }, name: "e2e" }, { source: src(), step: (e) => { if (e.warn) warns.push(e.warn.code); } });
    return { sum, warns, facts: eng.lastSliced, s: +((performance.now() - t) / 1000).toFixed(1), digest: stateDigests(eng.state), plan: eng.lastFetch?.plan };
  };
  const a = await build(true), b = await build(false);
  // the same build twice with a store: the second reuses every cell
  await cacheRoot.remove("");
  const c1 = await engineBuild(true, { cache: true }), c2 = await engineBuild(true, { cache: true });
  const reuseOk = JSON.stringify(c1.digest) === JSON.stringify(a.digest) && JSON.stringify(c2.digest) === JSON.stringify(a.digest) && c2.facts.reused === c2.facts.cells;
  check("5g-5 the stored build again reuses every cell (the same state)", reuseOk,
    { first: { s: c1.s, built: c1.facts.built, storeMB: +(c1.facts.storeBytes / 2 ** 20).toFixed(1) }, again: { s: c2.s, reused: c2.facts.reused, cells: c2.facts.cells } });
  check("5g-5 the sliced engine build = the one-shot over the same plan (state digest)",
    JSON.stringify(a.digest) === JSON.stringify(b.digest) && a.facts?.fallback === null && a.facts?.restarts === 0,
    { sessions: a.sum.rows, oneshotSessions: b.sum.rows, state: a.digest.state.slice(0, 16), oneshotState: b.digest.state.slice(0, 16),
      cells: a.plan?.cells?.length ?? 0, facts: a.facts, slicedS: a.s, oneshotS: b.s, warns: [...new Set([...a.warns, ...b.warns])] });
}

if (OUT) writeFileSync(OUT, JSON.stringify(out, null, 1) + "\n");
process.exit(out.ok ? 0 : 1);
