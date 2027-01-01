// 0.1.8 stage A: the job path and the role quotas against the docker Splunk (design 11.3 steps
// 2-4). Local test container only (the test password is Webprint-test-1). Run by run_e2e.sh after
// the data is indexed, or alone:
//
//   node splunk/docker/jobs_e2e.mjs [--api https://localhost:8089] [--out results.json]
//
//   J1  the baseline window through the job path (quota-sized jobs, edge pad, our sids) gives the
//       same kept record multiset as today's export path (padded slices), web and extras
//   J2  one job of more than 600k rows with max_count set: resultCount is the full count (no
//       500k or 50k cap), `id` is accepted, every row is paged once
//   J3  a forced finalize (control action=finalize) in the middle of a slice: which rows does a
//       finalized job keep (D5, recorded; the code always splits and re-runs, R15)
//   J4  DELETE frees the job's diskUsage in the user's listing
//   J5  quotas: admin reads its roles; wp_plain (no list_roles) falls back to the user defaults;
//       wp_q1 (srchJobsQuota 1, srchDiskQuota 20) builds with C = 1 and leaves no job
import { writeFileSync, readFileSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { SplunkClient } from "../ui/src/ingest/rest.js";
import { SplunkSource } from "../ui/src/ingest/splunk.js";
import { collect } from "../ui/src/ingest/collect.js";
import { readQuota } from "../ui/src/ingest/quota.js";
import { readIr } from "../ui/src/engine/ir.js";

const args = process.argv.slice(2);
const opt = (k, d = null) => { const i = args.indexOf(k); return i >= 0 ? args[i + 1] : d; };
const API = opt("--api", "https://localhost:8089");
const PASS = process.env.SPLUNK_PASSWORD || "Webprint-test-1";
const OUT = opt("--out", null);
const RESULTS = opt("--results", null);
const INLINE = args.includes("--inline-macros");
const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..", "..");
// without the installed app (run_e2e.sh SKIP_BUILD without a package): the generated macros inlined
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
const authOf = (user) => "Basic " + Buffer.from(`${user}:${PASS}`).toString("base64");
const fetchFor = (user) => (url, init = {}) => fetch(API + url.slice(BASE.length), { ...init, headers: { ...(init.headers || {}), Authorization: authOf(user) } });
const clientFor = (user, o = {}) => new SplunkClient({ splunkdPath: BASE, app: INLINE ? "search" : "webprint", user, fetchImpl: fetchFor(user), ...o });
const admin = async (path, form = null, method = form ? "POST" : "GET") => {
  const r = await fetch(`${API}${path}${path.includes("?") ? "&" : "?"}output_mode=json`, { method, headers: { Authorization: authOf("admin"), ...(form ? { "Content-Type": "application/x-www-form-urlencoded" } : {}) },
    body: form ? new URLSearchParams(form).toString() : undefined });
  const t = await r.text();
  let j = null; try { j = JSON.parse(t); } catch { /* not json */ }
  return { status: r.status, json: j, text: t };
};

const out = { ok: true, steps: {} };
const check = (name, cond, facts) => { out.steps[name] = { pass: !!cond, ...facts }; out.ok &&= !!cond; console.log(`[jobs_e2e] ${cond ? "PASS" : "FAIL"} ${name} ${JSON.stringify(facts)}`); };

// the indexed synth week (run_e2e step 2): seed 7, 2026-12-04 .. 2026-12-15
const W = [Date.UTC(2026, 11, 7) / 1000, Date.UTC(2026, 11, 14) / 1000];

function key(rec) {
  const sort = (v) => Array.isArray(v) ? v.map(sort) : v && typeof v === "object" ? Object.fromEntries(Object.keys(v).sort().map((k) => [k, sort(v[k])])) : v;
  return JSON.stringify(sort(rec));
}
const multiset = (recs) => { const m = new Map(); for (const r of recs) { const k = key(r); m.set(k, (m.get(k) || 0) + 1); } return m; };
const diff = (a, b) => {
  let missing = 0, extra = 0;
  for (const [k, n] of b) missing += Math.max(0, n - (a.get(k) || 0));
  for (const [k, n] of a) extra += Math.max(0, n - (b.get(k) || 0));
  return { missing, extra };
};

async function fetchRecords(src, window) {
  const texts = [];
  const got = await collect(src, { earliest: window[0], latest: window[1], budgetRows: 1e12 }, { purpose: "baseline", onText: async (t) => { texts.push(t); } });
  return { got, recs: readIr(texts, {}) };
}

// J1 ------------------------------------------------------------------------------------------
{
  const t0 = performance.now();
  const jobs = await fetchRecords(new SplunkSource({ macros: MACROS, client: clientFor("admin"), sliceRows: 20000 }), W);
  const t1 = performance.now();
  const exp = await fetchRecords(new SplunkSource({ macros: MACROS, client: clientFor("admin"), irJobs: false, edgePad: false }), W);
  const t2 = performance.now();
  const a = multiset(jobs.recs), b = multiset(exp.recs);
  const d = diff(a, b);
  const left = await admin(`/servicesNS/admin/-/search/jobs?count=200&search=${encodeURIComponent("webprint_ir_")}`);
  const ours = (left.json?.entry || []).filter((e) => /^webprint_ir_/.test(String(e.content?.sid || ""))).length;
  check("J1 job path = export path (kept records, web and extras)", d.missing === 0 && d.extra === 0 && ours === 0,
    { records: jobs.recs.length, exportRecords: exp.recs.length, ...d, slices: jobs.got.plan.slices.length, exportSlices: exp.got.plan.slices.length,
      quota: jobs.got.plan.quota, rowsFetchedJobs: jobs.got.rows, rowsFetchedExport: exp.got.rows, jobsS: +((t1 - t0) / 1000).toFixed(1), exportS: +((t2 - t1) / 1000).toFixed(1), jobsLeft: ours });
}

// J2 ------------------------------------------------------------------------------------------
{
  const c = clientFor("admin");
  const N = 700000;
  const sid = `webprint_ir_e2e0big_${Date.now() % 1e6}_0`;
  // makeresults itself is capped at maxresultrows (50 000, with a WARN the client reads as a
  // truncation): 50 000 x 14 rows through mvexpand instead
  const st = c.jobStream(`| makeresults count=50000 | eval x=mvrange(0,14) | mvexpand x | streamstats count as n | eval pad="0123456789abcdef" | table n pad`, { sid, maxCount: 1000000, pageRows: 50000 });
  let rows = -1, bytes = 0, firstSid = null;
  const rd = st.getReader();
  let carry = "";
  const dec = new TextDecoder();
  for (;;) {
    const { value, done } = await rd.read();
    if (done) break;
    firstSid ??= st.info.sid;
    bytes += value.length;
    const t = carry + dec.decode(value, { stream: true });
    const parts = t.split("\n");
    carry = parts.pop();
    rows += parts.length;
  }
  if (carry) rows++;
  check("J2 a 700k-row job with max_count: no cap, id accepted, every row once", rows === N && st.info.total === N && firstSid === sid,
    { rows, resultCount: st.info.total, sidAccepted: firstSid === sid, pages: st.info.pages, mb: Math.round(bytes / 2 ** 20) });
}

// J3 ------------------------------------------------------------------------------------------
{
  const c = clientFor("admin");
  const sid = `webprint_ir_e2e0fin_${Date.now() % 1e6}_0`;
  // a slow, time-ordered search over the week: finalized after about a second
  const search = `search index=azure | eval s=sin(_time) | eval s=sin(s) | table _time`;
  await c.createJob(search, { earliest: W[0], latest: W[1], sid, ttl: 120, autoCancel: 60 });
  await new Promise((r) => setTimeout(r, 1200));
  await c.control(sid, "finalize").catch(() => {});
  let st;
  for (;;) { st = await c.jobStatus(sid); if (st.isDone === true || st.isDone === "1" || st.dispatchState === "DONE") break; await new Promise((r) => setTimeout(r, 300)); }
  const times = [];
  for (let off = 0; off < Number(st.resultCount || 0); off += 50000) {
    const j = await c.request(c.ns(`search/v2/jobs/${sid}/results`), { params: { output_mode: "json", offset: String(off), count: "50000" } });
    for (const r of j?.results || []) times.push(Date.parse(String(r._time).replace(" ", "T")) / 1000 || Number(r._time));
  }
  const cursor = Date.parse(st.cursorTime) / 1000;
  const minT = Math.min(...times), maxT = Math.max(...times);
  // all events in [floor(cursor), W1)?
  const cnt = await admin(`/services/search/jobs/export`, { search: `search index=azure | stats count`, earliest_time: String(Math.floor(cursor)), latest_time: String(W[1]), output_mode: "json" }, "POST");
  let suffix = null;
  try { suffix = Number(JSON.parse(cnt.text.trim().split("\n").pop()).result.count); } catch { /* */ }
  await c.deleteJob(sid);
  check("J3 forced finalize (recorded; D5 = split and re-run)", true,
    { finalized: st.isFinalized === true || st.isFinalized === "1", resultCount: Number(st.resultCount || 0), cursorTime: st.cursorTime ?? null,
      minKept: Number.isFinite(minT) ? minT : null, maxKept: Number.isFinite(maxT) ? maxT : null, eventsFromFloorCursor: suffix,
      wholeSecondsSuffix: suffix !== null ? suffix === times.length && minT >= Math.floor(cursor) : null });
}

// J4 ------------------------------------------------------------------------------------------
{
  const c = clientFor("admin");
  const sid = `webprint_ir_e2e0del_${Date.now() % 1e6}_0`;
  await c.createJob("| makeresults count=200000 | eval pad=\"0123456789abcdef0123456789abcdef\"", { sid, ttl: 120, autoCancel: 60 });
  await c.waitForJob(sid);
  const q1 = await readQuota(c);
  // a listing entry's name is the search text; its sid is in content.sid
  const listed = async () => ((await admin(`/servicesNS/admin/-/search/jobs?count=0`)).json?.entry || []).find((e) => e.content?.sid === sid);
  const before = Number((await listed())?.content?.diskUsage || 0);
  await c.deleteJob(sid);
  await new Promise((r) => setTimeout(r, 1500));
  const after = await listed();
  const q2 = await readQuota(c);
  check("J4 DELETE frees the job's disk", before > 0 && !after, { diskUsageBefore: before, listedAfter: !!after, usedMBBefore: q1.usedMB, usedMBAfter: q2.usedMB });
}

// J5 ------------------------------------------------------------------------------------------
{
  const qa = await readQuota(clientFor("admin"));
  check("J5a admin reads its roles", qa.source === "roles" && qa.diskMB === 10000 && qa.jobs === 50, { source: qa.source, diskMB: qa.diskMB, jobs: qa.jobs, cumJobs: qa.cumJobs, srchMaxTime: qa.srchMaxTime });
  const qp = await readQuota(clientFor("wp_plain"));
  // a user may read its own roles (no list_roles needed): wp_plain gets its role's 100 MB / 3
  check("J5b wp_plain: its own role's quota (100 MB, 3 searches)", qp.diskMB === 100 && qp.jobs === 3, { source: qp.source, diskMB: qp.diskMB, jobs: qp.jobs });
  // another role than one's own: 403 (the fallback path, admin or user defaults by role name)
  const other = await clientFor("wp_plain").request(clientFor("wp_plain").ns("authorization/roles/admin"), { params: { output_mode: "json" } }).then(() => 200, (e) => e.status);
  check("J5b2 wp_plain reading another role", true, { status: other });
  // wp_q1: 1 search, 20 MB (created here, local container only)
  // no imported role: Splunk gives a user the largest value over a role and the roles it imports
  // (importing "user" would make it 100 MB / 3 searches)
  const role = await admin("/services/authorization/roles/wp_q1");
  const spec = { srchJobsQuota: "1", srchDiskQuota: "20", srchIndexesAllowed: "azure", srchIndexesDefault: "azure", imported_roles: "",
    capabilities: ["search", "rest_properties_get", "get_metadata", "get_typeahead"] };
  const formOf = (o) => Object.entries(o).flatMap(([k, v]) => (Array.isArray(v) ? v.map((x) => [k, x]) : [[k, v]]));
  if (role.status !== 200) await admin("/services/authorization/roles", formOf({ name: "wp_q1", ...spec }));
  else await admin("/services/authorization/roles/wp_q1", formOf(spec));
  const u = await admin("/services/authentication/users/wp_q1");
  if (u.status !== 200) await admin("/services/authentication/users", { name: "wp_q1", password: PASS, roles: "wp_q1", "force-change-pass": "0" });
  // the app's objects (macros) must be readable by the role: they are shared app-wide (read *)
  const cq = clientFor("wp_q1");
  const q = await readQuota(cq);
  const src = new SplunkSource({ macros: MACROS, client: cq });
  const warns = [];
  let err = null, got = null, recs = null;
  try {
    const texts = [];
    got = await collect(src, { earliest: W[0], latest: W[0] + 2 * 86400, budgetRows: 1e12 }, { purpose: "baseline", onText: async (t) => { texts.push(t); }, progress: (e) => e.warn && warns.push(e.warn.code) });
    recs = readIr(texts, {});
  } catch (e) { err = String(e.message || e).slice(0, 200); }
  const ref = await fetchRecords(new SplunkSource({ macros: MACROS, client: clientFor("admin"), irJobs: false, edgePad: false }), [W[0], W[0] + 2 * 86400]);
  const d = recs ? diff(multiset(recs), multiset(ref.recs)) : { missing: -1, extra: -1 };
  const left = ((await admin(`/servicesNS/wp_q1/-/search/jobs?count=200`)).json?.entry || []).filter((e) => /^webprint_ir_/.test(String(e.content?.sid || "")) && e.acl?.owner === "wp_q1").length;
  check("J5c wp_q1 (1 search, 20 MB): completes with C = 1, the same records, no job left", !err && got?.plan?.concurrency === 1 && d.missing === 0 && d.extra === 0 && left === 0,
    { error: err, quota: { source: q.source, diskMB: q.diskMB, jobs: q.jobs }, concurrency: got?.plan?.concurrency ?? null, sliceRows: got?.plan?.quota?.sliceRows ?? null,
      slices: got?.plan?.slices?.length ?? null, records: recs?.length ?? null, ...d, warns: [...new Set(warns)], jobsLeft: left });
}

// J5d: a stale quota read (3 searches) for wp_q1 (1 search): C = 2, so Splunk refuses or queues
// the second search; the build still completes with the same records and leaves no job
{
  const cq = clientFor("wp_q1");
  const src = new SplunkSource({ macros: MACROS, client: cq, quota: { source: "roles", diskMB: 20, jobs: 3, running: 0, usedMB: 0, cumJobs: null, srchMaxTime: null, readAt: Date.now() } });
  const waits = new Set(), warns = [];
  let err = null, recs = null, got = null;
  try {
    const texts = [];
    got = await collect(src, { earliest: W[0], latest: W[0] + 2 * 86400, budgetRows: 1e12 }, { purpose: "baseline", onText: async (t) => { texts.push(t); },
      progress: (e) => { if (e.sub?.fetch?.waits) waits.add(e.sub.fetch.waits.code); if (e.warn) warns.push(e.warn.code); } });
    recs = readIr(texts, {});
  } catch (e) { err = String(e.message || e).slice(0, 200); }
  const ref = await fetchRecords(new SplunkSource({ macros: MACROS, client: clientFor("admin"), irJobs: false, edgePad: false }), [W[0], W[0] + 2 * 86400]);
  const d = recs ? diff(multiset(recs), multiset(ref.recs)) : { missing: -1, extra: -1 };
  const left = ((await admin(`/servicesNS/wp_q1/-/search/jobs?count=200`)).json?.entry || []).filter((e) => /^webprint_ir_/.test(String(e.content?.sid || "")) && e.acl?.owner === "wp_q1").length;
  check("J5d wp_q1 with C = 2 (over its 1 search): refused or queued, retried, the same records, no job left", !err && d.missing === 0 && d.extra === 0 && left === 0,
    { error: err, concurrency: got?.plan?.concurrency ?? null, waits: [...waits], retries: cq.retryCount, warns: [...new Set(warns)], ...d, jobsLeft: left });
}

if (OUT) writeFileSync(OUT, JSON.stringify(out, null, 1) + "\n");
if (RESULTS) {
  const { appendFileSync } = await import("node:fs");
  const lines = ["", "## Step 5e: the 0.1.8 job path and role quotas (`jobs_e2e.mjs`, Node)", "",
    "| step | result | facts |", "|---|---|---|",
    ...Object.entries(out.steps).map(([k, v]) => { const { pass, ...f } = v; return `| ${k} | ${pass ? "pass" : "**FAIL**"} | \`${JSON.stringify(f).replace(/\|/g, "/")}\` |`; }), ""];
  appendFileSync(RESULTS, lines.join("\n") + "\n");
}
console.log(`[jobs_e2e] ${out.ok ? "PASS" : "FAIL"}`);
process.exit(out.ok ? 0 : 1);
