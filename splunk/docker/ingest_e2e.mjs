// The browser ingest layer (splunk/ui/src/ingest) against the docker Splunk: SplunkSource plans
// the live day from the census and skew searches, streams every slice (export, then again
// through search jobs), and the records read back must equal the Python projection of the same
// synth files (multiset of records, keys sorted). Run by run_e2e.sh after test_e2e.py:
//
//   node splunk/docker/ingest_e2e.mjs --work <dir> [--inline-macros] [--app webprint]
//
// splunkd is reached directly (https://localhost:8089, basic auth, self-signed certificate);
// the page reaches it through Splunk Web's proxy instead, which only changes the base path.
import { readFileSync, writeFileSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { gunzipSync } from "node:zlib";
import { SplunkClient } from "../ui/src/ingest/rest.js";
import { SplunkSource } from "../ui/src/ingest/splunk.js";
import { runPlan } from "../ui/src/ingest/source.js";
import { readIr } from "../ui/src/engine/ir.js";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..", "..");
const args = process.argv.slice(2);
const opt = (k, d = null) => { const i = args.indexOf(k); return i >= 0 ? args[i + 1] : d; };
const WORK = opt("--work");
const API = opt("--api", "https://localhost:8089");
const PASS = process.env.SPLUNK_PASSWORD || "Webprint-test-1";
const APP = opt("--app", args.includes("--inline-macros") ? "search" : "webprint");
if (!WORK) { console.error("--work is required"); process.exit(2); }
process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0";     // the container's self-signed certificate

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

const BASE = "/en-US/splunkd/__raw";
const auth = "Basic " + Buffer.from(`admin:${PASS}`).toString("base64");
const fetchImpl = (url, init = {}) => fetch(API + url.slice(BASE.length),
  { ...init, headers: { ...(init.headers || {}), Authorization: auth } });

function key(rec) {
  const sort = (v) => Array.isArray(v) ? v.map(sort)
    : v && typeof v === "object" ? Object.fromEntries(Object.keys(v).sort().map((k) => [k, sort(v[k])])) : v;
  return JSON.stringify(sort(rec));
}

function multiset(recs) {
  const m = new Map();
  for (const r of recs) { const k = key(r); m.set(k, (m.get(k) || 0) + 1); }
  return m;
}

function diff(a, b) {
  let missing = 0, extra = 0;
  for (const [k, n] of b) missing += Math.max(0, n - (a.get(k) || 0));
  for (const [k, n] of a) extra += Math.max(0, n - (b.get(k) || 0));
  return { missing, extra };
}

const LIVE = [Date.UTC(2026, 11, 14) / 1000, Date.UTC(2026, 11, 15) / 1000];
const projText = gunzipSync(readFileSync(join(WORK, "proj", "live.wpir.csv.gz"))).toString("utf8");
const want = multiset(readIr(projText, { windows: [LIVE] }));
const wantN = [...want.values()].reduce((a, n) => a + n, 0);
const out = { window: LIVE, expected: wantN, modes: {} };
let ok = true;

// export and job: the 0.1.7 paths (padded slices); jobs: the 0.1.8 job path (IR slices as
// quota-sized normal jobs paged as bytes, the pad at block edges)
for (const mode of ["export", "job", "jobs"]) {
  const client = new SplunkClient({ splunkdPath: BASE, app: APP, user: "admin", fetchImpl, pageSize: 50_000 });
  const src = new SplunkSource({ client, macros: args.includes("--inline-macros") ? macros() : null, sliceRows: 20_000,
                                 ...(mode === "jobs" ? {} : { mode, irJobs: false, edgePad: false }) });
  const t0 = performance.now();
  const plan = await src.plan({ purpose: "live", earliest: LIVE[0], latest: LIVE[1], extras: true });
  const tPlan = performance.now();
  const texts = [];
  let bytes = 0;
  const res = await runPlan(src, plan, { concurrency: 2, onChunk: (c) => { texts.push(new TextDecoder().decode(c.bytes)); bytes += c.bytes.length; } });
  const tRun = performance.now();
  const stats = {};
  const recs = readIr(texts, { stats });
  const got = multiset(recs);
  const d = diff(got, want);
  const equal = d.missing === 0 && d.extra === 0;
  ok &&= equal && res.every((r) => r.complete);
  out.modes[mode] = {
    plan_s: +((tPlan - t0) / 1000).toFixed(2), fetch_s: +((tRun - tPlan) / 1000).toFixed(2),
    pad: plan.pad, skew: plan.skew, census_hours: plan.census.length, slices: plan.slices.length,
    complete: res.filter((r) => r.complete).length, rows_streamed: res.reduce((a, r) => a + r.rows, 0),
    bytes, records: recs.length, outside_window: stats.ir_outside_window || 0, equal, ...d,
    rows_per_s: Math.round(res.reduce((a, r) => a + r.rows, 0) / ((tRun - tPlan) / 1000)),
    final_mode: src.mode,
  };
  console.log(`[ingest_e2e] ${mode}: ${JSON.stringify(out.modes[mode])}`);
}
out.ok = ok;
writeFileSync(join(WORK, "ingest_e2e.json"), JSON.stringify(out, null, 1) + "\n");
if (process.env.RESULTS) {
  const { appendFileSync } = await import("node:fs");
  const row = (k, m) => `| ${k === "export" ? "export (\`search/v2/jobs/export\`)" : k === "job" ? "search jobs (CSV pages of 50 000)" : "0.1.8 job path (quota-sized jobs, edge pad)"} | ${m.slices} (${m.complete}) | ${m.rows_streamed} | ${m.outside_window} | ${m.records} | ${out.expected} | ${m.equal ? "yes" : "**no**"} | ${m.rows_per_s} | ${m.fetch_s} |`;
  appendFileSync(process.env.RESULTS, ["", "## Step 5b: the browser ingest layer (`ingest_e2e.mjs`, Node)", "",
    `\`SplunkSource\` (splunk/ui/src/ingest) planned the live day from the census and skew searches (pad ${out.modes.export?.pad} s, \`sliceRows\` 20 000 to force several slices),`,
    "streamed every slice through the row splitter, and `readIr` read the chunks back. The records must equal `ir.project_record` on the same synth files (multiset, keys sorted).", "",
    "| path | slices (complete) | rows streamed | outside window | records | expected | equal | rows/s | fetch s |", "|---|---|---|---|---|---|---|---|---|",
    ...Object.entries(out.modes).map(([k, m]) => row(k, m)), ""].join("\n") + "\n");
}
console.log(`[ingest_e2e] ${ok ? "PASS" : "FAIL"}`);
process.exit(ok ? 0 : 1);
