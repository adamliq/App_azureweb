// 0.1.9 stage B: the sliced baseline build against the docker Splunk (design 16.3 step 5g).
// Local test container only (the test password is Webprint-test-1). Run by run_e2e.sh after the
// data is indexed, or alone:
//
//   node splunk/docker/sliced_e2e.mjs [--api https://localhost:8089] [--out results.json] [--inline-macros]
//
//   5g-1  the cell plan with the window clause (D1, D2): the kept records of the synth week equal
//         0.1.8's edge-pad set (cells: false) as a multiset, web and extras (the skew is within
//         the pad); every web cell slice carries the clause; no job is left
//   5g-5  the engine's sliced baseline build over the week equals the one-shot over the same
//         plan: the state digest (and no fallback, no restart)
// (5g-2..4, the macros, late data and time zones through the proxy, are stage C.)
import { writeFileSync, readFileSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { SplunkClient } from "../ui/src/ingest/rest.js";
import { SplunkSource } from "../ui/src/ingest/splunk.js";
import { collect } from "../ui/src/ingest/collect.js";
import { readIr } from "../ui/src/engine/ir.js";
import { EngineSession } from "../ui/src/engine/index.js";
import { stateDigests } from "../ui/src/engine/statedigest.js";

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
const fetchImpl = (url, init = {}) => fetch(API + url.slice(BASE.length), { ...init, headers: { ...(init.headers || {}), Authorization: auth } });
const client = () => new SplunkClient({ splunkdPath: BASE, app: INLINE ? "search" : "webprint", user: "admin", fetchImpl });
const src = (o = {}) => new SplunkSource({ macros: MACROS, client: client(), ...o });
const admin = async (path) => {
  const r = await fetch(`${API}${path}${path.includes("?") ? "&" : "?"}output_mode=json`, { headers: { Authorization: auth } });
  try { return await r.json(); } catch { return null; }
};

const out = { ok: true, steps: {} };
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
{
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

// 5g-5 ----------------------------------------------------------------------------------------
{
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
  check("5g-5 the sliced engine build = the one-shot over the same plan (state digest)",
    JSON.stringify(a.digest) === JSON.stringify(b.digest) && a.facts?.fallback === null && a.facts?.restarts === 0,
    { sessions: a.sum.rows, oneshotSessions: b.sum.rows, state: a.digest.state.slice(0, 16), oneshotState: b.digest.state.slice(0, 16),
      cells: a.plan?.cells?.length ?? 0, facts: a.facts, slicedS: a.s, oneshotS: b.s, warns: [...new Set([...a.warns, ...b.warns])] });
}

if (OUT) writeFileSync(OUT, JSON.stringify(out, null, 1) + "\n");
process.exit(out.ok ? 0 : 1);
