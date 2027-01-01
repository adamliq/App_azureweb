// 0.1.8 stage B (J6): the sampled baseline against the docker Splunk (design 4.5, D3, R9). Split
// from jobs_e2e.mjs (same helpers). Local test container only (the test password is Webprint-test-1). Run by run_e2e.sh after
// the data is indexed, or alone:
//
//   node splunk/docker/budget_e2e.mjs [--api https://localhost:8089] [--out results.json]
//
//   J6a a sampled plan (a user budget of a quarter of the week, the window clause on): the kept
//       records equal the same plan's without the clause (the clause is a superset), and fewer
//       rows are sent
//   J6b a user whose time zone is Asia/Kolkata plans the same census, 900 s census, blocks and
//       key as admin (UTC epochs throughout, R9)
import { writeFileSync, readFileSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { SplunkClient } from "../ui/src/ingest/rest.js";
import { SplunkSource } from "../ui/src/ingest/splunk.js";
import { collect } from "../ui/src/ingest/collect.js";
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
const check = (name, cond, facts) => { out.steps[name] = { pass: !!cond, ...facts }; out.ok &&= !!cond; console.log(`[budget_e2e] ${cond ? "PASS" : "FAIL"} ${name} ${JSON.stringify(facts)}`); };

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

// J6a -----------------------------------------------------------------------------------------
{
  const src = new SplunkSource({ macros: MACROS, client: clientFor("admin"), windowPushdown: "sampled" });
  const probe = await src.plan({ purpose: "baseline", earliest: W[0], latest: W[1], extras: true });
  const total = probe.totalRows ?? probe.estRows;
  const budgetRows = Math.round(total / 4);      // the synth week is small: below the UI's 100 000 step
  const plan = await src.plan({ purpose: "baseline", earliest: W[0], latest: W[1], extras: true, budgetRows, budgetSource: "user", minPct: 1 });
  const off = { ...plan, slices: plan.slices.map((s) => { const { pushdown, ...r } = s; void pushdown; return r; }) };
  const run = async (p) => {
    const texts = [];
    const got = await collect(new SplunkSource({ macros: MACROS, client: clientFor("admin") }), p, { purpose: "baseline", onText: async (t) => { texts.push(t); } });
    return { got, recs: readIr(texts, {}) };
  };
  let err = null, a = null, b = null;
  try { a = await run(plan); b = await run(off); } catch (e) { err = String(e.message || e).slice(0, 300); }
  const d = a && b ? diff(multiset(a.recs), multiset(b.recs)) : { missing: -1, extra: -1 };
  check("J6a the window clause keeps the same records and sends fewer rows", !err && plan.sampled && plan.pushdown && d.missing === 0 && d.extra === 0 && a.got.rows < b.got.rows,
    { error: err, totalRows: total, budgetRows, sampled: plan.sampled, tileS: plan.sampling?.tile_s ?? null, fractionBp: plan.sampling?.fraction_bp ?? null,
      strata: plan.sampling?.strata ?? null, blocks: plan.blocks?.length ?? null, slices: plan.slices.length, records: a?.recs.length ?? null, ...d,
      rowsSentClause: a?.got.rows ?? null, rowsSentNoClause: b?.got.rows ?? null, mbClause: a ? +(a.got.bytes / 2 ** 20).toFixed(1) : null, mbNoClause: b ? +(b.got.bytes / 2 ** 20).toFixed(1) : null });
}

// J6b -----------------------------------------------------------------------------------------
{
  const u = await admin("/services/authentication/users/wp_plain");
  const tz0 = u.json?.entry?.[0]?.content?.tz ?? "";
  await admin("/services/authentication/users/wp_plain", { tz: "Asia/Kolkata" });
  let err = null, pa = null, pp = null;
  try {
    const req = { purpose: "baseline", earliest: W[0], latest: W[1], extras: true, budgetRows: 20000, budgetSource: "user", minPct: 1 };
    pa = await new SplunkSource({ macros: MACROS, client: clientFor("admin") }).plan(req);
    pp = await new SplunkSource({ macros: MACROS, client: clientFor("wp_plain") }).plan(req);
  } catch (e) { err = String(e.message || e).slice(0, 300); }
  await admin("/services/authentication/users/wp_plain", { tz: tz0 });
  const same = (x, y) => JSON.stringify(x) === JSON.stringify(y);
  const fine = (p) => p?.planInputs?.ctx?.fine ?? null;
  check("J6b Asia/Kolkata plans the same census, 900 s census and blocks as UTC (R9)", !err && same(pa.census, pp.census) && same(fine(pa), fine(pp)) && same(pa.blocks, pp.blocks) && pa.key === pp.key,
    { error: err, censusBins: pa?.census?.length ?? null, fineBins: fine(pa)?.length ?? null, blocks: pa?.blocks?.length ?? null, sameCensus: same(pa?.census, pp?.census),
      sameFine: same(fine(pa), fine(pp)), sameBlocks: same(pa?.blocks, pp?.blocks), sameKey: pa?.key === pp?.key, firstFine: fine(pa)?.[0] ?? null });
}

if (OUT) writeFileSync(OUT, JSON.stringify(out, null, 1) + "\n");
if (RESULTS) {
  const { appendFileSync } = await import("node:fs");
  const lines = ["", "## Step 5f: the 0.1.8 sampled baseline (`budget_e2e.mjs`, Node)", "",
    "| step | result | facts |", "|---|---|---|",
    ...Object.entries(out.steps).map(([k, v]) => { const { pass, ...f } = v; return `| ${k} | ${pass ? "pass" : "**FAIL**"} | \`${JSON.stringify(f).replace(/\|/g, "/")}\` |`; }), ""];
  appendFileSync(RESULTS, lines.join("\n") + "\n");
}
console.log(`[budget_e2e] ${out.ok ? "PASS" : "FAIL"}`);
process.exit(out.ok ? 0 : 1);
