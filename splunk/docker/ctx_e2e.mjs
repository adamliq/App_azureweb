// The browser's ContextFetcher (splunk/ui/src/ingest/context.js) against the docker Splunk with
// the ES stub (design ctx 13.3, gates 14.3). Run by run_e2e.sh after `ctx_e2e.py seed`:
//
//   node splunk/docker/ctx_e2e.mjs --work <dir>
//
// Writes <dir>/ctx/ctx_input_node.json (the report-scope input, admin) and
// <dir>/ctx/node_runs.json (one entry per run below); `ctx_e2e.py check` compares them with the
// seed's ground truth and runs both engines on the input.
//
//   main           admin, the report's scope, ip_intel CIDR(ip) (variant C), every source on
//   exact          ip_intel without match_type (variant A2): the same exact listings
//   noterm         a scope whose canary holds the non-stash notables: plan noterm (C3)
//   v6             IPv6 in the scope (C4)
//   prefix_search  get_notable_index = "search index=notable": plan prefix_search, same rows
//   warn           a WARN message in the notable search (peer-down stub), then one naming
//                  incident_review (C17)
//   plain          wp_plain, no imported roles: not available, never 0 (P8)
//   time           wp_time, srchTimeWin 30 days: lookback_clamped (C14)
//
// splunkd is reached directly (https://localhost:8089, basic auth, self-signed certificate) as
// ingest_e2e.mjs does; definitions the runs change are restored in `finally`.
import { readFileSync, writeFileSync, mkdirSync, readdirSync } from "node:fs";
import { gunzipSync } from "node:zlib";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { SplunkClient } from "../ui/src/ingest/rest.js";
import { ContextFetcher, makeInput } from "../ui/src/ingest/context.js";
import * as CTX from "../ui/src/engine/context.js";
import { runIr } from "../ui/src/engine/run.js";
import "../ui/src/engine/patternrun.js";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..", "..");
const args = process.argv.slice(2);
const opt = (k, d = null) => { const i = args.indexOf(k); return i >= 0 ? args[i + 1] : d; };
const WORK = opt("--work");
const API = opt("--api", "https://localhost:8089");
const PASS = process.env.SPLUNK_PASSWORD || "Webprint-test-1";
const STUB = "webprint_es_stub";
if (!WORK) { console.error("--work is required"); process.exit(2); }
process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0";     // the container's self-signed certificate

const W = [Date.UTC(2026, 11, 14) / 1000, Date.UTC(2026, 11, 15) / 1000];
const FW = [W[0] - 3600, W[1] + 3600];
const BASE = "/en-US/splunkd/__raw";
const TARGET = "203.0.113.150", V6 = "2001:db8::150";

const conf = (file, stanza, key) => {
  let cur = null;
  for (const line of readFileSync(join(ROOT, "splunk/docker", STUB, "default", file), "utf8").split("\n")) {
    const m = /^\[(.+)\]$/.exec(line);
    if (m) cur = m[1];
    else if (cur === stanza && line.startsWith(`${key} = `)) return line.slice(key.length + 3);
  }
  throw new Error(`${file} [${stanza}] ${key}`);
};
const NOTABLE = conf("macros.conf", "notable", "definition");
const GNI = conf("macros.conf", "get_notable_index", "definition");

const authOf = (user) => "Basic " + Buffer.from(`${user}:${PASS}`).toString("base64");
const clientFor = (user) => new SplunkClient({ splunkdPath: BASE, app: "webprint", user,
  fetchImpl: (url, init = {}) => fetch(API + url.slice(BASE.length), { ...init, headers: { ...(init.headers || {}), Authorization: authOf(user) } }) });
const fetcherFor = (user) => new ContextFetcher({ client: clientFor(user), user, pollMs: 200 });

async function post(path, form) {
  const r = await fetch(API + path, { method: "POST", headers: { Authorization: authOf("admin"), "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ ...form, output_mode: "json" }) });
  if (!r.ok) throw new Error(`${path}: HTTP ${r.status} ${(await r.text()).slice(0, 200)}`);
}
const settle = () => new Promise((r) => setTimeout(r, 3000));    // let the search head reload the conf
const setMacro = async (name, definition) => { await post(`/servicesNS/nobody/${STUB}/configs/conf-macros/${name}`, { definition }); await settle(); };
const setMatchType = async (mt) => { await post(`/servicesNS/nobody/${STUB}/configs/conf-transforms/ip_intel`, { match_type: mt }); await settle(); };

const settingsOf = (over = {}) => {
  const { settings, errors } = CTX.settingsFromDict({ enabled: true, threat_activity: true, ...over });
  if (Object.keys(errors).length) throw new Error(`settings: ${JSON.stringify(errors)}`);
  return settings;
};

async function fetchAll(f, scopeIps, settings, { ti = true } = {}) {
  const probe = await f.probe({ force: true, settings });
  const tiIn = ti ? await f.ti({ settings, window: FW, target: null, probe }) : { status: "off", reason: "disabled", mode: "off" };
  const post = await f.postpass({ scopeIps, settings, window: W, probe, tiInput: tiIn });
  return { probe, input: makeInput({ settings, es: probe.es, window: W, fetchWindow: FW, fetchedAt: Math.floor(Date.now() / 1000), scopeIps, ti: tiIn, post }) };
}

const log = (k, v) => console.log(`[ctx_e2e.mjs] ${k}: ${JSON.stringify(v).slice(0, 400)}`);
const exactIps = (inp) => [...new Set((inp.ti?.exact || []).map((r) => r.wp_ip))].sort();

mkdirSync(join(WORK, "ctx"), { recursive: true });
const truth = JSON.parse(readFileSync(join(WORK, "ctx", "seed_truth.json"), "utf8"));
const cfg = JSON.parse(readFileSync(join(WORK, "synth", "config.json"), "utf8"));
const runs = {};
const S0 = settingsOf();

// main ----------------------------------------------------------------------------------
// As the page does it: the TI range pull and pre-pass first, the detect run scored with the
// guarded feed (JS engine, the run's IR), its report's scope, then the post-pass.
let t0 = Date.now();
const irFiles = (sub) => readdirSync(join(WORK, "ir", sub)).filter((n) => /\.wpir\.csv(\.gz)?$/.test(n)).sort().map((n) => {
  const b = readFileSync(join(WORK, "ir", sub, n));
  return (b[0] === 0x1f && b[1] === 0x8b ? gunzipSync(b) : b).toString("utf8");
});
const fm = fetcherFor("admin");
const probe0 = await fm.probe({ force: true, settings: S0 });
const ti0 = await fm.ti({ settings: S0, window: FW, target: null, probe: probe0 });
const tiOnly = makeInput({ settings: S0, es: probe0.es, window: W, fetchWindow: FW, fetchedAt: Math.floor(Date.now() / 1000), scopeIps: [], ti: ti0 });
const fed = await runIr({ cfg, baseline: irFiles("baseline"), live: irFiles("live"), contextInput: tiOnly, contextAttach: false });
const scope = CTX.scope(fed.report, cfg, S0).ips;
const post0 = await fm.postpass({ scopeIps: scope, settings: S0, window: W, probe: probe0, tiInput: ti0 });
const main = { probe: probe0, input: makeInput({ settings: S0, es: probe0.es, window: W, fetchWindow: FW, fetchedAt: Math.floor(Date.now() / 1000), scopeIps: scope, ti: ti0, post: post0 }) };
writeFileSync(join(WORK, "ctx", "ctx_input_node.json"), JSON.stringify(main.input, null, 1) + "\n");
runs.main = { seconds: +((Date.now() - t0) / 1000).toFixed(1), scope: scope.length, variant: main.probe.variant, plan: main.probe.macro?.plan,
  fed: CTX.threatList(tiOnly, cfg.threat_ips || []).stats };
log("main", runs.main);

// exact definition (A2) -------------------------------------------------------------------
try {
  await setMatchType("");
  const f = fetcherFor("admin");
  const job0 = f.job.bind(f);
  f.job = async (q, o) => { try { return await job0(q, o); } catch (e) { console.log(`[ctx_e2e.mjs] exact: job failed: ${e.reason || ""} ${String(e.message).slice(0, 300)} ${JSON.stringify(e.cls || null)}`); throw e; } };
  const probe = await f.probe({ force: true, settings: S0 });
  let ti = await f.ti({ settings: S0, window: FW, probe });
  // a lookup definition changed a moment ago can fail one search while the search head reloads
  // it (seen once in three runs): one retry, logged
  if (ti.status === "error") { console.log(`[ctx_e2e.mjs] exact: retry after ${ti.reason}`); await settle(); ti = await f.ti({ settings: S0, window: FW, probe }); }
  runs.exact = { variant: probe.variant, status: ti.status, reason: ti.reason || null, exact: exactIps({ ti }) };
} finally { await setMatchType("CIDR(ip)"); }
log("exact", { variant: runs.exact.variant, n: runs.exact.exact.length });

// noterm: the non-stash addresses inside the canary ------------------------------------------
{
  const sc = [...truth.ns_ips, ...scope.filter((a) => !a.includes(":") && !truth.ns_ips.includes(a)).slice(0, 5)];
  const { input } = await fetchAll(fetcherFor("admin"), sc, settingsOf({ risk: false, threat_activity: false }), { ti: false });
  runs.noterm = { plan: input.notables.plan, term_check: input.notables.term_check, partial: input.notables.partial || [], status: input.notables.status, rows: input.notables.rows };
  log("noterm", { plan: runs.noterm.plan, term_check: runs.noterm.term_check, partial: runs.noterm.partial });
}

// IPv6 ------------------------------------------------------------------------------------
{
  const { input } = await fetchAll(fetcherFor("admin"), [TARGET, V6], S0, { ti: false });
  runs.v6 = { notables: input.notables.rows, risk: input.risk.rows, status: [input.notables.status, input.risk.status],
    v6_ti_single: (main.input.ti.ranges || []).some((r) => r.ip === "2001:DB8:0:0::150") };
  log("v6", { status: runs.v6.status, rows: runs.v6.notables.filter((r) => r.wp_ip === V6).length });
}

// prefix_search -----------------------------------------------------------------------------
{
  const sc = scope.filter((a) => !a.includes(":")).slice(0, 250);
  const st = settingsOf({ risk: false, threat_activity: false });
  const a = await fetchAll(fetcherFor("admin"), sc, st, { ti: false });
  let b;
  try {
    await setMacro("get_notable_index", "search index=notable");
    b = await fetchAll(fetcherFor("admin"), sc, st, { ti: false });
  } finally { await setMacro("get_notable_index", GNI); }
  const key = (rows) => rows.map((r) => JSON.stringify(r, Object.keys(r).sort())).sort().join("\n");
  runs.prefix_search = { plan: b.input.notables.plan, before: a.input.notables.plan, equal: key(a.input.notables.rows) === key(b.input.notables.rows), rows: b.input.notables.rows.length };
  log("prefix_search", runs.prefix_search);
}

// warnings (C17) ---------------------------------------------------------------------------
{
  const st = settingsOf({ risk: false, threat_activity: false });
  let w, ir;
  try {
    await setMacro("notable", `${NOTABLE} | append [| rest splunk_server=local /services/wp_e2e_peer_down_stub]`);
    w = (await fetchAll(fetcherFor("admin"), [TARGET], st, { ti: false })).input.notables;
    await setMacro("notable", `${NOTABLE} | append [| rest splunk_server=local /services/incident_review_wp_e2e_stub]`);
    ir = (await fetchAll(fetcherFor("admin"), [TARGET], st, { ti: false })).input.notables;
  } finally { await setMacro("notable", NOTABLE); }
  runs.warn = { status: w.status, partial: w.partial || [], status_unknown: !!w.status_unknown, status_unknown_ir: !!ir.status_unknown, ir_status: ir.status };
  log("warn", runs.warn);
}

// wp_plain (P8) ------------------------------------------------------------------------------
{
  const { input } = await fetchAll(fetcherFor("wp_plain"), [TARGET], S0);
  const pair = (s) => [s?.status ?? null, s?.reason ?? null];
  runs.plain = { ti: pair(input.ti), notables: pair(input.notables), risk: pair(input.risk), threat_activity: pair(input.threat_activity) };
  log("plain", runs.plain);
}

// wp_time (C14) ------------------------------------------------------------------------------
{
  const { input } = await fetchAll(fetcherFor("wp_time"), [TARGET], settingsOf({ threat_activity: false }), { ti: false });
  runs.time = { status: input.notables.status, partial: input.notables.partial || [], effective_earliest: input.notables.effective_earliest ?? null,
    risk: [input.risk.status, input.risk.partial || []] };
  log("time", runs.time);
}

writeFileSync(join(WORK, "ctx", "node_runs.json"), JSON.stringify({ runs }, null, 1) + "\n");
console.log("[ctx_e2e.mjs] done");
