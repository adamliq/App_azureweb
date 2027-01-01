// kql.py: KQL hunting queries from a webprint report (design 0.1.7 section 8, review R10, R12,
// R13). export(report, opts) is a pure function: the same report and options give the same
// bytes as the Python engine (generated/kql_vectors.json). The query text is made of the
// constants of generated/tables.json "kql"; the only report values that reach it are
// re-validated here with full-string ASCII matching and written through kqlStr. Worker IDs and
// name tokens follow Renzon Cruz (24 and 25 Dec 2026) and Wiz ("Intent IDs", 25 Nov 2026); the
// patterns and queries are webprint's own.

import GEN_TABLES from "./generated/tables.json" with { type: "json" };
import { kqlLine } from "./sampling.js";
import { parseOne } from "./target.js";
import { keyOf, cmpKey } from "./allowlist.js";
import { evaluate as hifiEvaluate } from "./hifi.js";
import { cmpStr } from "./pystr.js";

const K = GEN_TABLES.kql;
export const KQL_VERSION = K.version;
export const WHATS = K.whats, GROUPS = K.groups, GROUP_ALIASES = K.group_aliases, LOOKBACKS = K.lookbacks;
export const MAX_IPS = K.max_ips, LIST_CHUNK = K.list_chunk, DETECTIONS_MAX = K.detections_max;
export const T_MIN = K.t_min, T_MAX = K.t_max;
export const TABLES = K.tables, REGEX = K.regex, CLASS_RE = K.classes, EXCLUDED_IDS = K.excluded_ids;
export const BARE = K.bare, HEADER = K.header, NOTES = K.notes, WHAT_TITLE = K.what_title, EMPTY = K.empty;
const DAY = 86400;
const TIERS = ["high", "medium"];
const CLASS = new Map(CLASS_RE);
const REPORT_CFG_KEYS = ["hifi_min_families", "hifi_web_min_signals", "react_min_n", "react_ok_min",
  "react_rephrase_min"];

// --- validators (review R10: full-string, ASCII only; Python's sources, anchored) --------------
const V = K.validators;
const full = (src) => new RegExp(`^(?:${src})$`);
const RE_IP = full(V.ip), RE_CIDR = full(V.cidr), RE_WORKER_ID = full(V.worker), RE_TOKEN = full(V.token);
const RE_CATALOGUE = full(V.catalogue), RE_RUN = full(V.run), RE_ISO = full(V.iso);
const ZERO = { 4: 0, 6: 0 };
const isFull = (rx, s) => typeof s === "string" && rx.test(s);
const err = (m) => { const e = new Error(m); e.name = "ValueError"; return e; };

/** kql.kql_ip: the canonical text of one address; throws otherwise */
export function kqlIp(x) {
  if (typeof x !== "string" || x.includes("/")) throw err("not a single address");
  const r = parseOne(x, ZERO);
  if (r.code || r.p !== (r.v === 4 ? 32 : 128)) throw err("not a single address");
  const s = r.text.split("/")[0];
  if (!isFull(RE_IP, s)) throw err("not a single address");
  return s;
}

/** kql.kql_cidr: the canonical text of one CIDR without host bits; throws otherwise */
export function kqlCidr(x) {
  if (typeof x !== "string" || x.split("/").length !== 2) throw err("not a CIDR");
  const r = parseOne(x, ZERO);
  if (r.code) throw err("not a CIDR");
  const host = parseOne(x.split("/")[0], ZERO);
  if (host.code || host.n !== r.n) throw err("not a CIDR");
  if (!isFull(RE_CIDR, r.text)) throw err("not a CIDR");
  return r.text;
}

export function kqlWorker(x) {
  if (!isFull(RE_WORKER_ID, x) || EXCLUDED_IDS.includes(x)) throw err("not a worker id");
  return x;
}

export function kqlToken(x) {
  if (!isFull(RE_TOKEN, x)) throw err("not a name token");
  return x;
}

export function kqlCatalogue(x) {
  if (!isFull(RE_CATALOGUE, x)) throw err("not a catalogue id");
  return x;
}

function civilFromDays(z) {
  z += 719468;
  const era = Math.floor(z / 146097);
  const doe = z - era * 146097;
  const yoe = Math.floor((doe - Math.floor(doe / 1460) + Math.floor(doe / 36524) - Math.floor(doe / 146096)) / 365);
  const y = yoe + era * 400;
  const doy = doe - (365 * yoe + Math.floor(yoe / 4) - Math.floor(yoe / 100));
  const mp = Math.floor((5 * doy + 2) / 153);
  const d = doy - Math.floor((153 * mp + 2) / 5) + 1;
  const m = mp < 10 ? mp + 3 : mp - 9;
  return [m <= 2 ? y + 1 : y, m, d];
}

function daysFromCivil(y, m, d) {
  y -= m <= 2 ? 1 : 0;
  const era = Math.floor(y / 400);
  const yoe = y - era * 400;
  const doy = Math.floor((153 * (m + (m > 2 ? -3 : 9)) + 2) / 5) + d - 1;
  const doe = yoe * 365 + Math.floor(yoe / 4) - Math.floor(yoe / 100) + doy;
  return era * 146097 + doe - 719468;
}

const p2 = (n) => String(n).padStart(2, "0");

/** kql.iso: YYYY-MM-DDTHH:MM:SSZ of epoch seconds (floored), integer arithmetic only */
export function iso(t) {
  if (typeof t !== "number" || !Number.isFinite(t)) throw err("not a time");
  const s = Math.floor(t);
  if (s < T_MIN || s >= T_MAX) throw err("time outside 2000..2100");
  const days = Math.floor(s / DAY), rem = s - days * DAY;
  const [y, m, d] = civilFromDays(days);
  return `${String(y).padStart(4, "0")}-${p2(m)}-${p2(d)}T${p2(Math.floor(rem / 3600))}:${p2(Math.floor((rem % 3600) / 60))}:${p2(rem % 60)}Z`;
}

export const kqlTime = (t) => `datetime(${iso(t)})`;

/** kql.parse_iso: epoch seconds of a YYYY-MM-DDTHH:MM:SSZ text inside 2000..2100 */
export function parseIso(s) {
  const m = typeof s === "string" ? RE_ISO.exec(s) : null;
  if (m === null) throw err("not an ISO time");
  const [y, mo, d, hh, mi, ss] = m.slice(1, 7).map(Number);
  if (!(mo >= 1 && mo <= 12 && d >= 1 && d <= 31 && hh <= 23 && mi <= 59 && ss <= 59)) throw err("not an ISO time");
  const t = daysFromCivil(y, mo, d) * DAY + hh * 3600 + mi * 60 + ss;
  if (iso(t) !== s) throw err("not an ISO time");
  return t;
}

const printable = (s) => {
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c < 0x20 || c > 0x7e) return false;
  }
  return true;
};

/** kql.kql_str: a KQL string literal of a validated value (printable ASCII only) */
export function kqlStr(s) {
  if (typeof s !== "string" || !printable(s)) throw err("refused string");
  return '"' + s.replaceAll("\\", "\\\\").replaceAll('"', '\\"') + '"';
}

/** kql.kql_list: dynamic([...]); longer lists are array_concat of 500-item chunks */
export function kqlList(items) {
  const chunks = [];
  for (let i = 0; i < items.length; i += LIST_CHUNK) chunks.push(items.slice(i, i + LIST_CHUNK));
  if (!chunks.length) chunks.push([]);
  const lits = chunks.map((c) => "dynamic([" + c.map(kqlStr).join(", ") + "])");
  return lits.length === 1 ? lits[0] : "array_concat(" + lits.join(", ") + ")";
}

/** kql.verbatim: a KQL verbatim string of a constant */
export function verbatim(s) {
  if (!printable(s)) throw err("refused constant");
  return '@"' + s.replaceAll('"', '""') + '"';
}

// --- options ---------------------------------------------------------------------------------

const splitList = (text) => (text === null || text === undefined ? "all" : String(text)).split(",")
  .map((x) => x.trim()).filter((x) => x);

/** kql.parse_what */
export function parseWhat(text) {
  const out = new Set();
  for (const x of splitList(text)) {
    if (x === "all") for (const w of WHATS) out.add(w);
    else if (WHATS.includes(x)) out.add(x);
    else throw err(`--what: unknown '${x}' (hifi, threats, workers, names, all)`);
  }
  if (!out.size) throw err("--what: empty");
  return WHATS.filter((w) => out.has(w));
}

/** kql.parse_tables */
export function parseTables(text) {
  const out = new Set();
  for (const x of splitList(text)) {
    if (Object.hasOwn(GROUP_ALIASES, x)) for (const g of GROUP_ALIASES[x]) out.add(g);
    else if (GROUPS.includes(x)) out.add(x);
    else throw err(`--tables: unknown '${x}' (web, ${GROUPS.join(", ")}, all)`);
  }
  if (!out.size) throw err("--tables: empty");
  return GROUPS.filter((g) => out.has(g));
}

function opts_(opts) {
  const o = { ...(opts || {}) };
  let what = Object.hasOwn(o, "what") ? o.what : WHATS;
  what = Array.isArray(what) ? parseWhat(what.join(",")) : parseWhat(what);
  let tables = Object.hasOwn(o, "tables") ? o.tables : GROUPS;
  tables = Array.isArray(tables) ? parseTables(tables.join(",")) : parseTables(tables);
  const lb = Object.hasOwn(o, "lookback") ? o.lookback : "run";
  if (!LOOKBACKS.includes(lb)) throw err(`--lookback: one of ${LOOKBACKS.join(", ")}`);
  const mx = Object.hasOwn(o, "max_ips") ? o.max_ips : MAX_IPS;
  if (typeof mx !== "number" || !Number.isInteger(mx) || mx < 1) throw err("--max-ips must be 1 or more");
  const run = o.run || "";
  // worker_ids: the Workers view's filtered list ("KQL for these workers"); null = all shown
  const wi = Array.isArray(o.worker_ids) ? new Set(o.worker_ids.filter((x) => typeof x === "string")) : null;
  return { what, tables, lookback: lb, max_ips: mx, run: isFull(RE_RUN, run) ? run : "-",
    threat_ips: Object.hasOwn(o, "threat_ips") ? o.threat_ips : null, worker_ids: wi };
}

// --- selection -------------------------------------------------------------------------------

const isObj = (v) => v !== null && typeof v === "object" && !Array.isArray(v);

function rowsOf(report) {
  const ips = isObj(report.ips) ? report.ips : {};
  const rows = Array.isArray(ips.rows) ? ips.rows : [];
  return rows.filter(isObj);
}

function authorizedIps(report) {
  const out = new Set();
  const a = isObj(report.artex) ? report.artex : {};
  const names = isObj(a.names) ? a.names : {};
  for (const lst of [a.workers_authorized, names.authorized, a.workers, names.tokens, a.generic]) {
    for (const e of Array.isArray(lst) ? lst : []) {
      if (isObj(e) && (e.authorized || e.allowlisted)) for (const ip of e.ips || []) if (typeof ip === "string") out.add(ip);
    }
  }
  return out;
}

function excluded(row, auth) {
  const cx = row.cisa;
  return isObj(row.allowlist) || (isObj(cx) && !!cx.authorized) || (typeof row.ip === "string" && auth.has(row.ip));
}

function tierOf(row) {
  const cl = isObj(row.classify) ? row.classify : {};
  const t = cl.attack_tier_max;
  return TIERS.includes(t) ? t : null;
}

const numOf = (v) => (typeof v === "number" && Number.isFinite(v) ? v : null);
const cmpArr = (a, b) => {
  for (let i = 0; i < Math.min(a.length, b.length); i++) {
    const x = a[i], y = b[i];
    if (x < y) return -1;
    if (x > y) return 1;
  }
  return a.length - b.length;
};

function threatKey(row, ip) {
  const mr = numOf(row.max_risk);
  const rq = numOf(row.requests) || 0;
  return [[TIERS.indexOf(tierOf(row)), mr !== null ? 0 : 1, mr !== null ? -mr : 0, -rq], ip,
    keyOf(ip) || { v: 9, n: 0, p: 0 }];
}

function detectionsOf(anoms, stats) {
  const ids = new Set();
  for (const a of anoms) {
    for (const sg of a.signals || []) {
      if (!isObj(sg)) continue;
      for (const c of sg.catalogue || []) {
        try { ids.add(kqlCatalogue(c)); } catch { stats.refused++; }
      }
    }
  }
  return [...ids].sort(cmpStr);
}

function byIpOf(report) {
  const out = new Map();
  for (const a of report.anomalies || []) {
    if (!isObj(a)) continue;
    const e = a.entity;
    if (a.kind === "ip" && typeof e === "string" && e.startsWith("ip:")) {
      const ip = e.slice(3).split("|", 1)[0];
      if (!out.has(ip)) out.set(ip, []);
      out.get(ip).push(a);
    }
  }
  return out;
}

function canon(ip, stats) {
  try { return kqlIp(ip); } catch { stats.refused++; return null; }
}

/** hifi.report_cfg: the run's own floors as the report echoes them */
function reportCfg(report) {
  const cl = isObj(report.classify) ? report.classify : {};
  const c = isObj(cl.config) ? cl.config : {};
  const out = {};
  for (const k of REPORT_CFG_KEYS.slice(0, 2)) out[k] = Number.isInteger(c[k]) ? c[k] : 2;
  for (const k of REPORT_CFG_KEYS.slice(2)) if (typeof c[k] === "number") out[k] = c[k];
  return out;
}

/** kql.select: the validated values of an export */
export const select = (report, opts = null) => selectParsed(report, opts_(opts));

function selectParsed(report, o) {
  const stats = { refused: 0, hifi_over: 0, threats_over: 0, classes_skipped: 0, literals_skipped: 0 };
  const auth = authorizedIps(report);
  const rows = rowsOf(report);
  const byRow = new Map();
  // a dict comprehension: the last row of an address wins
  for (const r of rows) if (typeof r.ip === "string") byRow.set(r.ip, r);
  const out = { hifi: [], threats: [], workers: [], names: [], classes: [], stats };
  if (o.what.includes("hifi")) {
    const h = hifiEvaluate(report, o.threat_ips, reportCfg(report));
    const seen = new Set();
    for (const r of h.rows) {
      const row = typeof r.ip === "string" ? (byRow.has(r.ip) ? byRow.get(r.ip) : r) : r;
      if (r.blocklist !== "yes" || excluded(row, auth)) continue;
      const ip = canon(r.ip, stats);
      if (ip === null || seen.has(ip)) continue;
      if (out.hifi.length >= o.max_ips) { stats.hifi_over++; continue; }
      seen.add(ip);
      out.hifi.push(ip);
    }
  }
  if (o.what.includes("threats")) {
    const cand = [];
    for (const r of rows) {
      if (tierOf(r) === null || excluded(r, auth)) continue;
      const ip = canon(r.ip, stats);
      if (ip === null) continue;
      cand.push([threatKey(r, ip), ip, r]);
    }
    cand.sort((a, b) => cmpArr(a[0][0], b[0][0]) || cmpKey(a[0][2], b[0][2]));
    const byIp = byIpOf(report);
    const seen = new Set();
    for (const [, ip, r] of cand) {
      if (seen.has(ip)) continue;
      if (out.threats.length >= o.max_ips) { stats.threats_over++; continue; }
      seen.add(ip);
      const mr = numOf(r.max_risk);
      out.threats.push([ip, tierOf(r), mr !== null ? Math.trunc(mr) : null, detectionsOf(byIp.get(r.ip) || [], stats)]);
    }
  }
  const a = isObj(report.artex) ? report.artex : {};
  if (o.what.includes("workers")) {
    const ws = new Set();
    for (const w of a.workers || []) {
      if (!isObj(w) || w.authorized || w.allowlisted) continue;
      if (o.worker_ids !== null && !o.worker_ids.has(w.id)) continue;
      try { ws.add(kqlWorker(w.id)); } catch { stats.refused++; }
    }
    out.workers = [...ws].sort((x, y) => (x.length - y.length) || cmpStr(x, y));
  }
  if (o.what.includes("names")) {
    const names = isObj(a.names) ? a.names : {};
    const lits = new Set(), classes = new Set();
    for (const t of names.tokens || []) {
      if (!isObj(t) || t.authorized || t.allowlisted) continue;
      for (const x of t.literals || []) {
        if (BARE.includes(x)) continue;          // review R26: a bare keyword is the generic hunt
        try { lits.add(kqlToken(x)); } catch { stats.literals_skipped++; }
      }
      const c = t.class;
      if (typeof c === "string" && CLASS.has(c)) classes.add(c);
      else stats.classes_skipped++;
    }
    out.names = [...lits].sort(cmpStr);
    out.classes = CLASS_RE.map(([c]) => c).filter((c) => classes.has(c));
  }
  return out;
}

// --- window ----------------------------------------------------------------------------------

/** kql.window: [T0 text, T1 text, start ISO or null, end ISO or null] */
export function windowOf(report, lookback) {
  const w = isObj(report.window) ? report.window : {};
  const fallback = () => {
    const n = lookback === "run" ? "30d" : lookback;
    return [`ago(${n})`, "now()", null, null];
  };
  let s, e;
  try {
    s = parseIso(w.start);
    e = parseIso(w.end);
    if (e < s) throw err("window");
  } catch { return fallback(); }
  const days = { "7d": 7, "14d": 14, "30d": 30 }[lookback];
  const t0 = days === undefined ? s - DAY : e - days * DAY;
  const t1 = e + DAY;
  try { return [kqlTime(t0), kqlTime(t1), iso(s), iso(e)]; } catch { return fallback(); }
}

// --- query building --------------------------------------------------------------------------

const TSUM = "first = min(TimeGenerated), last = max(TimeGenerated)";

function src(t, t0, t1, text = true) {
  const out = [t.src, `| where TimeGenerated between (${t0} .. ${t1})`];
  if (t.ext) out.push(t.ext);
  if (text && t.pre) out.push(t.pre);
  return out;
}

function ipCond(v, has4, has6) {
  const parts = [];
  if (has4) parts.push(`${v} in (wp_ip4)`);
  if (has6) parts.push(`ipv6_is_in_any_range(${v}, wp_ip6)`);
  return parts.join(" or ");
}

const tostr = (x) => (x.startsWith("tostring(") ? x : `tostring(${x})`);

function ipQuery(t, ips, t0, t1) {
  const v4 = ips.filter((x) => !x.includes(":")), v6 = ips.filter((x) => x.includes(":"));
  const lines = [];
  if (v4.length) lines.push(`let wp_ip4 = ${kqlList(v4)};`);
  if (v6.length) lines.push(`let wp_ip6 = ${kqlList(v6)};`);
  lines.push(...src(t, t0, t1, false));
  const cond = ipCond("wp_ip", v4.length > 0, v6.length > 0);
  const ipsX = t.ip;
  lines.push(`| extend wp_ip = ${tostr(ipsX[0])}`);
  for (const x of ipsX.slice(1)) lines.push(`| extend wp_ip = iff(${cond}, wp_ip, ${tostr(x)})`);
  lines.push(`| where ${cond}`);
  const aggs = [`${t.n} = count()`, TSUM, ...(t.ip_sum ? [t.ip_sum] : [])];
  const by = ["wp_ip", ...(t.ip_by ? [t.ip_by] : [])].join(", ");
  lines.push(`| summarize ${aggs.join(", ")} by ${by}`);
  lines.push(`| order by ${t.n} desc`);
  return lines;
}

const regexLets = (names) => names.map((n) => `let ${n} = ${verbatim(REGEX[n])};`);

function workerQuery(t, workers, t0, t1) {
  const lines = [`let wp_workers = ${kqlList([...workers])};`];
  lines.push(...regexLets(["wp_worker_re", "wp_bnd_re", "wp_task_re"]));
  lines.push(...src(t, t0, t1));
  lines.push(`| extend wp_t = ${t.txt}`, "| where wp_t matches regex wp_worker_re",
    "| extend wp_id = extract_all(wp_worker_re, replace_regex(wp_t, wp_bnd_re, " + verbatim("\\1\\1") + "))",
    "| mv-expand wp_id to typeof(string)", "| where wp_id in (wp_workers)");
  const aggs = [`${t.n} = count()`, TSUM, "task_path = countif(wp_t matches regex wp_task_re)"];
  if (t.extra) aggs.push(t.extra);
  lines.push(`| summarize ${aggs.join(", ")} by wp_id, ${t.by}`);
  lines.push("| order by wp_id asc, first asc");
  return lines;
}

function genericWorkerQuery(t, t0, t1) {
  const lines = [`let wp_excl = ${kqlList([...EXCLUDED_IDS])};`];
  if (t.generic === "bare") {
    lines.push(...regexLets(["wp_worker_re", "wp_bnd_re", "wp_task_re", "wp_loot_re"]));
    lines.push(...src(t, t0, t1));
    lines.push(`| extend wp_t = ${t.txt}`, "| where wp_t matches regex wp_worker_re",
      "| extend wp_id = extract_all(wp_worker_re, replace_regex(wp_t, wp_bnd_re, " + verbatim("\\1\\1") + "))",
      "| mv-expand wp_id to typeof(string)", "| where wp_id !in (wp_excl)");
    const aggs = [`${t.n} = count()`, TSUM, "task_path = countif(wp_t matches regex wp_task_re)",
      "loot_name = countif(wp_t matches regex wp_loot_re)"];
    lines.push(`| summarize ${aggs.join(", ")} by wp_id, ${t.by}`);
    lines.push(`| order by task_path desc, loot_name desc, ${t.n} desc`);
    return lines;
  }
  lines.push(...regexLets(["wp_task_re", "wp_loot_re"]));
  lines.push(...src(t, t0, t1));
  lines.push(`| extend wp_t = ${t.txt}`, "| where wp_t matches regex wp_task_re or wp_t matches regex wp_loot_re",
    "| extend wp_id = coalesce(extract(wp_task_re, 1, wp_t), extract(wp_loot_re, 1, wp_t))",
    "| where isnotempty(wp_id) and wp_id !in (wp_excl)");
  const aggs = [`${t.n} = count()`, TSUM, "task_path = countif(wp_t matches regex wp_task_re)",
    "loot_name = countif(wp_t matches regex wp_loot_re)"];
  if (t.extra) aggs.push(t.extra);
  lines.push(`| summarize ${aggs.join(", ")} by wp_id, ${t.by}`);
  lines.push(`| order by ${t.n} desc`);
  return lines;
}

function nameQuery(t, names, classes, t0, t1) {
  const lines = [`let wp_names = ${kqlList([...names])};`];
  lines.push(...regexLets(["wp_name_re", "wp_tok_re"]));
  if (classes.length) lines.push("let wp_class_re = " + verbatim("^(?:" + classes.map((c) => CLASS.get(c)).join("|") + ")$") + ";");
  lines.push(...src(t, t0, t1));
  lines.push(`| extend wp_t = ${t.txt}`, "| where wp_t matches regex wp_name_re",
    "| extend wp_tok = extract_all(wp_tok_re, wp_t)", "| mv-expand wp_tok to typeof(string)",
    "| where isnotempty(wp_tok)",
    "| extend wp_known = wp_tok in (wp_names)" + (classes.length ? " or wp_tok matches regex wp_class_re" : ""));
  const aggs = [`${t.n} = count()`, TSUM, "known = countif(wp_known)"];
  if (t.extra) aggs.push(t.extra);
  lines.push(`| summarize ${aggs.join(", ")} by wp_tok, ${t.by}`);
  lines.push(`| order by known desc, ${t.n} desc`);
  return lines;
}

const titleOf = (what, t) => `// ---- ${WHAT_TITLE[what]}: ${t.title}` + (t.verified ? "" : " [unverified]") + " ----";

/** kql.build: [text, counts] of the KQL file */
export function build(report, opts = null) {
  const o = opts_(opts);
  const sel = selectParsed(report, o);
  const st = sel.stats;
  const [t0, t1, ws, we] = windowOf(report, o.lookback);
  const tables = TABLES.filter((t) => o.tables.includes(t.group));
  const blocks = [];
  let nq = 0;
  const add = (title, lines) => { nq++; blocks.push([title, ...lines].join("\n")); };
  const ipTables = tables.filter((t) => t.ip && t.ip.length);
  const txtTables = tables.filter((t) => t.txt);
  for (const what of o.what) {
    if (what === "hifi" || what === "threats") {
      const ips = what === "hifi" ? sel.hifi : sel.threats.map((x) => x[0]);
      const head = [`// ==== ${WHAT_TITLE[what]}: ${ips.length} address${ips.length === 1 ? "" : "es"} ====`];
      if (what === "threats") {
        for (const [ip, tier, risk, dets] of sel.threats) {
          const shown = dets.slice(0, DETECTIONS_MAX).join(", ");
          const more = dets.length - DETECTIONS_MAX;
          head.push(`// ${ip}: attack tier ${tier}` + (risk !== null ? `, max risk ${risk}` : "") +
            (dets.length ? `; detections ${shown}` : "; detections none") + (more > 0 ? ` (+${more} more)` : ""));
        }
      }
      if (!ips.length) { blocks.push(EMPTY[what]); continue; }
      blocks.push(head.join("\n"));
      for (const t of ipTables) add(titleOf(what, t), ipQuery(t, ips, t0, t1));
    } else if (what === "workers") {
      blocks.push(`// ==== ${WHAT_TITLE.workers}: ${sel.workers.length} shown ====`);
      if (sel.workers.length) for (const t of txtTables) add(titleOf("workers", t), workerQuery(t, sel.workers, t0, t1));
      else blocks.push(EMPTY.workers);
      for (const t of txtTables) add(titleOf("workers_generic", t), genericWorkerQuery(t, t0, t1));
    } else if (what === "names") {
      const nn = sel.names.length, nc = sel.classes.length;
      blocks.push(`// ==== ${WHAT_TITLE.names}: ${nn} literal${nn === 1 ? "" : "s"}, ${nc} ` +
        `class${nc === 1 ? "" : "es"} with a fixed pattern ====`);
      for (const t of txtTables) add(titleOf("names", t), nameQuery(t, sel.names, sel.classes, t0, t1));
    }
  }
  const counts = { queries: nq, hifi: sel.hifi.length, threats: sel.threats.length, workers: sel.workers.length,
    names: sel.names.length, classes: sel.classes.length, ...st };
  const head = [...HEADER];
  head.push(`// run: ${o.run}; window: ` + (ws ? `${ws} .. ${we}` : "unknown") + `; lookback: ${o.lookback}; ` +
    `tables: ${o.tables.join(", ")}`);
  const bl = kqlLine(report?.sampling && typeof report.sampling === "object" ? report.sampling.baseline : null);
  if (bl) head.push(bl);
  head.push(`// queries: ${nq}; High-fidelity IPs: ${counts.hifi}` +
    (st.hifi_over ? ` (+${st.hifi_over} over --max-ips)` : "") + `; threat IPs: ${counts.threats}` +
    (st.threats_over ? ` (+${st.threats_over} over --max-ips)` : "") +
    `; worker IDs: ${counts.workers}; name literals: ${counts.names}; ` +
    `name classes without a fixed pattern: ${st.classes_skipped}; values ` +
    `refused by the validators: ${st.refused + st.literals_skipped}`);
  head.push(...NOTES);
  const text = head.join("\n") + "\n\n" + blocks.join("\n\n") + "\n";
  return [text, counts];
}

/** kql.export: the KQL file of a report */
export const exportKql = (report, opts = null) => build(report, opts)[0];

/** kql.file_name */
export const fileName = (run = "") => `${isFull(RE_RUN, run) ? run : "webprint"}.webprint.kql`;
