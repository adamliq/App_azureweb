// webprint/context_spl.py in the browser: the Splunk context searches (splunk/DESIGN.md 26.5),
// byte-equal to Python (tests/fixtures/ir/vectors.json "context"), the probe requests, the
// notable macro plan, job message classes and the mapping of result rows to ctx_input rows.
//
// Only four kinds of value are ever interpolated: addresses that pass ctxAddress and CTX_IP_RE,
// /16 buckets of two decimal octets, validated field names (as 'name') and integers from code.
// Everything else is a constant here. No macro definition, fields_list value, rule name or user
// text ever reaches a search; a builder throws on anything else, and on a search longer than
// CTX_SPL_MAX bytes. The webprint_ctx_* macros themselves ship in macros.conf.

import * as C from "../engine/context.js";
import { ctxAddress, ctxRange, parseOne } from "../engine/target.js";
import { sortedBy } from "../engine/pystr.js";
import { parseJson } from "../engine/pyjson.js";
import { reprFloat } from "../engine/pyfmt.js";
import { utf8 } from "../engine/hash.js";
import { targetTerms } from "./spl.js";

export const CTX_SPL_MAX = 131072;
export const CTX_TI_UNION_MAX = 250000;     // variant C reads every bare row: 60 % of the IR web search at about 250k (docker 14.3)
export const CTX_SPL_RULES_PER_IP = 64;
export const CTX_NB_ROWS_MAX = 5000;
export const CTX_CHUNK_V4 = 250;
export const CTX_CANARY_IPS = 16;
export const CTX_B16_MAX = 2000;
export const CTX_PREPASS_CAPS = Object.freeze([20000, 2000, 2000, 50000]);
export const CTX_MACRO_DEPTH = 3;
export const CTX_JOB = Object.freeze({ exec_mode: "normal", ttl: 300, auto_cancel: 300 });

const V4 = "(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])";
export const CTX_IP_RE = new RegExp(`^(?:(?:${V4}\\.){3}${V4}|[0-9a-f:]{2,39})$`);
const B16_RE = new RegExp(`^${V4}\\.${V4}$`);
const LOOKUP_OPT = ["disabled", "time"];
const URGENCY = 'case(lower(urgency)=="critical", 5, lower(urgency)=="high", 4, ' +
  'lower(urgency)=="medium", 3, lower(urgency)=="low", 2, ' +
  'lower(urgency)=="informational", 1, lower(severity)=="critical", 5, ' +
  'lower(severity)=="high", 4, lower(severity)=="medium", 3, lower(severity)=="low", 2, ' +
  'lower(severity)=="informational", 1, true(), 0)';
export const PLANS = Object.freeze(["prefix_search", "prefix_pipe", "single", "noterm", "raw"]);
export const VARIANTS = Object.freeze(["A2", "C"]);
const NOTABLE_FIRST_RE = /^\s*(search\s+)?index\s*=\s*"?notable"?\s*$/;
const MACRO_CALL_RE = /^\s*`([A-Za-z0-9_]{1,100})`\s*$/;
const SEARCH_START_RE = /^\s*search\b/;

const err = (m) => new Error(m);
const NONPRINT = /[\p{Cc}\p{Cf}\p{Cs}\p{Co}\p{Cn}\p{Zl}\p{Zp}\p{Zs}]/u;

/** Python repr() of the values an error message names (str, int, float, None, bool, list) */
export function repr(v) {
  if (v === null || v === undefined) return "None";
  if (v === true) return "True";
  if (v === false) return "False";
  if (typeof v === "number") return Number.isInteger(v) ? String(v) : reprFloat(v);
  if (Array.isArray(v)) return "[" + v.map(repr).join(", ") + "]";
  if (typeof v !== "string") return String(v);
  const q = v.includes("'") && !v.includes('"') ? '"' : "'";
  let out = q;
  for (const ch of v) {
    const c = ch.codePointAt(0);
    if (ch === "\\" || ch === q) out += "\\" + ch;
    else if (ch === "\t") out += "\\t";
    else if (ch === "\n") out += "\\n";
    else if (ch === "\r") out += "\\r";
    else if (ch !== " " && NONPRINT.test(ch)) {
      out += c <= 0xff ? "\\x" + c.toString(16).padStart(2, "0")
        : c <= 0xffff ? "\\u" + c.toString(16).padStart(4, "0") : "\\U" + c.toString(16).padStart(8, "0");
    } else out += ch;
  }
  return out + q;
}

// ------------------------------------------------------------------------------ validation

/** An address that may reach SPL (canonical and CTX_IP_RE); else throws */
export function checkIp(a) {
  if (typeof a !== "string" || !CTX_IP_RE.test(a) || ctxAddress(a) !== a) throw err(`not a canonical address: ${repr(a)}`);
  return a;
}

export function checkField(f) {
  if (!C.fieldOk(f)) throw err(`not a valid field name: ${repr(f)}`);
  return f;
}

export function checkInt(x) {
  if (typeof x !== "number" || !Number.isInteger(x) || Math.abs(x) >= 1e12) throw err(`not an integer: ${repr(x)}`);
  return x;
}

function cap(spl) {
  if (utf8(spl).length > CTX_SPL_MAX) throw err(`search longer than ${CTX_SPL_MAX} bytes`);
  return spl;
}

const ver = (a) => (a.includes(":") ? 6 : 4);
const byIp = (xs) => sortedBy(xs, C.ipkey);

/** [["v4", chunk], ..., ["v6", all]] of scope addresses */
export function splitScope(ips, chunk = CTX_CHUNK_V4) {
  const v4 = byIp(ips.filter((a) => ver(a) === 4).map(checkIp));
  const v6 = byIp(ips.filter((a) => ver(a) === 6).map(checkIp));
  const out = [];
  for (let i = 0; i < v4.length; i += chunk) out.push(["v4", v4.slice(i, i + chunk)]);
  if (v6.length) out.push(["v6", v6]);
  return out;
}

function v4list(ips) {
  const l = [...ips];
  for (const a of l) if (ver(checkIp(a)) !== 4) throw err(`not an IPv4 address: ${repr(a)}`);
  return byIp(l);
}

function v6list(ips) {
  const l = [...ips];
  for (const a of l) if (ver(checkIp(a)) !== 6) throw err(`not an IPv6 address: ${repr(a)}`);
  return byIp(l);
}

/** (TERM(a*) OR ...) of IPv4 addresses */
export function terms(v4) {
  const ips = v4list(v4);
  if (!ips.length) throw err("no addresses");
  return "(" + ips.map((a) => `TERM(${a}*)`).join(" OR ") + ")";
}

const inList = (vals) => vals.map((v) => `"${v}"`).join(", ");

// ------------------------------------------------------------------------------ 5.1

/** 5.1: one row per (event, address) of the chunk, wp_fs = the matched field indexes */
export function normaliser(fields, { v4 = null, v6 = null } = {}) {
  fields = fields.map(checkField);
  if (fields.length < 1 || fields.length > 12 || new Set(fields).size !== fields.length) throw err("1..12 unique fields");
  if ((v4 === null) === (v6 === null)) throw err("an IPv4 chunk or the IPv6 list");
  const parts = [];
  fields.forEach((f, i) => {
    parts.push(`eval wp_v${i}=split(replace(mvjoin('${f}', ","), "[\\s;]+", ","), ",")`);
    parts.push(`eval wp_v${i}=mvmap(wp_v${i}, "${i}|" . wp_v${i})`);
  });
  const cx = fields.length === 1 ? "wp_v0" : "mvappend(" + fields.map((_, i) => `wp_v${i}`).join(", ") + ")";
  parts.push(`eval wp_cx=${cx}`);
  parts.push("eval wp_cx=mvmap(wp_cx, lower(trim(wp_cx)))");
  parts.push('eval wp_cx=mvmap(wp_cx, replace(wp_cx, "^(\\d+)\\|\\s*\\[([^\\]]*)\\].*$", "\\1|\\2"))');
  parts.push('eval wp_cx=mvmap(wp_cx, replace(wp_cx, "^(\\d+)\\|(\\d+\\.\\d+\\.\\d+\\.\\d+):\\d+$", "\\1|\\2"))');
  if (v4 !== null) {
    const ips = v4list(v4);
    if (!ips.length) throw err("no addresses");
    parts.push('eval wp_cx=mvfilter(in(replace(wp_cx, "^\\d+\\|", ""), ' + inList(ips) + "))");
  } else {
    const ips = v6list(v6);
    if (!ips.length) throw err("no addresses");
    parts.push("eval wp_cx=mvmap(wp_cx, case(" + ips.map((a) =>
      `cidrmatch("${a}/128", replace(wp_cx, "^\\d+\\|", "")), replace(wp_cx, "\\|.*$", "") . "|${a}"`).join(", ") + ", true(), null()))");
  }
  parts.push('eval wp_ip=mvdedup(mvmap(wp_cx, replace(wp_cx, "^\\d+\\|", "")))');
  parts.push("where isnotnull(wp_ip)");
  parts.push("mvexpand wp_ip");
  parts.push('eval wp_fs=mvjoin(mvsort(mvdedup(mvmap(wp_cx, if(replace(wp_cx, "^\\d+\\|", "")==wp_ip, ' +
    'replace(wp_cx, "\\|.*$", ""), null())))), ",")');
  return parts.join(" | ");
}

const ruleCaps = (table) => `sort 0 wp_ip -n wp_rule wp_fs | streamstats count AS wp_rn BY wp_ip ` +
  `| eventstats count AS wp_rt BY wp_ip | where wp_rn <= ${CTX_SPL_RULES_PER_IP} ` +
  `| eval rmore=max(0, wp_rt - ${CTX_SPL_RULES_PER_IP}) | head ${CTX_NB_ROWS_MAX + 1} | table ${table}`;

// ------------------------------------------------------------------------------ 5.5 notables

/** 5.5a: the first line of a notable search by plan (v4 null: the IPv6 search) */
export function notableFirst(plan, v4 = null, allV4 = null) {
  if (!PLANS.includes(plan)) throw err(`unknown plan ${repr(plan)}`);
  const t = v4 !== null ? terms(v4) : null;
  if (plan === "prefix_search") return "search index=notable " + (t ? t + " " : "") + "| `notable`";
  if (plan === "prefix_pipe") return "search index=notable " + (t ? t + " " : "") + "| search `notable`";
  if (plan === "single") return "`notable`" + (v4 !== null ? " | search " + terms(allV4) : "");
  if (plan === "noterm") return "`notable`";
  return "search index=notable" + (t ? " " + t : "");
}

/** 5.5: one notable search for an IPv4 chunk ({v4}) or all IPv6 ({v6}) */
export function notablesSearch(plan, fields, start, end, { v4 = null, v6 = null } = {}) {
  const S = checkInt(start), E = checkInt(end);
  const first = v4 !== null ? notableFirst(plan, v4, v4) : notableFirst(plan);
  const lab = 'eval wp_lab=json_object("k", substr("000000000000" . floor(_time), -12) . "|" . ' +
    'coalesce(wp_eid, ""), "t", coalesce(rule_name, rule_title, wp_rule), ' +
    '"s", coalesce(wp_sl, ""), "o", coalesce(wp_ow, ""), "d", coalesce(disposition, ""), ' +
    '"e", coalesce(wp_eid, ""), "et", tostring(floor(_time)))';
  const parts = [
    first,
    normaliser(fields, { v4, v6 }),
    'eval wp_rule=coalesce(search_name, source, rule_name, "(unknown)")',
    `eval wp_b=case(_time < ${S}, "prior", _time < ${E}, "in", true(), "after")`,
    `eval wp_u=${URGENCY}`,
    "eval wp_se=mvindex(status_end, -1), wp_sl=mvindex(status_label, -1), wp_ow=mvindex(owner, -1)",
    'eval wp_open=case(isnull(wp_se), null(), lower(wp_se)=="true" OR wp_se=="1", 0, true(), 1)',
    'eval wp_eid=if(match(event_id, "^[A-Za-z0-9._:@-]{1,200}$"), event_id, null())',
    `eval wp_h=if(_time >= ${S} - 86400 AND _time < ${E} + 86400, floor(_time / 3600), null())`,
    lab,
    // stats takes eval expressions only inside eval(), which the bundle may not contain:
    // the 0/1 flags are fields first (docker gate 14.3: sum(if(...)) is a null field)
    'eval wp_np=if(wp_b=="prior", 1, 0), wp_ni=if(wp_b=="in", 1, 0), ' +
    'wp_na=if(wp_b=="after", 1, 0), wp_no=if(wp_open==1, 1, 0), wp_nu=if(isnull(wp_open), 1, 0)',
    "stats count AS n sum(wp_np) AS n_prior sum(wp_ni) AS n_in sum(wp_na) AS n_after " +
    "sum(wp_no) AS n_open sum(wp_nu) AS n_unknown max(wp_u) AS u_max min(_time) AS first " +
    "max(_time) AS last values(wp_h) AS hours max(wp_lab) AS lab BY wp_ip wp_rule wp_fs",
    ruleCaps("wp_ip wp_rule wp_fs n n_prior n_in n_after n_open n_unknown u_max first last hours lab rmore"),
  ];
  return cap(parts.join(" | "));
}

// ------------------------------------------------------------------------------ 5.6 / 5.7

export function riskSearch(fields, start, { v4 = null, v6 = null } = {}) {
  const S = checkInt(start);
  const first = "search index=risk" + (v4 !== null ? " " + terms(v4) : "");
  return cap([first, normaliser(fields, { v4, v6 }),
    'eval wp_rule=coalesce(search_name, source, "(unknown)")',
    `eval wp_rs=tonumber(risk_score), wp_np=if(_time < ${S}, 1, 0)`,
    "stats sum(wp_rs) AS score count AS n " +
    "sum(wp_np) AS n_prior min(_time) AS first max(_time) AS last BY wp_ip wp_rule wp_fs",
    ruleCaps("wp_ip wp_rule wp_fs score n n_prior first last rmore")].join(" | "));
}

export function threatActivitySearch({ v4 = null, v6 = null } = {}) {
  const first = "search index=threat_activity" + (v4 !== null ? " " + terms(v4) : "");
  return cap([first, normaliser(["threat_match_value"], { v4, v6 }),
    'eval wp_c=coalesce(threat_collection, "(unknown)")',
    "stats count AS n min(_time) AS first max(_time) AS last BY wp_ip wp_c",
    "sort 0 wp_ip wp_c", `head ${CTX_NB_ROWS_MAX + 1}`, "table wp_ip wp_c n first last"].join(" | "));
}

// ------------------------------------------------------------------------------ 5.2 TI ranges

/** The optional ip_intel fields (disabled, time) its fields_list has, in fixed order */
export function lookupFields(fieldsList) {
  const have = new Set((fieldsList || []).filter((x) => typeof x === "string"));
  return LOOKUP_OPT.filter((f) => have.has(f));
}

export function tiRangeSearch(fieldsList = []) {
  const opt = lookupFields(fieldsList);
  const c = { cidr: C.CTX_TI_CIDR_MAX + 1, dash: C.CTX_TI_DASH_MAX + 1, v6: C.CTX_TI_V6_MAX + 1 };
  return cap([
    '| inputlookup ip_intel where ip="*/*" OR ip="*:*" OR ip="*-*"',
    'eval wp_kind=case(like(ip, "%/%"), "cidr", like(ip, "%-%"), "dash", true(), "v6")',
    'eval wp_o=case(wp_kind=="cidr", 0, wp_kind=="dash", 1, true(), 2)',
    "sort 0 wp_o ip threat_key",
    "streamstats count AS wp_rn BY wp_kind",
    `where (wp_kind=="cidr" AND wp_rn<=${c.cidr}) OR (wp_kind=="dash" AND wp_rn<=${c.dash}) OR (wp_kind=="v6" AND wp_rn<=${c.v6})`,
    "table " + ["ip", "threat_key", "description", "weight", ...opt, "wp_kind", "wp_rn"].join(" "),
  ].join(" | "));
}

export function tiNoncanonicalSearch() {
  return '| inputlookup ip_intel where NOT ip="*/*" NOT ip="*:*" NOT ip="*-*" ' +
    '| where NOT match(ip, "^(25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)(\\.(25[0-5]|2[0-4]\\d|' +
    '1\\d\\d|[1-9]?\\d)){3}$") | stats count AS n';
}

// ------------------------------------------------------------------------------ 5.3 pre-pass

function variantJoin(variant, fieldsList, byExtra) {
  const opt = lookupFields(fieldsList);
  if (variant === "A2") {
    const out = opt.map((f) => `${f} AS wp_${f === "disabled" ? "x" : "t"}`).join(" ");
    const join = "lookup ip_intel ip AS wp_ip OUTPUT threat_key AS wp_tk " +
      "| eval wp_hit=if(isnull(wp_tk), 0, 1) " +
      "| appendpipe [| where wp_hit==1 | mvexpand wp_tk " +
      "| lookup ip_intel ip AS wp_ip threat_key AS wp_tk OUTPUT ip AS wp_lip " +
      "description AS wp_d weight AS wp_w" + (out ? " " + out : "") +
      " | eval wp_w=tostring(wp_w), wp_hit=2] " +
      "| where wp_hit!=1 | eval wp_hit=if(wp_hit==2, 1, 0)";
    return [join, ["wp_tk", "wp_lip", "wp_d", "wp_w", ...opt.map((f) => (f === "disabled" ? "wp_x" : "wp_t"))]];
  }
  if (variant !== "C") throw err(`unknown variant ${repr(variant)}`);
  const x = opt.includes("disabled") ? 'coalesce(disabled, "")' : '""';
  const t = opt.includes("time") ? 'coalesce(time, "")' : '""';
  const join = "eval wp_w0=1 " +
    '| inputlookup append=true ip_intel where NOT ip="*/*" NOT ip="*-*" ' +
    "| eval wp_rd=if(isnull(wp_w0), 1, 0) | eventstats sum(wp_rd) AS wp_read " +
    "| eval wp_ip=if(isnull(wp_w0), lower(trim(ip)), wp_ip) " +
    '| eval wp_r=if(isnull(wp_w0), json_object("l", ip, "k", threat_key, ' +
    '"d", coalesce(description, ""), "w", if(isnull(weight), "", tostring(weight)), ' +
    `"x", ${x}, "t", ${t}), null()) ` +
    `| stats max(wp_w0) AS wp_w0 values(roles) AS roles max(n) AS n${byExtra} ` +
    "max(wp_read) AS wp_read list(wp_r) AS wp_r BY wp_ip " +
    "| where wp_w0==1 | eval wp_hit=if(isnotnull(wp_r), 1, 0)";
  return [join, ["wp_r", "wp_read"]];
}

/** [buckets, truncated, hasV6] of range rows (context_spl.b16_buckets) */
export function b16Buckets(ranges) {
  const b16 = new Map();
  let hasV6 = false;
  for (const row of ranges || []) {
    const ip = row !== null && typeof row === "object" && !Array.isArray(row) ? row.ip : undefined;
    const r = ctxRange(ip, C.CTX_DISPLAY_MIN_PREFIX);
    if (r.why) continue;
    for (const [, net] of r.ents) {
      if (net.v === 6) { hasV6 = true; continue; }
      const lo = Number(net.n >> 16n);
      const hi = Number((net.n | ((1n << BigInt(32 - net.p)) - 1n)) >> 16n);
      for (let k = lo; k <= hi; k++) {
        b16.set(k, `${k >> 8}.${k & 255}`);
        if (b16.size > CTX_B16_MAX) break;
      }
    }
  }
  const out = [...b16.keys()].sort((a, b) => a - b).map((k) => b16.get(k));
  return [out.slice(0, CTX_B16_MAX), out.length > CTX_B16_MAX, hasV6];
}

/** 5.3: the exact ip_intel hits of the window's addresses and the guard rows */
export function tiPrepassSearch(variant, buckets, hasV6, fieldsList = [], { target = null } = {}) {
  const bk = [];
  for (const b of buckets) {
    if (typeof b !== "string" || !B16_RE.test(b)) throw err(`not a /16 bucket: ${repr(b)}`);
    bk.push(b);
  }
  if (bk.length > CTX_B16_MAX) throw err("too many /16 buckets");
  let head = "`webprint_base` `webprint_web_terms`";
  let where = null;
  if (target && target.length) {
    for (const c of target) {
      const r = typeof c === "string" ? parseOne(c, { 4: 0, 6: 0 }) : { code: "chars" };
      if (r.code || r.text !== c || !c.includes("/")) throw err(`not a normalised CIDR: ${repr(c)}`);
    }
    const t = targetTerms(target);
    if (t) head += " " + t;
    where = "where " + target.map((c) => `cidrmatch("${c}", wp_ip)`).join(" OR ");
  }
  const cond = [];
  if (bk.length) cond.push("in(wp_b16, " + inList(bk) + ")");
  if (hasV6) cond.push('wp_b16=="v6"');
  const [join, vf] = variantJoin(variant, fieldsList, " max(wp_total) AS wp_total max(wp_g) AS wp_g");
  const [c0, c1, c2, c3] = CTX_PREPASS_CAPS;
  const parts = [head + " | `webprint_ctx_web_ips`", "stats count AS n BY wp_cx",
    'rex field=wp_cx "^(?<wp_role>[a-z]+)\\|(?<wp_ip>.+)$"',
    "stats sum(n) AS n values(wp_role) AS roles BY wp_ip"];
  if (where) parts.push(where);
  parts.push("eventstats count AS wp_total",
    'eval wp_b16=if(match(wp_ip, ":"), "v6", replace(wp_ip, "^(\\d+\\.\\d+)\\..*$", "\\1"))',
    "eval wp_g=if(" + (cond.length ? cond.join(" OR ") : "1==0") + ", 1, 0)",
    join,
    "where wp_hit==1 OR wp_g==1",
    'eval wp_pri=case(wp_hit==1 AND isnotnull(mvfind(roles, "^(client|socket)$")), 0, ' +
    'wp_hit==1 AND isnotnull(mvfind(roles, "^xff$")), 1, wp_hit==1, 2, true(), 3)',
    "sort 0 wp_pri wp_ip",
    "streamstats count AS wp_rn BY wp_pri",
    `where (wp_pri==0 AND wp_rn<=${c0 + 1}) OR (wp_pri==1 AND wp_rn<=${c1 + 1}) OR ` +
    `(wp_pri==2 AND wp_rn<=${c2 + 1}) OR (wp_pri==3 AND wp_rn<=${c3 + 1})`,
    "table " + ["wp_ip", "roles", "n", "wp_total", "wp_g", "wp_pri", "wp_rn", ...vf].join(" "));
  return cap(parts.join(" | "));
}

/** 5.4: the exact ip_intel rows of every scope address in one job (display mode) */
export function tiDisplaySearch(variant, ips, fieldsList = []) {
  const al = byIp(ips.map(checkIp));
  if (!al.length) throw err("no addresses");
  const [join, vf] = variantJoin(variant, fieldsList, "");
  return cap(["| makeresults", `eval wp_ip=split("${al.join(",")}", ",")`, "mvexpand wp_ip",
    'eval roles="display", n=0', join, "where wp_hit==1", "table " + ["wp_ip", "roles", "n", ...vf].join(" ")].join(" | "));
}

// ------------------------------------------------------------------------------ probes (4)

/** P1-P7: REST GETs (in the webprint namespace) and probe searches */
export function probeRequests(variant = null) {
  const out = {
    P1: { get: "/services/apps/local/SplunkEnterpriseSecuritySuite" },
    P2: { get: "/servicesNS/-/webprint/configs/conf-macros/notable",
      // POST only (GET is 405 on 10.6); the parsed text is already expanded, so it
      // tells a readable macro from a missing one, never the prefix form (single)
      parser: "/servicesNS/-/webprint/search/parser", parser_q: "search `notable`" },
    P3: { get: "/servicesNS/-/webprint/data/transforms/lookups/ip_intel" },
    P4: { search: "| eventcount summarize=false index=notable index=risk index=threat_activity | stats sum(count) AS n BY index" },
    P5: { search: "| inputlookup ip_intel max=1 | stats count AS n" },
    P6: { search: "| tstats min(_time) AS t WHERE index=notable OR index=risk BY index" },
  };
  // the bare rows the C pre-pass reads (its union skips ranges and dash rows): the same filter,
  // so read_rows can be compared with it (docker gate 14.3)
  if (variant === "C") out.P7 = { search: `| inputlookup ip_intel where NOT ip="*/*" NOT ip="*-*" max=${CTX_TI_UNION_MAX + 1} | stats count AS n` };
  return out;
}

export function macroGet(name) {
  if (!MACRO_CALL_RE.test("`" + name + "`")) throw err(`not a macro name: ${repr(name)}`);
  return `/servicesNS/-/webprint/configs/conf-macros/${name}`;
}

/** [with TERM, without TERM] canary searches (C3) */
export function canarySearches(plan, v4, fields) {
  const ips = v4list(v4).slice(0, CTX_CANARY_IPS);
  const norm = normaliser(fields, { v4: ips });
  const tail = "stats count AS n BY wp_ip | table wp_ip n";
  let withT, without;
  if (plan === "raw") { withT = notableFirst("raw", ips); without = "search index=notable"; }
  else { withT = notableFirst(["prefix_search", "prefix_pipe"].includes(plan) ? plan : "prefix_pipe", ips); without = "`notable`"; }
  return [cap(`${withT} | ${norm} | ${tail}`), cap(`${without} | ${norm} | ${tail}`)];
}

/** The text of a definition before its first pipe outside double quotes */
export function firstSegment(def) {
  let q = false;
  for (let i = 0; i < def.length; i++) {
    const ch = def[i];
    if (ch === "\\" && q) { i++; continue; }
    if (ch === '"') q = !q;
    else if (ch === "|" && !q) return def.slice(0, i);
  }
  return def;
}

/** The notable plan (4) from the macro resolution chain (texts matched, never stored) */
export function macroPlan(chain, mode = "auto") {
  if (mode === "raw" || !chain || !chain.length || chain[0] === null || chain[0] === undefined) return "raw";
  let seg = firstSegment(chain[0]);
  for (const d of chain.slice(1, 1 + CTX_MACRO_DEPTH)) {
    if (!MACRO_CALL_RE.test(seg)) break;
    if (d === null || d === undefined) return "single";
    seg = firstSegment(d);
  }
  if (MACRO_CALL_RE.test(seg) || !NOTABLE_FIRST_RE.test(seg)) return "single";
  return SEARCH_START_RE.test(seg) ? "prefix_search" : "prefix_pipe";
}

/** The zero-argument macro a definition's first segment calls, or null */
export function macroNext(def) {
  if (typeof def !== "string") return null;
  const m = MACRO_CALL_RE.exec(firstSegment(def));
  return m ? m[1] : null;
}

/** [plan, term_check] of the canary counts */
export function canaryPlan(plan, withTerm, withoutTerm) {
  if (plan === "single" || plan === "noterm") return [plan, "skipped"];
  const keys = new Set([...Object.keys(withTerm), ...Object.keys(withoutTerm)]);
  const g = (o, k) => o[k] || 0;
  if ([...keys].some((k) => g(withoutTerm, k) > g(withTerm, k))) return ["noterm", "failed"];
  if (![...keys].some((k) => g(withoutTerm, k) || g(withTerm, k))) return [plan, "inconclusive"];
  return [plan, "ok"];
}

// ------------------------------------------------------------------------------ job messages

const BENIGN_WARN = [/^No matching fields exist/, /^Assuming implicit lookup table/];
const NO_MACRO = /macro .*notable.* cannot be found/i;
const NO_LOOKUP = [/Could not construct lookup '?ip_intel\b/, /lookup table '?ip_intel'? (requires|is invalid)/];
const NO_ACCESS = /permission|not authorized|insufficient/i;
const INCOMPLETE = /results might be incomplete/i;

/** {status, reason, partial, status_unknown, retry_raw} of a done job's messages (section 4) */
export function classifyJob(messages, failed = false, httpStatus = null) {
  const out = { status: "ok", reason: null, partial: [], status_unknown: false, retry_raw: false };
  if (httpStatus === 401) return Object.assign(out, { status: "error", reason: "session_expired" });
  const texts = (messages || []).filter((m) => m !== null && typeof m === "object" && !Array.isArray(m))
    .map((m) => [String(m.type || "").toUpperCase(), String(m.text || "")]);
  if (failed || httpStatus === 403) {
    if (texts.some(([, t]) => NO_MACRO.test(t))) return Object.assign(out, { status: "error", reason: "no_macro", retry_raw: true });
    if (texts.some(([, t]) => NO_LOOKUP.some((r) => r.test(t)))) return Object.assign(out, { status: "error", reason: "no_lookup" });
    if (httpStatus === 403 || texts.some(([, t]) => NO_ACCESS.test(t))) return Object.assign(out, { status: "error", reason: "no_access" });
    return Object.assign(out, { status: "error", reason: "error" });
  }
  if (texts.some(([, t]) => NO_LOOKUP.some((r) => r.test(t)))) return Object.assign(out, { status: "error", reason: "no_lookup" });
  let warn = false;
  for (const [ty, t] of texts) {
    if (t.includes("incident_review")) out.status_unknown = true;
    if (ty === "ERROR" || ty === "FATAL" || INCOMPLETE.test(t)) warn = true;
    else if (ty === "WARN" && !BENIGN_WARN.some((r) => r.test(t))) warn = true;
  }
  if (warn) Object.assign(out, { status: "partial", partial: ["warnings"] });
  return out;
}

// ------------------------------------------------------------------------------ results -> input

const isRow = (r) => r !== null && typeof r === "object" && !Array.isArray(r);
const val = (r, k) => (Object.prototype.hasOwnProperty.call(r, k) ? r[k] : undefined);
function s(v) {
  if (Array.isArray(v)) return v.filter((x) => typeof x === "string");
  return typeof v === "string" ? v : null;
}

/** 5.5 rows -> ctx_input notables rows; the owner is reduced to its class here (UX17) */
export function notableRows(results, user) {
  const out = [];
  for (const r of results || []) {
    if (!isRow(r)) continue;
    let lab = {};
    try { lab = typeof val(r, "lab") === "string" ? parseJson(r.lab) : {}; } catch { lab = {}; }
    if (!isRow(lab)) lab = {};
    const eid = val(lab, "e");
    const row = { wp_ip: s(val(r, "wp_ip")), wp_rule: s(val(r, "wp_rule")), fs: s(val(r, "wp_fs")),
      title: s(val(lab, "t")), status: s(val(lab, "s")), owner: C.ownerClass(val(lab, "o"), user),
      disposition: s(val(lab, "d")),
      event_id: typeof eid === "string" && C.EVENT_ID_RE.test(eid) ? eid : null, event_time: s(val(lab, "et")) };
    for (const k of ["n", "n_prior", "n_in", "n_after", "n_open", "n_unknown", "u_max", "first", "last", "hours", "rmore"]) row[k] = s(val(r, k));
    out.push(row);
  }
  return out;
}

export function riskRows(results) {
  return (results || []).filter(isRow).map((r) => ({ wp_ip: s(val(r, "wp_ip")), wp_rule: s(val(r, "wp_rule")), fs: s(val(r, "wp_fs")),
    score: s(val(r, "score")), n: s(val(r, "n")), n_prior: s(val(r, "n_prior")), first: s(val(r, "first")), last: s(val(r, "last")),
    rmore: s(val(r, "rmore")) }));
}

export function activityRows(results) {
  return (results || []).filter(isRow).map((r) => ({ wp_ip: s(val(r, "wp_ip")), wp_c: s(val(r, "wp_c")), n: s(val(r, "n")),
    first: s(val(r, "first")), last: s(val(r, "last")) }));
}

/** The chunk addresses a capped result may have cut (C9) */
export function truncatedIps(results, chunk) {
  const rows = (results || []).filter(isRow);
  if (rows.length <= CTX_NB_ROWS_MAX) return [];
  const last = val(rows[CTX_NB_ROWS_MAX - 1], "wp_ip");
  if (typeof last !== "string" || ctxAddress(last) !== last) return byIp([...chunk]);
  const k = C.ipkey(last);
  return byIp(chunk.filter((a) => {
    const x = C.ipkey(a);
    return x[0] > k[0] || (x[0] === k[0] && x[1] >= k[1]);
  }));
}

/** 5.3 rows -> the ctx_input ti fields {exact, guard, window_total, read_rows, truncated} */
export function prepassSplit(results, variant) {
  const exact = [], guardRows = [];
  const nPri = [0, 0, 0, 0];
  let gCut = false;
  let total = null, read = null;
  const keys = variant === "A2" ? ["wp_tk", "wp_lip", "wp_d", "wp_w", "wp_x", "wp_t"] : ["wp_r"];
  for (const r of results || []) {
    if (!isRow(r)) continue;
    const pri = C.count(val(r, "wp_pri"));
    if (pri === null || pri > 3) continue;
    nPri[pri]++;
    if (total === null && C.count(val(r, "wp_total")) !== null) total = r.wp_total;
    if (read === null && C.count(val(r, "wp_read")) !== null) read = r.wp_read;
    if (pri < 3 && nPri[pri] <= CTX_PREPASS_CAPS[pri]) {
      const row = { wp_ip: s(val(r, "wp_ip")), roles: s(val(r, "roles")), n: s(val(r, "n")) };
      for (const k of keys) if (Object.prototype.hasOwnProperty.call(r, k)) row[k] = s(r[k]);
      if (variant === "C" && !("wp_r" in row)) row.wp_r = [];
      exact.push(row);
    }
    // guard rows: the kept exact hits in the ranges' buckets plus up to 50,000 wp_pri 3 rows. The
    // pri 3 cap counts pri 3 rows only (F2); a cut hit priority may have cut guard addresses too,
    // so any cap reached marks the guard truncated (X12: no silent cap)
    const inCap = nPri[pri] <= CTX_PREPASS_CAPS[pri];
    if (!inCap) gCut = true;
    else if (val(r, "wp_g") === "1" || pri === 3) guardRows.push({ wp_ip: s(val(r, "wp_ip")), n: s(val(r, "n")) });
  }
  return { exact, guard: { rows: guardRows, truncated: gCut },
    window_total: total !== null ? total : "0", read_rows: read,
    truncated: { exact: nPri[0] > CTX_PREPASS_CAPS[0] || nPri[2] > CTX_PREPASS_CAPS[2], xff: nPri[1] > CTX_PREPASS_CAPS[1], read: false } };
}

