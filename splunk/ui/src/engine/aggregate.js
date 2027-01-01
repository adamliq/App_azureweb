// aggregate.py: sessions -> SessionAgg (DESIGN.md section 2.2), plus the cross-session work
// on projections (benign net: filter, distributed marks, WAF-then-success).
//
// A SessionAgg is a plain object with Python's fields in declaration order; its dict fields
// are Maps (insertion order is Python's, and keys such as rule ids "942100" would be
// reordered by a plain object). Edges are plain objects with Edge's fields.

import { AFD_ONLY_CATS, APIM_KEY_ERRORS, APIM_TOKEN_ERRORS, BROWSERS, UNUSUAL_METHODS, STEP_SYMBOLS, isBogon,
  subnetOf } from "./config.js";
import { netKey } from "./enrich.js";
import { FLAG_BIT, PAYLOAD_KINDS } from "./route.js";
import { statusClass } from "./parser.js";
import { sessionId } from "./sessionize.js";
import { ATTACK_GROUPS } from "./waf.js";
import { MotifAcc, stepSymbol, bisectRight } from "./motifs.js";
import { cmpStr, pyCmp, sortedBy, isDigit, intOfDigits, lower } from "./pystr.js";
import { pyRound, fromHex, pySum } from "./pyfmt.js";
import TABLES from "./generated/tables.json" with { type: "json" };
import { ridKey } from "./azres.js";
import * as cisa from "./cisa.js";
import { XAcc } from "./xmetrics.js";
import { MAcc } from "./artex.js";

/** distinct resource ids per ip: session (resource_ids); the requests of further ids go under
 * OTHER_RID (aggregate.RID_SESSION_CAP) */
export const RID_SESSION_CAP = 32;
export const OTHER_RID = "(other)";

export const SCHEMA_VERSION = 3;   // 3: marks (design 0.1.7 6.4); 2: xm; 1 and 2 still read
export const SCHEMA_READ = new Set([1, 2, 3]);
export const FIELD_CAP = 64, IDS_CAP = 4096, QSET_CAP = 1024, QKEYS_CAP = 16, EDGE_ERRORS_CAP = 16;
export const ROUTES_CAP = 65536, SENS_ROUTES = 5, SENS_OK = 10, XFF_IPS = 64, SMALL_SET = 16;
export const PEERS_TOP = 16, IVH_BUCKETS = 32, OTHER = "(other)", WAF_SUCCESS_MAX = 10;
export const OTHER_EDGE = [OTHER, "-", OTHER];

const B_STATIC = FLAG_BIT.static, B_SECRET = FLAG_BIT.secret, B_LOGIN = FLAG_BIT.login;
const B_SCRIPT = FLAG_BIT.script, B_XFF = FLAG_BIT.xff_spoof, B_DIRECT = FLAG_BIT.direct;
const B_SNI = FLAG_BIT.sni_mismatch, B_SCANNER = FLAG_BIT.known_scanner, B_WAF_ONLY = FLAG_BIT.waf_only;
const PAYLOADS = PAYLOAD_KINDS.map((k) => [FLAG_BIT[`payload:${k}`], k]);
// the logged front tier of a forwarded back-tier row (marks, review F2), first match wins
const VIA_FRONT = [[FLAG_BIT.via_agw, "agw"], [FLAG_BIT.via_apim, "apim"], [FLAG_BIT.via_afd, "afd"]];
let PAYLOAD_MASK_ = 0;
for (const [b] of PAYLOADS) PAYLOAD_MASK_ |= b;
const READ_METHODS = new Set(["GET", "HEAD", "OPTIONS"]);
const LOGIN_FAIL = new Set([400, 401, 403, 429]);
const LOGIN_OK = new Set([301, 302, 303]);
const PROBE_SYMS = new Set(STEP_SYMBOLS.map((s, i) => ("BMPlK".includes(s) ? i : -1)).filter((i) => i >= 0));
const SYM_A = STEP_SYMBOLS.indexOf("A");
const SYM_F = STEP_SYMBOLS.indexOf("F");

export const FIELDS = ["categories", "hosts", "resources", "methods", "status_classes", "ua_families",
  "ja4s", "ips", "nets", "asns", "countries", "apis", "subscriptions", "tls", "http_versions", "cache",
  "errors", "waf_groups", "waf_rules", "waf_modes", "waf_actions", "waf_custom", "bots", "challenges",
  "unusual_methods", "payloads", "direct", "targets", "peers"];
const F = Object.fromEntries(FIELDS.map((n, i) => [n, i]));
const SIG_FIELDS = ["categories", "hosts", "resources", "methods", "status_classes", "ua_families", "ja4s",
  "ips", "nets", "asns", "countries", "apis", "subscriptions", "tls", "http_versions", "cache", "errors",
  "unusual_methods"].map((n) => F[n]);
const SIG_ALWAYS = new Set(["categories", "hosts", "methods", "status_classes", "ua_families"].map((n) => F[n]));
export const SIG_CAP = 4096;
export const OK_FIELDS = ["ok_routes", "ok_hosts", "ok_methods", "ok_ua_families", "ok_ja4s", "ok_nets",
  "ok_countries", "ok_apis", "ok_status_classes"];
const O_ROUTE = 0;
const OK_SIG_FIELDS = [1, 2, 3, 4, 5, 6, 7, 8];

export const IV_EDGES = TABLES.iv_edges.map(fromHex);
export function ivBucket(gap) {
  const b = bisectRight(IV_EDGES, gap) - 1;
  return b > 0 ? b : 0;
}

// ------------------------------------------------------------------------------ output form

export const EDGE_FIELDS = ["host", "method", "route", "category", "api", "operation", "static",
  "sensitive", "secret", "login", "script", "requests", "ok", "s2xx", "s3xx", "s4xx", "s5xx", "s0",
  "s401_403", "s404", "s429", "waf_matched", "waf_blocked", "waf_through", "bytes_in", "bytes_out",
  "max_bytes_out", "lat_sum", "lat_max", "first", "last", "iv_mean", "iv_cv", "distinct_ids",
  "ids_sample", "ids_monotonic", "qkey_sets", "query_keys", "login_failed", "login_ok", "errors",
  "period_s", "jitter_s", "periodic_share"];

const map = () => new Map();
// [name, default factory] in SessionAgg declaration order
const AGG_DEFAULTS = [
  ["session_id", null], ["entity", null], ["display", null], ["kind", null], ["start", null],
  ["end", null], ["requests", null], ["truncated", null], ["last_ok", () => 0.0], ["joined", () => 0],
  ["edges", () => []],
  ...FIELDS.slice(0, 22).map((n) => [n, map]),
  ["waf_vars", () => []], ["bots", map], ["challenges", map], ["waf_through", () => 0],
  ["waf_through_ok", () => 0], ["bytes_in", () => 0], ["bytes_out", () => 0], ["burst_routes", () => 0],
  ["tempo", () => 0], ["fail_burst", () => 0], ["distinct_routes", () => 0], ["distinct_404_routes", () => 0],
  ["sensitive", map], ["sensitive_ok", () => []], ["s5xx_after_attack", () => 0], ["payloads", map],
  ["xff", map], ["sni_mismatch", () => 0], ["direct", map], ["direct_hosts", () => []],
  ["unusual_methods", map], ["old_tls", () => 0], ["http10_browser", () => 0], ["threat", () => []],
  ...OK_FIELDS.map((n) => [n, () => []]),
  ["targets", map], ["peers", map], ["known_scanner", () => false], ["distributed", map],
  ["waf_then_success", () => []], ["motifs", () => []], ["route_motifs", () => []], ["step_head", () => ""],
  ["steps", () => 0], ["gap_hist", () => []], ["subsecond", () => 0], ["think_p50", () => 0.0],
  ["period_s", () => 0.0], ["jitter_s", () => 0.0], ["periodic_share", () => 0.0], ["period_edge", () => ""],
  ["routes_window", () => 0], ["static_requests", () => 0], ["mutation_routes", () => 0],
  ["mutation_max", () => 0], ["moved_on", () => 0], ["mutation_through", () => 0],
  ["mutation_examples", () => []], ["mutation_methods", () => 0], ["mutation_encoded", () => 0],
  ["stages", map], ["stage_order_ok", () => false], ["uploads", () => []], ["shell_calls", () => 0],
  ["aspnet", map], ["aspnet_routes", () => 0], ["viewstate_500", () => 0],
  ["viewstate_ok_after_500", () => 0], ["agent_ua", () => []], ["origins", () => []],
  // Threat IPs (splunk/DESIGN.md 23.3): the first blocked request, 2xx/3xx after it, and in ip:
  // sessions the requests whose address is not the recorded peer
  ["first_block", () => 0.0], ["ok_after_block", () => 0], ["forwarded", () => 0],
  // ip: sessions only: {"<cat>|<resourceId>": [requests, blocked]} (DESIGN.md 25.5), at most
  // RID_SESSION_CAP ids, the requests of further ids under "(other)"
  ["resource_ids", map],
  // CISA rule indicators (DESIGN.md 26.5): null, or cisa.SummaryAcc.toDict() of the hit requests
  ["cisa", () => null],
  // asset engagement (DESIGN.md 27): per sorted edge, a uint32 bit mask over the session's
  // non-(other) rid keys in code point order; per rid key the WAF rule labels (front requests)
  ["edge_rm", () => []], ["rid_rules", map],
  // execution metrics (schema 2, DESIGN.md 13.14): XAcc.finish(), null in schema-1 aggregates
  ["xm", () => null],
  // ARTEX marks (schema 3, design 0.1.7 6.4): MAcc.finish(), {} when none (and in older
  // aggregates); never kept in baseline state (review R6)
  ["marks", () => ({})],
];
export const AGG_FIELDS = AGG_DEFAULTS.map(([n]) => n);

/** A SessionAgg from keyword values (missing ones take the dataclass defaults) */
export function sessionAgg(kw) {
  // Object.fromEntries keeps V8 fast properties for the ~100 fields (keyed stores in a loop
  // turn the object into a dictionary; splunk/PERFORMANCE.md); the key order is the same
  const e = new Array(AGG_DEFAULTS.length);
  for (let i = 0; i < AGG_DEFAULTS.length; i++) {
    const [n, d] = AGG_DEFAULTS[i];
    if (Object.hasOwn(kw, n)) e[i] = [n, kw[n]];
    else if (d === null) throw new TypeError(`SessionAgg: missing ${n}`);
    else e[i] = [n, d()];
  }
  return Object.fromEntries(e);
}

// The JSON form (to_dict / from_dict): Maps as objects, "v" added.
const plain = (v) => (v instanceof Map ? Object.fromEntries([...v].map(([k, x]) => [k, plain(x)]))
  : Array.isArray(v) ? v.map(plain) : v && typeof v === "object" ? Object.fromEntries(Object.entries(v).map(([k, x]) => [k, plain(x)])) : v);
export function aggToDict(a) {
  const d = {};
  for (const n of AGG_FIELDS) d[n] = plain(a[n]);
  d.v = SCHEMA_VERSION;
  return d;
}
const MAP_FIELDS = new Set(AGG_DEFAULTS.filter(([, d]) => d === map).map(([n]) => n));
export function aggFromDict(d) {
  if (!SCHEMA_READ.has(d.v)) throw new Error(`SessionAgg schema version ${d.v}, expected ${SCHEMA_VERSION}`);
  const kw = {};
  for (const n of AGG_FIELDS) {
    if (!Object.hasOwn(d, n)) continue;
    let v = d[n];
    if (MAP_FIELDS.has(n)) v = new Map(Object.entries(v || {}));
    kw[n] = v;
  }
  kw.edges = (d.edges || []).map((e) => {
    const o = {};
    for (const f of EDGE_FIELDS) o[f] = f === "errors" ? new Map(Object.entries(e.errors || {})) : e[f];
    return o;
  });
  return sessionAgg(kw);
}

// ------------------------------------------------------------------------------ helpers

const DRS_FAMILY = { 911: "METHOD", 913: "SCANNER", 920: "PROTOCOL-ENF", 921: "PROTOCOL-ATT",
  930: "LFI", 931: "RFI", 932: "RCE", 933: "PHP", 934: "NODEJS", 941: "XSS", 942: "SQLI", 943: "FIX",
  944: "JAVA", 949: "BLOCKING" };

// Built at run time: esbuild writes "\u0001" raw and folds String.fromCharCode, which would
// make the bundle non-printable (build.mjs rejects that)
const SEP1 = String.fromCodePoint(1);
const RL = new Map();
/** "GROUP/ruleid" for each rule id of a verdict */
export function ruleLabels(rules, groups) {
  const ck = rules.join("\u0000") + SEP1 + groups.join("\u0000");
  let v = RL.get(ck);
  if (v) return v;
  v = [];
  for (const rid of rules) {
    let g = "";
    const head = [...rid].slice(0, 3).join("");
    const fam = isDigit(head) && Object.hasOwn(DRS_FAMILY, head) ? DRS_FAMILY[head] : null;
    if (fam) g = groups.find((x) => x.toUpperCase().startsWith(fam)) || "";
    else if (rid.startsWith("Bot")) g = groups.find((x) => x.endsWith("Bots")) || "";
    else if (rid.slice(0, 2) === "99" && isDigit(rid)) g = groups.find((x) => x.startsWith("MS-ThreatIntel")) || "";
    if (!g) {
      const rest = groups.filter((x) => x !== "BLOCKING");
      g = rest.length === 1 ? rest[0] : groups.includes("custom") ? "custom" : rest.length ? rest[0] : "?";
    }
    v.push(`${g}/${rid}`);
  }
  if (RL.size >= 4096) RL.clear();
  RL.set(ck, v);
  return v;
}

function agentHits(ua, agents) {
  if (!ua || !agents.length) return [];
  const low = lower(ua);
  return agents.filter((a) => a && low.includes(lower(a)));
}

const NETC = new Map();
function netOf(ip, asn, v4, v6) {
  if (asn) return `AS${asn}`;
  if (!ip) return "";
  const k = ip + "|" + v4 + "|" + v6;
  let v = NETC.get(k);
  if (v === undefined) {
    v = subnetOf(ip, v4, v6);
    if (NETC.size >= 262144) NETC.clear();
    NETC.set(k, v);
  }
  return v;
}

const PARAMS = new WeakMap();
function params(cfg) {
  let p = PARAMS.get(cfg);
  if (!p) {
    p = {
      bw: Number(cfg.burst_window), fw: Number(cfg.failure_window), aw: Number(cfg.agentic_window),
      ecap: Math.max(1, Math.trunc(cfg.edge_cap)), small: Math.trunc(cfg.stuffing_small_body),
      pcap: Math.trunc(cfg.profile_set_cap), agents: [...(cfg.agent_uas || [])],
      v4: Math.trunc(cfg.net_prefix_v4), v6: Math.trunc(cfg.net_prefix_v6), beacon_min: Math.trunc(cfg.beacon_min),
      cisa: cisa.forCfg(cfg), auth: cisa.authorizer(cfg),
    };
    PARAMS.set(cfg, p);
  }
  return p;
}

/** [period_s, jitter_s, periodic_share] from an edge's interval histogram (a Map b -> [n, s, ss]) */
export function intervalTiming(ivh, gaps) {
  if (!ivh || !ivh.size || gaps <= 0) return [0.0, 0.0, 0.0];
  let bestB = null, bestN = -1;
  for (const b of [...ivh.keys()].sort((a, c) => a - c)) {
    let n = 0;
    for (const x of [b - 1, b, b + 1]) if (ivh.has(x)) n += ivh.get(x)[0];
    if (n > bestN) { bestB = b; bestN = n; }
  }
  const win = [bestB - 1, bestB, bestB + 1].filter((x) => ivh.has(x)).map((x) => ivh.get(x));
  let n = 0;
  for (const w of win) n += w[0];
  const s = pySum(win.map((w) => w[1])), ss = pySum(win.map((w) => w[2]));
  const period = s / n;
  const v = ss / n - period * period;
  const jitter = v > 0 ? Math.sqrt(v) : 0.0;
  let missed = 0;
  const used = new Set([bestB - 1, bestB, bestB + 1]);
  for (const mult of [2, 3]) {
    const c = ivBucket(period * mult);
    for (const x of [c - 1, c, c + 1]) {
      if (ivh.has(x) && !used.has(x)) {
        used.add(x);
        missed += ivh.get(x)[0];
      }
    }
  }
  return [period, jitter, (n + missed) / gaps];
}

// ------------------------------------------------------------------------------ accumulators

const cmpIdNum = (a, b) => (typeof a === "bigint" || typeof b === "bigint" ? (BigInt(a) < BigInt(b) ? -1 : BigInt(a) > BigInt(b) ? 1 : 0) : a - b);

/** One (host, METHOD, route) of a session, accumulated */
export class EdgeAcc {
  constructor(r, idx, other = false) {
    if (other) {
      [this.host, this.method, this.route] = OTHER_EDGE;
      this.category = this.api = this.operation = this.sensitive = "";
      this.static = this.secret = this.login = this.script = false;
    } else {
      const f = r.flags;
      this.host = r.host; this.method = r.method; this.route = r.route;
      this.category = r.category; this.api = r.api; this.operation = r.operation;
      this.static = !!(f & B_STATIC);
      this.sensitive = r.sensitive;
      this.secret = !!(f & B_SECRET);
      this.login = !!(f & B_LOGIN);
      this.script = !!(f & B_SCRIPT);
    }
    this.idx = idx;
    this.req = this.ok = this.s2 = this.s3 = this.s4 = this.s5 = this.s0 = 0;
    this.s4013 = this.s404 = this.s429 = this.wm = this.wb = this.wt = 0;
    this.bin = this.bout = this.maxout = 0;
    this.lat_sum = this.lat_max = 0.0;
    this.first = this.last = r.ts;
    this.k = 0;
    this.mean = this.m2 = 0.0;
    this.ids = null; this.last_id = null;
    this.mono_up = this.mono_pairs = 0;
    this.qsets = null; this.qkeys = null; this.errors = null; this.ivh = null;
    this.ivh_over = 0;
    this.lfail = this.lok = 0;
    this.rks = null;               // rid keys of the requests on this edge, first-seen (assets)
  }

  add(r, late, small, through) {
    const s = r.status;
    this.req++;
    if (s >= 200 && s < 400 && !(r.waf && r.waf.blocked)) this.ok++;
    if (s === 499 || (s === 0 && !(r.flags & B_WAF_ONLY))) this.s0++;
    else if (s < 300) { if (s >= 200) this.s2++; }
    else if (s < 400) this.s3++;
    else if (s < 500) {
      this.s4++;
      if (s === 404) this.s404++;
      else if (s === 401 || s === 403) this.s4013++;
      else if (s === 429) this.s429++;
    } else this.s5++;
    const w = r.waf;
    if (w) {
      if (w.matched) this.wm++;
      if (w.blocked) this.wb++;
      if (through) this.wt++;
    }
    this.bin += r.bytes_in;
    const bo = r.bytes_out;
    this.bout += bo;
    if (bo > this.maxout) this.maxout = bo;
    const lat = r.latency_ms;
    this.lat_sum += lat;
    if (lat > this.lat_max) this.lat_max = lat;
    const ts = r.ts;
    if (!late && this.req > 1) {
      const gap = ts - this.last;
      this.k++;
      const d = gap - this.mean;
      this.mean += d / this.k;
      this.m2 += d * (gap - this.mean);
      let ivh = this.ivh;
      if (ivh === null) ivh = this.ivh = new Map();
      const b = ivBucket(gap);
      const cell = ivh.get(b);
      if (cell !== undefined) {
        cell[0]++;
        cell[1] += gap;
        cell[2] += gap * gap;
      } else if (ivh.size < IVH_BUCKETS) ivh.set(b, [1, gap, gap * gap]);
      else this.ivh_over++;
    }
    if (ts > this.last) this.last = ts;
    else if (ts < this.first) this.first = ts;
    const ids = r.ids;
    if (ids.length) {
      let st = this.ids;
      if (st === null) st = this.ids = new Set();
      if (st.size < IDS_CAP) for (const x of ids) st.add(x);
      const v = ids[0];
      if (isDigit(v)) {
        const n = intOfDigits(v);
        if (this.last_id !== null) {
          this.mono_pairs++;
          if (cmpIdNum(n, this.last_id) > 0) this.mono_up++;
        }
        this.last_id = n;
      }
    }
    const qk = r.query_keys;
    if (qk.length) {
      let qs = this.qsets;
      if (qs === null) {
        qs = this.qsets = new Set();
        this.qkeys = new Set();
      }
      if (qs.size < QSET_CAP) qs.add(qk.join("\u0000"));
      const kk = this.qkeys;
      if (kk.size < QKEYS_CAP) {
        for (const x of qk) {
          if (kk.size >= QKEYS_CAP) break;
          kk.add(x);
        }
      }
    }
    const e = r.error;
    if (e) {
      let er = this.errors;
      if (er === null) er = this.errors = new Map();
      if (er.has(e)) er.set(e, er.get(e) + 1);
      else if (er.size < EDGE_ERRORS_CAP) er.set(e, 1);
    }
    if (this.login && !READ_METHODS.has(r.method)) {
      if (LOGIN_FAIL.has(s) || (s === 200 && bo < small)) this.lfail++;
      else if (LOGIN_OK.has(s) || s === 200) this.lok++;
    }
  }

  toEdge(beaconMin) {
    const k = this.k;
    const mean = k >= 1 ? this.mean : 0.0;
    const cv = k >= 2 ? (mean > 0 ? Math.sqrt(this.m2 / k) / mean : null) : null;
    const ids = this.ids || new Set();
    let period = 0.0, jitter = 0.0, share = 0.0;
    if (this.req >= beaconMin && this.ivh && this.ivh.size) [period, jitter, share] = intervalTiming(this.ivh, k);
    return {
      host: this.host, method: this.method, route: this.route, category: this.category,
      api: this.api, operation: this.operation, static: this.static, sensitive: this.sensitive,
      secret: this.secret, login: this.login, script: this.script, requests: this.req,
      ok: this.ok, s2xx: this.s2, s3xx: this.s3, s4xx: this.s4, s5xx: this.s5, s0: this.s0,
      s401_403: this.s4013, s404: this.s404, s429: this.s429, waf_matched: this.wm,
      waf_blocked: this.wb, waf_through: this.wt, bytes_in: this.bin, bytes_out: this.bout,
      max_bytes_out: this.maxout, lat_sum: this.lat_sum, lat_max: this.lat_max,
      first: this.first, last: this.last, iv_mean: mean, iv_cv: cv, distinct_ids: ids.size,
      ids_sample: [...ids].sort(cmpStr).slice(0, 8),
      ids_monotonic: this.mono_pairs >= 2 && this.mono_up >= 0.9 * this.mono_pairs,
      qkey_sets: this.qsets ? this.qsets.size : 0,
      query_keys: [...(this.qkeys || [])].sort(cmpStr).slice(0, QKEYS_CAP),
      login_failed: this.lfail, login_ok: this.lok,
      errors: new Map([...(this.errors || new Map())].sort((a, b) => cmpStr(a[0], b[0]))),
      period_s: period, jitter_s: jitter, periodic_share: share,
    };
  }
}

/** RID_RULES_CAP rule labels per session and rid key (assets, DESIGN.md 27) */
export const RID_RULES_CAP = 256;
/** rid_rules key of {hits: n}, the rule hits beyond RID_RULES_CAP (aggregate.RULES_OVER) */
export const RULES_OVER = "\u0000";

/** EdgeAcc.rks: every rid key a request on the edge carried, first-seen order */
function edgeKey(e, k) {
  const ks = e.rks;
  if (ks === null) e.rks = [k];
  else if (!ks.includes(k)) ks.push(k);
}

/** aggregate._cap_put: d[k] += n, the `cap` smallest keys (code point). Returns the count
 * dropped: n when k is beyond them, the evicted key's count when k displaces the largest, else
 * 0 (the total dropped does not depend on the arrival order) */
export function capPutStr(d, k, n, cap) {
  const v = d.get(k);
  if (v !== undefined) { d.set(k, v + n); return 0; }
  if (d.size < cap) { d.set(k, n); return 0; }
  let m = null;
  for (const x of d.keys()) if (m === null || cmpStr(x, m) > 0) m = x;
  if (cmpStr(k, m) > 0) return n;
  const x = d.get(m);
  d.delete(m);
  d.set(k, n);
  return x;
}

/** aggregate._ioc_rank: 0..3, the CISA strength of this one record's content categories (the
 * IP roles and text mentions of listed addresses, category "ip", excluded; assets 15.1) */
function iocRank(m, r) {
  const inf = m.info(r.ioc, r.category);
  const cats = inf.cats.filter((x) => x[0] !== "ip");
  return cisa.RANK[cisa.strengthOf(cats, cats.length ? inf.clause : "")] || 0;
}

/** A FIFO with O(1) shift */
class Deque {
  constructor() { this.a = []; this.h = 0; }
  push(x) { this.a.push(x); }
  get length() { return this.a.length - this.h; }
  first() { return this.a[this.h]; }
  shift() {
    const x = this.a[this.h++];
    if (this.h > 1024 && this.h * 2 > this.a.length) { this.a = this.a.slice(this.h); this.h = 0; }
    return x;
  }
}

function slide(dq, counts, ts, key, window, best) {
  dq.push([ts, key]);
  counts.set(key, (counts.get(key) || 0) + 1);
  while (ts - dq.first()[0] > window) {
    const [, k] = dq.shift();
    const n = counts.get(k) - 1;
    if (n) counts.set(k, n); else counts.delete(k);
  }
  const n = counts.size;
  return n > best ? n : best;
}

const SEP = "\u0000";
const sigKey = (k) => k.join(SEP);

/** The accumulator behind every SessionAgg */
export class SessionAcc {
  constructor(view, start, cfg) {
    this.cfg = cfg;
    this.p = params(cfg);
    this.entity = view.entity; this.kind = view.kind; this.display = view.display;
    this.start = this.last = start;
    this.n = this.truncated = this.late = 0;
    this.c = new Map();            // "f\0value" -> count, first-seen order
    this.cn = new Array(FIELDS.length).fill(0);
    this.edges = new Map();
    this.tw = new Deque(); this.rw = new Deque(); this.rwc = new Map();
    this.fw = new Deque(); this.aw = new Deque(); this.awc = new Map();
    this.tempo = this.burst = this.fail = this.rwin = 0;
    this.joined = 0;
    this.ok = new Array(OK_FIELDS.length).fill(null);
    this.routes = new Set(); this.r404 = new Set();
    this.routes_over = this.r404_over = 0;
    this.sens = new Map(); this.sens_ok = new Set();
    this.xff_n = this.xff_bogon = 0;
    this.xff_ips = new Set(); this.dhosts = new Set(); this.threat = new Set(); this.waf_vars = new Set();
    this.attack_seen = false;
    this.s5xx_aa = this.waf_through = this.waf_through_ok = 0;
    this.bytes_in = this.bytes_out = 0;
    this.sni = this.old_tls = this.http10 = this.static_n = 0;
    this.last_ok = 0.0;
    this.scanner = false;
    this.agent = new Set();
    this.probed = false;
    this.sig = new Map();          // signature key -> [tuple, count]
    this.oksig = new Map();
    this.mot = new MotifAcc(cfg);
    this.xm = new XAcc(cfg);
    // 23.3: first block, ok after it, forwarded (ip: views), blocked requests (thin tallies)
    this.fb = 0.0; this.oab = 0; this.fwd = 0; this.nblk = 0;
    this.addr = view.kind === "ip" ? view.entity.slice(3).split("|", 1)[0] : "";
    this.rids = this.addr ? new Map() : null;
    this.rrules = null;            // rid key -> Map(WAF rule label -> front requests) (assets)
    this.rrules_over = 0;
    this.cx = null;                // cisa.SummaryAcc of the requests with indicator hits
    // marks (design 0.1.7 6.4): counted once per request - in its ip: or origin: view, or in a
    // key / user view of a request with no ip: view; never in net: copies
    this.mk = null;
    this.mk_on = !!cfg.marks_enabled && (view.kind === "ip" || view.kind === "origin" ||
      ((view.kind === "key" || view.kind === "user") && !(view.peers || []).some((x) => x.startsWith("ip:"))));
  }

  /** One request towards resource key "<cat>|<resourceId>" (RID_SESSION_CAP keys, the rest
   * under OTHER_RID): the 17-slot rid vector of DESIGN.md 27 (assets.R_*); the key used */
  rid(k, blocked, st, ok, oab, joined, wdet, ts, iocr) {
    const rids = this.rids;
    let c = rids.get(k);
    if (c === undefined) {
      if (rids.size >= RID_SESSION_CAP) { k = OTHER_RID; c = rids.get(k); }
      if (c === undefined) {
        rids.set(k, c = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        c[13] = c[14] = ts;
      }
    }
    c[0]++;
    if (blocked) c[1]++;
    if (ok) { c[2]++; if (oab) c[3]++; }
    if (joined) c[4]++;
    if (st >= 200 && st < 300) c[5]++;
    else if (st >= 300 && st < 400) c[6]++;
    else if (st === 401 || st === 403) c[7]++;
    else if (st === 404) c[8]++;
    else if (st >= 400 && st < 500) c[9]++;
    else if (st >= 500) c[10]++;
    else c[11]++;
    if (wdet) c[12]++;
    if (ts < c[13]) c[13] = ts;
    if (ts > c[14]) c[14] = ts;
    if (iocr) { c[15]++; if (iocr >= 2) c[16]++; }
    return k;
  }

  cnt(f, v, w = 1) {
    const c = this.c;
    const k = f + SEP + v;
    const n = c.get(k);
    if (n !== undefined) c.set(k, n + w);
    else if (this.cn[f] < FIELD_CAP) {
      c.set(k, w);
      this.cn[f]++;
    } else {
      const ko = f + SEP + OTHER;
      c.set(ko, (c.get(ko) || 0) + w);
    }
  }

  okAdd(f, v) {
    let s = this.ok[f];
    if (s === null) s = this.ok[f] = new Set();
    if (s.size < this.p.pcap) s.add(v);
  }

  sigCnt(k, n) {
    for (let i = 0; i < SIG_FIELDS.length; i++) {
      const f = SIG_FIELDS[i], v = k[i];
      if (v || SIG_ALWAYS.has(f)) this.cnt(f, v, n);
    }
    const tls = k[13];
    if (tls === "1.0" || tls === "1.1") this.old_tls += n;
    if (k[14] === "1.0" && BROWSERS.has(k[5])) this.http10 += n;
  }

  explode() {
    const sg = this.sig;
    this.sig = null;
    if (sg) for (const [k, n] of sg.values()) this.sigCnt(k, n);
  }

  okSig(k) {
    for (let i = 0; i < OK_SIG_FIELDS.length; i++) if (k[i]) this.okAdd(OK_SIG_FIELDS[i], k[i]);
  }

  explodeOk() {
    const osg = this.oksig;
    this.oksig = null;
    if (osg) for (const k of osg.values()) this.okSig(k);
  }

  truncate() { this.truncated++; }

  add(r, view) {
    const p = this.p;
    const ts = r.ts;
    this.n++;
    const late = ts < this.last;
    if (late) this.late++;
    else this.last = ts;
    if (r.corr && this.kind === "origin" && r.category === "app") {
      this.joined++;
      return;
    }
    if (!(this.kind === "ip" && r.corr === "exact" && r.category === "apim")) this.xm.tadd(r, ts);
    const f = r.flags, s = r.status;
    if (r.marks && this.mk_on && !(r.corr === "exact" && r.category === "apim")) {
      let mk = this.mk;
      if (mk === null) mk = this.mk = new MAcc(this.cfg.marks_ids_max);
      const w0 = r.waf;
      let back = "";
      if (this.kind === "origin") for (const [b, k] of VIA_FRONT) if (f & b) { back = k; break; }
      mk.add(r.marks, ts, r.category, r.host,
        !!(f & PAYLOAD_MASK_) || (!!w0 && w0.matched && w0.groups.some((g) => ATTACK_GROUPS.has(g))), back);
    }
    const st = f & B_STATIC;
    const route = r.route, host = r.host, method = r.method;
    const sc = statusClass(r);
    const fam = r.ua_family;
    const ip = r.socket_ip || (!(f & B_XFF) ? r.xff : "") || r.client_ip;
    if (r.ioc && p.cisa !== null && !(this.kind === "ip" && r.corr === "exact" && r.category === "apim")) {
      let cx = this.cx;
      if (cx === null) cx = this.cx = new cisa.SummaryAcc(p.cisa);
      cx.add(r.ioc, r.category, ts, p.auth.size > 0 && p.auth.test(ip, r.user, r.ua, ts));
    }
    const net = ip ? netOf(ip, r.asn, p.v4, p.v6) : "";
    const api = r.api ? `${r.api}/${r.operation}` : "";
    const k = [r.category, host, r.resource, method, sc, fam, r.ja4, ip, net, r.asn ? net : "",
      r.country, api, r.subscription, r.tls, r.http_version, r.cache, r.error,
      UNUSUAL_METHODS.has(method) ? method : ""];
    const sg = this.sig;
    if (sg !== null) {
      const sk = sigKey(k);
      const cur = sg.get(sk);
      if (cur !== undefined) cur[1]++;
      else if (sg.size < SIG_CAP) sg.set(sk, [k, 1]);
      else {
        this.explode();
        this.sigCnt(k, 1);
      }
    } else this.sigCnt(k, 1);
    this.bytes_in += r.bytes_in;
    this.bytes_out += r.bytes_out;
    const w = r.waf;
    let through = false;
    if (w) {
      for (const g of w.groups) this.cnt(F.waf_groups, g);
      for (const lab of ruleLabels(w.rules, w.groups)) this.cnt(F.waf_rules, lab);
      if (w.mode) this.cnt(F.waf_modes, w.mode);
      if (w.final_action) this.cnt(F.waf_actions, w.final_action);
      for (const x of w.custom) this.cnt(F.waf_custom, x);
      if (w.bot) this.cnt(F.bots, w.bot);
      if (w.challenge) this.cnt(F.challenges, w.challenge);
      if (w.match_vars.length && this.waf_vars.size < SMALL_SET) {
        for (const x of w.match_vars) if (this.waf_vars.size < SMALL_SET) this.waf_vars.add(x);
      }
      if (w.matched) {
        this.attack_seen = true;
        if (!w.blocked && ((s >= 200 && s < 300) || s >= 500) && w.groups.some((g) => ATTACK_GROUPS.has(g))) {
          through = true;
          this.waf_through++;
          if (s < 300) this.waf_through_ok++;
        }
      }
    }
    const blocked = !!(w && w.blocked);
    if (blocked) {
      this.nblk++;
      if (this.fb === 0.0 || ts < this.fb) this.fb = ts;
    } else if (this.fb && s >= 200 && s < 400 && ts >= this.fb) this.oab++;
    if (this.addr && this.addr !== (AFD_ONLY_CATS.includes(r.category) ? r.socket_ip : r.client_ip)) this.fwd++;
    if (f & PAYLOAD_MASK_) {
      this.attack_seen = true;
      for (const [bit, kind] of PAYLOADS) if (f & bit) this.cnt(F.payloads, kind);
    }
    if (this.attack_seen && (s >= 500 || (s === 0 && !(f & B_WAF_ONLY)))) this.s5xx_aa++;
    if (f & B_XFF) {
      this.xff_n++;
      const cip = r.category === "apim" ? r.xff : r.client_ip;
      if (this.xff_ips.size < XFF_IPS) this.xff_ips.add(cip);
      if (isBogon(cip)) this.xff_bogon++;
    }
    if (f & B_DIRECT) {
      this.cnt(F.direct, r.resource || host);
      if (this.dhosts.size < SMALL_SET) this.dhosts.add(host);
    }
    if (f & B_SNI) this.sni++;
    if (f & B_SCANNER) this.scanner = true;
    if (r.threat && this.threat.size < SMALL_SET) this.threat.add(r.threat);
    if (p.agents.length && r.ua) {
      for (const h of agentHits(r.ua, p.agents)) this.agent.add(h);
    }
    const famS = r.sensitive;
    if (famS) {
      let rs = this.sens.get(famS);
      if (rs === undefined) this.sens.set(famS, rs = new Set());
      if (rs.size < SENS_ROUTES) rs.add(route);
      if (f & B_SECRET && s >= 200 && s < 300 && this.sens_ok.size < SENS_OK) this.sens_ok.add(`${method} ${route}`);
    }
    const ekey = host + SEP + method + SEP + route;
    const edges = this.edges;
    let e = edges.get(ekey);
    let newE = false;
    if (e === undefined) {
      if (edges.size < p.ecap) { edges.set(ekey, e = new EdgeAcc(r, edges.size)); newE = true; }
      else {
        const ok2 = OTHER_EDGE.join(SEP);
        e = edges.get(ok2);
        if (e === undefined) edges.set(ok2, e = new EdgeAcc(r, edges.size, true));
      }
    }
    e.add(r, late, p.small, through);
    const ok = s >= 200 && s < 400 && !(w && w.blocked);
    if (this.rids !== null) {
      // "<cat>|<resourceId>" -> the rid vector (DESIGN.md 25.5, 27), WAF-only requests under
      // afd. An APIM row with an exact Front Door join is credited through its front request's
      // origin_rid / origin_rid2 (the two can share this session: count it once).
      const fbv = this.fb;
      const xa = r.category === "apim" && r.corr === "exact";
      let iocr = r.ioc && p.cisa !== null ? iocRank(p.cisa, r) : 0;
      // a WAF-blocked or cisa_authorized hit is never a "got through" reason (assets 15.3)
      if (iocr >= 2 && (blocked || (p.auth.size > 0 && p.auth.test(ip, r.user, r.ua, ts)))) iocr = 1;
      if (r.resource_id && !xa) {
        const k1 = this.rid(ridKey(r.category, r.resource_id), blocked, s, ok, ok && !!fbv && ts >= fbv, false,
          !!(w && w.matched) && !blocked, ts, iocr);
        edgeKey(e, k1);
        if (w && w.rules.length && k1 !== OTHER_RID) {
          let rr = this.rrules;
          if (rr === null) rr = this.rrules = new Map();
          let m = rr.get(k1);
          if (m === undefined) rr.set(k1, m = new Map());
          for (const lab of ruleLabels(w.rules, w.groups)) this.rrules_over += capPutStr(m, lab, 1, RID_RULES_CAP);
        }
      }
      if (!xa) {
        for (const orid of [r.origin_rid, r.origin_rid2]) {
          if (orid) {
            const os = r.origin_status || s;
            const okb = os >= 200 && os < 400 && !blocked;
            edgeKey(e, this.rid(orid, false, os, okb, okb && !!fbv && ts >= fbv, true, false, ts, iocr));
          }
        }
      }
    }
    if (ok) {
      if (ts > this.last_ok) this.last_ok = ts;
      if (!st) {
        let rs = this.ok[O_ROUTE];
        if (rs === null) rs = this.ok[O_ROUTE] = new Set();
        if (rs.size < p.pcap) rs.add(`${host}|${method} ${route}`);
      }
      const okK = [host, method, fam, r.ja4, net, r.country, api, sc];
      const osg = this.oksig;
      if (osg !== null) {
        const sk = sigKey(okK);
        if (!osg.has(sk)) {
          if (osg.size < SIG_CAP) osg.set(sk, okK);
          else {
            this.explodeOk();
            this.okSig(okK);
          }
        }
      } else this.okSig(okK);
    }
    if (st) this.static_n++;
    else {
      if (this.routes.size < ROUTES_CAP) this.routes.add(route);
      else if (!this.routes.has(route)) this.routes_over++;
      if (s === 404) {
        if (this.r404.size < ROUTES_CAP) this.r404.add(route);
        else if (!this.r404.has(route)) this.r404_over++;
      }
    }
    if (!late) {
      const tw = this.tw;
      tw.push(ts);
      const bw = p.bw;
      while (ts - tw.first() > bw) tw.shift();
      if (tw.length > this.tempo) this.tempo = tw.length;
      if (!st) {
        this.burst = slide(this.rw, this.rwc, ts, route, bw, this.burst);
        this.rwin = slide(this.aw, this.awc, ts, route, p.aw, this.rwin);
      }
      if (s === 401 || s === 403) {
        const fw = this.fw;
        fw.push(ts);
        while (ts - fw.first() > p.fw) fw.shift();
        if (fw.length > this.fail) this.fail = fw.length;
      }
    }
    if (view.target) this.cnt(F.targets, view.target);
    for (const x of view.peers) this.cnt(F.peers, x);
    const mot = this.mot;
    const sym = stepSymbol(r);
    mot.add(r, e.idx, sym, ts);
    if (sym !== SYM_F) this.xm.add(r, sym, ts, newE);
    if (!this.probed && (PROBE_SYMS.has(sym) || (sym === SYM_A && !READ_METHODS.has(method)))) this.probed = true;
  }

  finish(cfg = null) {
    cfg = cfg || this.cfg;
    const p = params(cfg);
    this.explode();
    this.explodeOk();
    const per = FIELDS.map(() => []);
    for (const [k, n] of this.c) {
      const i = k.indexOf(SEP);
      per[Number(k.slice(0, i))].push([k.slice(i + 1), n]);
    }
    const d = {};
    FIELDS.forEach((name, i) => { d[name] = new Map(per[i].sort((a, b) => cmpStr(a[0], b[0]))); });
    const peers = [...d.peers].sort((a, b) => (b[1] - a[1]) || cmpStr(a[0], b[0])).slice(0, PEERS_TOP);
    d.peers = new Map(peers.sort((a, b) => cmpStr(a[0], b[0])));
    const edgeAccs = [...this.edges.values()].sort((a, b) => a.idx - b.idx);
    const edges = edgeAccs.map((ea) => ea.toEdge(p.beacon_min));
    const okl = {};
    OK_FIELDS.forEach((name, i) => { okl[name] = this.ok[i] ? [...this.ok[i]].sort(cmpStr) : []; });
    let xff = new Map();
    if (this.xff_n) {
      xff = new Map([["spoofed", this.xff_n], ["client_ips", this.xff_ips.size], ["bogon", this.xff_bogon],
        ["examples", [...this.xff_ips].sort(cmpStr).slice(0, 5)]]);
    }
    const agg = sessionAgg({
      session_id: sessionId(this.entity, this.start), entity: this.entity,
      display: this.display, kind: this.kind, start: this.start, end: this.last,
      requests: this.n - this.joined, truncated: this.truncated, last_ok: this.last_ok,
      joined: this.joined,
      edges: sortedBy(edges, (e) => [-e.requests, e.host, e.method, e.route]),
      waf_vars: [...this.waf_vars].sort(cmpStr), waf_through: this.waf_through,
      waf_through_ok: this.waf_through_ok, bytes_in: this.bytes_in, bytes_out: this.bytes_out,
      burst_routes: this.burst, tempo: this.tempo, fail_burst: this.fail,
      distinct_routes: this.routes.size + this.routes_over,
      distinct_404_routes: this.r404.size + this.r404_over,
      sensitive: new Map([...this.sens].sort((a, b) => cmpStr(a[0], b[0])).map(([k, v]) => [k, [...v].sort(cmpStr)])),
      sensitive_ok: [...this.sens_ok].sort(cmpStr), s5xx_after_attack: this.s5xx_aa, xff,
      sni_mismatch: this.sni, direct_hosts: [...this.dhosts].sort(cmpStr), old_tls: this.old_tls,
      http10_browser: this.http10, threat: [...this.threat].sort(cmpStr), known_scanner: this.scanner,
      routes_window: this.rwin, static_requests: this.static_n, agent_ua: [...this.agent].sort(cmpStr),
      first_block: this.fb, ok_after_block: this.oab, forwarded: this.fwd,
      resource_ids: this.rids === null ? new Map() : new Map([...this.rids].sort((a, b) => cmpStr(a[0], b[0]))),
      cisa: this.cx !== null ? this.cx.toDict() : null,
      ...d, ...okl,
    });
    if (this.addr && this.rids.size) {
      // edge_rm: aligned with the sorted edges, bit j = the j-th non-(other) rid key
      const ki = new Map();
      for (const k of [...this.rids.keys()].sort(cmpStr)) if (k !== OTHER_RID) ki.set(k, ki.size);
      const order = sortedBy([...edges.keys()], (i) => [-edges[i].requests, edges[i].host, edges[i].method, edges[i].route]);
      agg.edge_rm = order.map((i) => {
        let m = 0;
        for (const k of edgeAccs[i].rks || []) {
          const j = ki.get(k);
          if (j !== undefined) m = (m | (1 << j)) >>> 0;
        }
        return m;
      });
      const rr = this.rrules || new Map();
      const out = [...rr].sort((a, b) => cmpStr(a[0], b[0])).map(([k, v]) => [k, new Map([...v].sort((a, b) => cmpStr(a[0], b[0])))]);
      // the rule hits the label cap dropped, under "\u0000" (it sorts first; FPRINT adds them to
      // dropped.rules_over)
      if (this.rrules_over) out.unshift([RULES_OVER, new Map([["hits", this.rrules_over]])]);
      agg.rid_rules = new Map(out);
    }
    let best = null;
    for (const e of edges) {
      if (e.requests >= p.beacon_min && e.periodic_share > 0) {
        const score = e.periodic_share * Math.log2(e.requests);
        if (best === null || score > best[0]) best = [score, e];
      }
    }
    if (best !== null) {
      const e = best[1];
      agg.period_s = e.period_s; agg.jitter_s = e.jitter_s; agg.periodic_share = e.periodic_share;
      agg.period_edge = `${e.method} ${e.route}`;
    }
    this.mot.finish(agg, edgeAccs, cfg);
    agg.xm = this.xm.finish(agg.step_head);
    // review R22: a session with an upload or web-shell signal makes all its IDs attack-like
    if (this.mk !== null) agg.marks = this.mk.finish(agg.uploads.length > 0 || agg.shell_calls > 0);
    return agg;
  }
}

/** A Sessionizer factory that builds SessionAccs with this config */
export const accFactory = (cfg) => (view, start) => new SessionAcc(view, start, cfg);

// ------------------------------------------------------------------------------ across sessions

const minBy = (entries, key) => {
  let best = null, bk = null;
  for (const e of entries) {
    const k = key(e);
    if (best === null || pyCmp(k, bk) < 0) { best = e; bk = k; }
  }
  return best;
};

/** The partition group of a session */
export function aggGroup(agg, cfg) {
  if (agg.kind === "net") return agg.entity.slice(4);
  if (agg.kind === "ip") {
    if (agg.nets.size) return minBy(agg.nets, ([k, v]) => [-v, k])[0];
    const ip = agg.entity.slice(3).split("|")[0];
    return netKey(ip, 0, cfg) || agg.entity;
  }
  return agg.entity;
}

function benignNet(agg, cfg) {
  if (agg.kind !== "net" || agg.targets.size > cfg.distributed_max_targets || agg.payloads.size) return false;
  let refused = 0;
  for (const e of agg.edges) {
    if (e.waf_matched) return false;
    refused += e.s404 + e.s401_403;
  }
  return refused === agg.requests;
}

const ipSubnet = (agg, cfg) => subnetOf(agg.entity.slice(3).split("|")[0], cfg.net_prefix_v4, cfg.net_prefix_v6);

function netSubnets(agg, cfg) {
  const out = new Set();
  for (const ip of agg.ips.keys()) if (ip !== OTHER) out.add(subnetOf(ip, cfg.net_prefix_v4, cfg.net_prefix_v6));
  out.delete("");
  return out.size ? out : new Set([agg.entity.slice(4)]);
}

function typo(agg, latest, cfg) {
  if (!benignNet(agg, cfg)) return false;
  const ips = [...agg.ips.keys()].filter((ip) => ip !== OTHER);
  if (ips.length > 1 || agg.ips.has(OTHER)) return false;
  for (const s of netSubnets(agg, cfg)) if ((latest.get(s) || 0.0) > agg.start) return true;
  return false;
}

/** drop_benign_nets for one partition group, fed in (entity, start) order */
export class NetGroupFilter {
  constructor(cfg) { this.cfg = cfg; this.latestOk = new Map(); this.held = []; }
  feed(agg) {
    if (agg.kind === "net") {
      this.held.push(agg);
      return null;
    }
    if (agg.kind === "ip" && agg.last_ok) {
      const s = ipSubnet(agg, this.cfg);
      if (agg.last_ok > (this.latestOk.get(s) || 0.0)) this.latestOk.set(s, agg.last_ok);
    }
    return agg;
  }
  endGroup() {
    const out = this.held.length ? this.held.filter((a) => !typo(a, this.latestOk, this.cfg)) : [];
    this.held = [];
    this.latestOk = new Map();
    return out;
  }
}

/** ThinNet: what the distributed marks need of a thin net: session */
export function thinNet(agg, cfg) {
  if (agg.kind !== "net" || !agg.targets.size || agg.targets.size > cfg.distributed_max_targets) return null;
  let attempts = 0;
  for (const e of agg.edges) attempts += e.login_failed + e.login_ok;
  for (const [k, n] of agg.errors) if (APIM_KEY_ERRORS.has(k) || APIM_TOKEN_ERRORS.has(k)) attempts += n;
  const mode = attempts * 2 > agg.requests ? "stuffing" : "scan";
  return { session_id: agg.session_id, start: agg.start, mode, targets: [...agg.targets.keys()].sort(cmpStr),
    ckey: agg.entity.slice(4), subnets: [...netSubnets(agg, cfg)].sort(cmpStr) };
}

/** {session_id: {mode, networks, target}} for distributed scans and stuffing runs */
export function distributedMarks(thins, cfg) {
  const by = new Map();
  for (const t of thins) {
    for (const tg of t.targets) {
      const k = t.mode + SEP + tg;
      if (!by.has(k)) by.set(k, [t.mode, tg, []]);
      by.get(k)[2].push(t);
    }
  }
  const need = Math.trunc(cfg.distributed_networks);
  const win = Number(cfg.distributed_window);
  const best = new Map();
  const keys = sortedBy([...by.values()], (x) => [x[0], x[1]]);
  for (const [mode, target, list] of keys) {
    const lst = sortedBy(list, (t) => [t.start, t.session_id]);
    const n = lst.length;
    let tot = 0;
    for (const t of lst) tot += t.subnets.length || 1;
    if (tot < need) continue;
    let lo = 0;
    const cnt = new Map();
    const los = new Array(n).fill(0), ds = new Array(n).fill(0);
    const nets = (t) => (t.subnets.length ? t.subnets : [t.ckey]);
    for (let hi = 0; hi < n; hi++) {
      const t = lst[hi];
      for (const k of nets(t)) cnt.set(k, (cnt.get(k) || 0) + 1);
      while (t.start - lst[lo].start > win) {
        for (const k of nets(lst[lo])) {
          const v = cnt.get(k) - 1;
          if (v) cnt.set(k, v); else cnt.delete(k);
        }
        lo++;
      }
      los[hi] = lo;
      ds[hi] = cnt.size >= need ? cnt.size : 0;
    }
    const dq = [];
    let dh = 0, h = 0;
    for (let i = 0; i < n; i++) {
      while (h < n && los[h] <= i) {
        while (dq.length > dh && ds[dq[dq.length - 1]] <= ds[h]) dq.pop();
        dq.push(h);
        h++;
      }
      while (dq.length > dh && dq[dh] < i) dh++;
      const d = dq.length > dh ? ds[dq[dh]] : 0;
      if (d) {
        const sid = lst[i].session_id;
        const cand = [-d, target, mode];
        if (!best.has(sid) || pyCmp(cand, best.get(sid)) < 0) best.set(sid, cand);
      }
    }
  }
  const out = new Map();
  for (const [sid, [nd, tg, m]] of best) out.set(sid, { mode: m, networks: -nd, target: tg });
  return out;
}

const ipNet = (entity, cfg) => (entity.startsWith("ip:")
  ? subnetOf(entity.slice(3).split("|")[0], cfg.net_prefix_v4, cfg.net_prefix_v6) : "");

/** The WAF-blocked (host, route) pairs of a session */
export function wafBlocks(agg, cfg) {
  if (agg.kind === "net" || agg.kind === "origin") return [];
  const net = ipNet(agg.entity, cfg);
  return agg.edges.filter((e) => e.waf_blocked && !e.static && e.host !== OTHER)
    .map((e) => ({ entity: agg.entity, net, host: e.host, route: e.route, ts: e.first }));
}

/** WAF blocks keyed by (entity, route) and (/24, route), earliest `cap` kept */
export class BlockIndex {
  constructor(cap = 1_000_000) { this.cap = cap; this.blocks = []; this.truncated = 0; this.idx = null; }
  add(b) {
    this.blocks.push(b);
    this.idx = null;
    if (this.blocks.length >= 2 * this.cap) this.trim();
  }
  trim() {
    this.blocks = sortedBy(this.blocks, (b) => [b.ts, b.entity, b.host, b.route]);
    if (this.blocks.length > this.cap) {
      this.truncated += this.blocks.length - this.cap;
      this.blocks.length = this.cap;
    }
  }
  index() {
    if (this.idx === null) {
      this.trim();
      const idx = new Map();
      const put = (k, b) => { if (!idx.has(k)) idx.set(k, []); idx.get(k).push(b); };
      for (const b of this.blocks) {
        put("e" + SEP + b.entity + SEP + b.route, b);
        if (b.net) put("n" + SEP + b.net + SEP + b.route, b);
      }
      this.idx = idx;
    }
    return this.idx;
  }
  get size() { return this.blocks.length; }

  /** COR-003 for one session */
  check(agg, cfg) {
    if (agg.kind === "net" || agg.kind === "origin" || !this.blocks.length) return [];
    const idx = this.index();
    const win = Number(cfg.waf_success_window);
    let nets;
    if (agg.kind === "ip") nets = new Set([ipNet(agg.entity, cfg)]);
    else {
      nets = new Set();
      for (const ip of agg.ips.keys()) if (ip !== OTHER) nets.add(subnetOf(ip, cfg.net_prefix_v4, cfg.net_prefix_v6));
    }
    nets.delete("");
    const found = new Map();
    for (const e of agg.edges) {
      if (!e.ok || e.static || e.host === OTHER) continue;
      const cands = [...(idx.get("e" + SEP + agg.entity + SEP + e.route) || [])];
      for (const n of [...nets].sort(cmpStr)) cands.push(...(idx.get("n" + SEP + n + SEP + e.route) || []));
      for (const b of cands) {
        if (b.host === e.host && e.category !== "app") continue;
        const tOk = e.first >= b.ts ? e.first : e.last >= b.ts ? e.last : null;
        if (tOk === null || tOk - b.ts > win) continue;
        const k = [e.route, b.host, e.host];
        const ks = k.join(SEP);
        const after = tOk - b.ts;
        if (!found.has(ks) || after < found.get(ks)[1]) found.set(ks, [k, after]);
      }
    }
    const out = sortedBy([...found.values()], ([k, a]) => [a, k])
      .map(([[r, bh, oh], a]) => ({ route: r, blocked_on: bh, ok_on: oh, after_s: pyRound(a, 3) }));
    return out.slice(0, WAF_SUCCESS_MAX);
  }
}

/** (site, via front tier, total) contributions of one session */
export function siteViaCounts(agg) {
  const out = new Map();
  if (agg.kind === "origin" && agg.entity.startsWith("origin:app/")) {
    const site = agg.entity.slice("origin:app/".length);
    const n = (agg.categories.has("app") ? agg.categories.get("app") : agg.requests) + agg.joined;
    out.set(site, [n, n]);
  }
  for (const [site, n] of agg.direct) {
    if (!out.has(site)) out.set(site, [0, 0]);
    out.get(site)[1] += n;
  }
  return [...out].sort((a, b) => cmpStr(a[0], b[0])).map(([s, [v, t]]) => [s, v, t]);
}

/** What one session contributes to the parent's cross-session work */
export function projections(agg, cfg) {
  let routes = [], uas = [], fu = [];
  if (agg.kind === "ip" || agg.kind === "key" || agg.kind === "user") {
    const rs = new Set();
    for (const r of agg.ok_routes) {
      const i = r.indexOf("|");
      if (i >= 0) rs.add(r.slice(i + 1));
    }
    routes = [...rs].sort(cmpStr);
    uas = [...agg.ok_ua_families];
    fu = [...routes.map((r) => ["route", r]), ...uas.map((u) => ["ua", u]), ...agg.ok_ja4s.map((j) => ["ja4", j])];
  }
  return { session_id: agg.session_id, start: agg.start, entity: agg.entity, thin: thinNet(agg, cfg),
    blocks: wafBlocks(agg, cfg), batch_routes: routes, batch_uas: uas, first_use: fu,
    site_via: siteViaCounts(agg) };
}

/** The parent's cross-session marks on one aggregate (parallel.apply_marks) */
export function applyMarks(agg, marks, blocks, cfg) {
  const m = marks.get(agg.session_id);
  if (m && m.distributed) agg.distributed = new Map(Object.entries(m.distributed));
  if (blocks.size) {
    const res = blocks.check(agg, cfg);
    if (res.length) agg.waf_then_success = res;
  }
  return agg;
}
