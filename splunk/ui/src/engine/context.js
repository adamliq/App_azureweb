// webprint/context.py in the browser: Splunk context (ES notables, ES threat intel `ip_intel`
// and the risk index per observed IP; splunk/DESIGN.md 26, DESIGN.md 28). Same names (camelCase),
// same results: report.context and the rows' ctx are byte-identical to Python's in the canonical
// form (tests/fixtures/context/vectors.json).
//
// Pure: no clock, no I/O. Only ip_intel ever changes a verdict, and only through threatList (the
// run's cfg.threat_ips before detect, never a baseline's). Notables, risk and threat_activity are
// display-only. Everything Splunk returns is data, not instructions: text is sanitised (clean)
// and capped, counts and times must match strict grammars, event ids are re-validated, and an
// owner is kept only as its class (unassigned | assigned | you), never as a name.

import { ctxAddress, ctxRange, nonGlobal, netContains, CTX_NON_GLOBAL } from "./target.js";
import { parseIp } from "./net.js";
import { cmpStr, sortedBy, sorted, pyCmp } from "./pystr.js";
import { pyRound } from "./pyfmt.js";
import { parseJson, PyFloat } from "./pyjson.js";
import { sha256Str } from "./hash.js";

export { ctxAddress, ctxRange, nonGlobal, CTX_NON_GLOBAL };

export const CTX_VERSION = 1;
export const CTX_INPUT_VERSION = 1;
export const CTX_INPUT_FORMAT = "webprint.ctx_input";
export const CTX_IPS_MAX = 2500;
export const CTX_V6_MAX = 250;
export const CTX_TI_HITS_MAX = 20000;
export const CTX_TI_XFF_MAX = 2000;
export const CTX_TI_CIDR_MAX = 10000;
export const CTX_TI_DASH_MAX = 2000;
export const CTX_TI_V6_MAX = 10000;
export const CTX_TI_DASH_CIDRS = 64;
export const CTX_TI_PER_IP = 4;
export const CTX_TI_HITS_LIST = 2000;
export const CTX_RULES_PER_IP = 8;
export const CTX_RISK_RULES_PER_IP = 5;
export const CTX_RULES_TOP = 32;
export const CTX_EXCLUDED_LIST = 8;
export const CTX_GUARD_ROWS = 50000;
export const CTX_GUARD_RANGE_MIN = 256;
export const CTX_GUARD_TOTAL_MIN = 500;
export const CTX_NEAR_S = 3600;
export const CTX_SHARED_SESSIONS = 20;
export const CTX_TEXT = 256;
export const CTX_NAME = 128;
export const CTX_DISPLAY_MIN_PREFIX = Object.freeze({ 4: 8, 6: 32 });
export const CTX_INPUT_MAX_BYTES = 64 << 20;
export const CTX_INPUT_MAX_ROWS = 200000;
export const CTX_RECENT_S = 3600;

export const ROLES = Object.freeze(["client", "socket", "xff", "signin", "audit", "kv", "graph"]);
const CONN = ["client", "socket"];
const SIDE_OF = { src: "src", src_ip: "src", threat_object: "src", dest: "dest", dest_ip: "dest",
  risk_object: "object", all_risk_objects: "object" };
const RISK_SIDE_OF = { risk_object: "object", threat_object: "threat", src: "threat", src_ip: "threat" };
export const STATUSES = Object.freeze(["ok", "partial", "not_available", "error", "off"]);
export const REASONS = Object.freeze(["disabled", "no_es", "no_macro", "no_lookup", "not_shared", "no_index",
  "no_access", "empty", "session_expired", "timeout", "interrupted", "too_large", "error", "not_splunk"]);
export const PARTIAL_ORDER = Object.freeze(["failed", "truncated", "warnings", "lookback_clamped",
  "too_broad_effect", "guard_truncated", "lookup_filter_ignored", "read_truncated", "noterm"]);
export const OWNER_CLASSES = Object.freeze(["unassigned", "assigned", "you"]);
export const SOURCES = Object.freeze(["ti", "notables", "risk", "threat_activity"]);
export const REMOVED_SETTINGS = Object.freeze(["owners", "ir_link", "namespace"]);

const WS = " \t\n\r\f\v";
const TRIM = /^[ \t\n\r\f\v]+|[ \t\n\r\f\v]+$/g;
const STRIP = new Set([0x00ad, 0x061c, 0x180e, 0x2028, 0x2029, 0xfeff]);
for (const [a, b] of [[0x200b, 0x2010], [0x202a, 0x202f], [0x2060, 0x2065], [0x2066, 0x206a]]) for (let c = a; c < b; c++) STRIP.add(c);
export const EVENT_ID_RE = /^[A-Za-z0-9._:@-]{1,200}$/;
const INT_RE = /^[0-9]{1,12}$/;
const TIME_RE = /^[0-9]{1,12}(?:\.[0-9]{1,6})?$/;
const SCORE_RE = /^-?[0-9]{1,12}(?:\.[0-9]{1,6})?$/;
const WEIGHT_RE = /^-?[0-9]{1,6}(?:\.0{1,6})?$/;
const FIELD_RE = /^[A-Za-z][A-Za-z0-9_]{0,63}$/;
const HOUR_RE = /^[0-9]{1,8}$/;
const BENIGN_RE = /benign|false.?positive/;

const isObj = (v) => v !== null && typeof v === "object" && !Array.isArray(v) && !(v instanceof PyFloat);
const has = (o, k) => isObj(o) && Object.prototype.hasOwnProperty.call(o, k);
const get = (o, k) => (has(o, k) ? o[k] : undefined);
const isNum = (v) => typeof v === "number" || v instanceof PyFloat;
const numOf = (v) => (v instanceof PyFloat ? v.v : v);
const pyTrim = (s) => s.replace(TRIM, "");

// ------------------------------------------------------------------------------ values (6.3)

/** context.clean: sanitised, collapsed, capped (code points) text, or null */
export function clean(s, cap) {
  if (typeof s !== "string") return null;
  let out = "";
  for (const ch of s) {
    const o = ch.codePointAt(0);
    if (WS.includes(ch)) out += " ";
    else if (o < 0x20 || (o >= 0x7f && o <= 0x9f) || (o >= 0xd800 && o <= 0xdfff) || STRIP.has(o)) continue;
    else if ((o >= 0xfdd0 && o <= 0xfdef) || (o & 0xfffe) === 0xfffe) continue;
    else out += ch;
  }
  let t = out.replace(/ +/g, " ").replace(/^ +| +$/g, "");
  if (!t) return null;
  const cps = Array.from(t);
  if (cps.length > cap) t = cps.slice(0, cap - 1).join("").replace(/ +$/, "") + "\u2026";
  return t;
}

/** context.weight: a TI weight 0..100 or null */
export function weight(v) {
  if (v === null || v === undefined || typeof v === "boolean") return null;
  let x;
  if (isNum(v)) {
    const n = numOf(v);
    if (!Number.isFinite(n) || !Number.isInteger(n)) return null;
    x = n;
  } else if (typeof v === "bigint") x = v > 100n ? 100 : v < 0n ? 0 : Number(v);
  else if (typeof v === "string") {
    const s = pyTrim(v);
    if (!WEIGHT_RE.test(s)) return null;
    x = Number(s.split(".")[0]);
  } else return null;
  return Math.max(0, Math.min(100, x)) + 0;
}

/** context.count: a non-negative integer below 10^12 or null */
export function count(v) {
  if (typeof v === "boolean") return null;
  if (typeof v === "number") return Number.isInteger(v) && v >= 0 && v < 1e12 ? v : null;
  if (typeof v === "string" && INT_RE.test(v)) return Number(v);
  return null;
}

/** context.tval: an epoch time (float) or null */
export function tval(v) {
  if (typeof v === "boolean") return null;
  if (isNum(v)) { const n = numOf(v); return Number.isFinite(n) && n >= 0 && n < 1e12 ? n : null; }
  if (typeof v === "string" && TIME_RE.test(v)) return Number(v);
  return null;
}

/** context.score: a risk score, 0 for empty, null for anything else */
export function score(v) {
  if (typeof v === "boolean") return null;
  if (isNum(v)) { const n = numOf(v); return Number.isFinite(n) && Math.abs(n) < 1e12 ? n : null; }
  if (typeof v === "string" && SCORE_RE.test(v)) return Number(v);
  if (v === null || v === undefined || v === "") return 0;
  return null;
}

/** context.mv: a Splunk multivalue as a list of strings */
export function mv(v) {
  if (v === null || v === undefined) return [];
  if (Array.isArray(v)) return v.filter((x) => typeof x === "string");
  return typeof v === "string" ? [v] : [];
}

/** ASCII-only case folding */
export const fold = (s) => s.replace(/[A-Z]/g, (c) => c.toLowerCase());

/** context.rule_match: ASCII case-fold, a trailing * is a prefix match */
export function ruleMatch(patterns, ...names) {
  for (const p of patterns) {
    const q = fold(p);
    for (const n of names) {
      if (n === null || n === undefined) continue;
      const f = fold(n);
      if ((q.endsWith("*") && f.startsWith(q.slice(0, -1))) || f === q) return true;
    }
  }
  return false;
}

/** (version, int) of an address */
export function ipkey(a) {
  const x = parseIp(a);
  return [x.v, BigInt(x.n)];
}
const netkey = (n) => [n.v, n.n, n.p];
const byIp = (arr) => sortedBy(arr, ipkey);
const addrNet = (a) => { const x = parseIp(a); return { v: x.v, n: BigInt(x.n) }; };

// ------------------------------------------------------------------------------ settings (8)

export const DEFAULTS = Object.freeze({
  enabled: false, ti_mode: "feed", notables: true, risk: true, threat_activity: false,
  lookback_days: 90, notable_fields: ["src", "src_ip", "dest", "dest_ip", "risk_object", "threat_object"],
  risk_fields: ["risk_object", "threat_object"], exclude_rules: ["webprint*"],
  ti_derived_rules: ["Threat - Threat Activity Detected*", "Threat Activity Detected*",
    "Threat - Threat List Activity*", "Threat - Threat Intelligence*"],
  notable_mode: "auto", max_ips: 2500, chunk: 250, concurrency: 2,
  cache_ttl_s: 900, include_private: false, ti_min_prefix_v4: 16, ti_min_prefix_v6: 32,
  ti_min_weight: 1, ti_max_age_days: 0, ti_guard: true, ti_xff: true, targeted: true,
});
export const RANGES = Object.freeze({ lookback_days: [1, 365], max_ips: [1, 2500], chunk: [50, 500],
  concurrency: [1, 3], cache_ttl_s: [0, 86400], ti_min_prefix_v4: [8, 32], ti_min_prefix_v6: [32, 128],
  ti_min_weight: [0, 100], ti_max_age_days: [0, 3650] });
const BOOLS = ["enabled", "notables", "risk", "threat_activity", "include_private", "ti_guard", "ti_xff", "targeted"];
const ENUMS = { ti_mode: ["feed", "display", "off"], notable_mode: ["auto", "macro", "raw"] };
const LISTS = { notable_fields: [1, 12], risk_fields: [1, 6] };
const PATS = { exclude_rules: 64, ti_derived_rules: 64 };
export const SETTINGS_ERRORS = Object.freeze(["type", "enum", "range", "length", "field", "duplicate", "pattern"]);
export const SEARCH_SETTINGS = Object.freeze(["ti_mode", "notables", "risk", "threat_activity", "lookback_days",
  "notable_fields", "risk_fields", "notable_mode", "max_ips", "chunk", "include_private", "targeted"]);

/** A field name that may reach SPL (3.2) */
export const fieldOk = (x) => typeof x === "string" && FIELD_RE.test(x) && !fold(x).startsWith("wp_");

const cpLen = (s) => Array.from(s).length;

/** context.settings_from_dict: {settings, errors {key: code}, dropped [unknown keys, sorted]} */
export function settingsFromDict(d) {
  const s = JSON.parse(JSON.stringify(DEFAULTS));
  const errors = {};
  const src = isObj(d) ? d : {};
  const keys = Object.keys(src);
  const dropped = sorted(keys.filter((k) => !has(DEFAULTS, k)));
  for (const k of keys) {
    if (!has(DEFAULTS, k)) continue;
    const v = src[k];
    if (BOOLS.includes(k)) {
      if (typeof v === "boolean") s[k] = v; else errors[k] = "type";
    } else if (ENUMS[k]) {
      if (ENUMS[k].includes(v)) s[k] = v; else errors[k] = "enum";
    } else if (RANGES[k]) {
      const [lo, hi] = RANGES[k];
      if (typeof v === "number" && Number.isInteger(v) && v >= lo && v <= hi) s[k] = v; else errors[k] = "range";
    } else if (LISTS[k]) {
      const [lo, hi] = LISTS[k];
      if (!Array.isArray(v) || v.length < lo || v.length > hi) errors[k] = "length";
      else if (!v.every(fieldOk)) errors[k] = "field";
      else if (new Set(v).size !== v.length) errors[k] = "duplicate";
      else s[k] = [...v];
    } else if (PATS[k]) {
      if (!Array.isArray(v) || v.length > PATS[k]) errors[k] = "length";
      else if (!v.every((x) => typeof x === "string" && cpLen(x) >= 1 && cpLen(x) <= 128 && clean(x, 129) === x
        && !Array.from(x).slice(0, -1).includes("*"))) errors[k] = "pattern";
      else s[k] = [...v];
    }
  }
  return { settings: s, errors, dropped };
}

/** The warnings for keys dropped from a stored or imported settings object */
export function settingsWarnings(dropped) {
  return dropped.map((k) => (REMOVED_SETTINGS.includes(k) ? `setting '${k}' is no longer supported and was dropped`
    : `unknown setting ${JSON.stringify(clean(k, 64))} was dropped`));
}

// ------------------------------------------------------------------------------ scope (6.2)

const cfgGet = (cfg, k) => (cfg === null || cfg === undefined ? undefined : cfg instanceof Map ? cfg.get(k) : cfg[k]);

function parseNetLoose(e) {
  if (typeof e !== "string") return null;
  const [a, p] = e.split("/");
  const x = parseIp(a);
  if (!x) return null;
  const bits = x.v === 4 ? 32 : 128;
  let plen = bits;
  if (p !== undefined) {
    if (!/^[0-9]+$/.test(p) || Number(p) > bits) return null;
    plen = Number(p);
  }
  const s = BigInt(bits - plen);
  return { v: x.v, n: (BigInt(x.n) >> s) << s, p: plen };
}

/** context.scope: {ips, stats} of the addresses the post-pass looks up */
export function scope(report, cfg, settings) {
  const rows = report?.ips?.rows || [];
  const infra = [];
  for (const key of ["afd_backend", "trusted_proxies", "apim_vips"]) {
    for (const e of cfgGet(cfg, key) || []) { const n = parseNetLoose(e); if (n) infra.push(n); }
  }
  const st = { rows: rows.length, invalid: 0, non_global: 0, infra: 0, v6_skipped: 0 };
  const cand = [];
  for (const r of rows) {
    const a = ctxAddress(r.ip);
    if (a === null || a !== r.ip) { st.invalid++; continue; }
    if (!settings.include_private && nonGlobal(a)) { st.non_global++; continue; }
    const x = addrNet(a);
    if (infra.some((n) => netContains(n, x))) { st.infra++; continue; }
    cand.push(r);
  }
  const ord = sortedBy(cand, (r) => [-((r.anomalies || 0) > 0 ? 1 : 0),
    -(r.max_risk !== null && r.max_risk !== undefined ? r.max_risk : -1), -(r.requests || 0), r.ip]);
  const out = [];
  let v6 = 0;
  for (const r of ord) {
    if (out.length >= settings.max_ips) break;
    if (r.ip.includes(":")) {
      if (v6 >= CTX_V6_MAX) { st.v6_skipped++; continue; }
      v6++;
    }
    out.push(r.ip);
  }
  st.cap = settings.max_ips;
  st.ips = out.length;
  return { ips: out, stats: st };
}

export const scopeDigest = (ips) => sha256Str(ips.join("\n"));

// ------------------------------------------------------------------------------ TI (6.4)

function feedOf(lip, k, d, w, x, t) {
  return { lip, k: clean(typeof k === "string" ? k : null, CTX_NAME), d: clean(typeof d === "string" ? d : null, CTX_TEXT),
    w: weight(w), x: typeof x === "string" && ["1", "true"].includes(fold(pyTrim(x))), t: tval(t) };
}

function first(v) {
  const vals = sorted(mv(v));
  if (!vals.length) return [null, 0];
  return [vals[0], vals.length - 1];
}

function feedDrop(f, settings, fetchedAt) {
  if (f.x) return "disabled";
  if (settings.ti_max_age_days && f.t !== null && f.t < fetchedAt - settings.ti_max_age_days * 86400) return "expired";
  if ((f.w === null ? 1 : f.w) < settings.ti_min_weight) return "low_weight";
  return null;
}

const sortedObj = (m) => Object.fromEntries([...m.entries()].sort((a, b) => cmpStr(a[0], b[0])));

/** context.ti_parse: {hits: Map, ranges, rejected, truncated} */
export function tiParse(ti, settings, fetchedAt) {
  const rej = new Map();
  const bump = (k, n = 1) => rej.set(k, (rej.get(k) || 0) + n);
  const hits = new Map();
  for (const row of get(ti, "exact") || []) {
    if (!isObj(row)) { bump("bad_row"); continue; }
    const a = get(row, "wp_ip");
    if (typeof a !== "string" || ctxAddress(a) !== a) { bump("invalid"); continue; }
    const n = count(get(row, "n"));
    if (n === null) { bump("bad_row"); continue; }
    const roles = sorted([...new Set(mv(get(row, "roles")).filter((r) => ROLES.includes(r)))]);
    const feeds = [];
    if (has(row, "wp_r")) {
      for (const js of mv(row.wp_r)) {
        let o;
        try { o = parseJson(js); } catch { bump("bad_row"); continue; }
        if (!isObj(o)) { bump("bad_row"); continue; }
        feeds.push(feedOf(get(o, "l"), get(o, "k"), get(o, "d"), get(o, "w"), get(o, "x"), get(o, "t")));
      }
    } else {
      const [k] = first(get(row, "wp_tk"));
      const [d, dd] = first(get(row, "wp_d"));
      const [w, dw] = first(get(row, "wp_w"));
      const [lip] = first(get(row, "wp_lip"));
      const [x] = first(get(row, "wp_x"));
      const [t] = first(get(row, "wp_t"));
      if (dd || dw) bump("multivalue", Math.max(dd, dw));
      feeds.push(feedOf(lip, k, d, w, x, t));
    }
    if (!hits.has(a)) hits.set(a, { roles: new Set(), n: 0, feeds: [] });
    const h = hits.get(a);
    for (const r of roles) h.roles.add(r);
    h.n = Math.max(h.n, n);
    h.feeds.push(...feeds);
  }
  const outHits = new Map();
  for (const [a, h] of hits) {
    const keep = [];
    for (const f of h.feeds) {
      if (ctxAddress(typeof f.lip === "string" ? f.lip : null) !== a) { bump("not_exact"); continue; }
      if (f.k === null) { bump("invalid"); continue; }
      const why = feedDrop(f, settings, fetchedAt);
      if (why) { bump(why); continue; }
      keep.push(f);
    }
    const byk = new Map();
    for (const f of sortedBy(keep, (f) => [f.k, f.d || "", f.w === null ? -1 : f.w])) {
      if (byk.has(f.k)) byk.get(f.k).dup++;
      else byk.set(f.k, { k: f.k, d: f.d, w: f.w, dup: 0 });
    }
    if (!byk.size) continue;
    if (nonGlobal(a)) { bump("non_global"); continue; }
    const roles = sorted([...h.roles]);
    const kind = roles.some((r) => CONN.includes(r)) ? "conn" : roles.includes("xff") ? "xff" : "extra";
    outHits.set(a, { roles, n: h.n, kind, feeds: sorted([...byk.keys()]).map((k) => byk.get(k)) });
  }
  let ranges = [];
  const seen = new Set();
  const caps = { cidr: CTX_TI_CIDR_MAX, dash: CTX_TI_DASH_MAX, v6: CTX_TI_V6_MAX };
  const nkind = { cidr: 0, dash: 0, v6: 0 };
  const trunc = new Map();
  let mp = { 4: settings.ti_min_prefix_v4, 6: settings.ti_min_prefix_v6 };
  if (settings.ti_mode === "display") mp = { ...CTX_DISPLAY_MIN_PREFIX };
  for (const row of get(ti, "ranges") || []) {
    if (!isObj(row)) { bump("bad_row"); continue; }
    const ip = get(row, "ip");
    const kind = typeof ip === "string" && ip.includes("-") ? "dash" : typeof ip === "string" && ip.includes("/") ? "cidr" : "v6";
    nkind[kind]++;
    if (nkind[kind] > caps[kind]) { trunc.set(kind, true); continue; }
    const r = ctxRange(ip, mp);
    if (r.why) { bump(r.why); continue; }
    const f = feedOf(null, get(row, "threat_key"), get(row, "description"), get(row, "weight"), get(row, "disabled"), get(row, "time"));
    if (f.k === null) { bump("invalid"); continue; }
    const why = feedDrop(f, settings, fetchedAt);
    if (why) { bump(why); continue; }
    for (const [text, net] of r.ents) {
      const key = text + "\u0000" + f.k;
      if (seen.has(key)) { bump("duplicate"); continue; }
      seen.add(key);
      ranges.push({ entry: text, net, k: f.k, d: f.d, w: f.w, kind });
    }
  }
  ranges = sortedBy(ranges, (r) => [netkey(r.net), r.k]);
  const tr = get(ti, "truncated");
  for (const k of ["exact", "xff", "read"]) if (isObj(tr) && get(tr, k) === true) trunc.set(k, true);   // a flag is a JSON true (F7)
  return { hits: outHits, ranges, rejected: sortedObj(rej), truncated: sortedObj(trunc) };
}

// addrNet memo (pure; bounded): the guard and build test every window address against every
// range, so parsing each address once keeps build within its budget (design ctx 14.5)
const NETS = new Map();
const netOf = (a) => {
  let x = NETS.get(a);
  if (x === undefined) { if (NETS.size >= 200000) NETS.clear(); x = addrNet(a); NETS.set(a, x); }
  if (x.v === 4 && x.f === undefined) x.f = Number(x.n);
  return x;
};
// IPv4 in exact Number arithmetic (values < 2^32); IPv6 through netContains (BigInt)
const V4 = new WeakMap();
const contains = (net, a) => {
  const x = netOf(a);
  if (net.v !== x.v) return false;
  if (net.v !== 4) return netContains(net, x);
  let k = V4.get(net);
  if (k === undefined) { const d = 2 ** (32 - net.p); k = [d, Math.floor(Number(net.n) / d)]; V4.set(net, k); }
  return Math.floor(x.f / k[0]) === k[1];
};

/** context.guard: {fed, info} of the parsed ranges (6.4 step 4) */
export function guard(parsed, ti, settings) {
  const rngs = parsed.ranges;
  const info = { window_total: count(get(ti, "window_total")) || 0, truncated: false, dropped: [], range_effect: 0, total_dropped: false };
  if (!settings.ti_guard || !rngs.length) return { fed: rngs, info };
  const g = isObj(get(ti, "guard")) ? ti.guard : {};
  if (get(g, "truncated") === true) { info.truncated = true; return { fed: [], info }; }
  const addrs = byIp([...new Set((get(g, "rows") || []).filter(isObj).map((x) => get(x, "wp_ip"))
    .filter((a) => typeof a === "string" && ctxAddress(a) === a))]);
  const wt = info.window_total;
  const perMax = Math.max(CTX_GUARD_RANGE_MIN, Math.floor(wt / 100));
  let fed = [];
  const union = new Set();
  const eff = new Map();
  // addrs is sorted by (version, int): an IPv4 range's matches are one contiguous run, found by
  // binary search (the same list, in the same order, as addrs.filter(contains))
  const f4 = [];
  for (const a of addrs) { const x = netOf(a); if (x.v !== 4) break; f4.push(x.f); }
  const lower = (t) => { let lo = 0, hi = f4.length; while (lo < hi) { const m = (lo + hi) >> 1; if (f4[m] < t) lo = m + 1; else hi = m; } return lo; };
  const matches = (net) => {
    if (net.v !== 4) return addrs.filter((a) => contains(net, a));
    const d = 2 ** (32 - net.p), start = Math.floor(Number(net.n) / d) * d;
    return addrs.slice(lower(start), lower(start + d));
  };
  for (const r of rngs) if (!eff.has(r.entry)) eff.set(r.entry, matches(r.net));
  for (const r of rngs) {
    const m = eff.get(r.entry);
    if (m.length > perMax) { info.dropped.push([r.entry, m.length]); continue; }
    fed.push(r);
    for (const a of m) union.add(a);
  }
  const only = [...union].filter((a) => !parsed.hits.has(a));
  info.range_effect = only.length;
  if (only.length > Math.floor(wt * 5 / 100) && only.length >= CTX_GUARD_TOTAL_MIN) {
    info.total_dropped = true;
    const tm = new Map();
    for (const r of fed) tm.set(r.entry, eff.get(r.entry).length);
    const top = sortedBy([...tm.entries()], (x) => [-x[1], x[0]]);
    info.dropped.push(...top.slice(0, 5).map(([e, n]) => [e, n]));
    fed = [];
  }
  const dd = new Map();
  for (const [e, n] of info.dropped) dd.set(e, n);
  info.dropped = sortedBy([...dd.keys()], (e) => [-dd.get(e), e]).map((e) => [e, dd.get(e)]).slice(0, 16);
  return { fed, info };
}

/** context.threat_list: {list (the run's cfg.threat_ips), stats} */
export function threatList(ctxInput, statik, settings = null) {
  settings = settings || settingsFromDict(get(ctxInput, "settings") || {}).settings;
  const ti = isObj(get(ctxInput, "ti")) ? ctxInput.ti : {};
  const lst = [...statik];
  const present = new Set(lst);
  const st = { static: lst.length, exact: 0, xff: 0, ranges: 0, skipped_dup: 0 };
  if (settings.ti_mode !== "feed" || !["ok", "partial"].includes(get(ti, "status")) || get(ti, "mode") !== "feed") {
    Object.assign(st, { entries: lst.length, sha256: null, fed: false });
    return { list: lst, stats: st };
  }
  const p = tiParse(ti, settings, tval(get(ctxInput, "fetched_at")) || 0);
  const { fed: fedRanges } = guard(p, ti, settings);
  const ex = sortedBy([...p.hits.keys()].filter((a) => p.hits.get(a).kind === "conn" || (p.hits.get(a).kind === "xff" && settings.ti_xff)),
    (a) => [p.hits.get(a).kind === "conn" ? 0 : 1, ipkey(a)]);
  let nx = 0;
  let exactEntries = [];
  for (const a of ex) {
    if (p.hits.get(a).kind === "xff") { nx++; if (nx > CTX_TI_XFF_MAX) continue; }
    exactEntries.push(a);
  }
  exactEntries = byIp(exactEntries);
  for (const a of exactEntries) {
    if (present.has(a)) { st.skipped_dup++; continue; }
    present.add(a);
    lst.push(a);
    st[p.hits.get(a).kind === "xff" ? "xff" : "exact"]++;
  }
  for (const r of fedRanges) {
    if (present.has(r.entry)) { st.skipped_dup++; continue; }
    present.add(r.entry);
    lst.push(r.entry);
    st.ranges++;
  }
  st.entries = lst.length;
  st.sha256 = sha256Str(lst.join("\n"));
  st.fed = true;
  return { list: lst, stats: st };
}

// ------------------------------------------------------------------------------ build (6.5)

const r2 = (x) => pyRound(x, 2);

function status(src, extraPartial) {
  let s = get(src, "status");
  s = STATUSES.includes(s) ? s : "error";
  let reason = REASONS.includes(get(src, "reason")) ? src.reason : null;
  if (["not_available", "error", "off"].includes(s) && reason === null) reason = s === "error" ? "error" : s === "off" ? "disabled" : "error";
  const set = new Set([...mv(get(src, "partial")).filter((x) => PARTIAL_ORDER.includes(x)), ...extraPartial]);
  let pr = sortedBy([...set], (x) => PARTIAL_ORDER.indexOf(x));
  if (s === "ok" && pr.length) s = "partial";
  if (s !== "ok" && s !== "partial") pr = [];
  const msg = typeof get(src, "message") === "string" ? clean(src.message, 300) : null;
  return [s, s !== "ok" && s !== "partial" ? reason : null, msg, pr];
}

function signalsByAddr(report) {
  const out = new Map();
  for (const a of report.anomalies || []) {
    if (a.kind !== "ip") continue;
    const addr = (a.entity || "").slice(3).split("|")[0];
    for (const s of a.signals || []) {
      if (!out.has(addr)) out.set(addr, []);
      out.get(addr).push([Math.trunc(Number(s.severity ?? 0)), s.kind ?? ""]);
    }
  }
  return out;
}

const srcOf = (ci, name) => (isObj(get(ci, name)) ? ci[name] : { status: "off", reason: "disabled" });
const minOf = (xs) => (xs.length ? xs.reduce((a, b) => (b < a ? b : a)) : null);
const maxOf = (xs) => (xs.length ? xs.reduce((a, b) => (b > a ? b : a)) : null);
const sum = (xs) => xs.reduce((a, b) => a + b, 0);

/**
 * context.build: {context, rows: Map ip -> ctx} of a report and a context input, or null
 * without one. Throws Error("not a context input" | "invalid settings in context input" |
 * "context input was fetched for another report").
 */
export function build(report, ctxInput, cfg) {
  if (ctxInput === null || ctxInput === undefined) return null;
  if (!isObj(ctxInput) || get(ctxInput, "format") !== CTX_INPUT_FORMAT || get(ctxInput, "version") !== CTX_INPUT_VERSION) throw new Error("not a context input");
  const { settings, errors } = settingsFromDict(get(ctxInput, "settings") || {});
  if (Object.keys(errors).length) throw new Error("invalid settings in context input");
  const { ips: sc, stats: scSt } = scope(report, cfg, settings);
  const given = get(ctxInput, "scope_ips") || [];
  if (!Array.isArray(given) || given.length !== sc.length || given.some((x, i) => x !== sc[i])) throw new Error("context input was fetched for another report");
  const insc = new Set(sc);
  const rowsByIp = new Map((report?.ips?.rows || []).map((r) => [r.ip, r]));
  const sig = signalsByAddr(report);
  const fetched = tval(get(ctxInput, "fetched_at")) || 0;
  let win = get(ctxInput, "window");
  if (!Array.isArray(win) || win.length !== 2) win = [0, 0];
  const w0 = tval(win[0]) || 0, w1 = tval(win[1]) || 0;
  const lb = settings.lookback_days;
  const reqEarliest = Math.floor(w0) - lb * 86400;
  const ips = new Map();
  const slot = (a) => { if (!ips.has(a)) ips.set(a, {}); return ips.get(a); };

  // ---- TI
  const ti = srcOf(ctxInput, "ti");
  let [tst, treason, tmsg, tpr] = status(ti, []);
  const tiOut = { status: tst, reason: treason, message: tmsg, partial: tpr, mode: settings.ti_mode };
  const tiOk = tst === "ok" || tst === "partial";
  if (tiOk) {
    const p = tiParse(ti, settings, fetched);
    const feed = settings.ti_mode === "feed" && get(ti, "mode") === "feed";
    const ginfo = feed ? guard(p, ti, settings).info : null;
    const tl = threatList(ctxInput, cfgGet(cfg, "threat_ips") || [], settings).stats;
    let fedSet = new Set();
    if (feed) fedSet = new Set(threatList(ctxInput, [], settings).list);
    const extra = [];
    if (Object.keys(p.truncated).length) extra.push(p.truncated.read ? "read_truncated" : "truncated");
    if (ginfo && (ginfo.dropped.length || ginfo.total_dropped)) extra.push("too_broad_effect");
    if (ginfo && ginfo.truncated) extra.push("guard_truncated");
    const lk = get(ti, "lookup");
    if (isObj(lk) && get(lk, "filter") === true && get(ti, "variant") === "C") extra.push("lookup_filter_ignored");
    [tst, treason, tmsg, tpr] = status(ti, extra);
    const nk = { cidr: 0, dash: 0, v6: 0 };
    for (const r of p.ranges) nk[r.kind]++;
    const hv = [...p.hits.values()];
    Object.assign(tiOut, {
      status: tst, partial: tpr, variant: ["A2", "C"].includes(get(ti, "variant")) ? ti.variant : null,
      exact_hits: hv.filter((h) => h.kind === "conn").length, xff_hits: hv.filter((h) => h.kind === "xff").length,
      extras_only: hv.filter((h) => h.kind === "extra").length,
      ranges: nk, rejected: p.rejected, truncated: p.truncated,
      guard: ginfo === null ? null : { window_total: ginfo.window_total, range_effect: ginfo.range_effect, truncated: ginfo.truncated,
        total_dropped: ginfo.total_dropped, dropped: ginfo.dropped },
      feed: !feed ? null : { static: tl.static, exact: tl.exact, xff: tl.xff, ranges: tl.ranges, entries: tl.entries,
        skipped_dup: tl.skipped_dup, sha256: tl.sha256 },
    });
    const entriesFor = (a) => {
      const ents = [];
      const h = p.hits.get(a);
      if (h) for (const f of h.feeds) ents.push({ entry: a, threat_key: f.k, description: f.d, weight: f.w, fed: fedSet.has(a) });
      for (const r of p.ranges) {
        if (contains(r.net, a)) ents.push({ entry: r.entry, threat_key: r.k, description: r.d, weight: r.w, fed: fedSet.has(r.entry) });
      }
      return ents;
    };
    for (const a of sc) {
      const ents = entriesFor(a);
      if (ents.length) {
        const ws = ents.map((e) => e.weight).filter((w) => w !== null);
        const h = p.hits.get(a);
        slot(a).ti = { entries: ents.slice(0, CTX_TI_PER_IP), more: Math.max(0, ents.length - CTX_TI_PER_IP),
          w: maxOf(ws), fed: ents.some((e) => e.fed), seen_in: h ? h.roles : [] };
      }
    }
    const korder = { conn: 0, xff: 1 };
    const hl = [];
    for (const a of sortedBy([...p.hits.keys()], (a) => [korder[p.hits.get(a).kind] ?? 2, ipkey(a)])) {
      const h = p.hits.get(a);
      const row = rowsByIp.get(a);
      const ws = h.feeds.map((f) => f.w).filter((w) => w !== null);
      const att = row !== undefined ? "attributed" : h.kind === "xff" ? "claimed" : "unlisted";
      const web031 = row === undefined ? null : (sig.get(a) || []).some(([, k]) => k === "threat_intel_ip");
      hl.push({ ip: a, keys: h.feeds.map((f) => f.k).slice(0, CTX_TI_PER_IP), w: maxOf(ws), seen_in: h.roles,
        requests: h.n, fed: fedSet.has(a), row: row !== undefined, attribution: att, web031 });
    }
    tiOut.hits = { total: hl.length, list: hl.slice(0, CTX_TI_HITS_LIST) };
  }

  // ---- notables
  const nb = srcOf(ctxInput, "notables");
  const fields = settings.notable_fields;
  const mode = ["macro", "raw"].includes(get(nb, "mode")) ? nb.mode : "raw";
  const nbFailed = new Set(mv(get(nb, "failed_ips")).filter((a) => insc.has(a)));
  const eff = tval(get(nb, "effective_earliest"));
  const nextra = [];
  if (nbFailed.size) nextra.push("failed");
  if (count(get(nb, "truncated_ips"))) nextra.push("truncated");
  if (mv(get(nb, "warnings")).length) nextra.push("warnings");
  if (eff !== null && eff > reqEarliest + 60) nextra.push("lookback_clamped");
  if (get(nb, "plan") === "noterm") nextra.push("noterm");
  const [nst, nreason, nmsg, npr] = status(nb, nextra);
  const nbOk = nst === "ok" || nst === "partial";
  const statusKnown = nbOk && mode === "macro" && get(nb, "status_unknown") !== true;
  const plan = get(nb, "plan");
  const nbOut = { status: nst, reason: nreason, message: nmsg, partial: npr, mode: nbOk ? mode : null,
    plan: nbOk ? (plan === undefined ? null : plan) : null, status_known: statusKnown,
    urgency_source: nbOk ? (mode === "macro" ? "urgency" : "severity") : null,
    effective_earliest: nbOk ? eff : null, requested_earliest: reqEarliest };
  const rulesRoll = new Map();
  if (nbOk) {
    let rej = 0, oos = 0, exclN = 0;
    const exclRules = new Map();
    const per = new Map();
    for (const row of get(nb, "rows") || []) {
      if (!isObj(row)) { rej++; continue; }
      const a = get(row, "wp_ip");
      if (!insc.has(a) || nbFailed.has(a)) { oos++; continue; }
      const c = {};
      for (const k of ["n", "n_prior", "n_in", "n_after", "n_open", "n_unknown", "u_max", "rmore"]) c[k] = count(get(row, k));
      if (["n", "n_prior", "n_in", "n_after"].some((k) => c[k] === null) || c.n === 0) { rej++; continue; }
      const rule = clean(get(row, "wp_rule"), CTX_NAME) || "(unknown)";
      const title = clean(get(row, "title"), CTX_NAME) || rule;
      if (ruleMatch(settings.exclude_rules, rule, title)) {
        exclN += c.n;
        exclRules.set(rule, (exclRules.get(rule) || 0) + c.n);
        continue;
      }
      const fs = new Set();
      const fsv = get(row, "fs");
      for (const x of typeof fsv === "string" ? fsv.split(",") : []) {
        if (INT_RE.test(x) && Number(x) < fields.length) fs.add(fields[Number(x)]);
      }
      const sides = sorted([...new Set([...fs].map((f) => (Object.hasOwn(SIDE_OF, f) ? SIDE_OF[f] : "other")))]);
      if (!per.has(a)) per.set(a, new Map());
      const pa = per.get(a);
      if (!pa.has(rule)) {
        pa.set(rule, { rule, title, n: 0, prior: 0, in: 0, after: 0, open: 0, unknown: 0, urgency: 0, first: null, last: null,
          sides: new Set(), by_side: new Map(), hours: new Set(), lab: null, rmore: 0, tm: ruleMatch(settings.ti_derived_rules, rule, title) });
      }
      const g = pa.get(rule);
      g.n += c.n; g.prior += c.n_prior; g.in += c.n_in; g.after += c.n_after;
      g.open += c.n_open || 0;
      g.unknown += c.n_unknown !== null ? c.n_unknown : c.n;
      g.urgency = Math.max(g.urgency, Math.min(5, c.u_max || 0));
      g.rmore = Math.max(g.rmore, c.rmore || 0);
      const f = tval(get(row, "first")), l = tval(get(row, "last"));
      if (f !== null) g.first = g.first === null ? f : Math.min(g.first, f);
      if (l !== null) g.last = g.last === null ? l : Math.max(g.last, l);
      for (const s of sides) { g.sides.add(s); g.by_side.set(s, (g.by_side.get(s) || 0) + c.n); }
      for (const h of mv(get(row, "hours"))) if (HOUR_RE.test(h)) g.hours.add(Number(h));
      const et = tval(get(row, "event_time"));
      const eid0 = get(row, "event_id");
      const eid = typeof eid0 === "string" && EVENT_ID_RE.test(eid0) ? eid0 : null;
      const macro = mode === "macro";
      const lab = [et !== null ? et : -1, eid || "", {
        status: macro ? clean(get(row, "status"), CTX_NAME) : null,
        owner: macro ? ownerOfInput(get(row, "owner")) : null,
        disposition: macro ? clean(get(row, "disposition"), CTX_NAME) : null,
        event_id: eid, event_time: et }];
      if (g.lab === null || pyCmp([lab[0], lab[1]], [g.lab[0], g.lab[1]]) > 0) g.lab = lab;
    }
    Object.assign(nbOut, { rejected_rows: rej, out_of_scope: oos, excluded: exclN,
      excluded_rules: sortedBy([...exclRules.entries()], (x) => [-x[1], x[0]]).slice(0, CTX_EXCLUDED_LIST).map(([r, n]) => [r, n]),
      failed: nbFailed.size, truncated_ips: count(get(nb, "truncated_ips")) || 0, chunks: count(get(nb, "chunks")) || 0,
      warnings: mv(get(nb, "warnings")).map((m) => clean(m, 300)).slice(0, 4) });
    for (const a of byIp([...per.keys()])) {
      const rr = [...per.get(a).values()];
      const row = rowsByIp.get(a) || {};
      const fs0 = tval(row.first_seen), ls0 = tval(row.last_seen);
      const ind = rr.filter((g) => !g.tm), tm = rr.filter((g) => g.tm);
      let near = null;
      if (fs0 !== null && ls0 !== null) {
        const lo = fs0 - CTX_NEAR_S, hi = ls0 + CTX_NEAR_S;
        near = ind.some((g) => [...g.hours].some((h) => h * 3600 < hi && h * 3600 + 3600 > lo));
      }
      const rules = sortedBy(ind, (g) => [-g.open, -g.n, g.rule]);
      const bySide = new Map();
      for (const g of ind) for (const [s, n] of g.by_side) bySide.set(s, (bySide.get(s) || 0) + n);
      const outRules = rules.slice(0, CTX_RULES_PER_IP).map((g) => {
        const lab = g.lab[2];
        return { rule: g.rule, title: g.title, n: g.n, prior: g.prior, in: g.in, after: g.after,
          open: statusKnown ? g.open : null, urgency: g.urgency, first: g.first, last: g.last, sides: sorted([...g.sides]),
          status: lab.status, owner: lab.owner, disposition: lab.disposition, event_id: lab.event_id, event_time: lab.event_time };
      });
      const ent = { n: sum(ind.map((g) => g.n)), prior: sum(ind.map((g) => g.prior)), in: sum(ind.map((g) => g.in)),
        after: sum(ind.map((g) => g.after)),
        open: statusKnown ? sum(ind.map((g) => g.open)) : null,
        unknown: statusKnown ? sum(ind.map((g) => g.unknown)) : null,
        urgency: ind.length ? Math.max(...ind.map((g) => g.urgency)) : 0,
        first: minOf(ind.map((g) => g.first).filter((x) => x !== null)),
        last: maxOf(ind.map((g) => g.last).filter((x) => x !== null)),
        by_side: sortedObj(bySide), near,
        benign_dispo: statusKnown && ind.some((g) => !!g.lab[2].disposition && BENIGN_RE.test(fold(g.lab[2].disposition))),
        rules: outRules, rules_more: Math.max(0, rules.length - CTX_RULES_PER_IP),
        rules_cut: sum(ind.map((g) => g.rmore)),
        tm: { n: sum(tm.map((g) => g.n)), rules: sorted(tm.map((g) => g.rule)).slice(0, 4) } };
      slot(a).notables = ent;
      for (const g of ind) {
        if (!rulesRoll.has(g.rule)) rulesRoll.set(g.rule, { rule: g.rule, title: g.title, ips: 0, pairs: 0, open: 0 });
        const ru = rulesRoll.get(g.rule);
        ru.ips++; ru.pairs += g.n; ru.open += statusKnown ? g.open : 0;
      }
    }
  }

  // ---- risk
  const rk = srcOf(ctxInput, "risk");
  const rfields = settings.risk_fields;
  const rkFailed = new Set(mv(get(rk, "failed_ips")).filter((a) => insc.has(a)));
  const rextra = [];
  if (rkFailed.size) rextra.push("failed");
  if (count(get(rk, "truncated_ips"))) rextra.push("truncated");
  if (mv(get(rk, "warnings")).length) rextra.push("warnings");
  const reff = tval(get(rk, "effective_earliest"));
  if (reff !== null && reff > reqEarliest + 60) rextra.push("lookback_clamped");
  const [rst, rreason, rmsg, rpr] = status(rk, rextra);
  const rkOk = rst === "ok" || rst === "partial";
  const rkOut = { status: rst, reason: rreason, message: rmsg, partial: rpr, effective_earliest: rkOk ? reff : null };
  if (rkOk) {
    const per = new Map();
    let rej = 0, bad = 0;
    for (const row of get(rk, "rows") || []) {
      if (!isObj(row)) { rej++; continue; }
      const a = get(row, "wp_ip");
      if (!insc.has(a) || rkFailed.has(a)) continue;
      const n = count(get(row, "n")), npr = count(get(row, "n_prior"));
      let sc_ = score(get(row, "score"));
      if (n === null || npr === null || n === 0) { rej++; continue; }
      if (sc_ === null) { bad++; sc_ = 0; }
      const fs = new Set();
      const fsv = get(row, "fs");
      for (const x of typeof fsv === "string" ? fsv.split(",") : []) {
        if (INT_RE.test(x) && Number(x) < rfields.length) fs.add(rfields[Number(x)]);
      }
      const sides = new Set([...fs].map((f) => (Object.hasOwn(RISK_SIDE_OF, f) ? RISK_SIDE_OF[f] : "other")));
      const side = sides.has("object") ? "object" : sides.has("threat") ? "threat" : "other";
      const rule = clean(get(row, "wp_rule"), CTX_NAME) || "(unknown)";
      if (!per.has(a)) per.set(a, new Map());
      const key = rule + "\u0000" + side;
      if (!per.get(a).has(key)) per.get(a).set(key, { rule, side, score: 0, n: 0, prior: 0, first: null, last: null });
      const g = per.get(a).get(key);
      g.score += side === "object" ? sc_ : 0;
      g.n += n; g.prior += npr;
      const f = tval(get(row, "first")), l = tval(get(row, "last"));
      if (f !== null) g.first = g.first === null ? f : Math.min(g.first, f);
      if (l !== null) g.last = g.last === null ? l : Math.max(g.last, l);
    }
    Object.assign(rkOut, { rejected_rows: rej, bad_scores: bad, failed: rkFailed.size });
    for (const a of byIp([...per.keys()])) {
      const gs = sortedBy([...per.get(a).values()], (g) => [g.rule, g.side]);
      let tot = 0;
      for (const g of gs) tot += g.score;
      const top = sortedBy(gs, (g) => [-g.score, -g.n, g.rule, g.side]);
      const events = {};
      for (const s of ["object", "threat", "other"]) events[s] = sum(gs.filter((g) => g.side === s).map((g) => g.n));
      slot(a).risk = { score: r2(tot), events, prior: sum(gs.map((g) => g.prior)),
        first: minOf(gs.map((g) => g.first).filter((x) => x !== null)),
        last: maxOf(gs.map((g) => g.last).filter((x) => x !== null)),
        rules: top.slice(0, CTX_RISK_RULES_PER_IP).map((g) => [g.rule, g.side, r2(g.score), g.n]),
        rules_more: Math.max(0, top.length - CTX_RISK_RULES_PER_IP) };
    }
  }

  // ---- threat_activity
  const ta = srcOf(ctxInput, "threat_activity");
  const [ast, areason, amsg, apr] = status(ta, mv(get(ta, "failed_ips")).length ? ["failed"] : []);
  const taOut = { status: ast, reason: areason, message: amsg, partial: apr };
  if (ast === "ok" || ast === "partial") {
    const per = new Map();
    for (const row of get(ta, "rows") || []) {
      if (!isObj(row)) continue;
      const a = get(row, "wp_ip");
      const n = count(get(row, "n"));
      if (!insc.has(a) || !n) continue;
      const c = clean(get(row, "wp_c"), CTX_NAME) || "(unknown)";
      if (!per.has(a)) per.set(a, { n: 0, c: new Set(), first: null, last: null });
      const g = per.get(a);
      g.n += n; g.c.add(c);
      const f = tval(get(row, "first")), l = tval(get(row, "last"));
      if (f !== null) g.first = g.first === null ? f : Math.min(g.first, f);
      if (l !== null) g.last = g.last === null ? l : Math.max(g.last, l);
    }
    for (const a of byIp([...per.keys()])) {
      const g = per.get(a);
      slot(a).activity = { n: g.n, collections: sorted([...g.c]).slice(0, 4), first: g.first, last: g.last };
    }
  }

  // ---- rows and totals
  const T = { ips_ti: 0, ips_ti_fed: 0, ips_notables: 0, ips_open: statusKnown ? 0 : null, ips_prior: 0, ips_in: 0,
    ips_after: 0, ips_tm: 0, pairs: 0, gap: nbOk ? 0 : null, gap_ti_only: nbOk ? 0 : null,
    closed_disagree: statusKnown ? 0 : null, ips_risk: 0, risk_score: 0 };
  const rowCtx = new Map();
  for (const a of sc) {
    const e = ips.get(a) || {};
    const row = rowsByIp.get(a) || {};
    const mal = row.verdict === "likely_malicious";
    const sa = sig.get(a) || [];
    const sevs = sa.filter(([s]) => s >= 3);
    const tiOnly = sevs.length > 0 && sevs.every(([, k]) => k === "threat_intel_ip");
    const driver = sa.length ? sortedBy(sa, (x) => [-x[0], x[1]])[0][1] : null;
    const c = {};
    if (tiOk) {
      const t = e.ti;
      c.ti = t ? { hit: true, w: t.w, fed: t.fed } : { hit: false };
      if (t) { T.ips_ti++; T.ips_ti_fed += t.fed ? 1 : 0; }
    } else c.ti = null;
    if (nbOk && !nbFailed.has(a)) {
      const n = e.notables;
      const nn = n ? n.n : 0;
      const tmn = n ? n.tm.n : 0;
      c.nb = nn;
      c.open = statusKnown ? (n ? n.open : 0) : null;
      c.prior = n ? n.prior : 0;
      c.tm = tmn;
      c.near = n ? n.near : false;
      const gap = mal && nn === 0 && tmn === 0;
      c.gap = gap;
      c.ti_only = mal ? tiOnly : null;
      c.driver = mal ? driver : null;
      let cd = null;
      if (statusKnown) cd = !!(mal && n && nn > 0 && ((n.open === 0 && n.unknown === 0) || n.benign_dispo));
      c.cd = cd;
      if (nn) {
        T.ips_notables++;
        T.pairs += nn;
        if (statusKnown && n.open) T.ips_open++;
        T.ips_prior += n.prior ? 1 : 0;
        T.ips_in += n.in ? 1 : 0;
        T.ips_after += n.after ? 1 : 0;
      }
      if (tmn) T.ips_tm++;
      if (gap) { T.gap++; if (tiOnly) T.gap_ti_only++; }
      if (cd) T.closed_disagree++;
    } else Object.assign(c, { nb: null, open: null, prior: null, tm: null, near: null, gap: null, ti_only: null, driver: null, cd: null });
    if (rkOk && !rkFailed.has(a)) {
      const r = e.risk;
      c.risk = r ? r.score : 0;
      if (r) { T.ips_risk++; T.risk_score += r.score; }
    } else c.risk = null;
    c.shared = (row.sessions || 0) >= CTX_SHARED_SESSIONS;
    rowCtx.set(a, c);
  }
  T.risk_score = r2(T.risk_score);
  let gw = null;
  if (nbOk) gw = [eff === null ? reqEarliest : Math.max(reqEarliest, eff), fetched];
  Object.assign(scSt, { basis: "ips_rows", looked_up: nbOk ? sc.length - nbFailed.size : 0 });
  const rules = sortedBy([...rulesRoll.values()], (r) => [-r.ips, -r.pairs, r.rule]).slice(0, CTX_RULES_TOP);
  const es = isObj(get(ctxInput, "es")) ? ctxInput.es : {};
  const ipsOut = {};
  for (const a of byIp([...ips.keys()])) ipsOut[a] = ips.get(a);
  const ctx = { version: CTX_VERSION, fetched_at: fetched, targeted: get(ctxInput, "target") !== null && get(ctxInput, "target") !== undefined,
    window: { start: w0, end: w1 }, lookback_days: lb, gap_window: gw,
    es: { present: get(es, "present") === true, version: clean(get(es, "version"), 32) },
    scope: sortedObj(new Map(Object.entries(scSt))),
    failed: byIp([...new Set([...nbFailed, ...rkFailed])]),
    sources: { ti: tiOut, notables: nbOut, risk: rkOut, threat_activity: taOut },
    totals: T, rules, ips: ipsOut };
  return { context: ctx, rows: rowCtx };
}

/**
 * context.attach: report.context and the rows' ctx keys on `report` in place (an earlier context
 * is replaced; without an input both are removed). Returns the report.
 */
export function attach(report, ctxInput, cfg) {
  const res = build(report, ctxInput, cfg);
  delete report.context;
  const rows = report?.ips?.rows || [];
  for (const r of rows) delete r.ctx;
  if (res === null) return report;
  report.context = res.context;
  for (const r of rows) if (res.rows.has(r.ip)) r.ctx = res.rows.get(r.ip);
  return report;
}

// ------------------------------------------------------------------------------ owners (UX17)

/** context.owner_of_input: an enum value as is, other non-empty text -> "assigned", else null */
export function ownerOfInput(v) {
  if (OWNER_CLASSES.includes(v)) return v;
  return typeof v === "string" && pyTrim(v) ? "assigned" : null;
}

/** context.owner_class: the fetcher's mapping of an ES owner (the name is dropped here) */
export function ownerClass(owner, user) {
  const o = typeof owner === "string" ? pyTrim(owner) : "";
  if (!o || fold(o) === "unassigned") return "unassigned";
  if (typeof user === "string" && user && o === user) return "you";
  return "assigned";
}

// ------------------------------------------------------------------------------ input file (6.6)

function rowList(src, key, name) {
  const v = get(src, key);
  if (v === null || v === undefined) return [];
  if (!Array.isArray(v)) throw new Error(`context input: ${name}.${key} is not a list`);
  if (v.length > CTX_INPUT_MAX_ROWS) throw new Error(`context input: ${name}.${key} has more than ${CTX_INPUT_MAX_ROWS} rows`);
  return v;
}

/** Null-prototype deep copy of decoded JSON (an imported file can never touch Object.prototype) */
function npCopy(v) {
  if (Array.isArray(v)) return v.map(npCopy);
  if (isObj(v)) {
    const o = Object.create(null);
    for (const k of Object.keys(v)) o[k] = npCopy(v[k]);
    return o;
  }
  return v;
}

// The ctx_input v1 shape (6.6), as webprint/context.py: validateInput rebuilds the input from
// these keys only, so an unknown key of an imported file (where an owner name could hide) is
// never held in cr.input nor exported again (review CTX-SEC-2)
const INPUT_TOP_KEYS = ["format", "version", "fetched_at", "settings", "es", "window", "fetch_window", "target", "scope_ips", ...SOURCES];
const INPUT_ES_KEYS = ["present", "version"];
const INPUT_ENV_KEYS = ["status", "reason", "message", "partial", "mode", "plan", "term_check", "chunks", "failed_ips", "truncated_ips",
  "effective_earliest", "warnings", "status_unknown", "rows"];
const INPUT_TI_KEYS = ["status", "reason", "message", "partial", "mode", "variant", "lookup", "window_total", "kv_bare_rows", "read_rows",
  "noncanonical_bare", "exact", "ranges", "guard", "truncated"];
const INPUT_LOOKUP_KEYS = ["match_type", "time_field", "max_matches", "filter", "case_sensitive_match", "fields", "acl_app", "acl_sharing"];
const INPUT_GUARD_KEYS = ["rows", "truncated"];
const INPUT_TRUNC_KEYS = ["exact", "xff", "read"];
const INPUT_ROW_KEYS = {
  "notables.rows": ["wp_ip", "wp_rule", "fs", "title", "status", "owner", "disposition", "event_id", "event_time", "n", "n_prior", "n_in",
    "n_after", "n_open", "n_unknown", "u_max", "first", "last", "hours", "rmore"],
  "risk.rows": ["wp_ip", "wp_rule", "fs", "score", "n", "n_prior", "first", "last", "rmore"],
  "threat_activity.rows": ["wp_ip", "wp_c", "n", "first", "last"],
  "ti.exact": ["wp_ip", "roles", "n", "wp_tk", "wp_lip", "wp_d", "wp_w", "wp_x", "wp_t", "wp_r"],
  "ti.ranges": ["ip", "threat_key", "description", "weight", "disabled", "time"],
  "ti.guard.rows": ["wp_ip", "n"],
};
// true/false flags: a JSON boolean (or null), never a truthy list, object or text (review F7)
const INPUT_FLAGS = new Set(["es.present", "ti.lookup.filter", "ti.lookup.case_sensitive_match", "ti.guard.truncated", "ti.truncated.exact",
  "ti.truncated.xff", "ti.truncated.read", "notables.status_unknown", "risk.status_unknown", "threat_activity.status_unknown"]);
const DROP = Symbol("drop");
const inNum = (v, path) => {
  if (typeof v === "number" && !Number.isFinite(v)) throw new Error(`context input: ${path} is not a finite number`);
  if (v instanceof PyFloat) {
    if (!Number.isFinite(v.v)) throw new Error(`context input: ${path} is not a finite number`);
    if (Number.isInteger(v.v)) return v.v;       // an integral float is an int, as in Python
  }
  return v;
};
const scalar = (v) => v === null || ["string", "number", "boolean"].includes(typeof v) || v instanceof PyFloat;
const plain = (v, path) => {
  if (scalar(v)) return inNum(v, path);
  if (Array.isArray(v) && v.every(scalar)) return v.map((x) => inNum(x, path));
  return DROP;
};
function inObj(d, keys, path) {
  const out = Object.create(null);
  for (const k of Object.keys(d)) {
    if (!keys.includes(k)) continue;
    const p = path ? `${path}.${k}` : k;
    const v = d[k];
    if (INPUT_FLAGS.has(p)) {
      if (v !== null && typeof v !== "boolean") throw new Error(`context input: ${p} is not true or false`);
      out[k] = v;
      continue;
    }
    const x = plain(v, p);
    if (x !== DROP) out[k] = x;
  }
  return out;
}
function inSub(d, key, path) {
  const v = get(d, key);
  if (v !== null && v !== undefined && !isObj(v)) throw new Error(`context input: ${path}.${key} is not an object`);
  return v;
}
function inRows(src, key, path) {
  const keys = INPUT_ROW_KEYS[`${path}.${key}`];
  return rowList(src, key, path).map((r) => {
    if (!isObj(r)) throw new Error(`context input: ${path}.${key} has a row that is not an object`);
    return inObj(r, keys, `${path}.${key}[]`);
  });
}
const without = (d, ks) => { const o = Object.create(null); for (const k of Object.keys(d)) if (!ks.includes(k)) o[k] = d[k]; return o; };
const inOrder = (src, o) => { const r = Object.create(null); for (const k of Object.keys(src)) if (k in o) r[k] = o[k]; return r; };
function inSource(name, src) {
  if (name !== "ti") {
    const o = inObj(without(src, ["rows"]), INPUT_ENV_KEYS, name);
    if (has(src, "rows")) o.rows = inRows(src, "rows", name);
    if (name === "notables") {
      for (const r of o.rows || []) {
        if (!has(r, "owner")) continue;
        const ow = ownerOfInput(r.owner);
        if (ow === null) delete r.owner; else r.owner = ow;
      }
    }
    return inOrder(src, o);
  }
  const o = inObj(without(src, ["exact", "ranges", "lookup", "guard", "truncated"]), INPUT_TI_KEYS, "ti");
  for (const key of ["exact", "ranges"]) if (has(src, key)) o[key] = inRows(src, key, "ti");
  const lk = inSub(src, "lookup", "ti");
  if (has(src, "lookup")) o.lookup = lk === null || lk === undefined ? null : inObj(lk, INPUT_LOOKUP_KEYS, "ti.lookup");
  const g = inSub(src, "guard", "ti");
  if (has(src, "guard")) {
    if (g === null || g === undefined) o.guard = null;
    else {
      const go = inObj(without(g, ["rows"]), INPUT_GUARD_KEYS, "ti.guard");
      if (has(g, "rows")) go.rows = inRows(g, "rows", "ti.guard");
      o.guard = inOrder(g, go);
    }
  }
  const t = inSub(src, "truncated", "ti");
  if (has(src, "truncated")) o.truncated = t === null || t === undefined ? null : inObj(t, INPUT_TRUNC_KEYS, "ti.truncated");
  return inOrder(src, o);
}

/**
 * context.validate_input: {input, warnings} of a decoded context input (throws Error): the format
 * and version checked, the settings validated, the input rebuilt from the keys of 6.6 only
 * (non-object rows and non-boolean flags refused, unknown keys and nested values dropped),
 * row lists capped, and every notable owner reduced to its class.
 */
export function validateInput(d0) {
  const d = npCopy(d0);
  if (!isObj(d) || get(d, "format") !== CTX_INPUT_FORMAT || get(d, "version") !== CTX_INPUT_VERSION) {
    throw new Error("not a context input (format webprint.ctx_input, version 1)");
  }
  const s0 = get(d, "settings") ?? {};
  if (!isObj(s0)) throw new Error("context input: settings is not an object");
  const s = Object.create(null);
  for (const k of Object.keys(s0)) s[k] = Array.isArray(s0[k]) ? s0[k].map((x) => inNum(x, `settings.${k}`)) : inNum(s0[k], `settings.${k}`);
  const { errors, dropped } = settingsFromDict(s);
  const ek = sorted(Object.keys(errors));
  if (ek.length) throw new Error("context input: invalid settings: " + ek.map((k) => `${k} (${errors[k]})`).join(", "));
  const warnings = settingsWarnings(dropped);
  const out = Object.create(null);
  for (const k of Object.keys(d)) {
    if (!INPUT_TOP_KEYS.includes(k)) continue;
    const v = d[k];
    if (k === "settings") {
      const st = Object.create(null);
      for (const x of Object.keys(s)) if (has(DEFAULTS, x)) st[x] = s[x];
      out.settings = st;
    } else if (k === "es") {
      if (v !== null && !isObj(v)) throw new Error("context input: es is not an object");
      out.es = v === null ? null : inObj(v, INPUT_ES_KEYS, "es");
    } else if (SOURCES.includes(k)) {
      if (v === null) continue;
      if (!isObj(v)) throw new Error(`context input: ${k} is not an object`);
      out[k] = inSource(k, v);
    } else {
      const x = plain(v, k);
      if (x === DROP) throw new Error(`context input: ${k} is not a value or a list of values`);
      out[k] = x;
    }
  }
  if (!("settings" in out)) out.settings = Object.create(null);
  return { input: out, warnings };
}

/** Parse and validate a context input text (<= 64 MB) */
export function loadInputText(text) {
  if (typeof text !== "string") throw new Error("context input is not text");
  if (text.length > CTX_INPUT_MAX_BYTES) throw new Error("context input is larger than 64 MB");
  return validateInput(JSON.parse(text));
}

/** A window ending within the last hour is never cached (C23) */
export function cacheable(fetchWindow, now) {
  if (!Array.isArray(fetchWindow) || fetchWindow.length !== 2) return false;
  const hi = tval(fetchWindow[1]);
  return hi !== null && hi <= now - CTX_RECENT_S;
}
