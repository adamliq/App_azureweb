// parser.py: Azure web diagnostic records -> WebRequest / WafHit (and, for an enabled extra
// source, ExtraEvent). Records are the flat ones the IR decodes to, or any shape parser.py
// reads (properties as a dict or JSON string, keys in any case, Log Analytics suffixes).
//
// A WebRequest is a plain object { kind: "web", <WEB_FIELDS in order> }, a WafHit
// { kind: "waf", ... } (waf.js) and an ExtraEvent { kind: "x", ... } (extras.js).

import { stripIpPort, uaFamily, uaFamilyNotProbe, w3cUa, webCategory, extraCategory } from "./config.js";
import { classifier, internalIp } from "./net.js";
import { FLAG_BIT, FLAGS, apiRoute, classify, normalisePath, queryKeys, redactedPath, splitUrl,
  stripPort, template, memo, payloadShape4, payloadKinds, queryPollution } from "./route.js";
import { MAX_MATCH_VARS, normaliseAction, normaliseMode, parseRuleName, redactMatchValue, wafHit,
  agwRule, agwAction } from "./waf.js";
import { pyStrip, lower, upper, pyInt, pyFloat as pyParseFloat, isDigit, cpSlice, cpLen, cmpStr } from "./pystr.js";
import { gate, webMarks } from "./marks.js";
import { hash32 } from "./hash.js";
import GEN_TABLES from "./generated/tables.json" with { type: "json" };
const TRAFFIC = GEN_TABLES.traffic;
import { PyFloat, pyStr, pyLoads } from "./pyjson.js";
import * as cisa from "./cisa.js";
import { sha1Hex, utf8 } from "./hash.js";
import { parseTime } from "./ir.js";
import { reprFloat } from "./pyfmt.js";
import { resourceId as ridOf } from "./azres.js";

export { parseTime };
export const MAX_UA = 512, MAX_MATCH_NAME = 100, MAX_XFF = 512;
const B_STATIC = FLAG_BIT.static, B_ALLOW = FLAG_BIT.allow, B_SNI = FLAG_BIT.sni_mismatch;
const B_SHIELD = FLAG_BIT.edge_shield, B_PROBE = FLAG_BIT.health_probe, B_XFF = FLAG_BIT.xff_spoof;
const B_HOSTILE = FLAG_BIT.hostile;
// Built at run time: esbuild writes "\u0001" and "\x1f" raw and folds String.fromCharCode, which
// would make the bundle non-printable (build.mjs rejects that)
const SEP1 = String.fromCodePoint(1), SEP_US = String.fromCodePoint(0x1f);
const MISSING = new Set(["", "-", "N/A", "n/a", "null", "None"]);
// none of MISSING is longer than 4: a longer string skips the set lookup (and its hashing)
const missing = (v) => v.length <= 4 && MISSING.has(v);

export const WEB_FIELDS = ["id", "category", "ts", "resource", "host", "method", "path", "route",
  "query_keys", "ids", "status", "sub_status", "error", "error_source", "backend_status",
  "bytes_in", "bytes_out", "latency_ms", "ua", "ua_family", "client_ip", "socket_ip", "xff",
  "tracking_ref", "ref", "corr", "origin_forwarded", "origin_status", "cache", "http_version",
  "tls", "ja4", "sni", "result", "pop", "referer_host", "api", "operation", "subscription",
  "product", "user", "backend_host", "backend_path", "computer", "waf", "flags", "sensitive",
  "asn", "country", "threat", "resource_id", "origin_rid", "ioc", "origin_rid2", "pshape", "penc",
  "waf_mode", "qpol", "hset", "hpres", "pstat", "marks"];
// Field defaults of the NamedTuple (WebRequest(...) with fewer positional values).
export const WEB_DEFAULTS = ["", "", 0, "", "", "", "", "", [], [], 0, "", "", "", null, 0, 0, 0.0, "",
  "none", "", "", "", "", "", "", false, null, "", "", "", "", "", "", "", "", "", "", "", "",
  "", "", "", "", null, 0, "", 0, "", "", "", "", "", "", 0, 0, "", 0, 0, 0, 0, ""];

/** A WebRequest from positional values (Python field order); missing ones take the defaults.
 * Written as one object literal (keys in WEB_FIELDS order, test/engine.test.mjs checks it): a
 * loop of keyed stores leaves V8 with a dictionary-mode object, which made every field read in
 * the aggregate stage a hash lookup and every replace() a slow clone (splunk/PERFORMANCE.md). */
export function webRequest(...v) {
  const n = v.length, D = WEB_DEFAULTS;
  return {
    kind: "web",
    id: n > 0 ? v[0] : D[0], category: n > 1 ? v[1] : D[1], ts: n > 2 ? v[2] : D[2],
    resource: n > 3 ? v[3] : D[3], host: n > 4 ? v[4] : D[4], method: n > 5 ? v[5] : D[5],
    path: n > 6 ? v[6] : D[6], route: n > 7 ? v[7] : D[7], query_keys: n > 8 ? v[8] : D[8],
    ids: n > 9 ? v[9] : D[9], status: n > 10 ? v[10] : D[10], sub_status: n > 11 ? v[11] : D[11],
    error: n > 12 ? v[12] : D[12], error_source: n > 13 ? v[13] : D[13],
    backend_status: n > 14 ? v[14] : D[14], bytes_in: n > 15 ? v[15] : D[15],
    bytes_out: n > 16 ? v[16] : D[16], latency_ms: n > 17 ? v[17] : D[17],
    ua: n > 18 ? v[18] : D[18], ua_family: n > 19 ? v[19] : D[19],
    client_ip: n > 20 ? v[20] : D[20], socket_ip: n > 21 ? v[21] : D[21],
    xff: n > 22 ? v[22] : D[22], tracking_ref: n > 23 ? v[23] : D[23], ref: n > 24 ? v[24] : D[24],
    corr: n > 25 ? v[25] : D[25], origin_forwarded: n > 26 ? v[26] : D[26],
    origin_status: n > 27 ? v[27] : D[27], cache: n > 28 ? v[28] : D[28],
    http_version: n > 29 ? v[29] : D[29], tls: n > 30 ? v[30] : D[30], ja4: n > 31 ? v[31] : D[31],
    sni: n > 32 ? v[32] : D[32], result: n > 33 ? v[33] : D[33], pop: n > 34 ? v[34] : D[34],
    referer_host: n > 35 ? v[35] : D[35], api: n > 36 ? v[36] : D[36],
    operation: n > 37 ? v[37] : D[37], subscription: n > 38 ? v[38] : D[38],
    product: n > 39 ? v[39] : D[39], user: n > 40 ? v[40] : D[40],
    backend_host: n > 41 ? v[41] : D[41], backend_path: n > 42 ? v[42] : D[42],
    computer: n > 43 ? v[43] : D[43], waf: n > 44 ? v[44] : D[44], flags: n > 45 ? v[45] : D[45],
    sensitive: n > 46 ? v[46] : D[46], asn: n > 47 ? v[47] : D[47], country: n > 48 ? v[48] : D[48],
    threat: n > 49 ? v[49] : D[49], resource_id: n > 50 ? v[50] : D[50],
    origin_rid: n > 51 ? v[51] : D[51], ioc: n > 52 ? v[52] : D[52],
    // assets 3.2 (DESIGN.md 27): the App Service an exact-joined APIM row reached, on its
    // Front Door row
    origin_rid2: n > 53 ? v[53] : D[53],
    // the payload shape hashes of the query's class strings, computed before redaction
    // (route.payloadShape; DESIGN.md 30); 0 = none
    pshape: n > 54 ? v[54] : D[54], penc: n > 55 ? v[55] : D[55],
    // 0.1.7: the Application Gateway access row's WAFMode (read by the join), and the traffic
    // and payload numbers and marks computed before redaction (integers and tokens only)
    waf_mode: n > 56 ? v[56] : D[56], qpol: n > 57 ? v[57] : D[57], hset: n > 58 ? v[58] : D[58],
    hpres: n > 59 ? v[59] : D[59], pstat: n > 60 ? v[60] : D[60], marks: n > 61 ? v[61] : D[61],
  };
}

/** The values of a WebRequest in WEB_FIELDS order (engine/compact.js; named loads, no keyed ones) */
export function webValues(r) {
  return [
    r.id, r.category, r.ts, r.resource, r.host, r.method, r.path, r.route, r.query_keys, r.ids,
    r.status, r.sub_status, r.error, r.error_source, r.backend_status, r.bytes_in, r.bytes_out,
    r.latency_ms, r.ua, r.ua_family, r.client_ip, r.socket_ip, r.xff, r.tracking_ref, r.ref,
    r.corr, r.origin_forwarded, r.origin_status, r.cache, r.http_version, r.tls, r.ja4, r.sni,
    r.result, r.pop, r.referer_host, r.api, r.operation, r.subscription, r.product, r.user,
    r.backend_host, r.backend_path, r.computer, r.waf, r.flags, r.sensitive, r.asn, r.country,
    r.threat, r.resource_id, r.origin_rid, r.ioc, r.origin_rid2, r.pshape, r.penc, r.waf_mode,
    r.qpol, r.hset, r.hpres, r.pstat, r.marks];
}

/** A copy of a WebRequest with some fields replaced (NamedTuple._replace). */
export const replace = (item, changes) => Object.assign({ ...item }, changes);

const STATUS_CLASS = ["0", "1xx", "2xx", "3xx", "4xx", "5xx"];
export function statusClass(r) {
  const s = r.status;
  if (!s) return "0";
  const c = Math.floor(s / 100);
  return c > 0 && c < 6 ? STATUS_CLASS[c] : `${c}xx`;
}
export const isOk = (r) => r.status >= 200 && r.status < 400 && !(r.waf && r.waf.blocked);
export const isStatic = (r) => !!(r.flags & B_STATIC);
export const isHostile = (r) => !!(r.flags & B_HOSTILE);
export const bestIp = (r) => r.socket_ip || (!(r.flags & B_XFF) ? r.xff : "") || r.client_ip;
export const hasFlag = (r, f) => !!(r.flags & FLAG_BIT[f]);
export function flagNamesOf(r) {
  const names = FLAGS.filter((n) => r.flags & FLAG_BIT[n]);
  if (r.sensitive) names.push(`sensitive:${r.sensitive}`);
  return names.sort(cmpStr);
}

// ---------------------------------------------------------------------------- value coercion

/** parser._int */
export function toInt(v, dflt = 0) {
  if (typeof v === "number") {
    if (Number.isInteger(v)) return v;
    return v === v && Math.abs(v) < 1e18 ? Math.trunc(v) : dflt;
  }
  if (typeof v === "bigint") return Number(v);
  if (v instanceof PyFloat) return v.v === v.v && Math.abs(v.v) < 1e18 ? Math.trunc(v.v) : dflt;
  if (typeof v === "string") {
    if (missing(v)) return dflt;
    const i = pyInt(v);
    if (i !== null) return typeof i === "bigint" ? Number(i) : i;
    const f = pyParseFloat(v);
    if (f === null || !Number.isFinite(f)) return dflt;
    return Math.trunc(f);
  }
  return dflt;
}

/** parser._float */
export function toFloat(v, dflt = 0.0) {
  if (v instanceof PyFloat) return v.v === v.v ? v.v : dflt;
  if (typeof v === "number") return v === v ? v : dflt;
  if (typeof v === "bigint") return Number(v);
  if (typeof v === "string") {
    if (missing(v)) return dflt;
    const f = pyParseFloat(v);
    return f === null || f !== f ? dflt : f;
  }
  return dflt;
}

/** parser._str: placeholders and non-scalars -> '' */
export function toStr(v) {
  if (v === null || v === undefined) return "";
  if (typeof v === "string") return missing(v) ? "" : v;
  if (typeof v === "number") return Number.isInteger(v) ? String(v) : reprFloat(v);
  if (typeof v === "bigint") return v.toString();
  if (v instanceof PyFloat) return reprFloat(v.v);
  return "";
}

const resource = memo((rid) => {
  if (!rid) return "";
  const s = rid.replace(/\/+$/, "");
  return lower(s.slice(s.lastIndexOf("/") + 1));
}, 4096);
// the whole resourceId, lower-cased and capped (parser._resource_id, azres.js); the record keeps
// it next to the last segment above, which every existing use reads as before
const resourceId = memo(ridOf, 4096);
const withRid = (r, rid) => { r.resource_id = resourceId(rid); return r; };
const withShape = (r, [ps, pe, pst, qp]) => { r.pshape = ps; r.penc = pe; r.pstat = pst; r.qpol = qp; return r; };
const withMore = (r, o) => Object.assign(r, o);
const up = (s) => upper(pyStrip(s));
const low = (s) => lower(pyStrip(s));
const istr = (s) => pyStrip(s);

/** 'HTTP/1.1' -> '1.1', '2' / 'HTTP/2.0' -> '2.0', '3.0' -> '3' */
export const httpVersion = memo((v) => {
  let s = upper(pyStrip(v));
  if (s.startsWith("HTTP/")) s = s.slice(5);
  if (s === "2" || s === "2.0") return "2.0";
  if (s === "3" || s === "3.0") return "3";
  if (s === "1" || s === "1.0") return "1.0";
  return s;
}, 4096);

/** 'TLS 1.2' / 'TLSv1.2' / 'Tls12' -> '1.2' */
export const tlsVersion = memo((v) => {
  const ds = [];
  for (const c of v) if (isDigit(c)) ds.push(c);
  if (ds.length >= 2) return `${ds[0]}.${ds[1]}`;
  if (ds.length === 1) return `${ds[0]}.0`;
  return "";
}, 4096);

/** sha1 of the fields joined by \x1f, first 20 hex characters */
export function sha(...fields) {
  return sha1Hex(utf8(fields.map((v) => pyStr(v)).join(SEP_US), "replace")).slice(0, 20);
}

const xffChain = (x) => (typeof x === "string" && x ? cpSlice(pyStrip(x), 0, MAX_XFF) : "");

// ------------------------------------------------------------------------------ key shapes

export const QDIGEST = "webprintquerydigest";
const FIELDS = {
  afd: ["time", "resourceid", "trackingreference", "httpmethod", "httpversion", "requesturi",
    "hostname", "requestbytes", "responsebytes", "useragent", "clientip", "socketip",
    "timetaken", "securityprotocol", "sslja4", "sni", "httpstatuscode", "httpstatusdetails", "pop",
    "cachestatus", "errorinfo", "result", "originurl", "originname", "backendhostname", "referer",
    "referrer", "isreceivedfromclient", QDIGEST],
  waf: ["time", "resourceid", "trackingreference", "clientip", "socketip", "requesturi", "host",
    "policy", "policymode", "rulename", "action", "details"],
  apim: ["time", "resourceid", "method", "url", "responsecode", "backendresponsecode",
    "requestsize", "responsesize", "durationms", "totaltime", "apiid", "operationid",
    "apimsubscriptionid", "productid", "userid", "backendurl", "cache", "clienttlsversion",
    "clientprotocol", "calleripaddress", "requestheaders", "lasterror", "lasterrorreason",
    "lasterrorsource", "correlationid", QDIGEST],
  app: ["time", "resourceid", "cip", "cshost", "csmethod", "csuristem", "csuriquery", "scstatus",
    "scsubstatus", "timetaken", "csbytes", "scbytes", "useragent", "referer", "csusername",
    "result", "computername", "sport", "cookie", QDIGEST],
  // Application Gateway access log (design 0.1.7 section 3.2)
  agw: ["time", "resourceid", "transactionid", "httpmethod", "httpversion", "requesturi",
    "requestquery", "originalrequesturiwithargs", "host", "originalhost", "useragent",
    "clientip", "httpstatus", "serverstatus", "receivedbytes", "sentbytes", "timetaken",
    "sslprotocol", "ja4fingerprint", "error_info", "errorinfo", "wafmode", "wafpolicyid",
    "serverrouted", "instanceid", "listenername", QDIGEST],
  // Application Gateway firewall log (3.3); message is never read (review R8)
  agwf: ["time", "resourceid", "transactionid", "clientip", "requesturi", "hostname",
    "policyid", "policyscope", "rulesettype", "rulesetversion", "ruleid", "rulegroup",
    "action", "details", "detaileddata", "details_data", QDIGEST],
};
export { FIELDS as PARSER_FIELDS };
const LA_ALIASES = { timegenerated: "time", _resourceid: "resourceid", timestamp: "time" };
const LA_SUFFIXES = new Set(["_s", "_d", "_b", "_g"]);

function canon(kl) {
  if (Object.hasOwn(LA_ALIASES, kl)) return LA_ALIASES[kl];
  if (kl.length > 3 && LA_SUFFIXES.has(kl.slice(-2))) return kl.slice(0, -2);
  return "";
}

export function levelMap(keys) {
  const m = new Map(), alias = new Map();
  for (const k of keys) {
    const kl = lower(k);
    if (!m.has(kl)) m.set(kl, k);
    const c = canon(kl);
    if (c && !alias.has(c)) alias.set(c, k);
  }
  for (const [c, k] of alias) if (!m.has(c)) m.set(c, k);
  return m;
}

// The read plan of a key layout (category, top-level keys, property keys in order). Cached in a
// trie of Maps walked key by key: the key names are the same few strings record after record,
// so each step is a cheap lookup, where joining them into one cache key per record was not.
const PLANS = new Map();
let nPlans = 0;
const END = Symbol("end");                 // marks the end of a level (never a record key)
function plan(cat, top, props) {
  let node = PLANS.get(cat);
  if (node === undefined) PLANS.set(cat, node = new Map());
  for (const k of top) { let n = node.get(k); if (n === undefined) node.set(k, n = new Map()); node = n; }
  let n = node.get(END);
  if (n === undefined) node.set(END, n = new Map());
  node = n;
  for (const k of props) { let m = node.get(k); if (m === undefined) node.set(k, m = new Map()); node = m; }
  let p = node.get(END);
  if (p === undefined) {
    const tm = levelMap(top), pm = levelMap(props);
    p = FIELDS[cat].map((f) => [pm.has(f) ? pm.get(f) : null, tm.has(f) ? tm.get(f) : null]);
    if (++nPlans > 4096) { PLANS.clear(); nPlans = 0; }
    node.set(END, p);
  }
  return p;
}

const get = (o, k) => (k !== null && Object.hasOwn(o, k) ? o[k] : null);

const NO_KEYS = [];
function read(cat, rec, props) {
  const p = props === rec ? plan(cat, NO_KEYS, Object.keys(props)) : plan(cat, Object.keys(rec), Object.keys(props));
  const out = new Array(p.length);
  for (let i = 0; i < p.length; i++) {
    const pk = p[i][0];
    let v = get(props, pk);
    if ((v === null || v === undefined) && props !== rec) v = get(rec, p[i][1]);
    out[i] = v === undefined ? null : v;
  }
  return out;
}

function category(rec) {
  let raw = get(rec, "category");
  if (raw === null) {
    raw = get(rec, "Category");
    if (raw === null) {
      for (const [k, v] of Object.entries(rec)) {
        if (lower(k) === "category") { raw = v; break; }
      }
      if (raw === null || raw === undefined) {
        raw = get(rec, "Type");
        if (raw === null) raw = get(rec, "type");
      }
    }
  }
  return typeof raw === "string" ? raw : "";
}

/** parser._pshape: [pshape, penc] before redaction; [0, 0] and the f_q_preredacted counter for a
 * record redacted upstream (the query digest marker, or values already a fixed point of
 * redactQuery: review R2) */
function pshapeOf(path, rawq, qd, stats) {
  if (truthy(qd)) {
    if (stats) inc(stats, "f_q_preredacted");
    return [0, 0, 0, 0];
  }
  const [ps, pe, pre, pst] = payloadShape4(path, rawq);
  if (pre) {
    if (stats) inc(stats, "f_q_preredacted");
    return [ps, pe, 0, 0];
  }
  const [qp, trunc] = queryPollution(rawq);
  if (trunc && stats) inc(stats, "hpp_truncated");
  return [ps, pe, pst, qp];
}

const B_SQLI = FLAG_BIT["payload:sqli"];
const EXCL = new WeakMap();
function exclOf(cfg) {
  const x = cfg.worker_excl_extra;
  if (!x || !x.length) return null;
  let e = EXCL.get(x);
  if (e === undefined) EXCL.set(x, e = new Set(x));
  return e;
}

/** parser._marks: the marks of a request before redaction ('' with marks off) */
function marksOf(path, rawq, qd, bits, cfg, stats) {
  if (!cfg.marks_enabled) return "";
  const m = webMarks(path, rawq, truthy(qd), !!(bits & B_SQLI), stats, exclOf(cfg));
  if (m && stats) inc(stats, "marks_requests");
  return m;
}

/** parser._waf_bits: the SQL injection bit of a WAF row's requestUri */
function wafBits(path, rawq) {
  if (!rawq || !gate(rawq)) return 0;
  return payloadKinds(path, rawq).has("sqli") ? B_SQLI : 0;
}

const qdigest = (stored, rawq) => (stored ? toStr(stored) : rawq && rawq !== "-" ? sha(rawq) : "");

const isDict = (v) => v !== null && typeof v === "object" && !Array.isArray(v) && !(v instanceof PyFloat);

function properties(rec, stats) {
  let p = get(rec, "properties");
  if (p === null) p = get(rec, "Properties");
  if (p === null) return rec;
  if (isDict(p)) return p;
  if (typeof p === "string") {
    if (stats) inc(stats, "string_properties");
    try { p = pyLoads(p); } catch { return null; }
    return isDict(p) ? p : null;
  }
  return !truthy(p) ? rec : null;
}

/** Python truthiness of a decoded JSON value */
export function truthy(v) {
  if (v === null || v === undefined || v === false || v === "" || v === 0) return false;
  if (v instanceof PyFloat) return v.v !== 0;
  if (typeof v === "bigint") return v !== 0n;
  if (Array.isArray(v)) return v.length > 0;
  if (typeof v === "object") return Object.keys(v).length > 0;
  return true;
}

const KEEP_HEADERS = new Set(["user-agent", "x-forwarded-for", "x-azure-ref", "referer"]);

// Header names and presence (design 0.1.7 section 4.3, review R18)
export const EXPECTED_HEADERS = TRAFFIC.expected_headers;
export const HP_BIT = Object.fromEntries(EXPECTED_HEADERS.map((h, i) => [h, 1 << i]));
export const HP_COOKIE = HP_BIT.cookie, HP_REFERER = HP_BIT.referer;
export const HP_AFD = TRAFFIC.hp_afd, HP_APP = TRAFFIC.hp_app, HP_LOGGED = TRAFFIC.hp_logged;
export const HP_EXPECTED_MASK = (1 << EXPECTED_HEADERS.length) - 1;
export const HSET_MAX_NAMES = TRAFFIC.hset_max_names, HSET_MAX_NAME_LEN = TRAFFIC.hset_max_name_len;
const TOKEN_NAME = /^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/;

function hval(v) {
  if (Array.isArray(v)) v = v.map((x) => pyStr(x)).join(",");
  return toStr(v);
}

/** parser._headers_and_set: [kept headers, hset, hpres, names skipped] of an APIM header object */
function headersAndSet(h) {
  const out = {};
  if (!truthy(h)) return [out, 0, 0, 0];
  if (typeof h === "string") {
    try { h = pyLoads(h); } catch { return [out, 0, 0, 0]; }
  }
  let items;
  if (isDict(h)) items = Object.entries(h);
  else if (Array.isArray(h)) {
    items = h.filter(isDict).map((d) => [
      truthy(get(d, "name")) ? get(d, "name") : get(d, "Name"),
      truthy(get(d, "value")) ? get(d, "value") : get(d, "Value")]);
  } else return [out, 0, 0, 0];
  const names = new Set();
  let pres = 0, bad = 0;
  for (const [k, v] of items) {
    if (typeof k !== "string") continue;
    const kl = lower(k);
    if (KEEP_HEADERS.has(kl) && !Object.hasOwn(out, kl)) out[kl] = hval(v);
    if (cpLen(k) > HSET_MAX_NAME_LEN || !TOKEN_NAME.test(k)) { bad++; continue; }
    if (!names.has(kl)) {
      if (names.size >= HSET_MAX_NAMES) continue;
      names.add(kl);
    }
    const b = Object.hasOwn(HP_BIT, kl) ? HP_BIT[kl] : 0;
    if (b && !(pres & b) && hval(v)) pres |= b;
  }
  if (!names.size) return [out, 0, 0, bad];
  const hs = hash32([...names].sort(cmpStr).join(","), 11) || 1;
  return [out, hs, pres | HP_LOGGED, bad];
}

export const inc = (stats, k, n = 1) => { stats[k] = (stats[k] || 0) + n; };

// -------------------------------------------------------------------------- configuration

const CTX = new WeakMap();
const CTX_FIELDS = ["categories", "extra_categories", "allow_cidrs", "afd_backend", "trusted_proxies",
  "cisa_rules", "cisa_suppress"];
function ctxOf(cfg) {
  let c = CTX.get(cfg);
  // per record: the cached context holds while the five lists are the same arrays of the same
  // length; otherwise compare their contents (a JSON key, as before)
  if (c && CTX_FIELDS.every((f, i) => c.refs[i] === cfg[f] && c.lens[i] === (cfg[f] ? cfg[f].length : -1))) return c;
  const key = JSON.stringify([cfg.categories, cfg.extra_categories, cfg.allow_cidrs, cfg.afd_backend, cfg.trusted_proxies,
    cfg.cisa_rules, cfg.cisa_suppress]);
  if (c && c.key === key) {
    c.refs = CTX_FIELDS.map((f) => cfg[f]);
    c.lens = CTX_FIELDS.map((f) => (cfg[f] ? cfg[f].length : -1));
    return c;
  }
  c = {
    key, cfg, refs: CTX_FIELDS.map((f) => cfg[f]), lens: CTX_FIELDS.map((f) => (cfg[f] ? cfg[f].length : -1)),
    cats: new Set(cfg.categories), extras: new Set(cfg.extra_categories || []),
    allow: cfg.allow_cidrs && cfg.allow_cidrs.length ? classifier(cfg.allow_cidrs) : null,
    probeSrc: classifier([...(cfg.afd_backend || []), ...(cfg.trusted_proxies || [])]),
    cisa: cisa.forCfg(cfg), suppress: cisa.suppressMap(cfg.cisa_suppress),
  };
  CTX.set(cfg, c);
  return c;
}

const probeSource = (ctx, ip) => !!ip && (internalIp(ip) || (!!ctx.probeSrc && ctx.probeSrc.contains(ip)));

function probeCheck(fam, ua, ctx, ip, stats) {
  if (probeSource(ctx, ip)) {
    inc(stats, "health_probe");
    return [fam, true];
  }
  inc(stats, "health_probe_untrusted");
  return [uaFamilyNotProbe(ua), false];
}

function urlParts(uri, hostHint) {
  const [uh, rawp, rawq] = uri ? splitUrl(uri) : ["", "", ""];
  const host = hostHint ? stripPort(hostHint) : uh;
  const [path, double] = normalisePath(rawp);
  return [host, path, rawq, double];
}

function web(method, path, rawq, cfg, operation = "") {
  let [route, ids] = template(path);
  const qk = queryKeys(rawq);
  const [bits, family] = classify(method, path, rawq, cfg, { operation, qkeys: qk });
  if (bits & B_STATIC) ids = [];
  return [route, ids, qk, bits, family, redactedPath(path)];
}

// ------------------------------------------------------------------------------- normalisers

function afd(rec, props, ctx, stats, keep) {
  let [timeS, rid, tracking, method, httpver, uri, hostname, reqb, respb, ua, cip, sip, taken,
    secproto, ja4, sni, statusRaw, details, pop, cache, errinfo, result, ourl, oname, bhost,
    referer, referrer, recvd, qd] = read("afd", rec, props);
  let flags = 0;
  if (recvd === false || (typeof recvd === "string" && lower(pyStrip(recvd)) === "false")) {
    inc(stats, "edge_shield");
    if (!keep) return null;
    flags |= B_SHIELD;
  }
  ua = typeof ua === "string" ? ua : "";
  let fam = uaFamily(ua);
  cip = stripIpPort(toStr(cip));
  sip = stripIpPort(toStr(sip));
  if (fam === "healthprobe") {
    let probe;
    [fam, probe] = probeCheck(fam, ua, ctx, sip || cip, stats);
    if (probe) {
      if (!keep) return null;
      flags |= B_PROBE;
    }
  }
  if (ctx.allow !== null && ctx.allow.contains(sip || cip)) {
    inc(stats, "allow_rejected");
    return null;
  }
  const ts = parseTime(timeS);
  if (ts === null || ts === undefined) {
    inc(stats, "bad_time");
    return null;
  }
  uri = toStr(uri);
  const [host, path, rawq] = urlParts(uri, toStr(hostname));
  if (!host && !uri) {
    inc(stats, "bad_record");
    return null;
  }
  method = typeof method === "string" && method ? up(method) : "";
  const [route, ids, qk, bits, family, spath] = web(method, path, rawq, ctx.cfg);
  const status = toInt(statusRaw);
  const det = toStr(details);
  const sub = det && det !== toStr(statusRaw) ? istr(det) : "";
  let err = toStr(errinfo);
  err = err && err !== "NoError" ? istr(err) : "";
  result = truthy(result) ? istr(toStr(result)) : "";
  const ourlS = toStr(ourl), onameS = toStr(oname), bhostS = toStr(bhost);
  const forwarded = !!(ourlS || onameS || bhostS);
  let bh = "", bp = "";
  if (forwarded) {
    bh = onameS || bhostS ? stripPort(onameS || bhostS) : "";
    if (ourlS) {
      const [ouh, orawp] = splitUrl(ourlS);
      bh = bh || ouh;
      bp = redactedPath(normalisePath(orawp)[0]);
    }
  }
  const sniS = truthy(sni) ? low(toStr(sni)) : "";
  if ((sniS && host && sniS !== host) || result === "SSLMismatchedSNI") flags |= B_SNI;
  const ref = toStr(referer) || toStr(referrer);
  tracking = toStr(tracking);
  const rid_ = tracking ? "afd|" + tracking
    : "afd|" + sha(timeS, cip, sip, host, method, spath, qdigest(qd, rawq), statusRaw, ua,
      toStr(reqb), toStr(respb), toStr(taken));
  const shp = pshapeOf(path, rawq, qd, stats);
  return withMore(withShape(withRid(webRequest(
    rid_, "afd", ts, resource(toStr(rid)), host, method, spath, route, qk, ids, status, sub,
    err, "", null, toInt(reqb), toInt(respb), toFloat(taken) * 1000.0, cpSlice(w3cUa(ua), 0, MAX_UA), fam,
    cip, sip, "", tracking, "", "", forwarded, null,
    truthy(cache) ? up(toStr(cache)) : "", truthy(httpver) ? httpVersion(toStr(httpver)) : "",
    truthy(secproto) ? tlsVersion(toStr(secproto)) : "", truthy(ja4) ? istr(toStr(ja4)) : "", sniS,
    result, truthy(pop) ? istr(toStr(pop)) : "", ref ? splitUrl(ref)[0] : "", "", "", "", "", "",
    bh, bp, "", null, flags | bits, family), toStr(rid)), shp),
  { hpres: ref ? (HP_AFD | HP_REFERER) : HP_AFD, marks: marksOf(path, rawq, qd, bits, ctx.cfg, stats) });
}

function waf(rec, props, ctx, stats) {
  let [timeS, rid, tracking, cip, sip, uri, hostHint, policy, mode, rule, action, details] =
    read("waf", rec, props);
  cip = stripIpPort(toStr(cip));
  sip = stripIpPort(toStr(sip));
  if (ctx.allow !== null && ctx.allow.contains(sip || cip)) {
    inc(stats, "allow_rejected");
    return null;
  }
  const ts = parseTime(timeS);
  if (ts === null || ts === undefined) {
    inc(stats, "bad_time");
    return null;
  }
  uri = toStr(uri);
  const [host, path, rawq] = urlParts(uri, toStr(hostHint));
  if (!host && !uri) {
    inc(stats, "bad_record");
    return null;
  }
  rule = toStr(rule);
  const [ruleset, version, group, ruleId] = parseRuleName(rule);
  const act = normaliseAction(toStr(action));
  const names = [], values = [];
  if (typeof details === "string" && details) {
    try { details = pyLoads(details); } catch { details = null; }
  }
  let matches = null;
  if (isDict(details)) {
    const a = get(details, "matches");
    matches = truthy(a) ? a : get(details, "Matches");
  }
  if (Array.isArray(matches)) {
    for (const m of matches) {
      if (!isDict(m) || names.length >= MAX_MATCH_VARS) continue;
      const vn = Object.hasOwn(m, "matchVariableName") ? m.matchVariableName : get(m, "MatchVariableName");
      const vr = cpSlice(toStr(vn), 0, MAX_MATCH_NAME);
      names.push(vr);
      const vv = Object.hasOwn(m, "matchVariableValue") ? m.matchVariableValue : get(m, "MatchVariableValue");
      values.push(redactMatchValue(vr, vv));
    }
  }
  tracking = toStr(tracking);
  const hid = tracking ? `waf|${tracking}|${rule}|${act}`
    : "waf|" + sha(timeS, cip, host, redactedPath(path), rule, act);
  const [ps, pe, pst, qp] = pshapeOf(path, rawq, null, null);     // counted on the access rows only
  return wafHit(hid, ts, tracking, resource(toStr(rid)), istr(toStr(policy)),
    normaliseMode(toStr(mode)), rule, ruleset, version, group, ruleId, act, host,
    redactedPath(path), queryKeys(rawq), cip, sip, names, values, resourceId(toStr(rid)), "",
    ps, pe, "waf", qp, pst, marksOf(path, rawq, null, wafBits(path, rawq), ctx.cfg, null));
}

function apim(rec, props, ctx, stats, keep) {
  let [timeS, rid, method, url, statusRaw, bstatus, reqsize, respsize, duration, total, api, op,
    sub, product, user, burl, cache, tlsv, proto, caller, hdrs, lasterr, lreason, lsource, corr,
    qd] = read("apim", rec, props);
  const [hdr, hset, hpres, bad] = headersAndSet(hdrs);
  if (bad) inc(stats, "hset_bad_name", bad);
  const ua = Object.hasOwn(hdr, "user-agent") ? hdr["user-agent"] : "";
  let fam = uaFamily(ua);
  let flags = 0;
  if (fam === "healthprobe") {
    let probe;
    [fam, probe] = probeCheck(fam, ua, ctx, stripIpPort(toStr(caller)), stats);
    if (probe) {
      if (!keep) return null;
      flags |= B_PROBE;
    }
  }
  const ts = parseTime(timeS);
  if (ts === null || ts === undefined) {
    inc(stats, "bad_time");
    return null;
  }
  url = toStr(url);
  const [host, path, rawq] = urlParts(url, "");
  if (!host && !url) {
    inc(stats, "bad_record");
    return null;
  }
  const cip = stripIpPort(toStr(caller));
  if (!cip) inc(stats, "apim_no_ip");
  else if (ctx.allow !== null && ctx.allow.contains(cip)) flags |= B_ALLOW;
  method = typeof method === "string" && method ? up(method) : "";
  api = truthy(api) ? istr(toStr(api)) : "";
  op = truthy(op) ? istr(toStr(op)) : "";
  let [route, ids, qk, bits, family, spath] = web(method, path, rawq, ctx.cfg, op);
  if (api) route = apiRoute(api, op);
  let reason = "", source = "";
  if (isDict(lasterr)) {
    reason = toStr(Object.hasOwn(lasterr, "reason") ? lasterr.reason : get(lasterr, "Reason"));
    source = toStr(Object.hasOwn(lasterr, "source") ? lasterr.source : get(lasterr, "Source"));
  }
  reason = reason || toStr(lreason);
  source = source || toStr(lsource);
  let bh = "", bp = "";
  burl = toStr(burl);
  if (burl) {
    const [h2, braw] = splitUrl(burl);
    bh = h2;
    bp = redactedPath(normalisePath(braw)[0]);
  }
  corr = toStr(corr);
  const subS = truthy(sub) ? istr(toStr(sub)) : "";
  const rid_ = corr ? "apim|" + corr
    : "apim|" + sha(timeS, host, spath, qdigest(qd, rawq), method, subS, toStr(statusRaw),
      toStr(total !== null ? total : duration), cip, ua, toStr(reqsize), toStr(respsize));
  const lat = duration !== null ? duration : total;
  const ref = Object.hasOwn(hdr, "referer") ? hdr.referer : "";
  const azref = hdr["x-azure-ref"];
  const shp = pshapeOf(path, rawq, qd, stats);
  return withMore(withShape(withRid(webRequest(
    rid_, "apim", ts, resource(toStr(rid)), host, method, spath, route, qk, ids,
    toInt(statusRaw), "", reason ? istr(reason) : "", source ? istr(source) : "",
    bstatus === null || toStr(bstatus) === "" ? null : toInt(bstatus), toInt(reqsize),
    toInt(respsize), toFloat(lat), cpSlice(w3cUa(ua), 0, MAX_UA), fam, cip, "",
    xffChain(Object.hasOwn(hdr, "x-forwarded-for") ? hdr["x-forwarded-for"] : ""),
    azref ? istr(azref.split(",")[0]) : "",
    "", "", false, null, truthy(cache) ? low(toStr(cache)) : "",
    truthy(proto) ? httpVersion(toStr(proto)) : "", truthy(tlsv) ? tlsVersion(toStr(tlsv)) : "",
    "", "", "", "", ref ? splitUrl(ref)[0] : "", api, op, subS,
    truthy(product) ? istr(toStr(product)) : "", toStr(user), bh, bp, "", null, flags | bits,
    family), toStr(rid)), shp), { hset, hpres, marks: marksOf(path, rawq, qd, bits, ctx.cfg, stats) });
}

const SUCCESS_RESULTS = new Set(["", "success", "succeeded", "ok"]);

function app(rec, props, ctx, stats, keep) {
  let [timeS, rid, cip, cshost, method, stem, query, statusRaw, substatus, taken, csbytes,
    scbytes, ua, referer, username, result, computer, sport, cookie, qd] = read("app", rec, props);
  ua = typeof ua === "string" ? w3cUa(ua) : "";
  let fam = uaFamily(ua);
  let flags = 0;
  if (fam === "healthprobe") {
    let probe;
    [fam, probe] = probeCheck(fam, ua, ctx, stripIpPort(toStr(cip)), stats);
    if (probe) {
      if (!keep) return null;
      flags |= B_PROBE;
    }
  }
  const ts = parseTime(timeS);
  if (ts === null || ts === undefined) {
    inc(stats, "bad_time");
    return null;
  }
  const host = truthy(cshost) ? stripPort(toStr(cshost)) : "";
  stem = toStr(stem);
  if (!host && !stem) {
    inc(stats, "bad_record");
    return null;
  }
  cip = stripIpPort(toStr(cip));
  if (cip && ctx.allow !== null && ctx.allow.contains(cip)) flags |= B_ALLOW;
  const [path] = normalisePath(stem);
  const rawq = toStr(query);
  method = typeof method === "string" && method ? up(method) : "";
  const [route, ids, qk, bits, family, spath] = web(method, path, rawq, ctx.cfg);
  const sub = toStr(substatus);
  const res = toStr(result);
  const comp = truthy(computer) ? istr(toStr(computer)) : "";
  const user = toStr(username);
  const rid_ = "app|" + sha(timeS, cip, spath, qdigest(qd, rawq), method, toStr(statusRaw), comp,
    toStr(taken), ua, toStr(csbytes), toStr(scbytes), toStr(sport));
  const ref = toStr(referer);
  const shp = pshapeOf(path, rawq, qd, stats);
  // presence only: the cookie value is never kept (design 0.1.7 section 4.3)
  const hp = HP_APP | (toStr(cookie) ? HP_COOKIE : 0) | (ref ? HP_REFERER : 0);
  return withMore(withShape(withRid(webRequest(
    rid_, "app", ts, resource(toStr(rid)), host, method, spath, route, qk, ids,
    toInt(statusRaw), sub && sub !== "0" ? istr(sub) : "",
    !SUCCESS_RESULTS.has(lower(res)) ? istr(res) : "", "", null, toInt(csbytes),
    toInt(scbytes), toFloat(taken), cpSlice(ua, 0, MAX_UA), fam, cip, "", "", "", "", "", false, null,
    "", "", "", "", "", "", "", ref ? splitUrl(ref)[0] : "", "", "", "", "", user,
    "", "", comp, null, flags | bits, family), toStr(rid)), shp),
  { hpres: hp, marks: marksOf(path, rawq, qd, bits, ctx.cfg, stats) });
}

const AGW_NO_ERROR = new Set(["", "ERRORINFO_NO_ERROR", "NoError"]);
const AGW_LOOPBACK = new Set(["127.0.0.1", "::1"]);

/** parser._agw_query */
function agwQuery(uri, rquery, orig) {
  if (rquery) return rquery[0] === "?" ? rquery.slice(1) : rquery;
  if (orig) {
    const q = splitUrl(orig)[2];
    if (q) return q;
  }
  return uri ? splitUrl(uri)[2] : "";
}

function agw(rec, props, ctx, stats, keep) {
  let [timeS, rid, txid, method, httpver, uri, rquery, orig, hostS, ohost, ua, cip, statusRaw,
    sstatus, recvb, sentb, taken, sslproto, ja4, err1, err2, wmode, , routed, , , qd] = read("agw", rec, props);
  uri = toStr(uri);
  orig = toStr(orig);
  method = typeof method === "string" && method ? up(method) : "";
  if (!method && !uri && !orig) {
    inc(stats, "agw_l4");                           // a layer-4 (TCP / TLS proxy) row
    return null;
  }
  cip = stripIpPort(toStr(cip));
  let flags = 0;
  if (AGW_LOOPBACK.has(cip)) {
    inc(stats, "agw_internal");                     // the gateway's own security process
    if (!keep) return null;
    flags |= B_PROBE;
  }
  ua = typeof ua === "string" ? ua : "";
  let fam = uaFamily(ua);
  if (fam === "healthprobe") {
    let probe;
    [fam, probe] = probeCheck(fam, ua, ctx, cip, stats);
    if (probe) {
      if (!keep) return null;
      flags |= B_PROBE;
    }
  }
  const ts = parseTime(timeS);
  if (ts === null || ts === undefined) {
    inc(stats, "bad_time");
    return null;
  }
  const hostHint = toStr(ohost) || toStr(hostS);
  const rawp = splitUrl(uri || orig)[1];
  const host = hostHint ? stripPort(hostHint) : splitUrl(orig || uri)[0];
  const [path] = normalisePath(rawp);
  const rawq = agwQuery(uri, toStr(rquery), orig);
  if (!host && !uri && !orig) {
    inc(stats, "bad_record");
    return null;
  }
  if (cip && ctx.allow !== null && ctx.allow.contains(cip)) flags |= B_ALLOW;
  const [route, ids, qk, bits, family, spath] = web(method, path, rawq, ctx.cfg);
  const status = toInt(statusRaw);
  const ss = toStr(sstatus);
  const ostatus = ss ? toInt(ss, -1) : -1;
  let err = toStr(err1) || toStr(err2);
  err = AGW_NO_ERROR.has(err) ? "" : istr(err);
  const routedS = toStr(routed);
  const bh = routedS ? stripIpPort(pyStrip(routedS.split(",")[0])) : "";
  const mode = normaliseMode(toStr(wmode));
  if (mode === "detection") inc(stats, "waf_mode_detection");
  txid = truthy(txid) ? low(toStr(txid)) : "";
  const shp = pshapeOf(path, rawq, qd, stats);
  const rid_ = txid ? "agw|" + txid
    : "agw|" + sha(timeS, cip, host, method, spath, qdigest(qd, rawq), toStr(statusRaw), ua,
      toStr(recvb), toStr(sentb), toStr(taken));
  return withMore(withShape(withRid(webRequest(
    rid_, "agw", ts, resource(toStr(rid)), host, method, spath, route, qk, ids, status, "",
    err, "", null, toInt(recvb), toInt(sentb), toFloat(taken) * 1000.0, cpSlice(w3cUa(ua), 0, MAX_UA),
    fam, cip, "", "", txid, "", "", !!routedS, ostatus >= 0 ? ostatus : null, "",
    truthy(httpver) ? httpVersion(toStr(httpver)) : "",
    truthy(sslproto) ? tlsVersion(toStr(sslproto)) : "", truthy(ja4) ? istr(toStr(ja4)) : "", "",
    "", "", "", "", "", "", "", "", bh, "", "", null, flags | bits, family), toStr(rid)), shp),
  { waf_mode: mode, marks: marksOf(path, rawq, qd, bits, ctx.cfg, stats) });
}

// "<data> found within [VAR:name:value]" and "Matched Data: <x> found within VAR:name: <y>":
// the variable and its name; the value is never kept (ASCII classes, as parser._AGW_WITHIN)
const AGW_WITHIN = /found within \[?([A-Z_]{2,40})(?::([A-Za-z0-9_.-]{1,64})(?=[:\] \t\n\r\f\v]|$))?/;
const AGW_NAMED = new Set(["ARGS", "ARGS_GET", "ARGS_POST", "ARGS_JSON", "REQUEST_HEADERS",
  "REQUEST_COOKIES", "FILES", "XML", "TX"]);
const AGW_MATCHED = "matched data:";
const AGW_VARS = { ARGS: "QueryParamValue", ARGS_GET: "QueryParamValue",
  ARGS_POST: "PostParamValue", ARGS_JSON: "PostParamValue",
  REQUEST_HEADERS: "RequestHeader", REQUEST_COOKIES: "CookieValue",
  REQUEST_COOKIES_NAMES: "CookieValue", REQUEST_BODY: "RequestBody",
  XML: "RequestBody", JSON: "RequestBody", FILES: "RequestBody",
  FILES_NAMES: "RequestBody", REQUEST_FILENAME: "RequestUri", REQUEST_BASENAME: "RequestUri",
  REQUEST_URI: "UriText", REQUEST_URI_RAW: "UriText", REQUEST_LINE: "UriText", QUERY_STRING: "UriText" };

/** parser._agw_var */
function agwVar(v) {
  if (!v) return "data";
  const i = v.indexOf(":");
  const col = i < 0 ? v : v.slice(0, i);
  const sep = i < 0 ? "" : ":", name = i < 0 ? "" : v.slice(i + 1);
  const cu = upper(col);
  if (!Object.hasOwn(AGW_VARS, cu)) return v;
  return AGW_VARS[cu] + sep + name;
}

/** parser._agw_match: [match variable, redacted matched value] or null */
function agwMatch(data) {
  const s = typeof data === "string" ? data : "";
  if (!s) return null;
  const m = AGW_WITHIN.exec(s);
  let v, head;
  if (m === null) { v = ""; head = s; }
  else {
    v = m[1] + (m[2] && AGW_NAMED.has(m[1]) ? ":" + m[2] : "");
    head = s.slice(0, m.index);
  }
  head = pyStrip(head);
  if (lower(cpSlice(head, 0, AGW_MATCHED.length)) === AGW_MATCHED) head = pyStrip(cpSlice(head, AGW_MATCHED.length));
  v = cpSlice(v, 0, MAX_MATCH_NAME);
  return [v, redactMatchValue(agwVar(v), head)];
}

function agwf(rec, props, ctx, stats) {
  let [timeS, rid, txid, cip, uri, hostHint, policy, , rstype, rsver, ruleid, rgroup,
    action, details, ddata, ddata2] = read("agwf", rec, props);
  cip = stripIpPort(toStr(cip));
  if (ctx.allow !== null && ctx.allow.contains(cip)) {
    inc(stats, "allow_rejected");
    return null;
  }
  const ts = parseTime(timeS);
  if (ts === null || ts === undefined) {
    inc(stats, "bad_time");
    return null;
  }
  uri = toStr(uri);
  const [host, path, rawq] = urlParts(uri, toStr(hostHint));
  if (!host && !uri) {
    inc(stats, "bad_record");
    return null;
  }
  const [ruleset, version, group, ruleId, rule, known] = agwRule(toStr(rstype), toStr(rsver), toStr(ruleid), toStr(rgroup));
  if (!known) inc(stats, "agwf_unknown_rule");
  const [act, mode] = agwAction(toStr(action));
  if (typeof details === "string" && details) {
    try { details = pyLoads(details); } catch { details = null; }
  }
  let data = null;
  if (isDict(details)) data = Object.hasOwn(details, "data") ? details.data : get(details, "Data");
  if (!truthy(data)) data = truthy(ddata) ? ddata : ddata2;
  const m = agwMatch(data);
  const names = m === null ? [] : [m[0]], values = m === null ? [] : [m[1]];
  txid = truthy(txid) ? low(toStr(txid)) : "";
  const [ps, pe, pst, qp] = pshapeOf(path, rawq, null, null);     // counted on the access rows only
  const hid = txid ? `agwf|${txid}|${ruleId}|${act}`
    : "agwf|" + sha(timeS, cip, host, redactedPath(path), rule, act);
  return wafHit(hid, ts, txid, resource(toStr(rid)), istr(toStr(policy)), mode, rule,
    ruleset, version, group, ruleId, act, host, redactedPath(path), queryKeys(rawq), cip, "",
    names, values, resourceId(toStr(rid)), "", ps, pe, "agwf", qp, pst,
    marksOf(path, rawq, null, wafBits(path, rawq), ctx.cfg, null));
}

const NORMALISERS = { afd, waf, apim, app, agw, agwf };
let parseExtra = null;
/** extras.js registers its parser here (it imports this module). */
export function setExtraParser(fn) { parseExtra = fn; }

/** One diagnostic record -> WebRequest / WafHit / ExtraEvent, or null (counted in stats). */
export function parseRecord(rec, cfg, stats = {}, { keep = false } = {}) {
  inc(stats, "records");
  if (!isDict(rec)) {
    inc(stats, "bad_record");
    return null;
  }
  const raw = category(rec);
  const cat = webCategory(raw);
  const c = ctxOf(cfg);
  if (!cat || !c.cats.has(cat)) {
    const src = !cat ? extraCategory(raw) : "";
    if (src && c.extras.has(src)) {
      const ev = parseExtra(rec, src, cfg, stats);
      if (ev !== null) inc(stats, src);
      return ev;
    }
    if (raw === cisa.SLICE_CATEGORY) {                 // an IR slice end (read_ir slices)
      stats.records -= 1;
      cisa.countSlice(c.cisa, rec, stats);
      return null;
    }
    inc(stats, "skipped_category");
    return null;
  }
  const props = properties(rec, stats);
  if (props === null) {
    inc(stats, "bad_json");
    return null;
  }
  let item = NORMALISERS[cat](rec, props, c, stats, keep);
  if (item !== null) {
    inc(stats, cat);
    if (c.cisa !== null) {
      const ioc = cisa.recordSlot(c.cisa, rec, cat, stats, c.suppress);
      if (ioc) item = replace(item, { ioc });
      cisa.countHits(stats, cat, ioc, cisa.itemIpIds(c.cisa, item, c.suppress));
    }
  }
  return item;
}
