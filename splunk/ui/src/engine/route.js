// route.py: URLs -> hosts, paths, route templates, query keys, ids and request classes.
//
// A faithful port: Python's str methods (strip, lower, isdigit, len in code points), its
// regex classes (pyre.js) and urllib.parse.unquote(errors="replace") are reproduced, so the
// same request gives the same route, flags and family. The lru caches become bounded Maps.

import {
  ASPNET_INDICATORS, ASPNET_KINDS, LOGIN_OPERATIONS, LOGIN_ROUTES, SCRIPT_EXT, SENSITIVE_EXCLUDE,
  SENSITIVE_ROUTES, SENSITIVE_STEMS, SECRET_FAMILIES, STATIC_EXT, VIEWSTATE_KEYS, WRITE_METHODS,
  WSDL_KEYS,
} from "./config.js";
import { pyre, pyFull, lastgroup, escape } from "./pyre.js";
import { pyStrip, lower, isDigit, cpLen, cpSlice, countOf, cmpStr } from "./pystr.js";
import { hash32Raw } from "./hash.js";
import { fromHex, pyRoundInt } from "./pyfmt.js";
import GEN_TABLES from "./generated/tables.json" with { type: "json" };
const TRAFFIC = GEN_TABLES.traffic;

export const MAX_SEGMENTS = 12, MAX_ROUTE_LEN = 200, MAX_IDS = 4;
export const MAX_QUERY_KEYS = 16, MAX_QUERY_KEY_LEN = 32;

/** A Map used as Python's lru_cache stand-in: cleared when full (results are pure). */
export function memo(fn, max = 65536) {
  const m = new Map();
  return (k) => {
    let v = m.get(k);
    if (v === undefined) {
      v = fn(k);
      if (m.size >= max) m.clear();
      m.set(k, v);
    }
    return v;
  };
}

// ------------------------------------------------------------------------------------ flags

export const PAYLOAD_KINDS = ["traversal", "sqli", "xss", "jndi", "cmd", "ssrf"];
export const FLAGS = ["static", "secret", "login", "write", "script", "double_encoded",
  ...PAYLOAD_KINDS.map((k) => `payload:${k}`), ...ASPNET_KINDS.map((k) => `aspnet:${k}`),
  "health_probe", "edge_shield", "waf_only", "via_afd", "via_apim", "direct", "xff_spoof",
  "hostile", "sni_mismatch", "allow", "known_scanner",
  // 0.1.7: an Application Gateway row from a trusted proxy; an App Service row from agw_subnets
  "via_proxy", "via_agw"];
export const FLAG_BIT = Object.fromEntries(FLAGS.map((n, i) => [n, 2 ** i]));
// 31 flags: bit 30 is the highest, so plain JS bit operators (32-bit) are exact and positive.
export let PAYLOAD_MASK = 0;
for (const k of PAYLOAD_KINDS) PAYLOAD_MASK |= FLAG_BIT[`payload:${k}`];
export let ASPNET_MASK = 0;
for (const k of ASPNET_KINDS) ASPNET_MASK |= FLAG_BIT[`aspnet:${k}`];
const [B_TILDE, B_AXD, B_DIAG, B_WSDL, B_BIN, B_VIEWSTATE] = ASPNET_KINDS.map((k) => FLAG_BIT[`aspnet:${k}`]);
const B_STATIC = FLAG_BIT.static, B_SECRET = FLAG_BIT.secret, B_LOGIN = FLAG_BIT.login;
const B_WRITE = FLAG_BIT.write, B_SCRIPT = FLAG_BIT.script, B_DOUBLE = FLAG_BIT.double_encoded;

/** The sorted flag names of a bit set (WebRequest.flag_names without the sensitive part). */
export function flagNames(flags) {
  const out = [];
  for (const n of FLAGS) if (flags & FLAG_BIT[n]) out.push(n);
  return out;
}

// ------------------------------------------------------------------------- percent decoding

const DEC = new TextDecoder("utf-8", { fatal: false, ignoreBOM: true });
const HEX = (c) => (c >= 48 && c <= 57) || (c >= 65 && c <= 70) || (c >= 97 && c <= 102);
const hexv = (c) => (c <= 57 ? c - 48 : (c | 32) - 87);

function unquoteAscii(s) {
  // urllib.parse.unquote_to_bytes on an ASCII run, then .decode("utf-8", "replace")
  const bytes = [];
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c === 37 && i + 2 < s.length + 0 && HEX(s.charCodeAt(i + 1)) && HEX(s.charCodeAt(i + 2))) {
      bytes.push(hexv(s.charCodeAt(i + 1)) * 16 + hexv(s.charCodeAt(i + 2)));
      i += 2;
    } else bytes.push(c);
  }
  return DEC.decode(new Uint8Array(bytes));
}

/** urllib.parse.unquote(s, errors="replace") */
export function unquote(s) {
  if (!s.includes("%")) return s;
  let out = "", i = 0;
  const n = s.length;
  while (i < n) {
    let j = i;
    while (j < n && s.charCodeAt(j) < 0x80) j++;
    if (j > i) out += unquoteAscii(s.slice(i, j));
    i = j;
    while (j < n && s.charCodeAt(j) >= 0x80) j++;
    out += s.slice(i, j);
    i = j;
  }
  return out;
}

/** urllib.parse.unquote_plus(s, errors="replace") */
export const unquotePlus = (s) => unquote(s.replaceAll("+", " "));

const SAFE_QUOTE = /[A-Za-z0-9_.\-~]/;
/** urllib.parse.quote(s, safe="") */
export function quote(s) {
  let out = "";
  for (const b of new TextEncoder().encode(s)) {
    const ch = String.fromCharCode(b);
    out += b < 0x80 && SAFE_QUOTE.test(ch) ? ch : "%" + b.toString(16).toUpperCase().padStart(2, "0");
  }
  return out;
}

// ------------------------------------------------------------------------------ hosts, URLs

/** 'Shop.Contoso.com:443' -> 'shop.contoso.com' */
export const stripPort = memo((host) => {
  let h = lower(pyStrip(host));
  if (!h || h === "-" || h === "n/a") return "";
  if (h[0] === "[") {
    const end = h.indexOf("]");
    return end > 0 ? h.slice(1, end) : h.slice(1);
  }
  const i = h.lastIndexOf(":");
  if (i >= 0 && countOf(h, ":") === 1) h = h.slice(0, i);
  return h.replace(/\.+$/, "");
}, 16384);

/** (host, raw path, raw query) of an absolute URL, '/path?q' or 'path'. */
export function splitUrl(url) {
  if (!url || typeof url !== "string" || url === "N/A" || url === "-") return ["", "", ""];
  let s = pyStrip(url);
  let host = "";
  const i = s.indexOf("://");
  if (i > 0 && i < 12) {
    const rest = s.slice(i + 3);
    let j = rest.length;
    for (const ch of "/?#") {
      const k = rest.indexOf(ch);
      if (k >= 0 && k < j) j = k;
    }
    const auth = rest.slice(0, j);
    const at = auth.lastIndexOf("@");
    host = stripPort(at >= 0 ? auth.slice(at + 1) : auth);
    s = rest.slice(j);
  }
  const h = s.indexOf("#");
  if (h >= 0) s = s.slice(0, h);
  const q = s.indexOf("?");
  if (q >= 0) return [host, s.slice(0, q), s.slice(q + 1)];
  return [host, s, ""];
}

const PCT = /%[0-9a-fA-F]{2}/;
const CTRL = /[\x00-\x1f\x7f-\x9f]/;
const CTRL_G = /[\x00-\x1f\x7f-\x9f]/g;

/** [path decoded once with '//' collapsed and '' -> '/', double_encoded] */
export function normalisePath(raw) {
  let p = raw;
  let double = false;
  if (p.includes("%")) {
    p = unquote(p);
    double = p.includes("%") && PCT.test(p);
  }
  if (CTRL.test(p)) p = p.replace(CTRL_G, "");
  if (p.includes("//")) while (p.includes("//")) p = p.replaceAll("//", "/");
  if (!p) p = "/";
  else if (p[0] !== "/") p = "/" + p;
  return [p, double];
}

// ------------------------------------------------------------------------------- templating

export const GUID = pyFull("[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}");
const EMAIL = pyFull("[^@]+@[^@]*\\.[^@]*");
const DATE = pyFull(String.raw`\d{4}-\d{2}-\d{2}|(?:19|20)\d{6}`);
const ID = pyFull(String.raw`\d+|[A-Za-z]\d{3,}`);
const HEXRE = pyFull("[0-9a-fA-F]{16,}");
const B64 = pyFull(String.raw`[A-Za-z0-9_\-+/=]{20,}`);
export const JWT_SRC = String.raw`[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]*`;
const JWT = pyFull(JWT_SRC);
export const MAX_HEX_ID = 32;
const HAS_DIGIT = pyre(String.raw`\d`);
const HAS_ALPHA = /[A-Za-z]/;
export const KEEP_VALUE = new Set(["{guid}", "{id}", "{hex}"]);
export const REDACT_VALUE = new Set(["{email}", "{b64}", "{jwt}", "{token}"]);

/** The placeholder for one path segment, or "" when it stays as it is. */
export const segment = memo((seg) => {
  const n = cpLen(seg);
  if (!seg || (n < 2 && !isDigit(seg))) return "";
  if (n === 36 && GUID.test(seg)) return "{guid}";
  if (seg.includes("@") && EMAIL.test(seg)) return "{email}";
  if (seg.includes(".")) {
    if (n >= 30 && countOf(seg, ".") === 2 && JWT.test(seg)) return "{jwt}";
    return "";
  }
  if (DATE.test(seg)) return "{date}";
  if (ID.test(seg)) return "{id}";
  if (n >= 16 && HEXRE.test(seg)) return n <= MAX_HEX_ID ? "{hex}" : "{token}";
  if (n >= 20 && B64.test(seg) && HAS_DIGIT.test(seg) && HAS_ALPHA.test(seg)) return "{b64}";
  return "";
});

/** [lower-case route template, kept {guid}/{id}/{hex} values (at most MAX_IDS)] */
export const template = memo((path) => {
  const segs = path.split("/");
  let out = [];
  const ids = [];
  for (const seg of segs) {
    const ph = seg ? segment(seg) : "";
    if (ph) {
      out.push(ph);
      if (KEEP_VALUE.has(ph) && ids.length < MAX_IDS) ids.push(seg);
    } else out.push(lower(seg));
  }
  if (out.length > MAX_SEGMENTS + 1) out = [...out.slice(0, MAX_SEGMENTS + 1), "\u2026"];
  let route = out.join("/") || "/";
  if (cpLen(route) > MAX_ROUTE_LEN) route = cpSlice(route, 0, MAX_ROUTE_LEN);
  return [route, ids];
}, 131072);

/** The path with {email}/{b64}/{jwt}/{token} segments replaced by their placeholder. */
/** route.route_family: the template up to its first placeholder segment, else the parent
 * directory ("/a/{id}/b" -> "/a/", "/admin/login.php" -> "/admin/", "/" -> "/") */
export const routeFamily = memo((route) => {
  const segs = route.split("/");
  for (let i = 0; i < segs.length; i++) if (segs[i].startsWith("{")) return segs.slice(0, i).join("/") + "/";
  const i = route.lastIndexOf("/");
  return i >= 0 ? route.slice(0, i + 1) : route;
});

export const redactedPath = memo((path) => {
  const segs = path.split("/");
  let changed = false;
  for (let i = 0; i < segs.length; i++) {
    const seg = segs[i];
    if (seg && (seg.includes("@") || cpLen(seg) >= 20)) {
      const ph = segment(seg);
      if (REDACT_VALUE.has(ph)) { segs[i] = ph; changed = true; }
    }
  }
  return changed ? segs.join("/") : path;
}, 131072);

/** Sorted, unique, lower-case query keys (<= 16 keys of <= 32 chars). */
export function queryKeys(query) {
  if (!query || query === "-") return [];
  const raw = new Set();
  for (const p of query.split("&")) {
    const e = p.indexOf("=");
    raw.add(e < 0 ? p : p.slice(0, e));
  }
  const keys = new Set();
  for (let k of raw) {
    if (k.includes("%") || k.includes("+")) k = unquotePlus(k);
    k = cpSlice(lower(pyStrip(k)), 0, MAX_QUERY_KEY_LEN);
    if (k) keys.add(k);
  }
  if (!keys.size) return [];
  return [...keys].sort(cmpStr).slice(0, MAX_QUERY_KEYS);
}

/** 'api:orders/get-order'; 'api:orders' without an operation; '' without an api. */
export function apiRoute(api, operation) {
  if (!api) return "";
  const a = lower(pyStrip(api)), o = lower(pyStrip(operation || ""));
  return o ? `api:${a}/${o}` : `api:${a}`;
}

const LOGIN_OP = pyre(LOGIN_OPERATIONS, "i");
export const isLoginOperation = (op) => !!op && LOGIN_OP.test(op);

// --------------------------------------------------------------------------- classification

function combined(families) {
  return pyre(families.map(([name, pat]) => `(?P<${name}>${pat})`).join("|"));
}

class Tables {
  constructor(customSensitive, customLogin) {
    const fams = Object.entries(SENSITIVE_ROUTES);
    if (customSensitive.length) fams.push(["custom", customSensitive.map((p) => `(?:${p})`).join("|")]);
    this.sensitive = combined(fams);
    this.exclude = pyre(SENSITIVE_EXCLUDE.join("|"));
    this.login = pyre([...LOGIN_ROUTES, ...customLogin].map((p) => `(?:${p})`).join("|"));
    this.gateSensitive = !customSensitive.length;
    this.pathCache = new Map();
  }
}
const TABLES = new Map();
export function tables(customSensitive = [], customLogin = []) {
  const k = JSON.stringify([customSensitive, customLogin]);
  let t = TABLES.get(k);
  if (!t) {
    if (TABLES.size >= 16) TABLES.clear();
    t = new Tables(customSensitive, customLogin);
    TABLES.set(k, t);
  }
  return t;
}

function ext(last) {
  const i = last.lastIndexOf(".");
  return i > 0 ? last.slice(i) : "";
}

const ASPNET = Object.fromEntries(Object.entries(ASPNET_INDICATORS).map(([k, p]) => [k, pyre(p)]));
const STEMS_RE = new RegExp(SENSITIVE_STEMS.map(escape).join("|"), "u");
const WSDL_JS = ["/js", "/jsdebug"];

function aspnetPath(lp, gate = true) {
  let bits = 0;
  if (!gate || lp.includes("~")) if (ASPNET.tilde.test(lp)) bits |= B_TILDE;
  if (!gate || lp.includes(".axd")) {
    if (ASPNET.axd.test(lp)) bits |= B_AXD;
    if (ASPNET.diag.test(lp)) bits |= B_DIAG;
  }
  if (!gate || lp.includes(".asmx") || lp.includes(".svc")) if (ASPNET.wsdl.test(lp)) bits |= B_WSDL;
  if (!gate || lp.includes("/bin") || lp.includes("/app_") || lp.includes("/aspnet_client")) {
    if (ASPNET.bin.test(lp)) bits |= B_BIN;
  }
  return bits;
}

function pathClassRaw(path, tabs, gate) {
  const lp = lower(path);
  let bits = 0;
  const last = lp.slice(lp.lastIndexOf("/") + 1);
  const e = last.includes(".") ? ext(last) : "";
  if (e) {
    if (STATIC_EXT.has(e)) bits |= B_STATIC;
    else if (SCRIPT_EXT.has(e)) bits |= B_SCRIPT;
  }
  if (path.includes("%") && PCT.test(path)) bits |= B_DOUBLE;
  let family = "";
  if (!gate || !tabs.gateSensitive || lp.includes(".") || STEMS_RE.test(lp)) {
    const m = tabs.sensitive.exec(lp);
    if (m && !tabs.exclude.test(lp)) {
      family = lastgroup(m);
      if (SECRET_FAMILIES.has(family)) bits |= B_SECRET;
    }
  }
  if (tabs.login.test(lp)) bits |= B_LOGIN;
  bits |= aspnetPath(lp, gate);
  return [bits, family];
}

function pathClass(path, tabs) {
  let v = tabs.pathCache.get(path);
  if (v === undefined) {
    v = pathClassRaw(path, tabs, true);
    if (tabs.pathCache.size >= 131072) tabs.pathCache.clear();
    tabs.pathCache.set(path, v);
  }
  return v;
}

const PAYLOAD = pyre([
  String.raw`(?P<traversal>\.\./|\.\.\\|%2e%2e|\.\.%2f|\.\.%5c|etc/passwd|boot\.ini|win\.ini)`,
  String.raw`(?P<sqli>'\s*or\s|union(?:\s|/\*.*?\*/)+(?:all\s+)?select|sleep\s*\(|benchmark\s*\(|'[^\n]{0,40}?--)`,
  String.raw`(?P<xss><script|javascript:|onerror\s*=)`,
  String.raw`(?P<jndi>\$\{jndi:)`,
  String.raw`(?P<cmd>[;|]\s*(?:id\b|whoami|cat\s))`,
  String.raw`(?P<ssrf>169\.254\.169\.254|metadata\.google)`,
].join("|"), "", "g");
const CMD_KEY = /(?:^|&)(?:cmd|exec|c)=/i;
const GATE_RE = /["$%'();<>\\|]|\.\.|passwd|win\.ini|boot\.ini|169\.254\.|metadata\.|union|select|javascript:|onerror/;
// jndi: the same string as Python's PAYLOAD_EXEMPLAR["jndi"], built so the bundle never carries the literal
// (an antivirus Log4Shell trigger; tools/av_scan.mjs checks the minified output). esbuild
// constant-folds "+" concatenation, template literals and String.fromCharCode, not join().
export const PAYLOAD_EXEMPLAR = { traversal: "../", sqli: "' or ", xss: "<script", jndi: ["$", "{jndi:"].join(""),
  cmd: ";id", ssrf: "169.254.169.254" };
export const MAX_DECODE = 3;
const SQL_COMMENT = /\/\*[\s\S]*?\*\//g;

export function decoded(s, plus, rounds) {
  const out = [];
  for (let r = 0; r < rounds; r++) {
    if (!s.includes("%") && !(plus && s.includes("+"))) break;
    const d = plus ? unquotePlus(s) : unquote(s);
    if (d === s) break;
    out.push(d);
    s = d;
  }
  return out;
}

/** The payload marker kinds (a Set) present in a decoded path and a raw query. */
export function payloadKinds(path, query, gate = true) {
  let text = lower(path);
  if (text.includes("%")) text = [text, ...decoded(text, false, MAX_DECODE - 1)].join("\n");
  if (query) {
    const rq = lower(query);
    text = `${text}?${rq}`;
    if (rq.includes("%") || rq.includes("+")) text = [text, ...decoded(rq, true, MAX_DECODE)].join("\n");
  }
  if (text.includes("/*")) text = `${text}\n${text.replace(SQL_COMMENT, " ")}`;
  const kinds = new Set();
  if (gate && !GATE_RE.test(text)) return kinds;
  PAYLOAD.lastIndex = 0;
  for (const m of text.matchAll(PAYLOAD)) kinds.add(lastgroup(m));
  return kinds;
}

const endsWithAny = (s, xs) => xs.some((x) => s.endsWith(x));
const disjoint = (set, arr) => !arr.some((x) => set.has(x));

/** [flag bits, sensitive family or ""] (route.classify). */
export function classify(method, path, query, cfg = null, { operation = "", qkeys = null, gate = true } = {}) {
  const tabs = cfg && (cfg.sensitive_routes?.length || cfg.login_routes?.length)
    ? tables([...cfg.sensitive_routes], [...cfg.login_routes]) : tables();
  let [bits, family] = gate ? pathClass(path, tabs) : pathClassRaw(path, tabs, false);
  if (WRITE_METHODS.has(method)) bits |= B_WRITE;
  if (operation && isLoginOperation(operation)) bits |= B_LOGIN;
  if (query) {
    if (qkeys === null) qkeys = queryKeys(query);
    if (bits & B_WSDL && !endsWithAny(lower(path), WSDL_JS) && disjoint(WSDL_KEYS, qkeys)) bits &= ~B_WSDL;
    if (!disjoint(VIEWSTATE_KEYS, qkeys)) bits |= B_VIEWSTATE;
  } else if (bits & B_WSDL && !endsWithAny(lower(path), WSDL_JS)) bits &= ~B_WSDL;
  let kinds = payloadKinds(path, query, gate);
  if (query && query.includes("%25") && kinds.size) bits |= B_DOUBLE;
  if (query && bits & B_SCRIPT && CMD_KEY.test(query)) kinds.add("cmd");
  for (const k of kinds) bits |= FLAG_BIT[`payload:${k}`];
  return [bits, family];
}

// ------------------------------------------------------------------- payload shape (30.2)
// route.payload_shape (DESIGN.md 30, design 2.2 with review R1/R2): two 32-bit hashes of the
// query's *class strings*, never of a raw value. pshape is the decoded, canonical form; penc the
// raw form. Code points as Python's str (cpSlice), ASCII-only lowering, code-point sort.
export const SHAPE_CACHE = 4096, SHAPE_RAW_MAX = 512, SHAPE_VALUE_MAX = 128, SHAPE_PAIRS = 16;
const WS_RUN = /[ \t\n\r\f\v]+/g;
const RUN = /([\s\S])\1+/g;
const NON_ASCII = /[^\x00-\x7f]/gu;
const ESC = /%[0-9A-Fa-f]{2}/;
const UPPER = /[A-Z]/g;

function classTable(keepCase) {
  const t = new Array(128);
  for (let c = 0; c < 128; c++) {
    const ch = String.fromCharCode(c);
    if (c >= 97 && c <= 122) t[c] = "a";
    else if (c >= 65 && c <= 90) t[c] = keepCase ? "A" : "a";
    else if (c >= 48 && c <= 57) t[c] = "9";
    else if (" \t\n\r\f\v".includes(ch)) t[c] = "_";
    else if (c >= 33 && c <= 126) t[c] = ch;
    else t[c] = "u";
  }
  return t;
}
const CLS_LOWER = classTable(false), CLS_CASE = classTable(true);

// route.TOKEN_MIN / _classes (review F1): a whole value of >= 8 letters, digits and -._~: is one
// class w; inside any value, a run of letters and digits that mixes both is one class w too.
export const TOKEN_MIN = 8;
const TOKEN = new RegExp(`^(?=[^A-Za-z0-9]*[A-Za-z0-9])[A-Za-z0-9._~:-]{${TOKEN_MIN},}$`);
const ALNUM = /[A-Za-z0-9]+/g;
const ESC_SPLIT = /(%[0-9A-Fa-f]{2})/;

/** route._classes: the uncollapsed class string (tokens as w) */
function classes(text, keepCase, whole) {
  text = text.replace(NON_ASCII, "\u0000");
  if (whole && TOKEN.test(text)) return "w";
  const t = keepCase ? CLS_CASE : CLS_LOWER;
  const tr = (x) => { let s = ""; for (let i = 0; i < x.length; i++) s += t[x.charCodeAt(i)]; return s; };
  let out = "", last = 0;
  for (const m of text.matchAll(ALNUM)) {
    if (/[0-9]/.test(m[0]) && /[A-Za-z]/.test(m[0])) {
      out += tr(text.slice(last, m.index)) + "w";
      last = m.index + m[0].length;
    }
  }
  return out + tr(text.slice(last));
}

/** route.class_shape: the character-class string of `text`, runs collapsed */
export function classShape(text, keepCase = false) {
  if (!text) return "";
  return classes(text, keepCase, true).replace(RUN, "$1");
}

/** route.raw_class: the raw-form class string (penc); a percent escape is %a / %A, never in a token */
export function rawClass(text) {
  if (!text.includes("%") || !ESC.test(text)) return classShape(text, true);
  let out = "";
  text.split(ESC_SPLIT).forEach((part, i) => {
    if (i % 2) out += /[A-F]/.test(part) ? "%A" : "%a";
    else if (part) out += classes(part, true, false);
  });
  return out.replace(RUN, "$1");
}

export const asciiLower = (s) => s.replace(UPPER, (c) => String.fromCharCode(c.charCodeAt(0) + 32));

let EXEMPLAR_FORMS = null;
function exemplarForms() {
  if (EXEMPLAR_FORMS === null) {
    const ks = Object.keys(PAYLOAD_EXEMPLAR).sort(cmpStr);
    const out = new Set();
    for (let m = 1; m < 1 << ks.length; m++) {
      out.add(quote(ks.filter((_, i) => (m >> i) & 1).map((k) => PAYLOAD_EXEMPLAR[k]).join("")));
    }
    EXEMPLAR_FORMS = out;
  }
  return EXEMPLAR_FORMS;
}

/** route.query_preredacted: every value empty or a fixed point of redactQuery (review R2) */
export function queryPreredacted(rawq) {
  if (!rawq || rawq === "-") return false;
  const forms = exemplarForms();
  let seen = false;
  for (const part of rawq.split("&")) {
    const eq = part.indexOf("=");
    if (eq < 0) continue;
    seen = true;
    const v = part.slice(eq + 1);
    if (v && !forms.has(v)) return false;
  }
  return seen;
}

const lastSegment = (path) => { const i = path.lastIndexOf("/"); return i >= 0 ? path.slice(i + 1) : path; };

function shapeName(k) {
  if (k.includes("%") || k.includes("+")) k = unquotePlus(k);
  return cpSlice(asciiLower(pyStrip(k)), 0, MAX_QUERY_KEY_LEN);
}

function shapeValue(v) {
  const d = decoded(v, true, MAX_DECODE);
  if (d.length) v = d[d.length - 1];
  v = asciiLower(v);
  if (v.includes("/*")) v = v.replace(SQL_COMMENT, " ");
  v = v.replace(WS_RUN, " ");
  return cpSlice(v, 0, SHAPE_VALUE_MAX);
}

const nz = (h) => h || 1;
const splitKV = (part) => { const eq = part.indexOf("="); return eq < 0 ? [part, ""] : [part.slice(0, eq), part.slice(eq + 1)]; };

function shape(seg, rawq) {
  const q = rawq && rawq !== "-" ? rawq : "";
  const mark = !!seg && payloadKinds(seg, "").size > 0;
  if (!q && !mark) return [0, 0, false, 0];
  if (q && queryPreredacted(q)) return [0, 0, true, 0];
  const pairs = [], raw = [];
  if (q) {
    for (const part of cpSlice(q, 0, SHAPE_RAW_MAX).split("&")) {
      if (!part) continue;
      const [k, v] = splitKV(part);
      raw.push(cpSlice(k, 0, MAX_QUERY_KEY_LEN) + "=" + rawClass(v));
    }
    for (const part of q.split("&")) {
      if (!part) continue;
      const [k, v] = splitKV(part);
      const sv = shapeValue(v);
      pairs.push([shapeName(k), classShape(sv), sv]);
    }
  }
  if (mark) {
    const sv = cpSlice(asciiLower(seg), 0, SHAPE_VALUE_MAX);
    pairs.push(["~path", classShape(sv), sv]);
    raw.push("~path=" + rawClass(cpSlice(seg, 0, SHAPE_VALUE_MAX)));
  }
  // (name, class string) decide the order; the value only breaks ties between identical
  // (name, class) pairs, which hash the same, so pshape is as before
  pairs.sort((a, b) => cmpStr(a[0], b[0]) || cmpStr(a[1], b[1]) || cmpStr(a[2], b[2]));
  const top = pairs.slice(0, SHAPE_PAIRS);
  const ps = nz(hash32Raw(top.map(([k, v]) => k + "=" + v).join("&"), 0));
  const pe = nz(hash32Raw(raw.join("&"), 1));
  return [ps, pe, false, pstatOf(top)];
}

const SHAPE_MEMO = new Map();
/** route.payload_shape4: [pshape, penc, pre-redacted, pstat] of a decoded path and a raw query */
export function payloadShape4(path, rawq) {
  const seg = lastSegment(path || "");
  if (rawq && cpLen(rawq) <= SHAPE_RAW_MAX) {
    const k = seg + "\u0000" + rawq;
    let v = SHAPE_MEMO.get(k);
    if (v === undefined) {
      v = shape(seg, rawq);
      if (SHAPE_MEMO.size >= SHAPE_CACHE) SHAPE_MEMO.clear();
      SHAPE_MEMO.set(k, v);
    }
    return v;
  }
  return shape(seg, rawq || "");
}

/** route.payload_shape3: [pshape, penc, pre-redacted] of a decoded path and a raw query */
export function payloadShape3(path, rawq) {
  return payloadShape4(path, rawq).slice(0, 3);
}

// --- payload structure numbers (design 0.1.7 section 5.1, review R16): LOG2 is Python's table
// (exact doubles), the sums run in ascending code point with the non-ASCII class last
export const PV_MIN_LEN = TRAFFIC.pv_min_len;
export const LOG2 = TRAFFIC.log2.map(fromHex);

/** route.value_entropy_q: [q, rep_q] of one shaped value (at least PV_MIN_LEN code points) */
export function valueEntropyQ(v) {
  const cps = Array.from(v);
  const n = cps.length;
  const counts = new Map();
  let u = 0;
  for (const ch of cps) {
    if (ch.codePointAt(0) < 0x80) counts.set(ch, (counts.get(ch) || 0) + 1);
    else u++;
  }
  let s = 0.0;
  for (const ch of [...counts.keys()].sort(cmpStr)) {
    const c = counts.get(ch);
    s += c * LOG2[c];
  }
  if (u) s += u * LOG2[u];
  const h = LOG2[n] - s / n;
  let q = pyRoundInt(h * 32);
  if (q > 255) q = 255;
  if (q < 0) q = 0;
  const big = new Set();
  for (let i = 0; i < n - 1; i++) big.add(cps[i] + cps[i + 1]);
  const d = big.size;
  const rep = Math.floor((2 * 255 * (n - 1 - d) + (n - 1)) / (2 * (n - 1)));
  return [q, rep];
}

function pstatOf(pairs) {
  let best = -1, bq = 0, brep = 0, qmax = 0, nv = 0;
  for (const [, , v] of pairs) {
    const n = cpLen(v);
    if (n < PV_MIN_LEN) continue;
    const [q, rep] = valueEntropyQ(v);
    nv++;
    if (q > qmax) qmax = q;
    if (n > best) { best = n; bq = q; brep = rep; }
  }
  if (!nv) return 0;
  return (bq | brep << 8 | qmax << 16 | (nv < 15 ? nv : 15) << 24) >>> 0;
}

// --- repeated parameter names (design 0.1.7 section 4.2, review R30)
export const HPP_PAIRS_MAX = TRAFFIC.hpp_pairs_max;

/** route.query_pollution: [qpol, truncated] of a raw query, before redaction. qpol can exceed
 * 32 bits (mask << 16): it is built with arithmetic, never bit operators. */
export function queryPollution(rawq) {
  if (!rawq || rawq === "-" || !rawq.includes("&")) return [0, false];
  const parts = rawq.split("&");
  const trunc = parts.length > HPP_PAIRS_MAX;
  const seen = new Map();
  for (const part of parts.slice(0, HPP_PAIRS_MAX)) {
    if (!part) continue;
    let [k, v] = splitKV(part);
    if (k.includes("%") || k.includes("+")) k = unquotePlus(k);
    k = cpSlice(lower(pyStrip(k)), 0, MAX_QUERY_KEY_LEN);
    if (!k || k.endsWith("[]")) continue;
    const e = seen.get(k);
    if (e === undefined) seen.set(k, [1, v, false]);
    else {
      e[0]++;
      if (v !== e[1]) e[2] = true;
    }
  }
  let dup = 0, conf = 0, rep = 0;
  const names = [];
  for (const [k, e] of seen) {
    if (e[0] >= 2) {
      dup++;
      names.push(k);
      if (e[2]) conf++;
      if (e[0] > rep) rep = e[0];
    }
  }
  if (!dup) return [0, trunc];
  let mask = 0;
  const qk = queryKeys(rawq);
  for (const k of names) {
    const i = qk.indexOf(k);
    if (i >= 0) mask += 2 ** i;
  }
  return [(dup < 15 ? dup : 15) + (conf < 15 ? conf : 15) * 16 + (rep < 255 ? rep : 255) * 256 + mask * 65536, trunc];
}

/** route.qpol_names: the repeated names of a packed qpol, from the request's query keys */
export function qpolNames(qpol, qk) {
  const m = Math.floor(qpol / 65536);
  return qk.filter((k, i) => Math.floor(m / 2 ** i) % 2 === 1);
}

/** route.payload_shape: [pshape, penc]; [0, 0] is "no shape" */
export function payloadShape(path, rawq) {
  const [ps, pe] = payloadShape3(path, rawq);
  return [ps, pe];
}

// -------------------------------------------------------------------------------- redaction

/** Query keys kept, values removed, except a marker value becomes its exemplar. */
export function redactQuery(query) {
  if (!query || query === "-") return query;
  const out = [];
  for (const part of query.split("&")) {
    if (!part) continue;
    const eq = part.indexOf("=");
    if (eq < 0) { out.push(part); continue; }
    const k = part.slice(0, eq), v = part.slice(eq + 1);
    const kinds = v ? [...payloadKinds("", v)].sort(cmpStr) : [];
    out.push(kinds.length ? `${k}=${quote(kinds.map((x) => PAYLOAD_EXEMPLAR[x]).join(""))}` : `${k}=`);
  }
  return out.join("&");
}

export function redactRawPath(path) {
  const segs = path.split("/");
  for (let i = 0; i < segs.length; i++) {
    const seg = segs[i];
    if (seg && (seg.includes("@") || seg.includes("%40") || cpLen(seg) >= 20)) {
      const dec = seg.includes("%") ? unquote(seg) : seg;
      if (REDACT_VALUE.has(segment(dec))) segs[i] = segment(dec);
    }
  }
  return segs.join("/");
}

/** A URL with {email}/{b64} segments masked and query values removed; host_only for Referer. */
export function redactUrl(url, { hostOnly = false } = {}) {
  if (!url || typeof url !== "string" || url === "N/A" || url === "-") return url;
  const i = url.indexOf("://");
  let prefix = "", rest = url;
  if (i > 0 && i < 12) {
    let j = url.length;
    for (const ch of "/?#") {
      const k = url.indexOf(ch, i + 3);
      if (k >= 0 && k < j) j = k;
    }
    prefix = url.slice(0, j);
    rest = url.slice(j);
    const at = prefix.lastIndexOf("@");
    if (at > i) prefix = prefix.slice(0, i + 3) + prefix.slice(at + 1);
    if (hostOnly) return prefix + "/";
  } else if (hostOnly) return "";
  const h = rest.indexOf("#");
  if (h >= 0) rest = rest.slice(0, h);
  const q = rest.indexOf("?");
  let [path, query] = q >= 0 ? [rest.slice(0, q), rest.slice(q + 1)] : [rest, ""];
  if (path && (path.includes("@") || cpLen(path) >= 20)) path = redactRawPath(path);
  return prefix + path + (q >= 0 ? "?" + redactQuery(query) : "");
}
