// CISA rule indicator matching (DESIGN.md section 26; the ARTEX contract, design 1.6, 2.1, 3.4,
// 3.5, 4.1 and 11): the port of webprint/cisa.py, with identical results to Python and to the
// generated SPL block (`webprint_cisa_web` / `webprint_cisa_extras`) on the same record.
//
// A compiled table (engine/generated/cisa_<prefix>.json, written by `python -m webprint.rules
// compile`; data, nothing in it is executed; stored wp-r18-v1 encoded and decoded once per realm,
// the first time a matcher or TABLES.<prefix> reads it: engine/r18.js) is matched against the *raw* record, before any
// projection, and only indicator ids leave this module:
//
// * Matcher.slot(rec, src): the ids of the record's text (T / O) and slot-only IP fields
//   (S, "id@a"), clause-filtered, priority-capped at max_ids, sorted by id number: what SPL
//   writes into IR f29 (with the table tag, Matcher.cell) and redaction stores in the record
//   key `webprintCisa`;
// * Matcher.roles(rec, src): roles of the raw record's IP fields ("id@a" attributed, "id@c"
//   claimed); web roles are made by the engine after the X-Forwarded-For trust;
// * merge(slot, roles): the item field `ioc` (one entry per id, @a > @c > mention);
// * Matcher.info(ioc, src): what one request contributes to a session, and its strength.
//
// Values are matched whole (no truncation); Python's str lengths (code points) only decide the
// per-value cache here, never a result.
import C261455 from "./generated/cisa_c261455.json" with { type: "json" };
import { decodeTable } from "./r18.js";
import { dumps, pyStr, pyLoads, PyFloat } from "./pyjson.js";
import { pyStrip, lower } from "./pystr.js";
import { parseIp, parseNet } from "./net.js";
import CAT from "./generated/catalogue.json" with { type: "json" };
const CISA_CATEGORY_IDS = CAT.CISA_CATEGORY_IDS || {};
import { levelMap } from "./parser.js";

// the bundled tables by prefix: lazy getters that decode the wrapper once and cache the table
// (deep-equal, key order included, to the plaintext JSON the compiler hashes)
function lazyTables(wrapped) {
  const o = {};
  for (const [p, w] of Object.entries(wrapped)) {
    let t = null;
    Object.defineProperty(o, p, { enumerable: true, get: () => t || (t = decodeTable(w)) });
  }
  return Object.freeze(o);
}
export const TABLES = lazyTables({ c261455: C261455 });
export const DEFAULT_RULES = Object.freeze(["c261455"]);

export const CELL_RE = /^(c\d+)@([0-9a-f]{12})\|(c\d+:\d+(?:@a)?(?:;c\d+:\d+(?:@a)?)*)$/;
export const TAG_RE = /^(c\d+)@([0-9a-f]{12})$/;
export const KEY = "webprintCisa";              // the record key redaction / row_to_record write
export const KEY_LOWER = "webprintcisa";
export const TIER = Object.freeze({ high: 0, medium: 1, low: 2 });
export const RANK = Object.freeze({ strong: 3, medium: 2, weak: 1, "": 0 });
export const STRENGTHS = Object.freeze(["strong", "medium", "weak"]);
export const CONF_IDX = Object.freeze({ high: 0, medium: 1, low: 2 });
export const WEB = Object.freeze(["afd", "waf", "apim", "app", "agw", "agwf"]);
const K1_7 = new Set(["keywords_1", "keywords_2", "keywords_3", "keywords_4", "keywords_5", "keywords_6", "keywords_7"]);

const own = (o, k) => Object.prototype.hasOwnProperty.call(o, k);
const isDict = (v) => v !== null && typeof v === "object" && !Array.isArray(v) && !(v instanceof PyFloat);

/** ASCII A-Z -> a-z plus the table's fold_extra (`fx`: foldExtra(); default none), nothing
 * else: U+212A KELVIN SIGN -> k and U+017F LONG S -> s, the two non-ASCII letters Splunk's
 * caseless match() folds onto ASCII (pinned by the docker e2e). One code unit to one. */
const ASCII_ONLY = /^[\x00-\x7f]*$/;

export function fold(s, fx = null) {
  // an ASCII string lower-cases natively (only A-Z change: Python's s.lower() if s.isascii())
  let out = !/[A-Z]/.test(s) ? s : ASCII_ONLY.test(s) ? s.toLowerCase() : s.replace(/[A-Z]+/g, (m) => m.toLowerCase());
  if (fx !== null && fx.re.test(out)) out = out.replace(fx.reg, (c) => fx.map[c]);
  return out;
}

/** fold()'s extra map of a table's fold_extra (null when empty) */
export function foldExtra(extra) {
  const keys = Object.keys(extra || {});
  if (!keys.length) return null;
  for (const k of keys) {
    if (k.length !== 1 || String(extra[k]).length !== 1) throw new Error(`fold_extra maps one character to one: ${k} -> ${extra[k]}`);
  }
  const cls = "[" + keys.map((k) => "\\u" + k.charCodeAt(0).toString(16).padStart(4, "0")).join("") + "]";
  return { re: new RegExp(cls), reg: new RegExp(cls, "g"), map: { ...extra } };
}

/** the number of an id ("c261455:320@a" -> 320) */
export function idNum(x) {
  const a = x.indexOf(":") + 1;
  const b = x.indexOf("@", a);
  return parseInt(b < 0 ? x.slice(a) : x.slice(a, b), 10);
}
const byNum = (a, b) => idNum(a) - idNum(b);

/** A field value as matched text: strings verbatim, objects/arrays as compact JSON (as
 * Splunk's json_extract writes them), booleans True/False, numbers as Python's str(). */
export function cell(v) {
  if (v === null || v === undefined) return "";
  if (typeof v === "string") return v;
  if (typeof v === "boolean") return v ? "True" : "False";
  if (v instanceof PyFloat || typeof v === "number" || typeof v === "bigint") return pyStr(v);
  return splunkJson(dumps(v, { sortKeys: false }));
}

const JSON_ESC = /\\([\s\S])|[\u2028\u2029]/g;

/** Compact JSON as Splunk's json_extract writes it: U+0008 as \u0008 (not \b), U+2028 / U+2029
 * escaped (webprint/cisa.py splunk_json) */
export function splunkJson(s) {
  if (!s.includes("\\b") && !s.includes("\u2028") && !s.includes("\u2029")) return s;
  return s.replace(JSON_ESC, (m, e) => (e === undefined ? "\\u" + m.charCodeAt(0).toString(16).padStart(4, "0")
    : e === "b" ? "\\u0008" : m));
}

function maybeJson(v) {
  if (typeof v === "string" && (v[0] === "[" || v[0] === "{")) {
    try { return pyLoads(v); } catch { return v; }
  }
  return v;
}

/** the value of the first key equal to name ignoring case, in key order */
function ci(d, low) {
  if (!isDict(d)) return null;
  for (const k of Object.keys(d)) if (lower(k) === low) return d[k] ?? null;
  return null;
}

const C_0 = 48, C_9 = 57, C_A = 97, C_F = 102, C_Z = 122, C_DASH = 45, C_COLON = 58, C_US = 95, C_DOT = 46, C_PCT = 37;
const isDig = (c) => c >= C_0 && c <= C_9;
const isHex = (c) => isDig(c) || (c >= C_A && c <= C_F);
const isAlnum = (c) => isDig(c) || (c >= C_A && c <= C_Z);
const CLS = {
  hash: isHex,
  domain: (c) => isAlnum(c) || c === C_DASH,
  ipv6: (c) => isHex(c) || c === C_COLON,
  token: isAlnum,
  token_: (c) => isAlnum(c) || c === C_US,
};

function escBefore(s, i) {
  return i >= 3 && s.charCodeAt(i - 3) === C_PCT && isHex(s.charCodeAt(i - 2)) && isHex(s.charCodeAt(i - 1));
}

/** Is the occurrence s[i, j) of a needle in folded text s bounded for its mode (1.6.3) */
export function bounded(s, i, j, mode, lb, rb) {
  if (mode === "substring") return true;
  const n = s.length;
  if (mode === "ipv4") {
    if (i > 0 && !escBefore(s, i)) {
      const a = s.charCodeAt(i - 1);
      if (isDig(a) || (a === C_DOT && i >= 2 && isDig(s.charCodeAt(i - 2)))) return false;
    }
    if (j < n) {
      const b = s.charCodeAt(j);
      if (isDig(b) || (b === C_DOT && j + 1 < n && isDig(s.charCodeAt(j + 1)))) return false;
    }
    return true;
  }
  const cls = CLS[mode];
  if (lb && i > 0 && cls(s.charCodeAt(i - 1)) && !escBefore(s, i)) return false;
  if (rb && j < n && cls(s.charCodeAt(j))) return false;
  return true;
}

/** [lookahead regex (global) at every start of one of `words`, trie]: a trie is {char: {...}}
 * (UTF-16 code units, as the scan walks) with the word under the key "" where it ends */
function needleScan(words) {
  const trie = Object.create(null);
  for (const w of words) {
    let d = trie;
    for (let i = 0; i < w.length; i++) d = d[w[i]] || (d[w[i]] = Object.create(null));
    d[""] = w;
  }
  return [new RegExp("(?=" + trieRegex(words) + ")", "g"), trie];
}

const reEsc = (s) => s.replace(/[\\^$.*+?()[\]{}|/]/g, "\\$&");

/** A trie-factored alternation of literal words (the gate; any equivalent regex gives the same
 * yes/no: "some word occurs in the text"). */
export function trieRegex(words) {
  const root = new Map();
  for (const w of words) {
    let d = root;
    for (const ch of w) { if (!d.has(ch)) d.set(ch, new Map()); d = d.get(ch); }
    d.set("", null);
  }
  const rx = (d) => {
    const alts = [];
    let opt = false;
    for (const ch of [...d.keys()].sort()) {
      if (ch === "") { opt = true; continue; }
      alts.push(reEsc(ch) + rx(d.get(ch)));
    }
    if (!alts.length) return "";
    if (opt) return "(?:" + alts.join("|") + ")?";
    return alts.length === 1 ? alts[0] : "(?:" + alts.join("|") + ")";
  };
  return rx(root);
}

const cpLen = (s) => { let n = 0; for (const _ of s) n++; return n; };
/** needle order: longest first (code points), then by text */
const needleOrder = (a, b) => cpLen(b) - cpLen(a) || (a < b ? -1 : a > b ? 1 : 0);

/** [boundary mode, check left, check right] of an indicator: token mode bounds only a side
 * whose edge character (of the original value) is in the class; other modes both sides */
export function boundaryMode(ind) {
  if (ind.mode !== "token") return [ind.mode, true, true];
  const bm = ind.list === "keywords_2" ? "token_" : "token";
  const v = fold(ind.value);
  return [bm, CLS[bm](v.charCodeAt(0)), CLS[bm](v.charCodeAt(v.length - 1))];
}

/** The item field: slot ids and role ids, one entry per id (@a > @c > mention), id order */
export function merge(slot, roles) {
  if (!roles || !roles.length) return slot;
  const best = new Map();
  for (const x of (slot ? slot.split(";") : []).concat(roles)) {
    if (!x) continue;
    const at = x.indexOf("@");
    const i = at < 0 ? x : x.slice(0, at), r = at < 0 ? "" : x.slice(at + 1);
    const p = best.get(i);
    if (p === undefined || r === "a" || (r === "c" && p === "")) best.set(i, r);
  }
  return [...best.keys()].sort(byNum).map((i) => (best.get(i) ? `${i}@${best.get(i)}` : i)).join(";");
}

/** APIM requestHeaders (object, JSON text, or [{name, value}] list) -> [[name, value]] */
function headers(h) {
  h = maybeJson(h);
  const out = [];
  if (isDict(h)) {
    for (const k of Object.keys(h)) out.push([k, cell(h[k])]);
  } else if (Array.isArray(h)) {
    for (const x of h) {
      if (!isDict(x)) continue;
      let n = own(x, "name") ? x.name : null;
      if (n === null || n === undefined) n = own(x, "Name") ? x.Name : null;
      if (typeof n !== "string") continue;
      let v = own(x, "value") ? x.value : null;
      if (v === null || v === undefined) v = own(x, "Value") ? x.Value : null;
      out.push([n, cell(v)]);
    }
  }
  return out;
}

/** the 4.1 strength of [[category, best conf index], ...] and the clause */
export function strengthOf(cats, clause) {
  if (!cats.length) return "";
  if (clause === "strong" || cats.some(([, c]) => c === 0)) return "strong";
  const med = cats.filter(([, c]) => c === 1).length;
  if (med >= 2) return "strong";
  if (med || clause === "medium") return "medium";
  return "weak";
}

/** The strength of merged per-category counters {cat: [high, medium, low]} */
export function sessionStrength(cats, clause) {
  const best = Object.keys(cats).filter((c) => cats[c][0] || cats[c][1] || cats[c][2])
    .map((c) => [c, cats[c][0] ? 0 : cats[c][1] ? 1 : 2]);
  return strengthOf(best, clause);
}

const CACHE_MAX = 65536;
function cached(map, key, fn) {
  let v = map.get(key);
  if (v === undefined) {
    if (map.size >= CACHE_MAX) map.clear();
    map.set(key, v = fn());
  }
  return v;
}

/** canonical key of a parsed address (IPv4-mapped IPv6 -> IPv4) */
function ipKey(a) {
  if (a.v === 6 && (a.n >> 32n) === 0xffffn) return "4:" + Number(a.n & 0xffffffffn);
  return a.v + ":" + a.n;
}
function hextets(n) {
  const h = [];
  for (let i = 7; i >= 0; i--) h.push(Number((n >> BigInt(16 * i)) & 0xffffn));
  return h;
}
const exploded = (n) => hextets(n).map((x) => x.toString(16).padStart(4, "0")).join(":");
function compressed(n) {
  const h = hextets(n);
  let bs = -1, bl = 0, cs = -1, cl = 0;
  for (let i = 0; i < 8; i++) {
    if (h[i] === 0) { if (cs < 0) cs = i; cl++; if (cl > bl) { bl = cl; bs = cs; } } else { cs = -1; cl = 0; }
  }
  const hs = h.map((x) => x.toString(16));
  if (bl > 1) return hs.slice(0, bs).join(":") + "::" + hs.slice(bs + bl).join(":");
  return hs.join(":");
}

/** parser._shape: lower-case field -> [key in properties | null, key at the top | null] */
function shape(top, props) {
  const tm = levelMap(top), pm = levelMap(props);
  return (low) => [pm.has(low) ? pm.get(low) : null, tm.has(low) ? tm.get(low) : null];
}

// ----------------------------------------------------------------------------- the matcher

export class Matcher {
  constructor(table) {
    const t = this.t = table;
    this._fx = foldExtra(t.fold_extra);
    this.prefix = t.prefix;
    this.digest = t.digest;
    this.tag = `${this.prefix}@${this.digest.slice(0, 12)}`;
    // earlier revisions whose stored cells keep their ids (compile.COMPAT_DIGESTS)
    this.compat = new Set((t.compat_digests || []).map((d) => d.slice(0, 12)));
    this.maxIds = t.max_ids;
    this.cacheMax = t.cache_max_len;
    this.ind = new Map(t.indicators.map((i) => [i.id, i]));
    this.listOf = new Map(t.indicators.map((i) => [i.id, i.list]));
    this.clauses = t.clauses.map((c) => [...c]);
    this.multi = this.clauses.filter((c) => c.length > 1);
    this.single = new Set(this.clauses.filter((c) => c.length === 1).map((c) => c[0]));
    this.anchor = { ...t.anchor };
    this.host = new Set(t.host_sources || ["mde_proc"]);
    const omin = t.opaque_min_len;
    const entries = new Map();
    const gated = new Set(), opaque = new Set(), gateless = new Set();
    for (const i of t.indicators) {
      const [bm, lb, rb] = boundaryMode(i);
      for (const n of i.needles) {
        if (!entries.has(n)) entries.set(n, []);
        entries.get(n).push([i.id, bm, lb, rb]);
        (i.gate ? gated : gateless).add(n);
      }
      if (i.gate && Math.min(...i.needles.map(cpLen)) >= omin) for (const n of i.needles) opaque.add(n);
    }
    this.entries = entries;
    this.gated = [...gated].sort(needleOrder);
    this.opaque = [...opaque].sort(needleOrder);
    this.gateless = [...gateless].sort(needleOrder);
    this.gate = new RegExp(trieRegex(this.gated));
    this.ogate = new RegExp(trieRegex(this.opaque));
    // the scan after a gate hit (_scanAt; webprint/cisa.py _scan_groups gives the same ids):
    // the gate as a lookahead yields every start of a needle occurrence, which is walked in a
    // trie of the needles, so the work grows with the occurrences, not one indexOf per needle
    // over the whole value (review F4; irregexp runs the one lookahead faster than groups)
    this._gscan = needleScan(this.gated);
    this._oscan = needleScan(this.opaque);
    this.ipset = new Map();
    for (const i of t.indicators) {
      if (i.category !== "ip") continue;
      const a = parseIp(i.value);
      if (a) this.ipset.set(ipKey(a), i.id);
    }
    const v6 = [];
    for (const x of t.ipset.v6) { const a = parseIp(x); v6.push(reEsc(compressed(a.n)), reEsc(exploded(a.n))); }
    const alts = t.ipset.v4.map(reEsc).concat(v6);
    // an ASCII port only ([0-9], as Splunk PCRE's \d and webprint/cisa.py s_re_src)
    this.sRe = new RegExp("^\\[?(" + alts.join("|") + ")\\]?(?::[0-9]+)?$", "iu");
    this.fieldSpec = Object.fromEntries(Object.entries(t.fields).map(([s, fs]) => [s, fs.map((f) => [...f])]));
    this.hText = new Set(t.headers_text);
    this.hOpaque = new Set(t.headers_opaque);
    this._tcache = new Map();
    this._ocache = new Map();
    this._ipcache = new Map();
    this._infocache = new Map();
    this._tiercache = new Map();
  }

  /** the source's event fields [[path, class, role]] (2.1) */
  fields(src) { return own(this.fieldSpec, src) ? this.fieldSpec[src] : []; }

  // ------------------------------------------------------------------ the event (2.1)
  /** [text values, opaque values, [[field, value, role]] IP fields, [values] S fields] */
  event(rec, src) {
    let p = own(rec, "properties") ? rec.properties : null;
    if (p === null || p === undefined) p = own(rec, "Properties") ? rec.Properties : null;
    p = maybeJson(p);
    let shp = null;
    if (WEB.includes(src)) {
      if (!isDict(p)) p = rec;
      shp = shape(p === rec ? [] : Object.keys(rec), Object.keys(p));
    } else if (!isDict(p)) p = {};
    const tx = [], op = [], ips = [], sips = [];
    for (const [path, cls, role] of this.fields(src)) {
      if (path === "@hdr" || path === "@xff") {
        const h = this._lookup(rec, p, "requestheaders", shp);
        for (const [n, v] of headers(h)) {
          if (path === "@xff") {
            if (lower(n) === "x-forwarded-for") {
              for (let hop of v.split(",")) { hop = pyStrip(hop); if (hop) ips.push(["xff", hop, role]); }
            }
            continue;
          }
          tx.push(n);
          const ln = lower(n);
          if (v) {
            if (this.hText.has(ln)) tx.push(v);
            else if (this.hOpaque.has(ln)) op.push(v);
          }
        }
        continue;
      }
      const v = this._path(rec, p, path, shp);
      if (cls === "T" || cls === "O") {
        const s = cell(v);
        if (s) (cls === "T" ? tx : op).push(s);
      } else {
        const s = pyStrip(cell(v));
        if (!s) continue;
        if (cls === "I") ips.push([path, s, role]);
        else sips.push(s);
      }
    }
    return [tx, op, ips, sips];
  }

  _lookup(rec, p, low, shp) {
    if (shp !== null) {                                   // web: the parser's own lookup
      const [pk, tk] = shp(low);
      let v = pk !== null && own(p, pk) ? p[pk] : null;
      if ((v === null || v === undefined) && tk !== null && p !== rec) v = own(rec, tk) ? rec[tk] : null;
      return v ?? null;
    }
    let v = ci(p, low);
    if (v === null) v = ci(rec, low);
    return v;
  }

  _path(rec, p, path, shp) {
    const top = path.startsWith("r.");
    const parts = (top ? path.slice(2) : path).split(".");
    const first = lower(parts[0]);
    let v = top ? ci(rec, first) : this._lookup(rec, p, first, shp);
    for (const k of parts.slice(1)) {
      v = maybeJson(v);
      v = isDict(v) && own(v, k) ? v[k] ?? null : null;
    }
    return v;
  }

  // ------------------------------------------------------------------- text matching
  _scan(s, needles, out = new Set()) {
    for (const n of needles) {
      const k = s.indexOf(n);
      if (k < 0) continue;
      const ln = n.length;
      for (const [id, mode, lb, rb] of this.entries.get(n)) {
        if (out.has(id)) continue;
        for (let j = k; j >= 0; j = s.indexOf(n, j + 1)) {
          if (bounded(s, j, j + ln, mode, lb, rb)) { out.add(id); break; }
        }
      }
    }
    return out;
  }

  /** the ids of every bounded occurrence in s of the needles of `scan` (needleScan) */
  _scanAt(s, [pos, trie]) {
    const out = new Set();
    const n = s.length;
    pos.lastIndex = 0;
    let mt = pos.exec(s);
    while (mt !== null) {
      const p = mt.index;
      let d = trie;
      for (let k = p; k < n;) {
        d = d[s[k]];
        if (d === undefined) break;
        k++;
        const w = d[""];
        if (w !== undefined) {
          for (const [id, mode, lb, rb] of this.entries.get(w)) {
            if (!out.has(id) && bounded(s, p, k, mode, lb, rb)) out.add(id);
          }
        }
      }
      pos.lastIndex = p + 1;
      mt = pos.exec(s);
    }
    return out;
  }

  _fieldHits(v, opq) {
    const s = fold(v, this._fx);
    if (!(opq ? this.ogate : this.gate).test(s)) return EMPTY;
    const out = this._scanAt(s, opq ? this._oscan : this._gscan);
    return out.size ? [...out] : EMPTY;
  }

  _hits(v, opq) {
    // the cache only saves work (Python decides by code points; a UTF-16 length is >= that)
    if (v.length >= this.cacheMax && cpLen(v) >= this.cacheMax) return this._fieldHits(v, opq);
    return cached(opq ? this._ocache : this._tcache, v, () => this._fieldHits(v, opq));
  }

  /** Clause-filtered ids of the text (T) and opaque (O) values of one record */
  textIds(tx, op) {
    let hit = new Set();
    for (const v of tx) for (const i of this._hits(v, false)) hit.add(i);
    for (const v of op) for (const i of this._hits(v, true)) hit.add(i);
    if (!hit.size) return hit;
    const lo = this.listOf;
    let lists = new Set([...hit].map((i) => lo.get(i)));
    if (Object.values(this.anchor).some((a) => lists.has(a))) {      // e.g. --noform: 'session'
      for (const v of tx) this._scan(fold(v, this._fx), this.gateless, hit);
      lists = new Set([...hit].map((i) => lo.get(i)));
    }
    const ok = new Set([...this.single].filter((l) => lists.has(l)));
    for (const c of this.multi) if (c.every((x) => lists.has(x))) c.forEach((x) => ok.add(x));
    hit = new Set([...hit].filter((i) => ok.has(lo.get(i))));
    return hit;
  }

  // ---------------------------------------------------------------------- IP fields
  /** The id of a listed address in an IP field ("" when not listed): port, brackets and zone
   * stripped, strict parse, IPv4-mapped IPv6 as IPv4 (1.6.7) */
  ipId(s) {
    return cached(this._ipcache, s, () => {
      let x = pyStrip(s);
      if (x.startsWith("[") && x.includes("]")) x = x.slice(1, x.indexOf("]"));
      else if (x.split(":").length === 2) x = x.split(":")[0];
      x = x.split("%")[0];
      const a = parseIp(x);
      return a ? this.ipset.get(ipKey(a)) || "" : "";
    });
  }

  /** A slot-only IP field: the anchored regex SPL uses, then the canonical lookup */
  sId(s) {
    const m = this.sRe.exec(s);
    return m ? this.ipId(m[1]) : "";
  }

  // -------------------------------------------------------------------- the record
  clauseOf(ids) {
    const lists = new Set([...ids].map((i) => this.listOf.get(i.split("@")[0])));
    const k12 = lists.has("keywords_1") && lists.has("keywords_2");
    const k37 = [3, 4, 5, 6, 7].every((k) => lists.has(`keywords_${k}`));
    if (k37) return "strong";
    if (k12) return [...ids].some((i) => this.ind.get(i.split("@")[0]).value === "UNTRUSTED_OUTPUT") ? "strong" : "medium";
    return "";
  }

  /** The confidence of a hit for the source class and the record's clause strength */
  conf(id, src, clause) {
    const d = this.ind.get(id);
    if (d.list === "keywords_2") return clause === "strong" ? "high" : "medium";
    return d.confidence[this.host.has(src) ? "host" : "web"];
  }

  _prio(id, src, clause) {
    const c = this.conf(id, src, clause);
    const member = clause === "strong" && K1_7.has(this.listOf.get(id));
    return [c === "high" || member ? 0 : TIER[c], idNum(id)];
  }

  _byPrio(ids, src, clause, base = (x) => x) {
    return ids.map((x) => [this._prio(base(x), src, clause), x])
      .sort((a, b) => a[0][0] - b[0][0] || a[0][1] - b[0][1]).map((e) => e[1]);
  }

  slotOf(text, sips, src) {
    const sl = new Map();
    for (const i of text) sl.set(i, "");
    for (const v of sips) { const i = this.sId(v); if (i) sl.set(i, "@a"); }
    if (!sl.size) return "";
    const clause = text.size ? this.clauseOf(text) : "";
    let kept = [...sl.keys()];
    if (kept.length > this.maxIds) kept = this._byPrio(kept, src, clause).slice(0, this.maxIds);
    return kept.sort(byNum).map((i) => i + sl.get(i)).join(";");
  }

  /** The record's slot ids (no tag): text + slot-only IP hits, capped and sorted */
  slot(rec, src) {
    const [tx, op, , sips] = this.event(rec, src);
    return this.slotOf(this.textIds(tx, op), sips, src);
  }

  /** IR f29 / the record key: "" or "<tag>|<slot>" */
  cell(rec, src) {
    const s = this.slot(rec, src);
    return s ? `${this.tag}|${s}` : "";
  }

  rolesOf(ips) {
    const roles = new Map();
    for (const [, v, role] of ips) {
      const i = this.ipId(v);
      if (i && roles.get(i) !== "a") roles.set(i, role);
    }
    return [...roles.keys()].sort(byNum).map((i) => `${i}@${roles.get(i)}`);
  }

  /** Roles of the record's own IP fields (attributed / claimed as 2.1 names them) */
  roles(rec, src) { return this.rolesOf(this.event(rec, src)[2]); }

  /** Any IP field (I or S) of the record matches the anchored IP-set regex SPL uses for the
   * extras keep rule (wp_xipset), so raw and IR runs drop the same records */
  ipsetHit(rec, src) {
    const [, , ips, sips] = this.event(rec, src);
    return ips.some(([, v]) => this.sId(v) !== "") || sips.some((v) => this.sId(v) !== "");
  }

  // -------------------------------------------------------------------- strength (4.1)
  /** What one request (or record) with item field `ioc` contributes: {cats: [[category, best
   * conf index]] by category, attributed, shared, claimed, clause, ids (priority order),
   * strength} */
  info(ioc, src) {
    return cached(this._infocache, src + "\u0000" + ioc, () => this._info(ioc, src));
  }

  _info(ioc, src) {
    const ids = ioc.split(";");
    const base = ids.map((x) => x.split("@")[0]);
    const text = base.filter((b, k) => !ids[k].includes("@"));
    const clause = text.length ? this.clauseOf(text) : "";
    const cats = new Map();
    let att = false, sh = false, cl = false;
    ids.forEach((x, k) => {
      const d = this.ind.get(base[k]);
      const cat = d.category;
      let c;
      if (x.includes("@")) {
        if (x.endsWith("@a")) { if (d.shared_egress) sh = true; else att = true; } else cl = true;
        c = 2;
      } else if (cat === "ip") c = d.shared_egress ? 2 : 1;   // a text mention: medium (shared egress: low, egress.py)
      else c = CONF_IDX[this.conf(base[k], src, clause)];
      if (c < (cats.has(cat) ? cats.get(cat) : 3)) cats.set(cat, c);
    });
    const prio = this._byPrio(ids, src, clause, (x) => x.split("@")[0]);
    const ct = [...cats].sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));
    return Object.freeze({ cats: ct, attributed: att, shared: sh, claimed: cl, clause, ids: prio, strength: strengthOf(ct, clause) });
  }

  /** [[id with role, priority key [tier, id number]], ...] of an item field, for the
   * order-independent id caps of sessions, rows and episodes (1.6.8) */
  tiers(ioc, src) {
    return cached(this._tiercache, src + "\u0000" + ioc, () => {
      const ids = ioc.split(";");
      const text = ids.filter((x) => !x.includes("@"));
      const clause = text.length ? this.clauseOf(text) : "";
      return Object.freeze(ids.map((x) => [x, this._prio(x.split("@")[0], src, clause)]));
    });
  }

  /** Everything for one raw record (tests, vectors) */
  evaluate(rec, src) {
    const [tx, op, ips, sips] = this.event(rec, src);
    const text = this.textIds(tx, op);
    const slot = this.slotOf(text, sips, src);
    const roles = this.rolesOf(ips);
    const ioc = merge(slot, roles);
    // strength from the uncapped hits (the cap only drops ids when > max_ids)
    const sroles = sips.map((v) => this.sId(v)).filter(Boolean).map((i) => `${i}@a`);
    const full = merge([...text].sort(byNum).join(";"), roles.concat(sroles));
    let st = "", att = false, sh = false, cl = false, clause = "";
    if (full) ({ strength: st, attributed: att, shared: sh, claimed: cl, clause } = this.info(full, src));
    return { src, slot, roles, ioc, strength: st, clause, attributed: att, shared_egress: sh, claimed: cl,
             qualifies: st === "strong" || st === "medium" || att };
  }

  // ------------------------------------------------------------------- stored keys
  /** A stored key / IR cell -> [slot ids known to this table, status]: status "" (ok or empty),
   * "digest" (another table revision: ids ignored), "bad" (malformed: ignored) */
  validate(stored) {
    if (stored === null || stored === undefined || stored === "") return ["", ""];
    if (typeof stored !== "string") return ["", "bad"];
    const m = CELL_RE.exec(stored);
    if (!m) return ["", "bad"];
    if (m[1] !== this.prefix || (m[2] !== this.digest.slice(0, 12) && !this.compat.has(m[2]))) return ["", "digest"];
    const ids = [...new Set(m[3].split(";").filter((x) => this.ind.has(x.split("@")[0])))];
    return [ids.sort(byNum).join(";"), ""];
  }

  describe(id, src = "afd") {
    const d = this.ind.get(id.split("@")[0]);
    return { id: d.id, list: d.list, category: d.category, confidence: { ...d.confidence }, value: d.value,
             mode: d.mode, shared_egress: d.shared_egress };
  }

  /** report.cisa.tables[] entry (11.5) */
  meta() {
    const t = this.t, r = t.rule;
    const cats = {};
    for (const i of t.indicators) cats[i.category] = (cats[i.category] || 0) + 1;
    const rule = {};
    for (const k of ["id", "title", "incident", "tlp", "author", "date", "modified", "level", "status"]) rule[k] = own(r, k) ? r[k] : null;
    return { tag: this.tag, prefix: this.prefix, digest: this.digest, rule, provenance: { ...t.provenance },
             indicators: t.indicators.length,
             by_category: Object.fromEntries(Object.keys(cats).sort().map((k) => [k, cats[k]])),
             coverage: t.coverage, not_observable: [...t.not_observable] };
  }
}

const EMPTY = Object.freeze([]);

/** The meta (report.cisa.tables[] form) of every bundled table, by prefix (interface 5) */
export function tables() {
  return Object.keys(TABLES).sort(cmpCp).map((p) => matcher([p]).meta());
}

const MATCHERS = new Map();
/** The matcher of cfg.cisa_rules (null when empty). One table is supported per run. */
export function matcher(prefixes) {
  const key = [...(prefixes || [])];
  if (!key.length) return null;
  const k = key.join("\u0000");
  let m = MATCHERS.get(k);
  if (!m) {
    if (key.length !== 1) throw new Error("exactly one CISA rule table can be enabled (cisa_rules)");
    if (!own(TABLES, key[0])) throw new Error(`unknown CISA rule table ${key[0]}`);
    MATCHERS.set(k, m = new Matcher(TABLES[key[0]]));
  }
  return m;
}

export const forCfg = (cfg) => matcher((cfg && cfg.cisa_rules) || []);
export const defaultMatcher = () => matcher(DEFAULT_RULES);

// ------------------------------------------------------------------- parser integration

/** cfg.cisa_suppress -> Map id -> Set of sources, or null for every source */
export function suppressMap(entries) {
  const out = new Map();
  for (const e of entries || []) {
    const srcs = e.sources;
    out.set(e.id, srcs && srcs.length ? new Set(srcs) : null);
  }
  return out;
}

/** The ids of `ids` ("id[@r];...") that cisa_suppress does not silence for `src`; each
 * silenced id is counted in stats.cisa_suppressed */
export function applySuppress(ids, src, sup, stats) {
  const keep = [];
  for (const x of ids.split(";")) {
    const b = x.split("@")[0];
    if (sup.has(b) && (sup.get(b) === null || sup.get(b).has(src))) {
      stats.cisa_suppressed = (stats.cisa_suppressed || 0) + 1;
      continue;
    }
    keep.push(x);
  }
  return keep.join(";");
}

/** The record's webprintCisa value, null when the key is absent (a raw record) */
export function storedKey(rec) {
  let v = own(rec, KEY) ? rec[KEY] : null;
  if (v === null || v === undefined) v = own(rec, KEY_LOWER) ? rec[KEY_LOWER] : null;
  return v ?? null;
}

const incr = (stats, k) => { stats[k] = (stats[k] || 0) + 1; };

/** The slot ids of a record entering the engine (no tag). A record with the key webprintCisa
 * (redaction output, IR records) is never matched again: the stored ids are validated (a
 * malformed key counts cisa_bad_key, another table revision cisa_stale_key, and their ids are
 * ignored); a raw record is matched (countHits counts the record). */
export function recordSlot(m, rec, src, stats, sup = null) {
  const v = storedKey(rec);
  let ids;
  if (v !== null) {
    let st;
    [ids, st] = m.validate(v);
    if (st) incr(stats, st === "bad" ? "cisa_bad_key" : "cisa_stale_key");
  } else ids = m.slot(rec, src);
  if (ids && sup && sup.size) ids = applySuppress(ids, src, sup, stats);
  return ids;
}

export const HIT_PREFIX = "cisa_hit:";   // parse_stats keys cisa_hit:<id>|<src> (moved to report.cisa)

/** A record with indicator hits (its ids `ioc` plus `extra` ids, e.g. the listed addresses of
 * a web record's IP fields): cisa_records, cisa_records_<src>, and per id cisa_hit:<id>|<src>
 * (report.cisa.indicators[].by_source) */
export function countHits(stats, src, ioc, extra = EMPTY) {
  if (!ioc && !extra.length) return;
  const ids = new Set(ioc ? ioc.split(";").filter(Boolean).map((x) => x.split("@")[0]) : []);
  for (const x of extra) ids.add(x);
  if (!ids.size) return;
  incr(stats, "cisa_records");
  incr(stats, "cisa_records_" + src);
  for (const i of ids) incr(stats, HIT_PREFIX + i + "|" + src);
}

/** The listed addresses among a web item's IP fields (client IP, socket IP, every logged
 * X-Forwarded-For hop), as ids, without the ids cisa_suppress silences for its category */
export function itemIpIds(m, item, sup = null) {
  let out = [];
  for (const ip of [item.client_ip, item.socket_ip]) {
    if (ip) { const i = m.ipId(ip); if (i) out.push(i); }
  }
  const xff = item.xff || "";
  if (xff) {
    for (let h of xff.split(",")) {
      h = pyStrip(h);
      if (h) { const i = m.ipId(h); if (i) out.push(i); }
    }
  }
  if (out.length && sup && sup.size) {
    const cat = item.category === undefined ? "waf" : item.category;
    out = out.filter((i) => !(sup.has(i) && (sup.get(i) === null || sup.get(i).has(cat))));
  }
  return out;
}

/** read_ir(slices=True): after each complete IR input, one record carrying its ~end f29 */
export const SLICE_CATEGORY = "webprint:slice";

/** An IR slice's end tag -> cisa_slices_on (the engine's table), _off (the _nocisa macros),
 * _untagged (IR v1/v2: text indicators not evaluated) or _stale (another table revision) */
export function countSlice(m, rec, stats) {
  if (m === null) return;
  const v = (own(rec, KEY) && rec[KEY]) || "";
  let k;
  if (v === m.tag) k = "on";
  else if (v === "off") k = "off";
  else if (typeof v === "string" && TAG_RE.test(v)) k = "stale";
  else k = "untagged";
  incr(stats, "cisa_slices_" + k);
}

/** report.cisa.status from the parse counters (DESIGN.md 26.6) */
export function status(m, stats) {
  if (m === null) return "off";
  const g = (k) => (stats && stats[k]) || 0;
  if (g("cisa_slices_off") && !(g("cisa_slices_on") || g("cisa_slices_stale") || g("cisa_slices_untagged"))) return "off";
  const why = [];
  if (g("cisa_slices_off")) why.push("some IR slices were fetched with the CISA macros off");
  if (g("cisa_slices_untagged")) why.push("text indicators not evaluated (IR v1/v2 slices)");
  if (g("cisa_slices_stale") || g("cisa_stale_key")) why.push(`indicators from another table revision ignored (engine ${m.tag})`);
  if (g("cisa_bad_key")) why.push("malformed stored indicator keys ignored");
  return why.length ? "partial: " + why.join("; ") : "on";
}


// ------------------------------------------------------------------ engine summaries (4.1)

/** cisa_authorized `until` (an ISO date or date-time, UTC when naive) -> epoch seconds;
 * Infinity when absent (cisa._until_ts) */
export function untilTs(v) {
  if (v === null || v === undefined || v === "" || v === 0 || v === false) return Infinity;
  let t = String(v).trim();
  if (t.length === 10) t += "T23:59:59";
  const m = /^(\d{4})-(\d{2})-(\d{2})[T ](\d{2})(?::(\d{2})(?::(\d{2})(?:[.,](\d{1,6}))?)?)?(?:(Z)|([+-])(\d{2}):?(\d{2}))?$/.exec(t);
  if (!m) throw new Error(`cisa_authorized: until is not an ISO date or time: ${JSON.stringify(v)}`);
  let ms = Date.UTC(+m[1], +m[2] - 1, +m[3], +m[4], +(m[5] || 0), +(m[6] || 0));
  let sec = ms / 1000 + (m[7] ? Number("0." + m[7]) : 0);
  if (m[9]) sec -= (m[9] === "-" ? -1 : 1) * (+m[10] * 3600 + +m[11] * 60);
  return sec;
}

/** cfg.cisa_authorized: a request is authorized ARTEX testing when its attributed address is
 * in an entry's cidr or its identity (UPN / appId, case-insensitive) equals the entry's
 * identity, the entry's ua (if any) occurs in the user agent (case-insensitive), and the
 * request is not after the entry's until (4.4) */
export class Authorizer {
  constructor(entries) {
    this.entries = [];
    for (const e of entries || []) {
      const net = e.cidr ? parseNet(String(e.cidr)) : null;
      this.entries.push([net, lower(String(e.identity || "")), lower(String(e.ua || "")), untilTs(e.until)]);
    }
  }
  get size() { return this.entries.length; }
  test(ip, identity, ua, ts) {
    let a = null;
    if (ip) {
      a = parseIp(ip.split("%")[0]);
      if (a && a.v === 6 && (a.n >> 32n) === 0xffffn) a = { v: 4, n: Number(a.n & 0xffffffffn) };
    }
    const idl = lower(identity || ""), ual = lower(ua || "");
    for (const [net, ident, u, until] of this.entries) {
      if (ts > until) continue;
      const inNet = net !== null && a !== null && a.v === net.v
        && (a.v === 4 ? ((a.n & net.mask) >>> 0) === net.n : (a.n & net.mask) === net.n);
      if (!(inNet || (ident && idl === ident))) continue;
      if (u && !ual.includes(u)) continue;
      return true;
    }
    return false;
  }
}

const AUTH = new Map();
/** cisa.authorizer(cfg) (cached per entry list) */
export function authorizer(cfg) {
  const entries = (cfg && cfg.cisa_authorized) || [];
  const key = JSON.stringify(entries);
  let a = AUTH.get(key);
  if (a === undefined) {
    if (AUTH.size > 32) AUTH.clear();
    AUTH.set(key, a = new Authorizer(entries));
  }
  return a;
}

export const SESSION_IDS = 32;
const keyCmp = (x, y) => x[0] - y[0] || x[1] - y[1];

/** ids: Map base id -> [priority key, role] keeping the best key and role (@a > @c > '') */
export function idsAdd(ids, x, k) {
  const at = x.indexOf("@");
  const b = at < 0 ? x : x.slice(0, at), r = at < 0 ? "" : x.slice(at + 1);
  const p = ids.get(b);
  if (p === undefined) { ids.set(b, [k, r]); return; }
  if (keyCmp(k, p[0]) < 0) p[0] = k;
  if (r === "a" || (r === "c" && p[1] === "")) p[1] = r;
}

const best = (ids, cap) => [...ids].sort((a, b) => keyCmp(a[1][0], b[1][0])).slice(0, cap);
export function trimIds(ids, cap) {
  return new Map(best(ids, cap).map(([b, v]) => [b, [...v]]));
}
/** The cap best ids by priority key, in id-number order, with their roles */
export function emitIds(ids, cap) {
  return best(ids, cap).sort((a, b) => idNum(a[0]) - idNum(b[0])).map(([b, v]) => b + (v[1] ? "@" + v[1] : ""));
}

/** The priority key of a summary id (cisa.id_key) */
export const idKey = (m, x, clause) => m._prio(x.split("@")[0], "afd", clause);

const sortedObj = (o) => Object.fromEntries(Object.keys(o).sort(cmpCp).map((k) => [k, o[k]]));
function cmpCp(a, b) { return a < b ? -1 : a > b ? 1 : 0; }

/** The CISA summary of a session (or an episode): to_dict() -> {cats: {cat: [high, medium,
 * low]}, roles: [attributed, shared, claimed], clause, ids (<= cap, id-number order), req,
 * first, last, authorized} (cisa.SummaryAcc) */
export class SummaryAcc {
  constructor(m, cap = SESSION_IDS) {
    this.m = m;
    this.cap = cap;
    this.cats = new Map();
    this.roles = [0, 0, 0];
    this.clause = "";
    this.ids = new Map();
    this.req = 0;
    this.first = this.last = 0.0;
    this.auth = true;
  }
  add(ioc, src, ts, authorized = false) {
    const inf = this.m.info(ioc, src);
    for (const [cat, c] of inf.cats) {
      let v = this.cats.get(cat);
      if (v === undefined) this.cats.set(cat, v = [0, 0, 0]);
      v[c] += 1;
    }
    if (inf.attributed) this.roles[0] += 1;
    if (inf.shared) this.roles[1] += 1;
    if (inf.claimed) this.roles[2] += 1;
    if (RANK[inf.clause] > RANK[this.clause]) this.clause = inf.clause;
    for (const [x, k] of this.m.tiers(ioc, src)) idsAdd(this.ids, x, k);
    if (this.ids.size > 4 * this.cap) this.ids = trimIds(this.ids, this.cap);
    if (!this.req || ts < this.first) this.first = ts;
    if (!this.req || ts > this.last) this.last = ts;
    this.req += 1;
    if (!authorized) this.auth = false;
  }
  toDict() {
    if (!this.req) return null;
    const cats = {};
    for (const k of [...this.cats.keys()].sort(cmpCp)) cats[k] = [...this.cats.get(k)];
    return { cats, roles: [...this.roles], clause: this.clause, ids: emitIds(this.ids, this.cap),
             req: this.req, first: this.first, last: this.last, authorized: this.auth };
  }
}

/** Two summaries merged; ids re-selected by priority from both lists (cisa.merge_summary) */
export function mergeSummary(a, b, m, cap = SESSION_IDS, idem = false) {
  if (!a) return b ? { ...b } : null;
  if (!b) return { ...a };
  // counters add; with `idem` they take the maximum, so merging a summary in twice changes
  // nothing (campaigns re-absorb their members on every detect)
  const op = idem ? Math.max : (x, y) => x + y;
  const cats = {};
  for (const [k, v] of Object.entries(a.cats)) cats[k] = [...v];
  for (const [k, v] of Object.entries(b.cats)) {
    const w = cats[k] || (cats[k] = [0, 0, 0]);
    for (let i = 0; i < 3; i++) w[i] = op(w[i], v[i]);
  }
  const clause = RANK[a.clause] >= RANK[b.clause] ? a.clause : b.clause;
  const ids = new Map();
  for (const x of [...a.ids, ...b.ids]) idsAdd(ids, x, idKey(m, x, clause));
  return { cats: sortedObj(cats), roles: [0, 1, 2].map((i) => op(a.roles[i], b.roles[i])), clause,
           ids: emitIds(ids, cap), req: op(a.req, b.req), first: Math.min(a.first, b.first),
           last: Math.max(a.last, b.last), authorized: !!(a.authorized && b.authorized) };
}

export const summaryStrength = (d) => (d ? sessionStrength(d.cats, d.clause) : "");

/** 'attributed' | 'shared' | 'claimed' | '' (the strongest IP role of a summary) */
export function summaryRole(d) {
  if (!d) return "";
  const r = d.roles;
  return r[0] ? "attributed" : r[1] ? "shared" : r[2] ? "claimed" : "";
}

/** A summary needs attention (sessionize keep, pattern, Threat IPs keep set) */
export function qualifies(d) {
  if (!d) return false;
  const st = summaryStrength(d);
  return st === "strong" || st === "medium" || d.roles[0] > 0;
}

/** {category: hit requests} of a summary */
export function summaryCategories(d) {
  if (!d) return {};
  const out = {};
  for (const k of Object.keys(d.cats).sort(cmpCp)) { const v = d.cats[k]; out[k] = v[0] + v[1] + v[2]; }
  return out;
}

/** The CISA catalogue ids a summary evidences (cisa.catalogue_refs) */
export function catalogueRefs(d) {
  if (!d) return [];
  const out = new Set();
  for (const cat of Object.keys(d.cats)) {
    if (cat === "ip") {
      const r = d.roles;
      if (r[0]) out.add("CISA-001");
      if (r[1] || r[2] || d.cats.ip[1]) out.add("CISA-002");
    } else if (own(CISA_CATEGORY_IDS, cat)) out.add(CISA_CATEGORY_IDS[cat]);
  }
  if (d.clause) {
    out.add(d.clause === "strong" && own(d.cats, "cmdline") && !own(d.cats, "tool") ? "CISA-011" : "CISA-010");
  }
  return [...out].sort(cmpCp);
}

/** The matcher of the table an id list comes from (its prefix), null when unknown */
export function matcherOfIds(ids) {
  for (const x of ids || []) {
    const p = x.split(":")[0];
    try { return matcher([p]); } catch { return null; }
  }
  return null;
}

// --------------------------------------------------------- per-address tallies (11.6)

/** An address's CISA tally: {sum, ses: [strong, medium, weak], auth, cats: {cat: sessions},
 * ids: {id: [sessions, first, last]}} (cisa.ip_new) */
export const ipNew = () => ({ sum: null, ses: [0, 0, 0], auth: 0, cats: {}, ids: {} });

/** One session summary into tally x; returns x (cisa.ip_add) */
export function ipAdd(x, d) {
  if (!d) return x;
  const m = matcherOfIds(d.ids);
  x.sum = m !== null ? mergeSummary(x.sum, d, m) : (x.sum || { ...d });
  const k = STRENGTHS.indexOf(summaryStrength(d));
  if (k >= 0) x.ses[k] += 1;
  if (d.authorized) x.auth += 1;
  for (const c of Object.keys(d.cats)) x.cats[c] = (x.cats[c] || 0) + 1;
  for (const i of d.ids) {
    const b = i.split("@")[0];
    const v = x.ids[b];
    if (v === undefined) x.ids[b] = [1, d.first, d.last];
    else { v[0] += 1; v[1] = Math.min(v[1], d.first); v[2] = Math.max(v[2], d.last); }
  }
  return x;
}

/** Two tallies of one address merged (cisa.ip_merge) */
export function ipMerge(x, y) {
  if (!y) return x;
  if (!x) {
    return { sum: y.sum ? { ...y.sum } : null, ses: [...y.ses], auth: y.auth, cats: { ...y.cats },
             ids: Object.fromEntries(Object.entries(y.ids).map(([k, v]) => [k, [...v]])) };
  }
  const s = y.sum;
  const m = s ? matcherOfIds(s.ids) : null;
  x.sum = m !== null ? mergeSummary(x.sum, s, m) : (x.sum || s);
  x.ses = x.ses.map((a, i) => a + y.ses[i]);
  x.auth += y.auth;
  for (const [c, n] of Object.entries(y.cats)) x.cats[c] = (x.cats[c] || 0) + n;
  for (const [b, v] of Object.entries(y.ids)) {
    const w = x.ids[b];
    if (w === undefined) x.ids[b] = [...v];
    else { w[0] += v[0]; w[1] = Math.min(w[1], v[1]); w[2] = Math.max(w[2], v[2]); }
  }
  return x;
}

/** A tally as plain sorted JSON (ipstats._cisa_json: vectors) */
export function ipJson(x) {
  if (!x) return null;
  return { sum: x.sum, ses: [...x.ses], auth: x.auth,
           cats: Object.fromEntries(Object.keys(x.cats).sort(cmpCp).map((k) => [k, x.cats[k]])),
           ids: Object.keys(x.ids).sort((a, b) => idNum(a) - idNum(b)).map((k) => [k, [...x.ids[k]]]) };
}

export const ROW_IDS = 16;

/** report.ips.rows[].cisa of an address's tally (11.6); null without a hit (cisa.ip_row) */
export function ipRow(x) {
  if (!x || !x.sum) return null;
  const s = x.sum;
  const m = matcherOfIds(s.ids);
  const ids = new Map();
  for (const i of s.ids) idsAdd(ids, i, m !== null ? idKey(m, i, s.clause) : [2, idNum(i)]);
  const shown = emitIds(ids, ROW_IDS);
  return { ids: shown, ids_more: Math.max(0, Object.keys(x.ids).length - shown.length),
           categories: summaryCategories(s), strength: summaryStrength(s),
           attributed: s.roles[0] > 0, claimed: s.roles[2] > 0, shared_egress: s.roles[1] > 0,
           authorized: !!s.authorized, requests: s.req, first: s.first, last: s.last };
}

// ------------------------------------------------------------------ report.cisa (11.5)

export const SOURCES = Object.freeze(["afd", "waf", "apim", "app", "agw", "agwf", "mde_proc", "kv", "aad_audit", "aad_signin", "graph"]);
export const INDICATORS_MAX = 500;

/** report.cisa from the parse counters; the session and address fields of `hits` and the
 * indicators' sessions / ips / first / last are filled by ipstats (fillIndicators). The
 * cisa_hit: counters are taken out of `stats` (cisa.report_base). */
export function reportBase(m, stats) {
  const isMap = stats instanceof Map;
  // the status first, then cisa_slices_on leaves parse_stats (raw and IR runs identical)
  const st = status(m, isMap ? Object.fromEntries(stats) : (stats || {}));
  if (isMap) stats.delete("cisa_slices_on"); else if (stats) delete stats.cisa_slices_on;
  const per = new Map();
  for (const k of isMap ? [...stats.keys()] : Object.keys(stats)) {
    if (!k.startsWith(HIT_PREFIX)) continue;
    const rest = k.slice(HIT_PREFIX.length);
    const bar = rest.indexOf("|");
    const i = bar < 0 ? rest : rest.slice(0, bar), src = bar < 0 ? "" : rest.slice(bar + 1);
    if (!per.has(i)) per.set(i, {});
    per.get(i)[src] = Number(isMap ? stats.get(k) : stats[k]);
    if (isMap) stats.delete(k); else delete stats[k];
  }
  if (m === null) return { status: "off", tables: [], hits: null, indicators: [] };
  const g = (k) => Number((isMap ? stats.get(k) : stats && stats[k]) || 0);
  const bySource = {};
  for (const s of SOURCES) if (g("cisa_records_" + s)) bySource[s] = g("cisa_records_" + s);
  const hits = {
    records: g("cisa_records"), requests: 0, by_source: bySource, by_category: {},
    by_strength: { strong: 0, medium: 0, weak: 0 }, sessions: 0, ips: 0, ips_attributed: 0,
    ips_shared_egress: 0, ips_claimed: 0, extras_events: g("cisa_extras_events"),
    weak_only_sessions: 0, suppressed: g("cisa_suppressed"), authorized_sessions: 0,
  };
  const rc = { status: st, tables: [m.meta()], hits, indicators: [] };
  Object.defineProperty(rc, "_per_source", { value: per, enumerable: false, configurable: true, writable: true });
  fillIndicators(rc, m, new Map());
  return rc;
}

// Categories the client writes into request text (DESIGN.md 13.14): a hit on them alone is
// attack evidence, never attribution of who or what generated the traffic.
export const CLAIM_CATEGORIES = new Set(["ua", "string", "tool"]);
export const CLAIM_NOTE = " (client-written indicator: attack evidence, not AI attribution)";

/** True when every category of a hit (a cisa dict's categories or cats) is client-written. */
export function claimOnly(categories) {
  const ks = Array.isArray(categories) ? categories : Object.keys(categories || {});
  return ks.length > 0 && ks.every((c) => CLAIM_CATEGORIES.has(c));
}

/** Who controls the evidence of a report.cisa.indicators entry: host (seen by a host source
 * such as Defender), intel (a listed address), infra (a TLS fingerprint the edge computed) or
 * claim (text the client wrote). */
export function indicatorSource(category, sources, host) {
  if (sources.some((s) => host.has(s))) return "host";
  if (category === "ip") return "intel";
  if (category === "ja4") return "infra";
  return "claim";
}

/** report.cisa.indicators: every hit id (parse counters by source, session ids with
 * [sessions, ips, first, last], the table's shared_egress flag) in id-number order, <= INDICATORS_MAX */
export function fillIndicators(rc, m, ids) {
  const per = rc._per_source || new Map();
  const keys = new Set(per.keys());
  for (const i of ids.keys()) if (m.ind.has(i)) keys.add(i);
  const out = [];
  for (const i of [...keys].sort((a, b) => idNum(a) - idNum(b)).slice(0, INDICATORS_MAX)) {
    const ind = m.ind.get(i);
    if (ind === undefined) continue;
    const v = ids.get(i);
    const bs = per.get(i) || {};
    out.push({ id: i, list: ind.list, category: ind.category, confidence: { ...ind.confidence }, value: ind.value,
               by_source: Object.fromEntries(Object.keys(bs).sort(cmpCp).map((k) => [k, bs[k]])),
               source: indicatorSource(ind.category, Object.keys(bs), m.host),
               sessions: v ? v[0] : 0, ips: v ? v[1] : 0, first: v ? v[2] : null, last: v ? v[3] : null,
               shared_egress: !!ind.shared_egress });
  }
  rc.indicators = out;
}

/** Drops the private fields of reportBase */
export function reportFinal(rc) {
  delete rc._per_source;
  return rc;
}

/** anomaly.cisa (4.6) of a session summary; `corroborated` is set by the engine */
export function anomalyCisa(d) {
  const tables = [...new Set(d.ids.map((x) => x.split(":")[0]))].sort(cmpCp);
  const out = { tables, ids: [...d.ids], categories: summaryCategories(d), strength: summaryStrength(d),
                ip: summaryRole(d), clause: d.clause, corroborated: false, authorized: !!d.authorized };
  const ja4 = categoryConfidence(Object.hasOwn(d.cats, "ja4") ? d.cats.ja4 : null);
  // the JA4 hits' own confidence (classification D.3 (d)); `strength` is session-wide
  if (ja4) out.ja4_confidence = ja4;
  return out;
}

/** cisa.category_confidence: of one category's [high, medium, low] hit counters */
export function categoryConfidence(v) {
  if (!v) return "";
  return v[0] ? "high" : v[1] ? "medium" : v[2] ? "low" : "";
}

/** episode.cisa / campaign.cisa (4.5): the summary plus ids, categories, strength, IP role */
export function episodeCisa(d) {
  if (!d) return null;
  const out = { ...d };
  out.ids = [...d.ids];
  out.categories = summaryCategories(d);
  out.strength = summaryStrength(d);
  out.ip = summaryRole(d);
  return out;
}

const SUMMARY_KEYS = ["cats", "roles", "clause", "ids", "req", "first", "last", "authorized"];
/** The union of episode / session cisa dicts as an episodeCisa dict (campaign.cisa; idempotent:
 * counters take the maximum, a campaign re-absorbs its members on every detect) */
export function unionCisa(items, cap = SESSION_IDS) {
  let acc = null;
  for (const d of items) {
    if (!d) continue;
    const base = Object.fromEntries(SUMMARY_KEYS.map((k) => [k, d[k]]));
    const m = matcherOfIds(base.ids);
    acc = m !== null ? mergeSummary(acc, base, m, cap, true) : (acc || base);
  }
  return episodeCisa(acc);
}
