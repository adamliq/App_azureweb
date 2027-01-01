// marks.py: ARTEX-style worker IDs and self-naming tokens ("marks"; design 0.1.7 sections 6
// and 7). Sources cited in marks.py (Cruz, 24 and 25 Dec 2026; Wiz, "Intent IDs"); the grammar
// is our own. The regexes are the Python sources (generated/tables.json "marks"), translated
// by pyre.js, never written here (review R15). Marks are leads, never attribution: they feed no
// score, verdict, tier, campaign key or AI state.
//
// Positions: JS match indices are UTF-16 units where Python's are code points; every span is
// compared and sliced in the same units, and every length cap counts code points (R19).

import TABLES from "./generated/tables.json" with { type: "json" };
import { pyre } from "./pyre.js";
import { GUID, JWT_SRC, asciiLower, decoded, segment, REDACT_VALUE } from "./route.js";
import { cpLen, cpSlice, cmpStr } from "./pystr.js";

const T = TABLES.marks;
const RE = T.re;
export const MARKS_VERSION = T.marks_version;
export const WORKER_SRC = RE.worker, TASK_SRC = RE.task, LOOT_SRC = RE.loot, NAME_SRC = RE.name;
export const SQL_SRC = RE.sql, GATE_SRC = RE.gate, SPL_GATE_SRC = RE.spl_gate, PCT_SRC = RE.pct;
export const CHUNK_SRC = RE.chunk, PREFIX_SRC = RE.prefix, SECRET_PARAM_SRC = RE.secret_param;
export const EXCLUDED_IDS = T.excluded_ids;
export const KEYWORDS = T.keywords;
export const STARTEXP = T.startexp;
export const PREFIX_STOP = T.prefix_stop;
export const SRC_KINDS = T.src_kinds;
export const SRC_BIT = Object.fromEntries(SRC_KINDS.map((k, i) => [k, 2 ** i]));
export const WEB_KINDS = SRC_KINDS.filter((k) => k.startsWith("web:")).map((k) => k.slice(4));
const C = T.caps;
export const MEMO_MAX = C.memo_max, TEXT_MAX = C.text_max, TOKEN_MAX = C.token_max;
export const LOOT_MAX = C.loot_max, REQ_MARKS_MAX = C.req_marks_max, REQ_LOOT_MAX = C.req_loot_max;
export const REQ_SQL_MAX = C.req_sql_max, QUERY_PAIRS_MAX = C.query_pairs_max;
export const DECODE_ROUNDS = C.decode_rounds;
export const WORDING = T.wording;
export const GAPS = T.gaps;

// MAcc worker flags / name flags (marks.py)
export const F_TASK = 1, F_KW = 2, F_ATTACK = 4, F_LOOT = 8;
export const N_ATTACK = 1, N_WITHHELD = 2;
// back-tier rows (marks.py, review F2): the flag names the front tier that forwarded the row
export const FRONT_KINDS = ["afd", "apim", "agw"];
export const F_BACK = { afd: 16, apim: 32, agw: 64 };
export const N_BACK = { afd: 4, apim: 8, agw: 16 };

const RE_WORKER = pyre(WORKER_SRC, "", "g");
const RE_TASK = pyre(TASK_SRC, "", "g");
const RE_LOOT = pyre(LOOT_SRC, "", "g");
const RE_NAME = pyre(NAME_SRC, "", "g");
const RE_SQL = pyre(SQL_SRC, "", "g");
const RE_GATE = pyre(GATE_SRC);
const RE_PCT = pyre(PCT_SRC);
const RE_SPL_GATE = pyre(SPL_GATE_SRC);
const RE_CHUNK = pyre(CHUNK_SRC, "", "g");
const RE_PREFIX = pyre(`^(?:${PREFIX_SRC})`);
const RE_SECRET = pyre(SECRET_PARAM_SRC);
const RE_JWT_G = pyre(JWT_SRC, "", "g");
const RE_HEX16 = /^[0-9a-fA-F]{16,}$/;
const RE_B64ISH = /^[A-Za-z0-9+_-]{16,}$/;
const RE_UP = /[A-Z]/, RE_LO = /[a-z]/, RE_DIG = /[0-9]/;
const RE_DIGITS_G = /[0-9]+/g;
const RE_HEX8 = /^[0-9a-f]{8}$/;
const RE_ALLDIGITS = /^[0-9]+$/;
const RE_SQLC = /\/\*[\s\S]*?\*\//g;
const EXCLUDED = new Set(EXCLUDED_IDS);
const STOP = new Set(PREFIX_STOP);
const NONE = Object.freeze([Object.freeze([]), Object.freeze([]), Object.freeze([])]);

// ------------------------------------------------------------------------ scanning

/** The cheap test before any decoding (raw text, any case). */
export const gate = (text) => !!text && RE_GATE.test(text);

/** The SPL gate of extras rows (R14). */
export const splGate = (text) => !!text && RE_SPL_GATE.test(text);

function* all(re, s) {
  re.lastIndex = 0;
  let m;
  while ((m = re.exec(s)) !== null) {
    if (m[0] === "") re.lastIndex++;
    yield m;
  }
}

function skips(orig) {
  const out = [];
  for (const m of all(RE_CHUNK, orig)) {
    const c = m[0];
    const n = cpLen(c);
    if (n < 16) continue;
    if ((n === 36 && GUID.test(c)) || RE_HEX16.test(c) || (
      !c.includes("__") && RE_B64ISH.test(c) && RE_UP.test(c) && RE_LO.test(c) && RE_DIG.test(c))) {
      out.push([m.index, m.index + c.length]);
    }
  }
  if (orig.includes(".")) {
    for (const m of all(RE_JWT_G, orig)) out.push([m.index, m.index + m[0].length]);
  }
  return out;
}

function clear(spans, a, b) {
  for (const [s, e] of spans) if (s < b && a < e) return false;
  return true;
}

/** marks.name_class */
export function nameClass(tok) {
  const out = [];
  for (const p of tok.split(/([_-])/)) {
    if (p === "_" || p === "-" || !p) out.push(p);
    else if (RE_ALLDIGITS.test(p)) out.push("N");
    else if (p.length === 8 && RE_HEX8.test(p)) out.push("<hex8>");
    else out.push(p.replace(RE_DIGITS_G, "N"));
  }
  return out.join("");
}

/** marks.secret_class: the keyword, then each part as N, <hex8> or <a> (no letter kept) */
export function secretClass(tok) {
  const parts = tok.split(/([_-])/);
  const out = [parts[0]];
  for (const p of parts.slice(1)) {
    if (p === "_" || p === "-" || !p) out.push(p);
    else if (RE_ALLDIGITS.test(p)) out.push("N");
    else if (p.length === 8 && RE_HEX8.test(p)) out.push("<hex8>");
    else out.push("<a>");
  }
  return out.join("");
}

export const isBare = (tok) => KEYWORDS.includes(tok);

const rstripSep = (s) => s.replace(/[_-]+$/, "");

function scan0(text) {
  if (cpLen(text) > TEXT_MAX) text = cpSlice(text, 0, TEXT_MAX);
  let low = asciiLower(text);
  if (low.includes(STARTEXP)) low = low.replaceAll(STARTEXP, " ".repeat(STARTEXP.length));
  const hasKw = low.includes("artex") || low.includes("artx") || low.includes("pentest");
  const hasId = RE_GATE.test(low);
  if (!hasKw && !hasId) return NONE;
  const spans = skips(text);
  const names = [];
  if (hasKw) {
    for (const m of all(RE_NAME, low)) {
      if (!clear(spans, m.index, m.index + m[0].length)) continue;
      let tok = cpSlice(m[0], 0, TOKEN_MAX);
      if (tok && "_-".includes(tok[tok.length - 1])) tok = rstripSep(tok);
      names.push([tok, nameClass(tok)]);
    }
  }
  const kw = names.length > 0;
  const workers = new Map();
  const loots = [];
  if (low.includes("i")) {
    for (const m of all(RE_WORKER, low)) {
      if (!clear(spans, m.index, m.index + m[0].length)) continue;
      const wid = "i" + m[1];
      if (EXCLUDED.has(wid)) continue;
      if (!workers.has(wid)) workers.set(wid, "");
    }
    if (low.includes("tasks")) {
      for (const m of all(RE_TASK, low)) {
        if (!clear(spans, m.index, m.index + m[0].length)) continue;
        const wid = "i" + m[2];
        if (EXCLUDED.has(wid)) continue;
        if (!workers.get(wid)) workers.set(wid, String(Number(m[1])));
      }
    }
    if (low.includes("__")) {
      for (const m of all(RE_LOOT, low)) {
        // the match starts at 'i': i<g1>_<g2>__<g3>
        const end2 = m.index + 1 + m[1].length + 1 + m[2].length;
        if (!clear(spans, m.index, end2)) continue;
        const wid = "i" + m[1];
        if (EXCLUDED.has(wid)) continue;
        const s3 = end2 + 2;
        const path = decodeLoot(text.slice(s3, s3 + m[3].length));
        loots.push([wid, m[2], path]);
        if (!workers.has(wid)) workers.set(wid, "");
        if (loots.length >= REQ_LOOT_MAX) break;
      }
    }
  }
  const ws = [...workers.entries()].sort((a, b) => cmpStr(a[0], b[0])).map(([w, t]) => [w, t, kw]);
  return [ws, loots, names];
}

const SCAN_MEMO = new Map();
/** marks.scan: memoised for values of at most MEMO_MAX code points (the gate first, R39) */
export function scan(text) {
  if (!text || !gate(text)) return NONE;
  if (cpLen(text) <= MEMO_MAX) {
    let v = SCAN_MEMO.get(text);
    if (v === undefined) {
      v = scan0(text);
      if (SCAN_MEMO.size >= 8192) SCAN_MEMO.clear();
      SCAN_MEMO.set(text, v);
    }
    return v;
  }
  return scan0(text);
}

function final(v, plus) {
  const d = decoded(v, plus, DECODE_ROUNDS);
  return d.length ? d[d.length - 1] : v;
}

/** marks.sql_idents */
export function sqlIdents(v) {
  let low = asciiLower(cpSlice(v, 0, TEXT_MAX));
  if (low.includes("/*")) low = low.replace(RE_SQLC, " ");
  const out = [];
  for (const m of all(RE_SQL, low)) {
    const x = m[1];
    if (!out.includes(x)) {
      out.push(x);
      if (out.length >= REQ_SQL_MAX) break;
    }
  }
  return out;
}

// ------------------------------------------------------------------------ loot names

const USER_PARENTS = new Set(["users", "home", "profiles", "documents and settings"]);
const isAsciiAlpha = (c) => /^[A-Za-z]$/.test(c);

/** marks.decode_loot */
export function decodeLoot(raw) {
  let s = raw;
  if (cpLen(s) >= 3 && isAsciiAlpha(s[0]) && s.slice(1, 3) === "__") s = s[0] + ":\\" + s.slice(3);
  s = s.replaceAll("__", "\\");
  const out = [];
  let prev = "";
  for (let p of s.split(/([/\\])/)) {
    if (p === "/" || p === "\\" || !p) { out.push(p); continue; }
    const lp = asciiLower(p);
    if (USER_PARENTS.has(prev)) p = "<user>";
    else if (lp.startsWith("users_")) p = p.slice(0, 6) + "<user>";
    else if (lp.startsWith("home_")) p = p.slice(0, 5) + "<user>";
    else if (p.includes("@")) p = "{email}";
    else {
      const ph = segment(p);
      if (REDACT_VALUE.has(ph)) p = ph;
    }
    prev = lp;
    out.push(p);
  }
  return cpSlice(out.join(""), 0, LOOT_MAX);
}

// --------------------------------------------------------------------- request marks

function entries(workers, loots, names, sql) {
  const pri = [];
  for (const wid of [...workers.keys()].sort(cmpStr)) {
    const [t, kw] = workers.get(wid);
    pri.push("w:" + wid + (t ? "!t" + t : "") + (kw ? "!k" : ""));
  }
  for (const [wid, host, path] of loots.slice(0, REQ_LOOT_MAX)) pri.push(`l:${wid}|${host}|${path}`);
  for (const k of [...names.keys()].sort(cmpStr)) pri.push("n:" + k);
  for (const x of sql.slice(0, REQ_SQL_MAX)) pri.push("q:" + x);
  if (!pri.length) return "";
  return pri.slice(0, REQ_MARKS_MAX).sort(cmpStr).join(";");
}

const inc = (stats, k) => { if (stats) stats[k] = (stats[k] || 0) + 1; };

function fold(res, workers, loots, names, withhold, stats) {
  const [ws, ls, ns] = res;
  for (const [wid, t, kw] of ws) {
    const o = workers.get(wid);
    workers.set(wid, [o ? (o[0] || t) : t, kw || (o ? o[1] : false)]);
  }
  // a loot name in a password-like value is dropped (its worker ID stays)
  if (!withhold) {
    for (const x of ls) {
      if (!loots.some((y) => y[0] === x[0] && y[1] === x[1] && y[2] === x[2])) loots.push(x);
    }
  }
  for (const [lit] of ns) {
    if (withhold) {
      names.set("~" + secretClass(lit), 1);
      inc(stats, "marks_literal_withheld");
    } else names.set(lit, 1);
  }
}

/** marks.web_marks: the marks of one web request */
export function webMarks(path, rawq, preRedacted, sqli, stats = null, excl = null) {
  const q = rawq && rawq !== "-" && !preRedacted ? rawq : "";
  const gp = gate(path) || (path.includes("%") && RE_PCT.test(path) && gate(final(path, false)));
  const gq = !!q && (gate(q) || (q.includes("%") && RE_PCT.test(q)));
  if (!gp && !(q && (sqli || gq))) return "";
  const workers = new Map(), loots = [], names = new Map(), sql = [];
  if (gp) {
    const p = path.includes("%") ? final(path, false) : path;
    fold(scan(p), workers, loots, names, false, stats);
  }
  if (gq) {
    for (const part of q.split("&").slice(0, QUERY_PAIRS_MAX)) {
      if (!part) continue;
      const eq = part.indexOf("=");
      if (eq < 0) continue;
      const v = part.slice(eq + 1);
      if (!v) continue;
      let dv;
      if (gate(v)) dv = final(v, true);
      else if (v.includes("%") && RE_PCT.test(v)) {
        dv = final(v, true);
        if (!gate(dv)) continue;
      } else continue;
      const k = asciiLower(final(part.slice(0, eq), true));
      fold(scan(dv), workers, loots, names, RE_SECRET.test(k), stats);
    }
  }
  if (sqli && q) {
    for (const part of q.split("&").slice(0, QUERY_PAIRS_MAX)) {
      const eq = part.indexOf("=");
      if (eq < 0 || eq === part.length - 1) continue;
      for (const x of sqlIdents(final(part.slice(eq + 1), true))) if (!sql.includes(x)) sql.push(x);
      if (sql.length >= REQ_SQL_MAX) break;
    }
  }
  if (excl && excl.size) for (const w of [...workers.keys()]) if (excl.has(w)) workers.delete(w);
  return entries(workers, loots, names, sql);
}

/** marks.text_marks: the marks of named extras fields (each text as it is) */
export function textMarks(texts, { withhold = false, excl = null, stats = null } = {}) {
  const workers = new Map(), loots = [], names = new Map();
  for (const t of texts) if (t && gate(t)) fold(scan(t), workers, loots, names, withhold, stats);
  if (excl && excl.size) for (const w of [...workers.keys()]) if (excl.has(w)) workers.delete(w);
  return entries(workers, loots, names, []);
}

/** marks.odd_prefix */
export function oddPrefix(name) {
  if (!name) return "";
  const m = RE_PREFIX.exec(asciiLower(name));
  if (m === null) return "";
  return STOP.has(m[1]) ? "" : m[1];
}

/** marks.parse: {w: Map id -> [task, kw], l: [[id, host, path]], n: [], q: [], p: []} */
export function parse(marks) {
  const out = { w: new Map(), l: [], n: [], q: [], p: [] };
  if (!marks) return out;
  for (const e of marks.split(";")) {
    const i = e.indexOf(":");
    const k = i < 0 ? e : e.slice(0, i), v = i < 0 ? "" : e.slice(i + 1);
    if (k === "w") {
      const parts = v.split("!");
      let t = "", kw = false;
      for (const x of parts.slice(1)) {
        if (x === "k") kw = true;
        else if (x.slice(0, 1) === "t" && /^\p{Nd}+$/u.test(x.slice(1))) t = x.slice(1);
      }
      out.w.set(parts[0], [t, kw]);
    } else if (k === "l") {
      const a = v.split("|");
      if (a.length >= 3) out.l.push([a[0], a[1], a.slice(2).join("|")]);
    } else if (k === "n" || k === "q" || k === "p") out[k].push(v);
  }
  return out;
}

/** marks.bare_only */
export function bareOnly(marks) {
  const d = parse(marks);
  if (d.l.length || d.n.length || d.q.length) return false;
  for (const [t, kw] of d.w.values()) if (t || kw) return false;
  return true;
}

/** marks.keep_class: "mark" | "mark_id" | "" (review R24) */
export function keepClass(marks) {
  if (!marks) return "";
  const d = parse(marks);
  if (d.l.length || d.n.length) return "mark";
  for (const [t, kw] of d.w.values()) if (t || kw) return "mark";
  return d.w.size ? "mark_id" : "";
}

/** marks.with_prefixes */
export function withPrefixes(marks, names) {
  const ps = [];
  for (const n of names) {
    const p = oddPrefix(n);
    if (p && !ps.includes("p:" + p)) ps.push("p:" + p);
  }
  if (!ps.length) return marks;
  const cur = marks ? marks.split(";") : [];
  const room = REQ_MARKS_MAX - cur.length;
  if (room <= 0) return marks;
  return [...cur, ...ps.slice(0, room)].sort(cmpStr).join(";");
}

/** marks.hash_names (review R3) */
export function hashNames(marks, hashfn) {
  if (!marks.includes("n:")) return marks;
  const out = [];
  for (let e of marks.split(";")) {
    if (e.startsWith("n:") && !e.startsWith("n:~") && !e.startsWith("n:#")) {
      const lit = e.slice(2);
      e = "n:#" + hashfn(lit).slice(2, 10) + "~" + secretClass(lit);
    }
    out.push(e);
  }
  return out.sort(cmpStr).join(";");
}

