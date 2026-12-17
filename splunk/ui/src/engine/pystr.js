// Python str behaviours (DESIGN.md 5.4): code-point order, Unicode digit tests, tuple
// comparison as Python compares tuples, and the small string helpers the engine uses.

/** Compare two strings by code point (Python's str order). JS `<` compares UTF-16 units,
 * which differs only when a surrogate meets a unit at or above U+E000. */
export function cmpStr(a, b) {
  if (a === b) return 0;
  const n = Math.min(a.length, b.length);
  for (let i = 0; i < n; i++) {
    let x = a.charCodeAt(i), y = b.charCodeAt(i);
    if (x !== y) {
      if (x >= 0xd800 && y >= 0xd800) {
        x = x >= 0xe000 ? x - 0x800 : x + 0x2000;
        y = y >= 0xe000 ? y - 0x800 : y + 0x2000;
      }
      return x < y ? -1 : 1;
    }
  }
  return a.length < b.length ? -1 : a.length > b.length ? 1 : 0;
}

/** Python comparison of two values of the same shape: numbers, booleans (as ints), strings
 * (code points), null (only equal to null), arrays as tuples. */
export function pyCmp(a, b) {
  if (a === b) return 0;
  const ta = typeof a, tb = typeof b;
  if (ta === "string" && tb === "string") return cmpStr(a, b);
  if ((ta === "number" || ta === "boolean" || ta === "bigint") && (tb === "number" || tb === "boolean" || tb === "bigint")) {
    const x = ta === "boolean" ? +a : a, y = tb === "boolean" ? +b : b;
    return x < y ? -1 : x > y ? 1 : 0;
  }
  if (Array.isArray(a) && Array.isArray(b)) {
    const n = Math.min(a.length, b.length);
    for (let i = 0; i < n; i++) {
      const c = pyCmp(a[i], b[i]);
      if (c) return c;
    }
    return a.length - b.length;
  }
  if (a === null || a === undefined) return b === null || b === undefined ? 0 : -1;
  if (b === null || b === undefined) return 1;
  throw new TypeError(`pyCmp: cannot compare ${ta} and ${tb}`);
}

/** Stable sort (Array.prototype.sort is stable) of a copy by a key function, Python order. */
export function sortedBy(arr, key) {
  const dec = arr.map((v, i) => [key(v), i, v]);
  dec.sort((x, y) => pyCmp(x[0], y[0]) || x[1] - y[1]);
  return dec.map((d) => d[2]);
}

/** sorted() of strings or numbers (Python order). */
export function sorted(arr) {
  const out = Array.from(arr);
  if (out.length && typeof out[0] === "string") return out.sort(cmpStr);
  return out.sort(pyCmp);
}

const ND = /^\p{Nd}+$/u;
/** str.isdigit() (approximately: decimal digits plus the common superscripts). */
export function isDigit(s) {
  if (!s) return false;
  if (ND.test(s)) return true;
  return /^[\p{Nd}\u00b2\u00b3\u00b9\u2070\u2074-\u2079\u2080-\u2089]+$/u.test(s);
}
/** str.isdecimal() */
export const isDecimal = (s) => !!s && ND.test(s);
const ASCII_DIGITS = /^[0-9]+$/;
export const isAsciiDigits = (s) => ASCII_DIGITS.test(s);

/** int() of a string of decimal digits (any script), as Number or BigInt when large. */
export function intOfDigits(s) {
  let t = s;
  if (!ASCII_DIGITS.test(t)) {
    t = "";
    for (const ch of s) {
      const cp = ch.codePointAt(0);
      t += String(digitValue(cp));
    }
  }
  t = t.replace(/^0+(?=\d)/, "");
  return t.length > 15 ? BigInt(t) : Number(t);
}

// Nd digits come in contiguous runs of ten (a few scripts have several runs back to back):
// the value is the distance from the start of the run, modulo ten.
const ND1 = /^\p{Nd}$/u;
function digitValue(cp) {
  if (cp >= 48 && cp <= 57) return cp - 48;
  let z = cp;
  while (z > 0 && ND1.test(String.fromCodePoint(z - 1))) z--;
  return (cp - z) % 10;
}

/** Python's int(s) for a str: optional sign, surrounding whitespace, '_' between digits,
 * Unicode decimal digits. Returns null for a ValueError. Number (or BigInt when large). */
export function pyInt(s) {
  const t = s.trim();
  const m = /^([+-]?)(\p{Nd}+(?:_\p{Nd}+)*)$/u.exec(t);
  if (!m) return null;
  let v = intOfDigits(m[2].replace(/_/g, ""));
  if (m[1] === "-") v = typeof v === "bigint" ? -v : -v;
  return v;
}

const FLOAT_RE = /^[+-]?(?:(?:\d(?:_?\d)*)?\.?\d(?:_?\d)*(?:[eE][+-]?\d(?:_?\d)*)?|(?:\d(?:_?\d)*)\.(?:[eE][+-]?\d(?:_?\d)*)?|inf(?:inity)?|nan)$/i;
/** Python's float(s): whitespace, '_' separators, inf/infinity/nan; null for ValueError. */
export function pyFloat(s) {
  let t = pyStrip(s);
  if (/[^\x00-\x7f]/.test(t)) {
    // Unicode digits: map to ASCII
    t = t.replace(/\p{Nd}/gu, (ch) => String(digitValue(ch.codePointAt(0))));
  }
  if (!FLOAT_RE.test(t)) return null;
  const low = t.toLowerCase().replace(/_/g, "");
  const sign = low[0] === "-" ? -1 : 1;
  const body = low.replace(/^[+-]/, "");
  if (body === "inf" || body === "infinity") return sign * Infinity;
  if (body === "nan") return NaN;
  return Number(low);
}

/** str.strip() with Python's whitespace set (JS trim also removes U+FEFF, which Python keeps). */
const PY_WS = "[\\t\\n\\x0b\\x0c\\r\\x1c-\\x20\\x85\\xa0\\u1680\\u2000-\\u200a\\u2028\\u2029\\u202f\\u205f\\u3000]";
const LSTRIP = new RegExp(`^${PY_WS}+`), RSTRIP = new RegExp(`${PY_WS}+$`);
export function pyStrip(s) {
  // fast path: both ends are printable ASCII (no Python whitespace is in 0x21-0x7e)
  const n = s.length;
  if (n === 0) return s;
  const a = s.charCodeAt(0), b = s.charCodeAt(n - 1);
  if (a > 0x20 && a < 0x7f && b > 0x20 && b < 0x7f) return s;
  return s.replace(LSTRIP, "").replace(RSTRIP, "");
}

/** Python str.lower(): JS toLowerCase matches the full case mapping except for U+0130,
 * which Python maps to "i̇" as well; identical. */
export const lower = (s) => s.toLowerCase();
export const upper = (s) => s.toUpperCase();

/** Python str.split(sep, maxsplit) for a non-empty sep. */
export function pySplit(s, sep, maxsplit = -1) {
  if (maxsplit < 0) return s.split(sep);
  const out = [];
  let i = 0;
  while (maxsplit-- > 0) {
    const j = s.indexOf(sep, i);
    if (j < 0) break;
    out.push(s.slice(i, j));
    i = j + sep.length;
  }
  out.push(s.slice(i));
  return out;
}

/** Python str.rsplit(sep, 1)[-1] */
export const lastPart = (s, sep) => { const i = s.lastIndexOf(sep); return i < 0 ? s : s.slice(i + sep.length); };

/** str.partition */
export function partition(s, sep) {
  const i = s.indexOf(sep);
  return i < 0 ? [s, "", ""] : [s.slice(0, i), sep, s.slice(i + sep.length)];
}

/** len() in code points */
export function cpLen(s) {
  let n = s.length;
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c >= 0xd800 && c < 0xdc00 && i + 1 < s.length) {
      const d = s.charCodeAt(i + 1);
      if (d >= 0xdc00 && d < 0xe000) { n--; i++; }
    }
  }
  return n;
}

/** s[:n] in code points */
export function cpSlice(s, a, b) {
  let hasAstral = false;
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c >= 0xd800 && c < 0xdc00) { hasAstral = true; break; }
  }
  if (!hasAstral) return s.slice(a, b);
  const cps = Array.from(s);
  return cps.slice(a, b).join("");
}

/** Python's str.count(sub) (non-overlapping). */
export function countOf(s, sub) {
  let n = 0, i = 0;
  for (;;) {
    const j = s.indexOf(sub, i);
    if (j < 0) return n;
    n++;
    i = j + sub.length;
  }
}

/** str.capitalize(): first character upper, the rest lower. */
export function capitalize(s) {
  if (!s) return s;
  const cps = Array.from(s);
  return cps[0].toUpperCase() + cps.slice(1).join("").toLowerCase();
}
