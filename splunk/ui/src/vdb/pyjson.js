// The few json.dumps forms the store and state files use (ints, strings, lists, dicts), with
// Python's escaping: ensure_ascii escapes everything outside " ".."~" as \uXXXX (lowercase hex,
// UTF-16 units), otherwise only '"', '\\' and control characters < 0x20 are escaped.
// Engine-wide JSON with floats lives in engine/pyjson.js (builder B).

const SHORT = { 0x22: '\\"', 0x5c: "\\\\", 0x0a: "\\n", 0x0d: "\\r", 0x09: "\\t", 0x08: "\\b", 0x0c: "\\f" };

export function pyStr(s, ensureAscii = true) {
  let out = '"';
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    const sh = SHORT[c];
    if (sh) out += sh;
    else if (c < 0x20 || (ensureAscii && c > 0x7e)) out += "\\u" + c.toString(16).padStart(4, "0");
    else out += s[i];
  }
  return out + '"';
}

const cpCompare = (a, b) => {
  // code point order (Python sorts str keys by code point; JS < compares UTF-16 units)
  const ia = a[Symbol.iterator](), ib = b[Symbol.iterator]();
  for (;;) {
    const x = ia.next(), y = ib.next();
    if (x.done || y.done) return x.done ? (y.done ? 0 : -1) : 1;
    const d = x.value.codePointAt(0) - y.value.codePointAt(0);
    if (d) return d;
  }
};

/** json.dumps(value, sort_keys=sortKeys, separators=(item, key), ensure_ascii=ensureAscii) for
 * ints, strings, booleans, null, arrays and plain objects. Floats are refused (use pyjson.js). */
export function pyDumps(value, { sortKeys = false, separators = [", ", ": "], ensureAscii = true } = {}) {
  const [item, key] = separators;
  const enc = (v) => {
    if (v === null || v === undefined) return "null";
    if (v === true) return "true";
    if (v === false) return "false";
    if (typeof v === "number") {
      if (!Number.isInteger(v)) throw new TypeError(`pyDumps: float ${v} (use engine/pyjson.js)`);
      return String(v);
    }
    if (typeof v === "bigint") return v.toString();
    if (typeof v === "string") return pyStr(v, ensureAscii);
    if (Array.isArray(v)) return "[" + v.map(enc).join(item) + "]";
    let ks = Object.keys(v);
    if (sortKeys) ks = ks.sort(cpCompare);
    return "{" + ks.map((k) => pyStr(k, ensureAscii) + key + enc(v[k])).join(item) + "}";
  };
  return enc(value);
}
