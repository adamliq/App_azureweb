// json.dumps as the Python engine writes it, and the canonical form of DESIGN.md 5.3.
//
// JS numbers do not know int from float. Where Python output must be byte-equal (state files),
// a float is marked by wrapping it: pyFloat(x) (a PyFloat object) is written with repr(float)
// even when integral ("1800.0"); bare numbers are written as Python ints when integral, else
// with repr. The canonical form ignores the difference by design.

import { reprFloat } from "./pyfmt.js";
import { cmpStr } from "./pystr.js";

export class PyFloat {
  constructor(v) { this.v = v; }
  valueOf() { return this.v; }
  toJSON() { return this.v; }
}
export const pyFloat = (v) => new PyFloat(v);

const SHORT = { 0x22: '\\"', 0x5c: "\\\\", 0x0a: "\\n", 0x0d: "\\r", 0x09: "\\t", 0x08: "\\b", 0x0c: "\\f" };
const NEEDS = /["\\\x00-\x1f]/;
const NEEDS_ASCII = /["\\\x00-\x1f\x7f-\uffff]/;

/** A JSON string literal, Python's escaping (ensure_ascii as given; lone surrogates kept). */
export function jsonStr(s, ensureAscii = false) {
  if (!(ensureAscii ? NEEDS_ASCII : NEEDS).test(s)) return '"' + s + '"';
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

function num(v, canon) {
  if (Number.isNaN(v)) return "NaN";
  if (v === Infinity) return "Infinity";
  if (v === -Infinity) return "-Infinity";
  if (Number.isInteger(v)) {
    if (Number.isSafeInteger(v)) return String(v === 0 ? 0 : v);
    return canon ? reprFloat(v) : BigInt(v).toString();
  }
  return reprFloat(v);
}

/**
 * json.dumps(obj, sort_keys, separators, ensure_ascii). Maps are written in insertion order
 * (or sorted); plain objects too. `canon`: the canonical number rule of 5.3 (integral floats
 * below 2^53 as ints, PyFloat ignored).
 */
export function dumps(obj, opts = {}) {
  const chunks = [];
  encodeTo(obj, opts, (c) => chunks.push(c));
  return chunks.length === 1 ? chunks[0] : chunks.join("");
}

/**
 * dumps() as a stream (O1, splunk/PERFORMANCE.md "Memory guard"): write(chunk) is called with
 * consecutive pieces of the same text (joined, they are dumps(obj, opts)), folded every 65 536
 * tokens, so the text and its tens of millions of token strings never exist at once.
 * dumps() itself still returns one string (cisa, patterns, prompt, vdb and the engine use it).
 */
export function dumpsChunks(obj, opts, write) { encodeTo(obj, opts || {}, write); }

/** canonical() as a stream of chunks (the canonical export as a Blob, the demo digest). */
export function canonicalChunks(obj, write) {
  if (typeof obj === "string") obj = parseJson(obj);
  encodeTo(obj, { sortKeys: true, canon: true }, write);
}

const FOLD_PARTS = 65536;

function encodeTo(obj, { sortKeys = true, item = ",", key = ":", ensureAscii = false, canon = false } = {}, write) {
  let parts = [];
  const enc = (v) => {
    if (parts.length >= FOLD_PARTS) { write(parts.join("")); parts = []; }
    if (v === null || v === undefined) { parts.push("null"); return; }
    const t = typeof v;
    if (t === "string") { parts.push(jsonStr(v, ensureAscii)); return; }
    if (t === "boolean") { parts.push(v ? "true" : "false"); return; }
    if (t === "number") { parts.push(num(v, canon)); return; }
    if (t === "bigint") { parts.push(canon && (v >= 2n ** 53n || v <= -(2n ** 53n)) ? reprFloat(Number(v)) : v.toString()); return; }
    if (v instanceof PyFloat) { parts.push(canon ? num(v.v, true) : reprFloat(v.v)); return; }
    if (Array.isArray(v) || ArrayBuffer.isView(v)) {
      parts.push("[");
      for (let i = 0; i < v.length; i++) { if (i) parts.push(item); enc(v[i]); }
      parts.push("]");
      return;
    }
    let ents = v instanceof Map ? [...v.entries()].map(([k, x]) => [String(k), x]) : Object.entries(v);
    if (sortKeys) ents = ents.sort((a, b) => cmpStr(a[0], b[0]));
    parts.push("{");
    ents.forEach(([k, x], i) => {
      if (i) parts.push(item);
      parts.push(jsonStr(k, ensureAscii), key);
      enc(x);
    });
    parts.push("}");
  };
  enc(obj);
  write(parts.join(""));
}

/** jsonio.dumps_compact */
export const dumpsCompact = (obj) => dumps(obj, { sortKeys: true });

/** ir.canonical / pyjson.canonical (5.3): JSON text or a value -> the canonical string. */
export function canonical(obj) {
  if (typeof obj === "string") obj = parseJson(obj);
  return dumps(obj, { sortKeys: true, canon: true });
}

/** JSON.parse that also accepts Python's NaN / Infinity / -Infinity tokens. */
export function parseJson(text) {
  try {
    return JSON.parse(text);
  } catch (e) {
    if (!/NaN|Infinity/.test(text)) throw e;
    const fixed = text.replace(/("(?:[^"\\]|\\.)*")|-?Infinity|NaN/g, (m, s) =>
      s ? s : m === "NaN" ? '"\u0000NaN"' : m === "Infinity" ? '"\u0000Inf"' : '"\u0000-Inf"');
    return JSON.parse(fixed, (k, v) => v === "\u0000NaN" ? NaN : v === "\u0000Inf" ? Infinity : v === "\u0000-Inf" ? -Infinity : v);
  }
}

const NUM_SRC = /^-?\d+$/;
function typedReviver(k, v, ctx) {
  if (typeof v !== "number" || !ctx || ctx.source === undefined) return v;
  const src = ctx.source;
  if (NUM_SRC.test(src)) return Number.isSafeInteger(v) ? v : BigInt(src);
  return Number.isInteger(v) ? new PyFloat(v) : v;
}

/**
 * json.loads with Python's types where JS has none: an integer beyond 2**53 is a BigInt and a
 * float with an integral value ("1.0", "1e3") is a PyFloat, so str() and int() of a decoded
 * value give Python's answers. Needs JSON.parse source access (V8 11.4+); without it the
 * values are plain numbers (only "1.0"-style fields then differ).
 */
export function pyLoads(text) {
  try {
    return JSON.parse(text, typedReviver);
  } catch (e) {
    if (!/NaN|Infinity/.test(text)) throw e;
    return parseJson(text);
  }
}

/** A decoded JSON value's Python type: "int" | "float" | "str" | "bool" | "none" | "list" | "dict". */
export function pyType(v) {
  if (v === null || v === undefined) return "none";
  const t = typeof v;
  if (t === "number") return Number.isInteger(v) ? "int" : "float";
  if (t === "bigint") return "int";
  if (t === "string") return "str";
  if (t === "boolean") return "bool";
  if (v instanceof PyFloat) return "float";
  return Array.isArray(v) ? "list" : "dict";
}

function reprStr(s) {
  // Python repr of a str: single quotes unless the text has ' and no "
  const q = s.includes("'") && !s.includes('"') ? '"' : "'";
  let out = q;
  for (const ch of s) {
    const c = ch.codePointAt(0);
    if (ch === q || ch === "\\") out += "\\" + ch;
    else if (ch === "\n") out += "\\n";
    else if (ch === "\r") out += "\\r";
    else if (ch === "\t") out += "\\t";
    else if (c < 0x20 || c === 0x7f) out += "\\x" + c.toString(16).padStart(2, "0");
    else if (c >= 0x80 && c <= 0xa0 || c === 0xad) out += "\\x" + c.toString(16).padStart(2, "0");
    else if (c >= 0xd800 && c < 0xe000) out += "\\u" + c.toString(16).padStart(4, "0");
    else out += ch;   // printable: other non-printables (rare) are not escaped here
  }
  return out + q;
}

/** Python's str(v) of a decoded JSON value (repr for containers and nested strings). */
export function pyStr(v, nested = false) {
  if (v === null || v === undefined) return "None";
  if (v === true) return "True";
  if (v === false) return "False";
  if (typeof v === "string") return nested ? reprStr(v) : v;
  if (typeof v === "bigint") return v.toString();
  if (v instanceof PyFloat) return reprFloat(v.v);
  if (typeof v === "number") return Number.isInteger(v) ? String(v) : reprFloat(v);
  if (Array.isArray(v)) return "[" + v.map((x) => pyStr(x, true)).join(", ") + "]";
  return "{" + Object.entries(v).map(([k, x]) => `${reprStr(k)}: ${pyStr(x, true)}`).join(", ") + "}";
}
