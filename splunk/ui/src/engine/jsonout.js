// Streamed export text (O-EXP and O1, splunk/PERFORMANCE.md "Memory guard"). A report export
// used to be one string of the whole report (JSON.stringify(rep, null, 1), a joined JSONL, the
// canonical dumps) plus its UTF-8 copy for the download: at 1M records that is hundreds of MB
// in the renderer's shared heap cage, and over V8's 512 MB string limit it cannot be made at all.
// Here the text is produced in pieces and each piece goes straight to UTF-8 bytes, a Blob part
// (outside the JS heap) and/or an incremental SHA-256. The bytes are the same as before.

import { Sha256 } from "./hash.js";

/** Characters held before a piece is encoded (about 1 MB). */
export const CHUNK_CHARS = 1 << 20;

const ENC = new TextEncoder();

/**
 * Collects consecutive pieces of one text. finish() → {blob, bytes, sha256, text}:
 *   blob: true   → a Blob of the UTF-8 bytes (type `type`)
 *   sha256: true → the hex digest of the UTF-8 bytes (TextEncoder rules, as the demo digest)
 *   text: true   → the joined text (tests only; it is what the streaming avoids)
 * A high surrogate at the end of a piece waits for the next one, so a pair split between two
 * writes encodes as the pair, exactly as when the whole text is encoded at once.
 */
export class TextSink {
  constructor({ blob = false, sha256 = false, text = false, type = "application/json", chunkChars = CHUNK_CHARS } = {}) {
    this.type = type;
    this.chunkChars = chunkChars;
    this.parts = blob ? [] : null;
    this.hash = sha256 ? new Sha256() : null;
    this.texts = text ? [] : null;
    this.buf = [];
    this.held = 0;
    this.bytes = 0;
  }

  write(s) {
    if (!s) return;
    this.buf.push(s);
    this.held += s.length;
    if (this.held >= this.chunkChars) this._flush(false);
  }

  _flush(final) {
    let s = this.buf.length === 1 ? this.buf[0] : this.buf.join("");
    this.buf = [];
    this.held = 0;
    if (!final && s.length) {
      const c = s.charCodeAt(s.length - 1);
      if (c >= 0xd800 && c <= 0xdbff) { this.buf.push(s.slice(-1)); this.held = 1; s = s.slice(0, -1); }
    }
    if (!s.length) return;
    if (this.texts) this.texts.push(s);
    if (!this.parts && !this.hash) { this.bytes += utf8Length(s); return; }
    const b = ENC.encode(s);
    this.bytes += b.length;
    if (this.hash) this.hash.update(b);
    if (this.parts) this.parts.push(new Blob([b]));
  }

  finish() {
    this._flush(true);
    const out = { bytes: this.bytes };
    if (this.parts) out.blob = new Blob(this.parts, { type: this.type });
    if (this.hash) out.sha256 = this.hash.hex();
    if (this.texts) out.text = this.texts.join("");
    this.parts = null;
    return out;
  }
}

/** UTF-8 length of a string as TextEncoder encodes it (lone surrogates: 3 bytes, U+FFFD). */
export function utf8Length(s) {
  let n = 0;
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c < 0x80) n += 1;
    else if (c < 0x800) n += 2;
    else if (c >= 0xd800 && c <= 0xdbff && i + 1 < s.length && (s.charCodeAt(i + 1) & 0xfc00) === 0xdc00) { n += 4; i++; }
    else n += 3;
  }
  return n;
}

const SKIP = Symbol("skip");

/** The value JSON.stringify serialises for holder[key] (toJSON, boxed primitives), or SKIP. */
function prep(holder, key, v) {
  if (v !== null && (typeof v === "object" || typeof v === "bigint") && typeof v.toJSON === "function") v = v.toJSON(key);
  if (v !== null && typeof v === "object") {
    if (v instanceof Number) v = Number(v);
    else if (v instanceof String) v = String(v);
    else if (v instanceof Boolean) v = v.valueOf();
    else if (typeof BigInt !== "undefined" && v instanceof BigInt) v = v.valueOf();
  }
  if (v === undefined || typeof v === "function" || typeof v === "symbol") return SKIP;
  return v;
}

/**
 * JSON.stringify(value, null, indent) as a stream: write(piece) receives consecutive pieces
 * whose concatenation is exactly that text (undefined: write is never called). Containers are
 * walked here down to small leaves; a small subtree is handed to JSON.stringify itself and
 * re-indented (its text has no raw newlines inside strings, so "\n" only separates its lines).
 * `indent` is a number of spaces (0 or none: compact) or a string, as JSON.stringify's.
 */
export function stringifyChunks(value, indent, write) {
  const gap = typeof indent === "number" ? " ".repeat(Math.max(0, Math.min(10, Math.floor(indent)))) : typeof indent === "string" ? indent.slice(0, 10) : "";
  const colon = gap ? ": " : ":";
  const stack = new Set();
  const small = (v, depth) => (Array.isArray(v) ? v.length <= 16 : depth >= 3 && Object.keys(v).length <= 64);
  const leaf = (v, pad) => {
    const s = JSON.stringify(v, null, gap);
    return gap && pad && s.includes("\n") ? s.replaceAll("\n", `\n${pad}`) : s;
  };
  // v: already prepared (not SKIP); pad: the indent of the line v starts on
  const ser = (v, pad, depth) => {
    if (v === null) { write("null"); return; }
    const t = typeof v;
    if (t === "string" || t === "boolean" || t === "number") { write(JSON.stringify(v)); return; }
    if (t === "bigint") throw new TypeError("Do not know how to serialize a BigInt");
    if (stack.has(v)) throw new TypeError("Converting circular structure to JSON");
    // a small plain subtree: JSON.stringify walks it (its own toJSON was applied by prep already,
    // and nested ones get their own keys there as here)
    if (small(v, depth) && !hasOwnToJSON(v)) { write(leaf(v, pad)); return; }
    stack.add(v);
    const inner = pad + gap;
    if (Array.isArray(v)) {
      if (!v.length) { write("[]"); stack.delete(v); return; }
      write(gap ? `[\n${inner}` : "[");
      for (let i = 0; i < v.length; i++) {
        if (i) write(gap ? `,\n${inner}` : ",");
        const x = prep(v, String(i), v[i]);
        if (x === SKIP) write("null"); else ser(x, inner, depth + 1);
      }
      write(gap ? `\n${pad}]` : "]");
    } else {
      let n = 0;
      for (const k of Object.keys(v)) {
        const x = prep(v, k, v[k]);
        if (x === SKIP) continue;
        write(n++ ? (gap ? `,\n${inner}` : ",") : (gap ? `{\n${inner}` : "{"));
        write(JSON.stringify(k) + colon);
        ser(x, inner, depth + 1);
      }
      write(n ? (gap ? `\n${pad}}` : "}") : "{}");
    }
    stack.delete(v);
  };
  const x = prep({ "": value }, "", value);
  if (x === SKIP) return;
  ser(x, "", 0);
}

// a toJSON reachable on the value itself would be called by JSON.stringify(v) with key "",
// not with the value's own key: such values are walked here instead
const hasOwnToJSON = (v) => typeof v.toJSON === "function";

/** JSON.stringify(value, null, indent) into a TextSink's result ({blob, bytes, ...}). */
export function stringifyTo(value, indent, opts) {
  const sink = new TextSink(opts);
  stringifyChunks(value, indent, (s) => sink.write(s));
  return sink.finish();
}

/** items.map((x) => JSON.stringify(x)).join("\n") + "\n" (the JSONL export) into a TextSink's result. */
export function jsonlTo(items, opts) {
  const sink = new TextSink(opts);
  for (let i = 0; i < items.length; i++) { if (i) sink.write("\n"); sink.write(JSON.stringify(items[i])); }
  sink.write("\n");
  return sink.finish();
}
