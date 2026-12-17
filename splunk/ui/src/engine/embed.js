// embed.py + vectors.py (the parts the engine uses): fingerprint tokens -> an L2-normalised
// sparse float32 row with the signed hashing trick (DESIGN.md section 11.3). Each token is
// hashed (FNV-1a 32 over UTF-8, then fmix32) to slot h % dim and sign (+1 when the top bit is
// set); weights are summed per slot in float64 in sorted token order, then divided by
// sqrt(fsum of squares) and rounded to float32.

import { tokenHash } from "./hash.js";
import { STOP_TOKENS } from "./fingerprint.js";
import { cmpStr } from "./pystr.js";
import { fsum } from "./pyfmt.js";

export const TOKEN_CACHE = 1 << 18;

/** vectors.normalise of a Map col -> float64: {cols: Int32Array, vals: Float32Array} */
export function normalise(acc) {
  if (!acc.size) return { cols: new Int32Array(0), vals: new Float32Array(0) };
  const cols = [...acc.keys()].sort((a, b) => a - b);
  const vals = cols.map((c) => acc.get(c));
  const n = Math.sqrt(fsum(vals.map((v) => v * v)));
  if (n === 0.0) return { cols: new Int32Array(0), vals: new Float32Array(0) };
  const out = Float32Array.from(vals, (v) => v / n);
  if (out.includes(0)) {
    const keep = [];
    for (let i = 0; i < cols.length; i++) if (out[i] !== 0) keep.push(i);
    return { cols: Int32Array.from(keep, (i) => cols[i]), vals: Float32Array.from(keep, (i) => out[i]) };
  }
  return { cols: Int32Array.from(cols), vals: out };
}

/** vectors.dot: products in float64 in ascending column order from 0.0, rounded to float32 */
export function dot(a, b) {
  let s = 0.0, i = 0, j = 0;
  while (i < a.cols.length && j < b.cols.length) {
    const x = a.cols[i], y = b.cols[j];
    if (x === y) { s += a.vals[i] * b.vals[j]; i++; j++; }
    else if (x < y) i++;
    else j++;
  }
  return Math.fround(s);
}

/** vectors.percentile (numpy's default linear method) */
export function percentile(values, p) {
  const xs = Float64Array.from(values).sort();
  const n = xs.length;
  if (!n) throw new RangeError("percentile of an empty sequence");
  const virtual = (n - 1) * (p / 100.0);
  if (virtual >= n - 1) return xs[n - 1];
  if (virtual < 0) return xs[0];
  const lo = Math.floor(virtual);
  const gamma = virtual - lo;
  const a = xs[lo], b = xs[lo + 1];
  const diff = b - a;
  return gamma >= 0.5 ? b - diff * (1.0 - gamma) : a + diff * gamma;
}

/** Signed hashing embedder producing L2-normalised sparse rows */
export class HashingEmbedder {
  constructor(dim = 2048, stop = []) {
    if (dim <= 0) throw new RangeError("dim must be positive");
    this.dim = dim;
    this.learnedStop = new Set(stop);
    this.stop = new Set([...STOP_TOKENS, ...this.learnedStop]);
    this.cache = new Map();
  }
  slot(tok) {
    let s = this.cache.get(tok);
    if (s !== undefined) return s;
    if (this.cache.size >= TOKEN_CACHE) this.cache.clear();
    if (this.stop.has(tok)) s = null;
    else {
      const h = tokenHash(tok) >>> 0;
      s = [h % this.dim, h >>> 31 ? 1.0 : -1.0];
    }
    this.cache.set(tok, s);
    return s;
  }
  /** weights summed per slot in float64, tokens in sorted (code point) order */
  sums(tokens) {
    const acc = new Map();
    const keys = [...tokens.keys()].sort(cmpStr);
    for (const tok of keys) {
      const s = this.slot(tok);
      if (s === null) continue;
      acc.set(s[0], (acc.get(s[0]) || 0.0) + s[1] * tokens.get(tok));
    }
    return acc;
  }
  /** one token bag (Map) -> {cols, vals} */
  embedOne(tokens) { return normalise(this.sums(tokens)); }
}
