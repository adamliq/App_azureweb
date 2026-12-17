// sketch.py: bounded, deterministic summaries for the pattern layers (DESIGN.md section 13.3):
// Space-Saving heavy hitters, count-min, HyperLogLog, KMV, exact top-k merge and fixed-point
// sums. Hashes are hash.js's (crc32 + fmix32, as Python's); ties are broken by key.

import { fmix32, hash32 } from "./hash.js";
import { pyCmp, sortedBy } from "./pystr.js";
import { pyRound } from "./pyfmt.js";

export const M32 = 0xffffffff;
export { fmix32, hash32 };

function keyHash(key, seed) {
  if (typeof key === "number" && Number.isInteger(key)) {
    const k = BigInt(key);
    const s = BigInt(Math.imul(seed, 0x9e3779b1) >>> 0);
    const v = Number((((k ^ s) & 0xffffffffn) ^ (k >> 32n)) & 0xffffffffn);
    return fmix32(v);
  }
  return hash32(String(key), seed);
}

/** Bounded heavy hitters (Metwally et al.); exact while distinct keys <= capacity. */
export class SpaceSaving {
  constructor(capacity) {
    if (capacity <= 0) throw new RangeError("capacity must be positive");
    this.capacity = Math.trunc(capacity);
    this.counts = new Map();
    this.errors = new Map();
    this.attach = new Map();
    this.evictions = 0;
  }
  get size() { return this.counts.size; }
  has(key) { return this.counts.has(key); }

  /** Count key with weight w; returns the evicted [key, count] or null */
  add(key, w = 1) {
    const c = this.counts;
    const n = c.get(key);
    if (n !== undefined) {
      c.set(key, n + w);
      return null;
    }
    if (c.size < this.capacity) {
      c.set(key, w);
      return null;
    }
    let m = Infinity;
    for (const v of c.values()) if (v < m) m = v;
    let victim, first = true;
    for (const [k, v] of c) {
      if (v === m && (first || pyCmp(k, victim) > 0)) { victim = k; first = false; }
    }
    c.delete(victim);
    this.errors.delete(victim);
    this.attach.delete(victim);
    c.set(key, m + w);
    this.errors.set(key, m);
    this.evictions++;
    return [victim, m];
  }
  count(key) { return this.counts.get(key) || 0; }
  error(key) { return this.errors.get(key) || 0; }

  /** [[key, count, error]] sorted by (-count, key), at most k */
  top(k) {
    const items = [...this.counts].sort((a, b) => (b[1] - a[1]) || pyCmp(a[0], b[0])).slice(0, Math.max(0, k));
    return items.map(([key, n]) => [key, n, this.errors.get(key) || 0]);
  }
}

/** width x depth saturating counters with seeded rows (only over-estimates) */
export class CountMin {
  constructor(width = 1 << 20, depth = 4, dtype = "uint16") {
    this.width = width; this.depth = depth; this.dtype = dtype;
    const T = dtype === "uint32" ? Uint32Array : dtype === "uint8" ? Uint8Array : Uint16Array;
    this.table = new T(width * depth);
    this.cap = dtype === "uint32" ? 0xffffffff : dtype === "uint8" ? 0xff : 0xffff;
  }
  cols(key) {
    const out = [];
    for (let d = 0; d < this.depth; d++) out.push(keyHash(key, 101 + d) % this.width);
    return out;
  }
  add(key, w = 1) {
    const t = this.table, W = this.width;
    this.cols(key).forEach((j, d) => {
      const v = t[d * W + j] + w;
      t[d * W + j] = v < this.cap ? v : this.cap;
    });
  }
  addMany(keys, w = 1) { for (const k of keys) this.add(k, w); }
  estimate(key) {
    const t = this.table, W = this.width;
    let m = Infinity;
    this.cols(key).forEach((j, d) => { if (t[d * W + j] < m) m = t[d * W + j]; });
    return m;
  }
  merge(other) {
    if (other.width !== this.width || other.depth !== this.depth) throw new Error("count-min shapes differ");
    for (let i = 0; i < this.table.length; i++) this.table[i] = Math.min(this.table[i] + other.table[i], this.cap);
  }
}

function hllAlpha(m) {
  if (m === 16) return 0.673;
  if (m === 32) return 0.697;
  if (m === 64) return 0.709;
  return 0.7213 / (1.0 + 1.079 / m);
}

const bitLength32 = (w) => (w === 0 ? 0 : 32 - Math.clz32(w));

/** Distinct counts in 2^p uint8 registers; merge is element-wise max */
export class HyperLogLog {
  constructor(p = 12, reg = null) {
    if (!(p >= 4 && p <= 16)) throw new RangeError("p must be 4..16");
    this.p = p; this.m = 1 << p;
    this.reg = reg === null ? new Uint8Array(this.m) : Uint8Array.from(reg);
  }
  add(h) {
    const p = this.p;
    h >>>= 0;
    const i = h >>> (32 - p);
    const w = (h << p) >>> 0;
    let rho = w ? 33 - bitLength32(w) : 33 - p;
    rho = Math.min(rho, 33 - p);
    if (rho > this.reg[i]) this.reg[i] = rho;
  }
  addStr(s) { this.add(hash32(s, 17)); }
  merge(other) {
    if (other.p !== this.p) throw new Error("HyperLogLog precisions differ");
    for (let i = 0; i < this.m; i++) if (other.reg[i] > this.reg[i]) this.reg[i] = other.reg[i];
  }
  count() {
    const m = this.m;
    let z = 0, zeros = 0;
    // a sum of powers of two in [2^-28, 1] over <= 2^16 registers is exact in any order
    for (const r of this.reg) { z += 2 ** -r; if (r === 0) zeros++; }
    let e = hllAlpha(m) * m * m / z;
    if (e <= 2.5 * m && zeros) e = m * Math.log(m / zeros);
    return e;
  }
  estimate() { return pyRound(this.count()); }
  copy() { return new HyperLogLog(this.p, this.reg); }
  isEmpty() { return !this.reg.some((x) => x); }
}

/** The k minimum distinct 32-bit hashes */
export class KMV {
  constructor(k = 32) { this.k = k; this.vals = []; this.set = new Set(); }
  add(h) {
    h >>>= 0;
    if (this.set.has(h)) return;
    if (this.vals.length < this.k) {
      this.vals.push(h);
      this.vals.sort((a, b) => a - b);
      this.set.add(h);
    } else if (h < this.vals[this.vals.length - 1]) {
      const old = this.vals.pop();
      this.set.delete(old);
      let i = this.vals.length;
      while (i > 0 && this.vals[i - 1] > h) i--;
      this.vals.splice(i, 0, h);
      this.set.add(h);
    }
  }
  union(other) { for (const v of other.vals) this.add(v); }
  estimate() {
    const n = this.vals.length;
    if (n < this.k) return n;
    const kth = this.vals[n - 1];
    return pyRound((this.k - 1) * (M32 + 1) / Math.max(kth, 1));
  }
  sorted() { return [...this.vals]; }
}

/** Exact top-k (smallest by key) of the union of several lists (stable, as heapq.nsmallest) */
export function topKMerge(parts, k, key) {
  const all = [];
  for (const p of parts) for (const x of p) all.push(x);
  return sortedBy(all, key).slice(0, k);
}

/** round-half-even to an integer (numpy.rint) */
export const rint = (x) => pyRound(x);

/** Sum of float rows as fixed point (rint(x * scale)); returns a Float64Array of integers */
export function fixedSum(rows, scale = 1 << 24) {
  let acc = null;
  for (const r of rows) {
    if (acc === null) acc = new Float64Array(r.length);
    for (let i = 0; i < r.length; i++) acc[i] += rint(r[i] * scale);
  }
  return acc;
}
