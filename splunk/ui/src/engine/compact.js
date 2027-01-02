// Compact records between MAP and REDUCE (0.1.9 design section 3). Only the memory layout
// changes: every value is kept exactly (strings by reference or interned, numbers as their f64
// bits or as small integers, objects and arrays by reference), and a decoded record is rebuilt
// with the same keys in the same order, so the shuffle hands JOIN and REDUCE the same values in
// the same order as the plain Shuffle of engine/plan.js (WP_COMPACT = 0 selects that one).
//
//   ChunkedArray  push/get over arrays of 2^chunkBits elements: nothing here is one JS array
//                 of more than 2^20 elements (V8's FixedArray stops at 2^27, a Map at ~2^24)
//   StrTab        string interning into u32 ids; 64 Map shards by a string hash, at most 2^29
//                 ids (the payload of a tagged word); ids follow first-seen order, so they never
//                 order anything (review R11): comparisons read the strings
//   Col           a paged typed-array column: pages of 2^pageBits elements, the last one grows
//                 by doubling; a column never copies itself whole
//   RecStore      one record per u32 handle in pages of Uint32Array words: a WebRequest keeps a
//                 64-bit presence mask and only its non-default values (tagged words), another
//                 flat item a shape id and every value; anything else is kept by reference
//   CShuffle      the shuffle of PlanBuilder over these: t/b entries (seq, rank, handle), p
//                 entries columns per partition; x (extras) stays plain tuples
//
// Identity: a decoded record is a fresh object at every get(); nothing downstream compares
// records or tuples by identity (the stage A review of plan.js, correlate.js, sessionize.js).
// Nested objects and arrays are the same references as before.

import { webRequest, webValues, WEB_FIELDS, WEB_DEFAULTS } from "./parser.js";
import { cmpStr } from "./pystr.js";
import { MemoryGuardError } from "./watchdog.js";

const limitErr = (what) => new MemoryGuardError(`compact records: ${what}`, { code: "compact_limit", stage: "map" });

/** push/get over chunks of 2^chunkBits elements (tests use 4) */
export class ChunkedArray {
  constructor(chunkBits = 20) {
    this.bits = chunkBits; this.mask = (1 << chunkBits) - 1;
    this.chunks = [];
    this.length = 0;
  }
  push(v) {
    const n = this.length, c = n >>> this.bits;
    if (c === this.chunks.length) this.chunks.push([]);
    this.chunks[c][n & this.mask] = v;
    this.length = n + 1;
    return n;
  }
  get(i) { return this.chunks[i >>> this.bits][i & this.mask]; }
  /** drop the elements from n on (their chunks stay allocated) */
  truncate(n) {
    if (n >= this.length) return;
    const c = n >>> this.bits;
    if (c < this.chunks.length) this.chunks[c].length = n & this.mask;
    this.chunks.length = Math.min(this.chunks.length, c + 1);
    this.length = n;
  }
}

/** the shard of a string: a hash of its length and five code units (V8 hashes the key itself;
 * this only spreads the strings over the Maps, each of which must stay below 2^24 entries) */
function strHash(s) {
  const n = s.length;
  if (n === 0) return 0;
  let h = Math.imul(n, 0x9e3779b1) ^ s.charCodeAt(0);
  h = Math.imul(h, 0x01000193) ^ s.charCodeAt(n - 1);
  h = Math.imul(h, 0x01000193) ^ s.charCodeAt(n >> 1);
  h = Math.imul(h, 0x01000193) ^ s.charCodeAt(n >> 2);
  h = Math.imul(h, 0x01000193) ^ s.charCodeAt((3 * n) >> 2);
  return (h ^ (h >>> 16)) >>> 0;
}

export const STR_LIMIT = 2 ** 29;
const MAP_LIMIT = 2 ** 24 - 1;

/** interned strings: id(s) → u32 (0 is ""), str(id) → the string */
export class StrTab {
  constructor({ shards = 64, chunkBits = 20, limit = STR_LIMIT } = {}) {
    this.nShards = shards;
    this.maps = Array.from({ length: shards }, () => new Map());
    this.strs = new ChunkedArray(chunkBits);
    this.limit = limit;
    // a direct-mapped cache in front of the Maps (hits skip the Map lookup)
    this.cs = new Array(4096).fill(null); this.ci = new Int32Array(4096);
    this.strs.push("");
    this.maps[strHash("") % shards].set("", 0);
  }
  id(s) {
    const h = strHash(s), c = h & 4095;
    if (this.cs[c] === s) return this.ci[c];
    const m = this.maps[h % this.nShards];
    let v = m.get(s);
    if (v === undefined) {
      v = this.strs.length;
      if (v >= this.limit) throw limitErr("more than 2^29 strings");
      if (m.size >= MAP_LIMIT) throw limitErr("a string table shard is full");
      this.strs.push(s);
      m.set(s, v);
    }
    this.cs[c] = s; this.ci[c] = v;
    return v;
  }
  str(i) { return this.strs.get(i); }
  get size() { return this.strs.length; }
}

const TYPES = { u8: Uint8Array, u32: Uint32Array, f64: Float64Array };

/** a paged typed-array column: push, get, n, truncate; the last page doubles up to 2^pageBits */
export class Col {
  constructor(type, { pageBits = 20, firstBits = 8 } = {}) {
    this.T = typeof type === "string" ? TYPES[type] : type;
    this.bits = pageBits; this.mask = (1 << pageBits) - 1;
    this.first = 1 << Math.min(firstBits, pageBits);
    this.pages = [];
    this.n = 0;
  }
  push(v) {
    const n = this.n, p = n >>> this.bits, o = n & this.mask;
    let a = this.pages[p];
    if (a === undefined) { a = new this.T(this.first); this.pages.push(a); }
    else if (o === a.length) {
      // only the last page grows (at most one page is copied)
      const b = new this.T(Math.min(a.length * 2, this.mask + 1));
      b.set(a);
      this.pages[p] = a = b;
    }
    a[o] = v;
    this.n = n + 1;
  }
  get(i) { return this.pages[i >>> this.bits][i & this.mask]; }
  truncate(n) { if (n < this.n) this.n = n; }
  bytes() { let b = 0; for (const a of this.pages) b += a.byteLength; return b; }
}

// ---- tagged words: tag in the top 3 bits, payload in the low 29
const T_STRI = 0, T_STRU = 1, T_INT = 2, T_F64 = 3, T_ANY = 4, T_TRUE = 5, T_FALSE = 6, T_NULL = 7;
const PAY = 0x1fffffff;
const f64 = new Float64Array(1), u32 = new Uint32Array(f64.buffer);
const W_WEB = 0, W_SHAPE = 1, W_RAW = 0xffffffff;

const NWEB = WEB_FIELDS.length;
if (NWEB > 64 || WEB_DEFAULTS.length !== NWEB) throw new Error("compact.js: the WebRequest presence mask holds 64 fields");
const WKEYS = ["kind", ...WEB_FIELDS];
const PROBE = 512;
const MAX_SHAPE_KEYS = 64;
const plainProto = (o) => Object.getPrototypeOf(o) === Object.prototype;

/** is `o` a WebRequest with exactly the webRequest() keys, in order */
function isWeb(o) {
  if (o.kind !== "web" || !plainProto(o)) return false;
  let i = 0;
  for (const k in o) if (k !== WKEYS[i++]) return false;
  return i === WKEYS.length;
}

export class RecStore {
  /** strs: the StrTab (shared with other stores); pageBits: words a page (tests: small) */
  constructor(strs = new StrTab(), { pageBits = 20, chunkBits = 20 } = {}) {
    this.strs = strs;
    if (!(pageBits >= 8 && pageBits <= 24)) throw new Error("RecStore: pageBits 8..24");
    this.pageBits = pageBits; this.pageWords = 1 << pageBits; this.maxPages = 2 ** (32 - pageBits);
    this.pages = [];
    this.page = null; this.pn = -1; this.off = this.pageWords;
    this.uniq = new ChunkedArray(chunkBits);    // strings that hardly repeat (ids, tracking references)
    this.objs = new ChunkedArray(chunkBits);    // arrays, objects, bigints, records kept whole
    // per field key (web 0..63, shapes 64 + shape * 64 + i): interned until most values are new
    this.seen = []; this.miss = []; this.copy = [];
    this.lastS = []; this.lastW = [];         // each field's last string and its word (runs of one value)
    this.shapeKeys = []; this.shapeIx = new Map();
    this.lastShape = -1;
    this.buf = new Uint32Array(256);
    this.n = 0; this.raw = 0;
  }

  _str(fk, s) {
    if (this.copy[fk] === 1) return ((T_STRU << 29) | this._uniq(s)) >>> 0;
    const n = (this.seen[fk] || 0) + 1; this.seen[fk] = n;
    if (this.lastS[fk] === s) return this.lastW[fk];
    const before = this.strs.size;
    const id = this.strs.id(s);
    if (this.strs.size > before) {
      const k = (this.miss[fk] || 0) + 1; this.miss[fk] = k;
      if (n >= PROBE && k * 2 > n) this.copy[fk] = 1;
    }
    if (id > PAY) throw limitErr("more than 2^29 strings");
    const w = ((T_STRI << 29) | id) >>> 0;
    this.lastS[fk] = s; this.lastW[fk] = w;
    return w;
  }
  _uniq(s) {
    const i = this.uniq.push(s);
    if (i > PAY) throw limitErr("more than 2^29 unique strings");
    return i;
  }
  _obj(v) {
    const i = this.objs.push(v);
    if (i >= 2 ** 32) throw limitErr("more than 2^32 objects");
    return i;
  }

  /** one value into buf at w: → the next w, or -1 (no tagged form: keep the item whole) */
  _val(fk, v, w) {
    const b = this.buf;
    switch (typeof v) {
      case "string": b[w] = this._str(fk, v); return w + 1;
      case "number":
        if (v >= 0 && v <= PAY && Number.isInteger(v) && !Object.is(v, -0)) { b[w] = ((T_INT << 29) | v) >>> 0; return w + 1; }
        f64[0] = v; b[w] = (T_F64 << 29) >>> 0; b[w + 1] = u32[0]; b[w + 2] = u32[1]; return w + 3;
      case "boolean": b[w] = ((v ? T_TRUE : T_FALSE) << 29) >>> 0; return w + 1;
      case "undefined": return -1;
      default:
        if (v === null) { b[w] = (T_NULL << 29) >>> 0; return w + 1; }
        if (Array.isArray(v) && v.length === 0 && Object.getPrototypeOf(v) === Array.prototype && Object.keys(v).length === 0) {
          b[w] = ((T_ANY << 29) | 1) >>> 0; return w + 1;
        }
        b[w] = (T_ANY << 29) >>> 0; b[w + 1] = this._obj(v); return w + 2;
    }
  }

  _alloc(n) {
    let p = this.page;
    if (this.off + n > this.pageWords) {
      if (this.pn + 1 >= this.maxPages) throw limitErr("more than 2^32 record words");
      this.pn++;
      // a new page starts small and doubles in place (at most one page is ever copied)
      this.page = p = new Uint32Array(Math.min(this.pageWords, 1 << 12)); this.pages.push(p); this.off = 0;
    }
    if (this.off + n > p.length) {
      let len = p.length * 2;
      while (this.off + n > len) len *= 2;
      const q = new Uint32Array(Math.min(len, this.pageWords));
      q.set(p);
      this.pages[this.pn] = this.page = p = q;
    }
    const h = (this.pn * this.pageWords) + this.off;
    p.set(this.buf.subarray(0, n), this.off);
    this.off += n;
    return h >>> 0;
  }

  _shape(o) {
    // the last shape first (items of one kind come in runs)
    const last = this.lastShape;
    if (last >= 0) {
      const ks = this.shapeKeys[last];
      let i = 0, same = true;
      for (const k in o) { if (k !== ks[i++]) { same = false; break; } }
      if (same && i === ks.length) return last;
    }
    const ks = Object.keys(o);
    const key = JSON.stringify(ks);
    let sid = this.shapeIx.get(key);
    if (sid === undefined) { sid = this.shapeKeys.length; this.shapeKeys.push(ks); this.shapeIx.set(key, sid); }
    this.lastShape = sid;
    return sid;
  }

  /** a u32 handle for an item; the item itself is not referenced afterwards (unless kept whole) */
  put(o) {
    this.n++;
    const b = this.buf;
    if (o === null || typeof o !== "object") return this._raw(o);
    if (isWeb(o)) {
      let lo = 0, hi = 0, w = 3;
      const vals = webValues(o);
      for (let k = 0; k < NWEB; k++) {
        const v = vals[k];
        if (Object.is(v, WEB_DEFAULTS[k])) continue;
        w = this._val(k, v, w);
        if (w < 0) return this._raw(o);
        if (k < 32) lo |= 1 << k; else hi |= 1 << (k - 32);
      }
      b[0] = W_WEB; b[1] = lo >>> 0; b[2] = hi >>> 0;
      return this._alloc(w);
    }
    if (!plainProto(o) || Array.isArray(o)) return this._raw(o);
    const sid = this._shape(o);
    const ks = this.shapeKeys[sid];
    if (ks.length > MAX_SHAPE_KEYS || sid >= 0x7fffffff) return this._raw(o);
    let w = 2;
    for (let i = 0; i < ks.length; i++) {
      w = this._val(64 + sid * 64 + i, o[ks[i]], w);
      if (w < 0) return this._raw(o);
    }
    b[0] = W_SHAPE; b[1] = sid;
    return this._alloc(w);
  }

  _raw(o) {
    this.raw++;
    this.buf[0] = W_RAW; this.buf[1] = this._obj(o);
    return this._alloc(2);
  }

  _get(p, i, out) {       // one tagged value at p[i] into out.v; → the next index
    const x = p[i], tag = x >>> 29;
    switch (tag) {
      case T_STRI: out.v = this.strs.str(x & PAY); return i + 1;
      case T_STRU: out.v = this.uniq.get(x & PAY); return i + 1;
      case T_INT: out.v = x & PAY; return i + 1;
      case T_F64: u32[0] = p[i + 1]; u32[1] = p[i + 2]; out.v = f64[0]; return i + 3;
      case T_ANY: if (x & 1) { out.v = []; return i + 1; } out.v = this.objs.get(p[i + 1]); return i + 2;
      case T_TRUE: out.v = true; return i + 1;
      case T_FALSE: out.v = false; return i + 1;
      default: out.v = null; return i + 1;
    }
  }

  /** the item of a handle: a fresh object with the same keys, in the same order, and values */
  get(h) {
    const p = this.pages[Math.floor(h / this.pageWords)];
    let i = h % this.pageWords;
    const w0 = p[i];
    if (w0 === W_RAW) return this.objs.get(p[i + 1]);
    const cell = { v: undefined };
    if (w0 === W_WEB) {
      const lo = p[i + 1], hi = p[i + 2];
      i += 3;
      const v = WEB_DEFAULTS.slice();
      for (let k = 0; k < NWEB; k++) {
        if (!(k < 32 ? lo & (1 << k) : hi & (1 << (k - 32)))) continue;
        i = this._get(p, i, cell);
        v[k] = cell.v;
      }
      return webRequest(...v);
    }
    const ks = this.shapeKeys[p[i + 1]];
    i += 2;
    const o = {};
    for (let k = 0; k < ks.length; k++) {
      i = this._get(p, i, cell);
      if (ks[k] === "__proto__") Object.defineProperty(o, ks[k], { value: cell.v, enumerable: true, writable: true, configurable: true });
      else o[ks[k]] = cell.v;
    }
    return o;
  }

  /** the typed-array bytes (pages) */
  bytes() { let b = 0; for (const p of this.pages) b += p.byteLength; return b; }
}

// ---- the shuffle

class TBList {
  constructor(o, chunkBits) {
    this.seq = new Col("f64", o); this.rank = new Col("u8", o); this.h = new Col("u32", o); this.ts = new Col("f64", o);
    this.key = new ChunkedArray(chunkBits);   // the join key (the string the tuple had)
    this.id = new ChunkedArray(chunkBits);    // the item's id
  }
  get n() { return this.seq.n; }
  truncate(n) {
    this.seq.truncate(n); this.rank.truncate(n); this.h.truncate(n); this.ts.truncate(n);
    this.key.truncate(n); this.id.truncate(n);
  }
}

const SIDE = 2;         // PList.prim: the entry is kept whole in `side`
class PList {
  constructor(o, chunkBits) {
    this.g = new Col("u32", o); this.e = new Col("u32", o); this.ts = new Col("f64", o);
    this.id = new ChunkedArray(chunkBits); this.rank = new Col("u8", o); this.seq = new Col("f64", o);
    this.kind = new Col("u32", o); this.disp = new Col("u32", o); this.tgt = new Col("u32", o);
    this.peers = new Col("u32", o); this.prim = new Col("u8", o); this.h = new Col("u32", o);
    this.side = new Map();   // entry index → the tuple as added (patches, odd tuples)
  }
  get n() { return this.g.n; }
  truncate(n) {
    for (const c of [this.g, this.e, this.ts, this.rank, this.seq, this.kind, this.disp, this.tgt, this.peers, this.prim, this.h]) c.truncate(n);
    this.id.truncate(n);
    for (const i of [...this.side.keys()]) if (i >= n) this.side.delete(i);
  }
}

const isStr = (x) => typeof x === "string";
const isNum = (x) => typeof x === "number";
const num = (a, b) => (a < b ? -1 : a > b ? 1 : 0);

/**
 * The compact shuffle: add(stage, dest, tuple) and take(stage, dest, cmp) as Shuffle.
 *   t, b  [key, ts, id, seq, rank, item] (ts and id are the item's): kept as (key, ts, id, seq,
 *         rank, item handle); at take an index sort in `cmpJoin` order (ties by entry index), the
 *         tuples rebuilt and yielded one at a time
 *   p     [group, entity, ts, id, 1, seq, [record, kind, display, target, peers, primary]]:
 *         columns; at take an index sort in `cmpP` order (cmpStr on the strings, review R11;
 *         ties by entry index, the stable sort of before), yielded one tuple at a time.
 *         Other p tuples (patches) are kept whole and ordered by `cmpP` itself.
 *   x     plain tuples
 * opts: {cmpP (the p order), cmpJoin (the t/b order), pageBits, chunkBits, shards (tests: small), recPageBits}
 */
export class CShuffle {
  constructor({ cmpP = null, cmpJoin = null, pageBits = 20, chunkBits = 20, shards = 64, recPageBits = 20, strLimit = STR_LIMIT } = {}) {
    this.cmpP = cmpP; this.cmpJoin = cmpJoin;
    this.colOpts = { pageBits, firstBits: Math.min(8, pageBits) };
    this.chunkBits = chunkBits;
    this.dest = { t: new Map(), b: new Map(), p: new Map(), x: new Map() };
    this.strs = new StrTab({ shards, chunkBits, limit: strLimit });
    this.rs = new RecStore(this.strs, { pageBits: recPageBits, chunkBits });
    // the t/b records live in their own store, dropped once JOIN has taken them all
    this.recOpts = { pageBits: recPageBits, chunkBits };
    this.rsj = new RecStore(this.strs, this.recOpts);
    this.peerIx = new Map(); this.peerArr = new ChunkedArray(chunkBits);
    this.lastPeers = null; this.lastPeerIx = 0;
    this.lastO = null; this.lastH = 0;
  }
  _h(o) {
    if (o === this.lastO) return this.lastH;
    this.lastO = o; this.lastH = this.rs.put(o);
    return this.lastH;
  }
  _peers(a) {
    if (a === this.lastPeers) return this.lastPeerIx;
    // the key: "" (empty), "1:" + the one string, else the JSON text (starts with "[")
    const k = a.length === 0 ? "" : a.length === 1 && typeof a[0] === "string" ? "1:" + a[0] : JSON.stringify(a);
    let i = this.peerIx.get(k);
    if (i === undefined) { i = this.peerArr.push(a); this.peerIx.set(k, i); }
    this.lastPeers = a; this.lastPeerIx = i;
    return i;
  }
  add(stage, dest, rec) {
    const m = this.dest[stage];
    let l = m.get(dest);
    if (stage === "x") {
      if (l === undefined) m.set(dest, l = []);
      l.push(rec);
      return;
    }
    if (stage === "t" || stage === "b") {
      if (l === undefined) m.set(dest, l = new TBList(this.colOpts, this.chunkBits));
      const it = rec[5];
      if (!isNum(rec[3]) || rec.length !== 6 || (rec[4] !== 0 && rec[4] !== 1) || it === null || typeof it !== "object" ||
          !Object.is(rec[1], it.ts) || rec[2] !== it.id || !isStr(rec[0])) throw new Error("CShuffle: an unexpected t/b tuple");
      l.seq.push(rec[3]); l.rank.push(rec[4]); l.h.push(this.rsj.put(it)); l.key.push(rec[0]); l.ts.push(rec[1]); l.id.push(rec[2]);
      return;
    }
    if (l === undefined) m.set(dest, l = new PList(this.colOpts, this.chunkBits));
    const S = this.strs;
    const i = l.g.n;
    const v = rec[6];
    if (rec.length === 7 && rec[4] === 1 && isStr(rec[0]) && isStr(rec[1]) && isNum(rec[2]) && isStr(rec[3]) && isNum(rec[5]) &&
        Array.isArray(v) && v.length === 6 && v[0] !== null && typeof v[0] === "object" && isStr(v[1]) && isStr(v[2]) && isStr(v[3]) &&
        Array.isArray(v[4]) && typeof v[5] === "boolean") {
      l.g.push(S.id(rec[0])); l.e.push(S.id(rec[1])); l.ts.push(rec[2]); l.id.push(rec[3]); l.rank.push(1);
      l.seq.push(rec[5]);
      l.kind.push(S.id(v[1])); l.disp.push(S.id(v[2])); l.tgt.push(S.id(v[3])); l.peers.push(this._peers(v[4]));
      l.prim.push(v[5] ? 1 : 0);
      l.h.push(this._h(v[0]));
      return;
    }
    l.g.push(0); l.e.push(0); l.ts.push(0); l.id.push(""); l.rank.push(0); l.seq.push(0);
    l.kind.push(0); l.disp.push(0); l.tgt.push(0); l.peers.push(0); l.prim.push(SIDE); l.h.push(0);
    l.side.set(i, rec);
  }

  take(stage, dest, cmp) {
    const m = this.dest[stage];
    const l = m.get(dest);
    m.delete(dest);
    if (!l) return null;
    if (stage === "x") return l.sort(cmp);
    if (stage === "t" || stage === "b") {
      if (cmp !== this.cmpJoin || cmp === null) {
        const n = l.n, out = new Array(n);
        for (let i = 0; i < n; i++) out[i] = this._tbTuple(l, i);
        return out.sort(cmp);
      }
      return this._takeTB(l);
    }
    if (cmp !== this.cmpP || cmp === null) {
      // another order than the one the columns implement: whole tuples
      const n = l.n, out = new Array(n);
      for (let i = 0; i < n; i++) out[i] = this._tuple(l, i);
      return out.sort(cmp);
    }
    return this._takeP(l, cmp);
  }

  _tbTuple(l, i) {
    const it = this.rsj.get(l.h.get(i));
    return [l.key.get(i), it.ts, it.id, l.seq.get(i), l.rank.get(i), it];
  }

  /** a t/b list in cmpJoin order (key, ts, id, seq, rank; ties by entry index), decoded one tuple
   * at a time: a join shard is never held decoded whole, only the group being joined */
  *_takeTB(l) {
    const n = l.n, K = l.key, TS = l.ts, ID = l.id, SQ = l.seq, RK = l.rank;
    const idx = new Uint32Array(n);
    for (let i = 0; i < n; i++) idx[i] = i;
    idx.sort((a, b) => cmpStr(K.get(a), K.get(b)) || num(TS.get(a), TS.get(b)) || cmpStr(ID.get(a), ID.get(b)) ||
      num(SQ.get(a), SQ.get(b)) || num(RK.get(a), RK.get(b)) || a - b);
    for (let j = 0; j < n; j++) yield this._tbTuple(l, idx[j]);
  }

  _tuple(l, i) {
    const s = l.side.get(i);
    if (s !== undefined) return s;
    const S = this.strs;
    return [S.str(l.g.get(i)), S.str(l.e.get(i)), l.ts.get(i), l.id.get(i), l.rank.get(i), l.seq.get(i),
      [this.rs.get(l.h.get(i)), S.str(l.kind.get(i)), S.str(l.disp.get(i)), S.str(l.tgt.get(i)),
        this.peerArr.get(l.peers.get(i)), l.prim.get(i) === 1]];
  }

  *_takeP(l, cmp) {
    const S = this.strs, n = l.n;
    const G = l.g, E = l.e, TS = l.ts, ID = l.id, RK = l.rank, SQ = l.seq, K = l.kind, PR = l.prim;
    // the sort keys of an entry as cmpP reads them (the record is not decoded)
    const key = (i) => (PR.get(i) === SIDE ? l.side.get(i)
      : [S.str(G.get(i)), S.str(E.get(i)), TS.get(i), ID.get(i), RK.get(i), SQ.get(i), [null, S.str(K.get(i))]]);
    const idx = new Uint32Array(n);
    for (let i = 0; i < n; i++) idx[i] = i;
    idx.sort((a, b) => {
      if (PR.get(a) === SIDE || PR.get(b) === SIDE) return cmp(key(a), key(b)) || a - b;
      let x = G.get(a), y = G.get(b);
      let c = x === y ? 0 : cmpStr(S.str(x), S.str(y));
      if (c) return c;
      x = E.get(a); y = E.get(b);
      c = x === y ? 0 : cmpStr(S.str(x), S.str(y));
      if (c) return c;
      c = num(TS.get(a), TS.get(b)) || cmpStr(ID.get(a), ID.get(b)) || num(RK.get(a), RK.get(b)) || num(SQ.get(a), SQ.get(b));
      if (c) return c;
      x = K.get(a); y = K.get(b);
      c = x === y ? 0 : cmpStr(S.str(x), S.str(y));
      return c || a - b;
    });
    for (let j = 0; j < n; j++) yield this._tuple(l, idx[j]);
  }

  /** after JOIN: every t and b list was taken; drop their records (pages, strings kept, objects) */
  releaseJoin() {
    if (this.dest.t.size || this.dest.b.size) return false;
    this.rsj = new RecStore(this.strs, this.recOpts);
    return true;
  }

  /** the length of every list, so the records of a streamed slice can be taken back (undo) */
  mark() {
    const out = {};
    for (const [st, m] of Object.entries(this.dest)) {
      const o = new Map();
      for (const [d, l] of m) o.set(d, st === "x" ? l.length : l.n);
      out[st] = o;
    }
    this.lastO = null;
    return out;
  }
  /** back to a mark: lists cut to their lengths (new ones dropped); strings and records added
   * since stay in the tables, unused (bounded by one slice, freed with the shuffle) */
  undo(mk) {
    this.lastO = null;
    for (const [st, m] of Object.entries(this.dest)) {
      for (const [d, l] of [...m]) {
        const n = mk[st].get(d);
        if (n === undefined) { m.delete(d); continue; }
        if (st === "x") l.length = n; else l.truncate(n);
      }
    }
  }

  /** typed-array bytes held (record pages and columns), for the measurements */
  bytes() {
    let b = this.rs.bytes() + this.rsj.bytes();
    for (const st of ["t", "b", "p"]) {
      for (const l of this.dest[st].values()) for (const c of Object.values(l)) if (c instanceof Col) b += c.bytes();
    }
    return b;
  }
}

export { WKEYS };
