// The canonical state digest (0.1.8 stage C, design 10.3): sha256 over a canonical byte stream
// of an engine State, one digest per part. It reads content only: no constructor name, no
// typed-array capacity, no caches, no counters that identify an object (SparseStore.uid,
// .version). webprint/statedigest.py writes the same stream from the Python State, so the JS
// state in Node, in Chromium (every rung, the src/ modules and the shipped bundle) and the
// Python state are compared byte for byte, beyond the reports.
//
// Test and diagnostics only: nothing here is part of a result, a report or an export. The
// engine's stateDigest method returns the hex digests (and, on request, one digest per store
// row / profile, labelled by position, never by entity) so a spec can find the first
// difference without any address leaving the worker.
//
// The stream (both languages):
//   N null   T / F bools   n f64 LE (every number; -0 as 0, NaN as the quiet NaN 0x7ff8...)
//   s u32 byte length + UTF-8 (lone surrogates as surrogatepass)
//   l u32 count + items          d u32 count + (key, value) sorted by the key's bytes
//   S u32 count + items sorted by their encoded bytes (a set: order is not content)
//   i integer vector: u32 count, a width byte (1, 2 or 8, the smallest that holds every
//     element, so the dtype a side happens to use is not content) and the elements LE
//   f float32 vector: u32 count + f32 LE (NaN canonical 0x7fc00000)
//   g float64 vector: u32 count + f64 LE (NaN canonical)
import { Sha256, utf8 } from "./hash.js";
import { campaignToDict } from "./campaigns.js";
import { ARR_SETS } from "./baseline.js";

export const PARTS = ["meta", "profiles", "popularity", "store", "stop_tokens", "patterns"];

class Out {
  constructor() { this.chunks = []; this.n = 0; this.buf = new Uint8Array(1 << 16); this.dv = new DataView(this.buf.buffer); this.o = 0; }
  _room(k) {
    if (this.o + k <= this.buf.length) return;
    this._flush();
    if (k > this.buf.length) { this.buf = new Uint8Array(k); this.dv = new DataView(this.buf.buffer); }
  }
  _flush() { if (this.o) { this.chunks.push(this.buf.slice(0, this.o)); this.n += this.o; this.o = 0; } }
  byte(b) { this._room(1); this.buf[this.o++] = b; }
  u32(x) { this._room(4); this.dv.setUint32(this.o, x >>> 0, true); this.o += 4; }
  f64(x) {
    this._room(8);
    if (Number.isNaN(x)) { this.dv.setUint32(this.o, 0, true); this.dv.setUint32(this.o + 4, 0x7ff80000, true); }
    else this.dv.setFloat64(this.o, x === 0 ? 0 : x, true);
    this.o += 8;
  }
  f32(x) {
    this._room(4);
    if (Number.isNaN(x)) this.dv.setUint32(this.o, 0x7fc00000, true); else this.dv.setFloat32(this.o, x, true);
    this.o += 4;
  }
  int(x, w) {
    this._room(8);
    if (w === 1) this.buf[this.o] = x;
    else if (w === 2) this.dv.setUint16(this.o, x, true);
    else this.dv.setBigInt64(this.o, BigInt(x), true);
    this.o += w;
  }
  bytes(b) { this._room(b.length); this.buf.set(b, this.o); this.o += b.length; }
  done() {
    this._flush();
    if (this.chunks.length === 1) return this.chunks[0];
    const all = new Uint8Array(this.n);
    let p = 0;
    for (const c of this.chunks) { all.set(c, p); p += c.length; }
    return all;
  }
}

const C = (s) => s.charCodeAt(0);
const cmpBytes = (a, b) => {
  const n = Math.min(a.length, b.length);
  for (let i = 0; i < n; i++) if (a[i] !== b[i]) return a[i] - b[i];
  return a.length - b.length;
};

/** A vector marker: enc() writes the typed form (integers, float32 or float64) */
export class Vec {
  constructor(kind, values) { this.kind = kind; this.values = values; }
}
export const ints = (v) => new Vec("i", v);
export const f32s = (v) => new Vec("f", v);
export const f64s = (v) => new Vec("g", v);

function encVec(o, v) {
  const a = v.values;
  const n = a.length;
  if (v.kind === "f") { o.byte(C("f")); o.u32(n); for (let i = 0; i < n; i++) o.f32(a[i]); return; }
  if (v.kind === "g") { o.byte(C("g")); o.u32(n); for (let i = 0; i < n; i++) o.f64(a[i]); return; }
  let lo = 0, hi = 0;
  for (let i = 0; i < n; i++) { const x = Number(a[i]); if (x < lo) lo = x; if (x > hi) hi = x; }
  const w = lo >= 0 && hi <= 0xff ? 1 : lo >= 0 && hi <= 0xffff ? 2 : 8;
  o.byte(C("i")); o.u32(n); o.byte(w);
  for (let i = 0; i < n; i++) o.int(Number(a[i]), w);
}

function encStr(o, s) { const b = utf8(String(s)); o.byte(C("s")); o.u32(b.length); o.bytes(b); }

/** Write one value in the canonical form */
export function enc(o, v) {
  if (v === null || v === undefined) { o.byte(C("N")); return; }
  switch (typeof v) {
    case "boolean": o.byte(C(v ? "T" : "F")); return;
    case "number": o.byte(C("n")); o.f64(v); return;
    case "bigint": o.byte(C("n")); o.f64(Number(v)); return;
    case "string": encStr(o, v); return;
    default: break;
  }
  if (v instanceof Vec) { encVec(o, v); return; }
  if (ArrayBuffer.isView(v)) {
    const k = v instanceof Float32Array ? "f" : v instanceof Float64Array ? "g" : "i";
    encVec(o, new Vec(k, v)); return;
  }
  if (Array.isArray(v)) { o.byte(C("l")); o.u32(v.length); for (const x of v) enc(o, x); return; }
  if (v instanceof Set) {
    const items = [...v].map((x) => { const t = new Out(); enc(t, x); return t.done(); }).sort(cmpBytes);
    o.byte(C("S")); o.u32(items.length); for (const b of items) o.bytes(b);
    return;
  }
  const entries = v instanceof Map ? [...v] : Object.entries(v);
  const keyed = entries.map(([k, x]) => { const t = new Out(); encStr(t, k); return [t.done(), x]; }).sort((a, b) => cmpBytes(a[0], b[0]));
  o.byte(C("d")); o.u32(keyed.length);
  for (const [kb, x] of keyed) { o.bytes(kb); enc(o, x); }
}

/** The canonical bytes of one value */
export function encode(v) { const o = new Out(); enc(o, v); return o.done(); }

// ---------------------------------------------------------------------------- the parts

function profileRecords(ps) {
  const out = [];
  const ents = [...ps.profiles.keys()].sort((a, b) => cmpBytes(utf8(a), utf8(b)));
  for (const e of ents) {
    const p = ps.profiles.get(e);
    out.push([e, p.sessions, p.first_seen, p.last_seen, p.max_requests, p.max_bytes_out, p.hours,
      p.status_classes, p.full, p.group, ARR_SETS.map((n) => p.set(n))]);
  }
  return out;
}

function profilesHead(ps) {
  return [ps.window_start, ps.site_via, ps.profiles.size];
}

function popularityPart(ps) {
  const tabs = [ps.route_entities, ps.ua_entities, ps.ja4_entities].map((t) => [t.name, t.cap, t.max_keys, t.overflow,
    new Map([...t.table].map(([k, lst]) => [k, new Set(lst)]))]);
  const rows = ps.cms && ps.cms.rows ? ps.cms.rows.map((r) => ints(r)) : null;
  return [tabs, rows];
}

function storeRecord(s, i) {
  const m = s.meta(i);
  const r = s.row(i);
  return [m.session_id, m.entity, m.display, m.kind, m.start, new Set(m.signals), m.max_severity, m.alive,
    ints(r.cols), f32s(r.vals)];
}

function storeHead(s) { return [s.dim, s.nRows, s.size]; }

const nonzeroRow = (cols, vals) => {
  const c = [], v = [];
  for (let i = 0; i < vals.length; i++) if (vals[i] !== 0) { c.push(cols[i]); v.push(vals[i]); }
  return [ints(c), f32s(v)];
};

/** The pattern state in the canonical shape (webprint/statedigest.py _patterns) */
export function patternsCanon(pt) {
  if (!pt) return null;
  const protos = pt.prototypes === null || pt.prototypes === undefined ? null
    : pt.prototypes.map((r) => nonzeroRow(r.cols, r.vals));
  const days = pt.days || [];
  const hll = (x) => (x ? x.map((d) => d.map((r) => ints(r))) : null);
  const cms = pt.motif_cms ? [pt.motif_cms.width, pt.motif_cms.depth, ints(pt.motif_cms.table)] : null;
  const camps = new Map([...pt.campaigns].map(([k, c]) => [k, campaignToDict(c)]));
  const chll = new Map([...pt.campaign_hll].map(([k, r]) => [k, ints(r)]));
  return {
    library_version: pt.library_version,
    proto_ids: pt.proto_ids, proto_learned: pt.proto_learned.map(Boolean), prototypes: protos,
    archetypes: pt.archetypes.map((a) => ({ ...a })),
    centres: pt.centres ? f32s(pt.centres) : null,
    days, arch_hll: hll(pt.arch_hll), arch_keys_hll: hll(pt.arch_keys_hll),
    motif_cms: cms, motif_common: new Set(pt.motif_common),
    campaigns: camps, campaign_keys: pt.campaign_keys, campaign_hll: chll,
    extras_profile: pt.extras_profile || {},
  };
}

function metaPart(st) { return [st.version, st.reported_until, st.sampling || null]; }

/** Streams a list-shaped part through fn(record bytes, index) and returns its digest */
function digestList(head, n, recOf, perRecord = null) {
  const h = new Sha256();
  h.update(encode(head));
  const cnt = new Out(); cnt.byte(C("l")); cnt.u32(n); h.update(cnt.done());
  for (let i = 0; i < n; i++) {
    const b = encode(recOf(i));
    h.update(b);
    if (perRecord) perRecord.push(new Sha256().update(b).hex());
  }
  return h.hex();
}

/** {part: hex} for every part, and `state`: the digest over the parts in PARTS order.
 * records: true adds {store: [hex per row], profiles: [hex per sorted profile]} */
export function stateDigests(st, { records = false } = {}) {
  const rec = records ? { store: [], profiles: [] } : null;
  const one = (v) => new Sha256().update(encode(v)).hex();
  const profs = profileRecords(st.profiles);
  const d = {
    meta: one(metaPart(st)),
    profiles: digestList(profilesHead(st.profiles), profs.length, (i) => profs[i], rec && rec.profiles),
    popularity: one(popularityPart(st.profiles)),
    store: digestList(storeHead(st.store), st.store.nRows, (i) => storeRecord(st.store, i), rec && rec.store),
    stop_tokens: one(new Set(st.stop_tokens)),
    patterns: one(patternsCanon(st.patterns)),
  };
  d.state = new Sha256().update(utf8(PARTS.map((p) => d[p]).join("\n"))).hex();
  if (rec) d.records = rec;
  return d;
}

/** The index of the first differing record of two records lists (or -1) */
export function firstDiff(a, b) {
  const n = Math.min(a.length, b.length);
  for (let i = 0; i < n; i++) if (a[i] !== b[i]) return i;
  return a.length === b.length ? -1 : n;
}

// ---------------------------------------------------------------------------- diagnostics

/** The research walk digest (0.1.8 research perday/digest.mjs): the live object graph as held,
 * with `constructor.name` in the stream unless names: false. Kept only to show why it differs
 * between builds and processes (class renames by the bundler, SparseStore.uid/.version
 * counters); it is never a parity digest. */
export function walkDigest(root, { names = true, skip = ["cfg"] } = {}) {
  const h = new Sha256();
  const sk = new Set(skip);
  const seen = new Map();
  const f = new Float64Array(1), fb = new Uint8Array(f.buffer);
  const te = new TextEncoder();
  const tag = (s) => h.update(te.encode(s));
  const walk = (v) => {
    switch (typeof v) {
      case "undefined": tag("u"); return;
      case "boolean": tag(v ? "T" : "F"); return;
      case "number": f[0] = v; tag("n"); h.update(fb); return;
      case "string": tag("s" + v.length + ":"); h.update(utf8(v)); return;
      case "bigint": tag("b" + v.toString()); return;
      case "function": case "symbol": return;
      default: break;
    }
    if (v === null) { tag("0"); return; }
    const id = seen.get(v);
    if (id !== undefined) { tag("r" + id); return; }
    seen.set(v, seen.size);
    const nm = names ? (v.constructor && v.constructor.name) : "-";
    if (ArrayBuffer.isView(v)) { tag("v" + nm + v.length + ":"); h.update(new Uint8Array(v.buffer, v.byteOffset, v.byteLength)); return; }
    if (Array.isArray(v)) { tag("a" + v.length); for (const x of v) walk(x); return; }
    if (v instanceof Map) { tag("m" + v.size); for (const [k, x] of v) { walk(k); walk(x); } return; }
    if (v instanceof Set) { tag("S" + v.size); for (const x of v) walk(x); return; }
    const keys = Object.keys(v).filter((k) => !k.startsWith("_") && !sk.has(k));
    tag("o" + nm + keys.length);
    for (const k of keys) { tag(k); walk(v[k]); }
  };
  walk(root);
  return h.hex();
}

/** The walk digests of the research parts; `skip` adds keys to leave out (e.g. ["cfg", "uid",
 * "version"] removes the store's identity counters) */
export function walkDigests(st, opts = {}) {
  return { store: walkDigest(st.store, opts), profiles: walkDigest(st.profiles, opts),
    stop_tokens: walkDigest(st.stop_tokens, opts), patterns: walkDigest(st.patterns, opts) };
}
