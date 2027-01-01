// Run spill (O8, splunk/PERFORMANCE.md "Memory guard"): a released run's report is written to the
// browser's own storage (OPFS, else IndexedDB) as gzipped frames and read back when the run is
// opened again, so a released run stays viewable without holding its report in the tab's heap.
// Nothing leaves the browser; the file is this tab's (runs/<tab>/<runId>.wprun.gz) and is
// removed with the run.
//
// The frames keep everything JSON.stringify would lose, so the reloaded report is the same value:
// Maps (with their key types and order), Sets, typed arrays, NaN, ±Infinity, -0, undefined,
// BigInt, PyFloat, and shared or circular references (an object reached twice is one object
// again). The canonical report, the JSON/JSONL exports and every view of a reloaded run are those
// of the run before it was released.
//
// File: gzip of UTF-8 lines. Line 0: {"wprun": 1, "meta": {...}} (plain JSON). Then the frames:
//   ["R"]             the report object (reference id 0)
//   ["K", key, v]     report[key] = decode(v)
//   ["A", key, n]     report[key] = a new array (the next reference id) of n items, filled by
//   ["I", key, [v…]]  the next items of report[key]
// A value is plain JSON except objects with a single key starting with U+0000:
//   {"\0r": id} a reference   {"\0n": "NaN"|"Infinity"|"-Infinity"|"-0"}   {"\0u": 0} undefined
//   {"\0b": "123"} BigInt     {"\0f": v} PyFloat   {"\0m": [[k, v]…]} Map   {"\0s": [v…]} Set
//   {"\0t": "Float64Array", "v": [n…]} a typed array   {"\0o": [[k, v]…]} an object whose keys
//   need quoting (one starting with U+0000, or "__proto__")   {"\0a": [v…]} an array (with holes)
// Reference ids count containers (arrays, objects, Maps, Sets, typed arrays) in the order they
// are first met, the same walk on both sides.

import { PyFloat } from "./pyjson.js";

export const SPILL_VERSION = 3;   // 3: 0.1.7 (the packed S word, traffic and artex blocks); 2: lives carry the packed reaction
                                 // words (rxl, rxh; DESIGN.md 30)
const BLOCK = 256;               // array items per frame
const FLUSH_CHARS = 1 << 20;     // characters held before they are encoded and compressed
const T = "\u0000";
const TYPED = { Int8Array, Uint8Array, Uint8ClampedArray, Int16Array, Uint16Array, Int32Array, Uint32Array, Float32Array, Float64Array,
  ...(typeof BigInt64Array !== "undefined" ? { BigInt64Array, BigUint64Array } : {}) };

export class SpillError extends Error {
  constructor(message) { super(message); this.name = "SpillError"; }
}

const tagNum = (v) => (Number.isNaN(v) ? { [T + "n"]: "NaN" } : v === Infinity ? { [T + "n"]: "Infinity" } : v === -Infinity ? { [T + "n"]: "-Infinity" }
  : Object.is(v, -0) ? { [T + "n"]: "-0" } : v);

/** The encoder's walk: values to plain JSON values, containers numbered as first met. */
class Encoder {
  constructor() { this.ids = new Map(); this.n = 0; }
  id(v) { this.ids.set(v, this.n++); }
  enc(v) {
    if (v === null) return null;
    const t = typeof v;
    if (t === "string" || t === "boolean") return v;
    if (t === "number") return tagNum(v);
    if (t === "undefined") return { [T + "u"]: 0 };
    if (t === "bigint") return { [T + "b"]: v.toString() };
    if (t !== "object") throw new SpillError(`a report holds a ${t}`);
    if (v instanceof PyFloat) return { [T + "f"]: tagNum(v.v) };
    const seen = this.ids.get(v);
    if (seen !== undefined) return { [T + "r"]: seen };
    if (Array.isArray(v)) {
      this.id(v);
      let holes = false;
      const out = new Array(v.length);
      for (let i = 0; i < v.length; i++) { if (!(i in v)) holes = true; out[i] = i in v ? this.enc(v[i]) : { [T + "u"]: 0 }; }
      return holes ? { [T + "a"]: out, h: holeList(v) } : out;
    }
    if (ArrayBuffer.isView(v) && !(v instanceof DataView)) {
      const name = v.constructor?.name;
      if (!TYPED[name] || TYPED[name] !== v.constructor) throw new SpillError(`a report holds a ${name}`);
      this.id(v);
      const big = name.startsWith("Big");
      return { [T + "t"]: name, v: Array.from(v, (x) => (big ? x.toString() : tagNum(x))) };
    }
    if (v instanceof Map) {
      this.id(v);
      const out = [];
      for (const [k, x] of v) out.push([this.enc(k), this.enc(x)]);
      return { [T + "m"]: out };
    }
    if (v instanceof Set) {
      this.id(v);
      const out = [];
      for (const x of v) out.push(this.enc(x));
      return { [T + "s"]: out };
    }
    const proto = Object.getPrototypeOf(v);
    if (proto !== Object.prototype && proto !== null) throw new SpillError(`a report holds a ${v.constructor?.name || "class instance"}`);
    this.id(v);
    const keys = Object.keys(v);
    if (keys.some((k) => k.startsWith(T) || k === "__proto__") || proto === null) return { [T + "o"]: keys.map((k) => [k, this.enc(v[k])]), ...(proto === null ? { p: 0 } : {}) };
    const out = {};
    for (const k of keys) out[k] = this.enc(v[k]);
    return out;
  }
}

const holeList = (v) => { const h = []; for (let i = 0; i < v.length; i++) if (!(i in v)) h.push(i); return h; };

const untagNum = (s) => (s === "NaN" ? NaN : s === "Infinity" ? Infinity : s === "-Infinity" ? -Infinity : s === "-0" ? -0 : NaN);

/** The decoder's walk: the same order as Encoder.enc, so reference ids match. */
class Decoder {
  constructor() { this.refs = []; }
  dec(v) {
    if (v === null || typeof v !== "object") return v;
    if (Array.isArray(v)) {
      const out = [];
      this.refs.push(out);
      for (let i = 0; i < v.length; i++) out.push(this.dec(v[i]));
      return out;
    }
    const keys = Object.keys(v);
    const k0 = keys[0];
    if (k0 !== undefined && k0.charCodeAt(0) === 0) {
      const x = v[k0];
      switch (k0) {
        case T + "r": { const o = this.refs[x]; if (o === undefined) throw new SpillError(`bad reference ${x}`); return o; }
        case T + "n": return untagNum(x);
        case T + "u": return undefined;
        case T + "b": return BigInt(x);
        case T + "f": return new PyFloat(this.dec(x));
        case T + "a": {
          const out = new Array(x.length);
          this.refs.push(out);
          const holes = new Set(v.h || []);
          for (let i = 0; i < x.length; i++) { const d = this.dec(x[i]); if (!holes.has(i)) out[i] = d; }
          return out;
        }
        case T + "t": {
          const C = TYPED[x];
          if (!C) throw new SpillError(`unknown typed array ${x}`);
          const big = x.startsWith("Big");
          const out = new C(v.v.length);
          this.refs.push(out);
          for (let i = 0; i < v.v.length; i++) out[i] = big ? BigInt(v.v[i]) : (typeof v.v[i] === "number" ? v.v[i] : untagNum(v.v[i]?.[T + "n"]));
          return out;
        }
        case T + "m": {
          const out = new Map();
          this.refs.push(out);
          for (const [k, y] of x) { const dk = this.dec(k); out.set(dk, this.dec(y)); }
          return out;
        }
        case T + "s": {
          const out = new Set();
          this.refs.push(out);
          for (const y of x) out.add(this.dec(y));
          return out;
        }
        case T + "o": {
          const out = "p" in v ? Object.create(null) : {};
          this.refs.push(out);
          for (const [k, y] of x) Object.defineProperty(out, k, { value: this.dec(y), enumerable: true, writable: true, configurable: true });
          return out;
        }
        default: throw new SpillError(`unknown tag ${JSON.stringify(k0)}`);
      }
    }
    const out = {};
    this.refs.push(out);
    for (const k of keys) out[k] = this.dec(v[k]);
    return out;
  }
}

/**
 * The frames of a report as text lines (each ends with "\n"), made one at a time (a generator,
 * so a large report is never held as text). `meta`: plain JSON (label, source, ...). Throws
 * SpillError on a value it cannot keep.
 */
export function* encodeLines(report, meta) {
  if (!report || typeof report !== "object" || Array.isArray(report) || Object.getPrototypeOf(report) !== Object.prototype) throw new SpillError("not a report object");
  yield JSON.stringify({ wprun: SPILL_VERSION, meta: meta ?? null }) + "\n";
  const e = new Encoder();
  e.id(report);
  yield '["R"]\n';
  for (const k of Object.keys(report)) {
    if (k.startsWith(T) || k === "__proto__") throw new SpillError(`a report key ${JSON.stringify(k)}`);
    const v = report[k];
    if (Array.isArray(v) && v.length > BLOCK && !e.ids.has(v) && holeList(v).length === 0) {
      e.id(v);
      yield JSON.stringify(["A", k, v.length]) + "\n";
      for (let i = 0; i < v.length; i += BLOCK) {
        const part = [];
        for (let j = i; j < Math.min(v.length, i + BLOCK); j++) part.push(e.enc(v[j]));
        yield JSON.stringify(["I", k, part]) + "\n";
      }
    } else yield JSON.stringify(["K", k, e.enc(v)]) + "\n";
  }
}

/** encodeLines handed to write(line) */
export function encodeRun(report, meta, write) { for (const s of encodeLines(report, meta)) write(s); }

/** Lines (without "\n") → {report, meta}. Lines may arrive one at a time (feed / finish). */
export class RunDecoder {
  constructor() { this.d = new Decoder(); this.meta = undefined; this.report = null; this.n = 0; }
  line(s) {
    if (!s) return;
    const f = JSON.parse(s);
    if (this.n++ === 0) {
      if (!f || f.wprun !== SPILL_VERSION) throw new SpillError("not a spilled run (or another version)");
      this.meta = f.meta;
      return;
    }
    const kind = f[0];
    if (kind === "R") { this.report = {}; this.d.refs.push(this.report); return; }
    if (!this.report) throw new SpillError("a frame before the report");
    if (kind === "K") this.report[f[1]] = this.d.dec(f[2]);
    else if (kind === "A") { const a = []; this.d.refs.push(a); this.report[f[1]] = a; this.want = this.want || new Map(); this.want.set(f[1], f[2]); }
    else if (kind === "I") { const a = this.report[f[1]]; for (const x of f[2]) a.push(this.d.dec(x)); }
    else throw new SpillError(`unknown frame ${JSON.stringify(kind)}`);
  }
  finish() {
    if (!this.report) throw new SpillError("the spilled run is cut short");
    for (const [k, n] of this.want || []) if (this.report[k].length !== n) throw new SpillError(`the spilled run is cut short (${k})`);
    return { report: this.report, meta: this.meta };
  }
}

const hasStreams = () => typeof CompressionStream !== "undefined" && typeof DecompressionStream !== "undefined" && typeof TextDecoderStream !== "undefined";

/**
 * Write a report to fs (vdb/fs.js: writer(path) → {write, close}) as gzip. → {bytes, path}.
 * The text is encoded and compressed piece by piece; neither the text nor the bytes are held whole.
 */
export async function spillRun(fs, path, report, meta = null) {
  if (!fs || typeof fs.writer !== "function") throw new SpillError("no storage to spill to");
  if (!hasStreams()) throw new SpillError("this browser has no CompressionStream");
  const cs = new CompressionStream("gzip");
  const w = cs.writable.getWriter();
  const out = await fs.writer(path);
  let bytes = 0;
  const pump = (async () => {
    const rd = cs.readable.getReader();
    for (;;) {
      const { value, done } = await rd.read();
      if (done) return;
      bytes += value.length;
      await out.write(value);
    }
  })();
  const enc = new TextEncoder();
  let buf = [], held = 0, pending = Promise.resolve();
  const flush = async () => {
    if (!buf.length) return;
    const s = buf.join("");
    buf = []; held = 0;
    await w.ready;
    pending = w.write(enc.encode(s));
  };
  try {
    for (const s of encodeLines(report, meta)) {
      buf.push(s); held += s.length;
      if (held >= FLUSH_CHARS) await flush();
    }
    await flush();
    await pending;
    await w.close();
    await pump;
    await out.close();
  } catch (e) {
    try { await w.abort(e); } catch { /* already closed */ }
    try { await out.close(); } catch { /* ignore */ }
    try { await fs.remove(path); } catch { /* ignore */ }
    throw e;
  }
  return { bytes, path };
}

/** Read a spilled run back: → {report, meta}. */
export async function loadRun(fs, path) {
  if (!hasStreams()) throw new SpillError("this browser has no DecompressionStream");
  const b = await fs.read(path);
  if (!b) throw new SpillError(`the spilled run ${path} is gone`);
  const rd = new Blob([b]).stream().pipeThrough(new DecompressionStream("gzip")).pipeThrough(new TextDecoderStream("utf-8")).getReader();
  const dec = new RunDecoder();
  let rest = "";
  for (;;) {
    const { value, done } = await rd.read();
    if (done) break;
    const s = rest + value;
    let i = 0, j;
    while ((j = s.indexOf("\n", i)) >= 0) { dec.line(s.slice(i, j)); i = j + 1; }
    rest = s.slice(i);
  }
  dec.line(rest);
  return dec.finish();
}
