// Order-preserving binary codec for engine object graphs (0.1.9 design 8.3: the cell partials
// and carries of the sliced baseline build; ported from prototype P2). Plain objects (own keys
// in insertion order, shapes shared), Map and Set (insertion order), arrays, typed arrays,
// strings (UTF-16 units kept: lone surrogates survive), float64 numbers (-0, NaN, +-Infinity
// survive), undefined versus null, booleans, BigInt. No prototypes other than Object.prototype
// or null: a class instance is refused (it would not come back as itself). Shared references
// are not preserved (each occurrence is encoded as a copy); the engine aggregates and shuffle
// tuples are trees, and no path compares decoded records by identity. The bytes are a function
// of the value (string and shape tables in first-use order): equal values, equal bytes.

const T = { UNDEF: 0, NULL: 1, FALSE: 2, TRUE: 3, F64: 4, I32: 5, STR: 6, ARR: 7, OBJ: 8, MAP: 9, SET: 10,
  F32A: 11, I32A: 12, U32A: 13, U8A: 14, F64A: 15, U16A: 16, BIG: 17, I8: 18, I16: 19 };

class W {
  constructor(n = 1 << 16) { this.b = new Uint8Array(n); this.v = new DataView(this.b.buffer); this.n = 0; }
  need(k) {
    if (this.n + k <= this.b.length) return;
    let m = this.b.length * 2; while (m < this.n + k) m *= 2;
    const b = new Uint8Array(m); b.set(this.b.subarray(0, this.n)); this.b = b; this.v = new DataView(b.buffer);
  }
  u8(x) { this.need(1); this.b[this.n++] = x; }
  uv(x) { // unsigned varint (< 2^53)
    this.need(8);
    while (x >= 128) { this.b[this.n++] = (x % 128) | 128; x = Math.floor(x / 128); }
    this.b[this.n++] = x;
  }
  f64(x) { this.need(8); this.v.setFloat64(this.n, x, true); this.n += 8; }
  bytes(u) { this.need(u.length); this.b.set(u, this.n); this.n += u.length; }
}

const OP = Object.prototype;
const TA = [[Float32Array, T.F32A], [Int32Array, T.I32A], [Uint32Array, T.U32A], [Uint8Array, T.U8A],
  [Float64Array, T.F64A], [Uint16Array, T.U16A]];

export function encodeTree(root) {
  const w = new W(1 << 12);
  const strs = new Map(); const strList = [];
  const shapes = new Map(); const shapeList = [];
  const sref = (s) => { let i = strs.get(s); if (i === undefined) { i = strList.length; strs.set(s, i); strList.push(s); } return i; };
  const body = new W();
  const put = (v) => {
    switch (typeof v) {
      case "undefined": body.u8(T.UNDEF); return;
      case "boolean": body.u8(v ? T.TRUE : T.FALSE); return;
      case "number":
        if (Number.isInteger(v) && !Object.is(v, -0) && v >= 0 && v < 2 ** 31) { body.u8(T.I32); body.uv(v); }
        else { body.u8(T.F64); body.f64(v); }
        return;
      case "string": body.u8(T.STR); body.uv(sref(v)); return;
      case "bigint": body.u8(T.BIG); body.uv(sref(v.toString())); return;
      case "object": break;
      default: throw new TypeError(`treecodec: cannot encode ${typeof v}`);
    }
    if (v === null) { body.u8(T.NULL); return; }
    if (Array.isArray(v)) { body.u8(T.ARR); body.uv(v.length); for (let i = 0; i < v.length; i++) put(v[i]); return; }
    if (v instanceof Map) { body.u8(T.MAP); body.uv(v.size); for (const [k, x] of v) { put(k); put(x); } return; }
    if (v instanceof Set) { body.u8(T.SET); body.uv(v.size); for (const x of v) put(x); return; }
    for (const [C, t] of TA) {
      if (v instanceof C) {
        body.u8(t); body.uv(v.length);
        body.bytes(new Uint8Array(v.buffer, v.byteOffset, v.byteLength));
        return;
      }
    }
    const p = Object.getPrototypeOf(v);
    if (p !== OP && p !== null) throw new TypeError(`treecodec: class instance ${v.constructor && v.constructor.name}`);
    const keys = Object.keys(v);
    const sk = keys.join("\u0000");
    let si = shapes.get(sk);
    if (si === undefined) { si = shapeList.length; shapes.set(sk, si); shapeList.push(keys.map(sref)); }
    body.u8(T.OBJ); body.uv(si);
    for (const k of keys) put(v[k]);
  };
  put(root);
  // header: strings, shapes, body
  w.uv(strList.length);
  for (const s of strList) {
    let wide = false;
    for (let k = 0; k < s.length; k++) if (s.charCodeAt(k) > 255) { wide = true; break; }
    w.uv(s.length * 2 + (wide ? 1 : 0));
    w.need(s.length * 2);
    if (wide) for (let k = 0; k < s.length; k++) { const c = s.charCodeAt(k); w.b[w.n++] = c & 255; w.b[w.n++] = c >> 8; }
    else for (let k = 0; k < s.length; k++) w.b[w.n++] = s.charCodeAt(k);
  }
  w.uv(shapeList.length);
  for (const sh of shapeList) { w.uv(sh.length); for (const i of sh) w.uv(i); }
  w.uv(body.n);
  w.bytes(body.b.subarray(0, body.n));
  return w.b.slice(0, w.n);
}

export function decodeTree(u) {
  let o = 0;
  const dv = new DataView(u.buffer, u.byteOffset, u.byteLength);
  const uv = () => { let x = 0, m = 1, b; do { b = u[o++]; x += (b & 127) * m; m *= 128; } while (b & 128); return x; };
  const ns = uv(); const strs = new Array(ns);
  for (let i = 0; i < ns; i++) {
    const h = uv(); const len = h >> 1, wide = h & 1;
    let s = "";
    if (wide) { for (let k = 0; k < len; k += 4096) { const n = Math.min(4096, len - k); const a = new Array(n); for (let q = 0; q < n; q++) a[q] = u[o + 2 * (k + q)] | (u[o + 2 * (k + q) + 1] << 8); s += String.fromCharCode.apply(null, a); } o += 2 * len; }
    else { for (let k = 0; k < len; k += 8192) s += String.fromCharCode.apply(null, u.subarray(o + k, o + Math.min(len, k + 8192))); o += len; }
    strs[i] = s;
  }
  const nsh = uv(); const shapes = new Array(nsh);
  for (let i = 0; i < nsh; i++) { const n = uv(); const a = new Array(n); for (let k = 0; k < n; k++) a[k] = strs[uv()]; shapes[i] = a; }
  uv();
  const get = () => {
    const t = u[o++];
    switch (t) {
      case T.UNDEF: return undefined;
      case T.NULL: return null;
      case T.FALSE: return false;
      case T.TRUE: return true;
      case T.I32: return uv();
      case T.F64: { const x = dv.getFloat64(o, true); o += 8; return x; }
      case T.STR: return strs[uv()];
      case T.BIG: return BigInt(strs[uv()]);
      case T.ARR: { const n = uv(); const a = new Array(n); for (let i = 0; i < n; i++) a[i] = get(); return a; }
      case T.MAP: { const n = uv(); const m = new Map(); for (let i = 0; i < n; i++) { const k = get(); m.set(k, get()); } return m; }
      case T.SET: { const n = uv(); const s = new Set(); for (let i = 0; i < n; i++) s.add(get()); return s; }
      case T.OBJ: {
        const keys = shapes[uv()];
        // Object.fromEntries keeps fast properties for wide objects (aggregates: ~100 fields)
        const e = new Array(keys.length);
        for (let i = 0; i < keys.length; i++) e[i] = [keys[i], get()];
        return Object.fromEntries(e);
      }
      default: {
        const ent = TA.find(([, tt]) => tt === t);
        if (!ent) throw new Error(`treecodec: corrupt tag ${t} at ${o - 1}`);
        const C = ent[0]; const n = uv(); const nb = n * C.BYTES_PER_ELEMENT;
        const copy = u.slice(o, o + nb); o += nb;
        return new C(copy.buffer, 0, n);
      }
    }
  };
  return get();
}
