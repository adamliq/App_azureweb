// Binary batches of wire tuples (DESIGN.md 8.2): any nesting of string | number | boolean |
// null | array | Float32Array | Int32Array, encoded as a per-frame string table plus typed
// columns, so batches cross workers as one transferable ArrayBuffer and spill to OPFS as is.
//
// Strings keep every UTF-16 code unit (lone surrogates included: Python's surrogatepass data
// must survive), in an 8-bit table when every unit is below 256, else a 16-bit one.
// Numbers are float64 (ints are exact below 2^53; -0 and NaN survive).
//
// Frame: u32 magic, u32 tuples, u32 tags, u32 refs, u32 nums, u32 strings, u32 units, u32 wide,
// then f64 nums, u32 refs, u32 string offsets (strings + 1), u8 tags, u8|u16 units.

const MAGIC = 0x31465057;          // "WPF1"
const T_NULL = 0, T_FALSE = 1, T_TRUE = 2, T_NUM = 3, T_STR = 4, T_ARR = 5, T_F32 = 6, T_I32 = 7;

class Buf {
  constructor(C, n = 256) { this.C = C; this.a = new C(n); this.n = 0; }
  push(v) {
    if (this.n === this.a.length) { const b = new this.C(this.a.length * 2); b.set(this.a); this.a = b; }
    this.a[this.n++] = v;
  }
}

export function encodeFrame(tuples) {
  const tags = new Buf(Uint8Array, 1024), refs = new Buf(Uint32Array, 512), nums = new Buf(Float64Array, 512);
  const strIdx = new Map();
  const strs = [];
  let units = 0, wide = false;
  const str = (s) => {
    let i = strIdx.get(s);
    if (i === undefined) {
      i = strs.length; strIdx.set(s, i); strs.push(s); units += s.length;
      if (!wide) for (let k = 0; k < s.length; k++) if (s.charCodeAt(k) > 255) { wide = true; break; }
    }
    return i;
  };
  const put = (v) => {
    if (v === null || v === undefined) tags.push(T_NULL);
    else if (v === false) tags.push(T_FALSE);
    else if (v === true) tags.push(T_TRUE);
    else if (typeof v === "number") { tags.push(T_NUM); nums.push(v); }
    else if (typeof v === "string") { tags.push(T_STR); refs.push(str(v)); }
    else if (Array.isArray(v)) { tags.push(T_ARR); refs.push(v.length); for (const x of v) put(x); }
    else if (v instanceof Float32Array || v instanceof Int32Array) {
      tags.push(v instanceof Float32Array ? T_F32 : T_I32); refs.push(v.length);
      for (const x of v) nums.push(x);
    } else if (typeof v === "bigint") { tags.push(T_NUM); nums.push(Number(v)); }
    else throw new TypeError(`codec: cannot encode ${Object.prototype.toString.call(v)}`);
  };
  for (const t of tuples) put(t);
  const S = strs.length;
  const head = 32;
  const oNums = head;
  const oRefs = oNums + nums.n * 8;
  const oOffs = oRefs + refs.n * 4;
  const oTags = oOffs + (S + 1) * 4;
  const oUnits = oTags + tags.n + ((oTags + tags.n) % 2);
  const size = oUnits + units * (wide ? 2 : 1);
  const buf = new ArrayBuffer(size + ((8 - (size % 8)) % 8));
  const h = new Uint32Array(buf, 0, 8);
  h.set([MAGIC, tuples.length, tags.n, refs.n, nums.n, S, units, wide ? 1 : 0]);
  new Float64Array(buf, oNums, nums.n).set(nums.a.subarray(0, nums.n));
  new Uint32Array(buf, oRefs, refs.n).set(refs.a.subarray(0, refs.n));
  const offs = new Uint32Array(buf, oOffs, S + 1);
  new Uint8Array(buf, oTags, tags.n).set(tags.a.subarray(0, tags.n));
  const U = wide ? new Uint16Array(buf, oUnits, units) : new Uint8Array(buf, oUnits, units);
  let o = 0;
  for (let i = 0; i < S; i++) {
    const s = strs[i];
    offs[i] = o;
    for (let k = 0; k < s.length; k++) U[o + k] = s.charCodeAt(k);
    o += s.length;
  }
  offs[S] = o;
  return buf;
}

function unitsToString(U, lo, hi) {
  let out = "";
  for (let p = lo; p < hi; p += 8192) out += String.fromCharCode.apply(null, U.subarray(p, Math.min(hi, p + 8192)));
  return out;
}

export function decodeFrame(buf) {
  const ab = buf instanceof ArrayBuffer ? buf : buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength);
  const [magic, nt, ntag, nref, nnum, S, units, wide] = new Uint32Array(ab, 0, 8);
  if (magic !== MAGIC) throw new Error("codec: not a frame");
  const oNums = 32, oRefs = oNums + nnum * 8, oOffs = oRefs + nref * 4, oTags = oOffs + (S + 1) * 4;
  const oUnits = oTags + ntag + ((oTags + ntag) % 2);
  const nums = new Float64Array(ab, oNums, nnum);
  const refs = new Uint32Array(ab, oRefs, nref);
  const offs = new Uint32Array(ab, oOffs, S + 1);
  const tags = new Uint8Array(ab, oTags, ntag);
  const U = wide ? new Uint16Array(ab, oUnits, units) : new Uint8Array(ab, oUnits, units);
  const all = unitsToString(U, 0, units);
  const strs = new Array(S);
  for (let i = 0; i < S; i++) strs[i] = all.slice(offs[i], offs[i + 1]);
  let ti = 0, ri = 0, ni = 0;
  const get = () => {
    switch (tags[ti++]) {
      case T_NULL: return null;
      case T_FALSE: return false;
      case T_TRUE: return true;
      case T_NUM: return nums[ni++];
      case T_STR: return strs[refs[ri++]];
      case T_ARR: { const n = refs[ri++]; const a = new Array(n); for (let i = 0; i < n; i++) a[i] = get(); return a; }
      case T_F32: { const n = refs[ri++]; const a = Float32Array.from(nums.subarray(ni, ni + n)); ni += n; return a; }
      case T_I32: { const n = refs[ri++]; const a = Int32Array.from(nums.subarray(ni, ni + n)); ni += n; return a; }
      default: throw new Error("codec: corrupt frame");
    }
  };
  const out = new Array(nt);
  for (let i = 0; i < nt; i++) out[i] = get();
  return out;
}

// ------------------------------------------------------------------------- comparators

const RANK = (v) => (v === null || v === undefined ? 0 : typeof v === "number" || typeof v === "boolean" ? 1 : typeof v === "string" ? 2 : 3);

/** Strings by code point (Python's order; JS's < compares UTF-16 units). */
export function cpCompare(a, b) {
  if (a === b) return 0;
  const n = Math.min(a.length, b.length);
  let i = 0;
  while (i < n && a.charCodeAt(i) === b.charCodeAt(i)) i++;
  if (i === n) return a.length - b.length;
  const x = a.charCodeAt(i), y = b.charCodeAt(i);
  if ((x < 0xd800 || x > 0xdfff) && (y < 0xd800 || y > 0xdfff)) return x - y;
  const j = i > 0 && a.charCodeAt(i - 1) >= 0xd800 && a.charCodeAt(i - 1) <= 0xdbff ? i - 1 : i;
  return a.codePointAt(j) - b.codePointAt(j);
}

/** Python's ordering of tuples of str / int / float / bool / None (None first; mixed types by
 * kind, where Python would raise). */
export function pyCmp(a, b) {
  if (a === b) return 0;
  const ra = RANK(a), rb = RANK(b);
  if (ra !== rb) return ra - rb;
  if (ra === 1) { const x = +a, y = +b; return x < y ? -1 : x > y ? 1 : 0; }
  if (ra === 2) return cpCompare(a, b);
  if (ra === 0) return 0;
  const n = Math.min(a.length, b.length);
  for (let i = 0; i < n; i++) { const c = pyCmp(a[i], b[i]); if (c) return c; }
  return a.length - b.length;
}

const CMPS = new Map([["py", pyCmp]]);
export function registerComparator(name, fn) { CMPS.set(name, fn); }
export function comparator(name = "py") {
  if (typeof name === "function") return name;
  const f = CMPS.get(name);
  if (!f) throw new Error(`unknown comparator ${name}`);
  return f;
}
