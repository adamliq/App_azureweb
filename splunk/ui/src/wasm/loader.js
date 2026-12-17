// Compiles the embedded kernels (kernels.gen.js, base64) at run time: no .wasm file in the
// package, no instantiateStreaming. A CSP without 'wasm-unsafe-eval' makes compile throw; the
// caller (compute/caps.js) then disables the WASM rung and the JS kernels run instead.

import { KERNELS_B64 } from "./kernels.gen.js";

let compiled = null;

export function kernelBytes() {
  const bin = atob(KERNELS_B64);
  const b = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) b[i] = bin.charCodeAt(i);
  return b;
}

/** The compiled module (cached); rejects when WebAssembly or SIMD is unavailable or blocked. */
export function compileKernels() {
  if (!compiled) {
    compiled = (async () => {
      if (typeof WebAssembly === "undefined") throw new Error("WebAssembly is unavailable");
      const bytes = kernelBytes();
      if (!WebAssembly.validate(bytes)) throw new Error("WebAssembly SIMD is unsupported");
      return WebAssembly.compile(bytes);
    })();
    compiled.catch(() => { compiled = null; });
  }
  return compiled;
}

const align = (n, a = 16) => (n + a - 1) & ~(a - 1);

/** One instance with a bump allocator: segments are placed once, queries use scratch space. */
export class WasmScorer {
  static async create() {
    const mod = await compileKernels();
    const inst = await WebAssembly.instantiate(mod, {});
    return new WasmScorer(inst);
  }

  constructor(instance) {
    this.x = instance.exports;
    this.mem = this.x.memory;
    this.top = 1024;                 // keep page 0's start for nothing in particular
    this.scratch = null;
    this.placed = new WeakMap();
    if (this.x.probe() !== 6) throw new Error("WASM SIMD probe failed");
  }

  _alloc(bytes) {
    const at = align(this.top);
    const end = at + bytes;
    const have = this.mem.buffer.byteLength;
    if (end > have) this.mem.grow(Math.ceil((end - have) / 65536));
    this.top = end;
    return at;
  }

  _put(arr) {
    const at = this._alloc(arr.byteLength);
    new Uint8Array(this.mem.buffer, at, arr.byteLength).set(new Uint8Array(arr.buffer, arr.byteOffset, arr.byteLength));
    return at;
  }

  get bytes() { return this.mem.buffer.byteLength; }

  /** Copy a segment-like {colPtr, colRows, colData, indptr, indices, data, nUnique, dim} in. */
  place(seg) {
    let h = this.placed.get(seg);
    if (h) return h;
    h = { U: seg.nUnique, dim: seg.dim,
      colPtr: this._put(seg.colPtr), colRows: this._put(seg.colRows), colData: this._put(seg.colData),
      indptr: this._put(seg.indptr), indices: this._put(seg.indices), data: this._put(seg.data) };
    this.placed.set(seg, h);
    return h;
  }

  _scratch(qn, U, dim) {
    const need = { q: qn, U, dim };
    const s = this.scratch;
    if (s && s.q >= qn && s.U >= U && s.dim >= dim) return s;
    const q = Math.max(qn, s?.q || 0, 4096), u = Math.max(U, s?.U || 0), d = Math.max(dim, s?.dim || 0);
    this.scratch = { q, U: u, dim: d, qCols: this._alloc(q * 4), qVals: this._alloc(q * 4), acc: this._alloc(u * 8),
      out: this._alloc(u * 8), qd2: this._alloc(d * 16) };
    void need;
    return this.scratch;
  }

  /** scoreInverted with the same arguments and result as compute/kernels.js. */
  scoreInverted(h, qCols, qVals, qlo, qhi, out) {
    const n = qhi - qlo;
    const s = this._scratch(n, h.U, h.dim);
    const buf = this.mem.buffer;
    new Int32Array(buf, s.qCols, n).set(qCols.subarray(qlo, qhi));
    new Float32Array(buf, s.qVals, n).set(qVals.subarray(qlo, qhi));
    this.x.score_inverted(h.colPtr, h.colRows, h.colData, s.qCols, s.qVals, 0, n, s.acc, s.out, h.U);
    out.set(new Float32Array(this.mem.buffer, s.out, h.U));
    return out;
  }

  /** Two queries at once, row-wise: qa/qb are {cols, vals, lo, hi}; outA/outB Float32Array(U). */
  scoreRows2(h, qa, qb, outA, outB) {
    const s = this._scratch(0, h.U, h.dim);
    const buf = this.mem.buffer;
    const Qd = new Float64Array(buf, s.qd2, h.dim * 2);
    Qd.fill(0);
    for (let p = qa.lo; p < qa.hi; p++) Qd[qa.cols[p] * 2] = qa.vals[p];
    if (qb) for (let p = qb.lo; p < qb.hi; p++) Qd[qb.cols[p] * 2 + 1] = qb.vals[p];
    this.x.score_rows_f64x2(h.indptr, h.indices, h.data, s.qd2, 0, h.U, s.out);
    const o = new Float32Array(this.mem.buffer, s.out, h.U * 2);
    for (let u = 0; u < h.U; u++) { outA[u] = o[2 * u]; if (outB) outB[u] = o[2 * u + 1]; }
  }
}
