// An immutable block of rows (store.py Segment): CSR of the *unique* vectors, the inverted
// index (CSC), row_uniq (segment row → unique), members (first MEMBERS rows of each unique,
// -1 padded) and mult. Arrays are byte-compatible with the Python segment files.

import { encodeNpy, decodeNpy, toInt32 } from "./npy.js";
import { pyDumps } from "./pyjson.js";
import { scoreInverted } from "../compute/kernels.js";

export const MEMBERS = 8;
export const SEG_FILES = ["indptr", "indices", "data", "col_ptr", "col_rows", "col_data",
  "row_uniq", "members", "mult"];
const SEG_DTYPES = { indptr: "<i8", indices: "<i4", data: "<f4", col_ptr: "<i8", col_rows: "<i4",
  col_data: "<f4", row_uniq: "<i4", members: "<i4", mult: "<u4" };

function hashRow(ind, bits, lo, hi) {
  let h = 0x811c9dc5 ^ (hi - lo);
  for (let p = lo; p < hi; p++) {
    h = Math.imul(h ^ ind[p], 0x01000193);
    h = Math.imul(h ^ bits[p], 0x01000193);
  }
  return h >>> 0;
}

export class Segment {
  /** From the CSR of all rows (age order): collapse identical rows (same columns and the same
   * float32 bit patterns), build the CSC. */
  static build(indptr, indices, data, dim) {
    const n = indptr.length - 1;
    const ind = indices instanceof Int32Array ? indices : Int32Array.from(indices);
    const dat = data instanceof Float32Array ? data : Float32Array.from(data);
    const bits = new Int32Array(dat.buffer, dat.byteOffset, dat.length);
    const seen = new Map();                        // hash → unique ids
    const rowUniq = new Int32Array(n);
    const uPtr = [0];
    let uIndLen = 0;
    const uStart = [];                             // unique → source row (for copying)
    const mult = [];
    const members = [];
    for (let r = 0; r < n; r++) {
      const lo = indptr[r], hi = indptr[r + 1];
      const h = hashRow(ind, bits, lo, hi);
      let u = -1;
      const cands = seen.get(h);
      if (cands) {
        for (const c of cands) {
          const src = uStart[c];
          const slo = indptr[src], shi = indptr[src + 1];
          if (shi - slo !== hi - lo) continue;
          let eq = true;
          for (let i = 0; i < hi - lo; i++) {
            if (ind[slo + i] !== ind[lo + i] || bits[slo + i] !== bits[lo + i]) { eq = false; break; }
          }
          if (eq) { u = c; break; }
        }
      }
      if (u < 0) {
        u = mult.length;
        if (cands) cands.push(u); else seen.set(h, [u]);
        uStart.push(r);
        uIndLen += hi - lo;
        uPtr.push(uIndLen);
        mult.push(0);
        members.push([]);
      }
      mult[u] += 1;
      if (members[u].length < MEMBERS) members[u].push(r);
      rowUniq[r] = u;
    }
    const U = mult.length;
    const s = new Segment();
    s.dim = dim;
    s.nRows = n;
    s.nUnique = U;
    s.indptr = Int32Array.from(uPtr);
    s.indices = new Int32Array(uIndLen);
    s.data = new Float32Array(uIndLen);
    for (let u = 0; u < U; u++) {
      const src = uStart[u];
      s.indices.set(ind.subarray(indptr[src], indptr[src + 1]), s.indptr[u]);
      s.data.set(dat.subarray(indptr[src], indptr[src + 1]), s.indptr[u]);
    }
    s.rowUniq = rowUniq;
    s.members = new Int32Array(U * MEMBERS).fill(-1);
    for (let u = 0; u < U; u++) s.members.set(members[u], u * MEMBERS);
    s.mult = Uint32Array.from(mult);
    s.buildCsc();
    return s;
  }

  /** The inverted index: a stable counting sort of the uniques' entries by column, so rows of
   * a column ascend (numpy.argsort(kind="stable")). */
  buildCsc() {
    const { dim, indptr, indices, data, nUnique: U } = this;
    const nnz = indices.length;
    const colPtr = new Int32Array(dim + 1);
    for (let p = 0; p < nnz; p++) colPtr[indices[p] + 1]++;
    for (let c = 0; c < dim; c++) colPtr[c + 1] += colPtr[c];
    const fill = colPtr.slice(0, dim);
    const colRows = new Int32Array(nnz), colData = new Float32Array(nnz);
    for (let u = 0; u < U; u++) {
      for (let p = indptr[u]; p < indptr[u + 1]; p++) {
        const at = fill[indices[p]]++;
        colRows[at] = u;
        colData[at] = data[p];
      }
    }
    this.colPtr = colPtr; this.colRows = colRows; this.colData = colData;
  }

  /** float32 scores of every unique for query entries [qlo, qhi) of (qCols, qVals). */
  scoreQuery(qCols, qVals, qlo, qhi, out = new Float32Array(this.nUnique), acc = null) {
    const a = acc && acc.length >= this.nUnique ? acc.subarray(0, this.nUnique) : new Float64Array(this.nUnique);
    return scoreInverted(this.colPtr, this.colRows, this.colData, qCols, qVals, qlo, qhi, a, out);
  }

  uniqueRow(u) {
    const lo = this.indptr[u], hi = this.indptr[u + 1];
    return { cols: this.indices.subarray(lo, hi), vals: this.data.subarray(lo, hi) };
  }

  bytes() {
    let b = 0;
    for (const k of ["indptr", "indices", "data", "colPtr", "colRows", "colData", "rowUniq", "members", "mult"]) b += this[k]?.byteLength || 0;
    return b;
  }

  // files ------------------------------------------------------------------------------
  arrays() {
    return { indptr: this.indptr, indices: this.indices, data: this.data, col_ptr: this.colPtr,
      col_rows: this.colRows, col_data: this.colData, row_uniq: this.rowUniq,
      members: this.members, mult: this.mult };
  }

  /** {name → bytes} of the segment directory (Segment.save). */
  files() {
    const out = {};
    const a = this.arrays();
    for (const name of SEG_FILES) out[`${name}.npy`] = encodeNpy(a[name], SEG_DTYPES[name]);
    out["shape.json"] = new TextEncoder().encode(
      pyDumps({ rows: this.nRows, unique: this.nUnique, dim: this.dim }, { sortKeys: true }));
    return out;
  }

  /** From the files of a segment directory; validates shapes and CSR invariants. */
  static fromFiles(get) {
    const shape = JSON.parse(new TextDecoder().decode(get("shape.json")));
    const s = new Segment();
    s.nRows = shape.rows; s.nUnique = shape.unique; s.dim = shape.dim;
    const arr = {};
    for (const name of SEG_FILES) {
      const b = get(`${name}.npy`);
      if (!b) throw new Error(`segment file ${name}.npy is missing`);
      const { descr, data } = decodeNpy(b);
      if (descr !== SEG_DTYPES[name]) throw new Error(`${name}.npy: dtype ${descr}, expected ${SEG_DTYPES[name]}`);
      arr[name] = data;
    }
    s.indptr = toInt32(arr.indptr); s.indices = arr.indices; s.data = arr.data;
    s.colPtr = toInt32(arr.col_ptr); s.colRows = arr.col_rows; s.colData = arr.col_data;
    s.rowUniq = arr.row_uniq; s.members = arr.members; s.mult = arr.mult;
    s.validate();
    return s;
  }

  validate() {
    const { nRows: n, nUnique: U, dim } = this;
    const bad = (m) => { throw new Error(`invalid segment: ${m}`); };
    if (!(Number.isInteger(n) && Number.isInteger(U) && Number.isInteger(dim)) || U > n || dim <= 0) bad("shape");
    if (this.indptr.length !== U + 1 || this.indptr[0] !== 0) bad("indptr length");
    const nnz = this.indptr[U];
    for (let u = 0; u < U; u++) if (this.indptr[u + 1] < this.indptr[u]) bad("indptr not monotone");
    if (this.indices.length !== nnz || this.data.length !== nnz) bad("indices/data length");
    for (let p = 0; p < nnz; p++) if (this.indices[p] < 0 || this.indices[p] >= dim) bad("column out of range");
    if (this.colPtr.length !== dim + 1 || this.colPtr[dim] !== nnz || this.colRows.length !== nnz || this.colData.length !== nnz) bad("CSC shape");
    for (let p = 0; p < nnz; p++) if (this.colRows[p] < 0 || this.colRows[p] >= U) bad("CSC row out of range");
    if (this.rowUniq.length !== n || this.members.length !== U * MEMBERS || this.mult.length !== U) bad("row arrays");
    for (let r = 0; r < n; r++) if (this.rowUniq[r] < 0 || this.rowUniq[r] >= U) bad("row_uniq out of range");
  }
}
