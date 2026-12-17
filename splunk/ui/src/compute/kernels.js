// JS scoring kernels (rung R2/R3/R4), the reference for the WASM and WebGPU kernels.
//
// Every kernel reproduces store.py's arithmetic exactly: products are float64 of the float32
// values, summed per row from +0.0 in the query's column order (ascending), and the sum is
// rounded to float32 once (numpy's bincount then astype(float32)). Writing a float64 into a
// Float32Array rounds to nearest even, as numpy's cast does.

/** Inverted-index scoring of one query against the uniques of a segment.
 * colPtr/colRows/colData: the segment's CSC; qCols/qVals: the query (float32 values);
 * acc: Float64Array(U) scratch; out: Float32Array(U) receives the scores. */
export function scoreInverted(colPtr, colRows, colData, qCols, qVals, qlo, qhi, acc, out) {
  acc.fill(0);
  for (let t = qlo; t < qhi; t++) {
    const c = qCols[t];
    const qv = qVals[t];
    const e = colPtr[c + 1];
    for (let p = colPtr[c]; p < e; p++) acc[colRows[p]] += qv * colData[p];
  }
  out.set(acc);                     // float64 → float32, round to nearest even
  return out;
}

/** Row-wise scoring of a dense query (Qd: Float64Array(dim), zeros off the query's columns)
 * against uniques u in [ulo, uhi): s = sum over the row's columns in ascending order. Adding
 * ±0 products for columns the query lacks never changes an IEEE sum that starts at +0, so the
 * result is bit-identical to scoreInverted. */
export function scoreRows(indptr, indices, data, Qd, ulo, uhi, out) {
  for (let u = ulo; u < uhi; u++) {
    let s = 0;
    const e = indptr[u + 1];
    for (let p = indptr[u]; p < e; p++) s += Qd[indices[p]] * data[p];
    out[u] = s;
  }
  return out;
}

/** Exact dot of two sparse rows with ascending columns (vectors.dot): float32 of the float64 sum. */
export function dotSparse(ac, av, alo, ahi, bc, bv, blo, bhi) {
  let s = 0, i = alo, j = blo;
  while (i < ahi && j < bhi) {
    const x = ac[i], y = bc[j];
    if (x === y) { s += av[i] * bv[j]; i++; j++; }
    else if (x < y) i++;
    else j++;
  }
  return Math.fround(s);
}

/** Bounded top-k by (-score, row): a max-heap of the k best seen, worst on top.
 * Use push(score, row) for each candidate, then sorted(). Equal scores keep the lower row. */
export class TopK {
  constructor(k) {
    this.k = k;
    this.s = new Float64Array(Math.max(1, k));
    this.r = new Int32Array(Math.max(1, k));
    this.n = 0;
  }

  reset() { this.n = 0; }

  // a is worse than b: lower score, or equal score and higher row
  static worse(sa, ra, sb, rb) { return sa < sb || (sa === sb && ra > rb); }

  /** The current k-th best score (-Infinity until full): candidates below it can be skipped. */
  floor() { return this.n < this.k ? -Infinity : this.s[0]; }

  push(score, row) {
    const k = this.k;
    if (k <= 0) return;
    const s = this.s, r = this.r;
    if (this.n < k) {
      let i = this.n++;
      while (i > 0) {                               // sift up: worst at the root
        const p = (i - 1) >> 1;
        if (!TopK.worse(score, row, s[p], r[p])) break;
        s[i] = s[p]; r[i] = r[p]; i = p;
      }
      s[i] = score; r[i] = row;
      return;
    }
    if (!TopK.worse(s[0], r[0], score, row)) return;   // not better than the worst kept
    let i = 0;
    const n = this.n;
    for (;;) {
      const a = 2 * i + 1;
      if (a >= n) break;
      const b = a + 1;
      const w = b < n && TopK.worse(s[b], r[b], s[a], r[a]) ? b : a;
      if (!TopK.worse(s[w], r[w], score, row)) break;
      s[i] = s[w]; r[i] = r[w]; i = w;
    }
    s[i] = score; r[i] = row;
  }

  /** [rows, scores] best first. */
  sorted() {
    const idx = Array.from({ length: this.n }, (_, i) => i);
    const s = this.s, r = this.r;
    idx.sort((a, b) => (s[b] - s[a]) || (r[a] - r[b]));
    return [Int32Array.from(idx, (i) => r[i]), Float64Array.from(idx, (i) => s[i])];
  }
}
