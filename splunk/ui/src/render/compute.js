// Pure computations the render worker runs off the page thread (and the page runs itself when
// no worker is available): a seeded PCA of sparse session vectors for the archetype map, and the
// ForceAtlas2 + noverlap graph layout. Deterministic for the same input: seeded starts, fixed
// iteration counts, no time or randomness.
import Graph from "graphology";
import forceAtlas2 from "graphology-layout-forceatlas2";
import noverlap from "graphology-layout-noverlap";

export function mulberry32(seed) {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

/** y = (X - mean) v for CSR X (n × dim). */
function mulCentered(rowptr, cols, vals, mean, v, out) {
  let mv = 0;
  for (let j = 0; j < v.length; j++) mv += mean[j] * v[j];
  const n = rowptr.length - 1;
  for (let i = 0; i < n; i++) {
    let s = 0;
    for (let k = rowptr[i]; k < rowptr[i + 1]; k++) s += vals[k] * v[cols[k]];
    out[i] = s - mv;
  }
}

/** z = (X - mean)^T y */
function mulCenteredT(rowptr, cols, vals, mean, y, out) {
  out.fill(0);
  const n = rowptr.length - 1;
  let sy = 0;
  for (let i = 0; i < n; i++) {
    const yi = y[i];
    sy += yi;
    for (let k = rowptr[i]; k < rowptr[i + 1]; k++) out[cols[k]] += vals[k] * yi;
  }
  for (let j = 0; j < out.length; j++) out[j] -= mean[j] * sy;
}

const norm = (v) => { let s = 0; for (let i = 0; i < v.length; i++) s += v[i] * v[i]; return Math.sqrt(s); };

/**
 * The first `k` principal components of sparse rows by seeded block power iteration
 * (subspace iteration with Gram-Schmidt), and the rows projected onto them.
 * Returns {x: Float32Array, y: Float32Array, components: Float64Array[], mean}.
 */
export function pca({ rowptr, cols, vals, dim = 2048, k = 2, iterations = 60, seed = 7 }) {
  const n = rowptr.length - 1;
  const mean = new Float64Array(dim);
  for (let i = 0; i < n; i++) for (let q = rowptr[i]; q < rowptr[i + 1]; q++) mean[cols[q]] += vals[q];
  if (n) for (let j = 0; j < dim; j++) mean[j] /= n;
  const rnd = mulberry32(seed);
  const V = Array.from({ length: k }, () => Float64Array.from({ length: dim }, () => rnd() - 0.5));
  const y = new Float64Array(n), z = new Float64Array(dim);
  for (let it = 0; it < iterations; it++) {
    for (let c = 0; c < k; c++) {
      mulCentered(rowptr, cols, vals, mean, V[c], y);
      mulCenteredT(rowptr, cols, vals, mean, y, z);
      V[c].set(z);
    }
    for (let c = 0; c < k; c++) {           // Gram-Schmidt
      for (let p = 0; p < c; p++) {
        let d = 0;
        for (let j = 0; j < dim; j++) d += V[c][j] * V[p][j];
        for (let j = 0; j < dim; j++) V[c][j] -= d * V[p][j];
      }
      const l = norm(V[c]) || 1;
      for (let j = 0; j < dim; j++) V[c][j] /= l;
    }
  }
  for (const v of V) {                      // sign: the largest |component| is positive
    let m = 0;
    for (let j = 1; j < dim; j++) if (Math.abs(v[j]) > Math.abs(v[m])) m = j;
    if (v[m] < 0) for (let j = 0; j < dim; j++) v[j] = -v[j];
  }
  const out = V.map(() => new Float32Array(n));
  V.forEach((v, c) => { mulCentered(rowptr, cols, vals, mean, v, y); for (let i = 0; i < n; i++) out[c][i] = y[i]; });
  return { x: out[0], y: out[1] || new Float32Array(n), components: V, mean };
}

/**
 * ForceAtlas2 then noverlap for a graph given as columns (src/dst node indices).
 * size: optional node sizes for noverlap. Returns Float32Array [x0, y0, x1, y1, ...].
 */
export function layoutGraph({ n, src, dst, size = null, iterations = null, seed = 11 }) {
  const g = new Graph({ type: "undirected", multi: false });
  const rnd = mulberry32(seed);
  for (let i = 0; i < n; i++) {
    const a = 2 * Math.PI * rnd(), r = Math.sqrt(rnd()) * Math.sqrt(n) * 10;
    g.addNode(i, { x: r * Math.cos(a), y: r * Math.sin(a), size: size ? size[i] : 4 });
  }
  for (let e = 0; e < src.length; e++) {
    const a = src[e], b = dst[e];
    if (a !== b && !g.hasEdge(a, b)) g.addEdge(a, b);
  }
  if (n > 1 && g.size) {
    const settings = forceAtlas2.inferSettings(g);
    settings.barnesHutOptimize = n > 1500;
    forceAtlas2.assign(g, { iterations: iterations ?? (n > 5000 ? 100 : n > 1000 ? 200 : 400), settings });
    noverlap.assign(g, { maxIterations: 60, settings: { margin: 1, ratio: 1.2 } });
  }
  const pos = new Float32Array(2 * n);
  for (let i = 0; i < n; i++) { const a = g.getNodeAttributes(i); pos[2 * i] = a.x; pos[2 * i + 1] = a.y; }
  return pos;
}

/** Ray-casting point-in-polygon over data coordinates; poly = [x0, y0, x1, y1, ...]. */
export function inPolygon(px, py, poly) {
  let inside = false;
  for (let i = 0, j = poly.length - 2; i < poly.length; j = i, i += 2) {
    const xi = poly[i], yi = poly[i + 1], xj = poly[j], yj = poly[j + 1];
    if ((yi > py) !== (yj > py) && px < ((xj - xi) * (py - yi)) / (yj - yi) + xi) inside = !inside;
  }
  return inside;
}

/** Indices of points inside a polygon (sorted ascending). */
export function lasso(x, y, poly) {
  const out = [];
  let minx = Infinity, maxx = -Infinity, miny = Infinity, maxy = -Infinity;
  for (let i = 0; i < poly.length; i += 2) { minx = Math.min(minx, poly[i]); maxx = Math.max(maxx, poly[i]); miny = Math.min(miny, poly[i + 1]); maxy = Math.max(maxy, poly[i + 1]); }
  for (let i = 0; i < x.length; i++) {
    if (x[i] < minx || x[i] > maxx || y[i] < miny || y[i] > maxy) continue;
    if (inPolygon(x[i], y[i], poly)) out.push(i);
  }
  return Int32Array.from(out);
}

/** Uniform grid over points for nearest-point picking. */
export class PointGrid {
  constructor(x, y, cells = 256) {
    this.x = x; this.y = y;
    let minx = Infinity, maxx = -Infinity, miny = Infinity, maxy = -Infinity;
    for (let i = 0; i < x.length; i++) { if (x[i] < minx) minx = x[i]; if (x[i] > maxx) maxx = x[i]; if (y[i] < miny) miny = y[i]; if (y[i] > maxy) maxy = y[i]; }
    if (!x.length) { minx = miny = 0; maxx = maxy = 1; }
    this.minx = minx; this.miny = miny;
    this.cw = (maxx - minx || 1) / cells; this.ch = (maxy - miny || 1) / cells; this.cells = cells;
    const count = new Int32Array(cells * cells + 1);
    const cellOf = new Int32Array(x.length);
    for (let i = 0; i < x.length; i++) { const c = this._cell(x[i], y[i]); cellOf[i] = c; count[c + 1]++; }
    for (let c = 0; c < cells * cells; c++) count[c + 1] += count[c];
    const idx = new Int32Array(x.length), fill = count.slice(0, cells * cells);
    for (let i = 0; i < x.length; i++) idx[fill[cellOf[i]]++] = i;
    this.start = count; this.idx = idx;
  }
  _cx(v) { return Math.min(this.cells - 1, Math.max(0, Math.floor((v - this.minx) / this.cw))); }
  _cy(v) { return Math.min(this.cells - 1, Math.max(0, Math.floor((v - this.miny) / this.ch))); }
  _cell(x, y) { return this._cy(y) * this.cells + this._cx(x); }
  /** Nearest point within radius r (data units), or -1. Ties go to the lower index. */
  nearest(px, py, r) {
    let best = -1, bd = r * r;
    for (let cy = this._cy(py - r); cy <= this._cy(py + r); cy++) {
      for (let cx = this._cx(px - r); cx <= this._cx(px + r); cx++) {
        const c = cy * this.cells + cx;
        for (let q = this.start[c]; q < this.start[c + 1]; q++) {
          const i = this.idx[q], dx = this.x[i] - px, dy = this.y[i] - py, d = dx * dx + dy * dy;
          if (d < bd || (d === bd && best >= 0 && i < best)) { bd = d; best = i; }
        }
      }
    }
    return best;
  }
}
