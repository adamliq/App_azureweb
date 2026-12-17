// The cluster linking pass (engine._clusters / _links_np) without materialising links.
//
// A link is (a, b), a != b, entity(a) != entity(b), score(a, b) >= thr where the comparison is
// made in float32 (NumPy compares S >= thr with S float32, so thr is rounded to float32).
// Output per row a: deg[a] (number of links), best[a] (highest linked score, -1.0 when none) and
// roots[a] (the smallest row of a's connected component), exactly what engine.py computes.
//
// Rows are collapsed to unique vectors first (a flood of near-identical sessions has a few
// uniques and millions of links). For a query a and a unique u with score >= thr, a links every
// row of u whose entity differs from a's; deg adds their number, and the union-find joins a with
// them. Unions are cut down without changing components: when u's rows are already one
// component (u's self score passes and it has two entities, or a query of a foreign entity
// joined them all), a joins one representative of u.
//
// Candidates (query, unique, exact score >= thr) come from `candidates` so the GPU rung can
// supply them (gpu/scorer.js re-scores its candidates exactly); by default they are computed
// here with the CPU inverted index.

import { Segment } from "./segment.js";
import { MinUnionFind } from "./unionfind.js";
import { dotSparse } from "../compute/kernels.js";

/** Collapsed form of a CSR block for linking: the segment, rows per unique, entity facts. */
export function linkIndex(Q, entities, dim = 2048) {
  const m = Q.indptr.length - 1;
  const seg = Segment.build(Q.indptr, Q.indices, Q.data, dim);
  const eid = new Map();
  const ent = new Int32Array(m);
  for (let i = 0; i < m; i++) {
    let e = eid.get(entities[i]);
    if (e === undefined) eid.set(entities[i], e = eid.size);
    ent[i] = e;
  }
  const U = seg.nUnique;
  const uptr = new Int32Array(U + 1);
  for (let i = 0; i < m; i++) uptr[seg.rowUniq[i] + 1]++;
  for (let u = 0; u < U; u++) uptr[u + 1] += uptr[u];
  const fill = uptr.slice(0, U);
  const urows = new Int32Array(m);
  for (let i = 0; i < m; i++) urows[fill[seg.rowUniq[i]]++] = i;
  const single = new Int32Array(U).fill(-1);      // the only entity of u, or -1 when several
  const counts = new Map();                        // u → Map(entity → rows) when several
  for (let u = 0; u < U; u++) {
    const e0 = ent[urows[uptr[u]]];
    let multi = false;
    for (let p = uptr[u] + 1; p < uptr[u + 1]; p++) if (ent[urows[p]] !== e0) { multi = true; break; }
    if (!multi) { single[u] = e0; continue; }
    const c = new Map();
    for (let p = uptr[u]; p < uptr[u + 1]; p++) c.set(ent[urows[p]], (c.get(ent[urows[p]]) || 0) + 1);
    counts.set(u, c);
  }
  return { m, seg, ent, uptr, urows, single, counts };
}

/** Exact candidates on the CPU: {ptr, u, s} listing, per row, the uniques scoring >= thrF. */
export function cpuCandidates(ix, Q, thrF, { lo = 0, hi = ix.m } = {}) {
  const { seg } = ix;
  const U = seg.nUnique;
  const su = new Float32Array(U), acc = new Float64Array(U);
  const ptr = new Int32Array(hi - lo + 1);
  let cu = [], cs = [];
  for (let a = lo; a < hi; a++) {
    seg.scoreQuery(Q.indices, Q.data, Q.indptr[a], Q.indptr[a + 1], su, acc);
    for (let u = 0; u < U; u++) if (su[u] >= thrF) { cu.push(u); cs.push(su[u]); }
    ptr[a - lo + 1] = cu.length;
  }
  return { lo, hi, ptr, u: Int32Array.from(cu), s: Float32Array.from(cs) };
}

/** Fold candidate blocks into deg, best and roots. */
export function foldLinks(ix, blocks) {
  const { m, seg, ent, uptr, urows, single, counts } = ix;
  const U = seg.nUnique;
  const deg = new Float64Array(m);
  const best = new Float64Array(m).fill(-1);
  const uf = new MinUnionFind(m);
  const joined = new Uint8Array(U);
  /** one candidate (row a of entity ea, unique u, exact score s) */
  const one = (a, ea, u, s) => {
    const size = uptr[u + 1] - uptr[u];
    const same = single[u] >= 0 ? (single[u] === ea ? size : 0) : (counts.get(u).get(ea) || 0);
    const links = size - same;
    if (!links) return;
    deg[a] += links;
    if (s > best[a]) best[a] = s;
    if (joined[u]) { uf.union(a, urows[uptr[u]]); return; }
    if (!same) {
      for (let q = uptr[u]; q < uptr[u + 1]; q++) uf.union(a, urows[q]);
      joined[u] = 1;
    } else {
      for (let q = uptr[u]; q < uptr[u + 1]; q++) if (ent[urows[q]] !== ea) uf.union(a, urows[q]);
    }
  };
  return {
    seg,
    add(b) {
      for (let a = b.lo; a < b.hi; a++) {
        const ea = ent[a];
        for (let p = b.ptr[a - b.lo]; p < b.ptr[a - b.lo + 1]; p++) one(a, ea, b.u[p], b.s[p]);
      }
    },
    /** Row a's float32 scores against every unique (su), folded in unique order: the same
     * candidates in the same order as add(cpuCandidates(...)), without materialising them
     * (a near-duplicate flood has tens of millions; splunk/PERFORMANCE.md). */
    addScores(a, su, thrF) {
      const ea = ent[a];
      for (let u = 0; u < U; u++) if (su[u] >= thrF) one(a, ea, u, su[u]);
    },
    /** Rows of a unique whose rows link each other (self score passes, two entities or more)
     * are one component from the start. */
    prejoin(thrF) {
      for (const u of counts.keys()) {
        const lo = seg.indptr[u], hi = seg.indptr[u + 1];
        if (dotSparse(seg.indices, seg.data, lo, hi, seg.indices, seg.data, lo, hi) >= thrF) {
          for (let q = uptr[u] + 1; q < uptr[u + 1]; q++) uf.union(urows[uptr[u]], urows[q]);
          joined[u] = 1;
        }
      }
    },
    result() { return { deg, best, roots: uf.roots() }; },
  };
}

/** {deg, best, roots} of the linking pass; `candidates(ix, Q, thrF)` may be async (GPU). */
export function linkPass(Q, thr, entities, { dim = 2048, candidates = null, block = 4096 } = {}) {
  const thrF = Math.fround(thr);
  const ix = linkIndex(Q, entities, dim);
  const f = foldLinks(ix);
  f.prejoin(thrF);
  if (candidates) {
    return Promise.resolve(candidates(ix, Q, thrF)).then((blocks) => {
      for (const b of blocks) f.add(b);
      return { ...f.result(), index: ix };
    });
  }
  const U = ix.seg.nUnique;
  const su = new Float32Array(U), acc = new Float64Array(U);
  for (let a = 0; a < ix.m; a++) {
    ix.seg.scoreQuery(Q.indices, Q.data, Q.indptr[a], Q.indptr[a + 1], su, acc);
    f.addScores(a, su, thrF);
  }
  return { ...f.result(), index: ix };
}

/** float32 scores of row n of Q against every row of Q (engine._score_row). */
export function scoreRow(ix, Q, n) {
  const su = ix.seg.scoreQuery(Q.indices, Q.data, Q.indptr[n], Q.indptr[n + 1]);
  const out = new Float32Array(ix.m);
  for (let i = 0; i < ix.m; i++) out[i] = su[ix.seg.rowUniq[i]];
  return out;
}
