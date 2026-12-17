// Union-find whose root is always the smallest node of its component (engine._union_pairs and
// _links_pure keep the lower root), so `roots` names components the way engine.py does.

export class MinUnionFind {
  constructor(n) {
    this.p = new Int32Array(n);
    for (let i = 0; i < n; i++) this.p[i] = i;
  }

  find(a) {
    const p = this.p;
    let r = a;
    while (p[r] !== r) r = p[r];
    while (p[a] !== r) { const n = p[a]; p[a] = r; a = n; }
    return r;
  }

  union(a, b) {
    a = this.find(a); b = this.find(b);
    if (a === b) return false;
    if (a < b) this.p[b] = a; else this.p[a] = b;
    return true;
  }

  /** Fully compressed roots (each the smallest node of its component). */
  roots() {
    const out = new Int32Array(this.p.length);
    for (let i = 0; i < out.length; i++) out[i] = this.find(i);
    return out;
  }
}
