// Growable typed arrays: append-only columns for the store's row metadata and the open tail.
// `view()` returns the filled part without copying; `take()` a trimmed copy.

export class Grow {
  constructor(Ctor, cap = 16) {
    this.Ctor = Ctor;
    this.a = new Ctor(Math.max(1, cap));
    this.n = 0;
  }

  static from(Ctor, values) {
    const g = new Grow(Ctor, values.length || 1);
    g.a.set(values);
    g.n = values.length;
    return g;
  }

  get length() { return this.n; }

  reserve(extra) {
    const need = this.n + extra;
    if (need <= this.a.length) return;
    let cap = this.a.length * 2;
    while (cap < need) cap *= 2;
    const b = new this.Ctor(cap);
    b.set(this.a.subarray(0, this.n));
    this.a = b;
  }

  push(v) {
    if (this.n === this.a.length) this.reserve(1);
    this.a[this.n++] = v;
  }

  pushAll(src, lo = 0, hi = src.length) {
    const m = hi - lo;
    if (m <= 0) return;
    this.reserve(m);
    if (ArrayBuffer.isView(src)) this.a.set(src.subarray(lo, hi), this.n);
    else for (let i = 0; i < m; i++) this.a[this.n + i] = src[lo + i];
    this.n += m;
  }

  get(i) { return this.a[i]; }
  set(i, v) { this.a[i] = v; }
  view() { return this.a.subarray(0, this.n); }
  take() { return this.a.slice(0, this.n); }
  clear() { this.n = 0; }
}
