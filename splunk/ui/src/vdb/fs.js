// File backends for webprint's browser storage (DESIGN.md 11.2). Every backend stores files
// by relative path ("baselines/x/v0001/state.json") under a root ("webprint/1/u-<hash>"):
//
//   opfs-sync  OPFS with synchronous access handles (dedicated workers only): spills, shards
//   opfs       OPFS through async handles (the engine worker, or no sync handles)
//   idb        IndexedDB: files as chunks of at most 8 MiB plus a manifest (storage rung S2)
//   memory     a Map (S3: nothing persists)
//
// Interface (all async unless noted):
//   read(path) → Uint8Array | null          write(path, bytes, {durable})
//   readRange(path, offset, length)          size(path) → number | null
//   writer(path) → {write(bytes), close()}   append-only streaming write (spill runs)
//   list(prefix) → sorted paths              remove(pathOrPrefix)
//   rename(from, to)                         a file or a directory (every path under it)
//   estimate() → {usage, quota} | null

const CHUNK = 8 << 20;
const enc = new TextEncoder();

export function fnv32(s) {
  let h = 0x811c9dc5;
  for (const b of enc.encode(s)) h = Math.imul(h ^ b, 0x01000193);
  return (h >>> 0).toString(16).padStart(8, "0");
}

/** The per-user directory (section 11.1): u-<fnv32(user) hex>. */
export const userDir = (user) => `u-${fnv32(user || "anonymous")}`;

const norm = (p) => String(p).split("/").filter((x) => x && x !== ".").join("/");
const under = (path, prefix) => !prefix || path === prefix || path.startsWith(prefix.endsWith("/") ? prefix : prefix + "/");

function concat(parts, n) {
  if (parts.length === 1 && parts[0].length === n) return parts[0];
  const out = new Uint8Array(n);
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
}

async function estimate() {
  try {
    if (typeof navigator !== "undefined" && navigator.storage?.estimate) {
      const e = await navigator.storage.estimate();
      return { usage: e.usage ?? null, quota: e.quota ?? null };
    }
  } catch { /* insecure context */ }
  return null;
}

export class QuotaError extends Error {
  constructor(message, cause) { super(message); this.name = "QuotaError"; this.cause = cause; }
}

const isQuota = (e) => e && (e.name === "QuotaExceededError" || /quota/i.test(String(e.message)));
function rethrow(e, path) {
  if (isQuota(e)) throw new QuotaError(`browser storage is full while writing ${path}; free space in Settings (Clear) or reduce the window`, e);
  throw e;
}

// --------------------------------------------------------------------------- memory
export class MemoryFs {
  /** quota (bytes, tests): a write past it fails as a full browser storage does; estimate() reports it */
  constructor({ quota = null } = {}) { this.kind = "memory"; this.files = new Map(); this.failWrites = null; this.quota = quota; }
  async read(p) { const b = this.files.get(norm(p)); return b ? b.slice() : null; }
  readSync(p) { return this.files.get(norm(p)) ?? null; }
  async write(p, bytes) {
    if (this.failWrites) rethrow(this.failWrites, p);
    if (this.quota !== null) {
      let usage = 0;
      for (const [k, b] of this.files) if (k !== norm(p)) usage += b.length;
      if (usage + bytes.length > this.quota) rethrow(Object.assign(new Error("quota exceeded"), { name: "QuotaExceededError" }), p);
    }
    this.files.set(norm(p), new Uint8Array(bytes));
  }
  async readRange(p, off, len) { const b = this.files.get(norm(p)); return b ? b.slice(off, off + len) : null; }
  readRangeSync(p, off, len) { const b = this.files.get(norm(p)); return b ? b.subarray(off, off + len) : null; }
  async size(p) { return this.files.get(norm(p))?.length ?? null; }
  async writer(p) {
    const parts = [];
    let n = 0;
    const fs = this;
    return { write(b) { parts.push(new Uint8Array(b)); n += b.length; }, async close() { await fs.write(p, concat(parts, n)); }, get size() { return n; } };
  }
  async list(prefix = "") { const pre = norm(prefix); return [...this.files.keys()].filter((k) => under(k, pre)).sort(); }
  async remove(p) { const pre = norm(p); for (const k of [...this.files.keys()]) if (under(k, pre)) this.files.delete(k); }
  async rename(from, to) {
    const f = norm(from), t = norm(to);
    const moves = [...this.files.keys()].filter((k) => under(k, f));
    if (!moves.length) throw new Error(`rename: ${f} does not exist`);
    for (const k of [...this.files.keys()]) if (under(k, t)) this.files.delete(k);
    for (const k of moves) { const b = this.files.get(k); this.files.delete(k); this.files.set(t + k.slice(f.length), b); }
  }
  async openRead(p) {
    const b = this.files.get(norm(p));
    return b ? { size: b.length, readAt: (o, l) => b.subarray(o, o + l), close() {} } : null;
  }
  async estimate() { let usage = 0; for (const b of this.files.values()) usage += b.length; return { usage, quota: this.quota }; }
}

// --------------------------------------------------------------------------- IndexedDB
const req2p = (req) => new Promise((resolve, reject) => { req.onsuccess = () => resolve(req.result); req.onerror = () => reject(req.error); });

export class IdbFs {
  constructor(dbName = "webprint-files", root = "") { this.kind = "idb"; this.dbName = dbName; this.root = norm(root); this.db = null; }

  static available() { try { return typeof indexedDB !== "undefined" && !!indexedDB.open; } catch { return false; } }

  async open() {
    if (this.db) return this;
    this.db = await new Promise((resolve, reject) => {
      const r = indexedDB.open(this.dbName, 1);
      r.onupgradeneeded = () => {
        const db = r.result;
        if (!db.objectStoreNames.contains("meta")) db.createObjectStore("meta");
        if (!db.objectStoreNames.contains("chunks")) db.createObjectStore("chunks");
      };
      r.onsuccess = () => resolve(r.result);
      r.onerror = () => reject(r.error);
      r.onblocked = () => reject(new Error("IndexedDB is blocked by another tab"));
    });
    this.db.onversionchange = () => { this.db.close(); this.db = null; };
    return this;
  }

  _k(p) { return this.root ? `${this.root}/${norm(p)}` : norm(p); }

  async _tx(mode, fn, durable = false) {
    await this.open();
    return new Promise((resolve, reject) => {
      const tx = this.db.transaction(["meta", "chunks"], mode, { durability: durable ? "strict" : "relaxed" });
      let out;
      Promise.resolve(fn(tx.objectStore("meta"), tx.objectStore("chunks"))).then((v) => { out = v; }, (e) => { try { tx.abort(); } catch { /* done */ } reject(e); });
      tx.oncomplete = () => resolve(out);
      tx.onerror = () => reject(tx.error);
      tx.onabort = () => reject(tx.error || new Error("IndexedDB transaction aborted"));
    });
  }

  async read(p) {
    const k = this._k(p);
    return this._tx("readonly", async (meta, chunks) => {
      const m = await req2p(meta.get(k));
      if (!m) return null;
      const parts = await Promise.all(Array.from({ length: m.chunks }, (_, i) => req2p(chunks.get(`${k}#${i}`))));
      return concat(parts.map((b) => new Uint8Array(b)), m.size);
    });
  }

  async write(p, bytes, { durable = false } = {}) {
    const k = this._k(p);
    const b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
    try {
      await this._tx("readwrite", async (meta, chunks) => {
        const old = await req2p(meta.get(k));
        const n = Math.max(1, Math.ceil(b.length / CHUNK));
        for (let i = 0; i < n; i++) chunks.put(b.slice(i * CHUNK, (i + 1) * CHUNK).buffer, `${k}#${i}`);
        for (let i = n; old && i < old.chunks; i++) chunks.delete(`${k}#${i}`);
        meta.put({ size: b.length, chunks: n }, k);
      }, durable);
    } catch (e) { rethrow(e, p); }
  }

  async readRange(p, off, len) {
    const k = this._k(p);
    return this._tx("readonly", async (meta, chunks) => {
      const m = await req2p(meta.get(k));
      if (!m) return null;
      const end = Math.min(m.size, off + len);
      const parts = [];
      for (let i = Math.floor(off / CHUNK); i * CHUNK < end; i++) {
        const c = new Uint8Array(await req2p(chunks.get(`${k}#${i}`)));
        parts.push(c.subarray(Math.max(0, off - i * CHUNK), Math.min(c.length, end - i * CHUNK)));
      }
      return concat(parts, Math.max(0, end - off));
    });
  }

  async size(p) { const k = this._k(p); return this._tx("readonly", async (meta) => (await req2p(meta.get(k)))?.size ?? null); }

  async writer(p) {
    // buffered: chunks are written as they fill, the manifest last
    const k = this._k(p);
    let buf = [], n = 0, idx = 0, total = 0;
    const flush = async (all) => {
      while (n >= CHUNK || (all && n > 0)) {
        const b = concat(buf, n);
        const take = Math.min(CHUNK, b.length);
        const piece = b.slice(0, take);
        const rest = b.subarray(take);
        const i = idx++;
        await this._tx("readwrite", (_m, chunks) => { chunks.put(piece.buffer, `${k}#${i}`); }).catch((e) => rethrow(e, p));
        buf = rest.length ? [rest] : []; n = rest.length;
      }
    };
    return {
      write: (b) => { buf.push(new Uint8Array(b)); n += b.length; total += b.length; return n >= CHUNK ? flush(false) : undefined; },
      close: async () => {
        await flush(true);
        const chunksN = Math.max(1, idx);
        await this._tx("readwrite", async (meta, chunks) => {
          if (!idx) chunks.put(new ArrayBuffer(0), `${k}#0`);
          meta.put({ size: total, chunks: chunksN }, k);
        });
      },
      get size() { return total; },
    };
  }

  async list(prefix = "") {
    const pre = this._k(prefix);
    const keys = await this._tx("readonly", (meta) => req2p(pre ? meta.getAllKeys(IDBKeyRange.bound(pre, pre + "\uffff")) : meta.getAllKeys()));
    const cut = this.root ? this.root.length + 1 : 0;
    return keys.filter((k) => under(k, pre) && (!this.root || k.startsWith(this.root + "/"))).map((k) => k.slice(cut)).sort();
  }

  async remove(p) {
    const paths = await this.list(p);
    await this._tx("readwrite", async (meta, chunks) => {
      for (const rel of paths) {
        const k = this._k(rel);
        const m = await req2p(meta.get(k));
        for (let i = 0; m && i < m.chunks; i++) chunks.delete(`${k}#${i}`);
        meta.delete(k);
      }
    });
  }

  /** Copy and delete in one transaction (atomic for the CURRENT switch). */
  async openRead(p) {
    const b = await this.read(p);
    return b ? { size: b.length, readAt: (o, l) => b.subarray(o, o + l), close() {} } : null;
  }

  async rename(from, to) {
    const paths = await this.list(from);
    if (!paths.length) throw new Error(`rename: ${from} does not exist`);
    const stale = (await this.list(to)).filter((x) => !paths.includes(x));
    const f = norm(from), t = norm(to);
    await this._tx("readwrite", async (meta, chunks) => {
      for (const rel of stale) {
        const k = this._k(rel);
        const m = await req2p(meta.get(k));
        for (let i = 0; m && i < m.chunks; i++) chunks.delete(`${k}#${i}`);
        meta.delete(k);
      }
      for (const rel of paths) {
        const src = this._k(rel), dst = this._k(t + rel.slice(f.length));
        const m = await req2p(meta.get(src));
        const old = await req2p(meta.get(dst));
        for (let i = 0; i < m.chunks; i++) {
          chunks.put(await req2p(chunks.get(`${src}#${i}`)), `${dst}#${i}`);
          chunks.delete(`${src}#${i}`);
        }
        for (let i = m.chunks; old && i < old.chunks; i++) chunks.delete(`${dst}#${i}`);
        meta.put(m, dst);
        meta.delete(src);
      }
    }, true);
  }

  estimate() { return estimate(); }
}

// --------------------------------------------------------------------------- OPFS
async function opfsRoot(root) {
  let d = await navigator.storage.getDirectory();
  for (const part of norm(root).split("/").filter(Boolean)) d = await d.getDirectoryHandle(part, { create: true });
  return d;
}

export class OpfsFs {
  /** `sync`: use synchronous access handles (dedicated workers). */
  constructor(root = "webprint/1", { sync = false } = {}) {
    this.kind = sync ? "opfs-sync" : "opfs";
    this.root = norm(root);
    this.sync = sync;
    this._dir = null;
  }

  static available() {
    try { return typeof navigator !== "undefined" && !!navigator.storage?.getDirectory; } catch { return false; }
  }

  async dir() { return this._dir || (this._dir = await opfsRoot(this.root)); }

  async _parent(p, create) {
    const parts = norm(p).split("/");
    const name = parts.pop();
    let d = await this.dir();
    for (const x of parts) d = await d.getDirectoryHandle(x, { create });
    return [d, name];
  }

  async _file(p, create = false) {
    try {
      const [d, name] = await this._parent(p, create);
      return await d.getFileHandle(name, { create });
    } catch (e) {
      if (!create && (e.name === "NotFoundError" || e.name === "TypeMismatchError")) return null;
      throw e;
    }
  }

  async _syncHandle(fh, mode) {
    try { return await fh.createSyncAccessHandle(mode ? { mode } : undefined); }
    catch (e) { if (mode) return fh.createSyncAccessHandle(); throw e; }
  }

  async read(p) {
    const fh = await this._file(p);
    if (!fh) return null;
    if (this.sync) {
      const h = await this._syncHandle(fh, "read-only");
      try {
        const b = new Uint8Array(h.getSize());
        h.read(b, { at: 0 });
        return b;
      } finally { h.close(); }
    }
    return new Uint8Array(await (await fh.getFile()).arrayBuffer());
  }

  async write(p, bytes) {
    const b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
    try {
      const fh = await this._file(p, true);
      if (this.sync) {
        const h = await this._syncHandle(fh);
        try { h.truncate(0); h.write(b, { at: 0 }); h.flush(); } finally { h.close(); }
        return;
      }
      const w = await fh.createWritable();
      await w.write(b);
      await w.close();
    } catch (e) { rethrow(e, p); }
  }

  async readRange(p, off, len) {
    const fh = await this._file(p);
    if (!fh) return null;
    if (this.sync) {
      const h = await this._syncHandle(fh, "read-only");
      try {
        const n = Math.max(0, Math.min(len, h.getSize() - off));
        const b = new Uint8Array(n);
        h.read(b, { at: off });
        return b;
      } finally { h.close(); }
    }
    return new Uint8Array(await (await fh.getFile()).slice(off, off + len).arrayBuffer());
  }

  /** A synchronous reader for k-way merges in workers: {size, readAt(off, len), close()}. */
  async openRead(p) {
    const fh = await this._file(p);
    if (!fh) return null;
    if (this.sync) {
      const h = await this._syncHandle(fh, "read-only");
      return { size: h.getSize(), readAt(off, len) { const b = new Uint8Array(len); h.read(b, { at: off }); return b; }, close() { h.close(); } };
    }
    const all = new Uint8Array(await (await fh.getFile()).arrayBuffer());
    return { size: all.length, readAt: (off, len) => all.subarray(off, off + len), close() {} };
  }

  async size(p) {
    const fh = await this._file(p);
    return fh ? (await fh.getFile()).size : null;
  }

  async writer(p) {
    const fh = await this._file(p, true);
    let n = 0;
    if (this.sync) {
      const h = await this._syncHandle(fh);
      h.truncate(0);
      return {
        write(b) { try { h.write(b, { at: n }); n += b.length; } catch (e) { h.close(); rethrow(e, p); } },
        async close() { h.flush(); h.close(); },
        get size() { return n; },
      };
    }
    const w = await fh.createWritable();
    return {
      async write(b) { try { await w.write(b); n += b.length; } catch (e) { rethrow(e, p); } },
      async close() { await w.close(); },
      get size() { return n; },
    };
  }

  async list(prefix = "") {
    const out = [];
    const walk = async (d, base) => {
      for await (const [name, h] of d.entries()) {
        const rel = base ? `${base}/${name}` : name;
        if (h.kind === "directory") await walk(h, rel); else out.push(rel);
      }
    };
    const pre = norm(prefix);
    let d = await this.dir();
    try {
      for (const x of pre.split("/").filter(Boolean)) d = await d.getDirectoryHandle(x);
    } catch (e) {
      // the prefix may name a file
      const fh = await this._file(pre);
      return fh ? [pre] : [];
    }
    await walk(d, pre);
    return out.sort();
  }

  async remove(p) {
    const pre = norm(p);
    if (!pre) {
      const d = await this.dir();
      for await (const [name] of d.entries()) await d.removeEntry(name, { recursive: true });
      return;
    }
    try {
      const [d, name] = await this._parent(pre, false);
      await d.removeEntry(name, { recursive: true });
    } catch (e) { if (e.name !== "NotFoundError" && e.name !== "TypeMismatchError") throw e; }
  }

  async rename(from, to) {
    const f = norm(from), t = norm(to);
    const fh = await this._file(f);
    if (fh && typeof fh.move === "function") {
      const [d, name] = await this._parent(t, true);
      // move() replaces an existing file in one step (Chromium), so the destination never goes
      // missing; only an engine that refuses to overwrite gets remove-then-move, and statefs
      // falls back to CURRENT.tmp if that is interrupted
      try { await fh.move(d, name); return; }
      catch (e) { if (e?.name !== "InvalidModificationError" && e?.name !== "NoModificationAllowedError") throw e; }
      try { await d.removeEntry(name, { recursive: true }); } catch { /* absent */ }
      await fh.move(d, name);
      return;
    }
    // directories (and engines without move()): copy every file, then remove the source
    const files = await this.list(f);
    if (!files.length) throw new Error(`rename: ${f} does not exist`);
    await this.remove(t);
    for (const rel of files) {
      await this.write(t + rel.slice(f.length), await this.read(rel));
    }
    await this.remove(f);
  }

  estimate() { return estimate(); }
}

/** A view of another Fs under a sub-directory. */
export class SubFs {
  constructor(fs, base) { this.fs = fs; this.base = norm(base); this.kind = fs.kind; }
  _p(p) { const n = norm(p); return n ? `${this.base}/${n}` : this.base; }
  read(p) { return this.fs.read(this._p(p)); }
  write(p, b, o) { return this.fs.write(this._p(p), b, o); }
  readRange(p, o, l) { return this.fs.readRange(this._p(p), o, l); }
  size(p) { return this.fs.size(this._p(p)); }
  writer(p) { return this.fs.writer(this._p(p)); }
  openRead(p) { return this.fs.openRead ? this.fs.openRead(this._p(p)) : null; }
  async list(prefix = "") { const cut = this.base.length + 1; return (await this.fs.list(this._p(prefix))).map((x) => x.slice(cut)); }
  remove(p) { return this.fs.remove(this._p(p)); }
  rename(a, b) { return this.fs.rename(this._p(a), this._p(b)); }
  estimate() { return this.fs.estimate(); }
  sub(p) { return new SubFs(this.fs, this._p(p)); }
}

/** Open the best backend for a storage rung: "auto" | "opfs-sync" | "opfs" | "idb" | "memory". */
export async function openFs(rung = "auto", { root = "webprint/1", inWorker = false } = {}) {
  const tries = rung === "auto" ? (inWorker ? ["opfs-sync", "opfs", "idb", "memory"] : ["opfs", "idb", "memory"]) : [rung];
  for (const r of tries) {
    try {
      if ((r === "opfs" || r === "opfs-sync") && OpfsFs.available()) {
        const fs = new OpfsFs(root, { sync: r === "opfs-sync" });
        await fs.dir();
        if (r === "opfs-sync") await probeSync(fs);
        return fs;
      }
      if (r === "idb" && IdbFs.available()) return await new IdbFs("webprint-files", root).open();
      if (r === "memory") return new MemoryFs();
    } catch { /* next */ }
  }
  return new MemoryFs();
}

export async function probeSync(fs) {
  const fh = await fs._file(".probe/sync", true);
  if (typeof fh.createSyncAccessHandle !== "function") throw new Error("no sync access handles here");
  const h = await fh.createSyncAccessHandle();
  h.close();
  await fs.remove(".probe");
}
