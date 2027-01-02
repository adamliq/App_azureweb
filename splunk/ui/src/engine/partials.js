// 0.1.9 stage C (design 8-12, review R12, R13, R16-R18, R21): the stored cells of a sliced
// baseline build, the "partials", in the browser's origin-private file system (OPFS) or, where
// there is none (plain-HTTP Splunk Web, a private window, the IndexedDB or memory storage rung),
// in memory for the one build (D3).
//
// Layout, under the user's directory (webprint/1/u-<fnv32(user)>/):
//   blcache/<baseline>/manifest.json        the commit point (MANIFEST_V): numbers, hex and the
//                                           baseline name only, never an address
//   blcache/<baseline>/manifest.json.tmp    only while switching
//   blcache/<baseline>/c/<name>.wpp         a cell's partial (its sessions, heads, extras items)
//   blcache/<baseline>/k/<name>.wpk         that variant's carry out
// <name> = <partialKey>.<carryIn sig[0:16]>: one file per carry-in variant (10.1).
//
// File format (.wpp, .wpk):
//   off 0   4  magic "WPP1" | "WPK1"
//       4   4  u32 LE PARTIAL_FORMAT
//       8   4  u32 LE flags (bit 0: the blocks are gzip, level 1; a reader takes both)
//      12   4  u32 LE header length H
//      16   H  UTF-8 JSON header {key, sig, cell: [s0, s1], variant, records, sessions, rawBytes, ev,
//              blocks: [[offset, length, sha256 hex]...]}: numbers and hex only
//    16+H  ..  the blocks: [gzip](treecodec(value)), each with its own sha256 in the header; the
//              manifest keeps the sha256 of the header bytes, so a block read alone is verified
//              against the chain header -> manifest (design 8.4; per-block hashes let finalize read
//              one partition of one cell without reading the whole file)
// A write is <file>.tmp, then a rename (move(), one step in Chromium), then the manifest
// (manifest.json.tmp renamed onto manifest.json). A read checks the size, the header's key and
// sig against the name, and each block's sha256; any failure drops the entry (a miss: the cell is
// fetched again, counted as corrupt).
//
// Lifetime (design 11, D4): an entry no build used for TTL_IDLE (default 48 h) is deleted, and in
// any case maxAgeS after it was built (the window of the build that wrote or used it + TTL_IDLE);
// the check runs on every read as well (R16), and the sweep runs first at init. Delete baseline,
// Clear cache and Clear my data remove it at once. Before a write the origin's usage is checked
// against OPFS_FILL x quota less OPFS_RESERVE: expired entries, other baselines' caches (least
// recently used first, never one whose lock another tab holds), this cache's entries the build
// does not use, then its unneeded fresh variants are evicted; if it is still short the rest of
// the build keeps its cells in memory (warning cache_full).
//
// Determinism: the key, the names and the signatures are functions of the config, the cell, the
// carry and the census; "now" enters only the sealing and TTL decisions, never a result.

import GEN_TABLES from "./generated/tables.json" with { type: "json" };
import { gzipSync, gunzipSync } from "../../node_modules/fflate/esm/browser.js";
import { encodeTree, decodeTree } from "./treecodec.js";
import { sha256Hex, utf8 } from "./hash.js";
import { canonical } from "./pyjson.js";
import { SCHEMA, IR_VERSION } from "./ir.js";
import { WEBPRINT_VERSION } from "./config.js";
import { MemoryFs, QuotaError } from "../vdb/fs.js";
import { withLock, lockName } from "../vdb/locks.js";

const SL = GEN_TABLES.baseline_budget.sliced;

// fflate's sync gzip (the finalize reads one block of one cell synchronously), by its path: the
// unbundled sources (the test harness's dev page, served from splunk/ui/) resolve it as the
// bundles do, and the bundles keep only these two functions (no worker code)
const CODEC = Object.freeze({ gzipSync, gunzipSync });
let Z = CODEC;
export const codecReady = Promise.resolve();
/** tests: the raw blocks (false) or gzip again (true) */
export async function useGzip(on) { Z = on ? CODEC : null; return !!Z; }
const gz = (raw) => (Z ? Z.gzipSync(raw, { level: 1 }) : raw);
export const PARTIAL_FORMAT = SL.partial_format;
export const MANIFEST_V = SL.manifest_v;
export const SLICED_ENGINE_V = SL.sliced_engine_v;
export const CACHE_IDLE_TTL_H = SL.cache_idle_ttl_h;
export const CACHE_TTL_RANGE_H = SL.cache_ttl_range_h;
export const RESUME_MAX_S = SL.resume_max_s;
export const CACHE_DIR = "blcache";
const LATE_S = GEN_TABLES.baseline_budget.late_s;
const MiB = 2 ** 20;
const te = new TextEncoder(), td = new TextDecoder();
const FLAG_GZ = 1;
const MAGIC = { wpp: [0x57, 0x50, 0x50, 0x31], wpk: [0x57, 0x50, 0x4b, 0x31] };

/** The sha256 hex of a string's UTF-8 */
const shaStr = (s) => sha256Hex(utf8(s));
/** sha256 of the parsed, canonical ir_schema.json (R12: the parsed schema, not the file bytes) */
export const SCHEMA_SHA = shaStr(canonical(SCHEMA)).slice(0, 16);

/**
 * The part of a cell's partialKey shared by every cell of a build (design 8.1, R12, R13): the
 * versions, the result settings (toPyDict through the canonical writer, so Python computes the
 * same text), the execution fields that shape a partial (partitions, join shards), J, the grid,
 * the pad and the source. No user, host or address.
 *   src: {kind: "splunk" | "files", app, extras, cisa, marks, macros (macroDigest | null)}
 */
export function partialKeyBase(cfg, { J, pad, cellS = SL.cell_s, src = {} } = {}) {
  return {
    v: WEBPRINT_VERSION, pf: PARTIAL_FORMAT, ev: SLICED_ENGINE_V, ir: IR_VERSION, schema: SCHEMA_SHA,
    cfg: cfg.toPyDict(), layout: { P: cfg.partitions, S: cfg.join_shards }, J: Math.trunc(Number(J)), grid: cellS,
    pad: Math.trunc(Number(pad) || 0), purpose: "baseline",
    src: { kind: src.kind || "splunk", app: src.app || "webprint", extras: !!src.extras, cisa: !!src.cisa, marks: !!src.marks,
      macros: typeof src.macros === "string" ? src.macros : null },
  };
}

/** "c1-" + sha256(canonical(base + the cell's own bounds and pieces))[0:40] (8.1): the cell's
 * bounds, never the baseline window, so the same 6 h of data has the same key in every window */
export function partialKey(base, cell) {
  const pieces = (cell.pieces || [[cell.s0, cell.s1]]).map(([a, b]) => [Math.trunc(a), Math.trunc(b)]);
  return "c1-" + shaStr(canonical({ ...base, cell: [Math.trunc(cell.s0), Math.trunc(cell.s1)], pieces })).slice(0, 40);
}

/** The key base's own digest (the flush partial and the heads are valid only under it, R13) */
export const keyBaseDigest = (base) => shaStr(canonical(base)).slice(0, 32);

/**
 * The census signature of a cell (design 10.4): sha256 over the hourly web and extras census
 * counts (and the 900 s counts, where the plan used them) of the hours meeting the pad-widened
 * pieces [p0 - pad, p1 + pad). Recomputed from every new plan's census (no extra search): a late
 * insert or a deletion changes it, and the cell misses.
 */
export function censusSig(cell, { census = [], xcensus = [], fine = null, pad = 0 } = {}) {
  const meets = (t, w) => (cell.pieces || [[cell.s0, cell.s1]]).some(([a, b]) => t + w > a - pad && t < b + pad);
  const pick = (rows, w) => (rows || []).filter((r) => Array.isArray(r) && meets(Number(r[0]), w)).map((r) => r.map(Number));
  const f = fine && Array.isArray(fine.bins) ? pick(fine.bins, 900) : Array.isArray(fine) ? pick(fine, 900) : null;
  return shaStr(canonical({ c: pick(census, 3600), x: pick(xcensus, 3600), f })).slice(0, 32);
}

// ----------------------------------------------------------------------------- the file codec

/** One value as a stored block: gzip(treecodec(value)), or the raw bytes without the codec */
export function packBlock(value) {
  const raw = encodeTree(value);
  return { gz: gz(raw), raw: raw.length };
}

/** A .wpp or .wpk file from its header fields and its blocks ({gz, raw}) */
export function encodeFile(kind, header, blocks) {
  const index = [];
  let off = 0, rawBytes = 0;
  for (const b of blocks) { index.push([off, b.gz.length, sha256Hex(b.gz)]); off += b.gz.length; rawBytes += b.raw; }
  const h = te.encode(JSON.stringify({ ...header, rawBytes, blocks: index }));
  const out = new Uint8Array(16 + h.length + off);
  out.set(MAGIC[kind], 0);
  const dv = new DataView(out.buffer);
  dv.setUint32(4, PARTIAL_FORMAT, true);
  dv.setUint32(8, Z ? FLAG_GZ : 0, true);
  dv.setUint32(12, h.length, true);
  out.set(h, 16);
  let o = 16 + h.length;
  for (const b of blocks) { out.set(b.gz, o); o += b.gz.length; }
  return { bytes: out, headerSha: sha256Hex(h), rawBytes };
}

/** A file's header from its first bytes (at least 16 + H): {header, headerSha, bodyAt} or throws */
export function decodeHeader(kind, bytes) {
  const m = MAGIC[kind];
  if (!bytes || bytes.length < 16) throw new CorruptError("short file");
  for (let i = 0; i < 4; i++) if (bytes[i] !== m[i]) throw new CorruptError("bad magic");
  const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  if (dv.getUint32(4, true) !== PARTIAL_FORMAT) throw new CorruptError("partial format");
  const H = dv.getUint32(12, true);
  if (16 + H > bytes.length) throw new CorruptError("short header");
  const hb = bytes.subarray(16, 16 + H);
  let header;
  try { header = JSON.parse(td.decode(hb)); } catch { throw new CorruptError("header json"); }
  if (!header || !Array.isArray(header.blocks)) throw new CorruptError("header blocks");
  return { header, headerSha: sha256Hex(hb), bodyAt: 16 + H, flags: dv.getUint32(8, true) };
}

/** Block i of a file: its bytes verified and decoded */
export function readBlock(h, readAt, i) {
  const bl = h.header.blocks[i];
  if (!bl) throw new CorruptError(`block ${i}`);
  const gz = readAt(h.bodyAt + bl[0], bl[1]);
  if (!gz || gz.length !== bl[1]) throw new CorruptError(`block ${i} short`);
  if (sha256Hex(gz) !== bl[2]) throw new CorruptError(`block ${i} checksum`);
  let raw = gz;
  if (h.flags & FLAG_GZ) {
    if (!Z) throw new CorruptError(`block ${i} gzip`);
    try { raw = Z.gunzipSync(gz); } catch { throw new CorruptError(`block ${i} gzip`); }
  }
  try { return decodeTree(raw); } catch { throw new CorruptError(`block ${i} decode`); }
}

/** A stored file failed its checks (types and offsets only, never a value) */
export class CorruptError extends Error {
  constructor(m) { super(`stored slice: ${m}`); this.name = "CorruptError"; }
}

// The blocks of a cell file, in this order; parts and heads are P blocks each
export const CELL_BLOCKS = Object.freeze({ meta: 0, closed: 1, seen: 2, sentinels: 3, parts: 4 });

/** The blocks of a cell partial (sliced.js CellBuilder.finish output) */
export function cellBlocks(partial, { closed, seen, sentinels = [] }) {
  const { x, parts, headTuples, ...meta } = partial;
  const blocks = [packBlock(meta), packBlock(closed), packBlock(seen), packBlock(sentinels)];
  for (let p = 0; p < parts.length; p++) blocks.push(packBlock({ normal: parts[p].normal, heads: parts[p].heads, x: x[p] }));
  for (let p = 0; p < parts.length; p++) blocks.push(packBlock(headTuples[p]));
  return blocks;
}

// ----------------------------------------------------------------------------- the store

const hours = (s) => s / 3600;
// with a TTL of 0 an entry serves only its own build (a resume), for at most RESUME_MAX_S
const isExpired = (e, now, ttlS) => {
  if (!e) return true;
  if (e.ev !== SLICED_ENGINE_V || e.wv !== WEBPRINT_VERSION) return true;
  const used = Number(e.used) || 0, built = Number(e.built) || 0;
  if (now - used > (ttlS > 0 ? ttlS : RESUME_MAX_S) * 1000) return true;
  if (Number(e.maxAgeS) > 0 && now - built > Number(e.maxAgeS) * 1000) return true;
  return false;
};

/** The TTL in seconds of a Settings value in hours (0 .. 336; default 48) */
export function ttlSeconds(ttlH) {
  const h = ttlH === null || ttlH === undefined || ttlH === "" ? NaN : Number(ttlH);
  const [lo, hi] = CACHE_TTL_RANGE_H;
  return Math.round((Number.isFinite(h) && h >= lo && h <= hi ? h : CACHE_IDLE_TTL_H) * 3600);
}

/**
 * The stored cells of one baseline (design 8): a manifest and its files under `fs` (a SubFs at
 * blcache/<baseline>, or a MemoryFs for the memory store). Every method that writes holds the
 * baseline's Web Lock through the caller (the build holds it for its whole run; the sweep and
 * eviction take it with ifAvailable).
 *   opts: {name, persistent, now: () => ms, ttlH, jobId, onWarn(code, text), ensureSpace(bytes)}
 */
export class PartialStore {
  constructor(fs, { name = "baseline", persistent = true, now = () => Date.now(), ttlH = CACHE_IDLE_TTL_H, jobId = null, onWarn = null, ensureSpace = null } = {}) {
    this.fs = fs; this.name = name; this.persistent = persistent;
    this.now = now; this.ttlS = ttlSeconds(ttlH); this.jobId = jobId;
    this.onWarn = onWarn; this.ensureSpace = ensureSpace;
    this.manifest = { v: MANIFEST_V, name, updated: 0, savedAs: [], entries: {} };
    this.mem = null;                    // a MemoryFs after cache_full: the rest of the build
    this.inUse = new Set();             // R21: names this build reads or wrote
    this.corrupt = 0;
    this.bytesWritten = 0;
    this.crossJob = true;               // false: the macros could not be read; only this job's own cells are used
  }

  get kind() { return this.mem || !this.persistent ? "memory" : "opfs"; }

  async load() {
    let b = null;
    try { b = await this.fs.read("manifest.json"); } catch { b = null; }
    if (!b) { try { b = await this.fs.read("manifest.json.tmp"); } catch { b = null; } }
    let m = null;
    if (b) { try { m = JSON.parse(td.decode(b)); } catch { m = null; } }
    if (m && m.v === MANIFEST_V && m.entries && typeof m.entries === "object") {
      this.manifest = { v: MANIFEST_V, name: this.name, updated: Number(m.updated) || 0, savedAs: Array.isArray(m.savedAs) ? m.savedAs.filter((x) => typeof x === "string") : [], entries: m.entries };
    }
    return this;
  }

  /** The entries of the manifest that are alive now (the TTL checked on read, R16) */
  alive() {
    const now = this.now(), out = [];
    for (const [n, e] of Object.entries(this.manifest.entries)) if (!isExpired(e, now, this.ttlS)) out.push([n, e]);
    return out;
  }

  /**
   * The stored variants of a cell that a build may use (10.2): the same key and census
   * signature, alive, and sealed or written by this job (an unsealed cell may still get late data;
   * only its own build resumes from it).
   */
  candidates(key, csig) {
    const out = [];
    for (const [n, e] of this.alive()) {
      if (e.kind !== "cell" || e.key !== key || e.census !== csig) continue;
      const own = this.jobId !== null && e.job === this.jobId;
      if ((!e.sealed || this.ttlS <= 0 || !this.crossJob) && !own) continue;
      out.push({ name: n, ...e });
    }
    // deterministic: chain variants first, then by name
    out.sort((a, b) => (a.variant === b.variant ? (a.name < b.name ? -1 : a.name > b.name ? 1 : 0) : a.variant === "chain" ? -1 : 1));
    return out;
  }

  _fs(e) { return e && e.mem ? this.mem : this.fs; }

  /**
   * Store a cell variant (8.4): the partial's blocks and its carry out, then the manifest entry.
   *   e: {key, sigIn, sigInJ, sigOut, sigOutJ, variant, cell: {i, s0, s1, pieces}, census, sealed,
   *       maxAgeS, records, sessions, heads, mixedJoin}
   * → the entry's name
   */
  async putCell(e, partialBlocks, carryBytes) {
    const name = `${e.key}.${e.sigIn.slice(0, 16)}`;
    const hdr = { key: e.key, sig: e.sigIn, cell: [e.cell.s0, e.cell.s1], variant: e.variant, records: e.records, sessions: e.sessions, ev: SLICED_ENGINE_V };
    const wpp = encodeFile("wpp", hdr, partialBlocks);
    const wpk = encodeFile("wpk", { ...hdr, sig: e.sigIn, out: e.sigOut }, [{ gz: gz(carryBytes), raw: carryBytes.length }]);
    const bytes = wpp.bytes.length + wpk.bytes.length;
    let mem = !!this.mem;
    if (!mem && this.persistent && this.ensureSpace) {
      const ok = await this.ensureSpace(bytes, this).catch(() => true);
      if (!ok) { this._toMemory(); mem = true; }
    }
    const fs = mem ? this.mem : this.fs;
    try {
      await writeAtomic(fs, `c/${name}.wpp`, wpp.bytes);
      await writeAtomic(fs, `k/${name}.wpk`, wpk.bytes);
    } catch (err) {
      if (mem || !isWriteFailure(err)) throw err;
      // QuotaError, or the directory removed by "Clear my data" in another tab (R18)
      this._toMemory();
      mem = true;
      await writeAtomic(this.mem, `c/${name}.wpp`, wpp.bytes);
      await writeAtomic(this.mem, `k/${name}.wpk`, wpk.bytes);
    }
    const now = this.now();
    const entry = { kind: "cell", key: e.key, i: e.cell.i, s0: e.cell.s0, s1: e.cell.s1, pieces: e.cell.pieces || null, variant: e.variant,
      carryIn: e.sigIn, carryInJ: e.sigInJ, carryOut: e.sigOut, carryOutJ: e.sigOutJ, census: e.census, sealed: !!e.sealed,
      built: now, used: now, maxAgeS: Math.max(0, Math.round(Number(e.maxAgeS) || 0)), bytes: wpp.bytes.length, sha: wpp.headerSha,
      kbytes: wpk.bytes.length, ksha: wpk.headerSha, records: e.records, sessions: e.sessions, heads: e.heads, mixedJoin: e.mixedJoin || 0,
      ev: SLICED_ENGINE_V, wv: WEBPRINT_VERSION };
    if (this.jobId !== null) entry.job = this.jobId;
    if (mem) entry.mem = true;
    this.manifest.entries[name] = entry;
    this.inUse.add(name);
    this.bytesWritten += bytes;
    if (!mem) await this.save();
    return name;
  }

  _toMemory() {
    if (this.mem) return;
    this.mem = new MemoryFs();
    this.onWarn?.("cache_full", "This browser's storage is full: the rest of this build is kept in memory and cannot be resumed.");
  }

  /** Mark entries used now (the idle TTL restarts; the maximum age from `built` does not, D4) */
  touch(names) {
    const now = this.now();
    for (const n of names) {
      const e = this.manifest.entries[n];
      if (!e) continue;
      e.used = now;
      this.inUse.add(n);
    }
  }

  async save() {
    if (!this.persistent) return;
    this.manifest.updated = this.now();
    const persisted = { ...this.manifest, entries: Object.fromEntries(Object.entries(this.manifest.entries).filter(([, e]) => !e.mem)) };
    const b = te.encode(JSON.stringify(persisted));
    await this.fs.write("manifest.json.tmp", b);
    await this.fs.rename("manifest.json.tmp", "manifest.json");
  }

  /** The entry's file header checked against the manifest (size, header sha, key and sig) */
  async _open(name, kind) {
    const e = this.manifest.entries[name];
    if (!e) throw new CorruptError("no entry");
    const fs = this._fs(e);
    const path = kind === "wpp" ? `c/${name}.wpp` : `k/${name}.wpk`;
    const reader = fs.openRead ? await fs.openRead(path).catch(() => null) : null;
    let all = null;
    const readAt = reader ? (o, l) => reader.readAt(o, l) : (o, l) => all.subarray(o, o + l);
    if (!reader) { all = await fs.read(path).catch(() => null); if (!all) throw new CorruptError("missing file"); }
    const size = reader ? reader.size : all.length;
    if (size !== (kind === "wpp" ? e.bytes : e.kbytes)) { reader?.close?.(); throw new CorruptError("size"); }
    const head = readAt(0, Math.min(size, 16 + 65536));
    let h;
    try {
      h = decodeHeader(kind, head);
      if (h.bodyAt > head.length) h = decodeHeader(kind, readAt(0, h.bodyAt));
    } catch (err) { reader?.close?.(); throw err; }
    if (h.headerSha !== (kind === "wpp" ? e.sha : e.ksha) || h.header.key !== e.key || h.header.sig !== e.carryIn) { reader?.close?.(); throw new CorruptError("header"); }
    return { h, readAt, close: () => reader?.close?.() };
  }

  /** A stored entry failed its checks: dropped (a miss) and its files removed */
  async _corrupt(name) {
    this.corrupt++;
    const e = this.manifest.entries[name];
    delete this.manifest.entries[name];
    const fs = this._fs(e);
    await fs.remove(`c/${name}.wpp`).catch(() => {});
    await fs.remove(`k/${name}.wpk`).catch(() => {});
    if (e && !e.mem) await this.save().catch(() => {});
  }

  /** The verified carry out of an entry (treecodec bytes), or null (corrupt: dropped) */
  async readCarry(name) {
    this.inUse.add(name);
    try {
      const f = await this._open(name, "wpk");
      try {
        const bl = f.h.header.blocks[0];
        const gz = f.readAt(f.h.bodyAt + bl[0], bl[1]);
        if (!gz || gz.length !== bl[1] || sha256Hex(gz) !== bl[2]) throw new CorruptError("carry checksum");
        if (!(f.h.flags & FLAG_GZ)) return gz.slice();
        if (!Z) throw new CorruptError("carry gzip");
        try { return Z.gunzipSync(gz); } catch { throw new CorruptError("carry gzip"); }
      } finally { f.close(); }
    } catch (err) {
      if (!(err instanceof CorruptError)) throw err;
      await this._corrupt(name);
      return null;
    }
  }

  /** Blocks of a cell entry (CELL_BLOCKS indices), verified and decoded; null when corrupt */
  async readBlocks(name, which) {
    this.inUse.add(name);
    try {
      const f = await this._open(name, "wpp");
      try { return which.map((i) => readBlock(f.h, f.readAt, i)); } finally { f.close(); }
    } catch (err) {
      if (!(err instanceof CorruptError)) throw err;
      await this._corrupt(name);
      return null;
    }
  }

  /**
   * A synchronous view of the chosen cells for finalize (sliced.js finalizeCells): n, meta(k),
   * part(k, p), headTuples(k, p); each file opened once (a sync reader where the backend has one:
   * OPFS sync access handles, memory), the flush partial last (in memory). close() releases them.
   * Every file is verified when opened; a block is verified when read.
   */
  async view(names, flush, P) {
    const files = [];
    try {
      for (const n of names) files.push(await this._open(n, "wpp"));
    } catch (err) {
      for (const f of files) f.close();
      if (err instanceof CorruptError) err.cell = files.length;
      throw err;
    }
    // a failed block names its cell (the build drops that entry and fetches the cell)
    const at = (k, i) => {
      try { return readBlock(files[k].h, files[k].readAt, i); } catch (err) { if (err instanceof CorruptError) err.cell = k; throw err; }
    };
    let metas;
    try { metas = files.map((f, k) => at(k, CELL_BLOCKS.meta)); } catch (err) { for (const f of files) f.close(); throw err; }
    const fl = flush;
    const K = files.length;
    return {
      n: K + (fl ? 1 : 0),
      meta: (k) => (k < K ? metas[k] : fl.meta),
      part: (k, p) => (k < K ? at(k, CELL_BLOCKS.parts + p) : fl.part(p)),
      headTuples: (k, p) => (k < K ? at(k, CELL_BLOCKS.parts + P + p) : fl.headTuples(p)),
      close: () => { for (const f of files) f.close(); },
    };
  }

  /** Remove entries (and their files) not in `keep` that match `pred` (eviction, R21: never in use) */
  async evict(pred) {
    let freed = 0;
    for (const [n, e] of Object.entries(this.manifest.entries)) {
      if (this.inUse.has(n) || e.mem || !pred(n, e)) continue;
      delete this.manifest.entries[n];
      await this.fs.remove(`c/${n}.wpp`).catch(() => {});
      await this.fs.remove(`k/${n}.wpk`).catch(() => {});
      freed += (e.bytes || 0) + (e.kbytes || 0);
    }
    if (freed) await this.save();
    return freed;
  }

  /** The sweep of this cache (11): expired entries, other versions, files the manifest does not
   * list (orphans of a crash between the rename and the manifest). → bytes freed */
  async sweep() {
    const now = this.now();
    let freed = 0, changed = false;
    for (const [n, e] of Object.entries(this.manifest.entries)) {
      if (this.inUse.has(n) || e.mem) continue;
      if (!isExpired(e, now, this.ttlS)) continue;
      delete this.manifest.entries[n];
      changed = true;
      freed += (e.bytes || 0) + (e.kbytes || 0);
    }
    const listed = new Set();
    for (const n of Object.keys(this.manifest.entries)) { listed.add(`c/${n}.wpp`); listed.add(`k/${n}.wpk`); }
    for (const p of await this.fs.list("").catch(() => [])) {
      if (p === "manifest.json" || p === "manifest.json.tmp" || listed.has(p)) continue;
      const n = p.replace(/^[ck]\//, "").replace(/\.wp[pk](\.tmp)?$/, "");
      if (this.inUse.has(n)) continue;
      const sz = await this.fs.size(p).catch(() => 0);
      await this.fs.remove(p).catch(() => {});
      freed += sz || 0;
    }
    if (changed) await this.save();
    return freed;
  }

  /** Stored bytes and cells (numbers only) */
  stats() {
    let bytes = 0, cells = 0, last = 0, exp = Infinity;
    const keys = new Set();            // the slices (a cell's variants share its key)
    const now = this.now();
    for (const [, e] of this.alive()) {
      if (e.mem) continue;
      bytes += (e.bytes || 0) + (e.kbytes || 0); cells++;
      if (e.key) keys.add(e.key);
      last = Math.max(last, Number(e.used) || 0);
      exp = Math.min(exp, (Number(e.used) || 0) + this.ttlS * 1000, Number(e.maxAgeS) > 0 ? (Number(e.built) || 0) + e.maxAgeS * 1000 : Infinity);
    }
    return { cells, slices: keys.size, bytes, usedAt: last || null, expiresH: cells ? Math.max(0, Math.round(hours((exp - now) / 1000))) : null };
  }
}

const isWriteFailure = (e) => e instanceof QuotaError || e?.name === "QuotaError" || e?.name === "QuotaExceededError" || e?.name === "NotFoundError"
  || e?.name === "InvalidStateError" || /quota/i.test(String(e?.message || ""));

/** <path>.tmp, then a rename onto <path> (8.4) */
async function writeAtomic(fs, path, bytes) {
  await fs.write(`${path}.tmp`, bytes);
  await fs.rename(`${path}.tmp`, path);
}

/** A cell is sealed (reusable by another build) when it was fetched at least pad + LATE_S after
 * its end (10.4): late data has then arrived */
export function isSealed(cell, planTimeS, pad) {
  return Number.isFinite(planTimeS) && planTimeS >= cell.s1 + (Number(pad) || 0) + LATE_S;
}

// ----------------------------------------------------------------------------- caches of a user

/** The baselines with a cache under `ufs` (blcache/<name>/...) */
export async function cacheNames(ufs) {
  const names = new Set();
  for (const p of await ufs.list(CACHE_DIR).catch(() => [])) {
    const parts = p.split("/");
    if (parts.length >= 3) names.add(parts[1]);
  }
  return [...names].sort();
}

/** A store of one baseline's cache (loaded) */
export async function openStore(ufs, name, opts = {}) {
  await codecReady;
  const fs = ufs.sub ? ufs.sub(`${CACHE_DIR}/${name}`) : ufs;
  return new PartialStore(fs, { name, ...opts }).load();
}

const tryLock = (udir, name, fn) => (udir ? withLock(lockName(udir, name), "exclusive", fn, { ifAvailable: true, onBusy: () => null }) : fn());

/**
 * The sweep of every cache of a user (design 11, R16, R18): at init (before any other read of
 * the cache), before and after a build, hourly and on a Settings change. A baseline whose lock
 * is held (a build in another tab, or this one: `skip`) is left alone. Empty caches are removed.
 * → {freed, removed: [names]}
 */
export async function sweepCaches(ufs, { now = () => Date.now(), ttlH = CACHE_IDLE_TTL_H, udir = null, skip = null } = {}) {
  let freed = 0;
  const removed = [];
  for (const name of await cacheNames(ufs)) {
    if (skip && skip.has(name)) continue;
    await tryLock(udir, name, async () => {
      const st = await openStore(ufs, name, { now, ttlH });
      freed += await st.sweep();
      if (!Object.keys(st.manifest.entries).length) {
        await ufs.remove(`${CACHE_DIR}/${name}`).catch(() => {});
        removed.push(name);
      }
    });
  }
  return { freed, removed };
}

/**
 * Delete a baseline's stored cells (R17): blcache/<name> and every cache whose manifest lists
 * `name` in savedAs (a build saved under another name). → the caches removed
 */
export async function deleteCaches(ufs, name, { udir = null, all = false } = {}) {
  const out = [];
  for (const n of await cacheNames(ufs)) {
    let hit = all || n === name;
    if (!hit) {
      const st = await openStore(ufs, n).catch(() => null);
      hit = !!st && st.manifest.savedAs.includes(name);
    }
    if (!hit) continue;
    const run = async () => { await ufs.remove(`${CACHE_DIR}/${n}`); out.push(n); };
    if (udir) await withLock(lockName(udir, n), "exclusive", run); else await run();
  }
  return out;
}

/** Record that the build cached as `cacheName` was saved as `savedAs` (R17) */
export async function noteSavedAs(ufs, cacheName, savedAs) {
  const st = await openStore(ufs, cacheName);
  if (!Object.keys(st.manifest.entries).length || st.manifest.savedAs.includes(savedAs)) return false;
  st.manifest.savedAs.push(savedAs);
  await st.save();
  return true;
}

/** The caches of a user for the UI (numbers and baseline names only) */
export async function cacheSummary(ufs, { now = () => Date.now(), ttlH = CACHE_IDLE_TTL_H } = {}) {
  const out = [];
  for (const name of await cacheNames(ufs)) {
    const st = await openStore(ufs, name, { now, ttlH }).catch(() => null);
    if (!st) continue;
    out.push({ baseline: name, savedAs: st.manifest.savedAs.slice(), ...st.stats(), updated: st.manifest.updated || null });
  }
  return out;
}

/**
 * The quota check before a write (design 11): usage + bytes + OPFS_RESERVE must stay within
 * OPFS_FILL x quota. Short, it evicts in this order: expired entries; other baselines' caches,
 * least recently updated first (never one whose lock is held, R18); this cache's entries the
 * build does not use (R21); this cache's fresh variants the build does not use. → true when the
 * write fits (or the backend cannot tell: the write is tried and a QuotaError caught).
 */
export function quotaGuard(ufs, { udir = null, now = () => Date.now(), ttlH = CACHE_IDLE_TTL_H, self = null } = {}) {
  const fill = SL.opfs_fill, reserve = SL.opfs_reserve_mb * MiB;
  const fits = async (bytes) => {
    const e = await ufs.estimate?.().catch(() => null);
    if (!e || !(Number(e.quota) > 0) || !Number.isFinite(Number(e.usage))) return null;
    return Number(e.usage) + bytes + reserve <= fill * Number(e.quota);
  };
  return async (bytes, store) => {
    let ok = await fits(bytes);
    if (ok === null || ok) return true;
    // 1. expired entries everywhere
    await sweepCaches(ufs, { now, ttlH, udir, skip: new Set([self ?? store.name]) });
    await store.sweep();
    if (await fits(bytes)) return true;
    // 2. other baselines' caches, least recently updated first
    const others = [];
    for (const n of await cacheNames(ufs)) {
      if (n === (self ?? store.name)) continue;
      const st = await openStore(ufs, n).catch(() => null);
      others.push([n, st ? st.manifest.updated || 0 : 0]);
    }
    others.sort((a, b) => a[1] - b[1] || (a[0] < b[0] ? -1 : 1));
    for (const [n] of others) {
      await tryLock(udir, n, () => ufs.remove(`${CACHE_DIR}/${n}`));
      if (await fits(bytes)) return true;
    }
    // 3. this cache's entries the build does not use, 4. its fresh variants
    await store.evict((n, e) => e.variant !== "fresh");
    if (await fits(bytes)) return true;
    await store.evict(() => true);
    return !!(await fits(bytes));
  };
}
