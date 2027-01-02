// 0.1.9 (design 6 and 7, review R1-R10, R24): the sliced, mergeable baseline build.
//
// A baseline window is cut at the UTC grid of CELL_S (6 h) into cells. A cell runs MAP, T-JOIN,
// B-JOIN and REDUCE (sessionize, SessionAcc.finish) over its own records, with the carry of the
// cell before it fed in first, and never runs the cross-session work (NetGroupFilter,
// projections, marks, first use, site_via, the extras reduction, fingerprints): that tail is not
// causal over the window, so finalizeCells runs it over the merged cell outputs, exactly as the
// one-shot runs it over its partitions. The result is the one-shot's AggRun by construction:
//
//   * MAP: a cell's seqs start at seq0(cell) (absolute, increasing in cell order), so every
//     shuffle comparison is the one-shot's (7.1).
//   * T-JOIN: a join group whose newest item is within J of the cell end is carried as raw
//     tuples and joined with the rest of its key later; a group joined here is "closed", and a
//     key that recurs after it was closed trips the join-span guard (6.6): the build restarts
//     from the cell that closed it with the key sticky, or falls back to the one-shot.
//   * B-JOIN: one resumable sweep per key (correlate.js BSweep, the one-shot's own code): the
//     items before C = min(D1, B_t) are swept, the rest and the sweep state are carried (7.3).
//   * REDUCE: for each (group, entity) run, the last session is carried as its tuples when the
//     next tuple could still continue it (B - last <= idle_gap), B being the earliest time a
//     tuple of a later cell can have (carried t groups, pending b requests, the fronts of
//     reachable facts: R2); everything else is sessionized here (7.4).
//   * extras: their tuples are kept per partition and reduced at finalize (7.6).
//
// Only the order of seqs matters, so a cell builds the same tuples whichever fetch delivered
// its records (test/order_independence.test.mjs, 7.7). Every function is deterministic: no
// Date.now and no Math.random.

import GEN_TABLES from "./generated/tables.json" with { type: "json" };
import { newShuffle, Shuffle, PlanBuilder, Mapper, emitViews, emitFact, groupsOf, cmpJoin, cmpP, reduceExtras, mergeOutputs, AggRun }
  from "./plan.js";
import { joinTGroup, applyPatch, rid2Target, patchOf, BSweep, B_HORIZON } from "./correlate.js";
import { views, viewOf, Sessionizer } from "./sessionize.js";
import { accFactory, NetGroupFilter, projections } from "./aggregate.js";
import { BatchAcc } from "./fingerprint.js";
import { FirstUse } from "./baseline.js";
import { XMarks } from "./artex.js";
import { inc } from "./parser.js";
import { cmpStr } from "./pystr.js";
import { crc, sha256Hex } from "./hash.js";
import { encodeTree, decodeTree } from "./treecodec.js";
import { IrReader, rowTime, makeRowFilter, CISA_KEY } from "./ir.js";
import { SLICE_CATEGORY } from "./cisa.js";
import { recordOf, Interner } from "./records.js";
import { MemoryGuardError } from "./watchdog.js";
import { utf8 } from "./hash.js";
import { PartialStore, partialKeyBase, partialKey, censusSig, isSealed, cellBlocks, CELL_BLOCKS, CorruptError } from "./partials.js";
import { MemoryFs } from "../vdb/fs.js";

/** webprint/budget.py sliced constants (generated/tables.json baseline_budget.sliced) */
export const SL = Object.freeze(GEN_TABLES.baseline_budget.sliced);
export const CELL_S = SL.cell_s;
const num = (a, b) => (a < b ? -1 : a > b ? 1 : 0);
const SEP = "\u0000";
const SEQ_SPAN = 2 ** SL.seq_bits;
const addStats = (to, from) => { for (const [k, v] of Object.entries(from)) inc(to, k, v); };

/** J of a config (review R1): max(JOIN_CARRY_S, join_ttl + 60), so a WAF hit within join_ttl of
 * its access row, across a cell line, never trips the guard (budget.join_carry_s) */
export function joinCarryS(cfg) {
  return Math.max(SL.join_carry_s, Math.trunc(Number(cfg.join_ttl)) + SL.join_ttl_margin_s);
}

/** The first seq of a cell starting at s0 (R24): floor((s0 - SEQ_EPOCH) / 900) * 2^30. Sub-cells
 * are multiples of 900 s long, so every cell has its own range; below 2^53 until about 2280. */
export function seq0Of(s0) {
  if (!(s0 >= SL.seq_epoch)) throw new MemoryGuardError("a sliced baseline starts on or after 2020-01-01 UTC", { code: "sliced_epoch", stage: "plan", kind: "baseline" });
  return Math.floor((s0 - SL.seq_epoch) / SL.seq_step_s) * SEQ_SPAN;
}

// ----------------------------------------------------------------------------- key hashes

const TE = new TextEncoder();
/** FNV-1a 64 of a key's UTF-8 (lone surrogates as U+FFFD, R12), as 16 hex digits. Python twins
 * it (vectors.json "cells"). Held internally: never shown, logged or stored outside OPFS. */
export function h64(s) {
  // 16-bit limbs, low first: offset basis 0xcbf29ce484222325, prime 2^40 + 0x1b3
  let a0 = 0x2325, a1 = 0x8422, a2 = 0x9ce4, a3 = 0xcbf2;
  const b = TE.encode(s);
  for (let i = 0; i < b.length; i++) {
    a0 ^= b[i];
    const m0 = a0 * 0x1b3;
    const m1 = a1 * 0x1b3 + (m0 >>> 16);
    const m2 = a2 * 0x1b3 + (m1 >>> 16);
    const m3 = a3 * 0x1b3 + (m2 >>> 16);
    // + (x << 40): x's limbs 0 and 1 shifted by 8 bits into limbs 2 and 3
    const s2 = (m2 & 0xffff) + ((a0 << 8) & 0xffff);
    const s3 = (m3 & 0xffff) + (((a0 >>> 8) | (a1 << 8)) & 0xffff) + (s2 >>> 16);
    a0 = m0 & 0xffff; a1 = m1 & 0xffff; a2 = s2 & 0xffff; a3 = s3 & 0xffff;
  }
  return hex4(a3) + hex4(a2) + hex4(a1) + hex4(a0);
}
const hex4 = (x) => x.toString(16).padStart(4, "0");

/** A set of h64 hex keys in one Uint32Array (open addressing, two words a key, grown at half
 * full): about 16-24 B a key (MEM closedKey), where a Set of strings costs about 100 B */
export class H64Set {
  constructor(cap = 1024) { this.cap = cap; this.w = new Uint32Array(2 * cap); this.size = 0; }
  static words(h) {
    let hi = parseInt(h.slice(0, 8), 16) >>> 0, lo = parseInt(h.slice(8), 16) >>> 0;
    if (hi === 0 && lo === 0) lo = 1;         // (0, 0) marks an empty slot
    return [hi, lo];
  }
  _find(hi, lo) {
    const m = this.cap - 1, w = this.w;
    let i = (lo ^ Math.imul(hi, 0x9e3779b1)) & m;
    for (;;) {
      const a = w[2 * i], b = w[2 * i + 1];
      if (a === 0 && b === 0) return -1 - i;
      if (a === hi && b === lo) return i;
      i = (i + 1) & m;
    }
  }
  has(h) { const [hi, lo] = H64Set.words(h); return this._find(hi, lo) >= 0; }
  add(h) {
    const [hi, lo] = H64Set.words(h);
    const k = this._find(hi, lo);
    if (k >= 0) return false;
    const i = -1 - k;
    this.w[2 * i] = hi; this.w[2 * i + 1] = lo;
    if (++this.size * 2 > this.cap) this._grow();
    return true;
  }
  _grow() {
    const old = this.w;
    this.cap *= 2; this.w = new Uint32Array(2 * this.cap);
    for (let i = 0; i < old.length; i += 2) {
      if (old[i] === 0 && old[i + 1] === 0) continue;
      const j = -1 - this._find(old[i], old[i + 1]);
      this.w[2 * j] = old[i]; this.w[2 * j + 1] = old[i + 1];
    }
  }
  bytes() { return this.w.byteLength; }
  hasWords(hi, lo) { if (hi === 0 && lo === 0) lo = 1; return this._find(hi, lo) >= 0; }
  addWords(hi, lo) {
    if (hi === 0 && lo === 0) lo = 1;
    const k = this._find(hi, lo);
    if (k >= 0) return false;
    const i = -1 - k;
    this.w[2 * i] = hi; this.w[2 * i + 1] = lo;
    if (++this.size * 2 > this.cap) this._grow();
    return true;
  }
  /** add every key of a words array (hi, lo pairs) */
  addAll(words) { for (let i = 0; i < words.length; i += 2) this.addWords(words[i], words[i + 1]); return this; }
  /** whether any key of a words array is in the set */
  anyOf(words) { for (let i = 0; i < words.length; i += 2) if (this.hasWords(words[i], words[i + 1])) return true; return false; }
}

/** h64 hex keys as one Uint32Array of (hi, lo) pairs (the closed and seen sets of a partial) */
export function h64Words(list) {
  const w = new Uint32Array(2 * list.length);
  for (let i = 0; i < list.length; i++) { const [hi, lo] = H64Set.words(list[i]); w[2 * i] = hi; w[2 * i + 1] = lo; }
  return w;
}
/** whether a words array holds the key h */
export function wordsHave(words, h) {
  const [hi, lo] = H64Set.words(h);
  for (let i = 0; i < words.length; i += 2) if (words[i] === hi && words[i + 1] === lo) return true;
  return false;
}

/** The join-span guard's trip (6.6): a join reference recurred after its group was joined.
 * facts are numbers only; the key's hash stays internal (`h`, never shown). */
export class JoinSpanError extends MemoryGuardError {
  constructor(text, { code = "join_span", hitCell = null, closedCell = null, h = null } = {}) {
    super(text, { code, stage: "join", kind: "baseline" });
    this.facts = { hitCell, closedCell };
    this.detail.facts = this.facts;
    Object.defineProperty(this, "h", { value: h, enumerable: false });
  }
}

// ----------------------------------------------------------------------------- REDUCE

function newBucket() { return { aggs: [], stats: {}, requests: 0, sources: new Map() }; }

/** reducePart's loop over recs[a, b) of one (group, entity) run: its sessions go to `bucket`
 * as [group, agg] in emission order, its counters (requests, sources, duplicates,
 * patch_orphans) to the bucket: counted once, where a tuple is folded for the last time (R10) */
export function feedRange(cfg, recs, a, b, bucket) {
  if (a >= b) return;
  const sz = new Sessionizer(cfg, accFactory(cfg), null);
  const stats = bucket.stats;
  const g = recs[a][0];
  const emit = (ss) => { for (const s of ss) bucket.aggs.push([g, s.finish(cfg)]); };
  let prev = null;
  const patches = [];
  const orphans = () => {
    inc(stats, "patch_orphans", patches.filter((x) => !x[3].rid2_only).length);
    patches.length = 0;
  };
  for (let k = a; k < b; k++) {
    const rec = recs[k];
    const [, ent, ts, rid, rank] = rec;
    if (rank === 0) {
      if (patches.length && !(patches[0][0] === ent && patches[0][1] === ts && patches[0][2] === rid)) orphans();
      patches.push([ent, ts, rid, rec[7]]);
      continue;
    }
    const [w, kind, display, target, peers, primary] = rec[6];
    if (prev !== null && prev[0] === ent && prev[1] === ts && prev[2] === rid) {
      if (primary) inc(stats, "duplicates");
      continue;
    }
    prev = [ent, ts, rid];
    let r = w;
    if (patches.length) {
      if (patches[0][0] === ent && patches[0][1] === ts && patches[0][2] === rid) {
        for (const x of patches) r = applyPatch(r, x[3]);
        patches.length = 0;
      } else orphans();
    }
    if (primary) {
      bucket.requests++;
      bucket.sources.set(r.category, (bucket.sources.get(r.category) || 0) + 1);
    }
    const closed = sz.feedOne(viewOf(kind, ent, display, target, g, peers), r);
    if (closed !== null) emit([closed]);
  }
  if (patches.length) orphans();
  emit(sz.close());
}

/**
 * The session boundaries of one (group, entity) run recs[i, j) with the Sessionizer's rules (idle
 * gap, max_session, duplicates never fed, patches before their target): {carryFrom, headEnd}.
 * carryFrom: where the carried tail starts (j: nothing carried): the first session, from its
 * first tuple's patches, that a tuple at or after B can still change: one whose last tuple is
 * within idle_gap of B or later (B - last <= idle_gap). That is the last session, and also every
 * session a max_session split started since (a later tuple sorts between their tuples, or a
 * patch at or after B targets one of them). Else the trailing patches at or after B that a
 * deferred target may still claim. headEnd: the first resync (a new
 * session by the idle gap at or after D0), from which the sessions no longer depend on where
 * the window started (the heads of a cache rebase, 10.3); j when there is none.
 */
export function scanRun(cfg, recs, i, j, { B, D0, flush }) {
  const idle = Number(cfg.idle_gap), maxs = Number(cfg.max_session || 0);
  let cur = false, start = 0, last = 0, pTs = null, pId = null, dTs = null, dId = null, pStart = -1;
  let lastStart = -1, lastRank1 = -1, headEnd = j, openFrom = -1;
  for (let k = i; k < j; k++) {
    const rec = recs[k];
    const ts = rec[2], rid = rec[3];
    if (rec[4] === 0) {
      if (pStart < 0 || pTs !== ts || pId !== rid) { pStart = k; pTs = ts; pId = rid; }
      continue;
    }
    const idx = pStart >= 0 && pTs === ts && pId === rid ? pStart : k;
    pStart = -1;
    if (dTs === ts && dId === rid) continue;        // a duplicate: never fed
    dTs = ts; dId = rid;
    lastRank1 = k;
    if (!cur || ts - last > idle || (maxs && ts - start > maxs)) {
      if (cur && ts - last > idle && ts >= D0 && headEnd === j) headEnd = idx;
      // the session that ends here: the first one a later tuple can still change starts the carry
      if (cur && openFrom < 0 && B - last <= idle) openFrom = lastStart;
      cur = true; start = last = ts; lastStart = idx;
    } else if (ts > last) last = ts;
  }
  let carryFrom = j;
  if (!flush) {
    if (openFrom >= 0) carryFrom = openFrom;
    else if (cur && B - last <= idle) carryFrom = lastStart;
    else {
      let t = lastRank1 + 1;
      while (t < j && recs[t][2] < B) t++;
      if (t < j) carryFrom = t;
    }
  }
  return { carryFrom, headEnd };
}

/** One partition's tuples (sorted by cmpP; carried[k] = 1 for a carried-in tuple) through the
 * runs: {normal, heads: Map key -> bucket, headTuples: Map key -> tuples, carry: Map key -> tuples} */
function reduceTuples(cfg, recs, carried, ctx) {
  const out = { normal: newBucket(), heads: new Map(), headTuples: new Map(), carry: new Map() };
  const n = recs.length;
  let i = 0;
  while (i < n) {
    const g = recs[i][0], ent = recs[i][1];
    let j = i + 1, hasCarried = carried[i] === 1;
    while (j < n && recs[j][1] === ent && recs[j][0] === g) { if (carried[j] === 1) hasCarried = true; j++; }
    const { carryFrom, headEnd } = scanRun(cfg, recs, i, j, ctx);
    const key = g + SEP + ent;
    if (carryFrom < j) out.carry.set(key, recs.slice(carryFrom, j));
    if (hasCarried && !ctx.flush) {
      // a run that continues the cell before: its sessions up to the first resync depend on
      // where the window started, so they are kept apart (a rebase redoes them, 10.3)
      const hEnd = Math.min(headEnd, carryFrom);
      const head = newBucket();
      feedRange(cfg, recs, i, hEnd, head);
      head.whole = headEnd === j;
      // a carried tail that starts before the first resync depends on the carry in: such a
      // head cannot be rebased (the cell is fetched again, 10.3)
      if (headEnd < j && carryFrom < headEnd) head.noRebase = true;
      const stop = headEnd < j ? headEnd : j;
      const tuples = [];
      for (let k = i; k < stop; k++) if (carried[k] !== 1) tuples.push(recs[k]);
      out.heads.set(key, head);
      out.headTuples.set(key, tuples);
      feedRange(cfg, recs, hEnd, carryFrom, out.normal);
    } else feedRange(cfg, recs, i, carryFrom, out.normal);
    i = j;
  }
  return out;
}

/** The sorted fresh tuples and the sorted carried-in tuples as one cmpP order (a carried tuple
 * first on a tie: it was emitted earlier) and its carried flags */
function mergeP(fresh, cin) {
  if (!cin.length) return [fresh, new Uint8Array(fresh.length)];
  const n = fresh.length + cin.length;
  const out = new Array(n), flag = new Uint8Array(n);
  let a = 0, b = 0, k = 0;
  while (a < fresh.length && b < cin.length) {
    if (cmpP(cin[b], fresh[a]) <= 0) { flag[k] = 1; out[k++] = cin[b++]; } else out[k++] = fresh[a++];
  }
  while (b < cin.length) { flag[k] = 1; out[k++] = cin[b++]; }
  while (a < fresh.length) out[k++] = fresh[a++];
  return [out, flag];
}

// ----------------------------------------------------------------------------- the cell

export const EMPTY_CARRY = Object.freeze({ t: new Map(), bState: new Map(), p: new Map(), sticky: [] });

/**
 * One cell of a sliced build.
 *   new CellBuilder(cfg, {cell: {i, s0, s1}, carry, J, sticky: Set<h64>, closed: H64Set, flush})
 *   add(rec)                      MAP, seq = seq0 + n
 *   checkpoint() / restore(cp)    the streamed head slice (design 4)
 *   finish() -> {partial, carryOut, closed: [h64...]}   throws JoinSpanError on a trip
 * `carry` is read, never changed (a restart reuses it).
 */
export class CellBuilder {
  constructor(cfg, { cell, carry = null, J = null, sticky = null, closed = null, flush = false, shuffle = {} } = {}) {
    this.cfg = cfg; this.cell = cell; this.flush = flush;
    this.D0 = cell.s0; this.D1 = cell.s1;
    this.J = J ?? joinCarryS(cfg);
    this.sticky = sticky || new Set();
    this.closed = closed || new H64Set();
    this.sp = newShuffle(shuffle);
    this.stats = {};
    this.mapper = new Mapper(cfg, this.sp, this.stats);
    this.seq0 = flush ? 0 : seq0Of(cell.s0);
    this.mapper.seq = this.seq0 - 1;
    this.done = false;
    const c = carry || EMPTY_CARRY;
    for (const [dest, list] of c.t) for (const x of list) this.sp.add("t", dest, x);
    this.bIn = new Map();
    for (const [key, st] of c.bState) {
      this.bIn.set(key, st);
      for (const x of st.unswept) this.sp.add("b", crc(x[0]) % cfg.join_shards, x);
    }
    this.carryP = c.p;
  }

  add(rec) {
    this.mapper.add(rec);
    if (this.mapper.seq - this.seq0 >= SEQ_SPAN) throw new MemoryGuardError("a cell holds too many records", { code: "compact_limit", stage: "map", kind: "baseline" });
  }
  get records() { return this.mapper.seq + 1 - this.seq0; }
  checkpoint() {
    if (this.done) throw new Error("CellBuilder: checkpoint after finish");
    return { sp: this.sp.mark(), seq: this.mapper.seq, stats: structuredClone(this.stats) };
  }
  restore(cp) {
    if (this.done) throw new Error("CellBuilder: restore after finish");
    this.sp.undo(cp.sp);
    this.mapper.seq = cp.seq;
    for (const k of Object.keys(this.stats)) delete this.stats[k];
    Object.assign(this.stats, structuredClone(cp.stats));
  }

  finish() {
    if (this.done) throw new Error("CellBuilder.finish called twice");
    this.done = true;
    const { cfg, sp, D0, D1, flush, J } = this;
    const mapStats = { ...this.stats };
    const joinStats = {}, prevJoinStats = {};
    const carryOut = { t: new Map(), bState: new Map(), p: new Map(), sticky: [...this.sticky] };
    const closedHere = [], carriedHere = [];
    let Bt = Infinity, carriedGroups = 0, carriedItems = 0, stickyItems = 0, maxSpan = 0, mixed = 0;
    // T-JOIN (plan.js tJoin, one group at a time)
    for (let s = 0; s < cfg.join_shards; s++) {
      const recs = sp.take("t", s, cmpJoin);
      if (!recs) continue;
      for (const grp of groupsOf(recs)) {
        const key = grp[0][0];
        let mx = -Infinity, mn = Infinity, np = 0;
        for (const x of grp) { if (x[1] > mx) mx = x[1]; if (x[1] < mn) mn = x[1]; if (x[1] < D0) np++; }
        const h = h64(key);
        // the guard (6.6): a key joined in an earlier cell recurs
        if (this.closed.has(h)) throw new JoinSpanError("a join reference recurs after its group was joined", { hitCell: this.cell.i, h });
        const sticky = this.sticky.has(h);
        if (!flush && (mx >= D1 - J || (sticky && mx >= D1 - SL.sticky_j_s))) {
          let l = carryOut.t.get(s);
          if (l === undefined) carryOut.t.set(s, l = []);
          for (const x of grp) l.push(x);
          if (mn < Bt) Bt = mn;
          carriedGroups++; carriedItems += grp.length;
          carriedHere.push(h);
          if (sticky) stickyItems += grp.length;
          continue;
        }
        if (grp.length > 1 && mx - mn > maxSpan) maxSpan = mx - mn;
        if (np && np < grp.length) mixed++;
        const stats = np === grp.length ? prevJoinStats : joinStats;
        this.closed.add(h);
        closedHere.push(h);
        const items = grp.map((x) => x[5]);
        const seqs = new Map();
        for (const x of grp) if (!seqs.has(x[2])) seqs.set(x[2], x[3]);
        const first = grp[0][3];
        const rows = joinTGroup(items, cfg, stats);
        const fronts = new Map();
        for (const r of rows) if (r.tracking_ref && rid2Target(r)) fronts.set(r.tracking_ref, r);
        for (const r of rows) {
          const seq = seqs.has(r.id) ? seqs.get(r.id) : first;
          const vs = views(r, cfg);
          emitViews(sp, r, seq, cfg, vs, null, stats);
          let front = null;
          if (fronts.size && r.category === "apim" && r.corr === "exact") {
            const fr = fronts.get(r.ref);
            if (fr !== undefined) {
              const fvs = views(fr, cfg);
              if (fvs.length) front = [fvs[0].group, fvs[0].entity, fr.ts, fr.id];
            }
          }
          emitFact(sp, r, cfg, seq, vs, front);
        }
      }
    }
    // B-JOIN: the items before C are complete (a carried t group can still emit facts at or
    // after B_t), so they are swept; requests whose horizon ended before C are matched now
    const n = cfg.partitions;
    const C = flush ? Infinity : Math.min(D1, Bt);
    let minOpen = Infinity, minFront = Infinity;
    const emitB = (x, seqs) => {
      if (x.kind === "patch") {
        const fr = x.front;
        if (fr) x.front = null;
        sp.add("p", crc(x.group) % n, [x.group, x.entity, x.ts, x.id, 0, -1, null, x]);
        if (fr && x.origin_rid) {
          const [g, ent, fts, fid] = fr;
          sp.add("p", crc(g) % n, [g, ent, fts, fid, 0, [1, x.ts, x.id], null, patchOf(g, ent, fts, fid, 0, "", x.origin_rid, true)]);
        }
      } else {
        const seq = seqs.has(x.id) ? seqs.get(x.id) : -1;
        seqs.delete(x.id);
        emitViews(sp, x, seq, cfg, null, null, x.ts < D0 ? prevJoinStats : joinStats);
      }
    };
    const bIn = this.bIn;
    const out = [];
    const runSweep = (key, grp) => {
      const st = bIn.get(key);
      bIn.delete(key);
      const sw = new BSweep(st || null);
      const seqs = new Map(st ? st.seqs : []);
      for (const x of grp) if (x[4] === 0 && !seqs.has(x[2])) seqs.set(x[2], x[3]);
      const unswept = [];
      const drainOut = () => { for (let k = 0; k < out.length; k++) emitB(out[k], seqs); out.length = 0; };
      for (const x of grp) {
        if (x[1] >= C) { unswept.push(x); continue; }
        sw.feed(x[5], x[1] < D0 ? prevJoinStats : joinStats, out);
        drainOut();
      }
      sw.drain(C, out);
      drainOut();
      if (flush) return;
      const state = sw.state(C, unswept);
      if (state === null) return;
      const live = new Set();
      for (const a of state.pending) live.add(a.id);
      for (const x of unswept) if (x[4] === 0) live.add(x[2]);
      state.seqs = [...seqs].filter(([id]) => live.has(id));
      state.unswept = unswept;
      carryOut.bState.set(key, state);
      for (const a of state.pending) if (a.ts < minOpen) minOpen = a.ts;
      for (const x of unswept) {
        if (x[1] < minOpen) minOpen = x[1];
        const f = x[5].front;
        if (f && f[2] < minFront) minFront = f[2];
      }
      // review R2: a fact a later request can still match patches its Front Door row
      for (const f of state.facts) if (f.front && f.front[2] < minFront) minFront = f.front[2];
    };
    for (let s = 0; s < cfg.join_shards; s++) {
      const recs = sp.take("b", s, cmpJoin);
      if (recs) for (const grp of groupsOf(recs)) runSweep(grp[0][0], grp);
    }
    // carried sweeps whose key saw no item in this cell still drain
    for (const key of [...bIn.keys()]) runSweep(key, []);
    sp.releaseJoin();
    let B = flush ? Infinity : Math.min(Bt, minOpen - B_HORIZON, minFront, D1);
    if (!flush && (D1 - B > SL.pin_max_s || stickyItems > SL.sticky_max_items)) {
      // review R6: a key that keeps recurring pins B; the carry would grow to the window
      throw new JoinSpanError("a join reference keeps the build's carry open", { code: "join_pinned", hitCell: this.cell.i });
    }
    // extras: kept as tuples per partition, in add order, reduced at finalize
    const x = [];
    for (let p = 0; p < n; p++) x.push(sp.dest.x.get(p) || []);
    sp.dest.x = new Map();
    // REDUCE per partition, with the session carry
    const ctx = { B, D0, flush };
    const parts = [], headTuples = [];
    let sessions = 0, carryRows = carriedItems;
    for (let p = 0; p < n; p++) {
      const taken = sp.take("p", p, cmpP);
      const fresh = taken ? [...taken] : [];
      const cin = [];
      const cm = this.carryP.get(p);
      if (cm) for (const l of cm.values()) for (const t of l) cin.push(t);
      const [recs, flags] = mergeP(fresh, cin);
      const r = reduceTuples(cfg, recs, flags, ctx);
      if (r.carry.size) {
        carryOut.p.set(p, r.carry);
        for (const l of r.carry.values()) carryRows += l.length;
      }
      sessions += r.normal.aggs.length;
      for (const h of r.heads.values()) sessions += h.aggs.length;
      parts.push({ normal: r.normal, heads: r.heads });
      headTuples.push(r.headTuples);
    }
    for (const st of carryOut.bState.values()) carryRows += st.unswept.length + st.pending.length;
    this.sp = null; this.mapper.sp = null;
    const partial = { cell: { i: this.cell.i, s0: this.cell.s0, s1: this.cell.s1, pieces: this.cell.pieces || null },
      D0, D1, B, flush, records: this.records, sessions, carryRows, mapStats, joinStats, prevJoinStats,
      mixedJoinGroups: mixed, carriedJoinGroups: carriedGroups, maxJoinSpan: maxSpan, x, parts, headTuples };
    // review R5: every t-key of the cell, joined or carried (a reused cell must not hold a key
    // this build closed before it)
    return { partial, carryOut, closed: closedHere, seen: carriedHere };
  }
}

/** The window end: the last carry joined and sessionized with nothing held back; the slice-end
 * records of the whole build (cisa_slices_* counters only) are fed here, after every record, as
 * the one-shot feeds them after the fetch */
export function flushCarry(cfg, carry, { end, i, J = null, sticky = null, closed = null, shuffle = {}, sentinels = [] } = {}) {
  const b = new CellBuilder(cfg, { cell: { i, s0: end, s1: end }, carry, J, sticky, closed, flush: true, shuffle });
  for (const rec of sentinels) b.add({ ...rec });
  return b.finish();
}

// ----------------------------------------------------------------------------- carries

/**
 * A carry as bytes with its signatures (6.4): sigJ over the join part (t groups, B sweep states,
 * the sticky keys: R14), sigS over the open sessions (p), sig = sha256(sigJ + sigS). Equal carries
 * give equal bytes. The bytes hold the two parts apart, so each is decoded alone.
 */
export function encodeCarry(carry) {
  const bJ = encodeTree({ t: carry.t, bState: carry.bState, sticky: carry.sticky });
  const bS = encodeTree(carry.p);
  const sigJ = sha256Hex(bJ), sigS = sha256Hex(bS);
  return { bytes: encodeTree([bJ, bS]), sig: sha256Hex(utf8(sigJ + sigS)), sigJ, sigS };
}
export function decodeCarry(bytes) {
  const [bJ, bS] = decodeTree(bytes);
  const j = decodeTree(bJ);
  return { t: j.t, bState: j.bState, p: decodeTree(bS), sticky: j.sticky };
}
export const EMPTY_SIG = encodeCarry(EMPTY_CARRY);

/** A store for a build without OPFS (D3) or for tests: the partials in memory for this build */
export const memoryStore = () => new PartialStore(new MemoryFs(), { persistent: false });

// ----------------------------------------------------------------------------- the build

/** The grid cells of [a, b) (UTC multiples of cellS, clipped to the window) */
export function gridCells(a, b, cellS = CELL_S) {
  const out = [];
  for (let t = Math.floor(a / cellS) * cellS; t < b; t += cellS) out.push({ i: out.length, s0: Math.max(a, t), s1: Math.min(b, t + cellS) });
  return out;
}

/** The one-shot fallback was taken (or would be): code join_span (a reference recurs beyond the
 * sticky bounds, or pins the carry) */
export const FALLBACK_CODES = new Set(["join_span", "join_pinned"]);

/**
 * The cache inputs of a build (design 8.1, 10): the key base, each cell's key and census
 * signature, whether it is sealed, the store's TTL and whether fresh variants are written.
 *   {keys: [key per cell], csigs: [csig per cell], sealed: [bool per cell], maxAgeS, fresh, reuse}
 * reuse false: nothing stored is used (the cells are still stored: a resume reads them)
 */
export function cacheInputs(cfg, cells, { J = null, pad = 0, src = {}, census = null, planTimeS = null, fresh = SL.fresh_variants, reuse = true, windowS = null, ttlS = null } = {}) {
  const base = partialKeyBase(cfg, { J: J ?? joinCarryS(cfg), pad, src });
  const keys = cells.map((c) => partialKey(base, c));
  const csigs = cells.map((c) => (census ? censusSig(c, { ...census, pad }) : "none"));
  const sealed = cells.map((c) => (planTimeS === null ? true : isSealed(c, planTimeS, pad)));
  const win = windowS ?? (cells.length ? cells[cells.length - 1].s1 - cells[0].s0 : 0);
  return { base, keys, csigs, sealed, maxAgeS: win + (ttlS ?? SL.cache_idle_ttl_h * 3600), fresh: !!fresh, reuse: !!reuse };
}

/**
 * A sliced build over its cells (design 6.5, 9, 10): for each cell in order, either
 *   build:  builder(k) gives its CellBuilder(s) with the carry in; end(k, b) finishes it and
 *           stores the partial and the carry out (the chain variant; on a cell that starts a UTC
 *           day also the fresh one, D8); null, or {restartFrom: a} after a join-span trip (cells
 *           a..k are built again with the key sticky);
 *   decide: decide(k) reuses a stored variant whose carry in is this build's (10.2, R5), or
 *           rebases one whose join part matches (10.3); null when the cell must be fetched.
 * finalize(sentinels) runs the flush and finalizeCells over the chosen variants. Carries are kept
 * in memory as bytes only while they may still be needed (the previous cell's, and with the
 * memory store every one, R14); otherwise they are read back from the store (a restart).
 * Throws a JoinSpanError with fallback = true beyond the sticky bounds (D5, R6): the caller runs
 * the one-shot over the same records, or refuses.
 */
export class SlicedBuild {
  constructor(cfg, cells, { store = null, J = null, shuffle = {}, lazy = true, cache = null, onWarn = null } = {}) {
    if (!cells.length) throw new Error("a sliced build needs at least one cell");
    this.cfg = cfg; this.cells = cells;
    this.J = J ?? joinCarryS(cfg);
    this.store = store || memoryStore();
    this.shuffle = shuffle; this.lazy = lazy;
    this.cache = cache;
    this.onWarn = onWarn;
    this.carries = [{ ...EMPTY_SIG }];
    this.chain = [];                   // per cell: {name, how, closed: Uint32Array, sentinels}
    this.closed = new H64Set();
    this.sticky = new Set();
    this.restarts = 0;
    this.stats = { cells: cells.length, built: 0, reused: 0, rebased: 0, fresh: 0, restarts: 0, corrupt: 0, carriedJoinGroups: 0, maxJoinSpan: 0,
      maxCarryRows: 0, carryBytes: 0, records: 0 };
  }

  _key(k) { return this.cache ? this.cache.keys[k] : `c1-nocache-${k}`; }
  _csig(k) { return this.cache ? this.cache.csigs[k] : "none"; }

  /** the carry in of cell k as bytes (read back from the store when no longer held) */
  async carryBytes(k) {
    const c = this.carries[k];
    if (c.bytes) return c.bytes;
    const b = c.from ? await this.store.readCarry(c.from) : null;
    if (!b) throw new Error("sliced build: a stored carry is missing");
    if (sha256Hex(utf8(sha256Hex(decodeTree(b)[0]) + sha256Hex(decodeTree(b)[1]))) !== c.sig) throw new Error("sliced build: a stored carry does not match its signature");
    return b;
  }

  /** the CellBuilder of cell k ({b, fb}: fb the fresh variant's builder on a day-start cell, D8) */
  async builder(k) {
    const carry = decodeCarry(await this.carryBytes(k));
    const b = new CellBuilder(this.cfg, { cell: this.cells[k], carry, J: this.J, sticky: this.sticky, closed: this.closed, shuffle: this.shuffle });
    let fb = null;
    const c = this.cells[k];
    if (this.cache?.fresh && this.store.persistent && k > 0 && c.s0 % 86400 === 0 && this.carries[k].sig !== EMPTY_SIG.sig && !this.sticky.size) {
      fb = new CellBuilder(this.cfg, { cell: c, carry: EMPTY_CARRY, J: this.J, shuffle: this.shuffle });
    }
    return { b, fb, k };
  }

  /** finish cell k's builder(s): null, or {restartFrom} after a join-span trip */
  async end(k, bb, sentinels = []) {
    const b = bb.b || bb;
    let r;
    try { r = b.finish(); } catch (e) {
      if (!(e instanceof JoinSpanError)) throw e;
      return await this._trip(e, k);
    }
    await this._keep(k, r, sentinels);
    if (bb.fb) {
      try {
        const rf = bb.fb.finish();
        await this._put(k, rf, sentinels, EMPTY_SIG, "fresh");
        this.stats.fresh++;
      } catch (e) { if (!(e instanceof JoinSpanError)) throw e; }
    }
    return null;
  }

  async _put(k, r, sentinels, cin, variant) {
    const c = encodeCarry(r.carryOut);
    const closedW = h64Words(r.closed), seenW = h64Words(r.seen);
    const heads = r.partial.parts.reduce((n, p) => n + p.heads.size, 0);
    const name = await this.store.putCell({ key: this._key(k), sigIn: cin.sig, sigInJ: cin.sigJ, sigOut: c.sig, sigOutJ: c.sigJ, variant,
      cell: this.cells[k], census: this._csig(k), sealed: this.cache ? this.cache.sealed[k] : false, maxAgeS: this.cache?.maxAgeS ?? 0,
      records: r.partial.records, sessions: r.partial.sessions, heads, mixedJoin: r.partial.mixedJoinGroups },
    cellBlocks(r.partial, { closed: closedW, seen: seenW, sentinels }), c.bytes);
    return { name, c, closedW };
  }

  async _keep(k, r, sentinels) {
    const { name, c, closedW } = await this._put(k, r, sentinels, this.carries[k], "chain");
    this._set(k, { name, how: "built", closed: closedW, sentinels, records: r.partial.records, sessions: r.partial.sessions }, { ...c, from: name });
    const s = this.stats;
    s.built++;
    s.carriedJoinGroups += r.partial.carriedJoinGroups;
    if (r.partial.maxJoinSpan > s.maxJoinSpan) s.maxJoinSpan = r.partial.maxJoinSpan;
    if (r.partial.carryRows > s.maxCarryRows) s.maxCarryRows = r.partial.carryRows;
    s.lastCarryRows = r.partial.carryRows;
    if (c.bytes.length > s.carryBytes) s.carryBytes = c.bytes.length;
  }

  /** cell k decided: its chain entry and its carry out; the carries before the previous one drop
   * their bytes (read back from the store on a restart) unless the store is memory (R14) */
  _set(k, entry, carryOut) {
    this.chain.length = k;
    this.chain.push(entry);
    this.carries.length = k + 1;
    this.carries.push(carryOut);
    this.stats.records += entry.records || 0;
    if (this.store.persistent && k >= 1 && this.carries[k].from) this.carries[k].bytes = null;
  }

  /**
   * A cell that is not fetched (10.2): reuse a stored variant whose carry in is this build's
   * carry in and that holds no key this build closed earlier (R5), else rebase one whose join
   * part is equal (10.3). → "reuse" | "rebase" | null (fetch it)
   */
  async decide(k) {
    if (!this.cache?.reuse) return null;
    const cin = this.carries[k];
    const cands = this.store.candidates(this._key(k), this._csig(k));
    for (const e of cands) {
      if (e.carryIn !== cin.sig) continue;
      const bl = await this.store.readBlocks(e.name, [CELL_BLOCKS.meta, CELL_BLOCKS.closed, CELL_BLOCKS.seen, CELL_BLOCKS.sentinels]);
      if (!bl) { this.stats.corrupt++; continue; }
      const [meta, closedW, seenW, sentinels] = bl;
      if (this.closed.anyOf(closedW) || this.closed.anyOf(seenW)) continue;
      this.closed.addAll(closedW);
      this.store.touch([e.name]);
      this._set(k, { name: e.name, how: "reused", closed: closedW, sentinels, records: meta.records, sessions: meta.sessions }, { sig: e.carryOut, sigJ: e.carryOutJ, bytes: null, from: e.name });
      this.stats.reused++;
      return "reuse";
    }
    for (const e of cands) {
      if (e.carryInJ !== cin.sigJ || !(e.heads >= 0)) continue;
      const r = await this._rebase(k, e);
      if (r) { this.stats.rebased++; return "rebase"; }
    }
    return null;
  }

  /** The heads rebase of a stored variant with this build's carry in (design 10.3): the
   * sessions of the entities carried in are made again from the new carried tuples and the
   * stored head tuples; the rest of the cell is the stored one. null when it cannot be done
   * (a new carried entity, or a head whose carried tail depends on the carry in). */
  async _rebase(k, e) {
    const P = this.cfg.partitions;
    const idx = [CELL_BLOCKS.meta, CELL_BLOCKS.closed, CELL_BLOCKS.seen, CELL_BLOCKS.sentinels];
    for (let p = 0; p < 2 * P; p++) idx.push(CELL_BLOCKS.parts + p);
    const bl = await this.store.readBlocks(e.name, idx);
    if (!bl) { this.stats.corrupt++; return null; }
    const [meta, closedW, seenW, sentinels] = bl;
    if (this.closed.anyOf(closedW) || this.closed.anyOf(seenW)) return null;
    const kb = await this.store.readCarry(e.name);
    if (!kb) { this.stats.corrupt++; return null; }
    const out = decodeCarry(kb);
    const cin = decodeCarry(await this.carryBytes(k));
    const parts = [], headTuples = [];
    let sessions = 0;
    const ctx = { B: meta.B, D0: meta.D0, flush: false };
    for (let p = 0; p < P; p++) {
      const dp = bl[4 + p], ht = bl[4 + P + p];
      const U = cin.p.get(p) || new Map();
      for (const key of U.keys()) if (!dp.heads.has(key)) return null;
      const heads = new Map();
      const carryP = new Map(out.p.get(p) || []);
      for (const [key, head] of dp.heads) {
        if (head.noRebase) return null;
        const own = ht.get(key) || [];
        const [recs] = mergeP(own, U.get(key) || []);
        const nh = newBucket();
        if (head.whole) {
          const { carryFrom, headEnd } = scanRun(this.cfg, recs, 0, recs.length, ctx);
          const hEnd = Math.min(headEnd, carryFrom);
          feedRange(this.cfg, recs, 0, hEnd, nh);
          feedRange(this.cfg, recs, hEnd, carryFrom, nh);
          nh.whole = headEnd === recs.length;
          if (carryFrom < recs.length) carryP.set(key, recs.slice(carryFrom)); else carryP.delete(key);
        } else {
          feedRange(this.cfg, recs, 0, recs.length, nh);
          nh.whole = false;
        }
        heads.set(key, nh);
        sessions += nh.aggs.length;
      }
      sessions += dp.normal.aggs.length;
      parts.push({ normal: dp.normal, heads });
      headTuples.push(ht);
      if (carryP.size) {
        // a fresh build's order: the runs in cmpP order
        out.p.set(p, new Map([...carryP].sort((a, b) => cmpP(a[1][0], b[1][0]))));
      } else out.p.delete(p);
    }
    // the extras items and the rest of the partial are the stored ones
    const x = [];
    for (let p = 0; p < P; p++) x.push(bl[4 + p].x);
    const partial = { ...meta, sessions, x, parts, headTuples };
    const r = { partial, carryOut: { t: out.t, bState: out.bState, p: new Map([...out.p].sort((a, b) => a[0] - b[0])), sticky: out.sticky },
      closed: [], seen: [] };
    const c = encodeCarry(r.carryOut);
    if (c.sigJ !== e.carryOutJ) return null;          // the join part is the stored one by construction
    const name = await this.store.putCell({ key: this._key(k), sigIn: this.carries[k].sig, sigInJ: this.carries[k].sigJ, sigOut: c.sig, sigOutJ: c.sigJ,
      variant: "chain", cell: this.cells[k], census: this._csig(k), sealed: this.cache ? this.cache.sealed[k] : false, maxAgeS: this.cache?.maxAgeS ?? 0,
      records: meta.records, sessions, heads: parts.reduce((n, q) => n + q.heads.size, 0), mixedJoin: meta.mixedJoinGroups },
    cellBlocksWith(partial, closedW, seenW, sentinels), c.bytes);
    this.closed.addAll(closedW);
    this.store.touch([e.name]);
    this._set(k, { name, how: "rebased", closed: closedW, sentinels, records: meta.records, sessions }, { ...c, from: name });
    return true;
  }

  async _trip(e, k) {
    if (e.code !== "join_span" || !e.h) throw this._fallback(e, k);
    let a = -1;
    for (let j = Math.min(k, this.chain.length) - 1; j >= 0 && a < 0; j--) if (wordsHave(this.chain[j].closed, e.h)) a = j;
    if (a < 0 || this.restarts >= SL.sticky_max_restarts || this.sticky.size >= SL.sticky_max_keys) throw this._fallback(e, k, a < 0 ? null : a);
    // D5: the key becomes sticky and the build goes back to the cell that closed it
    this.sticky.add(e.h);
    this.restarts++;
    this.stats.restarts = this.restarts;
    this.rewind(a);
    // the sticky keys are part of the join carry (R14): the carry in of cell a is signed again
    await this.restick(a);
    return { restartFrom: a, hitCell: k };
  }

  /** back to the start of cell a: the chain before it, its carry in, the groups closed before it */
  rewind(a) {
    this.chain.length = a;
    this.carries.length = a + 1;
    this.closed = new H64Set();
    for (let j = 0; j < a; j++) this.closed.addAll(this.chain[j].closed);
  }

  /** the carry in of cell a with the sticky set of now (after a restart) */
  async restick(a) {
    const carry = decodeCarry(await this.carryBytes(a));
    carry.sticky = [...this.sticky];
    const c = encodeCarry(carry);
    this.carries[a] = { ...c, from: null };
  }

  _fallback(e, k, closedCell = null) {
    const err = new JoinSpanError(e.code === "join_pinned"
      ? "A join reference keeps recurring across the build's 6-hour slices, so they cannot be merged"
      : "A join reference recurs more than 10 minutes apart across the build's 6-hour slices", { code: e.code, hitCell: k, closedCell });
    err.fallback = true;
    return err;
  }

  /** the sentinels of the build's cells, in cell order */
  sentinels() { const out = []; for (const c of this.chain) for (const s of c.sentinels || []) out.push(s); return out; }

  /** the flush and the merge: the AggRun, or {restartFrom} (a trip at the flush) */
  async finalize() {
    const n = this.cells.length;
    let r;
    try {
      r = flushCarry(this.cfg, decodeCarry(await this.carryBytes(n)), { end: this.cells[n - 1].s1, i: n, J: this.J, sticky: this.sticky,
        closed: this.closed, shuffle: this.shuffle, sentinels: this.sentinels() });
    } catch (e) {
      if (!(e instanceof JoinSpanError)) throw e;
      return await this._trip(e, n);
    }
    const { x, parts, headTuples, ...fmeta } = r.partial;
    const enc = parts.map((q, p) => encodeTree({ normal: q.normal, heads: q.heads, x: x[p] }));
    const flush = { meta: fmeta, part: (p) => decodeTree(enc[p]), headTuples: () => new Map() };
    let view;
    try {
      view = await this.store.view(this.chain.map((c) => c.name), flush, this.cfg.partitions);
      this.view = view;
      const run = finalizeCells(this.cfg, view, { lazy: this.lazy });
      this.stats.corrupt += this.store.corrupt;
      this.store.corrupt = 0;
      await this.store.save().catch(() => {});
      return run;
    } catch (e) {
      // a stored block failed its check while merging (8.4): that entry is dropped and its cell
      // fetched (the cells after it are decided again: their carry in is the same)
      if (!(e instanceof CorruptError) || !Number.isInteger(e.cell)) throw e;
      view?.close(); this.view = null;
      await this.store._corrupt(this.chain[e.cell].name);
      this.rewind(e.cell);
      this.stats.corrupt += this.store.corrupt;
      this.store.corrupt = 0;
      return { restartFrom: e.cell, need: true };
    }
  }

  /** release the finalize view's file handles (after buildBaseline has walked the run) */
  close() { this.view?.close(); this.view = null; }

  /** the cells from k on that a build must fetch, predicted from the stored variants (10.2): a
   * cell with a variant whose carry in is the predicted one is not fetched, nor one that can be
   * rebased or that has any variant once the chain is no longer known (checked when reached:
   * a miss then fetches it) */
  predictFetch(from = 0) {
    const need = new Set();
    if (!this.cache?.reuse) { for (let k = from; k < this.cells.length; k++) need.add(k); return need; }
    let sig = this.carries[from]?.sig ?? null, sigJ = this.carries[from]?.sigJ ?? null;
    for (let k = from; k < this.cells.length; k++) {
      const cands = this.store.candidates(this._key(k), this._csig(k));
      const hit = sig !== null ? cands.find((e) => e.carryIn === sig) : null;
      if (hit) { sig = hit.carryOut; sigJ = hit.carryOutJ; this.store.inUse.add(hit.name); continue; }
      const rb = sigJ !== null ? cands.find((e) => e.carryInJ === sigJ) : null;
      if (rb) { sig = null; sigJ = rb.carryOutJ; this.store.inUse.add(rb.name); continue; }
      if (sig === null && cands.length) { sig = cands.length === 1 ? cands[0].carryOut : null; sigJ = cands.length === 1 ? cands[0].carryOutJ : null; continue; }
      need.add(k);
      sig = null; sigJ = null;
    }
    return need;
  }
}

/** cellBlocks with the closed and seen sets as words already */
function cellBlocksWith(partial, closedW, seenW, sentinels) { return cellBlocks(partial, { closed: closedW, seen: seenW, sentinels }); }

// ----------------------------------------------------------------------------- finalize

/** The merged, filtered, (start, entity)-sorted aggregates of one partition over the cells
 * (review R10): groups in cmpStr order, within a group by (cmpStr(entity), start), the one-shot's
 * emission order, NetGroupFilter's kept nets after the group's other aggregates */
export function mergedPartition(cfg, cellParts) {
  const byGroup = new Map();
  const add = (list) => {
    for (const [g, a] of list) {
      let l = byGroup.get(g);
      if (l === undefined) byGroup.set(g, l = []);
      l.push(a);
    }
  };
  for (const dp of cellParts) {
    add(dp.normal.aggs);
    for (const h of dp.heads.values()) add(h.aggs);
  }
  const aggs = [];
  const flt = new NetGroupFilter(cfg);
  for (const g of [...byGroup.keys()].sort(cmpStr)) {
    const list = byGroup.get(g).sort((a, b) => cmpStr(a.entity, b.entity) || num(a.start, b.start));
    for (const a of list) { const k = flt.feed(a); if (k !== null) aggs.push(k); }
    aggs.push(...flt.endGroup());
  }
  aggs.sort((a, b) => num(a.start, b.start) || cmpStr(a.entity, b.entity));
  return aggs;
}

/** reducePart's tail over merged aggregates: the partition output mergeOutputs takes */
export function partOutput(cfg, part, aggs, cellParts, purpose = "baseline") {
  const stats = {};
  const out = { part, aggs: [], sessions: 0, requests: 0, first: null, last: null, stats,
    thins: [], blocks: [], batch: null, first_use: null, site_via: new Map(), sources: new Map() };
  for (const dp of cellParts) {
    for (const bk of [dp.normal, ...dp.heads.values()]) {
      addStats(stats, bk.stats);
      out.requests += bk.requests;
      for (const [k, v] of bk.sources) out.sources.set(k, (out.sources.get(k) || 0) + v);
    }
  }
  const batch = new BatchAcc(cfg.popularity_cap);
  const fu = purpose === "baseline" ? new FirstUse(cfg.popularity_cap, cfg.popularity_keys) : null;
  for (const a of aggs) {
    const pr = projections(a, cfg);
    if (pr.thin !== null) out.thins.push(pr.thin);
    out.blocks.push(...pr.blocks);
    batch.add(a.kind, a.entity, pr.batch_routes, pr.batch_uas);
    if (fu !== null) for (const [t, k] of pr.first_use) fu.add(t, k, a.start, a.entity);
    for (const [site, via, total] of pr.site_via) {
      let c = out.site_via.get(site);
      if (c === undefined) out.site_via.set(site, c = [0, 0]);
      c[0] += via; c[1] += total;
    }
    out.first = out.first === null ? a.start : Math.min(out.first, a.start);
    out.last = out.last === null ? a.end : Math.max(out.last, a.end);
  }
  out.aggs = aggs.filter((a) => a.requests);
  out.sessions = out.aggs.length;
  out.batch = batch.stats();
  out.first_use = fu;
  out.thin = null;
  return out;
}

/**
 * The AggRun of the merged cells (6.8): `store` holds the cells in order and the flush partial
 * last. lazy: each partition's aggregates are decoded and merged again when iterated (pass 2),
 * so only one partition's aggregates are live while buildBaseline walks run.iterPart.
 */
export function finalizeCells(cfg, store, { lazy = true } = {}) {
  const P = cfg.partitions;
  const K = store.n;
  const partsOf = (p) => { const l = []; for (let k = 0; k < K; k++) l.push(store.part(k, p)); return l; };
  const outs = [];
  const xs = [];
  for (let p = 0; p < P; p++) {
    const dps = partsOf(p);
    const x = [];
    for (const dp of dps) for (const t of dp.x) x.push(t);
    xs.push(x);
    const aggs = mergedPartition(cfg, dps);
    const o = partOutput(cfg, p, aggs, dps);
    if (lazy) {
      const ns = o.sessions;
      o.aggs = { *[Symbol.iterator]() { yield* mergedPartition(cfg, partsOf(p)).filter((a) => a.requests); } };
      o.sessions = ns;
    }
    outs.push(o);
  }
  const res = mergeOutputs(outs, cfg, "baseline");
  // PlanBuilder order: the reduce counters (mergeOutputs), then MAP and JOIN, then the extras
  const stats = {};
  for (let k = 0; k < K; k++) {
    const m = store.meta(k);
    addStats(stats, m.mapStats);
    addStats(stats, m.joinStats);
    addStats(stats, m.prevJoinStats);
  }
  let episodes = [], signins = new Map(), artexX = null;
  if (xs.some((x) => x.length)) {
    const sp = new Shuffle();
    for (let p = 0; p < P; p++) for (const t of xs[p]) sp.add("x", p, t);
    const xm = new XMarks(cfg.marks_extra_max);
    [episodes, signins] = reduceExtras(sp, cfg, stats, xm);
    artexX = xm.toTuple();
  }
  for (const [k, v] of Object.entries(stats)) inc(res.parse_stats, k, v);
  res.episodes = episodes;
  res.signins = signins;
  res.artex_x = artexX;
  res.target = null;
  return new AggRun(cfg, res);
}


/**
 * File inputs in slices (design 6.10): the records of IR texts partitioned by the record time
 * the parser's window check reads (ir.rowTime), into the grid cells of the data's time range
 * (or the `cells` given). A stable partition: each cell keeps its records in input order. A row
 * outside the text's own window line is dropped as RecordReader drops it; a row whose time does
 * not parse goes to the first cell, where MAP drops it as the one-shot does (review R9). A
 * complete text's slice sentinel goes to the last cell.
 * → {cells, recs: [[record...] per cell]}
 */
export function partitionIr(texts, { cellS = CELL_S, cells = null } = {}) {
  const byCell = new Map();
  const untimed = [], sentinels = [];
  const it = new Interner();
  let lo = Infinity, hi = -Infinity;
  for (const text of Array.isArray(texts) ? texts : [texts]) {
    const rr = new RecordReader2(it, (rec, t) => {
      if (t === null) { untimed.push(rec); return; }
      const k = Math.floor(t / cellS);
      let l = byCell.get(k);
      if (l === undefined) byCell.set(k, l = []);
      l.push(rec);
      if (t < lo) lo = t;
      if (t > hi) hi = t;
    }, (rec) => sentinels.push(rec));
    rr.push(text);
    rr.end();
  }
  if (cells === null) {
    if (lo === Infinity) { lo = SL.seq_epoch; hi = SL.seq_epoch; }
    cells = gridCells(Math.floor(lo / cellS) * cellS, (Math.floor(hi / cellS) + 1) * cellS, cellS);
  }
  const recs = cells.map(() => []);
  const keys = [...byCell.keys()].sort((a, b) => a - b);
  for (const k of keys) {
    for (const rec of byCell.get(k)) {
      const t = rec.__t;
      delete rec.__t;
      let c = 0;
      while (c + 1 < cells.length && t >= cells[c].s1) c++;
      recs[c].push(rec);
    }
  }
  recs[0].unshift(...untimed);
  recs[recs.length - 1].push(...sentinels);
  return { cells, recs };
}

/** RecordReader's row path (the text's window line applied) with each record's row time */
class RecordReader2 {
  constructor(it, onRecord, onSentinel) {
    let filter = null;
    const r = this.reader = new IrReader((row) => {
      filter ??= makeRowFilter({ meta: r.meta });
      if (!filter(row)) return;
      const rec = recordOf(row, it);
      if (rec === null) return;
      const t = rowTime(row);
      if (t !== null) Object.defineProperty(rec, "__t", { value: t, enumerable: false, configurable: true });
      onRecord(rec, t);
    });
    this.onSentinel = onSentinel;
  }
  push(text) { this.reader.push(text); }
  end() {
    this.reader.end();
    if (this.reader.complete) this.onSentinel({ category: SLICE_CATEGORY, [CISA_KEY]: this.reader.endTag });
  }
}

/**
 * A sliced build of records already partitioned by cell (tests, tools/sliced_dump.mjs, the
 * Data view never): the restarts handled, the one-shot over the same records in cell order when
 * the guard falls back (unless oneshot: false). With a cache (cacheInputs) and a store, cells
 * are reused or rebased where the store allows (`fetch` counts the cells whose records were fed).
 * → {run, build, fallback: null | code, fed: [cell indices]}
 */
export async function buildSlicedRecords(cfg, cells, recs, { store = null, J = null, shuffle = {}, lazy = true, oneshot = true, progress = null, cache = null,
  sentinels = null } = {}) {
  const build = new SlicedBuild(cfg, cells, { store, J, shuffle, lazy, cache });
  const fed = [];
  // the slice-end records of file inputs (partitionIr puts them in the last cell) are fed at
  // the flush, as a Splunk build feeds them
  const sent = cells.map(() => []);
  const rs = recs.map((l, k) => {
    if (sentinels) return l;
    const keep = [];
    for (const r of l) { if (r && r.category === SLICE_CATEGORY) sent[k].push(r); else keep.push(r); }
    return keep;
  });
  if (sentinels) for (let k = 0; k < cells.length; k++) sent[k] = sentinels[k] || [];
  try {
    let k = 0;
    for (;;) {
      while (k < cells.length) {
        if (cache && (await build.decide(k))) { progress?.({ cell: k, how: build.chain[k].how }); k++; continue; }
        const bb = await build.builder(k);
        for (const rec of rs[k]) { bb.b.add(rec); bb.fb?.add(rec); }
        fed.push(k);
        const r = await build.end(k, bb, sent[k]);
        if (progress) progress({ cell: k, restart: r ? r.restartFrom : null });
        k = r ? r.restartFrom : k + 1;
      }
      const fin = await build.finalize();
      if (fin instanceof AggRun) return { run: fin, build, fallback: null, fed };
      k = fin.restartFrom;
    }
  } catch (e) {
    if (!(e instanceof JoinSpanError && e.fallback) || !oneshot) throw e;
    const pb = new PlanBuilder(cfg, { purpose: "baseline" });
    for (const l of rs) for (const rec of l) pb.add(rec);
    for (const l of sent) for (const rec of l) pb.add({ ...rec });
    return { run: pb.finish(), build, fallback: e.code, fed };
  }
}

/** A restart of a sliced Splunk build (engine/index.js buildBaseline catches it): after a
 * join-span trip (`from`: the cell that closed the key), or when a cell that was to be reused
 * must be fetched after all (need: true). The sink's fetchSet then says which cells to fetch. */
export class CellRestart extends Error {
  constructor(from, { need = false } = {}) { super("sliced build: restart"); this.name = "CellRestart"; this.from = from; this.need = need; }
}

/**
 * The consumer of a baseline fetch (engine/index.js ingest; design 6.5, 9, 10): setPlan(plan)
 * picks the sliced build when the plan has cells (every Splunk baseline, D10), else the one-shot
 * PlanBuilder. With a cache (options.cacheFor(plan) -> {store, cache}) the stored cells decide
 * which cells are fetched (fetchSet; the fetch plan's slices of the other cells are left out).
 * slice(s) before each text routes its records to the builder of s.cell, finishing (or reusing)
 * the cells before it; sliceEnd(s, r) records a complete slice's end tag for the flush;
 * checkpoint/restore act on the head slice's cell. finish() -> the AggRun; a join-span trip or
 * a cell that has to be fetched after all throws CellRestart (the caller fetches the cells of
 * fetchSet from its `from` again); a trip beyond the sticky bounds throws a JoinSpanError with
 * fallback = true (the caller runs the one-shot).
 *   onCell(k, {how, name, records}) after each cell is decided (the job step, progress)
 */
export class BaselineSink {
  constructor(cfg, { purpose = "baseline", progress = null, oneshot = false, shuffle = {}, lazy = true, cacheFor = null, onCell = null, onWarn = null, beforeFinalize = null } = {}) {
    this.cfg = cfg; this.purpose = purpose; this.progress = progress; this.forceOneshot = oneshot || purpose !== "baseline";
    this.shuffle = shuffle; this.lazy = lazy; this.cacheFor = cacheFor; this.onCell = onCell; this.onWarn = onWarn; this.beforeFinalize = beforeFinalize;
    this.pb = null; this.build = null; this.cur = -1; this.bb = null; this.sent = [];
    this.n = 0; this.plan = null; this.fetchedPlan = null; this.fetchSet = null;
  }
  get sliced() { return this.build !== null; }
  async setPlan(plan) {
    if (this.plan !== null) return;
    this.plan = plan;
    if (!this.forceOneshot && Array.isArray(plan?.cells) && plan.cells.length) {
      const c = this.cacheFor ? await this.cacheFor(plan) : null;
      this.build = new SlicedBuild(this.cfg, plan.cells, { shuffle: this.shuffle, lazy: this.lazy, store: c?.store || null, cache: c?.cache || null, onWarn: this.onWarn });
      this.fetchSet = this.build.predictFetch(0);
    } else this.pb = new PlanBuilder(this.cfg, { purpose: this.purpose, progress: this.progress });
  }
  /** the fetch plan's slices: those of the cells to fetch */
  slicesToFetch(plan) { return this.build === null ? plan.slices : plan.slices.filter((s) => this.fetchSet.has(s.cell)); }
  _one() { if (this.plan === null) { this.plan = false; this.pb = new PlanBuilder(this.cfg, { purpose: this.purpose, progress: this.progress }); } }
  /** the cells from `k` on are decided again: after a join-span trip every cell from k that the
   * store cannot give (predicted again: the sticky key changed the carry), or, when cell k has to
   * be fetched after all (need), k and the cells that were to be fetched after it */
  resumeFrom(k, { need = false } = {}) {
    this.cur = k - 1; this.bb = null; this.sent = [];
    this.n = 0;
    for (let j = 0; j < Math.min(k, this.build.chain.length); j++) this.n += this.build.chain[j].records || 0;
    this.fetchSet = need ? new Set([k, ...[...this.fetchSet].filter((j) => j > k)]) : this.build.predictFetch(k);
  }
  /** decide every cell up to k (k = cells: all of them): a cell of fetchSet gets its builder
   * (finished when the next cell starts), any other is reused or rebased, or restarts the fetch */
  async _to(k) {
    const bd = this.build, n = bd.cells.length;
    for (;;) {
      if (this.bb !== null && this.cur < k) {
        const r = await bd.end(this.cur, this.bb, this.sent);
        const done = this.cur;
        this.bb = null; this.sent = [];
        if (r) throw new CellRestart(r.restartFrom);
        await this._cellStep(done);
      }
      if (this.cur >= k || this.cur + 1 >= n) break;
      this.cur++;
      if (this.fetchSet.has(this.cur)) { this.bb = await bd.builder(this.cur); continue; }
      const how = await bd.decide(this.cur);
      if (how === null) { const at = this.cur; this.cur--; throw new CellRestart(at, { need: true }); }
      await this._cellStep(this.cur);
    }
  }
  async _cellStep(k) {
    const bd = this.build, e = bd.chain[k];
    if (this.onCell) await this.onCell(k, { how: e?.how || "built", records: e?.records || 0, sessions: e?.sessions || 0,
      closedKeys: bd.closed.size ?? null, carryRows: bd.stats.lastCarryRows ?? null });
    // progress sub.build (design 13): numbers and fixed words only; no stage switch (the fetch runs on)
    const st = bd.stats;
    this.progress?.({ quiet: true, sub: { build: { mode: "sliced", store: bd.store.kind, cells: [k + 1, bd.cells.length],
      cell: { i: k, s0: bd.cells[k].s0, s1: bd.cells[k].s1, sub: bd.cells[k].sub || null }, reused: st.reused, rebased: st.rebased,
      fetched: st.built, redone: st.corrupt, variants: st.fresh, sticky: bd.sticky.size, restarts: st.restarts,
      cacheMB: Math.round(bd.store.bytesWritten / 2 ** 20), carry: { rows: st.lastCarryRows ?? 0 },
      keptH: bd.store.kind === "opfs" && Number.isFinite(bd.store.ttlS) ? Math.round(bd.store.ttlS / 3600) : null, cellS: CELL_S, phase: "cells" } } });
  }
  async slice(s) {
    this._one();
    if (this.build === null) return;
    const k = Number.isInteger(s?.cell) ? s.cell : this.cur < 0 ? 0 : this.cur;
    if (k < this.cur) throw new Error("sliced build: a slice of an earlier cell after a later one");
    await this._to(k);
  }
  /** a slice was handed on completely: its end tag (cisa_slices_* at the flush) */
  async sliceEnd(s, { complete = true, endTag = "" } = {}) {
    if (this.build === null || !complete) return;
    if (Number.isInteger(s?.cell) && s.cell > this.cur) await this._to(s.cell);
    this.sent.push({ category: SLICE_CATEGORY, [CISA_KEY]: endTag || "" });
  }
  add(rec) {
    this._one();
    this.n++;
    if (this.build === null) { this.pb.add(rec); return; }
    if (this.bb === null) throw new Error("sliced build: a record outside a fetched cell");
    this.bb.b.add(rec);
    this.bb.fb?.add(rec);
  }
  /** a slice-end record of the one-shot (the sliced build has sliceEnd) */
  sentinel(rec) {
    this._one();
    if (this.build === null) this.pb.add(rec);
  }
  get records() { return this.build === null ? (this.pb ? this.pb.records : 0) : this.n; }
  async checkpoint(s = null) {
    this._one();
    if (this.build === null) return { pb: this.pb.checkpoint() };
    if (s) await this.slice(s);
    return { cell: this.cur, cp: this.bb.b.checkpoint(), fcp: this.bb.fb ? this.bb.fb.checkpoint() : null, n: this.n, sent: this.sent.length };
  }
  restore(m) {
    if (this.build === null) { this.pb.restore(m.pb); return; }
    if (m.cell !== this.cur || this.bb === null) throw new Error("sliced build: restore of another cell");
    this.bb.b.restore(m.cp);
    if (m.fcp && this.bb.fb) this.bb.fb.restore(m.fcp);
    this.n = m.n;
    this.sent.length = m.sent;
  }
  async _finishCells() {
    const n = this.build.cells.length;
    await this._to(n);
    this.cur = n;
    // the merge's memory check with the real session count (design 5.4: mem_finalize)
    if (this.beforeFinalize) await this.beforeFinalize(this.build.chain.reduce((a, e) => a + (e.sessions || 0), 0));
    const fin = await this.build.finalize();
    if (!(fin instanceof AggRun)) throw new CellRestart(fin.restartFrom, { need: !!fin.need });
    return fin;
  }
  async finish() { this._one(); return this.build === null ? this.pb.finish() : this._finishCells(); }
  async finishAsync(tick) { this._one(); if (this.build === null) return this.pb.finishAsync(tick); await tick(); return this._finishCells(); }
}
