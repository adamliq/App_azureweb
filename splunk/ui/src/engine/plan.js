// parallel.py: MAP -> T-JOIN -> B-JOIN -> X-REDUCE -> REDUCE -> parent merge (DESIGN.md
// section 2.3), run in memory. Every shuffle record keeps the Python tuple layout and is sorted
// in the same tuple order; Python's seq (chunk, line, item) is the record's global index here,
// which orders the same way. The result is an AggRun: the parts (one per partition, sorted by
// (start, entity)) and the merged projections, with the cross-session marks applied on
// iteration.

import { countFields } from "./xmetrics.js";
import { crc } from "./hash.js";
import { parseRecord, inc } from "./parser.js";
import { Enricher } from "./enrich.js";
import { premark, joinKey, bFact, joinTGroup, joinBGroup, applyPatch, patchOf, rid2Target } from "./correlate.js";
import { views, viewOf, Sessionizer } from "./sessionize.js";
import { accFactory, NetGroupFilter, projections, distributedMarks, BlockIndex, applyMarks }
  from "./aggregate.js";
import { BatchAcc, BatchStats } from "./fingerprint.js";
import { FirstUse } from "./baseline.js";
import { episodeKey, reduceEvents } from "./extras.js";
import { XMarks } from "./artex.js";
import { cmpStr } from "./pystr.js";
import { thinAdd, thinSorted, signinsCapped } from "./ipstats.js";
import { CShuffle } from "./compact.js";

const num = (a, b) => (a < b ? -1 : a > b ? 1 : 0);

/** (key, ts, id, seq, rank) order of the t and b shuffles */
export function cmpJoin(a, b) {
  return cmpStr(a[0], b[0]) || num(a[1], b[1]) || cmpStr(a[2], b[2]) || num(a[3], b[3]) || num(a[4], b[4]);
}

/** seq of the p shuffle: a record's global index; a patch's -1 (Python's ()), an origin_rid2
 * patch's [1, APIM ts, APIM id] (Python's (1, ts, id): after the row's own patch, APIM rows of
 * one reference in (ts, id) order) */
export function cmpSeq(a, b) {
  const x = typeof a === "number", y = typeof b === "number";
  if (x && y) return num(a, b);
  if (x) return -1;
  if (y) return 1;
  return num(a[0], b[0]) || num(a[1], b[1]) || cmpStr(a[2], b[2]);
}

/** (group, entity, ts, id, rank, seq, kind) order of the p shuffle */
export function cmpP(a, b) {
  return cmpStr(a[0], b[0]) || cmpStr(a[1], b[1]) || num(a[2], b[2]) || cmpStr(a[3], b[3]) ||
    num(a[4], b[4]) || cmpSeq(a[5], b[5]) || cmpStr(a[6] ? a[6][1] : "", b[6] ? b[6][1] : "");
}

/** (episode key, ts, id, seq) order of the x shuffle */
export function cmpX(a, b) {
  return cmpStr(a[0], b[0]) || num(a[1], b[1]) || cmpStr(a[2], b[2]) || num(a[3], b[3]);
}

/** The plain shuffle: whole tuples (WP_COMPACT = 0, tests only; engine/compact.js CShuffle is
 * the one every PlanBuilder uses) */
export class Shuffle {
  constructor() { this.dest = { t: new Map(), b: new Map(), p: new Map(), x: new Map() }; }
  add(stage, dest, rec) {
    const m = this.dest[stage];
    let l = m.get(dest);
    if (l === undefined) m.set(dest, l = []);
    l.push(rec);
  }
  /** the records of one stage destination, sorted, and dropped from the shuffle */
  take(stage, dest, cmp) {
    const m = this.dest[stage];
    const l = m.get(dest);
    m.delete(dest);
    return l ? l.sort(cmp) : null;
  }
  releaseJoin() { return false; }
  /** the length of every list (see CShuffle.mark) */
  mark() {
    const out = {};
    for (const [st, m] of Object.entries(this.dest)) out[st] = new Map([...m].map(([d, l]) => [d, l.length]));
    return out;
  }
  undo(mk) {
    for (const [st, m] of Object.entries(this.dest)) {
      for (const [d, l] of [...m]) {
        const n = mk[st].get(d);
        if (n === undefined) m.delete(d); else l.length = n;
      }
    }
  }
}

/** The shuffle of a PlanBuilder: compact unless globalThis.WP_COMPACT === 0 (tests). `opts` go
 * to CShuffle (tests: small pages and chunks) */
export function newShuffle(opts = {}) {
  return globalThis.WP_COMPACT === 0 ? new Shuffle() : new CShuffle({ cmpP, cmpJoin, ...opts });
}

/**
 * parallel._emit_views. With a target (engine/target.js, splunk/DESIGN.md 22.4) only the views
 * the target keeps are emitted; the primary flag and peers stay those of the full view list, and
 * the counters go to `stats`. Join facts (emitFact) always see every view.
 */
export function emitViews(sp, r, seq, cfg, vs = null, target = null, stats = null) {
  if (vs === null) vs = views(r, cfg);
  if (!vs.length) return;
  let keep = null;
  if (target !== null) {
    keep = new Set();
    for (let i = 0; i < vs.length; i++) if (target.keep(vs[i])) keep.add(i);
    if (keep.size) inc(stats, "target_requests");
    else {
      inc(stats, "target_other_requests");
      if (target.claims(r)) inc(stats, "target_claimed_requests");
      return;
    }
  }
  if (stats !== null) countFields(inc, stats, r);   // telemetry of the requests analysed
  const n = cfg.partitions;
  for (let i = 0; i < vs.length; i++) {
    if (keep !== null && !keep.has(i)) continue;
    const v = vs[i];
    sp.add("p", crc(v.group) % n, [v.group, v.entity, r.ts, r.id, 1, seq,
      [r, v.kind, v.display, v.target, v.peers, i === 0]]);
  }
}

export function emitFact(sp, r, cfg, seq, vs, front = null) {
  const v = vs.length ? vs[0] : null;
  const f = bFact(r, cfg, v ? v.group : "", v ? v.entity : "");
  if (f !== null) {
    if (front !== null) f.front = front;
    sp.add("b", crc(f.key) % cfg.join_shards, [f.key, f.ts, f.id, seq, 1, f]);
  }
}

/** the runs of equal keys (rec[0]) of sorted tuples, one group at a time (a generator: the
 * compact shuffle decodes its tuples lazily, so only the group being joined is held) */
export function* groupsOf(recs) {
  let key = null, cur = [];
  for (const rec of recs) {
    if (rec[0] !== key) {
      if (cur.length) yield cur;
      key = rec[0]; cur = [];
    }
    cur.push(rec);
  }
  if (cur.length) yield cur;
}

/** MAP, one record at a time: `seq` is the record's global index in input order */
export class Mapper {
  constructor(cfg, sp, stats, target = null) {
    this.cfg = cfg; this.sp = sp; this.stats = stats; this.target = target;
    this.enr = new Enricher(cfg);
    this.seq = -1;
  }

  add(rec) {
    const cfg = this.cfg, sp = this.sp, stats = this.stats;
    const seq = ++this.seq;
    const it = parseRecord(rec, cfg, stats);
    if (it === null || it === undefined) return;
    if (it.kind === "waf") {
      const k = joinKey(it);
      sp.add("t", crc(k) % cfg.join_shards, [k, it.ts, it.id, seq, 0, it]);
      return;
    }
    if (it.kind !== "web") {
      inc(stats, "extras_" + it.source);
      const k = episodeKey(it);
      sp.add("x", crc(k) % cfg.partitions, [k, it.ts, it.id, seq, it]);
      return;
    }
    const r = this.enr.apply(premark(it, cfg));
    const k = joinKey(r);
    if (k) {
      sp.add(k[0] === "b" ? "b" : "t", crc(k) % cfg.join_shards, [k, r.ts, r.id, seq, 0, r]);
    } else {
      const vs = views(r, cfg);
      emitViews(sp, r, seq, cfg, vs, this.target, stats);
      if (r.category === "apim") emitFact(sp, r, cfg, seq, vs);
    }
  }
}

export function tJoin(sp, cfg, shard, stats, target = null) {
  const recs = sp.take("t", shard, cmpJoin);
  if (!recs) return;
  for (const grp of groupsOf(recs)) {
    const items = grp.map((x) => x[5]);
    const seqs = new Map();
    for (const x of grp) if (!seqs.has(x[2])) seqs.set(x[2], x[3]);
    const first = grp[0][3];
    const rows = joinTGroup(items, cfg, stats);
    // DESIGN.md 27.3: the Front Door row of an exact APIM join, whose primary view the APIM
    // fact's origin_rid2 patch targets
    const fronts = new Map();
    for (const r of rows) if (r.tracking_ref && rid2Target(r)) fronts.set(r.tracking_ref, r);
    for (const r of rows) {
      const seq = seqs.has(r.id) ? seqs.get(r.id) : first;
      const vs = views(r, cfg);
      emitViews(sp, r, seq, cfg, vs, target, stats);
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

export function bJoin(sp, cfg, shard, stats, target = null) {
  const recs = sp.take("b", shard, cmpJoin);
  if (!recs) return;
  const n = cfg.partitions;
  for (const grp of groupsOf(recs)) {
    const seqs = new Map();
    const items = grp.map((x) => {
      if (x[4] === 1) return x[5];
      if (!seqs.has(x[2])) seqs.set(x[2], x[3]);
      return x[5];
    });
    for (const x of joinBGroup(items, cfg, stats)) {
      if (x.kind === "patch") {
        const fr = x.front;
        if (fr) x.front = null;
        sp.add("p", crc(x.group) % n, [x.group, x.entity, x.ts, x.id, 0, -1, null, x]);
        if (fr && x.origin_rid) {
          // DESIGN.md 27.3: the App Service an exactly joined APIM request reached, onto its
          // Front Door row
          const [g, ent, fts, fid] = fr;
          sp.add("p", crc(g) % n, [g, ent, fts, fid, 0, [1, x.ts, x.id], null, patchOf(g, ent, fts, fid, 0, "", x.origin_rid, true)]);
        }
      } else {
        const seq = seqs.has(x.id) ? seqs.get(x.id) : -1;
        seqs.delete(x.id);
        emitViews(sp, x, seq, cfg, null, target, stats);
      }
    }
  }
}

export function reduceExtras(sp, cfg, stats, xm = null) {
  let eps = [];
  // the sign-in tally of every aad_signin episode (splunk/DESIGN.md 23.3), summed over the
  // partitions
  const signins = new Map();
  for (let p = 0; p < cfg.partitions; p++) {
    const recs = sp.take("x", p, cmpX);
    if (!recs) continue;
    const st = {};
    const si = new Map();
    const px = new XMarks(cfg.marks_extra_max);
    eps.push(...reduceEvents(recs.map((x) => x[4]), cfg, st, { presorted: true, signins: si, marks: px }));
    if (xm !== null) xm.mergeTuple(px.toTuple());
    for (const [k, v] of Object.entries(st)) inc(stats, k, v);
    for (const [ip, [f, o]] of si) {
      const c = signins.get(ip);
      if (c === undefined) signins.set(ip, [f, o]);
      else { c[0] += f; c[1] += o; }
    }
  }
  eps.sort((a, b) => num(a.first, b.first) || cmpStr(a.key, b.key));
  if (eps.length > cfg.extras_max_events) {
    inc(stats, "extras_truncated", eps.length - cfg.extras_max_events);
    eps = eps.slice(0, cfg.extras_max_events);
  }
  const [kept, cut] = signinsCapped(signins);
  if (cut) inc(stats, "ips_signin_truncated", cut);
  return [eps, kept];
}

export function reducePart(sp, cfg, part, purpose) {
  const stats = {};
  const out = { part, aggs: [], sessions: 0, requests: 0, first: null, last: null, stats,
    thins: [], blocks: [], batch: null, first_use: null, site_via: new Map(), sources: new Map() };
  // ip: sessions dropped under min_events_ip, tallied per address (splunk/DESIGN.md 23.3)
  const thin = purpose === "detect" ? new Map() : null;
  const sz = new Sessionizer(cfg, accFactory(cfg), thin !== null ? (acc) => thinAdd(thin, acc) : null);
  let aggs = [];
  const flt = new NetGroupFilter(cfg);
  const batch = new BatchAcc(cfg.popularity_cap);
  const fu = purpose === "baseline" ? new FirstUse(cfg.popularity_cap, cfg.popularity_keys) : null;
  const emit = (sessions) => {
    for (const s of sessions) {
      const kept = flt.feed(s.finish(cfg));
      if (kept !== null) aggs.push(kept);
    }
  };
  const recs = sp.take("p", part, cmpP) || [];
  let group = null, prev = null, requests = 0;
  const patches = [];        // [entity, ts, id, patch] just before their target, in seq order
  const orphans = () => {
    // an origin_rid2 patch whose front view was not emitted (targeted runs) is not counted
    // (Python's Counter += 0 keeps the key: so does inc)
    inc(stats, "patch_orphans", patches.filter((x) => !x[3].rid2_only).length);
    patches.length = 0;
  };
  for (const rec of recs) {
    const [g, ent, ts, rid, rank] = rec;
    if (rank === 0) {
      if (patches.length && !(patches[0][0] === ent && patches[0][1] === ts && patches[0][2] === rid)) orphans();
      patches.push([ent, ts, rid, rec[7]]);
      continue;
    }
    if (g !== group) {
      emit(sz.close());
      aggs.push(...flt.endGroup());
      group = g;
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
      requests++;
      out.sources.set(r.category, (out.sources.get(r.category) || 0) + 1);
    }
    const closed = sz.feedOne(viewOf(kind, ent, display, target, g, peers), r);
    if (closed !== null) emit([closed]);
  }
  if (patches.length) orphans();
  emit(sz.close());
  aggs.push(...flt.endGroup());
  aggs.sort((a, b) => num(a.start, b.start) || cmpStr(a.entity, b.entity));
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
  out.requests = requests;
  out.batch = batch.stats();
  out.first_use = fu;
  out.thin = thin !== null ? thinSorted(thin) : null;
  return out;
}

/** The result of the plan: parts in partition order, merged projections */
export class AggRun {
  constructor(cfg, res) { this.cfg = cfg; Object.assign(this, res); }
  /** every aggregate, merged by (start, entity) over the parts, marks applied */
  *[Symbol.iterator]() {
    const all = [];
    for (const p of this.parts) for (const a of p) all.push(a);
    all.sort((a, b) => num(a.start, b.start) || cmpStr(a.entity, b.entity));
    for (const a of all) yield applyMarks(a, this.marks, this.blocks, this.cfg);
  }
  *iterPart(part) {
    for (const a of part) yield applyMarks(a, this.marks, this.blocks, this.cfg);
  }
}

/** parallel.merge_outputs */
export function mergeOutputs(outs, cfg, purpose) {
  const stats = {};
  const thins = [];
  const blocks = new BlockIndex();
  const batch = new BatchStats(new Map(), new Map(), cfg.popularity_cap);
  const fu = purpose === "baseline" ? new FirstUse(cfg.popularity_cap, cfg.popularity_keys) : null;
  const siteVia = new Map();
  const sources = new Map();
  let first = null, last = null;
  for (const o of outs) {
    for (const [k, v] of Object.entries(o.stats)) inc(stats, k, v);
    thins.push(...o.thins);
    for (const b of o.blocks) blocks.add(b);
    if (o.batch) batch.merge(o.batch);
    if (fu !== null && o.first_use) fu.merge(o.first_use);
    for (const [s, [v, t]] of o.site_via) {
      let c = siteVia.get(s);
      if (c === undefined) siteVia.set(s, c = [0, 0]);
      c[0] += v; c[1] += t;
    }
    for (const [k, n] of o.sources) sources.set(k, (sources.get(k) || 0) + n);
    if (o.first !== null) {
      first = first === null ? o.first : Math.min(first, o.first);
      last = last === null ? o.last : Math.max(last, o.last);
    }
  }
  thins.sort((a, b) => num(a.start, b.start) || cmpStr(a.session_id, b.session_id));
  const marks = new Map();
  for (const [sid, d] of distributedMarks(thins, cfg)) marks.set(sid, { distributed: d });
  let sessions = 0, requests = 0;
  for (const o of outs) { sessions += o.sessions; requests += o.requests; }
  // the thin tallies of every partition, address order within each (one Map: an address's
  // sessions all sit in one partition)
  const thin = new Map();
  for (const o of outs) if (o.thin) for (const [ip, t] of o.thin) if (!thin.has(ip)) thin.set(ip, t);
  return { parts: outs.filter((o) => o.sessions).map((o) => o.aggs), sessions, requests,
    window: first !== null ? [first, last] : null, parse_stats: stats, marks, blocks, batch,
    first_use: fu, site_via: new Map([...siteVia].sort((a, b) => cmpStr(a[0], b[0]))), sources,
    episodes: [], thin, signins: new Map() };
}

/**
 * engine.aggs_from_paths over flat records (parser input), in memory, fed one record at a time
 * so the records need not be held (the streaming ingest of engine/index.js parses IR chunks
 * straight into add()). `purpose`: "detect" | "baseline"; `progress(stage)`: optional.
 *
 *   const pb = new PlanBuilder(cfg, { purpose });  for (const rec of ...) pb.add(rec);  pb.finish()
 */
export class PlanBuilder {
  constructor(cfg, { purpose = "detect", progress = null, target = null, shuffle = null } = {}) {
    if (target !== null && purpose === "baseline") throw new Error("a baseline run takes no target");
    this.cfg = cfg; this.purpose = purpose;
    this.target = target;
    this.step = progress || (() => {});
    // `shuffle`: CShuffle options, or a shuffle itself (tests: a tee of both)
    this.sp = shuffle && typeof shuffle.add === "function" ? shuffle : newShuffle(shuffle || {});
    this.stats = {};
    this.mapper = new Mapper(cfg, this.sp, this.stats, target);
    this.done = false;
  }

  /** MAP one flat record (input order) */
  add(rec) { this.mapper.add(rec); }

  /** how many records were added */
  get records() { return this.mapper.seq + 1; }

  /** a checkpoint of MAP (0.1.9 design 4): the shuffle's list lengths, the record count and the
   * counters, so the records of a streamed slice that is retried can be taken back (restore) */
  checkpoint() {
    if (this.done) throw new Error("PlanBuilder: checkpoint after finish");
    return { sp: this.sp.mark(), seq: this.mapper.seq, stats: structuredClone(this.stats) };
  }
  restore(cp) {
    if (this.done) throw new Error("PlanBuilder: restore after finish");
    this.sp.undo(cp.sp);
    this.mapper.seq = cp.seq;
    for (const k of Object.keys(this.stats)) delete this.stats[k];
    Object.assign(this.stats, structuredClone(cp.stats));
  }

  /** JOIN, REDUCE and the parent merge: the AggRun */
  finish() {
    const it = this._steps();
    let r = it.next();
    while (!r.done) r = it.next();
    return r.value;
  }

  /** finish(), yielding to the event loop between join shards and partitions (`tick()` returns
   * a promise; compute/sched.js Ticker.maybe): the same result, without one task of seconds on
   * the page-thread rung, and with cancel and freeze seen between the units. */
  async finishAsync(tick) {
    const it = this._steps();
    let r = it.next();
    while (!r.done) { await tick(); r = it.next(); }
    return r.value;
  }

  *_steps() {
    if (this.done) throw new Error("PlanBuilder.finish called twice");
    this.done = true;
    const { cfg, stats, step, purpose, target } = this;
    let sp = this.sp;
    // progress (DESIGN.md 8.4): MAP ran while the records arrived; its count closes the stage
    step({ stage: "map", unit: "records", done: this.records });
    step({ stage: "join", total: 2 * cfg.join_shards, unit: "shards", done: 0 });
    for (let s = 0; s < cfg.join_shards; s++) { tJoin(sp, cfg, s, stats, target); step({ stage: "join", inc: 1 }); yield; }
    for (let s = 0; s < cfg.join_shards; s++) { bJoin(sp, cfg, s, stats, target); step({ stage: "join", inc: 1 }); yield; }
    // 0.1.9 (design 3.4): every t and b list is taken: their record store goes
    sp.releaseJoin();
    let episodes = [], signins = new Map(), artexX = null;
    if (sp.dest.x.size) {
      step("extras");
      const xm = new XMarks(cfg.marks_extra_max);
      [episodes, signins] = reduceExtras(sp, cfg, stats, xm);
      artexX = xm.toTuple();
      yield;
    }
    step({ stage: "reduce", total: cfg.partitions, unit: "partitions", done: 0 });
    const outs = [];
    for (let p = 0; p < cfg.partitions; p++) {
      outs.push(reducePart(sp, cfg, p, purpose));
      const n = outs[p]?.sessions;
      step({ stage: "reduce", inc: 1, ...(typeof n === "number" ? { count: { sessions: n } } : {}) });
      yield;
    }
    // the shuffle is empty now: drop it (its record pages and string table) before the merge,
    // while this PlanBuilder is still referenced
    sp = null; this.sp = null; this.mapper.sp = null;
    step("cross");
    const res = mergeOutputs(outs, cfg, purpose);
    for (const [k, v] of Object.entries(stats)) inc(res.parse_stats, k, v);
    res.episodes = episodes;
    res.signins = signins;
    res.artex_x = artexX;
    res.target = target;
    return new AggRun(cfg, res);
  }
}

/**
 * engine.aggs_from_paths over flat records (parser input), in memory.
 * `records`: iterable of plain record objects in input order. `purpose`: "detect" | "baseline".
 * `progress(stage)`: optional callback. `target`: an engine/target.js Target (detect only).
 */
export function runPlan(records, cfg, { purpose = "detect", progress = null, target = null } = {}) {
  const pb = new PlanBuilder(cfg, { purpose, progress, target });
  for (const rec of records) pb.add(rec);
  return pb.finish();
}
