// engine.py: aggregates -> fingerprints -> vectors -> OUTLIER and CLUSTER detection, the
// in-memory state and tuning (DESIGN.md section 12), with the pattern layers (patternrun.js)
// plugged in where the Python engine plugs them in.
//
// The Python engine spills between passes and runs partitions in a pool; here every pass runs
// in memory over the same records in the same order, so the results are the same: baseline
// sessions are fingerprinted in (start, entity) order per partition against the history before
// them (store-wide popularity read as of each session from FirstUse), stop tokens come from
// the document frequencies, rows go to the store in (start, entity) order; detect fingerprints
// every live session against the state, scores unique query vectors with the store's batch
// search and links eligible sessions into clusters.

import { cmpStr } from "./pystr.js";
import { pyRound } from "./pyfmt.js";
import { isoZ } from "./pytime.js";
import { subnetOf } from "./net.js";
import { WEBPRINT_VERSION } from "./config.js";
import { Enricher } from "./enrich.js";
import { ProfileStore, fromAggsFirstUse } from "./baseline.js";
import { BatchStats, Fingerprint, fingerprintAgg, docFreq, learnStopTokens, signalToDict } from "./fingerprint.js";
import { HashingEmbedder, dot, percentile } from "./embed.js";
import { EDGE_FIELDS } from "./aggregate.js";
import { signalIds } from "./catalogue.js";
import { heuristicRisk, cisaCorroborated, attackOutcome, verdictOf } from "./analyst.js";
import * as classify from "./classify.js";
import * as react from "./react.js";
import * as RU from "./rollup.js";
import * as IPS from "./ipstats.js";
import * as cisa from "./cisa.js";
import * as xmetrics from "./xmetrics.js";
import * as traffic from "./traffic.js";
import * as artex from "./artex.js";
import * as M from "./marks.js";
import { PyRandom } from "./pyrandom.js";
import { SparseStore, takeCsr, normCsr } from "../vdb/store.js";
import { scoreRow } from "../vdb/links.js";

export const DIM = 2048;
export const DETAIL_INLINE_MAX = 10_000;
export const EDGES_REPORTED = 25;
export const CLUSTER_ENTITIES_SHOWN = 20;

const num = (a, b) => (a < b ? -1 : a > b ? 1 : 0);
const byStartEntity = (a, b) => num(a.start, b.start) || cmpStr(a.entity, b.entity);

/** The pattern layers, registered by patternrun.js (null: the engine runs without them) */
let PATTERNS = null;
export function setPatternLayer(api) { PATTERNS = api; }

/** The engine state (State in engine.py), in memory */
export class State {
  constructor(cfg, profiles, store, stopTokens = [], patterns = null) {
    this.cfg = cfg;
    this.profiles = profiles;
    this.store = store;
    this.stop_tokens = stopTokens;
    this.patterns = patterns;
    this.version = 0;
    this.reported_until = 0.0;
    this.patterns_changed = false;
    // a sampled baseline (0.1.8, engine/sampling.js checkSampling's block); null when exact
    this.sampling = null;
    this._embedder = null;
  }
  get embedder() {
    if (this._embedder === null) this._embedder = new HashingEmbedder(this.store.dim, this.stop_tokens);
    return this._embedder;
  }
  /** engine.State.cold: a fresh, empty, in-memory state for a targeted run without a baseline
   * (splunk/DESIGN.md 22.12): nothing learned, nothing saved */
  static cold(cfg) {
    return new State(cfg, new ProfileStore(cfg),
      new SparseStore({ dim: DIM, segmentRows: cfg.segment_rows, blockCells: cfg.score_block_cells }));
  }
  /** What State.save followed by State.load changes in memory */
  settle() {
    this.profiles.settle();
    if (this.patterns && this.patterns.settle) this.patterns.settle(this.cfg);
    this.version += 1;
  }
}

/** The /24 (/64) of an ip: entity (also with |ua), the entity itself otherwise */
export function clusterKey(entity, cfg) {
  if (entity.startsWith("ip:")) {
    const ip = entity.slice(3).split("|", 1)[0];
    return subnetOf(ip, cfg.net_prefix_v4, cfg.net_prefix_v6);
  }
  return entity;
}

/** _meta(fp): the store row's metadata */
export function rowMeta(fp) {
  return { session_id: fp.session_id, entity: fp.entity, display: fp.display, kind: fp.kind,
    start: fp.start, signals: [...new Set(fp.signals.map((s) => s.kind))].sort(cmpStr),
    max_severity: fp.max_severity };
}

/** CSR of sparse rows ({cols, vals}) */
export function csrOf(rows) {
  let n = 0;
  for (const r of rows) n += r.cols.length;
  const indptr = new Int32Array(rows.length + 1), indices = new Int32Array(n), data = new Float32Array(n);
  let o = 0;
  rows.forEach((r, i) => { indices.set(r.cols, o); data.set(r.vals, o); o += r.cols.length; indptr[i + 1] = o; });
  return { indptr, indices, data };
}

const rowOf = (Q, j) => ({ cols: Q.indices.subarray(Q.indptr[j], Q.indptr[j + 1]),
  vals: Q.data.subarray(Q.indptr[j], Q.indptr[j + 1]) });

// ============================================================================== baseline

/** build_baseline: FPRINT in order per partition, stop tokens, EMBED, store rows in
 * (start, entity) order, profiles from the partitions, popularity from FirstUse, evict. */
/** A session with strong or medium CISA indicators is never learned as normal (DESIGN.md 26.5;
 * counted parse_stats.cisa_excluded) */
export function cisaExcluded(a) {
  if (!a.cisa) return false;
  const st = cisa.summaryStrength(a.cisa);
  return st === "strong" || st === "medium";
}

export function buildBaseline(run, cfg = null, { progress = null } = {}) {
  cfg = cfg || run.cfg;
  const step = progress || (() => {});
  if (run.sessions === 0) throw new Error("no sessions to build a baseline from");
  if (run.first_use === null) run.first_use = fromAggsFirstUse(run, cfg);
  const pctx = cfg.patterns && PATTERNS ? PATTERNS.PatternCtx.forBaseline(cfg) : null;
  // progress (DESIGN.md 8.4): calls on a closure, no-op by default; they never change a value
  step({ stage: "fingerprint", total: run.sessions, unit: "sessions", done: 0 });
  let nfp = 0;
  // one running store for every partition: entities never cross partitions, store-wide
  // popularity is read from FirstUse and fronted() from the whole baseline's site_via
  const profiles = new ProfileStore(cfg);
  profiles.window_start = run.window ? run.window[0] : null;
  const fronted = new ProfileStore(cfg);
  fronted.site_via = new Map([...run.site_via].map(([k, v]) => [k, [...v]]));
  profiles.frontedOverride = (s) => fronted.fronted(s);
  const df = new Map();
  const recs = [];
  let excl = 0;
  for (const part of run.parts) {
    for (const a of run.iterPart(part)) {
      if ((++nfp & 1023) === 0) step({ stage: "fingerprint", done: nfp });
      if (cisaExcluded(a)) { excl++; continue; }
      const fp = fingerprintAgg(a, profiles, cfg, null, run.first_use);
      profiles.update(a);
      docFreq(df, fp.tokens);
      recs.push({ start: fp.start, entity: fp.entity, meta: rowMeta(fp), tokens: fp.tokens,
        carry: pctx ? pctx.carry(a, fp) : null });
    }
  }
  profiles.frontedOverride = null;
  if (excl && run.parse_stats) run.parse_stats.cisa_excluded = (run.parse_stats.cisa_excluded || 0) + excl;
  const total = recs.length;
  profiles.site_via = new Map([...run.site_via].map(([k, v]) => [k, [...v]]));
  profiles.popularityFromFirstUse(run.first_use);
  if (run.window) profiles.window_start = run.window[0];
  const stop = learnStopTokens(df, total, cfg);
  const emb = new HashingEmbedder(DIM, stop);
  if (pctx) pctx.setEmbedder(emb);
  step({ stage: "fingerprint", done: nfp, count: { fingerprints: total } });
  step({ stage: "embed", total, unit: "sessions", done: 0 });
  for (let i = 0; i < recs.length; i++) {
    recs[i].row = emb.embedOne(recs[i].tokens);
    if (((i + 1) & 1023) === 0) step({ stage: "embed", done: i + 1 });
  }
  step({ stage: "embed", done: total, count: { embedded: total } });
  if (pctx) pctx.baselineBlock(recs);
  recs.sort(byStartEntity);
  step({ stage: "store", total, unit: "vectors", done: 0 });
  const store = new SparseStore({ dim: DIM, segmentRows: cfg.segment_rows, blockCells: cfg.score_block_cells });
  const B = 65536;
  for (let i = 0; i < recs.length; i += B) {
    const blk = recs.slice(i, i + B);
    const Q = csrOf(blk.map((r) => r.row));
    store.addCsr(Q.indptr, Q.indices, Q.data, blk.map((r) => r.meta));
    step({ stage: "store", done: Math.min(total, i + B) });
  }
  const st = new State(cfg, profiles, store, stop);
  if (pctx) {
    step({ stage: "patterns", total, unit: "sessions" });
    st.patterns = pctx.buildState(recs, total, run, st);
    step({ stage: "patterns", done: total });
  }
  if (run.window) profiles.evict(run.window[1]);
  return st;
}

// ================================================================================== tune

/** Sampled leave-one-out (section 12.5): at most tune_max_queries queries, seeded */
export async function tune(state, outlierPct = 0.5, margin = 0.02, { runtime = null, progress = null } = {}) {
  const step = progress || (() => {});
  const st = state.store, cfg = state.cfg;
  const alive = [];
  const al = st.col.alive.a;
  for (let i = 0; i < st.nRows; i++) if (al[i]) alive.push(i);
  const N = alive.length;
  if (N < 10) throw new Error(`tune needs at least 10 baseline sessions, the store has ${N}`);
  const sampled = N > cfg.tune_max_queries;
  const rows = sampled
    ? new PyRandom(cfg.seed).sampleRange(N, cfg.tune_max_queries).map((i) => alive[i]).sort((a, b) => a - b)
    : alive;
  step({ stage: "tune", total: rows.length, unit: "queries", done: 0, detail: sampled ? `${rows.length} of ${N} sessions sampled` : `${N} sessions` });
  const loo = [...(await looOf(st, rows, runtime))].filter((v) => Number.isFinite(v));
  step({ stage: "tune", done: rows.length });
  if (!loo.length) throw new Error("no leave-one-out scores (every baseline session is alone)");
  const p = (q) => pyRound(percentile(loo, q), 4);
  const sug = pyRound(Math.min(0.99, Math.max(0.5, percentile(loo, outlierPct) - margin)), 4);
  return { sessions: N, queries: rows.length, sampled, loo_p0_5: p(0.5), loo_p1: p(1), loo_p5: p(5),
    loo_p50: p(50), suggested_outlier_threshold: sug, suggested_cluster_threshold: null,
    note: "cluster threshold is not tuned: benign cross-client similarity sits near " +
      "1.0; the signal requirement and cluster_max_nn gate clusters instead" };
}

// ================================================================================ detect

function edgeDict(e) {
  const o = {};
  for (const f of EDGE_FIELDS) o[f] = f === "errors" ? new Map(e.errors) : Array.isArray(e[f]) ? [...e[f]] : e[f];
  return o;
}

function signalOut(s) {
  return { pillar: s.pillar, kind: s.kind, severity: s.severity, text: s.text, tags: [...(s.tags || [])],
    details: [...(s.details || [])], catalogue: signalIds(s.kind, s.refs || []) };
}

/** Identical live vectors are scored once; the key holds the own row and the entity too */
function uniqueQueries(Q, ownIds, entities) {
  const seen = new Map();
  const reps = [], back = [];
  const n = Q.indptr.length - 1;
  const u32 = new Uint32Array(Q.data.buffer, Q.data.byteOffset, Q.data.length);
  for (let j = 0; j < n; j++) {
    const lo = Q.indptr[j], hi = Q.indptr[j + 1];
    const key = Array.prototype.join.call(Q.indices.subarray(lo, hi), ",") + "|" +
      Array.prototype.join.call(u32.subarray(lo, hi), ",") + "|" + ownIds[j] + "|" + entities[j];
    let u = seen.get(key);
    if (u === undefined) { u = reps.length; seen.set(key, u); reps.push(j); }
    back.push(u);
  }
  return [takeCsr(Q, reps), reps, back];
}

// The compute ladder (compute/ladder.js Runtime) has searchMany / loo / links that run on the
// chosen rung (GPU with exact CPU re-score, WASM or JS shards on the pool, single worker) and
// fall a rung on a lost GPU; every rung returns the same numbers. Without one, the store scores
// in-process. A bare scoring runtime (runtime.topk) is handed to the store as before.
const viaLadder = (runtime) => !!(runtime && typeof runtime.searchMany === "function" && typeof runtime.setRung === "function");
const searchMany = (store, Q, k, ents, own, runtime) => (viaLadder(runtime)
  ? runtime.searchMany(store, Q, k, ents, own) : store.searchMany(Q, k, ents, own, { runtime }));
const looOf = (store, rows, runtime) => (viaLadder(runtime) ? runtime.loo(store, rows) : store.loo(rows, { runtime }));

async function clusters(lives, Q, nn, cfg, runtime = null) {
  let elig = [];
  lives.forEach((x, j) => {
    if ((!cfg.cluster_require_signals || x.eligible) && (nn[j] < cfg.cluster_max_nn || x.maxsev >= 3)) elig.push(j);
  });
  let trunc = 0;
  if (elig.length > cfg.cluster_max_candidates) {
    elig.sort((a, b) => (lives[b].maxsev - lives[a].maxsev) || num(lives[a].start, lives[b].start) ||
      cmpStr(lives[a].entity, lives[b].entity));
    trunc = elig.length - cfg.cluster_max_candidates;
    elig = elig.slice(0, cfg.cluster_max_candidates).sort((a, b) => a - b);
  }
  if (elig.length < 2) return [new Map(), new Map(), trunc];
  const sub = takeCsr(Q, elig);
  const ents = elig.map((j) => lives[j].entity);
  const m = elig.length;
  const { deg, best, roots, index } = viaLadder(runtime)
    ? await runtime.links(normCsr(sub), cfg.cluster_threshold, ents, { dim: DIM })
    : SparseStore.links(sub, cfg.cluster_threshold, ents, { dim: DIM });
  const groups = new Map();
  for (let n = 0; n < m; n++) {
    const r = roots[n];
    if (!groups.has(r)) groups.set(r, []);
    groups.get(r).push(n);
  }
  const found = [];
  for (const members of groups.values()) {
    if (members.length < 2) continue;
    const keys = new Set(members.map((n) => clusterKey(lives[elig[n]].entity, cfg)));
    if (keys.size < cfg.cluster_min_entities) continue;
    found.push(members);
  }
  const minKey = (ms) => {
    let b = null;
    for (const n of ms) {
      const x = lives[elig[n]];
      if (b === null || num(x.start, b.start) < 0 || (x.start === b.start && cmpStr(x.entity, b.entity) < 0)) b = x;
    }
    return b;
  };
  found.sort((a, b) => byStartEntity(minKey(a), minKey(b)));
  const out = new Map(), member = new Map();
  const thr = Math.fround(cfg.cluster_threshold);
  found.forEach((ms, i) => {
    const cid = `C${i + 1}`;
    let centre = ms[0];
    for (const n of ms) {
      const a = lives[elig[n]], c = lives[elig[centre]];
      if ((deg[n] - deg[centre] || 0) > 0 || (deg[n] === deg[centre] &&
          (num(a.start, c.start) < 0 || (a.start === c.start && cmpStr(a.sid, c.sid) < 0)))) centre = n;
    }
    const crow = rowOf(sub, centre);
    const centEnt = lives[elig[centre]].entity;
    const sc = scoreRow(index, sub, centre);
    const toC = new Map();
    for (const n of ms) {
      if (n === centre) toC.set(n, deg[n] ? best[n] : 1.0);
      else {
        const v = sc[n];
        const linked = v >= thr && lives[elig[n]].entity !== centEnt;
        toC.set(n, (linked ? v : null) || dot(rowOf(sub, n), crow));
      }
    }
    const others = ms.filter((n) => n !== centre).map((n) => toC.get(n));
    const ents = [...new Set(ms.map((n) => lives[elig[n]].entity))].sort(cmpStr);
    const summary = { id: cid, size: ms.length, entities: ents.slice(0, CLUSTER_ENTITIES_SHOWN),
      cluster_keys: new Set(ents.map((e) => clusterKey(e, cfg))).size, centre: lives[elig[centre]].sid,
      min_similarity: others.length ? pyRound(Math.min(...others), 6) : 1.0,
      max_similarity: others.length ? pyRound(Math.max(...others), 6) : 1.0 };
    out.set(cid, { summary, members: ms.map((n) => elig[n]) });
    for (const n of ms) member.set(elig[n], [cid, toC.get(n)]);
  });
  return [out, member, trunc];
}

/**
 * detect(): OUTLIER and CLUSTER detection of every session of `run` against the state, the
 * pattern layers, and the report (section 12.4). `runtime` (compute/ladder.js) may score on
 * the pool or the GPU; the result is identical.
 */
export async function detect(run, state, { learn = false, detail = false, patternReadonly = false,
  episodes = null, runtime = null, progress = null, target = null, baseline = true, watchdog = null } = {}) {
  // a targeted run (engine/target.js, splunk/DESIGN.md 22.4): never learns, patterns read-only,
  // no CLUSTER, no populations / emerging, report.target
  if (target === null) target = run.target || null;
  if (target !== null) {
    if (learn) throw new Error("a targeted run never learns");
    patternReadonly = true;
  }
  // without a baseline (22.12): a target and an empty state (State.cold); nothing is compared
  // with past behaviour (no OUTLIER, novelty or seen-before) and the results are always kept
  const cold = !baseline;
  if (cold) {
    if (target === null) throw new Error("a run without a baseline needs a target");
    if (state.store.size || state.version || state.profiles.size || (state.patterns !== null && state.patterns !== undefined)) {
      throw new Error("a run without a baseline needs an empty state (State.cold)");
    }
    detail = true;
  }
  const cfg = state.cfg;
  const step = progress || (() => {});
  const batch = run.batch;
  const stats = run.parse_stats, window = run.window, nRequests = run.requests, sources = run.sources;
  if (episodes === null) episodes = [...(run.episodes || [])];
  const wafTrunc = run.blocks.truncated;
  const pctx = cfg.patterns && PATTERNS ? PATTERNS.PatternCtx.forDetect(state, detail, patternReadonly, target !== null, cold) : null;
  // progress (DESIGN.md 8.4): calls on a closure, no-op by default; they never change a value.
  // After the pattern pass (which may change the state) they are quiet: no cancellation point.
  const quiet = (x) => step({ ...x, quiet: true });
  step({ stage: "fingerprint", total: run.sessions, unit: "sessions", done: 0 });
  let nfp = 0;
  const emb = state.embedder;
  const items = [];
  // the per-IP partials of report.ips (splunk/DESIGN.md 23.6), folded in the part loop
  const tctx = xmetrics.runContext(stats, sources);
  const ipFold = new IPS.IpFold(IPS.windowUnit(window), { cells: cfg.assets_enabled !== false });
  // the per-partition traffic and marks partials (engine._detect_part: traffic*.run, artex*.run),
  // merged in partition order after ipstats (design 0.1.7 sections 4, 6)
  const siteParts = [], artexParts = [];
  run.parts.forEach((part, pno) => {
    const blk = [];
    const site = new traffic.SiteAcc(window, cfg);
    const mpart = new artex.PartAcc();
    for (const a of run.iterPart(part)) {
      if ((++nfp & 1023) === 0) step({ stage: "fingerprint", done: nfp });
      const fp = fingerprintAgg(a, state.profiles, cfg, batch, null, { cold });
      blk.push({ a, fp, row: emb.embedOne(fp.tokens), part: pno });
      if (a.marks && Object.keys(a.marks).length) mpart.add(a.entity, a.kind, a.session_id, a.marks, cfg);
      if (a.kind === "ip") {
        const tr = fp.features.get("traffic");
        const ua = tr && tr.ua ? tr.ua : null;
        site.add(a.entity, IPS.addressOf(a.entity), a.xm, ua ? ua.state : undefined);
      }
    }
    siteParts.push(site.toTuple());
    artexParts.push(mpart.toTuple());
    const pats = pctx ? pctx.liveBlock(blk) : blk.map(() => [null, null]);
    blk.forEach((b, i) => {
      b.pat = pats[i][0]; b.extra = pats[i][1]; items.push(b);
      if (b.a.kind === "ip") ipFold.add(b.a, b.pat ? b.pat[1] : null, state.profiles.get(b.a.entity) !== undefined);
    });
  });
  // the aggregates are not read after the fingerprints unless the run learns ([...run] below):
  // drop them for the rest of the run (PERFORMANCE.md "Memory guard", O3; the report is the same)
  if (!learn) run.parts = [];
  items.sort((x, y) => byStartEntity(x.a, y.a));
  const lives = [];
  const fps = new Map();
  for (const { a, fp, part, pat, extra } of items) {
    const sigd = fp.signals.map(signalToDict);
    const [pc, [rxl, rxh], sx] = sessionCls(fp.features, sigd, a.cisa, pat, cfg, tctx);
    lives.push({ cls: pc, rxl, rxh, sx, sid: a.session_id, entity: a.entity, kind: a.kind, display: a.display, start: a.start,
      end: a.end, requests: a.requests, maxsev: fp.max_severity,
      eligible: fp.signals.some((s) => s.severity >= 2 && s.kind !== "new_client"),
      scanner: a.known_scanner, peers: [...a.peers.keys()].sort(cmpStr), signals: fp.signals.map((s) => s.kind),
      part, pat, xr: rollupCols(a, fp.features) });
    const d = { session_id: fp.session_id, entity: fp.entity, display: fp.display, kind: fp.kind, start: fp.start,
      end: fp.end, features: fp.features, signals: sigd, tokens: fp.tokens,
      edges: a.edges.slice(0, EDGES_REPORTED).map(edgeDict), peers: new Map(a.peers) };
    if (a.cisa) d.cisa = a.cisa;
    if (extra) Object.assign(d, extra);
    fps.set(a.session_id, d);
  }
  const Q = csrOf(items.map((b) => b.row));
  items.length = 0;
  step({ stage: "fingerprint", done: nfp, count: { fingerprints: lives.length } });
  const store = state.store;
  const k = detail ? 5 : 3;
  const sidRows = store.sidIndex();
  const ownIds = lives.map((x) => (sidRows.has(x.sid) ? sidRows.get(x.sid) : null));
  const [uq, reps, back] = uniqueQueries(Q, ownIds, lives.map((x) => x.entity));
  if (!cold) step({ stage: "neighbours", total: reps.length, unit: "queries", done: 0 });
  const bh = await searchMany(store, uq, k, reps.map((j) => lives[j].entity), reps.map((j) => ownIds[j]), runtime);
  const nn = [], nnRow = [], own = [], tops = [];
  for (const u of back) {
    nn.push(bh.nnScore[u]);
    nnRow.push(bh.nnRow[u]);
    tops.push(bh.top(u));
    own.push(Number.isNaN(bh.ownScore[u]) ? null : bh.ownScore[u]);
  }
  if (!cold) step({ stage: "neighbours", done: reps.length });
  const empty = store.size === 0;
  const types = lives.map(() => []);
  for (let j = 0; j < lives.length; j++) {
    if (empty) nn[j] = -1.0;
    if (nn[j] < cfg.outlier_threshold && !cold) types[j].push("OUTLIER");     // no OUTLIER without a baseline
  }
  if (target === null) step({ stage: "clusters", detail: `${types.filter((t) => t.length).length} outliers` });   // full runs only
  const [cls, member, clTrunc] = target !== null ? [new Map(), new Map(), 0] : await clusters(lives, Q, nn, cfg, runtime);
  for (const c of cls.values()) for (const j of c.members) if (!types[j].includes("CLUSTER")) types[j].push("CLUSTER");
  // the memory watchdog (engine/watchdog.js), counters only (it never changes a value): the
  // sessions and the report they make are known here, before the pattern pass may change the
  // state; later checks run only when nothing of the state can have changed (read-only patterns)
  watchdog?.results(lives.length, detail, "fingerprint");
  const canStop = !pctx || patternReadonly;
  let prun = null;
  if (pctx) {
    step({ stage: "patterns", total: lives.length, unit: "sessions" });
    prun = pctx.detectParent(lives, types, Q, window, stats, run, fps, episodes);
    if (!patternReadonly) state.patterns_changed = true;
    quiet({ stage: "patterns", done: lives.length });
  }
  const flagged = [];
  for (let j = 0; j < lives.length; j++) if (types[j].length) flagged.push(j);
  quiet({ stage: "classify", total: flagged.length, unit: "anomalies", done: 0, count: { flagged: flagged.length } });
  const byEntity = new Map(), byPeer = new Map();
  for (const j of flagged) {
    const x = lives[j];
    if (!byEntity.has(x.entity)) byEntity.set(x.entity, []);
    byEntity.get(x.entity).push(j);
    for (const p of new Set(x.peers)) {
      if (!byPeer.has(p)) byPeer.set(p, []);
      byPeer.get(p).push(j);
    }
  }
  const build = (j) => {
    const x = lives[j];
    const fpd = fps.get(x.sid) || null;
    const related = new Set();
    for (const p of x.peers) for (const i of byEntity.get(p) || []) if (i !== j) related.add(lives[i].sid);
    for (const i of byPeer.get(x.entity) || []) if (i !== j) related.add(lives[i].sid);
    const cl = member.get(j);
    const a = { session_id: x.sid, entity: x.entity, display: x.display, kind: x.kind, start: x.start, end: x.end,
      requests: x.requests, types: types[j], nn_score: cold ? null : pyRound(nn[j], 6),
      nn_session: nnRow[j] >= 0 ? store.sid(nnRow[j]) : null,
      own_history_score: own[j] === null ? null : pyRound(own[j], 6),
      cluster: cl ? cls.get(cl[0]).summary : null,
      cluster_score: cl ? pyRound(cl[1], 6) : null,
      suppressed: x.scanner ? "known scanner" : null,
      related: [...related].sort(cmpStr),
      signals: fpd ? fpd.signals.map(signalOut) : [],
      fingerprint: fpd ? Fingerprint.fromDict(fpd).text : "",
      features: fpd ? fpd.features : {},
      edges: fpd ? fpd.edges : [] };
    if (prun) prun.annotate(a, j, fpd || {});
    if (fpd && fpd.cisa) {
      a.cisa = cisa.anomalyCisa(fpd.cisa);
      a.cisa.corroborated = cisaCorroborated(a);
    }
    a.outcome = attackOutcome(a);
    a.classification = classify.classifyAnomaly(a, cfg, tctx, verdictOf(heuristicRisk(a)));
    return a;
  };
  if (canStop) watchdog?.flagged(flagged.length, "classify");
  let trunc = 0;
  // O6' (PERFORMANCE.md "Memory guard"): every flagged session is built, in flagged order (build
  // annotates: the campaigns' anomaly lists count every flagged member), but over the report cap
  // only a running top-K on [-risk, start, entity, flagged index] is kept, cut back whenever it
  // doubles. The key is a total order, so the kept anomalies are those of sorting them all.
  const cap = cfg.report_max_anomalies;
  const over = flagged.length > cap;
  const byRisk = (x, y) => (x[0] - y[0]) || num(x[1], y[1]) || cmpStr(x[2], y[2]) || (x[3] - y[3]);
  const cut = Number.isFinite(cap) && cap >= 0 ? Math.trunc(cap) : null;
  let anomalies = [];
  for (let i = 0; i < flagged.length; i++) {
    if (((i + 1) & 63) === 0) quiet({ stage: "classify", done: i + 1 });
    const a = build(flagged[i]);
    if (!over) { anomalies.push(a); continue; }
    anomalies.push([-heuristicRisk(a), a.start, a.entity, i, a]);
    if (cut !== null && anomalies.length >= 2 * cut + 1024) { anomalies.sort(byRisk); anomalies.length = cut; }
  }
  if (over) {
    trunc = flagged.length - cap;
    quiet({ stage: "classify", warn: { code: "truncated", text: `showing the ${cap} riskiest of ${flagged.length} flagged sessions` } });
    anomalies.sort(byRisk);
    anomalies = anomalies.slice(0, cap).map((x) => x[4]);
  }
  anomalies.sort((x, y) => byStartEntity(x, y));
  // the reported anomalies carry the analyst-basis classification; every other session keeps its
  // signals-basis one (report.classify counts all sessions)
  const jOf = new Map(flagged.map((j) => [lives[j].sid, j]));
  for (const a of anomalies) {
    const c = a.classification;
    const lv = lives[jOf.get(a.session_id)];
    lv.cls = classify.pack(c, c.completeness.tc);
    [lv.rxl, lv.rxh] = react.pack(c.execution.react);
    lv.sx = react.packS(c.execution.react);
  }
  quiet({ stage: "classify", done: flagged.length, count: { classified: anomalies.length } });
  quiet({ stage: "classify", detail: `tallying ${lives.length} sessions` });
  const tally = classify.tallyNew();
  const rtally = react.tallyNew();
  for (const x of lives) {
    classify.tallyAdd(tally, x.cls);
    react.tallyAdd(rtally, x.rxl, x.rxh, x.sx);
  }
  const scores = empty ? [] : nn.filter((s) => s > -1.0);
  const enr = new Enricher(cfg);
  const srcKeys = ["afd", "waf", "apim", "app", "mde_proc", "kv", "aad_audit", "aad_signin", "graph"];
  const report = {
    webprint: WEBPRINT_VERSION,
    sessions: lives.length, requests: nRequests,
    window: window ? { start: isoZ(window[0]), end: isoZ(window[1]) } : null,
    parse_stats: new Map(Object.entries(stats).sort((x, y) => cmpStr(x[0], y[0]))),
    enrichment: enr.status,
    thresholds: { outlier: cold ? null : cfg.outlier_threshold, cluster: cfg.cluster_threshold },
    score_distribution: scores.length ? { p1: pyRound(percentile(scores, 1), 4), p50: pyRound(percentile(scores, 50), 4) } : {},
    clusters: [...cls.keys()].sort((x, y) => Number(x.slice(1)) - Number(y.slice(1))).map((c) => cls.get(c).summary),
    anomalies,
    sources: Object.fromEntries(srcKeys.map((s) => [s, Math.trunc(sources.get(s) || 0)])),
  };
  // Application Gateway (0.1.7): listed when the run has its rows (never 0)
  for (const s of ["agw", "agwf"]) if (sources.get(s)) report.sources[s] = Math.trunc(sources.get(s));
  // report.cisa (DESIGN.md 26.6): the parse counters now, the sessions with ipstats.build
  report.cisa = cisa.reportBase(cisa.forCfg(cfg), report.parse_stats);
  report.classify = classify.deepPlain(xmetrics.reportBlock(report.parse_stats));
  classify.finishReport(report.classify, tally, cfg);
  report.classify.counts.react = rtally;
  const ser = RU.seriesNew(window);
  for (const x of lives) RU.seriesAdd(ser, x.start, x.requests, x.cls);
  report.classify.series = RU.seriesOut(ser);
  if (target !== null) report.target = target.report(stats, lives, !cold);
  // report.sampling.baseline (0.1.8 R5, engine.detect): the state's sample; absent when the
  // state is exact or the run has no baseline (R4)
  if (!cold && state.sampling) report.sampling = { baseline: { ...state.sampling } };
  if (prun) prun.finish(report, anomalies);
  quiet({ stage: "classify", count: { patterns: anomalies.filter((x) => x.types.includes("PATTERN")).length, campaigns: (report.campaigns || []).length } });
  if (trunc) report.anomalies_truncated = trunc;
  if (clTrunc) report.clusters_truncated = clTrunc;
  if (wafTrunc) report.waf_index_truncated = wafTrunc;
  // report.assets (DESIGN.md 27) is set by ipstats.build; its summary line goes to the progress log
  quiet({ stage: "ips", unit: "addresses" });
  report.ips = IPS.build({ fold: ipFold, lives, types, prun, run, state, report, window, targeted: target !== null,
    compared: !cold,
    log: (line) => quiet({ stage: "ips", detail: line }) });
  quiet({ stage: "ips", count: { addresses: report.ips?.rows?.length ?? 0 } });
  // traffic features (design 0.1.7 section 4): the partitions' partials, in partition order
  const site = new traffic.SiteAcc(window, cfg);
  for (const t of siteParts) site.mergeTuple(t);
  report.traffic = site.report(cfg, { baseline: !cold });
  for (const row of (report.ips && report.ips.rows) || []) {
    const tr = site.ipRow(row.ip || "");
    if (tr !== null) row.traffic = tr;
  }
  // ARTEX marks (design 0.1.7 sections 6, 7): descriptive only, after every score
  artexReport(report, artexParts, cfg, window, prun, lives, run.artex_x || null, stats, sources);
  quiet({ stage: "results", total: detail ? lives.length : anomalies.length, unit: detail ? "sessions" : "anomalies" });
  cisa.reportFinal(report.cisa);
  if (canStop) watchdog?.results(lives.length, detail, "results");
  if (detail) {
    const results = lives.map((x, j) => {
      const fpd = fps.get(x.sid) || null;
      const ns = tops[j].rows.map((r, i) => ({ score: pyRound(tops[j].scores[i], 6), session_id: store.sid(r),
        entity: store.entities[store.col.entity.a[r]], start: store.col.start.a[r] }));
      const cl = member.get(j);
      const row = rowOf(Q, j);
      const r = { session_id: x.sid, entity: x.entity, display: x.display, kind: x.kind, start: x.start, end: x.end,
        types: types[j], nn_score: cold ? null : pyRound(nn[j], 6), nn_session: nnRow[j] >= 0 ? store.sid(nnRow[j]) : null,
        own_history_score: own[j] === null ? null : pyRound(own[j], 6), cluster: cl ? cl[0] : null,
        signals: fpd ? fpd.signals.map(signalOut) : [],
        fingerprint: fpd ? Fingerprint.fromDict(fpd).text : "",
        edges: fpd ? fpd.edges : [],
        neighbours: { any: ns, same_entity: ns.filter((n) => n.entity === x.entity),
          other_entities: ns.filter((n) => n.entity !== x.entity) },
        vector: Array.from(row.cols, (c, i) => [c, row.vals[i]]), cls: classify.unpack(x.cls) };
      const ff = fpd ? fpd.features : null;
      const fr = ff ? mg(ff, "react") : null;
      r.traffic = traffic.compact(ff ? mg(ff, "traffic") : null, react.pvState(fr ? mg(fr, "payload") : null));
      if (prun) prun.resultFields(r, j, fpd || {});
      return r;
    });
    if (lives.length <= DETAIL_INLINE_MAX) report.results = results;
    else { report.results_file = "results.jsonl"; report._results = results; }
  } else report.results = [];
  quiet({ stage: "results", done: detail ? lives.length : anomalies.length });
  if (learn) {
    const keep = new Set();
    lives.forEach((x, j) => { if (!types[j].length) keep.add(x.sid); });
    report.learned = extendBaseline(state, [...run].filter((a) => keep.has(a.session_id)));
  }
  return report;
}

const mg = (m, k) => (m instanceof Map ? m.get(k) : m == null ? undefined : m[k]);

/** engine._top_host: the session's most used host (ties: code point order) */
function topHost(a) {
  let best = null, bn = 0;
  for (const [h, n] of a.hosts) if (n > bn || (n === bn && best !== null && cmpStr(h, best) < 0)) { best = h; bn = n; }
  return best;
}

/** engine._rollup_cols: the per-session columns of the cross-session rollups (rollup.js) */
function rollupCols(a, feats) {
  const lim = a.xm ? mg(a.xm, "limit") : null;
  const seq = mg(feats, "seq_sig"), post = mg(feats, "post_limit");
  return [seq ?? null, lim ? mg(lim, "ts") : null, post || null, topHost(a)];
}

/** engine._session_cls: the packed classification of a session, attack tier on basis "signals" */
function sessionCls(feats, sigs, cx, pat, cfg, tctx) {
  const has = (k) => (feats instanceof Map ? feats.has(k) : Object.hasOwn(feats, k));
  const comp = xmetrics.completeness(has("res") ? feats : null, xmetrics.isFront(feats), tctx);
  const c = classify.classify(feats, sigs, cfg, { tier: classify.tierSignals(sigs, pat ? pat[1] : null), basis: "signals",
    outcome: attackOutcome({ signals: sigs, features: feats }), completeness: comp,
    cx: cx ? cisa.anomalyCisa(cx) : null, refererLogged: !!tctx.referer });
  return [classify.pack(c, comp.get("tc")), react.pack(c.execution.react), react.packS(c.execution.react)];
}

/** engine._artex: report.artex, ips.rows[].artex and campaigns[].artex (artex.build); nothing here
 * reads or changes a score */
function artexReport(report, parts, cfg, window, prun, lives, artexX, stats, sources) {
  const mp = new artex.PartAcc();
  for (const t of parts) mp.mergeTuple(t, cfg);
  let x = null;
  if (artexX) {
    x = new artex.XMarks(cfg.marks_extra_max);
    x.mergeTuple(artexX);
  }
  const memberOf = new Map();
  if (prun && prun.memberOf && prun.memberOf.size) {
    const sids = new Set([...mp.occ.map((t) => t[2]), ...mp.names.map((t) => t[2]), ...mp.sql.map((t) => t[2])]);
    for (const [j, cid] of prun.memberOf) {
      const sid = lives[j].sid;
      if (sids.has(sid)) memberOf.set(sid, cid);
    }
  }
  const web = {};
  for (const c of M.WEB_KINDS) web[c] = Math.trunc(Number(sources.get(c) || 0));
  const xs = {};
  for (const s of artex.EXTRA_KINDS) xs[s] = Math.trunc(Number(stats["extras_" + s] || 0)) + Math.trunc(Number(stats[s] || 0));
  const src = artex.sourcesBlock(web, xs);
  if (!cfg.marks_enabled) {
    report.artex = artex.emptyBlock(cfg, src);
    report.artex.missing = ["marks_off"];
    return;
  }
  const [blk, ipRows, campRows] = artex.build(mp, x, cfg, { window, memberOf, sources: src, auth: cisa.authorizer(cfg) });
  report.artex = blk;
  for (const row of (report.ips && report.ips.rows) || []) {
    const v = ipRows.get(row.ip || "");
    if (v !== undefined) row.artex = v;
  }
  const camps = report.campaigns || [];
  if (camps.length) {
    artex.joinCampaignIps(campRows, camps, ipRows);
    for (const c of camps) {
      const v = campRows.get(c.id);
      if (v !== undefined) c.artex = v;
    }
  }
}

/** extend_baseline: sessions the store already holds are skipped; in order against the
 * existing profiles; rows appended. Returns the number added. */
export function extendBaseline(state, aggs, { progress = null } = {}) {
  const cfg = state.cfg;
  // progress only before the first change to the state; quiet (never a cancellation point) after
  const step = progress || (() => {});
  step({ stage: "fingerprint", total: aggs.length, unit: "sessions", done: 0 });
  const have = state.store.sidIndex();
  const emb = state.embedder;
  const recs = [];
  let newest = null;
  for (const a of aggs) {
    if (have.has(a.session_id)) continue;
    if (cisaExcluded(a)) continue;
    const fp = fingerprintAgg(a, state.profiles, cfg);
    state.profiles.update(a);
    recs.push({ start: fp.start, entity: fp.entity, row: emb.embedOne(fp.tokens), meta: rowMeta(fp) });
    newest = newest === null ? a.end : Math.max(newest, a.end);
    if ((recs.length & 1023) === 0) step({ stage: "fingerprint", done: recs.length, quiet: true });
  }
  step({ stage: "embed", total: recs.length, unit: "sessions", done: recs.length, quiet: true, count: { fingerprints: recs.length, embedded: recs.length } });
  recs.sort(byStartEntity);
  step({ stage: "store", total: recs.length, unit: "vectors", done: 0, quiet: true });
  if (recs.length) {
    const Q = csrOf(recs.map((r) => r.row));
    state.store.addCsr(Q.indptr, Q.indices, Q.data, recs.map((r) => r.meta));
  }
  step({ stage: "store", done: recs.length, quiet: true });
  if (newest !== null) state.profiles.evict(newest);
  return recs.length;
}
