// patternrun.py: the pattern layers inside the engine's passes (DESIGN.md section 13.1).
//
//   baseline  carry(): the PatternView and the pre-summary of a possible campaign candidate
//             baselineBlock(): prototype scores, matches, label tokens, the candidate summary
//             buildState(): learned prototypes, archetype fit + labels + day populations,
//                           motif count-min + common-motif stop set, baseline campaigns,
//                           the extras profile
//   detect    liveBlock(): view, matches, archetype assignment, candidate, motif observations
//             detectParent(): PATTERN flags, populations / drift / emerging / vanished, motif
//                           mining, campaign linking, kill chains, CAMPAIGN flags
//
// Every parent pass reads the sessions in (start, entity) order, as Python's does, so the
// results are Python's. Importing this module registers the layers with pipeline.js.

import * as AR from "./archetypes.js";
import * as CP from "./campaigns.js";
import * as RU from "./rollup.js";
import * as EX from "./extras.js";
import { MOTIF_SHARDS } from "./config.js";
import { CISA_PATTERN, sigAttack, Matcher, PatternState, ProtoSet, buildView, dayOf, fixedPoint, learnPrototypes,
  libraryVersion, loadLibrary, summary } from "./patterns.js";
import { CountMin, HyperLogLog, KMV, SpaceSaving, hash32 } from "./sketch.js";
import { crc } from "./hash.js";
import { cmpStr, sorted } from "./pystr.js";
import { pyRound } from "./pyfmt.js";
import { heuristicRisk } from "./analyst.js";
import { DIM, clusterKey, setPatternLayer } from "./pipeline.js";
import { SparseStore, takeCsr } from "../vdb/store.js";

export const PATTERN_BLOCK = 1024;
export const FIXED = 1 << 24;
export const MOTIF_CMS_WIDTH = 1 << 20;
export const MOTIF_CMS_DEPTH = 4;
export const MOTIFS_LISTED = 50;
export const MOTIF_EXAMPLES = 5;
export const EMERGING_SAMPLE = 5;
export const EMERGING_LABEL = 6;
export const LIVE_SAMPLE = 50;
export const CKEY_HLL_P = 10;

const labelTokens = (tokens) => sorted([...(tokens instanceof Map ? tokens.keys() : tokens)].filter(AR.hasLabelPrefix));
const sigM = (motifs, common) => motifs.find((m) => !common.has(m)) ?? "-";
const isAttackish = (m) => m.family === "attack" || m.family === "abuse";
const SEP = "\u0000";

/** CSR of {cols, vals} rows */
function csrRows(rows) {
  const indptr = new Int32Array(rows.length + 1);
  let n = 0;
  rows.forEach((r, i) => { n += r.cols.length; indptr[i + 1] = n; });
  const indices = new Int32Array(n), data = new Float32Array(n);
  rows.forEach((r, i) => { indices.set(r.cols, indptr[i]); data.set(r.vals, indptr[i]); });
  return { indptr, indices, data };
}

/** The pattern layers of one engine run */
export class PatternCtx {
  constructor(cfg, ps, embedder = null, detail = false, readonly = false, targeted = false) {
    this.cfg = cfg;
    this.ps = ps;
    this.detail = detail;
    this.readonly = readonly || targeted;
    this.targeted = targeted;       // a targeted run: no populations, no emerging, no status
    this.cold = false;              // without a baseline (forDetect)
    this.lib = cfg.layer("library");
    this.motifs = cfg.layer("motifs");
    this.arch = cfg.layer("archetypes");
    this.camp = cfg.layer("campaigns");
    this.extras = cfg.layer("extras");
    this.defs = loadLibrary(cfg);
    this.matcher = new Matcher(this.defs, cfg);
    // a session may become a campaign candidate only if its rule can reach
    // campaign_min_score: the gate matcher keeps those
    const lo = Math.min(cfg.pattern_min_score, Math.max(0.0, (cfg.campaign_min_score - 0.25) / 0.75));
    this.gate = new Matcher(this.defs, cfg, lo);
    this.netOnly = new Map(this.defs.map((d) => [d.id, d.kinds.length === 1 && d.kinds[0] === "net"]));
    this.protos = null;
    this.emb = embedder;
    if (embedder !== null) this.setEmbedder(embedder);
    this.centres = this.arch && ps.centres !== null && ps.k ? ps.centres : null;
    this.common = new Set(ps.motif_common);
    this.motifRecs = Array.from({ length: MOTIF_SHARDS }, () => []);
  }

  static forBaseline(cfg) { return new PatternCtx(cfg, new PatternState()); }

  /** cold=true: a targeted run without a baseline (splunk/DESIGN.md 22.12), whose motif novelty
   * and campaign "new" are null (not compared), never a default */
  static forDetect(state, detail = false, readonly = false, targeted = false, cold = false) {
    if (targeted) readonly = true;
    let ps = state.patterns;
    if (ps === null || ps === undefined) {
      ps = new PatternState();
      if (!readonly) state.patterns = ps;
    } else if (readonly) ps = ps.clone();
    const ctx = new PatternCtx(state.cfg, ps, state.embedder, detail, readonly, targeted);
    ctx.cold = cold;
    return ctx;
  }

  setEmbedder(emb) {
    this.emb = emb;
    this.protos = this.lib ? this.ps.protoset(this.defs, emb) : null;
  }

  // ======================================================================= baseline

  /** FPRINT side of a baseline session: {view, mot, pre} */
  carry(a, fp) {
    const cfg = this.cfg;
    const v = buildView(a, fp, cfg);
    const mot = [...a.motifs.map((m) => m[0]), ...a.route_motifs.map((m) => m[0])];
    let pre = null;
    if (this.camp) {
      let cand = fp.max_severity >= 2;
      if (!cand && this.lib) cand = this.gate.match(v).some(isAttackish);
      if (cand && a.kind === "net") cand = this.mayLink(a, fp, this.gate.match(v).find(isAttackish) || null);
      if (cand) {
        pre = summary(a, fp, [], cfg);
        pre.end = a.end;
        pre.motif_list = a.motifs.map((m) => m[0]);
      }
    }
    return { view: v, mot, pre };
  }

  matches(views, rows) {
    if (!this.lib) return views.map(() => []);
    const P = this.protos !== null;
    return views.map((v, j) => this.matcher.match(v, P ? this.protos.score(rows[j]) : null));
  }

  /** A net:/24 session links only for what is visible at network level alone */
  mayLink(a, fp, att) {
    if (a.kind !== "net") return true;
    if (att !== null && this.netOnly.get(att.id)) return true;
    return fp.signals.some((s) => s.kind.startsWith("distributed") && s.severity >= 2);
  }

  /** EMBED side of baseline records ({row, meta, tokens, carry}): sets rec.pinfo =
   * [top pattern id, ids with rule >= 0.8, label tokens, motif texts, candidate or null] */
  baselineBlock(recs) {
    const cfg = this.cfg;
    const ms = this.matches(recs.map((r) => r.carry.view), recs.map((r) => r.row));
    recs.forEach((r, j) => {
      const m = ms[j];
      const top = m.length ? m[0].id : "";
      const strong = m.filter((x) => x.rule >= 0.8).map((x) => x.id);
      let cand = null;
      const pre = r.carry.pre;
      if (pre !== null) {
        const att = m.find(isAttackish) || null;
        if ((att !== null && att.score >= cfg.campaign_min_score) || pre.maxsev >= 2) {
          cand = this.cand(pre, m, r.meta.session_id, r.meta.entity, r.meta.start, pre.end ?? r.meta.start);
        }
      }
      r.pinfo = [top, strong, labelTokens(r.tokens), r.carry.mot, cand];
    });
  }

  cand(pre, ms, sid, entity, start, end) {
    const cfg = this.cfg;
    const att = ms.find(isAttackish) || null;
    const d = { ...pre };
    d.attack = att ? [att.id, att.score, att.confidence] : null;
    d.agentic = ms.some((m) => m.id === "agentic_attack" && m.score >= cfg.campaign_min_score);
    d.top = ms.length ? [ms[0].id, ms[0].family, ms[0].score, ms[0].confidence] : null;
    const sig = { ...d.sig };
    const satt = sigAttack(ms);                 // never cisa_artex_ioc (DESIGN.md 26.5)
    sig.P = satt !== null && satt.score >= cfg.campaign_min_score ? satt.id : (d.strongest ? `anom:${d.strongest}` : "-");
    d.sig = sig;
    Object.assign(d, { sid, entity, start, end, ckey: clusterKey(entity, cfg), day: dayOf(start), risk: 0 });
    return d;
  }

  /** PARENT at baseline: recs in (start, entity) order */
  buildState(recs, total, run) {
    const cfg = this.cfg;
    const ps = this.ps;
    ps.library = [...this.defs];
    ps.library_version = libraryVersion(this.defs);
    const dim = this.emb !== null ? this.emb.dim : 2048;
    const windowEnd = run && run.window ? run.window[1] : 0.0;
    const created = windowEnd ? dayOf(windowEnd) : "";
    const doProtos = !!(this.lib && this.protos !== null);
    const doMotifs = !!this.motifs, doArch = !!this.arch, doCamp = !!this.camp;
    const sums = new Map(), counts = new Map();
    const cms = doMotifs ? new CountMin(MOTIF_CMS_WIDTH, MOTIF_CMS_DEPTH) : null;
    const ss = doMotifs ? new SpaceSaving(Math.max(64, cfg.motif_capacity)) : null;
    const thr = doArch ? AR.sampleThreshold(total, cfg.archetype_sample) : 0;
    const sample = [];
    let cands = [];
    for (const rec of recs) {
      const pi = rec.pinfo || null;
      if (doProtos && pi !== null && pi[1].length) {
        const q = Array.from(rec.row.vals, fixedPoint);
        for (const pid of pi[1]) {
          let acc = sums.get(pid);
          if (acc === undefined) { acc = new Float64Array(dim); sums.set(pid, acc); }
          rec.row.cols.forEach((c, i) => { acc[c] += q[i]; });
          counts.set(pid, (counts.get(pid) || 0) + 1);
        }
      }
      if (doMotifs && pi !== null) {
        for (const m of new Set(pi[3])) { cms.add(m); ss.add(m); }
      }
      if (doArch) {
        const h = AR.inSample(rec.meta.session_id, thr);
        if (h !== null) sample.push([h, rec.meta.session_id, rec.row]);
      }
      if (doCamp && pi !== null && pi[4] !== null) cands.push({ ...pi[4] });
    }
    if (doProtos) {
      this.protos = learnPrototypes(this.protos, sums, counts, cfg);
      ps.prototypes = this.protos.rows;
      ps.proto_ids = [...this.protos.ids];
      ps.proto_learned = [...this.protos.learned];
    }
    if (doMotifs) {
      const lim = cfg.motif_common_share * Math.max(total, 1);
      ps.motif_cms = cms;
      ps.motif_common = new Set(ss.top(ss.size).filter(([m]) => cms.estimate(m) > lim).map(([m]) => m));
      this.common = ps.motif_common;
    }
    if (doArch) {
      sample.sort((x, y) => (x[0] - y[0]) || cmpStr(x[1], y[1]));
      const fitted = AR.fit(csrRows(sample.map((t) => t[2])), cfg, { dim, created });
      sample.length = 0;
      const arch = fitted.arch, C = fitted.centres, k = fitted.k;
      const labels = new AR.LabelAcc(arch.length);
      const pops = new AR.Populations(arch.length);
      if (arch.length) {
        const B = PATTERN_BLOCK * 4;
        for (let i = 0; i < recs.length; i += B) {
          const blk = recs.slice(i, i + B);
          const [aids, sims] = AR.assignBlock(C, k, dim, csrRows(blk.map((r) => r.row)), cfg.archetype_min_sim);
          blk.forEach((r, j) => {
            const m = r.meta;
            const pi = r.pinfo || ["", [], [], [], null];
            labels.add(aids[j], pi[2], sims[j], m.start, m.entity, m.session_id, pi[0]);
            pops.add(aids[j], dayOf(m.start), m.session_id, clusterKey(m.entity, cfg));
          });
        }
        labels.apply(arch);
      }
      ps.archetypes = arch;
      ps.centres = C;
      ps.k = k;
      ps.days = [...pops.days];
      ps.arch_hll = pops.sess;
      ps.arch_keys_hll = pops.keys;
    }
    if (doCamp) {
      for (const c of cands) c.sig = { ...c.sig, M: sigM(c.motif_list || [], this.common) };
      [cands] = CP.candidatesSorted(cands, cfg);
      CP.link(cands, ps, cfg, "baseline");
      const idx = CP.hllIndex(ps);
      for (const c of ps.campaigns.values()) {
        CP.refresh(ps, c, idx);
        if (c.status !== "merged") c.status = "dormant";
      }
      if (windowEnd) CP.evict(ps, windowEnd, cfg);
    }
    if (this.extras && run && run.episodes && run.episodes.length) {
      ps.extras_profile = EX.learnProfile({}, run.episodes, cfg);
    }
    return ps;
  }

  // ========================================================================= detect

  /** FPRINT+EMBED side of live sessions [{a, fp, row}] -> [[pat, extra]]; motif observations
   * go to this.motifRecs by shard */
  liveBlock(blk) {
    const cfg = this.cfg;
    const out = [];
    for (let lo = 0; lo < blk.length; lo += PATTERN_BLOCK) {
      const part = blk.slice(lo, lo + PATTERN_BLOCK);
      const views = part.map(({ a, fp }) => buildView(a, fp, cfg));
      const rows = part.map((b) => b.row);
      const matches = this.matches(views, rows);
      let ids, sims;
      if (this.centres !== null) [ids, sims] = AR.assignBlock(this.centres, this.ps.k, DIM, csrRows(rows), cfg.archetype_min_sim);
      else { ids = new Array(part.length).fill(-2); sims = new Array(part.length).fill(0.0); }
      part.forEach(({ a, fp }, j) => {
        const ms = matches[j], v = views[j], ai = ids[j], sim = sims[j];
        const top = ms.length ? [ms[0].id, ms[0].family, ms[0].score, ms[0].confidence] : null;
        const att = ms.find(isAttackish) || null;
        let cand = null;
        if (this.camp && (att !== null || fp.max_severity >= 2) && this.mayLink(a, fp, att)) {
          const pre = summary(a, fp, ms, cfg, this.common);
          cand = this.cand(pre, ms, a.session_id, a.entity, a.start, a.end);
        }
        const ltoks = ai === AR.UNASSIGNED || sim < cfg.emerging_weak_sim ? labelTokens(fp.tokens) : [];
        const cxm = ms.find((m) => m.id === CISA_PATTERN);
        const pat = [top, att ? [att.id, att.score, att.confidence] : null, ai, pyRound(sim, 4), cand, ltoks,
                     cxm !== undefined ? cxm.score : null];
        const extra = { matched_patterns: ms, motif_list: a.motifs.map((m) => [...m]),
          route_motif_list: a.route_motifs.map((m) => [...m]) };
        if (this.detail) extra.pattern_view = v.features();
        if (this.motifs) {
          const ck = hash32(clusterKey(a.entity, cfg), 7);
          for (const [kind, lst] of [["class", a.motifs], ["route", a.route_motifs]]) {
            for (const [m, n] of lst) {
              this.motifRecs[crc(m) % MOTIF_SHARDS].push([a.start, a.entity, m, kind, ck, a.session_id, Math.trunc(n)]);
            }
          }
        }
        out.push([pat, extra]);
      });
    }
    return out;
  }

  detectParent(lives, types, Q, window, stats, run, fps, episodes = null) {
    const pr = new PatternRun(this, lives, window, stats);
    pr.flagPatterns(types);
    if (!this.targeted) {
      if (this.arch && this.ps.archetypes.length && this.centres !== null) pr.populations();
      if (this.arch) pr.emerging(Q);
    }
    if (this.motifs) pr.mineMotifs(types);
    if (this.camp) {
      const eps = episodes !== null ? episodes : (run && run.episodes) || [];
      pr.campaigns(types, eps);
    }
    return pr;
  }
}

const featGet = (fpd, k, d) => {
  const f = fpd.features;
  if (f instanceof Map) return f.has(k) ? f.get(k) : d;
  return f && k in f ? f[k] : d;
};

/** The parent's pattern results of one detect run, then the report blocks */
export class PatternRun {
  constructor(ctx, lives, window, stats) {
    this.ctx = ctx; this.cfg = ctx.cfg; this.ps = ctx.ps;
    this.lives = lives;
    this.window = window;
    this.stats = stats || {};
    this.pop = null;
    this.emerg = [];
    this.emergingOf = new Map();
    this.emergingTrunc = 0;
    this.motifInfo = new Map();
    this.motifBlock = null;
    this.memberOf = new Map();
    this.devicesOf = new Map();    // campaign id -> Defender devices joined to it (23.3)
    this.created = new Set();
    this.touched = new Set();
    this.campTrunc = 0;
    this.unlinked = [];
    this.anomsOf = new Map();
    this.archStatus = new Map();
  }

  flagPatterns(types) {
    const cfg = this.cfg;
    if (!this.ctx.lib) return;
    this.lives.forEach((x, j) => {
      const top = x.pat ? x.pat[0] : null;
      const att = x.pat ? x.pat[1] : null;
      if (types[j].includes("PATTERN")) return;
      if (top && top[1] === "attack" && top[2] >= cfg.pattern_flag_score && top[3] === "high") types[j].push("PATTERN");
      // a qualifying CISA indicator match (pat[6]: its score; it ranks behind the behavioural
      // attack, so it need not be top or att) is reported whatever the behaviour looks like (a
      // browser session from a listed address); the verdict caps it
      else if (x.pat && x.pat.length > 6 && x.pat[6] !== null && x.pat[6] >= cfg.pattern_flag_score) types[j].push("PATTERN");
    });
  }

  populations() {
    const cfg = this.cfg, ps = this.ps;
    const arch = ps.archetypes;
    const pops = new AR.Populations(arch.length, ps.days, ps.arch_hll, ps.arch_keys_hll);
    const live = new Map(), hll = new Map();
    const liveDays = new Set();
    for (const x of this.lives) {
      const a = x.pat ? x.pat[2] : -2;
      if (a < -1) continue;
      const day = dayOf(x.start);
      liveDays.add(day);
      const ck = clusterKey(x.entity, cfg);
      pops.add(a, day, x.sid, ck);
      if (!live.has(a)) live.set(a, [0, 0]);
      live.get(a)[0] += 1;
      if (!hll.has(a)) hll.set(a, new HyperLogLog(CKEY_HLL_P));
      hll.get(a).addStr(ck);
    }
    for (const [a, h] of hll) live.get(a)[1] = h.estimate();
    const w0 = this.window ? dayOf(this.window[0]) : null;
    const baseDays = pops.days.filter((d) => !liveDays.has(d) && (!this.window || cmpStr(d, w0) < 0));
    this.pop = AR.populationReport(arch, pops, baseDays, sorted([...liveDays]), live, this.window, cfg);
    this.pop.archetypes.forEach((row, a) => this.archStatus.set(a, row.status));
    if (!this.ctx.readonly) {
      ps.days = [...pops.days];
      ps.arch_hll = pops.sess;
      ps.arch_keys_hll = pops.keys;
    }
  }

  /** New behaviour: unassigned or weakly assigned live rows linked by range search and
   * union-find (section 13.5) */
  emerging(Q) {
    const cfg = this.cfg, lives = this.lives;
    if (this.pop !== null) {
      const arch = this.ps.archetypes;
      this.pop.archetypes.forEach((row, a) => {
        if (row.status === "emerging") {
          this.emerg.push({ id: arch[a].id, kind: "rare", label: [...arch[a].label], sessions: row.live_sessions,
            cluster_keys: row.live_keys, top_pattern: arch[a].pattern });
        }
      });
    }
    const weak = cfg.emerging_weak_sim;
    let un = [];
    lives.forEach((x, j) => {
      if (x.pat && (x.pat[2] === AR.UNASSIGNED || (x.pat[2] >= 0 && x.pat[3] < weak))) un.push(j);
    });
    if (this.ctx.centres === null) return;
    if (un.length > cfg.emerging_residual_max) {
      const thr = AR.sampleThreshold(un.length, cfg.emerging_residual_max);
      const keep = un.filter((j) => AR.inSample(lives[j].sid, thr) !== null);
      this.emergingTrunc = un.length - keep.length;
      un = keep;
    }
    if (un.length < 2) return;
    const sub = takeCsr(Q, un);
    const tmp = new SparseStore({ dim: DIM, segmentRows: Math.max(un.length, 1), blockCells: cfg.score_block_cells });
    tmp.addCsr(sub.indptr, sub.indices, sub.data, un.map((j, n) => ({ session_id: `q${n}`, entity: lives[j].entity,
      kind: lives[j].kind, start: lives[j].start })));
    const parent = un.map((_, i) => i);
    const find = (a) => {
      while (parent[a] !== a) { parent[a] = parent[parent[a]]; a = parent[a]; }
      return a;
    };
    // O5 (PERFORMANCE.md "Memory guard"): the links are folded into the degrees and the
    // union-find as they are found, never held (a flood of identical residuals links every pair).
    // Unions go toward the smaller root, so every component's root is its smallest member and
    // the groups do not depend on the order of the links.
    const deg = new Map();
    tmp.rangeEach(sub, cfg.emerging_link, (a, b) => {
      if (a === b || lives[un[a]].entity === lives[un[b]].entity) return;
      deg.set(a, (deg.get(a) || 0) + 1);
      const ra = find(a), rb = find(b);
      if (ra !== rb) parent[Math.max(ra, rb)] = Math.min(ra, rb);
    });
    const groups = new Map();
    for (let n = 0; n < un.length; n++) {
      const r = find(n);
      if (!groups.has(r)) groups.set(r, []);
      groups.get(r).push(n);
    }
    const found = [];
    const centres = this.ctx.centres, k = this.ps.k;
    for (const ms of groups.values()) {
      if (ms.length < 2) continue;
      const keys = new Set(ms.map((n) => clusterKey(lives[un[n]].entity, cfg)));
      if (keys.size < cfg.emerging_min_entities) continue;
      const cmpC = (p, q) => ((deg.get(q) || 0) - (deg.get(p) || 0)) || (lives[un[p]].start - lives[un[q]].start) ||
        cmpStr(lives[un[p]].sid, lives[un[q]].sid);
      let centre = ms[0];
      for (const n of ms.slice(1)) if (cmpC(n, centre) < 0) centre = n;
      const sims = AR.scoreDense(centres, k, DIM, takeCsr(sub, [centre]));
      let mx = -Infinity;
      for (const s of sims) if (s > mx) mx = s;
      if (sims.length && mx >= cfg.archetype_merge_sim) continue;
      found.push([ms, keys]);
    }
    const minKey = (ms) => {
      let best = null;
      for (const n of ms) {
        const x = lives[un[n]];
        if (best === null || x.start < best[0] || (x.start === best[0] && cmpStr(x.entity, best[1]) < 0)) best = [x.start, x.entity];
      }
      return best;
    };
    const fk = found.map((f) => [minKey(f[0]), f]);
    fk.sort((x, y) => (x[0][0] - y[0][0]) || cmpStr(x[0][1], y[0][1]));
    const day = this.window ? dayOf(this.window[0]).replaceAll("-", "") : "00000000";
    fk.forEach(([, [ms, keys]], i) => {
      const eid = `E${day}-${i + 1}`;
      const js = ms.map((n) => un[n]).sort((a, b) => (lives[a].start - lives[b].start) || cmpStr(lives[a].entity, lives[b].entity));
      const df = new Map(), pats = new Map(), best = new Map();
      for (const j of js) {
        for (const t of lives[j].pat[5]) df.set(t, (df.get(t) || 0) + 1);
        const top = lives[j].pat[0];
        if (top) {
          pats.set(top[0], (pats.get(top[0]) || 0) + 1);
          best.set(top[0], Math.max(best.has(top[0]) ? best.get(top[0]) : 0.0, top[2]));
        }
        this.emergingOf.set(j, eid);
      }
      const label = [...df].sort((x, y) => (y[1] - x[1]) || cmpStr(x[0], y[0])).slice(0, EMERGING_LABEL).map((x) => x[0]);
      const tp = pats.size ? [...pats].sort((x, y) => (y[1] - x[1]) || cmpStr(x[0], y[0]))[0][0] : "";
      let maxsev = -Infinity;
      for (const j of js) maxsev = Math.max(maxsev, lives[j].maxsev);
      this.emerg.push({ id: eid, kind: "new", label, sessions: js.length,
        entities: new Set(js.map((j) => lives[j].entity)).size, cluster_keys: keys.size,
        top_pattern: tp, top_pattern_score: pyRound(best.has(tp) ? best.get(tp) : 0.0, 3),
        max_severity: maxsev, sessions_sample: js.slice(0, EMERGING_SAMPLE).map((j) => lives[j].sid) });
    });
  }

  /** Per shard: observations in (start, entity, motif, kind) order into one Space-Saving with
   * KMV attachments; shared and novel motifs against the baseline count-min (13.6) */
  mineMotifs(types) {
    const cfg = this.cfg;
    const cms = this.ps.motif_cms;
    const cold = this.ctx.cold;
    const flagged = new Set();
    this.lives.forEach((x, j) => { if (types[j].length) flagged.add(x.sid); });
    const cap = Math.max(16, Math.floor(cfg.motif_capacity / MOTIF_SHARDS));
    const shared = [], novel = [];
    const cmpRec = (x, y) => (x[0] - y[0]) || cmpStr(x[1], y[1]) || cmpStr(x[2], y[2]) || cmpStr(x[3], y[3]) ||
      (x[4] - y[4]) || cmpStr(x[5], y[5]) || (x[6] - y[6]);
    for (let sh = 0; sh < MOTIF_SHARDS; sh++) {
      const recs = this.ctx.motifRecs[sh];
      if (!recs.length) continue;
      recs.sort(cmpRec);
      const ss = new SpaceSaving(cap);
      for (const [start, entity, m, kind, ck, sid, n] of recs) {
        const key = m + SEP + kind;
        ss.add(key);
        let at = ss.attach.get(key);
        if (at === undefined) { at = [new KMV(64), new KMV(64), start, start, 0, [], 0]; ss.attach.set(key, at); }
        at[0].add(hash32(entity, 11));
        at[1].add(ck);
        at[3] = start;
        at[6] += n;
        if (flagged.has(sid)) at[4] += 1;
        if (at[5].length < MOTIF_EXAMPLES && !at[5].includes(sid)) at[5].push(sid);
      }
      for (const [key, cnt, err] of ss.top(ss.size)) {
        const at = ss.attach.get(key);
        if (at === undefined) continue;
        const i = key.lastIndexOf(SEP);
        const m = key.slice(0, i), kind = key.slice(i + 1);
        const base = cms !== null ? cms.estimate(m) : null;
        const keys = at[1].estimate();
        this.motifInfo.set(key, [keys, base]);
        const row = { motif: m, kind, sessions: cnt, entities: at[0].estimate(), cluster_keys: keys,
          baseline: cold ? null : base !== null ? base : 0, first_seen: at[2], error: err, examples: [...at[5]] };
        if (keys >= cfg.motif_shared_entities && (base === null || base <= cfg.motif_rare_max)) shared.push(row);
        if (at[4] && base === 0) novel.push({ ...row, flagged: at[4] });
      }
    }
    shared.sort((x, y) => (y.cluster_keys - x.cluster_keys) || cmpStr(x.motif, y.motif) || cmpStr(x.kind, y.kind));
    novel.sort((x, y) => (y.flagged - x.flagged) || (y.sessions - x.sessions) || cmpStr(x.motif, y.motif) || cmpStr(x.kind, y.kind));
    this.motifBlock = { shared: shared.slice(0, MOTIFS_LISTED), novel: novel.slice(0, MOTIFS_LISTED) };
  }

  motifsOf(fpd) {
    const out = [];
    const cms = this.ps.motif_cms;
    for (const [kind, lst] of [["class", fpd.motif_list || []], ["route", fpd.route_motif_list || []]]) {
      for (const [m, n] of lst) {
        let [keys, base] = this.motifInfo.get(m + SEP + kind) || [1, null];
        if (base === null && cms !== null) base = cms.estimate(m);
        out.push({ motif: m, kind, count: Math.trunc(n), novel: this.ctx.cold ? null : cms !== null ? base === 0 : false,
          shared_by: Math.trunc(keys) });
      }
    }
    return out;
  }

  campaigns(types, episodes) {
    const cfg = this.cfg, ps = this.ps, lives = this.lives;
    let cands = [];
    lives.forEach((x, j) => {
      const c = x.pat ? x.pat[4] : null;
      if (c === null || c === undefined) return;
      const att = c.attack;
      const ok = (att !== null && att !== undefined && att[1] >= cfg.campaign_min_score) ||
        (types[j].length > 0 && c.maxsev >= 2) ||
        (this.emergingOf.has(j) && x.pat[0] && (x.pat[0][1] === "attack" || x.pat[0][1] === "abuse"));
      if (ok) cands.push({ ...c, j });
    });
    [cands, this.campTrunc] = CP.candidatesSorted(cands, cfg);
    for (const c of ps.campaigns.values()) {
      if (c.status !== "merged") c.status = "dormant";
      c.live_sessions = [];
    }
    const runTag = this.window ? dayOf(this.window[0]) : "";
    const [memberOf, touched, created] = CP.link(cands, ps, cfg, runTag);
    // no campaign is "new" or "known" without a baseline: null, not compared
    this.created = this.ctx.cold ? null : created;
    this.touched = touched;
    const members = new Map();
    for (const [i, cid0] of memberOf) {
      const cid = CP.resolve(ps, cid0);
      this.memberOf.set(cands[i].j, cid);
      if (!members.has(cid)) members.set(cid, []);
      members.get(cid).push(cands[i]);
    }
    const idx = members.size ? CP.hllIndex(ps) : new Map();
    const mkeys = [...members.keys()].sort(cmpStr);
    for (const cid of mkeys) {
      const camp = ps.campaigns.get(cid);
      CP.refresh(ps, camp, idx);
      camp.live_sessions = members.get(cid).slice(0, LIVE_SAMPLE).map((m) => m.sid);
    }
    const eps = this.ctx.extras ? EX.qualifying(episodes, ps.extras_profile) : [];
    eps.sort((x, y) => (x.first - y.first) || cmpStr(x.key, y.key));
    const camps = mkeys.map((c) => ps.campaigns.get(c));
    const t0 = new Map();
    for (const [cid, ms] of members) {
      const hostile = ms.filter((m) => m.attack || m.maxsev >= 2).map((m) => m.start);
      const xs = hostile.length ? hostile : ms.map((m) => m.start);
      t0.set(cid, Math.min(...xs));
    }
    let joined = new Map();
    if (eps.length) [joined, this.unlinked] = CP.joinEpisodes(camps, t0, eps, cfg);
    else this.unlinked = [];
    for (const [cid, evs] of joined) {
      const devs = new Set();
      for (const e of evs) if (e.source === "mde_proc" && e.device) devs.add(e.device);
      this.devicesOf.set(cid, [...devs].sort(cmpStr));
    }
    const counts = {};
    for (const s of EX.SOURCES) counts[s] = this.stats["extras_" + s] || 0;
    const missing = CP.missingSourcesOf(counts);
    for (const [cid, ms] of members) {
      const camp = ps.campaigns.get(cid);
      const evs = joined.get(cid) || [];
      if (!evs.length && !camp.agentic && !camp.kill_chain) continue;
      const web = new Map();
      for (const m of ms) {
        for (const [s, t] of (m.stages instanceof Map ? m.stages : Object.entries(m.stages || {}))) {
          if (!web.has(s) || t < web.get(s)) web.set(s, t);
        }
      }
      const kc = CP.killChain(web, evs, camp.success, cfg, missing);
      if (Object.keys(kc).length) camp.kill_chain = kc;
    }
    if (cfg.flag_campaigns) {
      for (const [j, cid] of this.memberOf) {
        const camp = ps.campaigns.get(cid);
        if (CP.isFlaggable(camp, cfg) && !types[j].includes("CAMPAIGN")) types[j].push("CAMPAIGN");
      }
    }
    if (this.window) CP.evict(ps, this.window[1], cfg);
  }

  // ---------------------------------------------------------------- per anomaly

  timing(fpd) {
    return { shape: featGet(fpd, "timing", ""), think_p50: featGet(fpd, "think_p50", 0.0),
      period_s: featGet(fpd, "period_s", 0.0), jitter_s: featGet(fpd, "jitter_s", 0.0) };
  }

  /** {campaign id: member objects of rollup.campaign} in (start, entity) order */
  membersByCampaign() {
    const out = new Map();
    const cfg = this.cfg;
    for (const j of [...this.memberOf.keys()].sort((x, y) => x - y)) {
      const x = this.lives[j];
      const xr = x.xr || [null, null, null, null];
      const cid = this.memberOf.get(j);
      if (!out.has(cid)) out.set(cid, []);
      out.get(cid).push({ cls: x.cls, start: x.start, end: x.end, entity: x.entity, net: clusterKey(x.entity, cfg),
        requests: x.requests, seq: xr[0], lim: xr[1], host: xr[3], sigs: x.signals, rxl: x.rxl || 0, rxh: x.rxh || 0 });
    }
    return out;
  }

  annotate(a, j, fpd) {
    const x = this.lives[j];
    a.matched_patterns = this.ctx.lib ? [...(fpd.matched_patterns || [])] : [];
    a.archetype = this.archOf(x, true);
    if (this.ctx.motifs) a.motifs = this.motifsOf(fpd);
    a.timing = this.timing(fpd);
    a.stages = featGet(fpd, "stages", {});
    const cid = this.memberOf.get(j);
    if (cid && this.ps.campaigns.has(cid)) {
      const c = this.ps.campaigns.get(cid);
      const d = CP.summaryForAnomaly(c, this.created);
      d.success = { ...c.success };
      d.kill_chain = c.kill_chain;
      if (c.tooling && c.tooling.length) d.tooling = c.tooling.map((t) => ({ ...t }));
      a.campaign = d;
      if (!this.anomsOf.has(cid)) this.anomsOf.set(cid, []);
      this.anomsOf.get(cid).push(x.sid);
    } else a.campaign = null;
    if (this.emergingOf.has(j)) a.emerging = this.emergingOf.get(j);
  }

  archOf(x, full) {
    const a = x.pat ? x.pat[2] : -2;
    if (a < 0 || a >= this.ps.archetypes.length) return null;
    const ar = this.ps.archetypes[a];
    const d = { id: ar.id, sim: x.pat[3] };
    if (full) {
      d.label = [...ar.label];
      if (!this.ctx.targeted) d.status = this.archStatus.has(a) ? this.archStatus.get(a) : "stable";
    }
    return d;
  }

  resultFields(r, j, fpd) {
    const x = this.lives[j];
    const ms = [...(fpd.matched_patterns || [])];
    r.matched_patterns = r.types && r.types.length ? ms : ms.slice(0, 1);
    r.archetype = this.archOf(x, false);
    r.campaign = this.memberOf.has(j) ? this.memberOf.get(j) : null;
    r.motifs = this.ctx.motifs ? this.motifsOf(fpd) : [];
    r.timing = this.timing(fpd);
    r.pattern_view = fpd.pattern_view || {};
  }

  // ------------------------------------------------------------------- report

  finish(report, anomalies) {
    const cfg = this.cfg, ps = this.ps, ctx = this.ctx;
    const layers = ["library", "motifs", "archetypes", "campaigns", "extras"].filter((n) => cfg.layer(n));
    if (ctx.camp) {
      for (const a of anomalies) {
        const c = a.campaign;
        if (c && ps.campaigns.has(c.id)) {
          const camp = ps.campaigns.get(c.id);
          camp.max_risk = Math.max(camp.max_risk, heuristicRisk(a, null, cfg.campaign_min_keys));
        }
      }
    }
    if (ctx.lib) {
      const counts = new Map();
      let unmatched = 0;
      const flagged = new Set(anomalies.map((a) => a.session_id));
      for (const x of this.lives) {
        const top = x.pat ? x.pat[0] : null;
        if (!top) { unmatched++; continue; }
        if (!counts.has(top[0])) counts.set(top[0], [0, new Set(), 0]);
        const c = counts.get(top[0]);
        c[0] += 1;
        if (c[1].size < 1_000_000) c[1].add(x.entity);
        if (flagged.has(x.sid)) c[2] += 1;
      }
      const cs = {};
      for (const k of [...counts.keys()].sort(cmpStr)) {
        const v = counts.get(k);
        cs[k] = { sessions: v[0], entities: v[1].size, anomalies: v[2] };
      }
      report.patterns = { library_version: libraryVersion(ctx.defs), layers, counts: cs, unmatched };
    }
    if (ctx.arch) {
      report.archetypes = this.pop ? this.pop.archetypes : [];
      report.emerging = this.emerg;
      report.vanished = this.pop ? this.pop.vanished : [];
      report.drift = this.pop ? this.pop.drift : { jsd: 0.0, top: [] };
      if (this.emergingTrunc) report.emerging_truncated = this.emergingTrunc;
    }
    if (ctx.motifs) report.motifs = this.motifBlock || { shared: [], novel: [] };
    if (ctx.camp) {
      const shown = [...ps.campaigns.values()].sort((x, y) => (CP.cno(x.id) - CP.cno(y.id)) || cmpStr(x.id, y.id))
        .filter((c) => c.status === "active");
      const idx = CP.hllIndex(ps);
      report.campaigns = shown.map((c) => CP.reportDict(ps, c, this.created, this.anomsOf, idx));
      // the two-axis rollup of each campaign over this run's member sessions (13.14 F.5)
      const ms = this.membersByCampaign();
      shown.forEach((c, i) => {
        report.campaigns[i].classification = RU.campaign(ms.get(c.id) || [], cfg,
          { tooling: c.tooling || [], killChain: c.kill_chain, cisa: c.cisa });
      });
      if (this.campTrunc) report.campaigns_truncated = this.campTrunc;
    }
    if (ctx.extras) {
      report.extras_unlinked = this.unlinked.map(unlinkedDict);
      if (this.stats.extras_truncated) report.extras_truncated = Math.trunc(this.stats.extras_truncated);
    }
    const src = report.sources;
    if (src && typeof src === "object") {
      for (const s of EX.SOURCES) src[s] = Math.trunc(src[s] || 0) || Math.trunc(this.stats["extras_" + s] || 0);
    }
  }
}

function unlinkedDict(d) {
  return { source: d.source, stage: d.stage, first: d.first, last: d.last, n: d.n, what: CP.what(d),
    device: d.device || "", ips: [...(d.ips || [])].slice(0, 4), verbs: [...(d.verbs || [])] };
}

setPatternLayer({ PatternCtx });

export { PatternState, ProtoSet };
