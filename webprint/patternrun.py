"""The pattern layers inside the engine's passes (DESIGN.md section 13.1): what FPRINT and EMBED
add per session, and what the parent does with it at `baseline` and at `detect`.

```
baseline  FPRINT  carry(): PatternView tuple + the compact pre-summary of a possible candidate
          EMBED   baseline_block(): prototype scores, matches, label tokens, campaign summary
          PARENT  build_state(): learned prototypes, archetype fit + labels + day populations,
                  motif count-min + common-motif stop set, baseline campaigns, extras profile
detect    FPRINT+EMBED  live_block(): view, matches, archetype assignment, candidate summary,
                  motif observations to MOTIF_SHARDS spill runs
          PARENT  detect_parent(): PATTERN flags, populations / drift / emerging / vanished,
                  motif mining, campaign linking, kill chains, CAMPAIGN flags
```

Everything the parent reads is a compact tuple per session; the full matches, motifs and the
pattern view ride in the fingerprint spill and are read back only for the sessions reported.
Every parent pass runs over records in (start, entity) order, so results do not depend on
`--workers` or `--partitions` (section 2.3.7).
"""
from __future__ import annotations

import copy
import heapq
from array import array
from collections import Counter
from dataclasses import replace
from pathlib import Path
from typing import Sequence

import numpy as np

from . import archetypes as AR
from . import campaigns as CP
from . import rollup
from . import extras as EX
from . import parallel
from .config import MOTIF_SHARDS, Config
from .patterns import (CISA_PATTERN, sig_attack, PatternState, PatternView, Matcher, ProtoSet, build_view,
                       day_of, learn_prototypes, load_library, library_version, summary)
from .sketch import KMV, CountMin, HyperLogLog, SpaceSaving, hash32

PATTERN_BLOCK = 1024           # sessions per prototype / archetype score block
FIXED = 1 << 24                # fixed-point scale of the learned-prototype sums
MOTIF_CMS_WIDTH = 1 << 20
MOTIF_CMS_DEPTH = 4
MOTIFS_LISTED = 50
MOTIF_EXAMPLES = 5
EMERGING_SAMPLE = 5
EMERGING_LABEL = 6
LIVE_SAMPLE = 50
CKEY_HLL_P = 10


def _ckey(entity: str, cfg: Config) -> str:
    from .engine import cluster_key
    return cluster_key(entity, cfg)


def _csr_rows(rows: Sequence[dict]) -> tuple:
    """{col: value} rows -> (indptr, indices, data) arrays in column order."""
    p, i, d = array("q", [0]), array("i"), array("f")
    for r in rows:
        for c in sorted(r):
            i.append(int(c))
            d.append(float(r[c]))
        p.append(len(i))
    return p, i, d


def _csr_pairs(pairs: Sequence[tuple]) -> tuple:
    """((cols, vals), ...) rows (cols ascending, as the embedder emits them) -> CSR arrays."""
    p, i, d = array("q", [0]), array("i"), array("f")
    for cols, vals in pairs:
        i.extend(cols)
        d.extend(vals)
        p.append(len(i))
    return p, i, d


def _label_tokens(tokens) -> tuple:
    return tuple(sorted(t for t in tokens if t.startswith(AR.LABEL_PREFIXES)))


def _sig_m(motifs: Sequence[str], common: frozenset) -> str:
    return next((m for m in motifs if m not in common), "-")


class PatternCtx:
    """The pattern layers of one engine run. Created in the parent before the pool starts, so
    the workers inherit it under fork (`needs_fork`)."""

    def __init__(self, cfg: Config, ps: PatternState, embedder=None, detail: bool = False,
                 readonly: bool = False) -> None:
        self.cfg = cfg
        self.ps = ps
        self.detail = detail
        self.readonly = readonly
        self.cold = False
        self.lib = cfg.layer("library")
        self.motifs = cfg.layer("motifs")
        self.arch = cfg.layer("archetypes")
        self.camp = cfg.layer("campaigns")
        self.extras = cfg.layer("extras")
        self.defs = load_library(cfg)
        self.matcher = Matcher(self.defs, cfg)
        # a session may become a campaign candidate (score >= campaign_min_score) only if its
        # rule is >= (campaign_min_score - 0.25) / 0.75: the gate matcher keeps those
        lo = min(cfg.pattern_min_score, max(0.0, (cfg.campaign_min_score - 0.25) / 0.75))
        self.gate = Matcher(self.defs, replace(cfg, pattern_min_score=lo))
        self._net_only = {d.id: tuple(d.kinds) == ("net",) for d in self.defs}
        self.protos: ProtoSet | None = None
        self.emb = embedder
        if embedder is not None:
            self.set_embedder(embedder)
        self.centres = ps.centres if (self.arch and ps.centres is not None
                                      and len(ps.centres)) else None
        self.common = frozenset(ps.motif_common)

    # ------------------------------------------------------------------ construction

    @classmethod
    def for_baseline(cls, cfg: Config) -> "PatternCtx":
        return cls(cfg, PatternState())

    @classmethod
    def for_detect(cls, state, detail: bool = False, readonly: bool = False,
                   cold: bool = False) -> "PatternCtx":
        """cold=True: a targeted run without a baseline (splunk/DESIGN.md 22.12), whose motif
        novelty and campaign "new" are None (not compared), never a default."""
        ps = state.patterns
        if ps is None:
            ps = PatternState()
            if not readonly:
                state.patterns = ps
        elif readonly:
            ps = copy.deepcopy(ps)
        ctx = cls(state.cfg, ps, state.embedder, detail, readonly)
        ctx.cold = cold
        return ctx

    def set_embedder(self, emb) -> None:
        self.emb = emb
        self.protos = self.ps.protoset(self.defs, emb) if self.lib else None

    # ======================================================================= baseline

    def carry(self, a, fp) -> tuple:
        """FPRINT side of a baseline session: (view tuple, motif texts, pre-summary or None).
        The pre-summary is built only for a possible campaign candidate."""
        cfg = self.cfg
        v = build_view(a, fp, cfg)
        mot = tuple(m[0] for m in a.motifs) + tuple(m[0] for m in a.route_motifs)
        pre = None
        if self.camp:
            cand = fp.max_severity >= 2
            if not cand and self.lib:
                cand = any(m.family in ("attack", "abuse") for m in self.gate.match(v))
            if cand and a.kind == "net":
                cand = self._may_link(a, fp, next((m for m in self.gate.match(v)
                                                   if m.family in ("attack", "abuse")), None))
            if cand:
                pre = summary(a, fp, (), cfg)
                pre["end"] = a.end
                pre["motif_list"] = [m[0] for m in a.motifs]
        return (v.to_tuple(), mot, pre)

    def _matches(self, views, Q):
        P = self.protos.score(Q) if (self.lib and self.protos is not None and views) else None
        return [self.matcher.match(v, None if P is None else P[j]) if self.lib else []
                for j, v in enumerate(views)]

    def _may_link(self, a, fp, att) -> bool:
        """A net:/24 session repeats the traffic of its ip: sessions; it is a campaign candidate
        only for what is visible at network level alone (a net-only pattern such as a
        distributed scan or spray, or a distributed signal)."""
        if a.kind != "net":
            return True
        if att is not None and self._net_only.get(att.id):
            return True
        return any(s.kind.startswith("distributed") and s.severity >= 2 for s in fp.signals)

    def baseline_block(self, blk: list) -> list:
        """EMBED side of a block of baseline sessions: [(key, cols, vals, meta, pinfo)]. pinfo is
        (top pattern id, ids with rule >= 0.8, label tokens, motif texts, candidate or None)."""
        cfg = self.cfg
        views = [PatternView.from_tuple(c[0]) for (_k, _r, _m, _t, c) in blk]
        Q = _csr_rows([r for (_k, r, _m, _t, _c) in blk])
        matches = self._matches(views, Q)
        out = []
        for (key, row, meta, tokens, c), ms in zip(blk, matches):
            top = ms[0].id if ms else ""
            strong = tuple(m.id for m in ms if m.rule >= 0.8)
            cand = None
            pre = c[2]
            if pre is not None:
                att = next((m for m in ms if m.family in ("attack", "abuse")), None)
                if (att is not None and att.score >= cfg.campaign_min_score) or pre["maxsev"] >= 2:
                    cand = self._cand(pre, ms, meta["session_id"], meta["entity"], meta["start"],
                                      pre.get("end", meta["start"]))
            out.append((key, tuple(row.keys()), tuple(row.values()), meta,
                        (top, strong, _label_tokens(tokens), c[1], cand)))
        return out

    def _cand(self, pre: dict, ms, sid: str, entity: str, start: float, end: float) -> dict:
        cfg = self.cfg
        att = next((m for m in ms if m.family in ("attack", "abuse")), None)
        d = dict(pre)
        d["attack"] = (att.id, att.score, att.confidence) if att else None
        d["agentic"] = any(m.id == "agentic_attack" and m.score >= cfg.campaign_min_score
                           for m in ms)
        d["top"] = (ms[0].id, ms[0].family, ms[0].score, ms[0].confidence) if ms else None
        sig = dict(d["sig"])
        satt = sig_attack(ms)                 # never cisa_artex_ioc (DESIGN.md 26.5)
        sig["P"] = (satt.id if satt is not None and satt.score >= cfg.campaign_min_score
                    else (f"anom:{d['strongest']}" if d["strongest"] else "-"))
        d["sig"] = sig
        d.update(sid=sid, entity=entity, start=start, end=end, ckey=_ckey(entity, cfg),
                 day=day_of(start), risk=0)
        return d

    def build_state(self, epaths: Sequence, total: int, run, st) -> PatternState:
        """PARENT at baseline: every pass reads the EMBED records in (start, entity) order."""
        cfg = self.cfg
        ps = self.ps
        ps.library = tuple(self.defs)
        ps.library_version = library_version(self.defs)

        def records():
            return heapq.merge(*(parallel.read_run(Path(p)) for p in epaths))

        dim = self.emb.dim if self.emb is not None else 2048
        window_end = run.window[1] if run is not None and run.window else 0.0
        created = day_of(window_end) if window_end else ""
        # Passes 1-4 below need nothing from each other while they read, so they share one
        # read of the records (each read is a k-way merge that decodes every row again); only
        # the archetype assignment, which needs the fitted centres, reads them a second time.
        # The order of the updates within each accumulator is unchanged.
        do_protos = bool(self.lib and self.protos is not None)
        do_motifs = bool(self.motifs)
        do_arch = bool(self.arch)
        do_camp = bool(self.camp)
        sums: dict[str, np.ndarray] = {}
        counts: Counter = Counter()
        cms = CountMin(MOTIF_CMS_WIDTH, MOTIF_CMS_DEPTH) if do_motifs else None
        ss = SpaceSaving(max(64, cfg.motif_capacity)) if do_motifs else None
        thr = AR.sample_threshold(total, cfg.archetype_sample) if do_arch else 0
        sample = []
        cands = []
        if do_protos or do_motifs or do_arch or do_camp:
            for rec in records():
                pi = rec[4] if len(rec) > 4 else None
                # 1. learned prototypes (fixed-point sums: exact for any split)
                if do_protos and pi is not None and pi[1]:
                    cols = np.asarray(rec[1], dtype=np.int64)
                    q = np.rint(np.asarray(rec[2], dtype=np.float64) * FIXED).astype(np.int64)
                    for pid in pi[1]:
                        acc = sums.get(pid)
                        if acc is None:
                            acc = sums[pid] = np.zeros(dim, dtype=np.int64)
                        np.add.at(acc, cols, q)
                        counts[pid] += 1
                # 2. motif count-min and the common-motif candidates
                if do_motifs and pi is not None:
                    for m in set(pi[3]):
                        cms.add(m)
                        ss.add(m)
                # 3a. the hash-ordered archetype sample
                if do_arch:
                    h = AR.in_sample(rec[3]["session_id"], thr)
                    if h is not None:
                        sample.append((h, rec[3]["session_id"], rec[1], rec[2]))
                # 4a. campaign candidates (their motif signature needs the common set: below)
                if do_camp and pi is not None and pi[4] is not None:
                    cands.append(dict(pi[4]))
        if do_protos:
            self.protos = learn_prototypes(self.protos, sums, counts, cfg)
            ps.prototypes = self.protos.to_array()
            ps.proto_ids = list(self.protos.ids)
            ps.proto_learned = list(self.protos.learned)
        if do_motifs:
            lim = cfg.motif_common_share * max(total, 1)
            ps.motif_cms = cms
            ps.motif_common = frozenset(m for m, _n, _e in ss.top(len(ss))
                                        if cms.estimate(m) > lim)
            self.common = ps.motif_common
        # 3b. archetypes: fit on the sample, then assign, label and count all rows
        if do_arch:
            sample.sort(key=lambda t: (t[0], t[1]))
            arch, C, _ids = AR.fit(_csr_pairs([(t[2], t[3]) for t in sample]), cfg, dim=dim,
                                   created=created)
            del sample
            labels = AR.LabelAcc(len(arch))
            pops = AR.Populations(len(arch))
            blk: list = []

            def flush():
                ids, sims = AR.assign_block(C, _csr_pairs([(r[1], r[2]) for r in blk]),
                                            cfg.archetype_min_sim)
                for r, a, s in zip(blk, ids.tolist(), sims.tolist()):
                    m = r[3]
                    pi = r[4] if len(r) > 4 else ("", (), (), (), None)
                    labels.add(a, pi[2], s, m["start"], m["entity"], m["session_id"], pi[0])
                    pops.add(a, day_of(m["start"]), m["session_id"], _ckey(m["entity"], cfg))
                blk.clear()
            if len(arch):
                for rec in records():
                    blk.append(rec)
                    if len(blk) >= PATTERN_BLOCK * 4:
                        flush()
                if blk:
                    flush()
                labels.apply(arch)
            ps.archetypes = arch
            ps.centres = C
            ps.days = list(pops.days)
            ps.arch_hll, ps.arch_keys_hll = pops.sess, pops.keys
        # 4b. baseline campaigns, linked exactly as detect links them
        if do_camp:
            for c in cands:
                c["sig"] = dict(c["sig"], M=_sig_m(c.get("motif_list", ()), self.common))
            cands, _trunc = CP.candidates_sorted(cands, cfg)
            CP.link(cands, ps, cfg, run_tag="baseline")
            idx = CP.hll_index(ps)
            for c in ps.campaigns.values():
                CP.refresh(ps, c, idx)
                if c.status != "merged":
                    c.status = "dormant"
            if window_end:
                CP.evict(ps, window_end, cfg)
        # 5. the extras profile from the baseline's episodes
        if self.extras and run is not None and getattr(run, "episodes", None):
            ps.extras_profile = EX.learn_profile({}, run.episodes, cfg)
        return ps

    # ========================================================================= detect

    def live_block(self, blk: list, motifs: list | None) -> list:
        """FPRINT+EMBED side of a block of live sessions [(agg, fp, row)] -> [(pat, extra)]:
        pat is the compact tuple the parent keeps (top, attack, archetype, similarity,
        candidate, label tokens of unassigned rows), extra goes into the fingerprint spill."""
        cfg = self.cfg
        views = [build_view(a, fp, cfg) for a, fp, _r in blk]
        Q = _csr_pairs([(tuple(r.keys()), tuple(r.values())) for _a, _f, r in blk])
        matches = self._matches(views, Q)
        if self.centres is not None:
            ids, sims = AR.assign_block(self.centres, Q, cfg.archetype_min_sim)
            ids, sims = ids.tolist(), sims.tolist()
        else:
            ids, sims = [-2] * len(blk), [0.0] * len(blk)
        out = []
        for (a, fp, _row), v, ms, ai, sim in zip(blk, views, matches, ids, sims):
            top = (ms[0].id, ms[0].family, ms[0].score, ms[0].confidence) if ms else None
            att = next((m for m in ms if m.family in ("attack", "abuse")), None)
            cand = None
            if self.camp and (att is not None or fp.max_severity >= 2) and self._may_link(a, fp, att):
                pre = summary(a, fp, ms, cfg, self.common)
                cand = self._cand(pre, ms, a.session_id, a.entity, a.start, a.end)
            ltoks = (_label_tokens(fp.tokens)
                     if ai == AR.UNASSIGNED or sim < cfg.emerging_weak_sim else ())
            cxm = next((m for m in ms if m.id == CISA_PATTERN), None)
            pat = (top, (att.id, att.score, att.confidence) if att else None, ai,
                   round(float(sim), 4), cand, ltoks, cxm.score if cxm is not None else None)
            extra = {"matched_patterns": [m.to_dict() for m in ms],
                     "motif_list": [list(m) for m in a.motifs],
                     "route_motif_list": [list(m) for m in a.route_motifs]}
            if self.detail:
                extra["pattern_view"] = v.features()
            if motifs is not None:
                ck = hash32(_ckey(a.entity, cfg), 7)
                for kind, lst in (("class", a.motifs), ("route", a.route_motifs)):
                    for m, n in lst:
                        motifs[parallel.crc(m) % MOTIF_SHARDS].append(
                            ((a.start, a.entity, m, kind), ck, a.session_id, int(n)))
            out.append((pat, extra))
        return out

    def detect_parent(self, lives, types, Q, window, stats, run, work: Path, nparts: int,
                      episodes=None, targeted: bool = False) -> "PatternRun":
        pr = PatternRun(self, lives, window, stats, work)
        pr.targeted = targeted
        pr.flag_patterns(types)
        # populations and emerging behaviour need the whole live population: a targeted run
        # (DESIGN.md section 24) does not evaluate them
        if self.arch and self.ps.archetypes and self.centres is not None and not targeted:
            pr.populations()
        if self.arch and not targeted:
            pr.emerging(Q)
        if self.motifs:
            pr.mine_motifs(types)
        if self.camp:
            eps = episodes if episodes is not None else (getattr(run, "episodes", None) or [])
            pr.campaigns(types, eps)
        return pr


class PatternRun:
    """The parent's pattern results of one detect run (section 13), then the report blocks."""

    def __init__(self, ctx: PatternCtx, lives, window, stats, work: Path) -> None:
        self.ctx, self.cfg, self.ps = ctx, ctx.cfg, ctx.ps
        self.lives = lives
        self.window = window
        self.stats = stats
        self.work = work
        self.pop = None
        self.emerg: list[dict] = []
        self.emerging_of: dict[int, str] = {}
        self.emerging_trunc = 0
        self.motif_info: dict[tuple, tuple] = {}     # (motif, kind) -> (cluster keys, baseline)
        self.motif_block: dict | None = None
        self.member_of: dict[int, str] = {}
        self.devices_of: dict[str, list[str]] = {}   # campaign -> Defender devices (Threat IPs)
        self.new: set = set()
        self.touched: set = set()
        self.camp_trunc = 0
        self.unlinked: list = []
        self.anoms_of: dict[str, list[str]] = {}
        self.arch_status: dict[int, str] = {}
        self.targeted = False

    # ---------------------------------------------------------------- PATTERN flags

    def flag_patterns(self, types) -> None:
        cfg = self.cfg
        if not self.ctx.lib:
            return
        for j, x in enumerate(self.lives):
            top = x.pat[0] if x.pat else None
            att = x.pat[1] if x.pat else None
            if "PATTERN" in types[j]:
                continue
            if (top and top[1] == "attack" and top[2] >= cfg.pattern_flag_score
                    and top[3] == "high"):
                types[j].append("PATTERN")
            elif (x.pat and len(x.pat) > 6 and x.pat[6] is not None
                  and x.pat[6] >= cfg.pattern_flag_score):
                # a qualifying CISA indicator match (pat[6]: its score; it ranks behind the
                # behavioural attack, so it need not be top or att) is reported whatever the
                # behaviour looks like (a browser session from a listed address); the verdict
                # caps it
                types[j].append("PATTERN")

    # ------------------------------------------------------------------ populations

    def populations(self) -> None:
        cfg, ps = self.cfg, self.ps
        arch = ps.archetypes
        k = len(arch)
        pops = AR.Populations(k, ps.days, ps.arch_hll, ps.arch_keys_hll)
        live: dict[int, list] = {}
        hll: dict[int, HyperLogLog] = {}
        live_days = set()
        for x in self.lives:
            a = x.pat[2] if x.pat else -2
            if a < -1:
                continue
            day = day_of(x.start)
            live_days.add(day)
            ck = _ckey(x.entity, cfg)
            pops.add(a, day, x.sid, ck)
            c = live.setdefault(a, [0, 0])
            c[0] += 1
            h = hll.get(a)
            if h is None:
                h = hll[a] = HyperLogLog(CKEY_HLL_P)
            h.add_str(ck)
        for a, h in hll.items():
            live[a][1] = h.estimate()
        base_days = [d for d in pops.days if d not in live_days and
                     (not self.window or d < day_of(self.window[0]))]
        self.pop = AR.population_report(arch, pops, base_days, sorted(live_days), live,
                                        self.window, cfg)
        for a, row in enumerate(self.pop["archetypes"]):
            self.arch_status[a] = row["status"]
        if not self.ctx.readonly:
            ps.days, ps.arch_hll, ps.arch_keys_hll = list(pops.days), pops.sess, pops.keys

    # --------------------------------------------------------------------- emerging

    def emerging(self, Q) -> None:
        """New behaviour: unassigned (or weakly assigned, below emerging_weak_sim) live rows
        linked by range search + union-find, like CLUSTER but without the signal requirement
        (section 13.5)."""
        from .engine import DIM, _take
        from .store import SparseStore
        cfg = self.cfg
        lives = self.lives
        if self.pop is not None:
            arch = self.ps.archetypes
            for a, row in enumerate(self.pop["archetypes"]):
                if row["status"] == "emerging":
                    self.emerg.append({"id": arch[a].id, "kind": "rare", "label": list(arch[a].label),
                                       "sessions": row["live_sessions"],
                                       "cluster_keys": row["live_keys"],
                                       "top_pattern": arch[a].pattern})
        # Residual rows: unassigned, or held by their archetype only weakly (a new client
        # population whose nearest archetype is merely "some browser" is new behaviour).
        weak = cfg.emerging_weak_sim
        un = [j for j, x in enumerate(lives)
              if x.pat and (x.pat[2] == AR.UNASSIGNED or (x.pat[2] >= 0 and x.pat[3] < weak))]
        if self.ctx.centres is None:
            return
        if len(un) > cfg.emerging_residual_max:
            thr = AR.sample_threshold(len(un), cfg.emerging_residual_max)
            keep = [j for j in un if AR.in_sample(lives[j].sid, thr) is not None]
            self.emerging_trunc = len(un) - len(keep)
            un = keep
        if len(un) < 2:
            return
        sub = _take(Q, un)
        tmp = SparseStore(DIM, max(len(un), 1), cfg.score_block_cells)
        tmp.add_csr(sub[0], sub[1], sub[2],
                    [{"session_id": f"q{n}", "entity": lives[j].entity, "kind": lives[j].kind,
                      "start": lives[j].start} for n, j in enumerate(un)])
        links = tmp.range_many(sub, cfg.emerging_link)
        parent = list(range(len(un)))

        def find(a: int) -> int:
            while parent[a] != a:
                parent[a] = parent[parent[a]]
                a = parent[a]
            return a
        deg = Counter()
        for a, b, _s in links:
            if a == b or lives[un[a]].entity == lives[un[b]].entity:
                continue
            deg[a] += 1
            ra, rb = find(a), find(b)
            if ra != rb:
                parent[max(ra, rb)] = min(ra, rb)
        groups: dict[int, list[int]] = {}
        for n in range(len(un)):
            groups.setdefault(find(n), []).append(n)
        found = []
        for ms in groups.values():
            if len(ms) < 2:
                continue
            keys = {_ckey(lives[un[n]].entity, cfg) for n in ms}
            if len(keys) < cfg.emerging_min_entities:
                continue
            centre = min(ms, key=lambda n: (-deg[n], lives[un[n]].start, lives[un[n]].sid))
            cq = _take(sub, [centre])
            sims = AR.score_dense(self.ctx.centres, cq)
            if sims.size and float(sims.max()) >= cfg.archetype_merge_sim:
                continue
            found.append((ms, keys))
        found.sort(key=lambda t: min((lives[un[n]].start, lives[un[n]].entity) for n in t[0]))
        day = day_of(self.window[0]).replace("-", "") if self.window else "00000000"
        for no, (ms, keys) in enumerate(found, 1):
            eid = f"E{day}-{no}"
            js = sorted((un[n] for n in ms), key=lambda j: (lives[j].start, lives[j].entity))
            df: Counter = Counter()
            pats: Counter = Counter()
            best: dict[str, float] = {}
            for j in js:
                df.update(lives[j].pat[5])
                top = lives[j].pat[0]
                if top:
                    pats[top[0]] += 1
                    best[top[0]] = max(best.get(top[0], 0.0), top[2])
                self.emerging_of[j] = eid
            nj = len(js)
            label = [t for t, _c in sorted(df.items(), key=lambda kv: (-kv[1], kv[0]))
                     [:EMERGING_LABEL]]
            tp = min(pats.items(), key=lambda kv: (-kv[1], kv[0]))[0] if pats else ""
            self.emerg.append({
                "id": eid, "kind": "new", "label": label, "sessions": nj,
                "entities": len({lives[j].entity for j in js}), "cluster_keys": len(keys),
                "top_pattern": tp, "top_pattern_score": round(best.get(tp, 0.0), 3),
                "max_severity": max(lives[j].maxsev for j in js),
                "sessions_sample": [lives[j].sid for j in js[:EMERGING_SAMPLE]]})

    # ----------------------------------------------------------------------- motifs

    def mine_motifs(self, types) -> None:
        """Per shard: merge in (start, entity) order into one Space-Saving with KMV
        attachments; shared and novel motifs against the baseline count-min (13.6)."""
        cfg = self.cfg
        cms = self.ps.motif_cms
        cold = self.ctx.cold
        flagged = {x.sid for j, x in enumerate(self.lives) if types[j]}
        cap = max(16, cfg.motif_capacity // MOTIF_SHARDS)
        shared, novel = [], []
        root = self.work / "motifs"
        for sh in range(MOTIF_SHARDS):
            d = root / f"s{sh:02d}"
            if not d.is_dir():
                continue
            ss = SpaceSaving(cap)
            for (start, entity, m, kind), ck, sid, n in parallel.merge_runs(d, cfg.merge_fanin):
                key = (m, kind)
                ss.add(key)
                at = ss.attach.get(key)
                if at is None:
                    at = ss.attach[key] = [KMV(64), KMV(64), start, start, 0, [], 0]
                at[0].add(hash32(entity, 11))
                at[1].add(ck)
                at[3] = start
                at[6] += n
                if sid in flagged:
                    at[4] += 1
                if len(at[5]) < MOTIF_EXAMPLES and sid not in at[5]:
                    at[5].append(sid)
            for (m, kind), cnt, err in ss.top(len(ss)):
                at = ss.attach.get((m, kind))
                if at is None:
                    continue
                base = cms.estimate(m) if cms is not None else None
                keys = at[1].estimate()
                self.motif_info[(m, kind)] = (keys, base)
                row = {"motif": m, "kind": kind, "sessions": cnt, "entities": at[0].estimate(),
                       "cluster_keys": keys,
                       "baseline": None if cold else (base if base is not None else 0),
                       "first_seen": at[2], "error": err, "examples": list(at[5])}
                if keys >= cfg.motif_shared_entities and (base is None or base <= cfg.motif_rare_max):
                    shared.append(row)
                if at[4] and base == 0:
                    novel.append(dict(row, flagged=at[4]))
        shared.sort(key=lambda r: (-r["cluster_keys"], r["motif"], r["kind"]))
        novel.sort(key=lambda r: (-r["flagged"], -r["sessions"], r["motif"], r["kind"]))
        self.motif_block = {"shared": shared[:MOTIFS_LISTED], "novel": novel[:MOTIFS_LISTED]}

    def motifs_of(self, fpd: dict) -> list[dict]:
        out = []
        cms = self.ps.motif_cms
        for kind, lst in (("class", fpd.get("motif_list", ())),
                          ("route", fpd.get("route_motif_list", ()))):
            for m, n in lst:
                keys, base = self.motif_info.get((m, kind), (1, None))
                if base is None and cms is not None:
                    base = cms.estimate(m)
                out.append({"motif": m, "kind": kind, "count": int(n),
                            "novel": (None if self.ctx.cold else
                                      bool(base == 0) if cms is not None else False),
                            "shared_by": int(keys)})
        return out

    # -------------------------------------------------------------------- campaigns

    def campaigns(self, types, episodes) -> None:
        cfg, ps = self.cfg, self.ps
        lives = self.lives
        cands = []
        for j, x in enumerate(lives):
            c = x.pat[4] if x.pat else None
            if c is None:
                continue
            att = c.get("attack")
            ok = (att is not None and att[1] >= cfg.campaign_min_score) or \
                 (bool(types[j]) and c["maxsev"] >= 2) or \
                 (j in self.emerging_of and x.pat[0] and x.pat[0][1] in ("attack", "abuse"))
            if ok:
                c = dict(c)
                c["j"] = j
                cands.append(c)
        cands, self.camp_trunc = CP.candidates_sorted(cands, cfg)
        for c in ps.campaigns.values():
            if c.status != "merged":
                c.status = "dormant"
            c.live_sessions = []
        run_tag = day_of(self.window[0]) if self.window else ""
        member_of, touched, new = CP.link(cands, ps, cfg, run_tag=run_tag)
        # no campaign is "new" or "known" without a baseline: None, not compared
        self.new, self.touched = (None if self.ctx.cold else new), touched
        members: dict[str, list[dict]] = {}
        for i, cid in member_of.items():
            cid = CP._resolve(ps, cid)
            self.member_of[cands[i]["j"]] = cid
            members.setdefault(cid, []).append(cands[i])
        idx = CP.hll_index(ps) if members else {}
        for cid in sorted(members):
            camp = ps.campaigns[cid]
            CP.refresh(ps, camp, idx)
            camp.live_sessions = [m["sid"] for m in members[cid][:LIVE_SAMPLE]]
        # kill chains: qualifying extra-source episodes joined to the live campaigns (and web
        # stages alone for agentic campaigns)
        eps = EX.qualifying(episodes, ps.extras_profile) if self.ctx.extras else []
        eps.sort(key=lambda d: (d["first"], d["key"]))
        camps = [ps.campaigns[c] for c in sorted(members)]
        t0 = {}
        for cid, ms in members.items():
            hostile = [m["start"] for m in ms if m.get("attack") or m["maxsev"] >= 2]
            t0[cid] = min(hostile or [m["start"] for m in ms])
        joined, self.unlinked = CP.join_episodes(camps, t0, eps, cfg) if eps else ({}, [])
        for cid, evs in joined.items():
            devs = sorted({e["device"] for e in evs if e["source"] == "mde_proc" and e.get("device")})
            if devs:
                self.devices_of[cid] = devs
        counts = {s: self.stats.get("extras_" + s, 0) for s in EX.SOURCES}
        missing = CP.missing_sources(counts)
        for cid, ms in members.items():
            camp = ps.campaigns[cid]
            evs = joined.get(cid, [])
            if not evs and not camp.agentic and not camp.kill_chain:
                continue
            web: dict[str, float] = {}
            for m in ms:
                for s, t in (m.get("stages") or {}).items():
                    if s not in web or t < web[s]:
                        web[s] = t
            kc = CP.kill_chain(web, evs, camp.success, cfg, missing)
            if kc:
                camp.kill_chain = kc
        if cfg.flag_campaigns:
            for j, cid in self.member_of.items():
                camp = ps.campaigns[cid]
                if CP.is_flaggable(camp, cfg) and "CAMPAIGN" not in types[j]:
                    types[j].append("CAMPAIGN")
        if self.window:
            CP.evict(ps, self.window[1], cfg)

    def members_by_campaign(self) -> dict[str, list[dict]]:
        """{campaign id: member dicts of rollup.campaign} in (start, entity) order."""
        out: dict[str, list[dict]] = {}
        cfg = self.cfg
        for j in sorted(self.member_of):
            x = self.lives[j]
            xr = x.xr or (None, None, None, None)
            out.setdefault(self.member_of[j], []).append({
                "cls": x.cls, "start": x.start, "end": x.end, "entity": x.entity,
                "net": _ckey(x.entity, cfg), "requests": x.requests, "seq": xr[0], "lim": xr[1],
                "host": xr[3], "sigs": x.signals,
                "rx": getattr(x, "rx", 0)})
        return out

    # ---------------------------------------------------------------- per anomaly

    def annotate(self, a: dict, j: int, fpd: dict) -> None:
        x = self.lives[j]
        a["matched_patterns"] = list(fpd.get("matched_patterns", ())) if self.ctx.lib else []
        a["archetype"] = self._arch(x, full=True)
        if self.ctx.motifs:
            a["motifs"] = self.motifs_of(fpd)
        feats = fpd.get("features", {})
        a["timing"] = {"shape": feats.get("timing", ""), "think_p50": feats.get("think_p50", 0.0),
                       "period_s": feats.get("period_s", 0.0), "jitter_s": feats.get("jitter_s", 0.0)}
        a["stages"] = feats.get("stages", {})
        cid = self.member_of.get(j)
        if cid and cid in self.ps.campaigns:
            c = self.ps.campaigns[cid]
            d = CP.summary_for_anomaly(c, self.new)
            d["success"] = dict(c.success)
            d["kill_chain"] = c.kill_chain
            if c.tooling:
                d["tooling"] = [dict(t) for t in c.tooling]
            a["campaign"] = d
            self.anoms_of.setdefault(cid, []).append(x.sid)
        else:
            a["campaign"] = None
        if j in self.emerging_of:
            a["emerging"] = self.emerging_of[j]

    def _arch(self, x, full: bool) -> dict | None:
        a = x.pat[2] if x.pat else -2
        if a < 0 or a >= len(self.ps.archetypes):
            return None
        ar = self.ps.archetypes[a]
        d = {"id": ar.id, "sim": x.pat[3]}
        if full:
            d["label"] = list(ar.label)
            if not self.targeted:
                d["status"] = self.arch_status.get(a, "stable")
        return d

    def result_fields(self, r: dict, j: int, fpd: dict) -> None:
        x = self.lives[j]
        ms = list(fpd.get("matched_patterns", ()))
        r["matched_patterns"] = ms if r.get("types") else ms[:1]
        r["archetype"] = self._arch(x, full=False)
        r["campaign"] = self.member_of.get(j)
        r["motifs"] = self.motifs_of(fpd) if self.ctx.motifs else []
        feats = fpd.get("features", {})
        r["timing"] = {"shape": feats.get("timing", ""), "think_p50": feats.get("think_p50", 0.0),
                       "period_s": feats.get("period_s", 0.0), "jitter_s": feats.get("jitter_s", 0.0)}
        r["pattern_view"] = fpd.get("pattern_view", {})

    # ------------------------------------------------------------------- report

    def finish(self, report: dict, anomalies: list[dict]) -> None:
        cfg, ps, ctx = self.cfg, self.ps, self.ctx
        layers = [n for n in ("library", "motifs", "archetypes", "campaigns", "extras")
                  if cfg.layer(n)]
        # risk of the campaigns from their anomalies (the heuristic, cheap)
        if ctx.camp:
            from .analyst import heuristic_risk
            for a in anomalies:
                c = a.get("campaign")
                if c and c["id"] in ps.campaigns:
                    camp = ps.campaigns[c["id"]]
                    camp.max_risk = max(camp.max_risk, heuristic_risk(a, None, cfg.campaign_min_keys))
        if ctx.lib:
            counts: dict[str, list] = {}
            unmatched = 0
            flagged = {a["session_id"] for a in anomalies}
            for x in self.lives:
                top = x.pat[0] if x.pat else None
                if not top:
                    unmatched += 1
                    continue
                c = counts.setdefault(top[0], [0, set(), 0])
                c[0] += 1
                if len(c[1]) < 1_000_000:
                    c[1].add(x.entity)
                if x.sid in flagged:
                    c[2] += 1
            report["patterns"] = {
                "library_version": library_version(ctx.defs), "layers": layers,
                "counts": {k: {"sessions": v[0], "entities": len(v[1]), "anomalies": v[2]}
                           for k, v in sorted(counts.items())},
                "unmatched": unmatched}
        if ctx.arch:
            report["archetypes"] = self.pop["archetypes"] if self.pop else []
            report["emerging"] = self.emerg
            report["vanished"] = self.pop["vanished"] if self.pop else []
            report["drift"] = self.pop["drift"] if self.pop else {"jsd": 0.0, "top": []}
            if self.emerging_trunc:
                report["emerging_truncated"] = self.emerging_trunc
        if ctx.motifs:
            report["motifs"] = self.motif_block or {"shared": [], "novel": []}
        if ctx.camp:
            shown = [c for c in sorted(ps.campaigns.values(), key=lambda c: (_cno(c.id), c.id))
                     if c.status == "active"]
            idx = CP.hll_index(ps)
            report["campaigns"] = [CP.report_dict(ps, c, self.new, self.anoms_of, idx)
                                   for c in shown]
            # the two-axis rollup of each campaign over this run's member sessions (13.14 F.5)
            ms = self.members_by_campaign()
            for c, d in zip(shown, report["campaigns"]):
                d["classification"] = rollup.campaign(ms.get(c.id, []), cfg, tooling=c.tooling,
                                                      kill_chain=c.kill_chain, cisa=c.cisa)
            if self.camp_trunc:
                report["campaigns_truncated"] = self.camp_trunc
        if ctx.extras:
            report["extras_unlinked"] = [_unlinked(d) for d in self.unlinked]
            if self.stats.get("extras_truncated"):
                report["extras_truncated"] = int(self.stats["extras_truncated"])
        src = report.get("sources")
        if isinstance(src, dict):
            for s in EX.SOURCES:
                src[s] = int(src.get(s, 0) or 0) or int(self.stats.get("extras_" + s, 0))


def _cno(cid: str) -> int:
    return int(cid[1:]) if cid[1:].isdigit() else 0


def _unlinked(d: dict) -> dict:
    return {"source": d["source"], "stage": d["stage"], "first": d["first"], "last": d["last"],
            "n": d["n"], "what": CP._what(d), "device": d.get("device", ""),
            "ips": list(d.get("ips", ()))[:4], "verbs": list(d.get("verbs", ()))}


__all__ = ["PatternCtx", "PatternRun", "PATTERN_BLOCK", "MOTIF_SHARDS"]
