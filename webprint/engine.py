"""The engine: logs (or aggregate files) → aggregates → fingerprints → vectors → OUTLIER and
CLUSTER detection, the versioned on-disk state, tuning and the streaming pipeline
(DESIGN.md section 12).

Scale shapes everything here (section 2):

* Batch input becomes an `AggRun`: the partitioned, spilled aggregates of the map-shuffle-reduce
  plan (`parallel.py`) plus the parent's merged cross-session projections. The engine never holds
  all requests, and holds all aggregates only as compact per-session tuples.
* A baseline is fingerprinted **in order** (each session against the history before it,
  entraprint's rule) per partition: an entity's history never leaves its partition, and
  store-wide popularity is read as of each session from the merged `FirstUse` table, so the
  partitioned pass gives the same fingerprints as one sequential pass.
* Detection fingerprints and embeds per partition, scores all live sessions in query blocks
  (`SparseStore.search_many`), and reads fingerprints, edges and features back from the spills
  **only for the sessions it reports**.
* The state is a directory of versions with an atomic `CURRENT` pointer: a crash leaves the old
  or the new version current, never a mix.

Determinism: every result is a function of the sorted input; parallel results are combined in
partition order and then sorted on total orders, so `--workers` never changes a byte.
"""
from __future__ import annotations

import heapq
import json
import math
import os
import random
import shutil
import sys
from array import array
from collections import Counter
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable, Iterator, Sequence

from . import (__version__, artex, cisa, classify, ipstats, jsonio, parallel, react, rollup, traffic,
               xmetrics)
from .aggregate import (BlockIndex, SessionAgg, acc_factory, drop_benign_nets, iter_aggs,
                        mark_distributed, mark_waf_then_success, projections)
from .baseline import FirstUse, ProfileStore
from .catalogue import signal_ids
from .config import Config, subnet_of
from .correlate import Correlator, correlate
from .embed import HashingEmbedder
from .enrich import Enricher
from .fingerprint import (BatchStats, Fingerprint, _BatchAcc, doc_freq, fingerprint_agg,
                          learn_stop_tokens)
from .parser import TimeBucketDeduper, WebRequest, parse_record
from .patternrun import MOTIF_SHARDS, PATTERN_BLOCK, PatternCtx as _PatternCtx
from .progress import Progress, silent
from .sessionize import StreamingSessionizer, views
from .store import SparseStore
from .vectors import dot, percentile
from .store import np
from .waf import WafHit

STATE_FORMAT = 2
STATE_FORMAT_SAMPLED = 3      # a sampled baseline's state (0.1.8 R7); exact states stay 2
KEEP_VERSIONS = 3
DIM = 2048
DETAIL_INLINE_MAX = 10_000
EDGES_REPORTED = 25
CLUSTER_ENTITIES_SHOWN = 20


# ============================================================================== AggRun

@dataclass
class AggRun:
    """Result of MAP + JOIN + REDUCE (section 2.3). Owns its spill directory (a context
    manager; closing removes it)."""
    cfg: Config
    parts: list[Path]
    sessions: int
    requests: int
    window: tuple[float, float] | None
    parse_stats: Counter
    marks: dict[str, dict]
    blocks: BlockIndex
    batch: BatchStats
    first_use: FirstUse | None
    site_via: dict[str, list[int]]
    sources: Counter = field(default_factory=Counter)
    root: Path | None = None
    owned: bool = False
    episodes: list = field(default_factory=list)   # extra-source episodes (section 13.9)
    target: object = None                          # target.Target of a targeted run (section 24)
    thin_ips: list = field(default_factory=list)   # Threat IPs thin tallies (section 25)
    signins: dict | None = None                    # Threat IPs sign-in tally {ip: [fail, ok]}
    artex_x: tuple | None = None                   # extras marks (artex.XMarks.to_tuple)

    def __iter__(self) -> Iterator[SessionAgg]:
        """k-way merge of the parts by (start, entity), marks applied."""
        for _k, t in parallel.merge_aggs_spills(self.parts):
            yield parallel.apply_marks(SessionAgg.from_wire(t), self.marks, self.blocks, self.cfg)

    def iter_part(self, path: Path) -> Iterator[SessionAgg]:
        for a in parallel.read_aggs_spill(path):
            yield parallel.apply_marks(a, self.marks, self.blocks, self.cfg)

    def close(self) -> None:
        if self.owned and self.root is not None:
            shutil.rmtree(self.root, ignore_errors=True)
            self.root = None

    def __enter__(self) -> "AggRun":
        return self

    def __exit__(self, *exc) -> None:
        self.close()


def _is_agg_file(path: Path) -> bool:
    # the header line holds the whole config before the "webprint_aggs" key (sorted keys), so
    # a fixed 4 KB sniff missed files exported with a larger config: read the first line
    try:
        with jsonio.open_any(path, "rb") as fp:
            head = fp.readline(1 << 20)
    except OSError:
        return False
    return b'"webprint_aggs"' in head


def _ingest_aggs(files: Sequence[Path], cfg: Config, root: Path, purpose: str, target=None
                 ) -> list[parallel.ReduceOut]:
    """Aggregate files (`export`): streamed and routed to partitions by group; each partition
    produces the same projections a REDUCE task would. A target keeps its own entities only."""
    sp = parallel.Spiller(root, "aggin", cfg.spill_records, cfg.spill_compress)
    for f in files:
        for a in iter_aggs(f):
            if target is not None and not target.keep_entity(a.entity):
                continue
            sp.add("ap", parallel.partition_of(a, cfg), ((a.start, a.entity), a.to_wire()))
    sp.close()
    outs = []
    for p in range(cfg.partitions):
        d = root / "ap" / f"{p:05d}"
        if not d.is_dir():
            continue
        aggs = [SessionAgg.from_wire(x) for _k, x in parallel.merge_runs(d, cfg.merge_fanin)]
        shutil.rmtree(d, ignore_errors=True)
        out = parallel.ReduceOut(p, str(root / "aggs" / f"a{p:05d}.run"))
        batch = _BatchAcc(cfg.popularity_cap)
        fu = FirstUse(cfg.popularity_cap, cfg.popularity_keys) if purpose == "baseline" else None
        for a in aggs:
            pr = projections(a, cfg)
            if pr.thin is not None:
                out.thins.append(pr.thin)
            out.blocks.extend(pr.blocks)
            batch.add(a.kind, a.entity, pr.batch_routes, pr.batch_uas)
            if fu is not None:
                for t, k in pr.first_use:
                    fu.add(t, k, a.start, a.entity)
            for site, via, total in pr.site_via:
                c = out.site_via.setdefault(site, [0, 0])
                c[0] += via
                c[1] += total
            out.first = a.start if out.first is None else min(out.first, a.start)
            out.last = a.end if out.last is None else max(out.last, a.end)
            for cat, n in a.categories.items():
                out.sources[cat] += n
        out.requests = sum(a.requests for a in aggs)
        out.batch, out.first_use = batch.stats(), fu
        (root / "aggs").mkdir(parents=True, exist_ok=True)
        out.sessions = parallel.write_aggs_spill(Path(out.path), aggs, cfg.spill_compress)
        outs.append(out)
    return outs


def aggs_from_paths(paths: Sequence[str | Path], cfg: Config, *, purpose: str = "detect",
                    prog: Progress | None = None, pool=None, target=None) -> AggRun:
    """Log files, or aggregate files written by `export` (sniffed by the "webprint_aggs" key in
    the first line); mixed input is allowed. purpose "baseline" also collects first-use.
    `target` (target.Target, section 24): only the target's sessions; never with "baseline"."""
    if target is not None and purpose == "baseline":
        raise ValueError("a baseline run takes no target")
    from .parser import expand_paths
    files = expand_paths(paths)
    if not files:
        raise FileNotFoundError("no input files")
    for f in files:
        if not f.exists():
            raise FileNotFoundError(f"{f}: no such file")
    agg_files = [f for f in files if _is_agg_file(f)]
    log_files = [f for f in files if f not in agg_files]
    root, owned = parallel.fresh_spill_dir(cfg)
    try:
        parallel.check_space(log_files, root)
        outs: list[parallel.ReduceOut] = []
        stats: Counter = Counter()
        if log_files:
            res = parallel.run_plan(log_files, cfg, root, purpose=purpose, prog=prog,
                                    target=target)
            stats.update(res.parse_stats)
            # re-wrap the plan's merged result as one pseudo-output so agg files can join it
            run = _run_from(cfg, res, root, owned, target)
            if not agg_files:
                return run
            outs.extend(_outs_from_parts(run))
            episodes = run.episodes
        else:
            episodes = []
        if agg_files:
            outs.extend(_ingest_aggs(agg_files, cfg, root, purpose, target))
        res = parallel.merge_outputs(outs, cfg, purpose)
        res.parse_stats.update(stats)
        res.episodes = episodes
        if log_files:
            res.thin_ips, res.signins = list(run.thin_ips), run.signins
            res.artex_x = run.artex_x
        return _run_from(cfg, res, root, owned, target)
    except BaseException:
        if owned:
            shutil.rmtree(root, ignore_errors=True)
        raise


def _outs_from_parts(run: AggRun) -> list[parallel.ReduceOut]:
    """Projections of an existing run's parts (used only for mixed log + aggregate input)."""
    outs = []
    cfg = run.cfg
    for path in run.parts:
        out = parallel.ReduceOut(0, str(path))
        batch = _BatchAcc(cfg.popularity_cap)
        fu = FirstUse(cfg.popularity_cap, cfg.popularity_keys) if run.first_use is not None else None
        n = 0
        for a in parallel.read_aggs_spill(path):
            n += 1
            pr = projections(a, cfg)
            if pr.thin is not None:
                out.thins.append(pr.thin)
            out.blocks.extend(pr.blocks)
            batch.add(a.kind, a.entity, pr.batch_routes, pr.batch_uas)
            if fu is not None:
                for t, k in pr.first_use:
                    fu.add(t, k, a.start, a.entity)
            for site, via, total in pr.site_via:
                c = out.site_via.setdefault(site, [0, 0])
                c[0] += via
                c[1] += total
            out.first = a.start if out.first is None else min(out.first, a.start)
            out.last = a.end if out.last is None else max(out.last, a.end)
        out.sessions = n
        out.batch, out.first_use = batch.stats(), fu
        outs.append(out)
    if outs:
        outs[0].requests = run.requests
        outs[0].sources = Counter(run.sources)
    return outs


def _run_from(cfg: Config, res: parallel.PlanResult, root: Path, owned: bool,
              target=None) -> AggRun:
    return AggRun(cfg, res.parts, res.sessions, res.requests, res.window, res.parse_stats,
                  res.marks, res.blocks, res.batch, res.first_use, res.site_via, res.sources,
                  root, owned, list(getattr(res, "episodes", ()) or ()), target,
                  list(getattr(res, "thin_ips", ()) or ()), getattr(res, "signins", None),
                  getattr(res, "artex_x", None))


def aggs_from_records(records: Iterable[dict], cfg: Config, *, purpose: str = "detect",
                      target=None) -> AggRun:
    """In memory, workers=1: tests and LivePipeline's small polls. The records go through the
    very same plan (written to a private JSONL file first), so there is one code path."""
    cfg1 = replace(cfg, workers=1)
    root, owned = parallel.fresh_spill_dir(cfg1)
    try:
        src = root / "input.jsonl"
        with open(src, "w", encoding="utf-8") as fp:
            for rec in records:
                fp.write(json.dumps(rec, ensure_ascii=False) + "\n")
        sub = root / "run"
        sub.mkdir()
        res = parallel.run_plan([src], cfg1, sub, purpose=purpose, target=target)
        return _run_from(cfg1, res, root, owned, target)
    except BaseException:
        shutil.rmtree(root, ignore_errors=True)
        raise


def requests_from_records(records: Iterable[dict], cfg: Config,
                          stats: Counter | None = None) -> list[WebRequest]:
    """Small inputs only (tests): parse + correlate() + enrich."""
    if stats is None:
        stats = Counter()
    items = [it for it in (parse_record(r, cfg, stats) for r in records)
             if type(it) in (WebRequest, WafHit)]
    enr = Enricher(cfg)
    try:
        return [enr.apply(r) for r in correlate(items, cfg, stats)]
    finally:
        enr.close()


# ============================================================================== State

@dataclass
class State:
    cfg: Config
    profiles: ProfileStore
    store: SparseStore
    stop_tokens: list[str] = field(default_factory=list)
    patterns: object | None = None   # PatternState (section 13.10) once patterns.py exists
    version: int = 0
    reported_until: float = 0.0
    # a sampled baseline (0.1.8, budget.check_sampling's block): written as state.json
    # "sampling" with format 3, so a reader that predates it refuses the state rather than
    # showing a sample as exact (R7); None for an exact state (format 2, unchanged)
    sampling: dict | None = None
    _embedder: HashingEmbedder | None = field(default=None, repr=False, compare=False)
    patterns_changed: bool = field(default=False, repr=False, compare=False)

    @property
    def embedder(self) -> HashingEmbedder:
        if self._embedder is None:
            self._embedder = HashingEmbedder(self.store.dim, self.stop_tokens)
        return self._embedder

    def save(self, d: Path) -> int:
        """Write v<N+1>.tmp/, fsync, rename to v<N+1>/, then point CURRENT at it atomically and
        keep the KEEP_VERSIONS newest versions."""
        d = Path(d)
        d.mkdir(parents=True, exist_ok=True)
        cur = _current_version(d)
        # past every vNNNN/ on disk, not only CURRENT: a save that crashed after its rename
        # and before CURRENT moved leaves a complete vN+1/ that CURRENT does not name, and
        # os.replace onto that non-empty directory would fail every later save
        v = max(self.version, cur, _highest_version(d)) + 1
        name = f"v{v:04d}"
        tmp = d / (name + ".tmp")
        shutil.rmtree(tmp, ignore_errors=True)
        tmp.mkdir()
        meta = {"webprint": __version__, "format": STATE_FORMAT_SAMPLED if self.sampling else STATE_FORMAT,
                "version": v,
                "config": self.cfg.to_dict(), "embedder": f"hashing-{self.store.dim}",
                "fingerprints": "in-order", "stop_tokens": sorted(self.stop_tokens),
                "reported_until": self.reported_until,
                "saved_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}
        if self.sampling:
            from . import budget
            meta["sampling"] = budget.check_sampling(self.sampling)
        (tmp / "state.json").write_text(json.dumps(meta, sort_keys=True, separators=(",", ":"),
                                                   ensure_ascii=False))
        self.profiles.save(tmp / "profiles")
        self.store.save(tmp / "vectors", self.cfg.max_segments)
        if self.patterns is not None and hasattr(self.patterns, "save"):
            self.patterns.save(tmp / "patterns")
        _fsync_tree(tmp)
        os.replace(tmp, d / name)
        # the store's segments now live in the new version: future saves link from there
        _retarget_store(self.store, d / name / "vectors")
        ptr = d / "CURRENT.tmp"
        with open(ptr, "w") as fp:
            fp.write(name + "\n")
            fp.flush()
            os.fsync(fp.fileno())
        os.replace(ptr, d / "CURRENT")
        _fsync_dir(d)
        self.version = v
        _prune(d, KEEP_VERSIONS)
        return v

    @classmethod
    def cold(cls, cfg: Config) -> "State":
        """A fresh, empty, in-memory state for a targeted run without a baseline (splunk/
        DESIGN.md 22.12): nothing learned, nothing saved."""
        return cls(cfg, ProfileStore(cfg), SparseStore())

    @classmethod
    def load(cls, d: Path, cfg_override: dict | None = None) -> "State":
        d = Path(d)
        cur = d / "CURRENT"
        if not cur.exists():
            raise FileNotFoundError(f"{d}: no webprint state (CURRENT is missing)")
        name = cur.read_text().strip()
        vd = d / name
        meta = json.loads((vd / "state.json").read_text())
        fmt = meta.get("format")
        if fmt not in (STATE_FORMAT, STATE_FORMAT_SAMPLED):
            raise ValueError(f"{vd}: state format {fmt!r}, expected {STATE_FORMAT} or "
                             f"{STATE_FORMAT_SAMPLED}")
        sampling = None
        if fmt == STATE_FORMAT_SAMPLED or "sampling" in meta:
            from . import budget
            if fmt != STATE_FORMAT_SAMPLED:
                raise ValueError(f"{vd}: a sampled state must be format {STATE_FORMAT_SAMPLED}")
            sampling = budget.check_sampling(meta.get("sampling"))
        cd = dict(meta.get("config", {}))
        if cfg_override:
            cd.update(cfg_override)
        cfg = Config.from_dict(cd)
        profiles = ProfileStore.load(vd / "profiles", cfg)
        store = SparseStore.load(vd / "vectors", cfg.score_block_cells)
        store.segment_rows = cfg.segment_rows
        st = cls(cfg, profiles, store, list(meta.get("stop_tokens", ())),
                 version=int(meta.get("version", 0)),
                 reported_until=float(meta.get("reported_until", 0.0)), sampling=sampling)
        pat = _pattern_api()
        if pat is not None and (vd / "patterns").exists() and hasattr(pat, "PatternState"):
            st.patterns = pat.PatternState.load(vd / "patterns", cfg)
        return st


def _highest_version(d: Path) -> int:
    """The highest N of the vNNNN/ directories in `d` (0 when none)."""
    best = 0
    try:
        names = os.listdir(d)
    except OSError:
        return 0
    for n in names:
        if len(n) > 1 and n[0] == "v" and n[1:].isdigit():
            best = max(best, int(n[1:]))
    return best


def _current_version(d: Path) -> int:
    try:
        return int((d / "CURRENT").read_text().strip()[1:])
    except (OSError, ValueError):
        return 0


def _fsync_tree(d: Path) -> None:
    for root, _dirs, files in os.walk(d):
        for f in files:
            try:
                fd = os.open(os.path.join(root, f), os.O_RDONLY)
                try:
                    os.fsync(fd)
                finally:
                    os.close(fd)
            except OSError:
                pass
        _fsync_dir(Path(root))


def _fsync_dir(d: Path) -> None:
    try:
        fd = os.open(d, os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        pass
    finally:
        os.close(fd)


def _prune(d: Path, keep: int) -> None:
    vs = sorted(p for p in d.iterdir() if p.is_dir() and p.name.startswith("v")
                and not p.name.endswith(".tmp") and p.name[1:].isdigit())
    for p in vs[:-keep]:
        shutil.rmtree(p, ignore_errors=True)


def _retarget_store(store: SparseStore, vdir: Path) -> None:
    for n, seg in enumerate(store.segments):
        seg.src = vdir / f"seg{n:04d}"
    store.path = vdir


def _pattern_api():
    """The pattern library module once it exists (section 13); None until then."""
    try:
        from . import patterns  # noqa: F401
        return patterns
    except ImportError:
        return None


# ============================================================================== baseline

def fingerprint_in_order(aggs: Iterable[SessionAgg], profiles: ProfileStore, cfg: Config,
                         prog: Progress | None = None) -> Iterator[Fingerprint]:
    """entraprint's rule: sessions in (start, entity) order, each against the history before
    it, then profiles.update(agg). The sequential reference of the partitioned pass."""
    prog = silent(prog)
    if isinstance(aggs, list):
        aggs = sorted(aggs, key=lambda a: (a.start, a.entity))
    n = 0
    for a in aggs:
        fp = fingerprint_agg(a, profiles, cfg)
        profiles.update(a)
        n += 1
        if n % 4096 == 0:
            prog.tick(n)
        yield fp


def _meta(fp: Fingerprint) -> dict:
    return {"session_id": fp.session_id, "entity": fp.entity, "display": fp.display,
            "kind": fp.kind, "start": fp.start, "signals": sorted({s.kind for s in fp.signals}),
            "max_severity": fp.max_severity}


class _FixedFronted:
    """fronted() over the whole baseline's site_via (section 12.3), shadowing the running
    profile's own method while a partition is fingerprinted."""

    def __init__(self, cfg: Config, site_via: dict) -> None:
        self.ps = ProfileStore(cfg)
        self.ps.site_via = {k: list(v) for k, v in site_via.items()}

    def __call__(self, site: str) -> bool:
        return self.ps.fronted(site)


# Per-process context for pool tasks (inherited under fork; set before the pool starts).
_CTX: dict = {}


def _build_part(args) -> tuple:
    """FPRINT for one partition of a baseline: in order, against a running profile of this
    partition's entities and the merged FirstUse table. Writes the fingerprints (tokens,
    meta) as a spill and returns (df, sessions, profiles)."""
    path, out = args
    run: AggRun = _CTX["run"]
    cfg = run.cfg
    ps = ProfileStore(cfg)
    ps.window_start = run.window[0] if run.window else None
    ps.fronted = _FixedFronted(cfg, run.site_via)          # instance attribute shadows method
    df: Counter = Counter()
    recs = []
    pv = _CTX.get("pviews")
    excl = 0
    for a in run.iter_part(Path(path)):
        if cisa_excluded(a):
            excl += 1
            continue
        fp = fingerprint_agg(a, ps, cfg, None, run.first_use)
        ps.update(a)
        doc_freq(df, fp.tokens)
        if pv is not None:
            recs.append(((fp.start, fp.entity), _meta(fp), fp.tokens, pv.carry(a, fp)))
        else:
            recs.append(((fp.start, fp.entity), _meta(fp), fp.tokens))
    del ps.fronted
    parallel.write_run(Path(out), recs, cfg.spill_compress)
    return df, len(recs), ps, excl


def cisa_excluded(a: SessionAgg) -> bool:
    """A session with strong or medium CISA indicators is never learned as normal (DESIGN.md
    26.5; counted parse_stats.cisa_excluded)."""
    return bool(a.cisa) and cisa.summary_strength(a.cisa) in ("strong", "medium")


def _embed_part(args) -> str:
    """EMBED for one partition: token bags → (key, indices, data, meta) records."""
    path, out, stop = args
    emb = HashingEmbedder(DIM, stop)
    pv = _CTX.get("pviews")
    recs = []
    blk: list = []
    for rec in parallel.read_run(Path(path)):
        key, meta, tokens = rec[0], rec[1], rec[2]
        row = emb.embed_one(tokens)
        if pv is not None and len(rec) > 3:
            blk.append((key, row, meta, tokens, rec[3]))
            if len(blk) >= PATTERN_BLOCK:
                recs.extend(pv.baseline_block(blk))
                blk = []
        else:
            recs.append((key, tuple(row.keys()), tuple(row.values()), meta))
    if blk:
        recs.extend(pv.baseline_block(blk))
    parallel.write_run(Path(out), recs)
    return out


def _add_rows(store: SparseStore, recs: Iterable[tuple], batch: int = 65_536) -> int:
    ptr, ind, dat, metas = array("q", [0]), array("i"), array("f"), []
    n = 0
    for rec in recs:
        cols, vals, meta = rec[1], rec[2], rec[3]
        ind.extend(cols)
        dat.extend(vals)
        ptr.append(len(ind))
        metas.append(meta)
        if len(metas) >= batch:
            store.add_csr(ptr, ind, dat, metas)
            n += len(metas)
            ptr, ind, dat, metas = array("q", [0]), array("i"), array("f"), []
    if metas:
        store.add_csr(ptr, ind, dat, metas)
        n += len(metas)
    return n


def _popularity_from_first_use(profiles: ProfileStore, fu: FirstUse) -> None:
    """Merged partition tables hold the right entities in partition order; the sequential run
    admits keys and entities in (start, entity) order of first use. FirstUse holds exactly
    those first uses, so the tables are rebuilt from it and the saved state does not depend on
    the partition count."""
    for name, table in (("route", profiles.route_entities), ("ua", profiles.ua_entities),
                        ("ja4", profiles.ja4_entities)):
        table.table.clear()
        table.overflow = 0
        keys = sorted(fu.tables.get(name, {}).items(), key=lambda kv: (kv[1][0], kv[0]))
        for key, firsts in keys:
            for _start, entity in firsts:
                table.add(key, entity)


def build_baseline(run: AggRun, cfg: Config | None = None, prog: Progress | None = None,
                   pool=None) -> State:
    """FPRINT (in order, per partition) → stop tokens from the merged document frequencies →
    EMBED → store rows in (start, entity) order; merge partition profiles; evict."""
    cfg = cfg or run.cfg
    prog = silent(prog)
    if run.sessions == 0:
        raise ValueError("no sessions to build a baseline from")
    if run.first_use is None:      # e.g. an AggRun built for detect: collect first-use now
        run.first_use = FirstUse.from_aggs(run, cfg)
    work = Path(run.root or parallel.fresh_spill_dir(cfg)[0]) / "fprint"
    work.mkdir(parents=True, exist_ok=True)
    _CTX["run"] = run
    pctx = _PatternCtx.for_baseline(cfg) if cfg.patterns else None
    if pctx is not None:
        _CTX["pviews"] = pctx
    prog.step("fingerprint", total=run.sessions, unit="sessions")
    args = [(str(p), str(work / f"fp{i:05d}.run")) for i, p in enumerate(run.parts)]
    outs = parallel.run_tasks(_build_part, args, cfg.n_workers(), needs_fork=True)
    df: Counter = Counter()
    total = 0
    profiles = ProfileStore(cfg)
    for d, n, ps, excl in outs:
        df.update(d)
        total += n
        profiles.merge(ps)
        if excl:
            run.parse_stats["cisa_excluded"] += excl
    prog.count(total)
    profiles.site_via = {k: list(v) for k, v in run.site_via.items()}
    _popularity_from_first_use(profiles, run.first_use)
    if run.window:
        profiles.window_start = run.window[0]
    stop = learn_stop_tokens(df, total, cfg)
    if pctx is not None:
        pctx.set_embedder(HashingEmbedder(DIM, stop))
    prog.step("embed", total=total, unit="sessions")
    eargs = [(a[1], str(work / f"em{i:05d}.run"), stop) for i, a in enumerate(args)]
    epaths = parallel.run_tasks(_embed_part, eargs, cfg.n_workers(), needs_fork=pctx is not None)
    prog.step("store", total=total, unit="vectors")
    store = SparseStore(DIM, cfg.segment_rows, cfg.score_block_cells)
    _add_rows(store, heapq.merge(*(parallel.read_run(Path(p)) for p in epaths)))
    st = State(cfg, profiles, store, stop)
    if pctx is not None:
        prog.step("patterns", total=total, unit="sessions")
        st.patterns = pctx.build_state(epaths, total, run, st)
    _CTX.clear()
    shutil.rmtree(work, ignore_errors=True)
    if run.window:
        profiles.evict(run.window[1])
    return st


def extend_baseline(state: State, run: AggRun | Iterable[SessionAgg],
                    prog: Progress | None = None, pool=None) -> int:
    """Sessions the store already holds are skipped. In order against the existing profiles;
    appends rows (sealed into a new segment at save). Returns the number added."""
    prog = silent(prog)
    cfg = state.cfg
    have = state.store.sid_index()
    emb = state.embedder
    prog.step("fingerprint", unit="sessions")
    recs = []
    newest = None
    for a in run:
        if a.session_id in have:
            continue
        if cisa_excluded(a):
            if isinstance(getattr(run, "parse_stats", None), Counter):
                run.parse_stats["cisa_excluded"] += 1
            continue
        fp = fingerprint_agg(a, state.profiles, cfg)
        state.profiles.update(a)
        row = emb.embed_one(fp.tokens)
        recs.append(((fp.start, fp.entity), tuple(row.keys()), tuple(row.values()), _meta(fp)))
        newest = a.end if newest is None else max(newest, a.end)
    recs.sort(key=lambda r: r[0])
    n = _add_rows(state.store, recs)
    if newest is not None:
        state.profiles.evict(newest)
    prog.count(n)
    return n


def refit_archetypes(state: State) -> int:
    """`webprint patterns refit` (section 13.5): refit the archetypes on the store's alive rows
    (hash-ordered sample), keeping ids stable against the previous centres, then rebuild labels
    and day populations. The store keeps no tokens, so labels come from the stored metadata
    (signal and kind tokens). Returns the number of archetypes."""
    from . import archetypes as AR
    from .patterns import PatternState, day_of
    cfg = state.cfg
    st = state.store
    ps = state.patterns if state.patterns is not None else PatternState()
    alive = st._alive_np()

    def rows():
        for base, seg in st._all_segments():
            for j in range(seg.n_rows):
                i = base + j
                if i < len(alive) and alive[i]:
                    r = seg.unique_row(int(seg.row_uniq[j]))
                    yield i, tuple(sorted(r)), r
    n_alive = int(alive.sum()) if len(alive) else 0
    thr = AR.sample_threshold(n_alive, cfg.archetype_sample)
    sample = []
    for i, cols, r in rows():
        h = AR.in_sample(st.sid(i), thr)
        if h is not None:
            sample.append((h, st.sid(i), cols, tuple(r[c] for c in cols)))
    sample.sort(key=lambda t: (t[0], t[1]))
    from .patternrun import _csr_pairs
    newest = max(st.col["start"]) if len(st) else 0.0
    arch, C, _ = AR.fit(_csr_pairs([(t[2], t[3]) for t in sample]), cfg, dim=st.dim,
                        prev=ps.archetypes, prev_centres=ps.centres,
                        created=day_of(newest) if newest else "")
    del sample
    labels = AR.LabelAcc(len(arch))
    pops = AR.Populations(len(arch))
    blk: list = []

    def flush():
        ids, sims = AR.assign_block(C, _csr_pairs([(b[1], tuple(b[2][c] for c in b[1]))
                                                   for b in blk]), cfg.archetype_min_sim)
        for (i, _c, _r), a, sim in zip(blk, ids.tolist(), sims.tolist()):
            m = st.meta(i)
            toks = ["kind:" + m["kind"]] + ["sig:" + x for x in m["signals"]]
            labels.add(a, toks, sim, m["start"], m["entity"], m["session_id"], "")
            pops.add(a, day_of(m["start"]), m["session_id"], cluster_key(m["entity"], cfg))
        blk.clear()
    if arch:
        for item in rows():
            blk.append(item)
            if len(blk) >= 4 * PATTERN_BLOCK:
                flush()
        if blk:
            flush()
        old = {a.id: a for a in ps.archetypes}
        labels.apply(arch)
        for a in arch:                 # the library pattern of a kept id carries over
            if a.id in old and not a.pattern:
                a.pattern, a.pattern_share = old[a.id].pattern, old[a.id].pattern_share
    ps.archetypes, ps.centres = arch, C
    ps.days, ps.arch_hll, ps.arch_keys_hll = list(pops.days), pops.sess, pops.keys
    state.patterns = ps
    state.patterns_changed = True
    return len(arch)


# ============================================================================== detect

def cluster_key(entity: str, cfg: Config) -> str:
    """The /24 (/64) of an ip: entity (also with |ua), the entity itself otherwise."""
    if entity.startswith("ip:"):
        return subnet_of(entity[3:].split("|", 1)[0], cfg.net_prefix_v4, cfg.net_prefix_v6)
    return entity


class _Live:
    """Compact per-session columns of a detect run (about 64 bytes a session plus its row)."""
    __slots__ = ("sid", "entity", "kind", "display", "start", "end", "requests", "maxsev",
                 "eligible", "scanner", "peers", "signals", "part", "pat", "cls", "xr", "rx",
                 "sx")

    def __init__(self, t: tuple) -> None:
        (self.sid, self.entity, self.kind, self.display, self.start, self.end, self.requests,
         self.maxsev, self.eligible, self.scanner, self.peers, self.signals, self.part) = t[:13]
        # pattern columns (section 13): (top match (id, family, score, confidence) | None,
        # archetype index (-1 unassigned, -2 no archetypes), similarity, campaign summary |
        # None, label tokens of unassigned rows)
        self.pat = t[13] if len(t) > 13 else None
        # the packed two-axis classification (classify.pack; DESIGN.md 13.14 F.3)
        self.cls = t[14] if len(t) > 14 else 0
        # the rollup columns (rollup.py): (sequence signature, first limit event ts, what
        # followed it, top host); None for a tuple from an older caller
        self.xr = t[15] if len(t) > 15 else None
        # the packed reaction-to-failures result (react.pack; DESIGN.md 30): 0 = none
        self.rx = t[16] if len(t) > 16 else 0
        # the packed S of the reaction family (react.pack_s; design 0.1.7 5.3, R20): 0 = none
        self.sx = t[17] if len(t) > 17 else 0


def _detect_part(args) -> list:
    """FPRINT + EMBED for one live partition: (key, live tuple, cols, vals) records sorted by
    (start, entity); fingerprints (with edges <= 25) go to a spill for the reported ones."""
    path, fp_out, part = args
    c = _CTX
    run, profiles, cfg, batch, emb = c["run"], c["profiles"], c["cfg"], c["batch"], c["emb"]
    cold = bool(c.get("cold"))
    pc: _PatternCtx | None = c.get("pat")
    ipw = c.get("ips")          # (window, geo) of the Threat IPs fold (section 25)
    ipp = ipstats.IpPart(*ipw) if ipw is not None else None
    site = traffic.SiteAcc(ipw[0] if ipw is not None else None, cfg)
    mpart = artex.PartAcc()
    it = run.iter_part(Path(path)) if run is not None else iter(c["aggs"][part])
    out = []
    fps = []
    blk: list = []
    motifs = [[] for _ in range(MOTIF_SHARDS)] if pc is not None and pc.motifs else None

    def flush() -> None:
        pats = pc.live_block(blk, motifs) if pc is not None else [None] * len(blk)
        for (a, fp, row), (pat, extra) in zip(blk, pats if pc is not None else
                                              [(None, None)] * len(blk)):
            elig = any(s.severity >= 2 and s.kind != "new_client" for s in fp.signals)
            if ipp is not None and a.kind == "ip":
                att = pat[1] if pat else None
                ipp.add(a, att[0] if att else None, profiles.get(a.entity) is not None,
                        fp.max_severity)
            d = fp.to_dict()
            d.pop("text", None)
            cls, rxp, sxp = _session_cls(d, a.cisa, pat, cfg, c["tctx"])
            if a.marks:
                mpart.add(a.entity, a.kind, a.session_id, a.marks, cfg)
            if a.kind == "ip":
                ua_st = ((d.get("features") or {}).get("traffic") or {}).get("ua") or {}
                site.add(a.entity, ipstats.address_of(a.entity), a.xm, ua_st.get("state"))
            live = (a.session_id, a.entity, a.kind, a.display, a.start, a.end, a.requests,
                    fp.max_severity, elig, a.known_scanner, tuple(sorted(a.peers)),
                    tuple(s.kind for s in fp.signals), part, pat, cls, _rollup_cols(a, d), rxp,
                    sxp)
            # the row as packed int32/float32 bytes: what the parent's arrays hold anyway, and
            # about a tenth of the pickled tuples of Python ints and floats sent back
            out.append(((a.start, a.entity), live, array("i", row.keys()).tobytes(),
                        array("f", row.values()).tobytes()))
            d["edges"] = [_edge_dict(e) for e in a.edges[:EDGES_REPORTED]]
            d["peers"] = dict(a.peers)
            if a.cisa:
                d["cisa"] = a.cisa
            if extra:
                d.update(extra)
            fps.append(((a.start, a.entity), d))
        blk.clear()

    for a in it:
        fp = fingerprint_agg(a, profiles, cfg, batch, cold=cold or bool(c.get("no_novelty")))
        row = emb.embed_one(fp.tokens)
        blk.append((a, fp, row))
        if len(blk) >= PATTERN_BLOCK:
            flush()
    flush()
    parallel.write_run(Path(fp_out), fps, cfg.spill_compress)
    if ipp is not None:
        ipp.close(Path(fp_out).parent / f"ips{part:05d}.run", cfg.spill_compress)
    parallel.write_run(Path(fp_out).parent / f"traffic{part:05d}.run", [site.to_tuple()],
                       cfg.spill_compress)
    parallel.write_run(Path(fp_out).parent / f"artex{part:05d}.run", [mpart.to_tuple()],
                       cfg.spill_compress)
    if motifs is not None:
        for sh, recs in enumerate(motifs):
            if recs:
                recs.sort()
                parallel.write_run(Path(fp_out).parent / "motifs" / f"s{sh:02d}" /
                                   f"p{part:05d}.run", recs, cfg.spill_compress)
    return out


def _top_host(a) -> str | None:
    best, bn = None, 0
    for h, n in a.hosts.items():
        if n > bn or (n == bn and best is not None and h < best):
            best, bn = h, n
    return sys.intern(best) if best is not None else None


def _rollup_cols(a, d: dict):
    """_Live.xr: the per-session columns of the cross-session rollups (rollup.py)."""
    feats = d.get("features") or {}
    lim = (a.xm or {}).get("limit") if a.xm else None
    seq, post = feats.get("seq_sig"), feats.get("post_limit")
    lts = lim["ts"] if lim else None
    return (seq, lts, sys.intern(post) if post else None, _top_host(a))


def _session_cls(d: dict, cx, pat, cfg, tctx: dict) -> tuple[int, int, int]:
    """The packed classification of a session from its fingerprint dict (features, signals),
    CISA summary and pattern columns: attack tier on basis "signals" (DESIGN.md 13.14 E.1);
    and the packed reaction-to-failures result (react.pack)."""
    from .analyst import attack_outcome
    feats = d.get("features") or {}
    sigs = d.get("signals") or ()
    comp = xmetrics.completeness(feats if "res" in feats else None, xmetrics.is_front(feats), tctx)
    c = classify.classify(feats, sigs, cfg, tier=classify.tier_signals(sigs, pat[1] if pat else None),
                          basis="signals", outcome=attack_outcome({"signals": sigs, "features": feats}),
                          completeness=comp, cx=cisa.anomaly_cisa(cx) if cx else None,
                          referer_logged=bool(tctx.get("referer")))
    rb = c["execution"].get("react")
    return classify.pack(c, comp["tc"]), react.pack(rb), react.pack_s(rb)


def _edge_dict(e) -> dict:
    """dataclasses.asdict(e), without its per-value checks (aggregate._plain)."""
    from .aggregate import _plain
    return _plain(e)


def detect(run: AggRun | Iterable[SessionAgg], state: State, *, learn: bool = False,
           detail: bool = False, detail_out: Path | None = None, pattern_readonly: bool = False,
           episodes: list | None = None, prog: Progress | None = None, pool=None,
           target=None, baseline: bool = True, artex_x: tuple | None = None,
           novelty: bool = True) -> dict:
    """OUTLIER and CLUSTER detection of every session of `run` against the state (section
    12.4). Never changes profiles or vectors unless learn=True.

    A targeted run (`run.target`, or `target=` for an iterable of aggregates; section 24)
    never learns, runs the patterns read-only, skips CLUSTER, archetype populations and
    emerging behaviour, and adds report["target"].

    baseline=False (a targeted run without a baseline, splunk/DESIGN.md 22.12) needs a target
    and an empty state (State.cold): nothing is compared with past behaviour, so no OUTLIER,
    novelty or seen-before, nn scores and thresholds.outlier are None, and it always carries
    the per-session results. novelty=False (Python-only, the local eval-dataset command)
    computes no novelty signals while everything else runs as usual: a no-baseline run never
    calls anything "new"."""
    prog = silent(prog)
    cfg = state.cfg
    owned_root = None
    if target is None and isinstance(run, AggRun):
        target = run.target
    if target is not None:
        if learn:
            raise ValueError("a targeted run never learns")
        pattern_readonly = True
    if not baseline:
        if target is None:
            raise ValueError("a run without a baseline needs a target")
        if len(state.store) or state.version or len(state.profiles) or state.patterns is not None:
            raise ValueError("a run without a baseline needs an empty state (State.cold)")
        detail = True
    if isinstance(run, AggRun):
        batch = run.batch
        parts = list(run.parts)
        work_root = run.root
        aggs_by_part = None
        stats, window, n_requests, sources = run.parse_stats, run.window, run.requests, run.sources
        n_sessions = run.sessions
    else:
        aggs = sorted((a for a in run if target is None or target.keep_entity(a.entity)),
                      key=lambda a: (a.start, a.entity))
        batch = BatchStats.from_aggs(aggs, cfg.popularity_cap)
        parts = [None]
        aggs_by_part = [aggs]
        owned_root, _ = parallel.fresh_spill_dir(cfg)
        work_root = owned_root
        stats = Counter()
        window = (min(a.start for a in aggs), max(a.end for a in aggs)) if aggs else None
        n_requests = sum(a.requests for a in aggs)
        sources = Counter()
        for a in aggs:
            sources.update(a.categories)
        n_sessions = len(aggs)
        run = None
    work = Path(work_root) / "detect"
    work.mkdir(parents=True, exist_ok=True)
    try:
        if artex_x is None:
            artex_x = getattr(run, "artex_x", None)
        if episodes is None:
            episodes = list(getattr(run, "episodes", None) or ())
        elif run is None:      # episodes handed in (LivePipeline): count their sources
            for d in episodes:
                stats["extras_" + d["source"]] += d["n"]
        _CTX["no_novelty"] = not novelty
        return _detect(run, aggs_by_part, parts, work, state, batch, stats, window, n_requests,
                       n_sessions, sources, learn, detail, detail_out, prog, pool,
                       pattern_readonly, episodes, target, not baseline, artex_x)
    finally:
        _CTX.clear()
        shutil.rmtree(work, ignore_errors=True)
        if owned_root is not None:
            shutil.rmtree(owned_root, ignore_errors=True)


def _detect(run, aggs_by_part, parts, work, state, batch, stats, window, n_requests, n_sessions,
            sources, learn, detail, detail_out, prog, pool, pattern_readonly=False,
            episodes=(), target=None, cold: bool = False, artex_x=None) -> dict:
    cfg = state.cfg
    waf_trunc = run.blocks.truncated if run is not None else 0
    pctx = (_PatternCtx.for_detect(state, detail, pattern_readonly, cold=cold) if cfg.patterns
            else None)
    enr = Enricher(cfg)
    tctx = xmetrics.run_context(stats, sources)
    _CTX.update(run=run, aggs=aggs_by_part, profiles=state.profiles, cfg=cfg, batch=batch,
                emb=state.embedder, pat=pctx, tctx=tctx, cold=cold,
                ips=(window, enr.status in ("asn", "geo", "asn+geo"), cfg.assets_enabled))
    if cold:      # progress v2: the planned stages that a run without a baseline skips
        prog.skip("neighbours", "no baseline")
        prog.skip("clusters", "no baseline")
    elif target is not None:
        prog.skip("clusters", "targeted")
    prog.step("fingerprint", total=n_sessions, unit="sessions")
    args = [(str(p) if p is not None else "", str(work / f"fp{i:05d}.run"), i)
            for i, p in enumerate(parts)]
    outs = parallel.run_tasks(_detect_part, args, cfg.n_workers() if run is not None else 1,
                              needs_fork=True)
    prog.count(n_sessions)
    prog.step("embed", "Merging live rows", n_sessions, unit="sessions")
    lives: list[_Live] = []
    qp, qi, qd = array("q", [0]), array("i"), array("f")
    for _key, live, cols, vals in heapq.merge(*outs):
        lives.append(_Live(live))
        qi.frombytes(cols)
        qd.frombytes(vals)
        qp.append(len(qi))
    del outs
    store = state.store
    k = 5 if detail else 3
    if not cold:
        prog.step("neighbours", total=len(lives), unit="sessions")
    sid_rows = store.sid_index()
    own_ids = [sid_rows.get(x.sid) for x in lives]
    Q = (qp, qi, qd)
    uq, back = _unique_queries(Q, own_ids, [x.entity for x in lives])
    own_pool = None
    nq = len(uq[1])
    if (pool is None and np is not None and cfg.n_workers() > 1 and store.on_disk()
            and nq > store._block_size()):
        # query blocks fanned out to the workers over the memory-mapped store (section 2.5);
        # results are placed by query index, so they do not depend on the pool
        own_pool = parallel._pool(cfg.n_workers(), -(-nq // store._block_size()))
    try:
        bh = store.search_many(uq[0], k, [lives[j].entity for j in uq[1]], uq[2],
                               pool=pool or own_pool)
    finally:
        if own_pool is not None:
            own_pool.close()
            own_pool.join()
    nn, nn_row, own, tops = [], [], [], []
    for u in back:
        nn.append(bh.nn_score[u])
        nn_row.append(bh.nn_row[u])
        tops.append((bh.top_rows[u], bh.top_scores[u]))
        own.append(None if math.isnan(bh.own_score[u]) else bh.own_score[u])
    if not cold:
        prog.count(len(lives))
    empty = len(store) == 0
    # OUTLIER
    types: list[list[str]] = [[] for _ in lives]
    for j in range(len(lives)):
        if empty:
            nn[j] = -1.0
        if nn[j] < cfg.outlier_threshold and not cold:     # no OUTLIER without a baseline
            types[j].append("OUTLIER")
    # CLUSTER
    if target is None:
        prog.step("clusters")
        clusters, member, cl_trunc = _clusters(lives, Q, nn, cfg)
    else:       # whole-population result: not evaluated in a targeted run
        clusters, member, cl_trunc = {}, {}, 0
    for cid, c in clusters.items():
        for j in c["members"]:
            if "CLUSTER" not in types[j]:
                types[j].append("CLUSTER")
    # PATTERN / CAMPAIGN and the run-wide pattern layers (section 13)
    prun = None
    if pctx is not None:
        prog.step("patterns", total=len(lives), unit="sessions")
        prun = pctx.detect_parent(lives, types, Q, window, stats, run, work, len(parts),
                                  episodes, targeted=target is not None)
        if not pattern_readonly:
            state.patterns_changed = True
    flagged = [j for j in range(len(lives)) if types[j]]
    flagged_set = set(flagged)
    # related sessions (anomalous only)
    by_entity: dict[str, list[int]] = {}
    by_peer: dict[str, list[int]] = {}       # peer entity -> flagged sessions naming it
    for j in flagged:
        by_entity.setdefault(lives[j].entity, []).append(j)
        for p in set(lives[j].peers):
            by_peer.setdefault(p, []).append(j)
    # fingerprints of the reported sessions only
    wanted = {lives[j].sid for j in flagged}
    detail_inline = detail and len(lives) <= DETAIL_INLINE_MAX
    fps = _read_fps(work, len(parts), wanted if not detail else None)
    fp_of = fps.get

    def build(j: int) -> dict:
        x = lives[j]
        fpd = fp_of(x.sid, {})
        related = set()
        for p in x.peers:
            for i in by_entity.get(p, ()):
                if i != j:
                    related.add(lives[i].sid)
        for i in by_peer.get(x.entity, ()):
            if i != j:
                related.add(lives[i].sid)
        cl = member.get(j)
        a = {"session_id": x.sid, "entity": x.entity, "display": x.display, "kind": x.kind,
             "start": x.start, "end": x.end, "requests": x.requests, "types": types[j],
             "nn_score": None if cold else round(nn[j], 6),
             "nn_session": store.sid(nn_row[j]) if nn_row[j] >= 0 else None,
             "own_history_score": None if own[j] is None else round(own[j], 6),
             "cluster": clusters[cl[0]]["summary"] if cl else None,
             "cluster_score": round(cl[1], 6) if cl else None,
             "suppressed": "known scanner" if x.scanner else None,
             "related": sorted(related),
             "signals": [_signal_out(s) for s in fpd.get("signals", ())],
             "fingerprint": Fingerprint.from_dict(fpd).text if fpd else "",
             "features": fpd.get("features", {}),
             "edges": fpd.get("edges", [])}
        if prun is not None:
            prun.annotate(a, j, fpd)
        if fpd.get("cisa"):
            a["cisa"] = cisa.anomaly_cisa(fpd["cisa"])
            from .analyst import cisa_corroborated
            a["cisa"]["corroborated"] = cisa_corroborated(a)
        from .analyst import attack_outcome
        a["outcome"] = attack_outcome(a)
        from .analyst import heuristic_risk, verdict_of
        a["classification"] = classify.classify_anomaly(a, cfg, tctx,
                                                        verdict_of(heuristic_risk(a)))
        return a

    trunc = 0
    prog.step("classify", total=len(flagged), unit="anomalies")
    prog.put("flagged", len(flagged))
    if len(flagged) > cfg.report_max_anomalies:
        # Only the report_max_anomalies highest-risk anomalies are kept: a bounded heap over
        # the anomalies as they are built, not a list of every flagged session sorted. Each
        # anomaly is built, annotated and scored in `flagged` order exactly as before, and
        # nsmallest equals sorted(...)[:n] (ties keep that order), so the result is the same.
        from .analyst import heuristic_risk
        trunc = len(flagged) - cfg.report_max_anomalies
        prog.warn("truncated", f"showing the {cfg.report_max_anomalies} riskiest of "
                               f"{len(flagged)} flagged sessions")
        anomalies = heapq.nsmallest(
            cfg.report_max_anomalies, (build(j) for j in flagged),
            key=lambda a: (-heuristic_risk(a), a["start"], a["entity"]))
    else:
        anomalies = [build(j) for j in flagged]
    anomalies.sort(key=lambda a: (a["start"], a["entity"]))
    prog.count(len(flagged))
    prog.put("classified", len(anomalies))
    # the reported anomalies carry the analyst-basis classification; every other session keeps
    # its signals-basis one (report.classify counts all sessions)
    j_of = {lives[j].sid: j for j in flagged}
    for a in anomalies:
        c = a["classification"]
        lv = lives[j_of[a["session_id"]]]
        lv.cls = classify.pack(c, c["completeness"]["tc"])
        lv.rx = react.pack(c["execution"].get("react"))
        lv.sx = react.pack_s(c["execution"].get("react"))
    tally = classify.tally_new()
    rtally = react.tally_new()
    for x in lives:
        classify.tally_add(tally, x.cls)
        react.tally_add(rtally, x.rx, x.sx)
    scores = [s for s in nn if s > -1.0] if not empty else []
    report = {
        "webprint": __version__,
        "sessions": len(lives), "requests": n_requests,
        "window": ({"start": _iso(window[0]), "end": _iso(window[1])} if window else None),
        "parse_stats": dict(sorted(stats.items())),
        "enrichment": enr.status,
        "thresholds": {"outlier": None if cold else cfg.outlier_threshold,
                       "cluster": cfg.cluster_threshold},
        "score_distribution": ({"p1": round(percentile(scores, 1), 4),
                                "p50": round(percentile(scores, 50), 4)} if scores else {}),
        "clusters": [clusters[c]["summary"] for c in sorted(clusters, key=_cid_no)],
        "anomalies": anomalies,
        "sources": {s: int(sources.get(s, 0)) for s in
                    ("afd", "waf", "apim", "app", "mde_proc", "kv", "aad_audit", "aad_signin",
                     "graph")},
    }
    # Application Gateway (0.1.7): listed when the run has its rows (a source not in the run
    # reads "not in this run", never 0)
    for s_ in ("agw", "agwf"):
        if sources.get(s_):
            report["sources"][s_] = int(sources[s_])
    enr.close()
    # report.cisa (DESIGN.md 26.6): the parse counters now, the sessions with ipstats.build
    report["cisa"] = cisa.report_base(cisa.for_cfg(cfg), report["parse_stats"])
    report["classify"] = xmetrics.report_block(report["parse_stats"])
    classify.finish_report(report["classify"], tally, cfg)
    report["classify"]["counts"]["react"] = rtally
    ser = rollup.series_new(window)
    for x in lives:
        rollup.series_add(ser, x.start, x.requests, x.cls)
    report["classify"]["series"] = rollup.series_out(ser)
    if target is not None:
        report["target"] = target.report(stats, lives, baseline=not cold)
    # report.sampling.baseline (0.1.8 R5): the state's sample, whatever wrote the state; a cold
    # run has no baseline and an exact state none (the key stays absent, R4)
    if not cold and getattr(state, "sampling", None):
        report["sampling"] = {"baseline": dict(state.sampling)}
    if prun is not None:
        prun.finish(report, anomalies)
    if trunc:
        report["anomalies_truncated"] = trunc
    if cl_trunc:
        report["clusters_truncated"] = cl_trunc
    if waf_trunc:
        report["waf_index_truncated"] = waf_trunc
    # Threat IPs (section 25): per-IP rows and window totals from the partitions' partials
    prog.step("ips", unit="addresses")
    report["ips"] = ipstats.build(
        lives=lives, types=types, prun=prun,
        spills=[work / f"ips{i:05d}.run" for i in range(len(parts))],
        thins=list(getattr(run, "thin_ips", None) or ()) if run is not None else (),
        signins=(run.signins if run is not None and run.signins is not None
                 else ipstats.signins_from_episodes(episodes)),
        window=window, state=state, report=report, stats=stats, targeted=target is not None,
        compared=not cold)
    prog.put("addresses", len((report.get("ips") or {}).get("rows") or ()))
    # traffic features (design 0.1.7 section 4): the partitions' partials, in partition order
    site = traffic.SiteAcc(window, cfg)
    for i in range(len(parts)):
        sp = work / f"traffic{i:05d}.run"
        if sp.exists():
            for t in parallel.read_run(sp):
                site.merge_tuple(t)
    report["traffic"] = site.report(cfg, baseline=not cold)
    for row in (report.get("ips") or {}).get("rows") or ():
        tr = site.ip_row(row.get("ip") or "")
        if tr is not None:
            row["traffic"] = tr
    # ARTEX marks (design 0.1.7 sections 6, 7): descriptive only, after every score
    _artex(report, work, len(parts), cfg, window, prun, lives, artex_x, stats, sources)
    cisa.report_final(report["cisa"])
    prog.step("results", total=len(lives) if detail else len(anomalies),
              unit="sessions" if detail else "anomalies")
    if detail:
        results = _results(lives, types, nn, nn_row, own, tops, member, clusters, Q, fps, store,
                           cold)
        for x, r in zip(lives, results):
            r["cls"] = classify.unpack(x.cls)
        if prun is not None:
            for j, r in enumerate(results):
                prun.result_fields(r, j, fps.get(lives[j].sid, {}))
        if detail_inline:
            report["results"] = results
        else:
            out = Path(detail_out or "results.jsonl")
            with open(out, "w", encoding="utf-8") as fp:
                for r in results:
                    fp.write(jsonio.dumps_compact(r) + "\n")
            report["results_file"] = out.name
    else:
        report["results"] = []
    if learn:
        prog.step("store", "learning unflagged sessions")
        keep_sids = {lives[j].sid for j in range(len(lives)) if j not in flagged_set}
        src = run if run is not None else aggs_by_part[0]
        report["learned"] = extend_baseline(state, (a for a in src if a.session_id in keep_sids))
    return report


def _artex(report: dict, work: Path, nparts: int, cfg: Config, window, prun, lives, artex_x,
           stats, sources) -> None:
    """report.artex, ips.rows[].artex and campaigns[].artex from the partitions' marks
    partials and the extras marks (artex.build). Nothing here reads or changes a score."""
    mp = artex.PartAcc()
    for i in range(nparts):
        sp = work / f"artex{i:05d}.run"
        if sp.exists():
            for t in parallel.read_run(sp):
                mp.merge_tuple(t, cfg)
    x = None
    if artex_x:
        x = artex.XMarks(cfg.marks_extra_max)
        x.merge_tuple(artex_x)
    member_of = {}
    if prun is not None and getattr(prun, "member_of", None):
        sids = {t[2] for t in mp.occ} | {t[2] for t in mp.names} | {t[2] for t in mp.sql}
        for j, cid in prun.member_of.items():
            sid = lives[j].sid
            if sid in sids:
                member_of[sid] = cid
    web = {c: int(sources.get(c, 0) or 0) for c in artex.M.WEB_KINDS}
    xs = {s: int(stats.get("extras_" + s, 0) or 0) + int(stats.get(s, 0) or 0)
          for s in artex.M.EXTRA_KINDS}
    src = artex.sources_block(web, xs, cfg.extra_categories)
    if not cfg.marks_enabled:
        report["artex"] = artex.empty_block(cfg, src)
        report["artex"]["missing"] = ["marks_off"]
        return
    blk, ip_rows, camp_rows = artex.build(mp, x, cfg, window=window, member_of=member_of,
                                          sources=src, auth=cisa.authorizer(cfg))
    report["artex"] = blk
    for row in (report.get("ips") or {}).get("rows") or ():
        v = ip_rows.get(row.get("ip") or "")
        if v is not None:
            row["artex"] = v
    camps = report.get("campaigns") or []
    if camps:
        artex.join_campaign_ips(camp_rows, camps, ip_rows)
        for c in camps:
            v = camp_rows.get(c.get("id"))
            if v is not None:
                c["artex"] = v


def _cid_no(cid: str) -> int:
    return int(cid[1:])


def _iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _signal_out(s: dict) -> dict:
    return {"pillar": s["pillar"], "kind": s["kind"], "severity": s["severity"],
            "text": s["text"], "tags": list(s.get("tags", ())),
            "details": list(s.get("details", ())),
            "catalogue": list(signal_ids(s["kind"], s.get("refs", ())))}


def _read_fps(work: Path, nparts: int, wanted: set | None) -> dict[str, dict]:
    out = {}
    for i in range(nparts):
        p = work / f"fp{i:05d}.run"
        if not p.exists():
            continue
        for _k, d in parallel.read_run(p):
            if wanted is None:
                out[d["session_id"]] = d
            elif d["session_id"] in wanted:
                # only --detail results show token bags; anomalies never read them
                d.pop("tokens", None)
                out[d["session_id"]] = d
    return out


def _unique_queries(Q, own_ids, entities):
    """Identical live vectors are scored once (section 12.4). The key holds the own row and
    the entity too, so self-exclusion and the own-entity score stay exact per session."""
    qp, qi, qd = Q
    seen: dict = {}
    reps: list[int] = []
    back: list[int] = []
    for j in range(len(qp) - 1):
        lo, hi = qp[j], qp[j + 1]
        key = (qi[lo:hi].tobytes(), qd[lo:hi].tobytes(), own_ids[j], entities[j])
        u = seen.get(key)
        if u is None:
            u = seen[key] = len(reps)
            reps.append(j)
        back.append(u)
    sub = _take(Q, reps)
    return (sub, reps, [own_ids[j] for j in reps]), back


def _take(Q, rows: Sequence[int]):
    qp, qi, qd = Q
    p, i, d = array("q", [0]), array("i"), array("f")
    for j in rows:
        lo, hi = qp[j], qp[j + 1]
        i.extend(qi[lo:hi])
        d.extend(qd[lo:hi])
        p.append(len(i))
    return p, i, d


def _row(Q, j: int) -> dict:
    qp, qi, qd = Q
    lo, hi = qp[j], qp[j + 1]
    return dict(zip(qi[lo:hi], qd[lo:hi]))


def _clusters(lives: list, Q, nn: list[float], cfg: Config):
    """Section 12.4 step 5: eligible sessions, range links, union-find over different entities,
    clusters by distinct cluster keys, star statistics around the most-linked member."""
    # A near-exact baseline match clears a session of clustering (thousands of identical benign
    # sessions), unless it carries a severity-3 signal: then the baseline itself may hold the
    # attack (a kit that already ran during the baseline days and is back).
    elig = [j for j, x in enumerate(lives)
            if (not cfg.cluster_require_signals or x.eligible)
            and (nn[j] < cfg.cluster_max_nn or x.maxsev >= 3)]
    trunc = 0
    if len(elig) > cfg.cluster_max_candidates:
        elig.sort(key=lambda j: (-lives[j].maxsev, lives[j].start, lives[j].entity))
        trunc = len(elig) - cfg.cluster_max_candidates
        elig = sorted(elig[:cfg.cluster_max_candidates])
    if len(elig) < 2:
        return {}, {}, trunc
    tmp = SparseStore(DIM, max(len(elig), 1), cfg.score_block_cells)
    sub = _take(Q, elig)
    tmp.add_csr(sub[0], sub[1], sub[2],
                [{"session_id": f"q{n}", "entity": lives[j].entity, "kind": lives[j].kind,
                  "start": lives[j].start} for n, j in enumerate(elig)])
    m = len(elig)
    # Per eligible session: the number of links to other entities (deg), the best such link
    # (best) and its component (roots). Links are never materialised as Python tuples: one
    # flood or spray of thousands of near-identical sessions has millions of them.
    deg, best, roots = (_links_np(tmp, sub, [lives[j].entity for j in elig], m,
                                  cfg.cluster_threshold, cfg.n_workers()) if np is not None
                        else _links_pure(tmp, sub, [lives[j].entity for j in elig], m,
                                         cfg.cluster_threshold))
    groups: dict[int, list[int]] = {}
    for n in range(m):
        groups.setdefault(roots[n], []).append(n)
    found = []
    for members in groups.values():
        if len(members) < 2:
            continue
        keys = {cluster_key(lives[elig[n]].entity, cfg) for n in members}
        if len(keys) < cfg.cluster_min_entities:
            continue
        found.append(members)
    found.sort(key=lambda ms: min((lives[elig[n]].start, lives[elig[n]].entity) for n in ms))
    clusters: dict[str, dict] = {}
    member: dict[int, tuple[str, float]] = {}
    thr = cfg.cluster_threshold
    for no, ms in enumerate(found, 1):
        cid = f"C{no}"
        centre = min(ms, key=lambda n: (-deg[n], lives[elig[n]].start, lives[elig[n]].sid))
        crow = _row(sub, centre)
        cent_ent = lives[elig[centre]].entity
        # scores are symmetric (same products, same ascending column order), so the centre's
        # score row gives every member's score to the centre
        sc = _score_row(tmp, sub, centre)
        to_c = {}
        for n in ms:
            if n == centre:
                to_c[n] = best[n] if deg[n] else 1.0
            else:
                v = sc[n]
                linked = v >= thr and lives[elig[n]].entity != cent_ent
                to_c[n] = (float(v) if linked else None) or dot(_row(sub, n), crow)
        others = [to_c[n] for n in ms if n != centre]
        ents = sorted({lives[elig[n]].entity for n in ms})
        summary = {"id": cid, "size": len(ms), "entities": ents[:CLUSTER_ENTITIES_SHOWN],
                   "cluster_keys": len({cluster_key(e, cfg) for e in ents}),
                   "centre": lives[elig[centre]].sid,
                   "min_similarity": round(min(others), 6) if others else 1.0,
                   "max_similarity": round(max(others), 6) if others else 1.0}
        clusters[cid] = {"summary": summary, "members": [elig[n] for n in ms]}
        for n in ms:
            member[elig[n]] = (cid, to_c[n])
    return clusters, member, trunc


def _score_row(tmp: SparseStore, sub, n: int):
    """Scores of eligible session n against every eligible session (float32 values)."""
    if np is not None:
        return tmp._block_scores(sub, n, n + 1)[0]
    qp, qi, qd = sub
    return tmp._scores_pure({int(c): float(v) for c, v in zip(qi[qp[n]:qp[n + 1]],
                                                            qd[qp[n]:qp[n + 1]])})


_LINKS_DENSE = 4      # a block with more than 1/4 of its cells linked uses the dense reductions


def _links_np(tmp: SparseStore, sub, ents: list[str], m: int, thr: float, workers: int = 1):
    """(deg, best, roots) of the cluster linking pass, block by block in NumPy.

    A link is (a, b) with a != b, different entities and score >= thr. deg[a] counts a's
    links, best[a] is the highest of them, roots[a] names a's connected component. Each block
    reduces its links to a few (node, node) pairs (_link_block) before the (Python)
    union-find, so the cost is the number of distinct component merges, not of links. The
    component partition does not depend on the union order or on how the pairs were reduced,
    so the result equals the reference union-find over every link. With workers > 1 (fork
    only) the blocks are scored in a pool, each against the identity roots; the parent folds
    them in block order."""
    eid: dict[str, int] = {}
    ent = np.fromiter((eid.setdefault(e, len(eid)) for e in ents), dtype=np.int64, count=m)
    deg = np.zeros(m, dtype=np.int64)
    best = np.full(m, -1.0)
    par = np.arange(m, dtype=np.int64)            # kept fully compressed: par[i] is i's root
    B = tmp._block_size()
    blocks = [(lo, min(m, lo + B)) for lo in range(0, m, B)]

    def fold(lo, hi, res, par):
        if res is None:
            return par
        dq, bq, ra, rm = res
        deg[lo:hi] += dq
        np.maximum(best[lo:hi], bq, out=best[lo:hi])
        ra, rm = par[ra], par[rm]
        d = ra != rm
        if not d.any():
            return par
        pairs = np.unique(np.minimum(ra[d], rm[d]) * m + np.maximum(ra[d], rm[d]))
        return _union_pairs(par, pairs, m)

    if workers > 1 and len(blocks) > 1 and parallel.sys.platform.startswith("linux"):
        _LINKS_CTX.update(tmp=tmp, sub=sub, ent=ent, thr=thr, m=m)
        try:
            outs = parallel.run_tasks(_link_block_task, blocks, workers, needs_fork=True)
        finally:
            _LINKS_CTX.clear()
        for (lo, hi), res in zip(blocks, outs):
            par = fold(lo, hi, res, par)
    else:
        for lo, hi in blocks:
            par = fold(lo, hi, _link_block(tmp, sub, ent, thr, m, lo, hi, par), par)
    return deg.tolist(), best.tolist(), par.tolist()


_LINKS_CTX: dict = {}       # the cluster pass's inputs, inherited by forked pool workers


def _link_block_task(args):
    lo, hi = args
    c = _LINKS_CTX
    return _link_block(c["tmp"], c["sub"], c["ent"], c["thr"], c["m"], lo, hi,
                       np.arange(c["m"], dtype=np.int64))


def _link_block(tmp: SparseStore, sub, ent, thr: float, m: int, lo: int, hi: int, par):
    """One block of the cluster pass: (links per query, best link per query (-inf when
    none), ra, rm) where the pairs (ra[i], rm[i]) of node ids connect exactly what the
    block's links connect; None when the block has no link. `par` maps nodes to the roots
    known so far (the identity in a pool worker): the better the roots, the fewer pairs."""
    S = tmp._block_scores(sub, lo, hi)
    M = S >= thr
    M &= ent[lo:hi, None] != ent[None, :]      # drops self links and same-entity links
    nl = int(np.count_nonzero(M))
    if not nl:
        return None
    # Each query joins its links' component at the smallest root among them (mn): the
    # pairs (root of a link, mn) and (root of the query, mn) connect exactly what the links
    # connect, and for a group of near-identical sessions they collapse to one pair per
    # member instead of one per link.
    if nl * _LINKS_DENSE <= M.size:
        # few links: as a list of (query, row)
        qq, rr = np.nonzero(M)
        qa = qq + lo
        sc = S[qq, rr]
        del S, M
        dq = np.bincount(qq, minlength=hi - lo)
        bq = np.full(hi - lo, -np.inf)
        np.maximum.at(bq, qq, sc.astype(np.float64))
        rb = par[rr]
        heads = np.flatnonzero(np.r_[True, qa[1:] != qa[:-1]])   # qa is ascending
        uq = qa[heads]
        mn = np.minimum(np.minimum.reduceat(rb, heads), par[uq])
        ra = np.concatenate([rb, par[uq]])
        rm = np.concatenate([np.repeat(mn, np.diff(np.r_[heads, qa.shape[0]])), mn])
    else:
        # dense links (a flood or spray of near-identical sessions): the same pairs from
        # whole-block reductions, without listing hundreds of millions of links
        dq = M.sum(axis=1)
        bq = np.where(M, S, np.float32(-np.inf)).max(axis=1).astype(np.float64)
        del S
        p32 = par.astype(np.int32) if m < (1 << 31) - 1 else par
        mnq = np.minimum(np.where(M, p32[None, :], m).min(axis=1), p32[lo:hi])
        has = dq > 0
        cmin = np.where(M, mnq[:, None], m).min(axis=0)
        cmax = np.where(M, mnq[:, None], -1).max(axis=0)
        one = (cmax >= 0) & (cmin == cmax)
        multi = np.flatnonzero((cmax >= 0) & (cmin != cmax))
        parts_a = [par[lo:hi][has], par[one]]
        parts_m = [mnq[has].astype(np.int64), cmin[one].astype(np.int64)]
        if multi.shape[0]:
            qq, cc = np.nonzero(M[:, multi])
            parts_a.append(par[multi[cc]])
            parts_m.append(mnq[qq].astype(np.int64))
        del M
        ra, rm = np.concatenate(parts_a), np.concatenate(parts_m)
    d = ra != rm
    return dq, bq, ra[d], rm[d]


def _union_pairs(par, pairs, m: int):
    """Union-find over the distinct root pairs (encoded lo * m + hi) of one block; returns
    the fully compressed root array."""
    root: dict[int, int] = {}

    def find(a: int) -> int:
        while root.get(a, a) != a:
            a = root[a]
        return a
    for p in pairs.tolist():
        a, b = find(p // m), find(p % m)
        if a != b:
            if a < b:
                root[b] = a
            else:
                root[a] = b
    if not root:
        return par
    src = np.fromiter(root.keys(), dtype=np.int64, count=len(root))
    dst = np.fromiter((find(a) for a in root), dtype=np.int64, count=len(root))
    remap = np.arange(m, dtype=np.int64)
    remap[src] = dst
    return remap[par]


def _links_pure(tmp: SparseStore, sub, ents: list[str], m: int, thr: float):
    """The same without NumPy (small inputs): every link, then union-find."""
    links = tmp.range_many(sub, thr)
    parent = list(range(m))

    def find(a: int) -> int:
        while parent[a] != a:
            parent[a] = parent[parent[a]]      # path halving
            a = parent[a]
        return a
    deg = [0] * m
    best = [-1.0] * m
    for a, b, s in links:
        if a == b or ents[a] == ents[b]:
            continue
        deg[a] += 1
        best[a] = max(best[a], s)
        ra, rb = find(a), find(b)
        if ra != rb:
            if ra < rb:
                parent[rb] = ra
            else:
                parent[ra] = rb
    return deg, best, [find(n) for n in range(m)]


def _results(lives, types, nn, nn_row, own, tops, member, clusters, Q, fps, store,
             cold: bool = False) -> list[dict]:
    out = []
    for j, x in enumerate(lives):
        fpd = fps.get(x.sid, {})
        rows, scores = tops[j]
        ns = [{"score": round(s, 6), "session_id": store.sid(r),
               "entity": store.entities[store.col["entity"][r]], "start": store.col["start"][r]}
              for r, s in zip(rows, scores)]
        cl = member.get(j)
        out.append({"session_id": x.sid, "entity": x.entity, "display": x.display,
                    "kind": x.kind, "start": x.start, "end": x.end, "types": types[j],
                    "nn_score": None if cold else round(nn[j], 6),
                    "nn_session": store.sid(nn_row[j]) if nn_row[j] >= 0 else None,
                    "own_history_score": None if own[j] is None else round(own[j], 6),
                    "cluster": cl[0] if cl else None,
                    "signals": [_signal_out(s) for s in fpd.get("signals", ())],
                    "fingerprint": Fingerprint.from_dict(fpd).text if fpd else "",
                    "edges": fpd.get("edges", []),
                    "traffic": traffic.compact(
                        (fpd.get("features") or {}).get("traffic"),
                        react.pv_state(((fpd.get("features") or {}).get("react") or {})
                                       .get("payload"))),
                    "neighbours": {"any": ns,
                                   "same_entity": [n for n in ns if n["entity"] == x.entity],
                                   "other_entities": [n for n in ns if n["entity"] != x.entity]},
                    "vector": [[int(c), float(v)] for c, v in sorted(_row(Q, j).items())]})
    return out


# ============================================================================== tune

def tune(state: State, outlier_pct: float = 0.5, margin: float = 0.02,
         prog: Progress | None = None) -> dict:
    """Sampled leave-one-out (section 12.5): at most tune_max_queries queries, seeded."""
    prog = silent(prog)
    st = state.store
    cfg = state.cfg
    alive = [i for i in range(st.n_rows) if st.col["alive"][i]]
    N = len(alive)
    if N < 10:
        raise ValueError(f"tune needs at least 10 baseline sessions, the store has {N}")
    sampled = N > cfg.tune_max_queries
    rows = (sorted(alive[i] for i in random.Random(cfg.seed).sample(range(N),
                                                                    cfg.tune_max_queries))
            if sampled else alive)
    prog.step("tune", total=len(rows), unit="queries")
    loo = [v for v in st.loo(rows) if math.isfinite(v)]
    prog.count(len(rows))
    if not loo:
        raise ValueError("no leave-one-out scores (every baseline session is alone)")

    def p(q: float) -> float:
        return round(percentile(loo, q), 4)

    sug = round(min(0.99, max(0.5, percentile(loo, outlier_pct) - margin)), 4)
    return {"sessions": N, "queries": len(rows), "sampled": sampled,
            "loo_p0_5": p(0.5), "loo_p1": p(1), "loo_p5": p(5), "loo_p50": p(50),
            "suggested_outlier_threshold": sug, "suggested_cluster_threshold": None,
            "note": "cluster threshold is not tuned: benign cross-client similarity sits near "
                    "1.0; the signal requirement and cluster_max_nn gate clusters instead"}


# ============================================================================== streaming

class LivePipeline:
    """consume → parse → Correlator → StreamingSessionizer(SessionAcc) → detect on closed
    sessions. Cluster and distributed marks only see sessions closed in the same poll."""

    def __init__(self, state: State, *, analyst: str = "heuristic", model: str | None = None,
                 learn: bool = False, workers: int = 1) -> None:
        cfg = state.cfg
        self.state, self.cfg = state, cfg
        self.analyst, self.model, self.learn = analyst, model, learn
        self.stats: Counter = Counter()
        self.corr = Correlator(cfg)
        self.sz = StreamingSessionizer(cfg, acc_factory(cfg))
        self.dedup = TimeBucketDeduper(cfg.dedup_horizon, cfg.dedup_bucket, cfg.dedup_bucket_cap,
                                       self.stats)
        self.enr = Enricher(cfg)
        self.closed: list = []
        self.extras: list = []
        self.maxts = float("-inf")

    def _take(self, reqs: list[WebRequest]) -> None:
        cfg = self.cfg
        for r in reqs:
            r = self.enr.apply(r)
            for v in views(r, cfg):
                self.closed.extend(self.sz.push(v, r))

    def feed(self, records: Iterable[dict]) -> int:
        n = 0
        cfg = self.cfg
        for rec in records:
            it = parse_record(rec, cfg, self.stats)
            if it is None:
                continue
            if type(it) not in (WebRequest, WafHit):
                # extra sources (section 13.9): buffered until the next poll, bounded
                if len(self.extras) < cfg.extras_max_events:
                    self.extras.append(it)
                    self.stats["extras_" + it.source] += 1
                else:
                    self.stats["extras_truncated"] += 1
                continue
            if it.ts > self.maxts:
                self.maxts = it.ts
                self.dedup.advance(self.maxts)
            if self.dedup.seen(it.ts, it.id):
                self.stats["duplicates"] += 1
                continue
            n += 1
            self._take(self.corr.push(it))
        if self.maxts > float("-inf"):
            self.closed.extend(self.sz.advance(self.maxts - cfg.lateness))
        return n

    def poll(self) -> dict | None:
        if not self.closed:
            return None
        cfg = self.cfg
        aggs = sorted((s.finish(cfg) for s in self.closed), key=lambda a: (a.start, a.entity))
        self.closed = []
        aggs = [a for a in aggs if a.requests and a.end > self.state.reported_until]
        if not aggs:
            return None
        aggs = drop_benign_nets(aggs, cfg)
        mark_distributed(aggs, cfg)
        mark_waf_then_success(aggs, cfg)
        eps = None
        xt = None
        if self.extras:
            from .artex import XMarks
            from .extras import reduce_events
            xm = XMarks(cfg.marks_extra_max)
            eps = reduce_events(self.extras, cfg, self.stats, marks=xm)
            xt = xm.to_tuple()
            self.extras = []
        report = detect(aggs, self.state, learn=self.learn, episodes=eps, artex_x=xt)
        report["parse_stats"] = dict(sorted((self.stats + self.corr.stats
                                             + self.sz.stats).items()))
        from .analyst import analyse_all
        analyse_all(report, self.analyst, self.model)
        self.state.reported_until = max(self.state.reported_until, max(a.end for a in aggs))
        return report

    def close(self) -> dict | None:
        self._take(self.corr.flush())
        self.closed.extend(self.sz.flush())
        self.enr.close()
        return self.poll()


__all__ = ["AggRun", "State", "LivePipeline", "aggs_from_paths", "aggs_from_records",
           "refit_archetypes",
           "requests_from_records", "fingerprint_in_order", "build_baseline", "extend_baseline",
           "detect", "tune", "cluster_key"]
