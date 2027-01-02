"""The map-shuffle-reduce plan (DESIGN.md section 2.3): log files in, partitioned session
aggregates and the parent's cross-session projections out.

```
MAP      one task per input chunk: read → parse + redact → premark → enrich → wire tuple
           ├─ needs an exact join (t:/w: key)     → T runs, by crc32(key) % join_shards
           ├─ App Service via the front tier (b:)  → B runs
           ├─ plain APIM with a backend host       → a BFact to the B runs as well
           └─ needs no join                        → views → entity runs, by crc32(group) % partitions
T-JOIN   one task per T shard: k-way merge by (key, ts, id, seq) → join_t_group → views → entity
         runs; BFacts of forwarded front requests (with their post-join primary view) → B runs
B-JOIN   one task per B shard: merge by (key, ts, id, seq) → join_b_group → App Service views →
         entity runs; Patches → the target's entity run, rank 0 (just before the target)
REDUCE   one task per partition: merge by (group, entity, ts, id, rank, seq) → patches → drop
         adjacent duplicates → Sessionizer(SessionAcc) → SessionAgg → NetGroupFilter per group →
         aggregate spill sorted by (start, entity) + compact projections for the parent
```

The b-facts of t-keyed front requests are emitted after their exact join rather than at map
time (a two-phase join), because join 2 can change an APIM request's primary view; this is what
the reference `correlate()` does, so the plan and the reference agree.

**Same answer at any scale** (section 2.3.7): chunks, `seq`, shard and partition choice depend
only on the input and the config; every stage sorts its input on a total order (`seq` breaks
every tie, so payloads are never compared); spill runs and merges are invisible; the parent
combines task results in task order (`imap`, never `imap_unordered`). `workers=1` runs the very
same tasks in-process.

**Spills.** A run is a file of frames: a 4-byte little-endian length and `marshal.dumps(list of
up to FRAME records, 4)`, optionally zlib level 1. marshal is used only because this process
wrote the files a moment earlier into a private directory; it is never a persistent format.
"""
from __future__ import annotations

import heapq
import marshal
import multiprocessing as mp
import shutil
import struct
import sys
import tempfile
import zlib
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from concurrent.futures.process import BrokenProcessPool
from itertools import groupby, islice
from operator import itemgetter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Iterable, Iterator, Sequence

from . import jsonio
from .aggregate import (BlockIndex, NetGroupFilter, SessionAgg, acc_factory, agg_group,
                        distributed_marks, projections)
from .baseline import FirstUse
from .config import Config
from .correlate import (BFact, Patch, apply_patch, b_fact, join_b_group, join_key,
                        join_t_group, premark, rid2_target)
from .enrich import Enricher
from .fingerprint import BatchStats, _BatchAcc
from .xmetrics import count_fields
from .parser import WebRequest, expand_paths, iter_chunk, parse_record, unwire, wire
from .sessionize import Sessionizer, View, views
from .waf import WafHit

# Spill frames. A k-way merge holds one decoded frame per open run, so a merge holds about
# (open runs) x (frame) whatever the input size; a frame is at most FRAME records and, after the
# first frame of a run, about FRAME_BYTES of marshal (records-per-frame follows the size of the
# frame before). Runs into one partition are mostly shorter than a frame (a map chunk spreads
# over 64 partitions), so the old fixed 4096-record frame let a merge decode a whole partition
# at once: the largest worker fell from 665 to 255 MB on 2M records at the same speed
# (docs/PERFORMANCE.md section 11). Frames are never part of a result.
FRAME = 256
FRAME_BYTES = 64 << 10
_LEN = struct.Struct("<I")
_ZFLAG = 0x80000000


def crc(key: str) -> int:
    """Stable shard hash (never Python's salted hash())."""
    return zlib.crc32(key.encode("utf-8", "surrogatepass"))


# ------------------------------------------------------------------------------ spills

def write_run(path: Path, records: Iterable, compress: bool = False,
              mkdir: bool = True) -> None:
    """Records (already sorted) as one run file; any iterable, written a frame at a time (an
    intermediate merge streams through here, never as one list). `mkdir=False`: the caller
    has made the directory (mkdir(exist_ok=True) raises and catches FileExistsError inside)."""
    if mkdir:
        path.parent.mkdir(parents=True, exist_ok=True)
    it = iter(records)
    n = FRAME
    with open(path, "wb", buffering=1 << 20) as fp:
        while True:
            fr = list(islice(it, n))
            if not fr:
                return
            b = marshal.dumps(fr, 4)
            # the next frame's record count from this frame's bytes per record
            n = max(8, min(FRAME, FRAME_BYTES * len(fr) // max(1, len(b))))
            if compress:
                b = zlib.compress(b, 1)
                fp.write(_LEN.pack(len(b) | _ZFLAG))
            else:
                fp.write(_LEN.pack(len(b)))
            fp.write(b)


def read_run(path: Path) -> Iterator:
    with open(path, "rb", buffering=1 << 20) as fp:
        while True:
            h = fp.read(4)
            if len(h) < 4:
                return
            n = _LEN.unpack(h)[0]
            z = n & _ZFLAG
            b = fp.read(n & ~_ZFLAG)
            if z:
                b = zlib.decompress(b)
            yield from marshal.loads(b)


def run_files(d: Path) -> list[Path]:
    return sorted(d.glob("*.run")) if d.is_dir() else []


def merge_runs(d: Path, fanin: int, compress: bool = False) -> Iterator:
    """k-way merge of every run in `d` (records compare as plain tuples). More than `fanin`
    runs are first merged in groups into longer runs (deterministic names and order)."""
    files = run_files(d)
    level = 0
    while len(files) > max(2, fanin):
        nxt = []
        for g in range(0, len(files), fanin):
            out = d / f"m{level:02d}-{g // fanin:06d}.run"
            write_run(out, heapq.merge(*(read_run(f) for f in files[g:g + fanin])), compress)
            nxt.append(out)
        for f in files:
            f.unlink()
        files = nxt
        level += 1
    return heapq.merge(*(read_run(f) for f in files))


class Spiller:
    """Buffers records per destination; a full buffer is sorted and written as one run. `limit`
    bounds the records buffered over all destinations as well: past it the largest buffers are
    written until half the budget is free (a join task feeds 64 partitions from an input that
    grows with the run, so a per-destination limit alone did not bound it). Where a run ends
    never changes a result: every merge orders records on a total order."""

    def __init__(self, root: Path, task: str, limit: int, compress: bool) -> None:
        self.root, self.task, self.limit, self.compress = root, task, limit, compress
        self.buf: dict[tuple[str, int], list] = {}
        self.runs: dict[tuple[str, int], int] = {}
        self.total = 0
        self._dirs: dict[tuple[str, int], Path] = {}    # destinations whose directory exists

    def add(self, stage: str, dest: int, rec: tuple) -> None:
        k = (stage, dest)
        b = self.buf.get(k)
        if b is None:
            b = self.buf[k] = []
        b.append(rec)
        self.total += 1
        if self.total >= self.limit:
            self._relieve()

    def _relieve(self) -> None:
        # largest first, ties by key: deterministic run boundaries for a given input
        for k in sorted(self.buf, key=lambda k: (-len(self.buf[k]), k)):
            if self.total <= self.limit // 2:
                break
            self._flush(k)

    def _flush(self, k: tuple[str, int]) -> None:
        b = self.buf.pop(k, None)
        if not b:
            return
        self.total -= len(b)
        b.sort()
        n = self.runs.get(k, 0)
        self.runs[k] = n + 1
        d = self._dirs.get(k)
        if d is None:
            d = self._dirs[k] = self.root / k[0] / f"{k[1]:05d}"
            d.mkdir(parents=True, exist_ok=True)
        write_run(d / f"{self.task}-{n:04d}.run", b, self.compress, mkdir=False)

    def close(self) -> None:
        for k in sorted(self.buf):
            self._flush(k)


# ------------------------------------------------------------------------------ the plan

@dataclass
class Plan:
    cfg: Config
    root: Path                  # spill directory of this run
    purpose: str = "detect"     # "detect" | "baseline"
    target: object = None       # target.Target | None (section 24): only its views are emitted

    @property
    def parts_dir(self) -> Path:
        return self.root / "aggs"


@dataclass
class ReduceOut:
    """What one partition returns to the parent (compact projections only)."""
    part: int
    path: str
    sessions: int = 0
    requests: int = 0
    first: float | None = None
    last: float | None = None
    stats: Counter = field(default_factory=Counter)
    thins: list = field(default_factory=list)
    blocks: list = field(default_factory=list)
    batch: BatchStats | None = None
    first_use: FirstUse | None = None
    site_via: dict = field(default_factory=dict)
    sources: Counter = field(default_factory=Counter)
    thin_ips: str = ""          # Threat IPs thin tallies of this partition (a run file) or ""


@dataclass
class PlanResult:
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
    sources: Counter
    episodes: list = field(default_factory=list)    # qualifying extra-source episodes (13.9)
    thin_ips: list = field(default_factory=list)    # Threat IPs thin tallies (run files)
    signins: dict | None = None                     # Threat IPs sign-in tally {ip: [fail, ok]}
    artex_x: tuple | None = None                    # extras marks (artex.XMarks.to_tuple)


class WorkerDied(RuntimeError):
    """A worker process ended without returning its task (OOM-killed, crashed, os._exit)."""


def _noop() -> None:
    return None


class WorkerPool:
    """The part of multiprocessing.Pool the stages use (imap, close, join, terminate), on a
    ProcessPoolExecutor: when a worker process dies, multiprocessing.Pool.imap waits for its
    result forever, while the executor fails every pending task with BrokenProcessPool, which
    imap raises as WorkerDied so the caller's clean-up (spill directories) runs and the run
    stops with an error instead of hanging. Workers are started (forked) at construction, as
    multiprocessing.Pool does, so they inherit the parent's state as of that moment."""

    def __init__(self, n: int, ctx) -> None:
        self.n = n
        self._ex = ProcessPoolExecutor(max_workers=n, mp_context=ctx)
        if ctx.get_start_method() == "fork":
            self._ex.submit(_noop).result()       # fork every worker now

    def imap(self, fn: Callable, args: Iterable, chunksize: int = 1) -> Iterator:
        try:
            yield from self._ex.map(fn, args, chunksize=max(1, chunksize))
        except BrokenProcessPool as e:
            self.terminate()
            raise WorkerDied("a worker process died before finishing its task (out of memory? "
                             "try fewer --workers or a smaller --chunk-bytes)") from e

    def close(self) -> None:
        pass

    def join(self) -> None:
        self._ex.shutdown(wait=True)

    def terminate(self) -> None:
        procs = list((getattr(self._ex, "_processes", None) or {}).values())
        for p in procs:
            if p.is_alive():
                p.terminate()
        self._ex.shutdown(wait=False, cancel_futures=True)


def _pool(n: int, tasks: int) -> WorkerPool | None:
    """A process pool for one stage, or None to run in-process (workers 1, or one task)."""
    n = min(n, tasks)
    if n <= 1:
        return None
    ctx = mp.get_context("fork" if sys.platform.startswith("linux") else "spawn")
    return WorkerPool(n, ctx)


def run_tasks(fn: Callable, args: Sequence, workers: int, *, needs_fork: bool = False) -> list:
    """Results in task order whatever the completion order. `needs_fork`: the task reads a
    context the parent set up in memory (inherited only under fork); elsewhere it runs
    in-process."""
    if needs_fork and not sys.platform.startswith("linux"):
        workers = 1
    pool = _pool(workers, len(args))
    if pool is None:
        return [fn(a) for a in args]
    ok = False
    try:
        out = list(pool.imap(fn, args, chunksize=1))
        ok = True
        return out
    finally:
        if ok:
            pool.close()
            pool.join()
        else:
            pool.terminate()


def chunks_of(paths: Sequence[Path], chunk_bytes: int) -> list:
    split = getattr(jsonio, "split_ranges", None)
    if split is not None:
        return list(split(list(paths), chunk_bytes))
    return [jsonio.Chunk(i, str(p), 0, -1) for i, p in enumerate(paths)]


# --- MAP ---------------------------------------------------------------------------------

def _primary(r: WebRequest, cfg: Config) -> View | None:
    vs = views(r, cfg)
    return vs[0] if vs else None


def _emit_views(sp: Spiller, r: WebRequest, seq: tuple, cfg: Config, vs=None, target=None,
                stats: Counter | None = None) -> None:
    """Every view of a joined request to its partition: (group, entity, ts, id, rank=1, seq,
    payload). The payload carries the request once per view (marshal shares the strings).
    `vs`: the request's views when the caller already has them.

    `target` (section 24): only the views it keeps are emitted, with their unfiltered primary
    flag and peers; a request with none is counted (target_other_requests, and
    target_claimed_requests when it named the target through a claim not believed)."""
    if vs is None:
        vs = views(r, cfg)
    if not vs:
        return
    keep = None
    if target is not None:
        keep = {n for n, v in enumerate(vs) if target.keep(v)}
        if keep:
            stats["target_requests"] += 1
        else:
            stats["target_other_requests"] += 1
            if target.claims(r):
                stats["target_claimed_requests"] += 1
            return
    if stats is not None:
        count_fields(stats, r)     # telemetry of the requests analysed (kept ones when targeted)
    w = wire(r)
    nparts = cfg.partitions
    for n, v in enumerate(vs):
        if keep is None or n in keep:
            sp.add("p", crc(v.group) % nparts,
                   (v.group, v.entity, r.ts, r.id, 1, seq,
                    (w, v.kind, v.display, v.target, v.peers, n == 0)))


def _emit_fact(sp: Spiller, r: WebRequest, cfg: Config, seq: tuple, vs=None,
               front: tuple = ()) -> None:
    v = (vs[0] if vs else None) if vs is not None else _primary(r, cfg)
    f = b_fact(r, cfg, v.group if v else "", v.entity if v else "")
    if f is not None:
        if front:
            f = f._replace(front=front)
        sp.add("b", crc(f.key) % cfg.join_shards, (f.key, f.ts, f.id, seq, 1, tuple(f)))


def _task_target(args):
    from .target import target_of
    return target_of(args[3]) if len(args) > 3 else None


def map_task(args) -> Counter:
    cfg_d, root, chunk = args[:3]
    cfg = Config.from_dict(cfg_d) if isinstance(cfg_d, dict) else cfg_d
    tgt = _task_target(args)
    stats: Counter = Counter()
    sp = Spiller(Path(root), f"map{chunk.no:06d}", cfg.spill_records, cfg.spill_compress)
    enr = Enricher(cfg)
    apply = enr.apply
    shards = cfg.join_shards
    for line_no, item_no, rec in iter_chunk(chunk, stats):
        it = parse_record(rec, cfg, stats)
        if it is None:
            continue
        map_item(sp, it, (chunk.no, line_no, item_no), cfg, apply, shards, tgt, stats)
    sp.close()
    enr.close()
    return stats


def map_item(sp, it, seq: tuple, cfg: Config, apply, shards: int, tgt, stats: Counter) -> None:
    """MAP of one parsed item with its seq: the one-shot's map_task and a cell of the sliced
    baseline build (webprint/sliced.py) run this one function."""
    if type(it) is WafHit:
        k = join_key(it)
        sp.add("t", crc(k) % shards, (k, it.ts, it.id, seq, 0, wire(it)))
        return
    if type(it) is not WebRequest:
        # extra sources (section 13.9): shuffled by episode key to the X-REDUCE tasks
        stats["extras_" + it.source] += 1
        k = _episode_key(it)
        sp.add("x", crc(k) % cfg.partitions, (k, it.ts, it.id, seq, wire(it)))
        return
    r = apply(premark(it, cfg))
    k = join_key(r)
    if k:
        stage = "b" if k[0] == "b" else "t"
        sp.add(stage, crc(k) % shards, (k, r.ts, r.id, seq, 0, wire(r)))
    else:
        vs = views(r, cfg)
        _emit_views(sp, r, seq, cfg, vs, tgt, stats)
        if r.category == "apim":
            _emit_fact(sp, r, cfg, seq, vs)


def _episode_key(ev) -> str:
    from .extras import episode_key
    return episode_key(ev)


# --- X-REDUCE (extra sources, section 13.9) ----------------------------------------------

def extras_task(args) -> tuple[list, Counter, dict, tuple]:
    """One partition of extra-source events: merged by (episode key, ts, id, seq) and reduced
    to episodes; only qualifying episodes and novelty candidates go to the parent, with the
    partition's sign-in tally (Threat IPs, section 25)."""
    cfg_d, root, part = args
    cfg = Config.from_dict(cfg_d) if isinstance(cfg_d, dict) else cfg_d
    from .extras import reduce_events
    from .artex import XMarks
    stats: Counter = Counter()
    signins: dict = {}
    xm = XMarks(cfg.marks_extra_max)
    d = Path(root) / "x" / f"{part:05d}"
    # the merge order (episode key, ts, id, seq) is reduce_events' own sort order: stream it
    eps = reduce_events((unwire(rec[4]) for rec in merge_runs(d, cfg.merge_fanin)), cfg, stats,
                        presorted=True, signins=signins, marks=xm)
    shutil.rmtree(d, ignore_errors=True)
    return eps, stats, signins, xm.to_tuple()


def reduce_extras(root: Path, cfg: Config, workers: int, signins: dict | None = None,
                  marks=None) -> tuple[list, Counter]:
    """All X-REDUCE partitions; episodes combined in partition order, then sorted by
    (first, key) and capped at extras_max_events (the excess is counted). `signins`, when
    given, receives the merged sign-in tally {ip: [fail, ok]}, at most SIGNIN_IPS_MAX IPs
    (the top by (-(fail + ok), ip); parse_stats["ips_signin_truncated"] counts the rest)."""
    from .ipstats import SIGNIN_IPS_MAX
    stats: Counter = Counter()
    eps: list = []
    tally: dict = {}
    args = [(cfg, str(root), p) for p in range(cfg.partitions)
            if (Path(root) / "x" / f"{p:05d}").is_dir()]
    for e, st, si, xm in run_tasks(extras_task, args, workers):
        eps.extend(e)
        stats.update(st)
        if marks is not None:
            marks.merge_tuple(xm)
        for ip, (f, o) in si.items():
            c = tally.get(ip)
            if c is None:
                tally[ip] = [f, o]
            else:
                c[0] += f
                c[1] += o
    eps.sort(key=lambda d: (d["first"], d["key"]))
    if len(eps) > cfg.extras_max_events:
        stats["extras_truncated"] += len(eps) - cfg.extras_max_events
        eps = eps[:cfg.extras_max_events]
    if signins is not None:
        if len(tally) > SIGNIN_IPS_MAX:
            keep = heapq.nsmallest(SIGNIN_IPS_MAX, tally.items(),
                                   key=lambda kv: (-(kv[1][0] + kv[1][1]), kv[0]))
            stats["ips_signin_truncated"] += len(tally) - SIGNIN_IPS_MAX
            tally = dict(keep)
        signins.update(sorted(tally.items()))
    return eps, stats


# --- JOINS -------------------------------------------------------------------------------

def _groups(stream: Iterator) -> Iterator[tuple[str, list]]:
    key, cur = None, []
    for rec in stream:
        if rec[0] != key:
            if cur:
                yield key, cur
            key, cur = rec[0], []
        cur.append(rec)
    if cur:
        yield key, cur


def t_join_task(args) -> Counter:
    cfg_d, root, shard = args[:3]
    cfg = Config.from_dict(cfg_d) if isinstance(cfg_d, dict) else cfg_d
    tgt = _task_target(args)
    root = Path(root)
    stats: Counter = Counter()
    sp = Spiller(root, f"tj{shard:05d}", cfg.spill_records, cfg.spill_compress)
    d = root / "t" / f"{shard:05d}"
    for _key, recs in _groups(merge_runs(d, cfg.merge_fanin, cfg.spill_compress)):
        items = [unwire(rec[5]) for rec in recs]
        seqs: dict[str, tuple] = {}
        for rec in recs:
            seqs.setdefault(rec[2], rec[3])
        first = recs[0][3]
        rows = join_t_group(items, cfg, stats)
        # DESIGN.md 27.3: the Front Door row of an exact APIM join, whose primary view the
        # APIM fact's origin_rid2 patch targets
        fronts = {r.tracking_ref: r for r in rows if r.tracking_ref and rid2_target(r)}
        for r in rows:
            seq = seqs.get(r.id) or first
            vs = views(r, cfg)
            _emit_views(sp, r, seq, cfg, vs, tgt, stats)
            front = ()
            if fronts and r.category == "apim" and r.corr == "exact":
                fr = fronts.get(r.ref)
                fv = _primary(fr, cfg) if fr is not None else None
                if fv is not None:
                    front = (fv.group, fv.entity, fr.ts, fr.id)
            _emit_fact(sp, r, cfg, seq, vs, front)
    sp.close()
    shutil.rmtree(d, ignore_errors=True)
    return stats


def b_join_task(args) -> Counter:
    cfg_d, root, shard = args[:3]
    cfg = Config.from_dict(cfg_d) if isinstance(cfg_d, dict) else cfg_d
    tgt = _task_target(args)
    root = Path(root)
    stats: Counter = Counter()
    sp = Spiller(root, f"bj{shard:05d}", cfg.spill_records, cfg.spill_compress)
    d = root / "b" / f"{shard:05d}"
    nparts = cfg.partitions
    # A b: key is "<host>|<path>", so one group is every App Service row and fact of a busy
    # route ("/", "/api/health") over the whole window. join_b_group sweeps it with a moving
    # time window, so the group is streamed into it rather than collected as a list first
    # (the list made a join worker's memory grow with the input). `seqs` keeps the first seq
    # of each App Service row until the row comes out.
    for _key, grp in groupby(merge_runs(d, cfg.merge_fanin, cfg.spill_compress),
                             key=itemgetter(0)):
        seqs: dict[str, tuple] = {}
        for x in join_b_group(_b_items(grp, seqs), cfg, stats):
            if type(x) is Patch:
                fr = x.front
                if fr:
                    x = x._replace(front=())
                sp.add("p", crc(x.group) % nparts,
                       (x.group, x.entity, x.ts, x.id, 0, (), tuple(x)))
                if fr and x.origin_rid:
                    # DESIGN.md 27.3: the App Service an exactly joined APIM request reached,
                    # onto its Front Door row; seq (1, APIM ts, APIM id) orders it after that
                    # row's own patch and the APIM rows of one reference in (ts, id) order
                    g, ent, fts, fid = fr
                    sp.add("p", crc(g) % nparts,
                           (g, ent, fts, fid, 0, (1, x.ts, x.id),
                            tuple(Patch(g, ent, fts, fid, 0, "", x.origin_rid, True))))
            else:
                _emit_views(sp, x, seqs.pop(x.id, ()), cfg, None, tgt, stats)
    sp.close()
    shutil.rmtree(d, ignore_errors=True)
    return stats


def _b_items(recs: Iterable, seqs: dict) -> Iterator:
    """The BFacts and App Service requests of one b: group, noting each request's first seq."""
    for rec in recs:
        if rec[4] == 1:
            yield BFact(*rec[5])
        else:
            seqs.setdefault(rec[2], rec[3])
            yield unwire(rec[5])


# --- REDUCE ------------------------------------------------------------------------------

def write_aggs_spill(path: Path, aggs: Iterable[SessionAgg], compress: bool = False) -> int:
    """Aggregates as ((start, entity), SessionAgg.to_wire()) records (a private spill)."""
    recs = [((a.start, a.entity), a.to_wire()) for a in aggs]
    write_run(path, recs, compress)
    return len(recs)


def read_aggs_spill(path: Path) -> Iterator[SessionAgg]:
    for _k, t in read_run(Path(path)):
        yield SessionAgg.from_wire(t)


def merge_aggs_spills(paths: Sequence[Path]) -> Iterator[tuple[tuple, tuple]]:
    """(start, entity)-ordered (key, wire tuple) records of several partition spills."""
    return heapq.merge(*(read_run(Path(p)) for p in paths))


def reduce_task(args) -> ReduceOut:
    cfg_d, root, part, purpose = args
    cfg = Config.from_dict(cfg_d) if isinstance(cfg_d, dict) else cfg_d
    root = Path(root)
    stats: Counter = Counter()
    out = ReduceOut(part, str(root / "aggs" / f"p{part:05d}.run"))
    thin: dict | None = {} if purpose == "detect" else None
    if thin is not None:
        from .ipstats import thin_add
        sz = Sessionizer(cfg, acc_factory(cfg), on_drop=lambda acc: thin_add(thin, acc))
    else:
        sz = Sessionizer(cfg, acc_factory(cfg))
    aggs: list[SessionAgg] = []
    flt = NetGroupFilter(cfg)
    group = None
    batch = _BatchAcc(cfg.popularity_cap)
    fu = FirstUse(cfg.popularity_cap, cfg.popularity_keys) if purpose == "baseline" else None
    sources: Counter = Counter()

    def emit(sessions):
        for s in sessions:
            a = s.finish(cfg)
            kept = flt.feed(a)
            if kept is not None:
                aggs.append(kept)

    d = root / "p" / f"{part:05d}"
    feed = sz.feed_one
    patches: list = []      # (entity, ts, id, Patch) just before their target, in seq order
    prev = None
    requests = 0

    def orphans() -> None:
        # an origin_rid2 patch whose front view was not emitted (targeted runs) is not counted
        stats["patch_orphans"] += sum(1 for x in patches if not x[3].rid2_only)
        patches.clear()

    for rec in merge_runs(d, cfg.merge_fanin, cfg.spill_compress):
        g, ent, ts, rid, rank = rec[0], rec[1], rec[2], rec[3], rec[4]
        if rank == 0:
            if patches and patches[0][:3] != (ent, ts, rid):
                orphans()
            patches.append((ent, ts, rid, Patch(*rec[6])))
            continue
        if g != group:
            emit(sz.close())
            aggs.extend(flt.end_group())
            group = g
        ident = (ent, ts, rid)
        w, kind, display, target, peers, primary = rec[6]
        if ident == prev:
            if primary:
                stats["duplicates"] += 1
            continue
        prev = ident
        r = unwire(w)
        if patches:
            if patches[0][:3] == ident:
                for x in patches:
                    r = apply_patch(r, x[3])
                patches.clear()
            else:
                orphans()
        if primary:
            requests += 1
            sources[r.category] += 1
        closed = feed(View(kind, ent, display, target, g, tuple(peers)), r)
        if closed is not None:
            emit((closed,))
    if patches:
        orphans()
    emit(sz.close())
    aggs.extend(flt.end_group())
    shutil.rmtree(d, ignore_errors=True)
    aggs.sort(key=lambda a: (a.start, a.entity))
    site_via: dict[str, list[int]] = {}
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
            c = site_via.setdefault(site, [0, 0])
            c[0] += via
            c[1] += total
        out.first = a.start if out.first is None else min(out.first, a.start)
        out.last = a.end if out.last is None else max(out.last, a.end)
    # origin sessions made only of joined App Service requests have given their site_via
    # counts; there is no behaviour left in them to fingerprint
    aggs = [a for a in aggs if a.requests]
    out.sessions = write_aggs_spill(Path(out.path), aggs, cfg.spill_compress)
    out.requests = requests
    out.stats = stats
    out.batch = batch.stats()
    out.first_use = fu
    out.site_via = site_via
    out.sources = sources
    if thin:
        from .ipstats import thin_records
        out.thin_ips = str(root / "aggs" / f"t{part:05d}.run")
        write_run(Path(out.thin_ips), thin_records(thin), cfg.spill_compress)
    return out


# --- driver ------------------------------------------------------------------------------

def run_plan(paths: Sequence[str | Path], cfg: Config, root: Path, *, purpose: str = "detect",
             prog=None, target=None) -> PlanResult:
    """MAP → T-JOIN → B-JOIN → REDUCE → parent merge. `root` is the (empty) spill directory.
    `target` (target.Target, section 24): only the target's views reach REDUCE."""
    from .progress import silent
    if target is not None and purpose == "baseline":
        raise ValueError("a baseline run takes no target")
    plan = Plan(cfg, Path(root), purpose, target)
    tp = target.payload() if target is not None else None
    prog = silent(prog)
    root = Path(root)
    workers = cfg.n_workers()
    files = expand_paths(paths)
    chunks = chunks_of(files, cfg.chunk_bytes)
    cfg_d = _cfg_payload(cfg)
    stats: Counter = Counter()
    # progress v2: records counted per finished map task (no total: it is not known before)
    prog.step("map", unit="records")
    for c in run_tasks(map_task, [(cfg_d, str(root), ch, tp) for ch in chunks], workers):
        stats.update(c)
        prog.count(c.get("records", 0))
    prog.put("records", stats.get("records", 0))
    prog.step("join", total=cfg.join_shards * 2, unit="shards")
    for c in run_tasks(t_join_task, [(cfg_d, str(root), s, tp) for s in range(cfg.join_shards)
                                     if (root / "t" / f"{s:05d}").is_dir()], workers):
        stats.update(c)
        prog.count(1)
    for c in run_tasks(b_join_task, [(cfg_d, str(root), s, tp) for s in range(cfg.join_shards)
                                     if (root / "b" / f"{s:05d}").is_dir()], workers):
        stats.update(c)
        prog.count(1)
    episodes: list = []
    signins: dict = {}
    artex_x = None
    if (root / "x").is_dir():
        from .artex import XMarks
        prog.step("extras", total=cfg.partitions, unit="partitions")
        xm = XMarks(cfg.marks_extra_max)
        episodes, xst = reduce_extras(root, cfg, workers, signins, xm)
        stats.update(xst)
        artex_x = xm.to_tuple()
    prog.step("reduce", total=cfg.partitions, unit="partitions")
    (root / "aggs").mkdir(parents=True, exist_ok=True)
    outs = run_tasks(reduce_task, [(cfg_d, str(root), p, plan.purpose)
                                   for p in range(cfg.partitions)], workers)
    prog.count(len(outs))
    prog.put("sessions", sum(o.sessions for o in outs))
    prog.step("cross")
    res = merge_outputs(outs, cfg, purpose)
    res.parse_stats.update(stats)
    res.episodes = episodes
    res.signins = signins
    res.artex_x = artex_x
    return res


def merge_outputs(outs: Sequence[ReduceOut], cfg: Config, purpose: str) -> PlanResult:
    """The parent's pass over the projections, in partition order (section 2.3.5)."""
    stats: Counter = Counter()
    thins = []
    blocks = BlockIndex()
    batch = BatchStats(cap=cfg.popularity_cap)
    fu = FirstUse(cfg.popularity_cap, cfg.popularity_keys) if purpose == "baseline" else None
    site_via: dict[str, list[int]] = {}
    sources: Counter = Counter()
    first = last = None
    for o in outs:
        stats.update(o.stats)
        thins.extend(o.thins)
        for b in o.blocks:
            blocks.add(b)
        if o.batch is not None:
            batch.merge(o.batch)
        if fu is not None and o.first_use is not None:
            fu.merge(o.first_use)
        for s, (v, t) in o.site_via.items():
            c = site_via.setdefault(s, [0, 0])
            c[0] += v
            c[1] += t
        sources.update(o.sources)
        if o.first is not None:
            first = o.first if first is None else min(first, o.first)
            last = o.last if last is None else max(last, o.last)
    thins.sort(key=lambda t: (t.start, t.session_id))
    marks = {sid: {"distributed": d} for sid, d in distributed_marks(thins, cfg).items()}
    return PlanResult([Path(o.path) for o in outs if o.sessions], sum(o.sessions for o in outs),
                      sum(o.requests for o in outs),
                      (first, last) if first is not None else None, stats, marks, blocks,
                      batch, fu, dict(sorted(site_via.items())), sources,
                      thin_ips=[Path(o.thin_ips) for o in outs if o.thin_ips])


def _cfg_payload(cfg: Config):
    """The Config for a task: the dataclass itself (pickled under spawn, inherited under fork);
    to_dict would drop the execution fields the tasks need."""
    return cfg


def apply_marks(agg: SessionAgg, marks: dict, blocks: BlockIndex, cfg: Config) -> SessionAgg:
    """The parent's cross-session marks on one aggregate (distributed, waf_then_success)."""
    m = marks.get(agg.session_id)
    if m and "distributed" in m:
        agg.distributed = m["distributed"]
    if len(blocks):
        res = blocks.check(agg, cfg)
        if res:
            agg.waf_then_success = res
    return agg


def partition_of(agg: SessionAgg, cfg: Config) -> int:
    return crc(agg_group(agg, cfg)) % cfg.partitions


def fresh_spill_dir(cfg: Config) -> tuple[Path, bool]:
    """(directory, owned): a private temp dir unless cfg.spill_dir names one."""
    if cfg.spill_dir:
        base = Path(cfg.spill_dir)
        base.mkdir(parents=True, exist_ok=True)
        return Path(tempfile.mkdtemp(prefix="webprint-", dir=base)), True
    return Path(tempfile.mkdtemp(prefix="webprint-")), True


def check_space(paths: Sequence[Path], root: Path) -> None:
    """Spills need about 1.5 x the uncompressed input; fail clearly instead of filling the disk
    (gzip inputs are counted at 5x their size)."""
    need = 0
    for p in paths:
        try:
            sz = p.stat().st_size
        except OSError:
            continue
        need += sz * 5 if p.name.endswith(".gz") else sz
    need = int(need * 1.5)
    try:
        free = shutil.disk_usage(root).free
    except OSError:
        return
    if need > free:
        raise OSError(f"spill directory {root} has {free >> 20} MiB free; about {need >> 20} MiB "
                      f"are needed (use --spill-dir or --spill-compress)")


__all__ = ["Plan", "PlanResult", "ReduceOut", "run_plan", "map_task", "t_join_task",
           "b_join_task", "reduce_task", "write_run", "read_run", "merge_runs", "run_tasks",
           "read_aggs_spill", "write_aggs_spill", "merge_aggs_spills", "apply_marks", "crc",
           "partition_of", "fresh_spill_dir", "check_space"]
