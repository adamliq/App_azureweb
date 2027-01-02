"""The sliced, mergeable baseline build (0.1.9, design 6, 7 and 15; the twin of
splunk/ui/src/engine/sliced.js).

A baseline window is cut at the UTC grid of CELL_S (6 h) into cells. A cell runs MAP, T-JOIN,
B-JOIN and REDUCE (sessionize, SessionAcc.finish) over its own records with the carry of the
cell before it fed in first, and never runs the cross-session work (NetGroupFilter, projections,
marks, first use, site_via, the extras reduction, fingerprints): that tail is not causal over
the window, so `finalize_days` runs it over the merged cell outputs, exactly as the one-shot
(webprint/parallel.py run_plan) runs it over its partitions. The result is the one-shot's
AggRun by construction (design 7):

  * MAP: parallel.map_item, with seq = (seq0(cell), chunk, line, item): seq0 is absolute and
    increasing in cell order, so every shuffle comparison is the one-shot's (7.1).
  * T-JOIN: a join group whose newest item is within J of the cell end is carried as raw
    tuples and joined with the rest of its key later; a group joined here is "closed", and a
    key that recurs after it was closed trips the join-span guard (6.6): the build restarts from
    the cell that closed it with the key sticky, or falls back to the one-shot.
  * B-JOIN: one resumable sweep per key (correlate.JoinBSweep, the one-shot's own code): the
    items before C = min(D1, B_t) are swept, the rest and the sweep state are carried (7.3).
  * REDUCE: for each (group, entity) run, the last session is carried as its tuples when the
    next tuple could still continue it (B - last <= idle_gap); everything else is sessionized
    here (7.4).
  * extras: their tuples are kept per partition and reduced at finalize (7.6).

Partials and carries are written with webprint/treecodec.py (review R25), in memory or, with a
directory (`--partials DIR`, D9), as files a later run reuses (design 10: the same reuse rule as
the browser: a stored cell is used when its key, its content signature and its carry in match,
or rebased through its heads when only the join part of the carry matches). The files hold
entity IPs: they are never written under the repository unless the caller names such a place.

Only the order of seqs matters, so a cell builds the same tuples whichever order its records
came in (7.7). Every function is deterministic: "now" enters only the store's expiry.
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import tempfile
import time
import zlib
from bisect import bisect_right
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, Sequence

from . import budget, parallel, treecodec
from .aggregate import NetGroupFilter, SessionAgg, acc_factory, projections
from .baseline import FirstUse
from .config import Config
from .correlate import B_HORIZON, BFact, JoinBSweep, Patch, apply_patch, join_t_group, rid2_target
from .enrich import Enricher
from .fingerprint import _BatchAcc
from .parallel import _emit_fact, _emit_views, _primary, crc
from .parser import WebRequest, iter_chunk, parse_record, unwire
from .sessionize import Sessionizer, View, views

CELL_S = budget.CELL_S
SEQ_SPAN = 2 ** budget.SEQ_BITS
INF = float("inf")
SEP = "\u0000"
PARTIAL_FORMAT = 1          # this engine's own .wpy / .wpc files (not the browser's .wpp, D9)
MANIFEST_V = 1
_MAGIC = b"WPY1"


def join_carry_s(cfg: Config) -> int:
    """J of a config (review R1): max(JOIN_CARRY_S, join_ttl + 60) (budget.join_carry_s)."""
    return budget.join_carry_s(cfg.join_ttl)


def seq0_of(s0: float) -> int:
    """The first seq of a cell starting at s0 (R24): floor((s0 - SEQ_EPOCH) / 900) * 2^30."""
    if not s0 >= budget.SEQ_EPOCH:
        raise SlicedError("a sliced baseline starts on or after 2020-01-01 UTC", "sliced_epoch")
    return int((s0 - budget.SEQ_EPOCH) // budget.SEQ_STEP_S) * SEQ_SPAN


# ----------------------------------------------------------------------------- key hashes

_FNV_OFF = 0xcbf29ce484222325
_FNV_PRIME = 0x100000001b3
_M64 = (1 << 64) - 1


def _utf8(s: str) -> bytes:
    try:
        return s.encode("utf-8")
    except UnicodeEncodeError:
        # a lone surrogate is U+FFFD, as TextEncoder writes it (review R12)
        return "".join("\ufffd" if 0xD800 <= ord(c) <= 0xDFFF else c for c in s).encode("utf-8")


def h64_int(s: str) -> int:
    """FNV-1a 64 of a key's UTF-8 as an int (sliced.js h64). Held internally only."""
    h = _FNV_OFF
    for b in _utf8(s):
        h = ((h ^ b) * _FNV_PRIME) & _M64
    return h or 1          # 0 marks an empty slot in the browser's set: the same key both ways


def h64(s: str) -> str:
    """FNV-1a 64 of a key's UTF-8 (lone surrogates as U+FFFD) as 16 hex digits (vectors.json
    "sliced"; the browser's H64Set stores (0, 0) as (0, 1), which no real key meets)."""
    h = _FNV_OFF
    for b in _utf8(s):
        h = ((h ^ b) * _FNV_PRIME) & _M64
    return f"{h:016x}"


class SlicedError(RuntimeError):
    """A sliced build that cannot go on (code: sliced_epoch, compact_limit)."""

    def __init__(self, text: str, code: str) -> None:
        super().__init__(text)
        self.code = code


class JoinSpanError(RuntimeError):
    """The join-span guard's trip (6.6): a join reference recurred after its group was joined.
    facts are numbers only; the key's hash stays internal (`h`, never shown)."""

    def __init__(self, text: str, *, code: str = "join_span", hit_cell=None, closed_cell=None,
                 h: int | None = None, fallback: bool = False) -> None:
        super().__init__(text)
        self.code = code
        self.facts = {"hitCell": hit_cell, "closedCell": closed_cell}
        self.h = h
        self.fallback = fallback


FALLBACK_CODES = frozenset({"join_span", "join_pinned"})


# ----------------------------------------------------------------------------- cells

def grid_cells(a: float, b: float, cell_s: int = CELL_S) -> list[dict]:
    """The grid cells of [a, b) (UTC multiples of cell_s, clipped to the window)."""
    out = []
    t = (int(a) // cell_s) * cell_s
    while t < b:
        out.append({"i": len(out), "s0": max(a, t), "s1": min(b, t + cell_s),
                    "pieces": [[max(a, t), min(b, t + cell_s)]]})
        t += cell_s
    return out


def cells_of(blocks: Sequence[Sequence[float]], rows=None, *, cell_s: int = CELL_S,
             ref: int | None = None, fine_ok: bool = False) -> list[dict]:
    """The cells of a baseline's blocks (ingest/plan.js cellPlan, design 6.2, 6.3, R7): every
    block cut at the UTC grid; a grid cell holds the pieces of the blocks inside it; a grid cell
    whose planned rows (`rows(a, b)`, a census model; None: 0) exceed `ref` (CELL_ROWS_REF) is
    split into equal sub-cells of the largest SUBCELL_LADDER length whose busiest sub-cell fits
    (sub-hour lengths only with `fine_ok`).
    → [{i, s0, s1, pieces: [[p0, p1]...], estRows, sub: [L, n] | None, dayStart}]"""
    ref = budget.CELL_ROWS_REF if ref is None else ref
    rows = rows or (lambda a, b: 0)
    grid: dict[int, list] = {}
    for a, b in blocks:
        t = (int(a) // cell_s) * cell_s
        while t < b:
            grid.setdefault(t, []).append([max(a, t), min(b, t + cell_s)])
            t += cell_s

    def rows_of(ps):
        return sum(rows(x, y) for x, y in ps)

    def clip(ps, x, y):
        out = [[max(p, x), min(q, y)] for p, q in ps]
        return [c for c in out if c[1] > c[0]]

    cells: list[dict] = []
    for t in sorted(grid):
        ps = grid[t]
        L = cell_s
        if rows_of(ps) > ref:
            ladder = [l for l in budget.SUBCELL_LADDER if l >= 3600 or fine_ok]
            L = ladder[-1]
            for l in ladder:
                worst = 0
                x = t
                while x < t + cell_s:
                    worst = max(worst, rows_of(clip(ps, x, x + l)))
                    x += l
                if worst <= ref:
                    L = l
                    break
        n = cell_s // L
        for m in range(n):
            x = t + m * L
            pieces = clip(ps, x, x + L)
            if not pieces:
                continue
            cells.append({"i": len(cells), "s0": pieces[0][0], "s1": pieces[-1][1],
                          "pieces": pieces, "estRows": _js_round(rows_of(pieces)),
                          "sub": [L, n] if n > 1 else None,
                          "dayStart": pieces[0][0] % 86400 == 0})
    return cells


def _js_round(x: float) -> int:
    import math
    return int(math.floor(x + 0.5))


# ----------------------------------------------------------------------------- partition

@dataclass
class Partitioned:
    """partition_ir's result: the cells, one JSONL file of records per cell (input order), the
    slice records (fed at the flush) and the read counters."""
    cells: list
    files: list
    sentinels: list
    counts: list
    stats: Counter = field(default_factory=Counter)


def partition_ir(paths: Sequence[str | Path], out_dir: str | Path, *, cells=None,
                 window=None, cell_s: int = CELL_S, stats: Counter | None = None) -> Partitioned:
    """IR files in slices (design 6.10; sliced.js partitionIr): the records read_ir gives (the
    window and each file's own window line applied) partitioned by the record time its window
    check reads, into the grid cells of the data's time range (or the `cells` given). A stable,
    streaming partition: each cell's file keeps its records in input order. A record whose time
    does not parse goes to the first cell, where MAP drops it as the one-shot does (review R9); a
    record before the first cell goes to it, one after the last to the last. A complete file's
    slice record is kept apart (fed at the flush: the one-shot's only shift counters)."""
    from .ir import read_ir_timed

    def src(st):
        return read_ir_timed(list(paths), window=window, stats=st, slices=True)
    return _partition(src, out_dir, cells, cell_s, stats)


def partition_records(paths: Sequence[str | Path], out_dir: str | Path, cfg: Config, *,
                      cells=None, cell_s: int = CELL_S, stats: Counter | None = None) -> Partitioned:
    """Log files (the formats `webprint baseline` reads) in slices: each record goes to the cell
    of the time its parsed item has (parse_record's ts, which is the IR row time, R9); a record
    that does not parse to an item goes to the first cell, where MAP drops it again."""
    from .parser import iter_records

    def src(st):
        for rec in iter_records(list(paths), st):
            it = parse_record(rec, cfg, Counter())
            t = getattr(it, "ts", None) if it is not None else None
            yield rec, (float(t) if isinstance(t, (int, float)) else None)
    return _partition(src, out_dir, cells, cell_s, stats)


def _partition(src, out_dir, cells, cell_s: int, stats: Counter | None) -> Partitioned:
    from .ir import SLICE_CATEGORY
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    st = stats if stats is not None else Counter()
    sentinels: list = []
    if cells is None:
        # one pass to learn the range, as the browser's partition reads all texts first
        lo, hi = INF, -INF
        for _rec, t in src(Counter()):
            if t is not None:
                lo = min(lo, t)
                hi = max(hi, t)
        if lo == INF:
            lo = hi = budget.SEQ_EPOCH
        cells = grid_cells((int(lo) // cell_s) * cell_s, (int(hi) // cell_s + 1) * cell_s, cell_s)
    ends = [c["s1"] for c in cells]
    files = [out / f"cell-{k:05d}.jsonl" for k in range(len(cells))]
    counts = [0] * len(cells)
    untimed = out / "untimed.jsonl"
    fps: dict = {}
    try:
        with open(untimed, "w", encoding="ascii") as ufp:
            for rec, t in src(st):
                if t is None and rec.get("category") == SLICE_CATEGORY:
                    sentinels.append(rec)
                    continue
                line = json.dumps(rec, ensure_ascii=True) + "\n"
                if t is None:
                    ufp.write(line)
                    counts[0] += 1
                    continue
                k = min(bisect_right(ends, t), len(cells) - 1)
                fp = fps.get(k)
                if fp is None:
                    fp = fps[k] = open(files[k], "w", encoding="ascii")
                fp.write(line)
                counts[k] += 1
    finally:
        for fp in fps.values():
            fp.close()
    # the untimed records first in the first cell (sliced.js: recs[0].unshift(...untimed))
    if untimed.stat().st_size:
        first = files[0]
        tmp = out / "cell-00000.tmp"
        with open(tmp, "wb") as w:
            with open(untimed, "rb") as r:
                shutil.copyfileobj(r, w)
            if first.exists():
                with open(first, "rb") as r:
                    shutil.copyfileobj(r, w)
        os.replace(tmp, first)
    untimed.unlink()
    for f in files:
        if not f.exists():
            f.write_text("", encoding="ascii")
    return Partitioned(cells, files, sentinels, counts, st)


# ----------------------------------------------------------------------------- REDUCE

def new_bucket() -> dict:
    return {"aggs": [], "stats": Counter(), "requests": 0, "sources": Counter()}


def feed_range(cfg: Config, recs: list, a: int, b: int, bucket: dict) -> None:
    """parallel.reduce_task's loop over recs[a, b) of one (group, entity) run: its sessions go
    to `bucket` as (group, SessionAgg) in emission order, its counters (requests, sources,
    duplicates, patch_orphans) to the bucket: counted once, where a tuple is folded for the last
    time (review R10)."""
    if a >= b:
        return
    sz = Sessionizer(cfg, acc_factory(cfg))
    stats = bucket["stats"]
    aggs = bucket["aggs"]
    g = recs[a][0]
    feed = sz.feed_one
    prev = None
    patches: list = []

    def orphans() -> None:
        stats["patch_orphans"] += sum(1 for x in patches if not x[3].rid2_only)
        patches.clear()

    for k in range(a, b):
        rec = recs[k]
        ent, ts, rid, rank = rec[1], rec[2], rec[3], rec[4]
        if rank == 0:
            if patches and patches[0][:3] != (ent, ts, rid):
                orphans()
            patches.append((ent, ts, rid, Patch(*rec[6])))
            continue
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
            bucket["requests"] += 1
            bucket["sources"][r.category] += 1
        closed = feed(View(kind, ent, display, target, g, tuple(peers)), r)
        if closed is not None:
            aggs.append((g, closed.finish(cfg)))
    if patches:
        orphans()
    for s in sz.close():
        aggs.append((g, s.finish(cfg)))


def scan_run(cfg: Config, recs: list, i: int, j: int, B: float, D0: float, flush: bool
             ) -> tuple[int, int]:
    """The session boundaries of one (group, entity) run recs[i, j) (sliced.js scanRun):
    (carry_from, head_end). carry_from: where the carried tail starts (j: nothing carried): the
    first session, from its first tuple's patches, that a tuple at or after B can still change
    (B - last <= idle_gap), else the trailing patches at or after B that a deferred target may
    still claim. head_end: the first resync (a new session by the idle gap at or after D0)."""
    idle = float(cfg.idle_gap)
    maxs = float(cfg.max_session or 0.0)
    cur = False
    start = last = 0.0
    p_ts = p_id = d_ts = d_id = None
    p_start = -1
    last_start = -1
    last_rank1 = -1
    head_end = j
    open_from = -1
    for k in range(i, j):
        rec = recs[k]
        ts, rid = rec[2], rec[3]
        if rec[4] == 0:
            if p_start < 0 or p_ts != ts or p_id != rid:
                p_start, p_ts, p_id = k, ts, rid
            continue
        idx = p_start if (p_start >= 0 and p_ts == ts and p_id == rid) else k
        p_start = -1
        if d_ts == ts and d_id == rid:
            continue                    # a duplicate: never fed
        d_ts, d_id = ts, rid
        last_rank1 = k
        if not cur or ts - last > idle or (maxs and ts - start > maxs):
            if cur and ts - last > idle and ts >= D0 and head_end == j:
                head_end = idx
            if cur and open_from < 0 and B - last <= idle:
                open_from = last_start
            cur = True
            start = last = ts
            last_start = idx
        elif ts > last:
            last = ts
    carry_from = j
    if not flush:
        if open_from >= 0:
            carry_from = open_from
        elif cur and B - last <= idle:
            carry_from = last_start
        else:
            t = last_rank1 + 1
            while t < j and recs[t][2] < B:
                t += 1
            if t < j:
                carry_from = t
    return carry_from, head_end


def reduce_tuples(cfg: Config, recs: list, carried: list, B: float, D0: float, flush: bool
                  ) -> dict:
    """One partition's tuples (sorted; carried[k] for a carried-in tuple) through the runs:
    {normal, heads: {key: bucket}, head_tuples: {key: tuples}, carry: {key: tuples}}."""
    out = {"normal": new_bucket(), "heads": {}, "head_tuples": {}, "carry": {}}
    n = len(recs)
    i = 0
    while i < n:
        g, ent = recs[i][0], recs[i][1]
        j = i + 1
        has_carried = carried[i]
        while j < n and recs[j][1] == ent and recs[j][0] == g:
            if carried[j]:
                has_carried = True
            j += 1
        carry_from, head_end = scan_run(cfg, recs, i, j, B, D0, flush)
        key = g + SEP + ent
        if carry_from < j:
            out["carry"][key] = recs[carry_from:j]
        if has_carried and not flush:
            h_end = min(head_end, carry_from)
            head = new_bucket()
            feed_range(cfg, recs, i, h_end, head)
            head["whole"] = head_end == j
            if head_end < j and carry_from < head_end:
                head["noRebase"] = True
            stop = head_end if head_end < j else j
            out["heads"][key] = head
            out["head_tuples"][key] = [recs[k] for k in range(i, stop) if not carried[k]]
            feed_range(cfg, recs, h_end, carry_from, out["normal"])
        else:
            feed_range(cfg, recs, i, carry_from, out["normal"])
        i = j
    return out


def merge_p(fresh: list, cin: list) -> tuple[list, list]:
    """The fresh and the carried-in tuples as one sorted order (a carried tuple first on a full
    tie: it was emitted earlier) and its carried flags."""
    if not cin:
        fresh.sort()
        return fresh, [False] * len(fresh)
    tagged = [(t, True) for t in cin] + [(t, False) for t in fresh]
    tagged.sort(key=lambda x: x[0])         # stable: carried first on a tie
    return [t for t, _ in tagged], [f for _, f in tagged]


# ----------------------------------------------------------------------------- the cell

def empty_carry() -> dict:
    return {"t": {}, "b": {}, "p": {}, "sticky": []}


class _Shuffle:
    """The in-memory shuffle of one cell: parallel.Spiller's add(), without the spills."""
    __slots__ = ("d",)

    def __init__(self) -> None:
        self.d: dict[str, dict[int, list]] = {"t": {}, "b": {}, "p": {}, "x": {}}

    def add(self, stage: str, dest: int, rec: tuple) -> None:
        m = self.d[stage]
        lst = m.get(dest)
        if lst is None:
            lst = m[dest] = []
        lst.append(rec)

    def take(self, stage: str, dest: int) -> list:
        return self.d[stage].pop(dest, None) or []


def _groups(recs: list):
    key, cur = None, []
    for rec in recs:
        if rec[0] != key:
            if cur:
                yield key, cur
            key, cur = rec[0], []
        cur.append(rec)
    if cur:
        yield key, cur


class CellBuilder:
    """One cell of a sliced build (sliced.js CellBuilder).
      CellBuilder(cfg, cell, carry=..., J=..., sticky=set, closed=set, flush=False, enricher)
      add_file(path)   MAP of a JSONL file of the cell's records (seq = (seq0, chunk, line, item))
      add(rec)         MAP of one flat record (the flush's slice records)
      finish() -> (partial, carry_out, closed_here, seen_here)   raises JoinSpanError on a trip
    `carry` is read, never changed (a restart reuses it)."""

    def __init__(self, cfg: Config, cell: dict, *, carry: dict | None = None, J: int | None = None,
                 sticky: set | None = None, closed: set | None = None, flush: bool = False,
                 enricher=None) -> None:
        self.cfg, self.cell, self.flush = cfg, cell, flush
        self.D0, self.D1 = cell["s0"], cell["s1"]
        self.J = J if J is not None else join_carry_s(cfg)
        self.sticky = sticky if sticky is not None else set()
        self.closed = closed if closed is not None else set()
        self.sp = _Shuffle()
        self.stats: Counter = Counter()
        self.seq0 = 0 if flush else seq0_of(cell["s0"])
        self.records = 0
        self._own_enr = enricher is None
        self.enr = enricher if enricher is not None else Enricher(cfg)
        self.done = False
        c = carry or empty_carry()
        for dest, lst in c["t"].items():
            for x in lst:
                self.sp.add("t", dest, x)
        self.b_in: dict = {}
        for key, st in c["b"].items():
            self.b_in[key] = st
            for x in st["unswept"]:
                self.sp.add("b", crc(x[0]) % cfg.join_shards, x)
        self.carry_p = c["p"]

    def add_file(self, path: str | Path) -> None:
        cfg, sp, st = self.cfg, self.sp, self.stats
        apply = self.enr.apply
        shards = cfg.join_shards
        seq0 = self.seq0
        n = 0
        for ch in parallel.chunks_of([Path(path)], cfg.chunk_bytes):
            for line_no, item_no, rec in iter_chunk(ch, st):
                n += 1
                it = parse_record(rec, cfg, st)
                if it is None:
                    continue
                parallel.map_item(sp, it, (seq0, ch.no, line_no, item_no), cfg, apply, shards,
                                  None, st)
        self.records += n
        if self.records >= SEQ_SPAN:
            raise SlicedError("a cell holds too many records", "compact_limit")

    def add(self, rec: dict) -> None:
        self.records += 1
        it = parse_record(rec, self.cfg, self.stats)
        if it is not None:
            parallel.map_item(self.sp, it, (self.seq0, -1, self.records, 0), self.cfg,
                              self.enr.apply, self.cfg.join_shards, None, self.stats)

    def close(self) -> None:
        if self._own_enr:
            self.enr.close()

    def finish(self):
        if self.done:
            raise RuntimeError("CellBuilder.finish called twice")
        self.done = True
        try:
            return self._finish()
        finally:
            self.close()

    def _finish(self):
        cfg, sp, D0, D1, flush, J = self.cfg, self.sp, self.D0, self.D1, self.flush, self.J
        map_stats = Counter(self.stats)
        join_stats: Counter = Counter()
        prev_join_stats: Counter = Counter()
        carry_out = {"t": {}, "b": {}, "p": {}, "sticky": sorted(self.sticky)}
        closed_here: list[int] = []
        carried_here: list[int] = []
        Bt = INF
        carried_groups = carried_items = sticky_items = mixed = 0
        max_span = 0.0
        sticky_j = budget.STICKY_J_S
        # T-JOIN (parallel.t_join_task, one group at a time)
        for s in range(cfg.join_shards):
            recs = sp.take("t", s)
            if not recs:
                continue
            recs.sort()
            for key, grp in _groups(recs):
                mx = max(x[1] for x in grp)
                mn = min(x[1] for x in grp)
                np_ = sum(1 for x in grp if x[1] < D0)
                h = h64_int(key)
                if h in self.closed:
                    raise JoinSpanError("a join reference recurs after its group was joined",
                                        hit_cell=self.cell["i"], h=h)
                sticky = h in self.sticky
                if not flush and (mx >= D1 - J or (sticky and mx >= D1 - sticky_j)):
                    carry_out["t"].setdefault(s, []).extend(grp)
                    Bt = min(Bt, mn)
                    carried_groups += 1
                    carried_items += len(grp)
                    carried_here.append(h)
                    if sticky:
                        sticky_items += len(grp)
                    continue
                if len(grp) > 1 and mx - mn > max_span:
                    max_span = mx - mn
                if np_ and np_ < len(grp):
                    mixed += 1
                stats = prev_join_stats if np_ == len(grp) else join_stats
                self.closed.add(h)
                closed_here.append(h)
                items = [unwire(rec[5]) for rec in grp]
                seqs: dict = {}
                for rec in grp:
                    seqs.setdefault(rec[2], rec[3])
                first = grp[0][3]
                rows = join_t_group(items, cfg, stats)
                fronts = {r.tracking_ref: r for r in rows if r.tracking_ref and rid2_target(r)}
                for r in rows:
                    seq = seqs.get(r.id) or first
                    vs = views(r, cfg)
                    _emit_views(sp, r, seq, cfg, vs, None, stats)
                    front = ()
                    if fronts and r.category == "apim" and r.corr == "exact":
                        fr = fronts.get(r.ref)
                        fv = _primary(fr, cfg) if fr is not None else None
                        if fv is not None:
                            front = (fv.group, fv.entity, fr.ts, fr.id)
                    _emit_fact(sp, r, cfg, seq, vs, front)
        # B-JOIN: the items before C are complete, so they are swept; rows whose horizon ended
        # before C are matched now
        nparts = cfg.partitions
        C = INF if flush else min(D1, Bt)
        min_open = INF
        min_front = INF

        def emit_b(x, seqs: dict) -> None:
            if type(x) is Patch:
                fr = x.front
                if fr:
                    x = x._replace(front=())
                sp.add("p", crc(x.group) % nparts, (x.group, x.entity, x.ts, x.id, 0, (), tuple(x)))
                if fr and x.origin_rid:
                    g, ent, fts, fid = fr
                    sp.add("p", crc(g) % nparts,
                           (g, ent, fts, fid, 0, (1, x.ts, x.id),
                            tuple(Patch(g, ent, fts, fid, 0, "", x.origin_rid, True))))
            else:
                _emit_views(sp, x, seqs.pop(x.id, ()), cfg, None, None,
                            prev_join_stats if x.ts < D0 else join_stats)

        b_in = self.b_in

        def run_sweep(key: str, grp: list) -> None:
            nonlocal min_open, min_front
            st = b_in.pop(key, None)
            sw = JoinBSweep(st)
            seqs = dict(st["seqs"]) if st is not None else {}
            unswept = []
            out: list = []
            for rec in grp:
                if rec[1] >= C:
                    unswept.append(rec)
                    continue
                if rec[4] == 1:
                    it = BFact(*rec[5])
                else:
                    seqs.setdefault(rec[2], rec[3])
                    it = unwire(rec[5])
                sw.feed(it, prev_join_stats if rec[1] < D0 else join_stats, out)
                if out:
                    for y in out:
                        emit_b(y, seqs)
                    out.clear()
            sw.drain(C, out)
            for y in out:
                emit_b(y, seqs)
            if flush:
                return
            low = min((rec[1] for rec in unswept), default=INF)
            state = sw.state(C, low)
            if state is None:
                return
            state["seqs"] = list(seqs.items())
            state["unswept"] = unswept
            carry_out["b"][key] = state
            for a in state["pending"]:
                min_open = min(min_open, a[_TS])
            for rec in unswept:
                min_open = min(min_open, rec[1])
                if rec[4] == 1:
                    f = rec[5][_FRONT] if len(rec[5]) > _FRONT else ()
                    if f and f[2] < min_front:
                        min_front = f[2]
            # review R2: a fact a later request can still match patches its Front Door row
            for f in state["facts"]:
                fr = f[_FRONT] if len(f) > _FRONT else ()
                if fr and fr[2] < min_front:
                    min_front = fr[2]

        for s in range(cfg.join_shards):
            recs = sp.take("b", s)
            if not recs:
                continue
            recs.sort()
            for key, grp in _groups(recs):
                run_sweep(key, grp)
        for key in list(b_in):
            run_sweep(key, [])
        B = INF if flush else min(Bt, min_open - B_HORIZON, min_front, D1)
        if not flush and (D1 - B > budget.PIN_MAX_S or sticky_items > budget.STICKY_MAX_ITEMS):
            # review R6: a key that keeps recurring pins B; the carry would grow to the window
            raise JoinSpanError("a join reference keeps the build's carry open",
                                code="join_pinned", hit_cell=self.cell["i"])
        # extras: kept as tuples per partition, in add order, reduced at finalize
        x = [sp.take("x", p) for p in range(nparts)]
        # REDUCE per partition, with the session carry
        parts, head_tuples = [], []
        sessions = 0
        carry_rows = carried_items
        for p in range(nparts):
            fresh = sp.take("p", p)
            cin = []
            cm = self.carry_p.get(p)
            if cm:
                for lst in cm.values():
                    cin.extend(lst)
            recs, flags = merge_p(fresh, cin)
            r = reduce_tuples(cfg, recs, flags, B, D0, flush)
            if r["carry"]:
                carry_out["p"][p] = r["carry"]
                carry_rows += sum(len(v) for v in r["carry"].values())
            sessions += len(r["normal"]["aggs"])
            for hb in r["heads"].values():
                sessions += len(hb["aggs"])
            parts.append({"normal": r["normal"], "heads": r["heads"]})
            head_tuples.append(r["head_tuples"])
        for st in carry_out["b"].values():
            carry_rows += len(st["unswept"]) + len(st["pending"])
        self.sp = None
        c = self.cell
        partial = {"cell": {"i": c["i"], "s0": c["s0"], "s1": c["s1"], "pieces": c.get("pieces")},
                   "D0": D0, "D1": D1, "B": B, "flush": flush, "records": self.records,
                   "sessions": sessions, "carryRows": carry_rows, "mapStats": map_stats,
                   "joinStats": join_stats, "prevJoinStats": prev_join_stats,
                   "mixedJoinGroups": mixed, "carriedJoinGroups": carried_groups,
                   "maxJoinSpan": max_span, "x": x, "parts": parts, "headTuples": head_tuples}
        # review R5: every t-key of the cell, joined or carried
        return partial, carry_out, closed_here, carried_here


_TS = WebRequest._fields.index("ts")     # a wire tuple's ts
_FRONT = BFact._fields.index("front")


def flush_carry(cfg: Config, carry: dict, *, end: float, i: int, J=None, sticky=None,
                closed=None, sentinels: Sequence[dict] = (), enricher=None):
    """The window end: the last carry joined and sessionized with nothing held back; the slice
    records of the whole build (cisa_slices_* counters only) are fed here, after every record,
    as the one-shot reads them after the file's rows."""
    b = CellBuilder(cfg, {"i": i, "s0": end, "s1": end, "pieces": None}, carry=carry, J=J,
                    sticky=sticky, closed=closed, flush=True, enricher=enricher)
    for rec in sentinels:
        b.add(dict(rec))
    return b.finish()


# ----------------------------------------------------------------------------- codecs

def _bucket_wire(bk: dict) -> dict:
    out = {"aggs": [(g, a.to_wire()) for g, a in bk["aggs"]], "stats": dict(bk["stats"]),
           "requests": bk["requests"], "sources": dict(bk["sources"])}
    for k in ("whole", "noRebase"):
        if k in bk:
            out[k] = bk[k]
    return out


def _bucket_of(w: dict) -> dict:
    out = {"aggs": [(g, SessionAgg.from_wire(a)) for g, a in w["aggs"]],
           "stats": Counter(w["stats"]), "requests": w["requests"], "sources": Counter(w["sources"])}
    for k in ("whole", "noRebase"):
        if k in w:
            out[k] = w[k]
    return out


def _counter_dicts(meta: dict) -> dict:
    return {k: (dict(v) if isinstance(v, Counter) else v) for k, v in meta.items()}


def cell_blocks(partial: dict, closed: list, seen: list, sentinels: list) -> list[bytes]:
    """A partial as its blocks (sliced.js cellBlocks): meta, closed, seen, sentinels, then per
    partition {normal, heads, x}, then per partition the head tuples."""
    meta = _counter_dicts({k: v for k, v in partial.items() if k not in ("x", "parts", "headTuples")})
    P = len(partial["parts"])
    blocks = [treecodec.encode(meta), treecodec.encode(list(closed)), treecodec.encode(list(seen)),
              treecodec.encode(list(sentinels))]
    for p in range(P):
        q = partial["parts"][p]
        blocks.append(treecodec.encode({"normal": _bucket_wire(q["normal"]),
                                        "heads": {k: _bucket_wire(v) for k, v in q["heads"].items()},
                                        "x": list(partial["x"][p])}))
    for p in range(P):
        blocks.append(treecodec.encode(partial["headTuples"][p]))
    return blocks


B_META, B_CLOSED, B_SEEN, B_SENT, B_PARTS = 0, 1, 2, 3, 4


def decode_part(b: bytes) -> dict:
    w = treecodec.decode(b)
    return {"normal": _bucket_of(w["normal"]), "heads": {k: _bucket_of(v) for k, v in w["heads"].items()},
            "x": w["x"]}


def decode_meta(b: bytes) -> dict:
    m = treecodec.decode(b)
    for k in ("mapStats", "joinStats", "prevJoinStats"):
        m[k] = Counter(m[k])
    return m


def _sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def encode_carry(carry: dict) -> dict:
    """A carry as bytes with its signatures (6.4): sigJ over the join part (t groups, B sweep
    states, the sticky keys: R14), sigS over the open sessions (p), sig = sha256(sigJ + sigS)."""
    bj = treecodec.encode({"t": carry["t"], "b": carry["b"], "sticky": list(carry["sticky"])})
    bs = treecodec.encode(carry["p"])
    sig_j, sig_s = _sha(bj), _sha(bs)
    return {"bytes": treecodec.encode((bj, bs)), "sig": _sha((sig_j + sig_s).encode()),
            "sigJ": sig_j, "sigS": sig_s}


def decode_carry(b: bytes) -> dict:
    bj, bs = treecodec.decode(b)
    j = treecodec.decode(bj)
    return {"t": j["t"], "b": j["b"], "p": treecodec.decode(bs), "sticky": list(j["sticky"])}


EMPTY_SIG = encode_carry(empty_carry())


# ----------------------------------------------------------------------------- keys

def partial_key_base(cfg: Config, *, J: int, pad: float = 0, cell_s: int = CELL_S,
                     src: dict | None = None) -> dict:
    """The part of a cell's partial key shared by every cell of a build (partials.js
    partialKeyBase, design 8.1, R12, R13): versions, the result settings, the layout, J, the
    grid, the pad and the source. No user, host or address."""
    from . import __version__
    from .ir import schema, canonical
    src = src or {}
    sch = schema()
    return {"v": __version__, "pf": budget.PARTIAL_FORMAT, "ev": budget.SLICED_ENGINE_V,
            "ir": sch["ir"], "schema": hashlib.sha256(canonical(sch).encode()).hexdigest()[:16],
            "cfg": cfg.to_dict(), "layout": {"P": cfg.partitions, "S": cfg.join_shards},
            "J": int(J), "grid": cell_s, "pad": int(pad or 0), "purpose": "baseline",
            "src": {"kind": src.get("kind") or "splunk", "app": src.get("app") or "webprint",
                    "extras": bool(src.get("extras")), "cisa": bool(src.get("cisa")),
                    "marks": bool(src.get("marks")),
                    "macros": src.get("macros") if isinstance(src.get("macros"), str) else None}}


def partial_key(base: dict, cell: dict) -> str:
    """"c1-" + sha256(canonical(base + the cell's own bounds and pieces))[0:40] (8.1)."""
    from .ir import canonical
    pieces = [[int(a), int(b)] for a, b in (cell.get("pieces") or [[cell["s0"], cell["s1"]]])]
    d = dict(base, cell=[int(cell["s0"]), int(cell["s1"])], pieces=pieces)
    return "c1-" + hashlib.sha256(canonical(d).encode()).hexdigest()[:40]


# ----------------------------------------------------------------------------- the store

class CorruptError(RuntimeError):
    def __init__(self, text: str, cell: int | None = None) -> None:
        super().__init__(text)
        self.cell = cell


def _pack(blocks: Sequence[bytes], header: dict) -> bytes:
    """A file: magic, u32 header length, the JSON header {..., blocks: [[off, len, sha]]}, then
    each block zlib level 1 (this engine's own format, D9)."""
    zs = [zlib.compress(b, 1) for b in blocks]
    idx, off = [], 0
    for z in zs:
        idx.append([off, len(z), _sha(z)])
        off += len(z)
    h = json.dumps(dict(header, blocks=idx), sort_keys=True, separators=(",", ":")).encode()
    return _MAGIC + len(h).to_bytes(4, "little") + h + b"".join(zs)


class _File:
    """One stored file, opened and verified against its manifest entry; blocks read alone."""

    def __init__(self, data: bytes, sha: str | None) -> None:
        if len(data) < 8 or data[:4] != _MAGIC:
            raise CorruptError("bad magic")
        n = int.from_bytes(data[4:8], "little")
        h = data[8:8 + n]
        if sha is not None and _sha(h) != sha:
            raise CorruptError("header checksum")
        try:
            self.header = json.loads(h)
        except ValueError:
            raise CorruptError("header") from None
        self.data = data
        self.body = 8 + n

    def block(self, i: int) -> bytes:
        try:
            off, ln, sha = self.header["blocks"][i]
        except (IndexError, KeyError, ValueError):
            raise CorruptError("no block") from None
        z = self.data[self.body + off:self.body + off + ln]
        if len(z) != ln or _sha(z) != sha:
            raise CorruptError("block checksum")
        try:
            return zlib.decompress(z)
        except zlib.error:
            raise CorruptError("block zlib") from None


class PartialStore:
    """The stored cells of sliced builds: in memory (`root` None: this build only) or in a
    directory (`--partials DIR`) another run reuses. Layout: manifest.json (names, signatures
    and numbers only, never an address), c/<name>.wpy (a cell's blocks), k/<name>.wpc (its
    carry out); <name> = <partialKey>.<carry-in sig[0:16]>. A write is <file>.tmp then a rename,
    then the manifest (manifest.json.tmp renamed onto it). An entry no run used for ttl_s, or
    older than its maxAgeS, is deleted when the store opens (R16)."""

    def __init__(self, root: str | Path | None = None, *, ttl_s: float | None = None,
                 now=time.time) -> None:
        self.root = Path(root) if root is not None else None
        self.persistent = self.root is not None
        self.ttl_s = budget.CACHE_IDLE_TTL_H * 3600 if ttl_s is None else ttl_s
        self.now = now
        self.mem: dict[str, bytes] = {}
        self.entries: dict[str, dict] = {}
        self.corrupt = 0
        self.bytes_written = 0
        if self.persistent:
            self.root.mkdir(parents=True, exist_ok=True)
            (self.root / "c").mkdir(exist_ok=True)
            (self.root / "k").mkdir(exist_ok=True)
            self._load()
            self.sweep()

    @property
    def kind(self) -> str:
        return "dir" if self.persistent else "memory"

    def _load(self) -> None:
        try:
            m = json.loads((self.root / "manifest.json").read_text(encoding="utf-8"))
        except (OSError, ValueError):
            m = {}
        if m.get("v") == MANIFEST_V and isinstance(m.get("entries"), dict):
            self.entries = m["entries"]

    def save(self) -> None:
        if not self.persistent:
            return
        tmp = self.root / "manifest.json.tmp"
        tmp.write_text(json.dumps({"v": MANIFEST_V, "updated": self.now(), "entries": self.entries},
                                  sort_keys=True, separators=(",", ":")), encoding="utf-8")
        os.replace(tmp, self.root / "manifest.json")

    def _expired(self, e: dict, now: float) -> bool:
        from . import __version__
        if e.get("ev") != budget.SLICED_ENGINE_V or e.get("wv") != __version__ \
                or e.get("pf") != PARTIAL_FORMAT:
            return True
        ttl = self.ttl_s if self.ttl_s > 0 else budget.RESUME_MAX_S
        if now - float(e.get("used", 0)) > ttl:
            return True
        if float(e.get("maxAgeS", 0)) > 0 and now - float(e.get("built", 0)) > float(e["maxAgeS"]):
            return True
        return False

    def sweep(self) -> int:
        """Delete the expired entries and the files no entry names."""
        now = self.now()
        gone = [n for n, e in self.entries.items() if self._expired(e, now)]
        for n in gone:
            self._drop(n)
        if self.persistent:
            names = set(self.entries)
            for d, ext in (("c", ".wpy"), ("k", ".wpc")):
                for f in (self.root / d).iterdir():
                    if f.name.endswith(".tmp") or f.name[:-len(ext)] not in names:
                        f.unlink(missing_ok=True)
            self.save()
        return len(gone)

    def _drop(self, name: str) -> None:
        self.entries.pop(name, None)
        self.mem.pop("c/" + name, None)
        self.mem.pop("k/" + name, None)
        if self.persistent:
            (self.root / "c" / f"{name}.wpy").unlink(missing_ok=True)
            (self.root / "k" / f"{name}.wpc").unlink(missing_ok=True)

    def delete_all(self) -> None:
        """Remove every entry and file (the baseline is deleted)."""
        for n in list(self.entries):
            self._drop(n)
        self.save()

    def _write(self, rel: str, data: bytes) -> None:
        self.bytes_written += len(data)
        if not self.persistent:
            self.mem[rel] = data
            return
        p = self.root / rel
        tmp = p.with_name(p.name + ".tmp")
        with open(tmp, "wb") as fp:
            fp.write(data)
        os.replace(tmp, p)

    def _read(self, rel: str) -> bytes | None:
        if not self.persistent:
            return self.mem.get(rel)
        try:
            return (self.root / rel).read_bytes()
        except OSError:
            return None

    def put_cell(self, e: dict, blocks: Sequence[bytes], carry_bytes: bytes) -> str:
        from . import __version__
        name = f"{e['key']}.{e['sigIn'][:16]}"
        hdr = {"key": e["key"], "sig": e["sigIn"], "cell": [e["cell"]["s0"], e["cell"]["s1"]],
               "variant": e["variant"], "pf": PARTIAL_FORMAT}
        wpy = _pack(blocks, hdr)
        wpc = _pack([carry_bytes], dict(hdr, out=e["sigOut"]))
        self._write(f"c/{name}.wpy", wpy)
        self._write(f"k/{name}.wpc", wpc)
        now = self.now()
        h = lambda b: _sha(b[8:8 + int.from_bytes(b[4:8], "little")])  # noqa: E731
        self.entries[name] = {
            "key": e["key"], "i": e["cell"]["i"], "s0": e["cell"]["s0"], "s1": e["cell"]["s1"],
            "pieces": e["cell"].get("pieces"), "variant": e["variant"], "carryIn": e["sigIn"],
            "carryInJ": e["sigInJ"], "carryOut": e["sigOut"], "carryOutJ": e["sigOutJ"],
            "census": e["census"], "built": now, "used": now, "maxAgeS": int(e.get("maxAgeS") or 0),
            "bytes": len(wpy), "sha": h(wpy), "kbytes": len(wpc), "ksha": h(wpc),
            "records": e["records"], "sessions": e["sessions"], "heads": e["heads"],
            "ev": budget.SLICED_ENGINE_V, "wv": __version__, "pf": PARTIAL_FORMAT}
        self.save()             # the commit point: a run stopped after this cell resumes here
        return name

    def candidates(self, key: str, csig: str) -> list[dict]:
        """The live variants of a cell: chain variants first, then by name (deterministic)."""
        now = self.now()
        out = [dict(e, name=n) for n, e in self.entries.items()
               if e.get("key") == key and e.get("census") == csig and not self._expired(e, now)]
        out.sort(key=lambda e: (e["variant"] != "chain", e["name"]))
        return out

    def touch(self, names: Iterable[str]) -> None:
        now = self.now()
        for n in names:
            if n in self.entries:
                self.entries[n]["used"] = now

    def _open(self, name: str, kind: str) -> _File:
        e = self.entries.get(name)
        if e is None:
            raise CorruptError("no entry")
        rel = f"c/{name}.wpy" if kind == "c" else f"k/{name}.wpc"
        data = self._read(rel)
        if data is None or len(data) != e["bytes" if kind == "c" else "kbytes"]:
            raise CorruptError("missing or short file")
        f = _File(data, e["sha" if kind == "c" else "ksha"])
        if f.header.get("key") != e["key"] or f.header.get("sig") != e["carryIn"]:
            raise CorruptError("header does not match")
        return f

    def mark_corrupt(self, name: str) -> None:
        self.corrupt += 1
        self._drop(name)

    def read_blocks(self, name: str, which: Sequence[int]) -> list | None:
        try:
            f = self._open(name, "c")
            return [f.block(i) for i in which]
        except CorruptError:
            self.mark_corrupt(name)
            return None

    def read_carry(self, name: str) -> bytes | None:
        try:
            return self._open(name, "k").block(0)
        except CorruptError:
            self.mark_corrupt(name)
            return None

    def view(self, names: Sequence[str]) -> "_View":
        files = []
        for k, n in enumerate(names):
            try:
                files.append(self._open(n, "c"))
            except CorruptError as e:
                e.cell = k
                raise
        return _View(files)


class _View:
    """The chosen cells for finalize: meta(k), part(k, p); a failed block names its cell."""

    def __init__(self, files: list) -> None:
        self.files = files
        self.n = len(files)

    def _at(self, k: int, i: int) -> bytes:
        try:
            return self.files[k].block(i)
        except CorruptError as e:
            e.cell = k
            raise

    def meta(self, k: int) -> dict:
        return decode_meta(self._at(k, B_META))

    def part(self, k: int, p: int) -> dict:
        return decode_part(self._at(k, B_PARTS + p))


# ----------------------------------------------------------------------------- finalize

def merged_partition(cfg: Config, dps: Sequence[dict]) -> list:
    """The merged, filtered, (start, entity)-sorted aggregates of one partition over the cells
    (review R10): groups in sorted order, within a group by (entity, start), the one-shot's
    emission order, NetGroupFilter's kept nets after the group's other aggregates."""
    by_group: dict[str, list] = {}
    for dp in dps:
        for bk in [dp["normal"], *dp["heads"].values()]:
            for g, a in bk["aggs"]:
                lst = by_group.get(g)
                if lst is None:
                    lst = by_group[g] = []
                lst.append(a)
    aggs: list = []
    flt = NetGroupFilter(cfg)
    for g in sorted(by_group):
        for a in sorted(by_group[g], key=lambda a: (a.entity, a.start)):
            kept = flt.feed(a)
            if kept is not None:
                aggs.append(kept)
        aggs.extend(flt.end_group())
    aggs.sort(key=lambda a: (a.start, a.entity))
    return aggs


def part_output(cfg: Config, part: int, aggs: list, dps: Sequence[dict], root: Path,
                purpose: str = "baseline") -> parallel.ReduceOut:
    """parallel.reduce_task's tail over merged aggregates: the partition's ReduceOut (its
    aggregate spill written)."""
    out = parallel.ReduceOut(part, str(root / "aggs" / f"p{part:05d}.run"))
    stats: Counter = Counter()
    sources: Counter = Counter()
    requests = 0
    for dp in dps:
        for bk in [dp["normal"], *dp["heads"].values()]:
            stats.update(bk["stats"])
            requests += bk["requests"]
            sources.update(bk["sources"])
    batch = _BatchAcc(cfg.popularity_cap)
    fu = FirstUse(cfg.popularity_cap, cfg.popularity_keys) if purpose == "baseline" else None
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
    aggs = [a for a in aggs if a.requests]
    out.sessions = parallel.write_aggs_spill(Path(out.path), aggs, cfg.spill_compress)
    out.requests = requests
    out.stats = stats
    out.batch = batch.stats()
    out.first_use = fu
    out.site_via = site_via
    out.sources = sources
    return out


def finalize_days(cfg: Config, view, flush: dict | None, *, purpose: str = "baseline"):
    """The AggRun of the merged cells (design 6.8; sliced.js finalizeCells): `view` gives each
    chosen cell's meta and partitions, `flush` is the flush partial (in memory). One partition's
    aggregates are live at a time: each is written to its spill as the one-shot writes it."""
    from .artex import XMarks
    from .engine import _run_from
    P = cfg.partitions
    K = view.n if view is not None else 0
    root, owned = parallel.fresh_spill_dir(cfg)
    try:
        (root / "aggs").mkdir(parents=True, exist_ok=True)
        metas = [view.meta(k) for k in range(K)]
        if flush is not None:
            metas.append(flush)
        outs = []
        any_x = False
        for p in range(P):
            dps = [view.part(k, p) for k in range(K)]
            if flush is not None:
                dps.append({"normal": flush["parts"][p]["normal"], "heads": flush["parts"][p]["heads"],
                            "x": flush["x"][p]})
            x = [t for dp in dps for t in dp["x"]]
            if x:
                any_x = True
                x.sort()
                parallel.write_run(root / "x" / f"{p:05d}" / "cells.run", x, cfg.spill_compress)
            aggs = merged_partition(cfg, dps)
            outs.append(part_output(cfg, p, aggs, dps, root, purpose))
            del dps, aggs, x
        # the one-shot's order of counters is irrelevant (Counter sums): MAP, JOIN, extras
        stats: Counter = Counter()
        for m in metas:
            stats.update(m["mapStats"])
            stats.update(m["joinStats"])
            stats.update(m["prevJoinStats"])
        episodes: list = []
        signins: dict = {}
        artex_x = None
        if any_x:
            xm = XMarks(cfg.marks_extra_max)
            episodes, xst = parallel.reduce_extras(root, cfg, 1, signins, xm)
            stats.update(xst)
            artex_x = xm.to_tuple()
        res = parallel.merge_outputs(outs, cfg, purpose)
        res.parse_stats.update(stats)
        res.episodes = episodes
        res.signins = signins
        res.artex_x = artex_x
        return _run_from(cfg, res, root, owned)
    except BaseException:
        shutil.rmtree(root, ignore_errors=True)
        raise


# ----------------------------------------------------------------------------- the build

def cache_inputs(cfg: Config, part: Partitioned, *, J: int | None = None, pad: float = 0,
                 src: dict | None = None, ttl_s: float | None = None,
                 fresh: bool = budget.FRESH_VARIANTS, reuse: bool = True) -> dict:
    """The reuse inputs of a build over partitioned files (design 8.1, 10): the key base, each
    cell's key, and its content signature (the sha256 of its records file), which plays the
    census signature's part: a changed cell misses. The files' slice records belong to no cell
    (they are fed at the flush), so the last cell of one window is reused in a longer one."""
    J = join_carry_s(cfg) if J is None else J
    base = partial_key_base(cfg, J=J, pad=pad, src=dict({"kind": "files"}, **(src or {})))
    keys = [partial_key(base, c) for c in part.cells]
    csigs = []
    for f in part.files:
        h = hashlib.sha256()
        with open(f, "rb") as fp:
            for b in iter(lambda: fp.read(1 << 20), b""):
                h.update(b)
        csigs.append(h.hexdigest()[:32])
    win = part.cells[-1]["s1"] - part.cells[0]["s0"] if part.cells else 0
    ttl = budget.CACHE_IDLE_TTL_H * 3600 if ttl_s is None else ttl_s
    return {"base": base, "keys": keys, "csigs": csigs, "maxAgeS": win + ttl, "fresh": bool(fresh),
            "reuse": bool(reuse)}


class SlicedBuild:
    """A sliced build over its cells (sliced.js SlicedBuild, design 6.5, 9, 10): for each cell in
    order, either
      build:  builder(k) gives its CellBuilder(s) with the carry in; end(k, bb) finishes it and
              stores the partial and the carry out (the chain variant; on a cell that starts a UTC
              day also the fresh one, D8); None, or {"restartFrom": a} after a join-span trip;
      decide: decide(k) reuses a stored variant whose carry in is this build's (10.2, R5), or
              rebases one whose join part matches (10.3); None when the cell must be built.
    finalize() runs the flush and finalize_days over the chosen variants. Raises JoinSpanError
    with fallback = True beyond the sticky bounds (D5, R6)."""

    def __init__(self, cfg: Config, cells: list, *, store: PartialStore | None = None,
                 J: int | None = None, cache: dict | None = None, enricher=None) -> None:
        if not cells:
            raise ValueError("a sliced build needs at least one cell")
        self.cfg, self.cells = cfg, cells
        self.J = join_carry_s(cfg) if J is None else J
        self.store = store if store is not None else PartialStore()
        self.cache = cache
        self.enricher = enricher
        self.carries: list[dict] = [dict(EMPTY_SIG, src=None)]
        self.chain: list[dict] = []
        self.closed: set = set()
        self.sticky: set = set()
        self.restarts = 0
        self.tail_sentinels: list = []      # slice records of no cell (files), fed at the flush
        self.stats = {"cells": len(cells), "built": 0, "reused": 0, "rebased": 0, "fresh": 0,
                      "restarts": 0, "corrupt": 0, "carriedJoinGroups": 0, "maxJoinSpan": 0,
                      "maxCarryRows": 0, "carryBytes": 0, "records": 0}

    def _key(self, k: int) -> str:
        return self.cache["keys"][k] if self.cache else f"c1-nocache-{k}"

    def _csig(self, k: int) -> str:
        return self.cache["csigs"][k] if self.cache else "none"

    def carry_bytes(self, k: int) -> bytes:
        c = self.carries[k]
        if c.get("bytes") is not None:
            return c["bytes"]
        b = self.store.read_carry(c["src"]) if c.get("src") else None
        if b is None:
            raise CorruptError("a stored carry is missing", cell=k - 1)
        bj, bs = treecodec.decode(b)
        if _sha((_sha(bj) + _sha(bs)).encode()) != c["sig"]:
            raise CorruptError("a stored carry does not match its signature", cell=k - 1)
        return b

    def builder(self, k: int):
        carry = decode_carry(self.carry_bytes(k))
        c = self.cells[k]
        b = CellBuilder(self.cfg, c, carry=carry, J=self.J, sticky=self.sticky, closed=self.closed,
                        enricher=self.enricher)
        fb = None
        if (self.cache and self.cache.get("fresh") and self.store.persistent and k > 0
                and c["s0"] % 86400 == 0 and self.carries[k]["sig"] != EMPTY_SIG["sig"]
                and not self.sticky):
            fb = CellBuilder(self.cfg, c, carry=empty_carry(), J=self.J, enricher=self.enricher)
        return b, fb

    def end(self, k: int, bb, sentinels: Sequence[dict] = ()):
        b, fb = bb
        try:
            r = b.finish()
        except JoinSpanError as e:
            if fb is not None:
                fb.close()
            return self._trip(e, k)
        self._keep(k, r, sentinels)
        if fb is not None:
            try:
                rf = fb.finish()
                self._put(k, rf, sentinels, EMPTY_SIG, "fresh")
                self.stats["fresh"] += 1
            except JoinSpanError:
                pass
        return None

    def _put(self, k: int, r, sentinels, cin: dict, variant: str):
        partial, carry_out, closed, seen = r
        c = encode_carry(carry_out)
        heads = sum(len(q["heads"]) for q in partial["parts"])
        name = self.store.put_cell(
            {"key": self._key(k), "sigIn": cin["sig"], "sigInJ": cin["sigJ"], "sigOut": c["sig"],
             "sigOutJ": c["sigJ"], "variant": variant, "cell": self.cells[k],
             "census": self._csig(k), "maxAgeS": self.cache["maxAgeS"] if self.cache else 0,
             "records": partial["records"], "sessions": partial["sessions"], "heads": heads},
            cell_blocks(partial, closed, seen, list(sentinels)), c["bytes"])
        return name, c, closed

    def _keep(self, k: int, r, sentinels) -> None:
        name, c, closed = self._put(k, r, sentinels, self.carries[k], "chain")
        partial = r[0]
        self._set(k, {"name": name, "how": "built", "closed": set(closed),
                      "sentinels": list(sentinels), "records": partial["records"],
                      "sessions": partial["sessions"]}, dict(c, src=name))
        s = self.stats
        s["built"] += 1
        s["carriedJoinGroups"] += partial["carriedJoinGroups"]
        s["maxJoinSpan"] = max(s["maxJoinSpan"], partial["maxJoinSpan"])
        s["maxCarryRows"] = max(s["maxCarryRows"], partial["carryRows"])
        s["carryBytes"] = max(s["carryBytes"], len(c["bytes"]))

    def _set(self, k: int, entry: dict, carry_out: dict) -> None:
        del self.chain[k:]
        self.chain.append(entry)
        del self.carries[k + 1:]
        self.carries.append(carry_out)
        self.stats["records"] += entry.get("records") or 0
        if self.store.persistent and k >= 1 and self.carries[k].get("src"):
            self.carries[k]["bytes"] = None         # read back from the store on a restart

    def decide(self, k: int) -> str | None:
        """A cell that need not be built (10.2): reuse a stored variant whose carry in is this
        build's and that holds no key this build closed earlier (R5), else rebase one whose join
        part is equal (10.3). → "reuse" | "rebase" | None"""
        if not self.cache or not self.cache.get("reuse"):
            return None
        cin = self.carries[k]
        cands = self.store.candidates(self._key(k), self._csig(k))
        for e in cands:
            if e["carryIn"] != cin["sig"]:
                continue
            bl = self.store.read_blocks(e["name"], [B_META, B_CLOSED, B_SEEN, B_SENT])
            if bl is None:
                continue
            meta = decode_meta(bl[0])
            closed_w, seen_w, sentinels = (treecodec.decode(x) for x in bl[1:])
            if self.closed.intersection(closed_w) or self.closed.intersection(seen_w):
                continue
            self.closed.update(closed_w)
            self.store.touch([e["name"]])
            self._set(k, {"name": e["name"], "how": "reused", "closed": set(closed_w),
                          "sentinels": list(sentinels), "records": meta["records"],
                          "sessions": meta["sessions"]},
                      {"sig": e["carryOut"], "sigJ": e["carryOutJ"], "bytes": None, "src": e["name"]})
            self.stats["reused"] += 1
            return "reuse"
        for e in cands:
            if e["carryInJ"] != cin["sigJ"] or not e.get("heads", -1) >= 0:
                continue
            if self._rebase(k, e):
                self.stats["rebased"] += 1
                return "rebase"
        return None

    def _rebase(self, k: int, e: dict) -> bool:
        """The heads rebase of a stored variant with this build's carry in (design 10.3): the
        sessions of the entities carried in are made again from the new carried tuples and the
        stored head tuples; the rest of the cell is the stored one. False when it cannot be
        done (a new carried entity, or a head whose carried tail depends on the carry in)."""
        cfg = self.cfg
        P = cfg.partitions
        idx = [B_META, B_CLOSED, B_SEEN, B_SENT] + [B_PARTS + p for p in range(2 * P)]
        bl = self.store.read_blocks(e["name"], idx)
        if bl is None:
            return False
        meta = decode_meta(bl[0])
        closed_w, seen_w, sentinels = (treecodec.decode(x) for x in bl[1:4])
        if self.closed.intersection(closed_w) or self.closed.intersection(seen_w):
            return False
        kb = self.store.read_carry(e["name"])
        if kb is None:
            return False
        out = decode_carry(kb)
        cin = decode_carry(self.carry_bytes(k))
        parts, head_tuples, xs = [], [], []
        sessions = 0
        B, D0 = meta["B"], meta["D0"]
        for p in range(P):
            dp = decode_part(bl[4 + p])
            ht = treecodec.decode(bl[4 + P + p])
            U = cin["p"].get(p) or {}
            for key in U:
                if key not in dp["heads"]:
                    return False
            heads = {}
            carry_p = dict(out["p"].get(p) or {})
            for key, head in dp["heads"].items():
                if head.get("noRebase"):
                    return False
                own = list(ht.get(key) or [])
                recs, _ = merge_p(own, list(U.get(key) or []))
                nh = new_bucket()
                if head.get("whole"):
                    carry_from, head_end = scan_run(cfg, recs, 0, len(recs), B, D0, False)
                    h_end = min(head_end, carry_from)
                    feed_range(cfg, recs, 0, h_end, nh)
                    feed_range(cfg, recs, h_end, carry_from, nh)
                    nh["whole"] = head_end == len(recs)
                    if carry_from < len(recs):
                        carry_p[key] = recs[carry_from:]
                    else:
                        carry_p.pop(key, None)
                else:
                    feed_range(cfg, recs, 0, len(recs), nh)
                    nh["whole"] = False
                heads[key] = nh
                sessions += len(nh["aggs"])
            sessions += len(dp["normal"]["aggs"])
            parts.append({"normal": dp["normal"], "heads": heads})
            head_tuples.append(ht)
            xs.append(dp["x"])
            if carry_p:
                # a fresh build's order: the runs in tuple order
                out["p"][p] = dict(sorted(carry_p.items(), key=lambda kv: kv[1][0]))
            else:
                out["p"].pop(p, None)
        partial = dict(meta, sessions=sessions, x=xs, parts=parts, headTuples=head_tuples)
        carry_out = {"t": out["t"], "b": out["b"], "p": dict(sorted(out["p"].items())),
                     "sticky": out["sticky"]}
        c = encode_carry(carry_out)
        if c["sigJ"] != e["carryOutJ"]:
            return False                # the join part is the stored one by construction
        cur = self.carries[k]
        name = self.store.put_cell(
            {"key": self._key(k), "sigIn": cur["sig"], "sigInJ": cur["sigJ"], "sigOut": c["sig"],
             "sigOutJ": c["sigJ"], "variant": "chain", "cell": self.cells[k],
             "census": self._csig(k), "maxAgeS": self.cache["maxAgeS"] if self.cache else 0,
             "records": meta["records"], "sessions": sessions,
             "heads": sum(len(q["heads"]) for q in parts)},
            cell_blocks(partial, closed_w, seen_w, sentinels), c["bytes"])
        self.closed.update(closed_w)
        self.store.touch([e["name"]])
        self._set(k, {"name": name, "how": "rebased", "closed": set(closed_w),
                      "sentinels": list(sentinels), "records": meta["records"],
                      "sessions": sessions}, dict(c, src=name))
        return True

    def _trip(self, e: JoinSpanError, k: int):
        if e.code != "join_span" or e.h is None:
            raise self._fallback(e, k)
        a = -1
        for j in range(min(k, len(self.chain)) - 1, -1, -1):
            if e.h in self.chain[j]["closed"]:
                a = j
                break
        if a < 0 or self.restarts >= budget.STICKY_MAX_RESTARTS \
                or len(self.sticky) >= budget.STICKY_MAX_KEYS:
            raise self._fallback(e, k, a if a >= 0 else None)
        # D5: the key becomes sticky and the build goes back to the cell that closed it
        self.sticky.add(e.h)
        self.restarts += 1
        self.stats["restarts"] = self.restarts
        self.rewind(a)
        self.restick(a)
        return {"restartFrom": a, "hitCell": k}

    def rewind(self, a: int) -> None:
        del self.chain[a:]
        del self.carries[a + 1:]
        self.closed = set()
        for j in range(a):
            self.closed.update(self.chain[j]["closed"])

    def restick(self, a: int) -> None:
        carry = decode_carry(self.carry_bytes(a))
        carry["sticky"] = sorted(self.sticky)
        self.carries[a] = dict(encode_carry(carry), src=None)

    def _fallback(self, e: JoinSpanError, k: int, closed_cell=None) -> JoinSpanError:
        text = ("A join reference keeps recurring across the build's 6-hour slices, so they "
                "cannot be merged" if e.code == "join_pinned" else
                "A join reference recurs more than 10 minutes apart across the build's 6-hour slices")
        return JoinSpanError(text, code=e.code, hit_cell=k, closed_cell=closed_cell, fallback=True)

    def sentinels(self) -> list:
        return [s for c in self.chain for s in c.get("sentinels") or ()] + list(self.tail_sentinels)

    def finalize(self):
        """The flush and the merge: the AggRun, or {"restartFrom"} (a trip at the flush, or a
        stored cell that failed its check: that cell is built again)."""
        n = len(self.cells)
        try:
            partial, _c, _cl, _se = flush_carry(
                self.cfg, decode_carry(self.carry_bytes(n)), end=self.cells[-1]["s1"], i=n,
                J=self.J, sticky=self.sticky, closed=self.closed, sentinels=self.sentinels(),
                enricher=self.enricher)
        except JoinSpanError as e:
            return self._trip(e, n)
        except CorruptError as e:
            return self._corrupt(e)
        try:
            view = self.store.view([c["name"] for c in self.chain])
            run = finalize_days(self.cfg, view, partial)
        except CorruptError as e:
            return self._corrupt(e)
        self.stats["corrupt"] += self.store.corrupt
        self.store.corrupt = 0
        self.store.save()
        return run

    def _corrupt(self, e: CorruptError):
        if e.cell is None or not 0 <= e.cell < len(self.chain):
            raise e
        self.store.mark_corrupt(self.chain[e.cell]["name"])
        self.rewind(e.cell)
        self.stats["corrupt"] += self.store.corrupt
        self.store.corrupt = 0
        return {"restartFrom": e.cell, "need": True}


def build_sliced(cfg: Config, part: Partitioned, *, store: PartialStore | None = None,
                 cache: dict | None = None, J: int | None = None, oneshot: bool = True,
                 progress=None):
    """A sliced baseline build of partitioned records (partition_ir): the restarts handled, the
    one-shot over the same records in cell order when the guard falls back (unless oneshot is
    False). With a store and cache inputs, cells are reused or rebased where the store allows.
    → (run: AggRun, build: SlicedBuild, fallback: None | code, built: [cell indices])"""
    from .engine import AggRun, aggs_from_paths
    enr = Enricher(cfg)
    build = SlicedBuild(cfg, part.cells, store=store, J=J, cache=cache, enricher=enr)
    sent = [[] for _ in part.cells]
    build.tail_sentinels = list(part.sentinels)
    built: list[int] = []
    try:
        k = 0
        while True:
            while k < len(part.cells):
                if cache is not None and build.decide(k):
                    if progress is not None:
                        progress({"cell": k, "how": build.chain[k]["how"]})
                    k += 1
                    continue
                b, fb = build.builder(k)
                b.add_file(part.files[k])
                if fb is not None:
                    fb.add_file(part.files[k])
                built.append(k)
                r = build.end(k, (b, fb), sent[k])
                if progress is not None:
                    progress({"cell": k, "how": "built", "restart": r["restartFrom"] if r else None})
                k = r["restartFrom"] if r else k + 1
            fin = build.finalize()
            if isinstance(fin, AggRun):
                return fin, build, None, built
            k = fin["restartFrom"]
    except JoinSpanError as e:
        if not e.fallback or not oneshot:
            raise
        # the one-shot over the same records in cell order (the slice records last)
        tmp = Path(tempfile.mkdtemp(prefix="webprint-sl-"))
        try:
            sf = tmp / "slices.jsonl"
            with open(sf, "w", encoding="ascii") as fp:
                for rec in part.sentinels:
                    fp.write(json.dumps(rec, ensure_ascii=True) + "\n")
            run = aggs_from_paths([*part.files, sf], cfg, purpose="baseline")
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
        return run, build, e.code, built
    finally:
        enr.close()


__all__ = ["CELL_S", "JoinSpanError", "SlicedError", "CellBuilder", "SlicedBuild", "PartialStore",
           "Partitioned", "partition_ir", "partition_records", "cells_of", "grid_cells", "h64", "seq0_of",
           "partial_key_base", "partial_key", "cache_inputs", "build_sliced", "finalize_days",
           "flush_carry", "encode_carry", "decode_carry", "scan_run", "feed_range",
           "join_carry_s", "merged_partition"]


# ----------------------------------------------------------------------------- vectors

def _hour_model(hours: Sequence[Sequence[float]]):
    """rows(a, b) of a test census: each [hour, n] spread evenly over its hour."""
    def rows(a, b):
        n = 0.0
        for h, c in hours:
            lo, hi = max(a, h), min(b, h + 3600)
            if hi > lo:
                n += c * (hi - lo) / 3600
        return n
    return rows


def vectors() -> dict:
    """vectors.json "sliced" (checked by splunk/ui/test/sliced_vectors.test.mjs): h64, seq0, the
    cells of blocks with a test census (cellPlan), and partial keys (partials.js partialKey)."""
    day = 1796428800                                   # 2026-12-06T00:00:00Z
    keys = ["", "a", "foobar", "t:afd|0AbCdEf", "b:api.example.com|/v1/orders",
            "w:\u00e9\U0001F600", "k" * 300]
    seq = [budget.SEQ_EPOCH, budget.SEQ_EPOCH + 899, budget.SEQ_EPOCH + 900, day, day + 5400,
           day + 86400 * 365]
    hot = [[day + 21600 + h * 3600, 900_000 if h in (1, 2) else 10_000] for h in range(6)]
    cases = [
        {"blocks": [[day + 3600, day + 3 * 86400 - 1800]], "hours": [], "ref": None, "fine": False},
        {"blocks": [[day, day + 7200], [day + 43200, day + 50400], [day + 64800, day + 72000]],
         "hours": [], "ref": None, "fine": False},
        {"blocks": [[day, day + 86400]], "hours": hot, "ref": 1_500_000, "fine": False},
        {"blocks": [[day, day + 86400]], "hours": hot, "ref": 400_000, "fine": False},
        {"blocks": [[day, day + 86400]], "hours": hot, "ref": 400_000, "fine": True},
        {"blocks": [[day + 22000, day + 40000]], "hours": hot, "ref": 100_000, "fine": True},
    ]
    for c in cases:
        c["cells"] = cells_of(c["blocks"], _hour_model(c["hours"]), ref=c["ref"], fine_ok=c["fine"])
    cfg0 = Config()
    cfg1 = Config(idle_gap=900.0, join_ttl=1200.0, partitions=16, join_shards=8)
    pk = []
    for cfg, J, pad, src in ((cfg0, 900, 0, {}), (cfg0, 900, 300, {"kind": "splunk", "extras": True,
                                                                   "cisa": True, "macros": "ab12"}),
                             (cfg1, join_carry_s(cfg1), 120, {"kind": "files", "marks": True})):
        base = partial_key_base(cfg, J=J, pad=pad, src=src)
        for cell in ({"s0": day, "s1": day + 21600}, {"s0": day + 3600, "s1": day + 21600},
                     {"s0": day, "s1": day + 21600, "pieces": [[day, day + 7200], [day + 14400, day + 21600]]}):
            pk.append({"cfg": cfg.to_dict(), "partitions": cfg.partitions, "join_shards": cfg.join_shards,
                       "J": J, "pad": pad, "src": src, "cell": cell, "key": partial_key(base, cell)})
    return {"h64": [[k, h64(k)] for k in keys], "seq0": [[s, seq0_of(s)] for s in seq],
            "join_carry_s": [[t, budget.join_carry_s(t)] for t in (0, 300, 540, 900, 1200.5)],
            "cells": cases, "partial_key": pk}
