"""Exact sparse cosine search over session vectors (DESIGN.md sections 2.5 and 11.4).

A web session has 40-80 non-zeros out of 2048 columns, so a dense matrix wastes 8 KB a session and
a dense V @ V.T is not viable (40 GB at 100k sessions). The store keeps rows sparse and search
**exact**: every speed-up below returns the scores a brute-force loop over `vectors.dot` would.

* Rows live in immutable **segments** of up to `segment_rows`. A segment stores each distinct
  vector once (sessions that differ only by a few requests quantise to identical vectors, section
  11.1) as CSR plus an inverted index (CSC). New rows go to an open tail that is sealed when full
  or at save.
* Scoring a block of B queries against a segment gathers the postings of the queries' columns in
  ascending column order and sums them with one `numpy.bincount` (one C loop, no BLAS, no dense
  matrix). Products are float64 of the float32 values and summed per row in ascending column
  order, exactly as `vectors.dot` does, so the pure-Python path agrees bit for bit.
* Top-k uses `argpartition` to find the k-th score, then takes every row above it and the
  *oldest* rows equal to it, so argpartition's arbitrary tie order never reaches the output.
  Ties go to the older (lower) row; rows sharing no column with the query score 0.0 and fill k.
* `search_many` is the bulk form used by detect and tune; with a pool and a store saved on disk,
  query blocks are scored in worker processes over memory-mapped segment files and placed by
  query index, so completion order never matters.
"""
from __future__ import annotations

import gzip
import json
import math
import os
import shutil
from array import array
from dataclasses import dataclass
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path
from typing import Iterable, Sequence

from . import vectors
from .vectors import GZ_LEVEL, SparseRow, dot

np = vectors.np if vectors.NUMPY else None

Hit = tuple  # (score, meta dict)
KINDS = ("ip", "key", "user", "net", "origin")
MEMBERS = 8                     # rows remembered per unique vector, oldest first
DEFAULT_SEGMENT_ROWS = 262_144
DEFAULT_BLOCK_CELLS = 1 << 23
MAX_SEGMENTS = 16
NEG = float("-inf")
_TOPK_CAND_MAX = 4096          # candidate uniques per query before the full-row path
_SEG_FILES = ("indptr", "indices", "data", "col_ptr", "col_rows", "col_data", "row_uniq",
              "members", "mult")
_ROW_COLS = (("start", "<f8", "d"), ("entity", "<i4", "i"), ("kind", "|u1", "B"),
             ("signals", "<u8", "Q"), ("maxsev", "|u1", "B"), ("alive", "|u1", "B"))


@lru_cache(maxsize=65_536)
def derived_sid(entity: str, start: float) -> str:
    """sessionize.session_id's format, so a stored row needs no session_id string."""
    return f"{entity}@{datetime.fromtimestamp(start, tz=timezone.utc).strftime('%Y%m%dT%H%M%SZ')}"


# ----------------------------------------------------------------------------- segments

class Segment:
    """Immutable block of rows: CSR of the *unique* vectors, the inverted index, `row_uniq`
    (segment row → unique vector), `members` (first MEMBERS segment rows of each unique vector,
    -1 padded) and `mult`. With NumPy the arrays are ndarrays (memory-mapped when loaded);
    without, array.array objects."""

    __slots__ = ("n_rows", "n_unique", "dim", "indptr", "indices", "data", "col_ptr", "col_rows",
                 "col_data", "row_uniq", "members", "mult", "src", "_pure")

    @classmethod
    def build(cls, indptr, indices, data, dim: int) -> "Segment":
        """From the CSR of all rows (in age order): collapse identical rows, build the CSC."""
        s = cls()
        s.dim = dim
        s.src = None
        s._pure = None
        n = len(indptr) - 1
        seen: dict[bytes, int] = {}
        row_uniq = array("i")
        u_ptr = array("q", [0])
        u_ind = array("i")
        u_dat = array("f")
        mult = array("I")
        members: list[list[int]] = []
        ind_a = indices if isinstance(indices, array) else array("i", list(indices))
        dat_a = data if isinstance(data, array) else array("f", list(data))
        ptr = list(indptr)
        for r in range(n):
            lo, hi = ptr[r], ptr[r + 1]
            ci, cd = ind_a[lo:hi], dat_a[lo:hi]
            key = ci.tobytes() + b"|" + cd.tobytes()
            u = seen.get(key)
            if u is None:
                u = seen[key] = len(mult)
                u_ind.extend(ci)
                u_dat.extend(cd)
                u_ptr.append(len(u_ind))
                mult.append(0)
                members.append([])
            mult[u] += 1
            if len(members[u]) < MEMBERS:
                members[u].append(r)
            row_uniq.append(u)
        flat = array("i")
        for m in members:
            flat.extend(m + [-1] * (MEMBERS - len(m)))
        s.n_rows, s.n_unique = n, len(mult)
        if np is not None:
            s.indptr = np.frombuffer(u_ptr, dtype=np.int64).copy()
            s.indices = np.frombuffer(u_ind, dtype=np.int32).copy()
            s.data = np.frombuffer(u_dat, dtype=np.float32).copy()
            s.row_uniq = np.frombuffer(row_uniq, dtype=np.int32).copy()
            s.members = np.frombuffer(flat, dtype=np.int32).copy()
            s.mult = np.frombuffer(mult, dtype=np.uint32).copy()
            rows_of = np.repeat(np.arange(s.n_unique, dtype=np.int32), np.diff(s.indptr))
            order = np.argsort(s.indices, kind="stable")
            s.col_rows = rows_of[order]
            s.col_data = s.data[order]
            s.col_ptr = np.zeros(dim + 1, dtype=np.int64)
            np.cumsum(np.bincount(s.indices, minlength=dim), out=s.col_ptr[1:])
        else:
            s.indptr, s.indices, s.data = u_ptr, u_ind, u_dat
            s.row_uniq, s.members, s.mult = row_uniq, flat, mult
            s.col_ptr = s.col_rows = s.col_data = None
        return s

    # scoring ---------------------------------------------------------------------------
    def score_block(self, q_indptr, q_indices, q_data):
        """float32 scores (B x unique vectors): float64 sums by one bincount per query over its
        gathered postings in ascending column order (section 2.5), then rounded to float32.

        One query at a time: its postings are contiguous slices of the inverted index, joined
        by np.concatenate (memcpy) rather than gathered by a fancy index, and its float64
        accumulator (8 x U bytes) stays in cache. About 7x faster than one bincount over the
        whole block, with bit-identical sums (same products, same order per cell)."""
        B = len(q_indptr) - 1
        U = self.n_unique
        out = np.zeros((max(B, 0), U), dtype=np.float32)
        if B <= 0 or U == 0:
            return out
        qi = np.asarray(q_indices, dtype=np.int64)
        if not qi.shape[0]:
            return out
        cp = np.asarray(self.col_ptr)
        rows = np.asarray(self.col_rows)          # plain views: no memmap per-slice overhead
        vals = np.asarray(self.col_data)
        s_np, e_np = cp[qi], cp[qi + 1]
        starts, ends = s_np.tolist(), e_np.tolist()
        lens = e_np - s_np
        qd = np.asarray(q_data, dtype=np.float32).astype(np.float64)
        ptr = [int(x) for x in q_indptr]
        for j in range(B):
            lo, hi = ptr[j], ptr[j + 1]
            if lo == hi:
                continue
            if hi - lo == 1:
                r = rows[starts[lo]:ends[lo]]
                w = vals[starts[lo]:ends[lo]].astype(np.float64)
            else:
                r = np.concatenate([rows[starts[t]:ends[t]] for t in range(lo, hi)])
                w = np.concatenate([vals[starts[t]:ends[t]] for t in range(lo, hi)]
                                   ).astype(np.float64)
            if not r.shape[0]:
                continue
            w *= np.repeat(qd[lo:hi], lens[lo:hi])
            out[j] = np.bincount(r, weights=w, minlength=U)
        return out

    def unique_row(self, u: int) -> SparseRow:
        lo, hi = int(self.indptr[u]), int(self.indptr[u + 1])
        return {int(c): float(v) for c, v in zip(self.indices[lo:hi], self.data[lo:hi])}

    def score_pure(self, q: SparseRow) -> list[float]:
        """The same scores without NumPy: dot() per unique vector (small stores)."""
        if self._pure is None:
            self._pure = [self.unique_row(u) for u in range(self.n_unique)]
        return [dot(q, r) for r in self._pure]

    # files -----------------------------------------------------------------------------
    def save(self, d: Path, link_from: Path | None = None) -> None:
        d.mkdir(parents=True, exist_ok=True)
        src = link_from or self.src
        for name in _SEG_FILES:
            target = d / f"{name}.npy"
            if src is not None and (src / f"{name}.npy").exists():
                try:
                    os.link(src / f"{name}.npy", target)
                    continue
                except OSError:
                    shutil.copyfile(src / f"{name}.npy", target)
                    continue
            arr = getattr(self, name)
            if arr is None:
                continue
            if np is not None:
                np.save(target, np.ascontiguousarray(arr))
            else:
                vectors.write_npy(target, arr, _pure_dtype(name))
        (d / "shape.json").write_text(json.dumps({"rows": self.n_rows, "unique": self.n_unique,
                                                  "dim": self.dim}, sort_keys=True))

    @classmethod
    def load(cls, d: Path) -> "Segment":
        s = cls()
        shape = json.loads((d / "shape.json").read_text())
        s.n_rows, s.n_unique, s.dim = shape["rows"], shape["unique"], shape["dim"]
        s.src = d
        s._pure = None
        for name in _SEG_FILES:
            p = d / f"{name}.npy"
            if not p.exists():
                setattr(s, name, None)
                continue
            if np is not None:
                setattr(s, name, np.load(p, mmap_mode="r"))
            else:
                vals, dt = vectors.read_npy(p)
                setattr(s, name, array(_pure_code(dt), vals))
        if np is None:
            s.col_ptr = s.col_rows = s.col_data = None
        return s


def _pure_dtype(name: str) -> str:
    return {"indptr": "<i8", "indices": "<i4", "data": "<f4", "row_uniq": "<i4",
            "members": "<i4", "mult": "<u4", "col_ptr": "<i8", "col_rows": "<i4",
            "col_data": "<f4"}[name]


def _pure_code(dt: str) -> str:
    return {"<i8": "q", "<i4": "i", "<f4": "f", "<u4": "I", "<f8": "d", "|u1": "B",
            "<u8": "Q"}.get(dt, "d")


# ----------------------------------------------------------------------------- results

@dataclass
class BatchHits:
    """search_many's result, one entry per query (arrays when NumPy is available)."""
    nn_score: list          # best score among other rows, -1.0 when nothing is alive
    nn_row: list            # its row, -1 when none
    own_score: list         # best score of the query's own entity (nan when none)
    own_row: list           # its row, -1 when none
    top_rows: list          # per query: list of up to k rows, best first
    top_scores: list


# ------------------------------------------------------------------------------- store

class SparseStore:
    """Segments plus columnar row metadata. Row index order is age order (rows are added in
    (start, entity) order by the engine); ties go to the lower row."""

    def __init__(self, dim: int = 2048, segment_rows: int = DEFAULT_SEGMENT_ROWS,
                 block_cells: int = DEFAULT_BLOCK_CELLS) -> None:
        self.dim = dim
        self.segment_rows = segment_rows
        self.block_cells = block_cells
        self.segments: list[Segment] = []
        self.seg_base: list[int] = []
        # open tail (CSR, appended)
        self._t_ptr = array("q", [0])
        self._t_ind = array("i")
        self._t_dat = array("f")
        self._t_seg: Segment | None = None
        # row metadata
        self.col = {name: array(code) for name, _, code in _ROW_COLS}
        self.entities: list[str] = []
        self.ent_id: dict[str, int] = {}
        self.displays: dict[str, str] = {}
        self.sid_override: dict[int, str] = {}
        self.sig_names: list[str] = []
        self._sig_bit: dict[str, int] = {}
        self._sid_index: dict[str, int] | None = None
        self._ent_rows = None
        self._ucache = None             # _uindex: per-segment unique -> oldest rows
        self.path: Path | None = None
        self._saved = None              # (n_rows, n_alive) when the rows equal those at path
        self.n_alive = 0

    # ----------------------------------------------------------------------- metadata
    @property
    def n_rows(self) -> int:
        return len(self.col["start"])

    def __len__(self) -> int:
        return self.n_alive

    def _bits(self, names: Iterable[str]) -> int:
        b = 0
        for n in names:
            bit = self._sig_bit.get(n)
            if bit is None:
                if len(self.sig_names) >= 64:
                    continue
                bit = self._sig_bit[n] = 1 << len(self.sig_names)
                self.sig_names.append(n)
            b |= bit
        return b

    def sid(self, i: int) -> str:
        o = self.sid_override.get(i)
        if o is not None:
            return o
        return derived_sid(self.entities[self.col["entity"][i]], self.col["start"][i])

    def meta(self, i: int) -> dict:
        c = self.col
        ent = self.entities[c["entity"][i]]
        bits = c["signals"][i]
        k = c["kind"][i]
        return {"row": i, "session_id": self.sid(i), "entity": ent,
                "display": self.displays.get(ent, ent),
                "kind": KINDS[k] if k < len(KINDS) else "?", "start": c["start"][i],
                "signals": [n for j, n in enumerate(self.sig_names) if bits >> j & 1],
                "max_severity": c["maxsev"][i], "alive": bool(c["alive"][i])}

    def sid_index(self) -> dict[str, int]:
        """session_id → alive row (built on first use, kept up to date by add/remove)."""
        if self._sid_index is None:
            alive = self.col["alive"]
            self._sid_index = {self.sid(i): i for i in range(self.n_rows) if alive[i]}
        return self._sid_index

    def rows_of(self, session_ids: Iterable[str]) -> list[int]:
        idx = self.sid_index()
        return sorted(idx[s] for s in session_ids if s in idx)

    def entity_rows(self, entity: str):
        """Rows of an entity, ascending (an entity-sorted permutation, built lazily)."""
        if self._ent_rows is None:
            ents = self.col["entity"]
            by: dict[int, list[int]] = {}
            for i in range(self.n_rows):
                by.setdefault(ents[i], []).append(i)
            self._ent_rows = by
        e = self.ent_id.get(entity)
        return self._ent_rows.get(e, []) if e is not None else []

    # ----------------------------------------------------------------------- mutation
    def add(self, rows: Sequence[SparseRow], metas: Sequence[dict]) -> None:
        """Upsert by meta['session_id']: an existing row is soft-deleted and the new one
        appended."""
        ptr, ind, dat = array("q", [0]), array("i"), array("f")
        for r in rows:
            for j in sorted(r):
                ind.append(j)
                dat.append(r[j])
            ptr.append(len(ind))
        self.add_csr(ptr, ind, dat, metas)

    def add_csr(self, indptr, indices, data, metas: Sequence[dict]) -> None:
        if len(indptr) - 1 != len(metas):
            raise ValueError("rows and metas differ in length")
        idx = self.sid_index()
        c = self.col
        ip = [int(x) for x in indptr]
        ind = indices if isinstance(indices, array) else array("i", [int(x) for x in indices])
        dat = data if isinstance(data, array) else array("f", [float(x) for x in data])
        for n, m in enumerate(metas):
            sid = m["session_id"]
            if sid in idx:
                self._kill(idx.pop(sid))
            ent = m["entity"]
            e = self.ent_id.get(ent)
            if e is None:
                e = self.ent_id[ent] = len(self.entities)
                self.entities.append(ent)
            if m.get("display"):
                self.displays[ent] = m["display"]
            i = self.n_rows
            c["start"].append(float(m["start"]))
            c["entity"].append(e)
            k = m.get("kind", "")
            c["kind"].append(KINDS.index(k) if k in KINDS else 255)
            c["signals"].append(self._bits(m.get("signals", ())))
            c["maxsev"].append(int(m.get("max_severity", 0)))
            c["alive"].append(1)
            self.n_alive += 1
            if derived_sid(ent, float(m["start"])) != sid:
                self.sid_override[i] = sid
            idx[sid] = i
            lo, hi = ip[n], ip[n + 1]
            self._t_ind.extend(ind[lo:hi])
            self._t_dat.extend(dat[lo:hi])
            self._t_ptr.append(len(self._t_ind))
            if self._tail_rows() >= self.segment_rows:
                self._seal()
        self._t_seg = None
        self._ent_rows = None

    def _tail_rows(self) -> int:
        return len(self._t_ptr) - 1

    def _seal(self) -> None:
        if not self._tail_rows():
            return
        base = self.seg_base[-1] + self.segments[-1].n_rows if self.segments else 0
        self.segments.append(Segment.build(self._t_ptr, self._t_ind, self._t_dat, self.dim))
        self.seg_base.append(base)
        self._t_ptr, self._t_ind, self._t_dat = array("q", [0]), array("i"), array("f")
        self._t_seg = None

    def _kill(self, i: int) -> None:
        if self.col["alive"][i]:
            self.col["alive"][i] = 0
            self.n_alive -= 1

    def remove(self, session_ids: Iterable[str]) -> int:
        idx = self.sid_index()
        n = 0
        for s in session_ids:
            i = idx.pop(s, None)
            if i is not None:
                self._kill(i)
                n += 1
        return n

    # ----------------------------------------------------------------------- scoring core
    def _all_segments(self) -> list[tuple[int, Segment]]:
        out = list(zip(self.seg_base, self.segments))
        if self._tail_rows():
            if self._t_seg is None:
                self._t_seg = Segment.build(self._t_ptr, self._t_ind, self._t_dat, self.dim)
            base = self.seg_base[-1] + self.segments[-1].n_rows if self.segments else 0
            out.append((base, self._t_seg))
        return out

    def row(self, i: int) -> SparseRow:
        for base, seg in self._all_segments():
            if base <= i < base + seg.n_rows:
                return seg.unique_row(int(seg.row_uniq[i - base]))
        raise IndexError(i)

    def _alive_np(self):
        return np.frombuffer(self.col["alive"], dtype=np.uint8).astype(bool) \
            if len(self.col["alive"]) else np.zeros(0, dtype=bool)

    def _scores_pure(self, q: SparseRow) -> list[float]:
        """Scores of every row (dead rows -inf), pure Python."""
        out: list[float] = []
        alive = self.col["alive"]
        for base, seg in self._all_segments():
            su = seg.score_pure(q)
            ru = seg.row_uniq
            for j in range(seg.n_rows):
                out.append(su[ru[j]] if alive[base + j] else NEG)
        return out

    def _block_scores(self, Q: tuple, lo: int, hi: int):
        """Row scores (hi-lo x n_rows, float32) for query rows lo..hi of CSR Q; dead rows
        -inf. Segments without duplicates skip the unique → row gather."""
        qp, qi, qd = Q
        p0, p1 = int(qp[lo]), int(qp[hi])
        sub_p = np.asarray(qp[lo:hi + 1], dtype=np.int64) - p0
        sub_i = np.asarray(qi[p0:p1])
        sub_d = np.asarray(qd[p0:p1])
        parts = []
        for base, seg in self._all_segments():
            su = seg.score_block(sub_p, sub_i, sub_d)
            parts.append(su if seg.n_unique == seg.n_rows
                         else su[:, np.asarray(seg.row_uniq, dtype=np.int64)])
        S = (parts[0] if len(parts) == 1 else np.concatenate(parts, axis=1)) if parts \
            else np.zeros((hi - lo, 0), dtype=np.float32)
        if self.n_alive != self.n_rows:
            S[:, ~self._alive_np()] = NEG
        return S

    def _block_size(self) -> int:
        return max(1, self.block_cells // max(1, self.n_rows))

    # ----------------------------------------------------------------------- top-k helpers
    @staticmethod
    def _topk_np(s, k: int) -> list[int]:
        """Rows of the k best finite scores: every row above the k-th value v, then the oldest
        rows equal to v; ordered by (-score, row)."""
        n = s.shape[0]
        if n == 0 or k <= 0:
            return []
        if n > k:
            v = np.partition(s, n - k)[n - k]
            above = np.flatnonzero(s > v)
            need = k - above.shape[0]
            eq = np.flatnonzero(s == v)[:need] if need > 0 else np.zeros(0, dtype=np.int64)
            cand = np.concatenate([above, eq])
        else:
            cand = np.arange(n)
        cand = cand[np.isfinite(s[cand])]
        order = np.lexsort((cand, -s[cand]))
        return [int(x) for x in cand[order]]

    @staticmethod
    def _topk_pure(s: list[float], k: int, allowed=None) -> list[int]:
        rows = [i for i, v in enumerate(s) if v != NEG and (allowed is None or allowed(i))]
        rows.sort(key=lambda i: (-s[i], i))
        return rows[:k]

    def _mask_entity(self, s, exclude_entity, only_entity) -> None:
        if exclude_entity is not None:
            rows = self.entity_rows(exclude_entity)
            if rows:
                s[np.asarray(rows)] = NEG
        if only_entity is not None:
            keep = np.full(s.shape[0], NEG)
            rows = self.entity_rows(only_entity)
            if rows:
                r = np.asarray(rows)
                keep[r] = s[r]
            s[:] = keep

    # ----------------------------------------------------------------------- queries
    def _query_csr(self, qs: Sequence[SparseRow]) -> tuple:
        ptr, ind, dat = array("q", [0]), array("i"), array("f")
        for q in qs:
            for j in sorted(q):
                ind.append(j)
                dat.append(q[j])
            ptr.append(len(ind))
        return ptr, ind, dat

    def _scores_one(self, q: SparseRow):
        if np is None:
            return self._scores_pure(q)
        return self._block_scores(self._query_csr([q]), 0, 1)[0]

    def search(self, q: SparseRow, k: int = 5, *, exclude_entity: str | None = None,
               only_entity: str | None = None,
               exclude_ids: frozenset[str] = frozenset()) -> list[Hit]:
        if not self.n_rows:
            return []
        s = self._scores_one(q)
        ex = self.rows_of(exclude_ids) if exclude_ids else []
        if np is None:
            exr = set(ex)
            ex_e = self.ent_id.get(exclude_entity) if exclude_entity is not None else None
            on_e = self.ent_id.get(only_entity, -2) if only_entity is not None else None
            ents = self.col["entity"]
            rows = self._topk_pure(s, k, lambda i: i not in exr
                                   and (ex_e is None or ents[i] != ex_e)
                                   and (on_e is None or ents[i] == on_e))
        else:
            for i in ex:
                s[i] = NEG
            self._mask_entity(s, exclude_entity, only_entity)
            rows = self._topk_np(s, k)
        return [(float(s[i]), self.meta(i)) for i in rows]

    def search_with_own(self, q: SparseRow, k: int, entity: str, *,
                        exclude_ids: frozenset[str] = frozenset()) -> tuple[list[Hit], Hit | None]:
        """One pass: top-k over all rows plus the best row of `entity` (fortiprint
        searchWithOwn)."""
        if not self.n_rows:
            return [], None
        s = self._scores_one(q)
        for i in (self.rows_of(exclude_ids) if exclude_ids else ()):
            s[i] = NEG
        if np is None:
            rows = self._topk_pure(s, k)
        else:
            rows = self._topk_np(s, k)
        own = self._best_of(s, self.entity_rows(entity))
        hits = [(float(s[i]), self.meta(i)) for i in rows]
        return hits, ((float(s[own]), self.meta(own)) if own is not None else None)

    @staticmethod
    def _best_of(s, rows) -> int | None:
        if np is not None and len(rows) > 32 and isinstance(s, np.ndarray):
            arr = np.asarray(rows, dtype=np.int64)
            v = s[arr]
            i = int(np.argmax(v))          # first maximum: the oldest row on ties
            return int(arr[i]) if v[i] != NEG else None
        best, bi = NEG, None
        for i in rows:          # ascending rows: strict > keeps the oldest on ties
            v = s[i]
            if v > best:
                best, bi = v, i
        return bi

    def range(self, q: SparseRow, min_score: float, *, exclude_entity: str | None = None,
              exclude_ids: frozenset[str] = frozenset()) -> list[Hit]:
        """Every alive row scoring >= min_score (> 0), sorted by (-score, row)."""
        if min_score <= 0:
            raise ValueError("min_score must be > 0")
        if not self.n_rows:
            return []
        s = self._scores_one(q)
        ex = set(self.rows_of(exclude_ids)) if exclude_ids else set()
        ex_e = self.ent_id.get(exclude_entity, -2) if exclude_entity is not None else None
        ents = self.col["entity"]
        rows = [i for i in range(len(s)) if s[i] >= min_score and i not in ex
                and (ex_e is None or ents[i] != ex_e)]
        rows.sort(key=lambda i: (-s[i], i))
        return [(float(s[i]), self.meta(i)) for i in rows]

    def loo(self, rows: Sequence[int]) -> list[float]:
        """For each row: the best score among the other alive rows (0.0 when they share no
        column; -inf when it is the only alive row)."""
        if not rows:
            return []
        qs = [self.row(i) for i in rows]
        bh = self.search_many(self._query_csr(qs), 1, [None] * len(rows), list(rows))
        out = []
        for j in range(len(rows)):
            out.append(float(bh.nn_score[j]) if bh.nn_row[j] >= 0 else NEG)
        return out

    def search_many(self, q, k: int, entities: Sequence[str | None],
                    own_ids: Sequence[int | None], *, pool=None) -> BatchHits:
        """For every query row of CSR `q`: the top-k hits, the best hit of its entity, with its
        own row (own_ids) excluded. Equal to search_with_own per row (tested). With a pool and
        a store saved on disk, blocks are scored in the workers."""
        nq = len(q[0]) - 1
        res = BatchHits([-1.0] * nq, [-1] * nq, [math.nan] * nq, [-1] * nq,
                        [[] for _ in range(nq)], [[] for _ in range(nq)])
        if nq == 0 or not self.n_rows:
            return res
        if np is None:
            for j in range(nq):
                lo, hi = int(q[0][j]), int(q[0][j + 1])
                qr = {int(c): float(v) for c, v in zip(q[1][lo:hi], q[2][lo:hi])}
                s = self._scores_pure(qr)
                if own_ids[j] is not None and 0 <= own_ids[j] < len(s):
                    s[own_ids[j]] = NEG
                self._place(res, j, s, self._topk_pure(s, k), entities[j])
            return res
        B = self._block_size()
        blocks = [(lo, min(nq, lo + B)) for lo in range(0, nq, B)]
        if pool is not None and self.on_disk() and len(blocks) > 1:
            args = [(str(self.path), self.block_cells, _slice_csr(q, lo, hi), k,
                     list(entities[lo:hi]), list(own_ids[lo:hi])) for lo, hi in blocks]
            for (lo, hi), part in zip(blocks, pool.imap(_pool_block, args)):
                for j in range(hi - lo):
                    for name in ("nn_score", "nn_row", "own_score", "own_row", "top_rows",
                                 "top_scores"):
                        getattr(res, name)[lo + j] = getattr(part, name)[j]
            return res
        for lo, hi in blocks:
            self._score_into(res, q, lo, hi, k, entities, own_ids)
        return res

    def _score_into(self, res: BatchHits, q, lo: int, hi: int, k: int, entities, own_ids,
                    offset: int = 0) -> None:
        """Top-k, nearest and own-entity best for query rows lo..hi of CSR q, decided on the
        unique vectors of each segment (section 2.5) and equal to _score_into_rows.

        A row's score is its unique vector's score, so the k best rows (own row excluded) lie
        among the uniques scoring at least the (k+1)-th best unique score t (each unique with
        an alive row supplies at least one row scoring >= t, and the own row can take away only
        one), and within one unique the oldest k+1 alive rows are enough. The candidates are
        those rows, ordered by (query, -score, row) with one lexsort. A query whose candidate
        set is huge (it ties with thousands of uniques, typically at score 0) is decided on its
        full row scores instead."""
        qp, qi, qd = q
        p0, p1 = int(qp[lo]), int(qp[hi])
        sub_p = np.asarray(qp[lo:hi + 1], dtype=np.int64) - p0
        sub_i = np.asarray(qi[p0:p1])
        sub_d = np.asarray(qd[p0:p1])
        B = hi - lo
        kk = k + 1
        segs, alive = self._uindex(kk)
        n = self.n_rows
        own = np.array([o if o is not None and 0 <= o < n else -1 for o in own_ids[lo:hi]],
                       dtype=np.int64)
        sus, cq, cr, cs = [], [], [], []
        full = np.zeros(B, dtype=bool)          # queries decided on full row scores
        for base, seg, cnt, first, _ru in segs:
            su = seg.score_block(sub_p, sub_i, sub_d)
            valid = cnt > 0
            if not valid.all():
                su[:, ~valid] = NEG
            sus.append(su)
            nvalid = int(np.count_nonzero(valid))
            if nvalid == 0 or k <= 0:
                continue
            U = su.shape[1]
            if nvalid > kk:
                t = np.partition(su, U - kk, axis=1)[:, U - kk]
                mask = su >= t[:, None]
            else:
                mask = np.broadcast_to(valid, su.shape).copy()
            per = np.count_nonzero(mask, axis=1)
            big = per > _TOPK_CAND_MAX
            if big.any():
                full |= big
                mask[big] = False
            qq, uu = np.nonzero(mask)
            if not qq.shape[0]:
                continue
            rows = first[uu].ravel()
            qrep = np.repeat(qq, kk)
            sc = np.repeat(su[qq, uu], kk)
            ok = (rows >= 0) & (rows != own[qrep]) & np.isfinite(sc)
            cq.append(qrep[ok])
            cr.append(rows[ok])
            cs.append(sc[ok])
        if cq:
            CQ, CR, CS = np.concatenate(cq), np.concatenate(cr), np.concatenate(cs)
            order = np.lexsort((CR, -CS, CQ))
            CQ, CR, CS = CQ[order], CR[order], CS[order]
            bounds = np.searchsorted(CQ, np.arange(B + 1)).tolist()
            rl, sl = CR.tolist(), CS.tolist()
        else:
            bounds, rl, sl = [0] * (B + 1), [], []
        for j in range(B):
            if full[j]:
                s = self._row_scores(segs, alive, sus, j)
                if own[j] >= 0:
                    s[own[j]] = NEG
                rows_j = self._topk_np(s, k)
                scores_j = [float(s[i]) for i in rows_j]
            else:
                a, b = bounds[j], min(bounds[j + 1], bounds[j] + k)
                rows_j, scores_j = rl[a:b], sl[a:b]
            g = offset + lo + j
            if rows_j:
                res.nn_score[g] = scores_j[0]
                res.nn_row[g] = rows_j[0]
            res.top_rows[g] = rows_j
            res.top_scores[g] = scores_j
            ent = entities[lo + j]
            if ent is not None:
                best = self._own_best(segs, alive, sus, j, ent, int(own[j]))
                if best is not None:
                    res.own_score[g], res.own_row[g] = best

    def _uindex(self, width: int):
        """Per segment (base, segment, alive rows per unique, the oldest `width` alive rows
        of each unique as global rows padded with -1, row -> unique) and the alive mask; cached
        until rows are added or killed (n_rows only grows, n_alive only falls between adds)."""
        key = (self.n_rows, self.n_alive, len(self.segments), width)
        c = self._ucache
        if c is not None and c[0] == key:
            return c[1], c[2]
        alive = self._alive_np()
        out = []
        for base, seg in self._all_segments():
            U = seg.n_unique
            ru = np.asarray(seg.row_uniq, dtype=np.int64)
            loc = np.flatnonzero(alive[base:base + seg.n_rows])
            u_of = ru[loc]
            order = np.argsort(u_of, kind="stable")          # rows ascending inside a unique
            us, rs = u_of[order], loc[order] + base
            cnt = np.bincount(us, minlength=U)
            uptr = np.zeros(U + 1, dtype=np.int64)
            np.cumsum(cnt, out=uptr[1:])
            rank = np.arange(us.shape[0], dtype=np.int64) - uptr[us]
            first = np.full((U, width), -1, dtype=np.int64)
            sel = rank < width
            first[us[sel], rank[sel]] = rs[sel]
            out.append((base, seg, cnt, first, ru))
        self._ucache = (key, out, alive, {})
        return out, alive

    def _row_scores(self, segs, alive, sus, j: int):
        """Full row scores of block query j (dead rows -inf), as _block_scores gives them."""
        parts = [su[j][ru] for (_b, _s, _c, _f, ru), su in zip(segs, sus)]
        s = (np.concatenate(parts) if len(parts) > 1 else parts[0].copy()) if parts \
            else np.zeros(0, dtype=np.float32)
        s[~alive[:s.shape[0]]] = NEG
        return s

    def _own_best(self, segs, alive, sus, j: int, entity: str, own_row: int):
        """(score, row) of the best alive row of `entity` other than own_row; the oldest on
        ties; None when there is none (as _best_of on the full row scores)."""
        cache = self._ucache[3]
        rows = cache.get(entity)
        if rows is None:
            if len(cache) > 65_536:
                cache.clear()
            rows = cache[entity] = np.asarray(self.entity_rows(entity), dtype=np.int64)
        if not rows.shape[0]:
            return None
        v = np.empty(rows.shape[0], dtype=np.float32)
        for (base, seg, _c, _f, ru), su in zip(segs, sus):
            sel = (rows >= base) & (rows < base + seg.n_rows)
            if sel.any():
                v[sel] = su[j][ru[rows[sel] - base]]
        v[~alive[rows]] = NEG
        if own_row >= 0:
            v[rows == own_row] = NEG
        i = int(np.argmax(v))
        if v[i] == NEG:
            return None
        return float(v[i]), int(rows[i])

    def _score_into_rows(self, res: BatchHits, q, lo: int, hi: int, k: int, entities, own_ids,
                         offset: int = 0) -> None:
        """The reference: full row scores, _topk_block and _place (tests compare to it)."""
        S = self._block_scores(q, lo, hi)
        B, n = S.shape
        for j in range(B):
            o = own_ids[lo + j]
            if o is not None and 0 <= o < n:
                S[j, o] = NEG
        tops = self._topk_block(S, k)
        for j in range(B):
            self._place(res, offset + lo + j, S[j], tops[j], entities[lo + j])

    @staticmethod
    def _topk_block(S, k: int) -> list[list[int]]:
        """_topk_np for every row of a score block, vectorised over the block: one
        np.partition per block finds each row's k-th best value v; the candidates are every
        cell above v plus the first (oldest) cells equal to v until there are k (a cumulative
        count along the row), minus non-finite cells; one lexsort orders them by (row, -score,
        column). Cost O(B x n) in C, whatever the number of positive scores (hot tokens make
        most rows of a big store score above zero)."""
        B, n = S.shape
        if B == 0:
            return []
        if n <= k:
            return [SparseStore._topk_np(S[j], k) for j in range(B)]
        v = np.partition(S, n - k, axis=1)[:, n - k][:, None]
        above = S > v
        eq = S == v
        need = k - np.count_nonzero(above, axis=1)
        eq &= np.cumsum(eq, axis=1, dtype=np.int32) <= need[:, None]
        above |= eq
        rr, cc = np.nonzero(above)
        sc = S[rr, cc]
        fin = np.isfinite(sc)
        if not fin.all():
            rr, cc, sc = rr[fin], cc[fin], sc[fin]
        order = np.lexsort((cc, -sc, rr))
        rr, cc = rr[order], cc[order]
        bounds = np.searchsorted(rr, np.arange(B + 1))
        cl = cc.tolist()
        return [cl[bounds[j]:bounds[j + 1]] for j in range(B)]

    def _place(self, res: BatchHits, j: int, s, rows: list[int], entity: str | None) -> None:
        if rows:
            res.nn_score[j] = float(s[rows[0]])
            res.nn_row[j] = rows[0]
        res.top_rows[j] = rows
        res.top_scores[j] = [float(s[i]) for i in rows]
        if entity is not None:
            own = self._best_of(s, self.entity_rows(entity))
            if own is not None:
                res.own_score[j] = float(s[own])
                res.own_row[j] = own

    def range_many(self, q, min_score: float) -> list[tuple[int, int, float]]:
        """(query, row, score) for every alive row scoring >= min_score: the cluster linking
        pass. Sorted by (query, row)."""
        nq = len(q[0]) - 1
        out: list[tuple[int, int, float]] = []
        if nq == 0 or not self.n_rows:
            return out
        if np is None:
            for j in range(nq):
                lo, hi = int(q[0][j]), int(q[0][j + 1])
                qr = {int(c): float(v) for c, v in zip(q[1][lo:hi], q[2][lo:hi])}
                s = self._scores_pure(qr)
                out.extend((j, i, s[i]) for i in range(len(s)) if s[i] >= min_score)
            return out
        B = self._block_size()
        for lo in range(0, nq, B):
            hi = min(nq, lo + B)
            S = self._block_scores(q, lo, hi)
            qq, rr = np.nonzero(S >= min_score)
            out.extend((int(a) + lo, int(b), float(S[a, b])) for a, b in zip(qq, rr))
        return out

    # ----------------------------------------------------------------------- maintenance
    def compact(self) -> None:
        """Merge segments, drop dead rows, re-collapse duplicates. Row numbers change."""
        alive = self.col["alive"]
        keep = [i for i in range(self.n_rows) if alive[i]]
        rows = [self.row(i) for i in keep]
        metas = [self.meta(i) for i in keep]
        fresh = SparseStore(self.dim, self.segment_rows, self.block_cells)
        fresh.displays = dict(self.displays)
        fresh.add(rows, metas)
        fresh._seal()
        path = self.path
        self.__dict__.update(fresh.__dict__)
        self.path = path

    def on_disk(self) -> bool:
        """True when `path` holds exactly these rows (pool workers map the store from there),
        False after any add or removal since the last save or load."""
        return self.path is not None and self._saved == (self.n_rows, self.n_alive)

    def needs_compact(self, max_segments: int = MAX_SEGMENTS) -> bool:
        dead = self.n_rows - self.n_alive
        return len(self.segments) > max_segments or (self.n_rows and dead > 0.2 * self.n_rows)

    def stats(self) -> dict:
        segs = [s for _, s in self._all_segments()]
        lp: dict[int, int] = {}
        if np is not None:
            for s in segs:
                if s.n_unique:
                    cnt = np.diff(np.asarray(s.col_ptr))
                    for c in np.flatnonzero(cnt):
                        lp[int(c)] = lp.get(int(c), 0) + int(cnt[c])
        longest = sorted(lp.items(), key=lambda kv: (-kv[1], kv[0]))[:10]
        alive = self.col["alive"]
        return {"rows": self.n_rows, "alive": self.n_alive,
                "unique": sum(s.n_unique for s in segs),
                "nnz": sum(int(s.indptr[-1]) for s in segs), "dim": self.dim,
                "entities": len({self.col["entity"][i] for i in range(self.n_rows) if alive[i]}),
                "segments": len(segs), "longest_postings": [[c, n] for c, n in longest]}

    # ----------------------------------------------------------------------- persistence
    def save(self, directory: Path, max_segments: int = MAX_SEGMENTS) -> None:
        """vectors/segNNNN/*.npy, vectors/rows_*.npy, vectors/entities.json.gz, meta.json.
        Sealed segments loaded from disk are hard-linked instead of rewritten."""
        if self.needs_compact(max_segments):
            self.compact()
        self._seal()
        d = Path(directory)
        d.mkdir(parents=True, exist_ok=True)
        for n, seg in enumerate(self.segments):
            seg.save(d / f"seg{n:04d}")
        for name, dt, _ in _ROW_COLS:
            vectors.write_npy(d / f"rows_{name}.npy", self.col[name], dt)
        meta = {"dim": self.dim, "segment_rows": self.segment_rows, "rows": self.n_rows,
                "segments": [[b, s.n_rows] for b, s in zip(self.seg_base, self.segments)],
                "sig_names": self.sig_names,
                "sid_override": [[i, s] for i, s in sorted(self.sid_override.items())]}
        (d / "meta.json").write_text(json.dumps(meta, sort_keys=True, separators=(",", ":")))
        ents = [[e, self.displays.get(e, e)] for e in self.entities]
        with gzip.GzipFile(d / "entities.json.gz", "wb", compresslevel=GZ_LEVEL,
                           mtime=0) as fp:
            fp.write(json.dumps(ents, separators=(",", ":"), ensure_ascii=False).encode())

    @classmethod
    def load(cls, directory: Path, block_cells: int = DEFAULT_BLOCK_CELLS) -> "SparseStore":
        d = Path(directory)
        meta = json.loads((d / "meta.json").read_text())
        st = cls(meta["dim"], meta.get("segment_rows", DEFAULT_SEGMENT_ROWS), block_cells)
        for n, (base, _) in enumerate(meta["segments"]):
            st.segments.append(Segment.load(d / f"seg{n:04d}"))
            st.seg_base.append(base)
        for name, _, code in _ROW_COLS:
            arr, _dt = vectors.read_npy_array(d / f"rows_{name}.npy")
            # the saved dtype is the column's own: take the bytes as they are
            st.col[name] = (arr if arr.typecode == code else
                            array(code, [float(v) if code == "d" else int(v) for v in arr]))
        with gzip.open(d / "entities.json.gz", "rb") as fp:
            ents = json.loads(fp.read().decode())
        for e, disp in ents:
            st.ent_id[e] = len(st.entities)
            st.entities.append(e)
            st.displays[e] = disp
        st.sig_names = list(meta.get("sig_names", ()))
        st._sig_bit = {n: 1 << i for i, n in enumerate(st.sig_names)}
        st.sid_override = {int(i): s for i, s in meta.get("sid_override", ())}
        st.n_alive = sum(st.col["alive"])
        st.path = d
        st._saved = (st.n_rows, st.n_alive)
        return st


def _slice_csr(q, lo: int, hi: int) -> tuple:
    p0, p1 = int(q[0][lo]), int(q[0][hi])
    if np is not None:
        return (np.asarray(q[0][lo:hi + 1], dtype=np.int64) - p0, np.asarray(q[1][p0:p1]),
                np.asarray(q[2][p0:p1]))
    return ([int(x) - p0 for x in q[0][lo:hi + 1]], list(q[1][p0:p1]), list(q[2][p0:p1]))


_WORKER_STORES: dict[str, SparseStore] = {}


def _pool_block(args) -> BatchHits:
    """Pool task: score one query block against the memory-mapped store at `path`."""
    path, cells, q, k, ents, own = args
    st = _WORKER_STORES.get(path)
    if st is None:
        _WORKER_STORES.clear()
        st = _WORKER_STORES[path] = SparseStore.load(Path(path), cells)
    n = len(ents)
    res = BatchHits([-1.0] * n, [-1] * n, [math.nan] * n, [-1] * n, [[] for _ in range(n)],
                    [[] for _ in range(n)])
    st._score_into(res, q, 0, n, k, ents, own)
    return res
