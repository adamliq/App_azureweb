"""Archetypes: unsupervised discovery of the kinds of behaviour an estate has (DESIGN.md 13.5).

The library only names what someone thought of. Archetypes group **every** session vector
into the behaviour kinds the estate actually has, with no labels, then watch their daily
populations: an archetype that suddenly grows (drift), one that appears (emerging: a new kit,
a new partner, a new app release) or one that disappears (vanished: a partner job that broke,
or a monitor that was moved) is a pattern finding even when no single session is an outlier.

* **Fit**: mini-batch spherical k-means (Sculley's update, per-centre rate 1/count, which over a
  batch is the running mean, renormalised after each batch) over a hashed sample of rows.
  The sample is chosen and *ordered* by a hash of the session id, so it does not depend on
  ``--workers``/``--partitions`` or on the day order; initialisation is k-means++ with
  ``random.Random(cfg.seed)``. Fitting runs in one process.
* **Assignment**: a block of CSR query rows against the dense k x dim centres by a gather and
  a segmented sum (no BLAS, a fixed summation order), argmax with ties to the lower index.
* **Labels**: class-based TF-IDF over bounded-vocabulary tokens, exemplars (an exact top-k by
  ``(-sim, start, entity)``) and the library pattern most of its members match.
* **Populations**: per archetype and UTC day, HyperLogLogs of session ids and cluster keys, so
  re-running a day changes nothing.

Nothing here builds an N x N matrix: the fit scores sample rows against k centres, and the
emerging-behaviour search (in the engine) is a thresholded range search over a bounded set.
"""
from __future__ import annotations

import heapq
import math
import random
from dataclasses import asdict, dataclass, field
from typing import Iterable, Sequence

import numpy as np

from .config import Config
from .sketch import HyperLogLog, hash32

M32 = 1 << 32
HLL_P = 12
MAX_DAYS = 60
LABEL_PREFIXES = ("sig:", "pillar:", "kind:", "cat:", "status:", "err:", "waf:", "bot:", "ua:",
                  "api:", "op:", "motif:", "timing:", "stage:", "aspnet:", "b:")
EXEMPLARS = 5
_ENT_KEEP = 32
LABEL_TOKENS = 6
UNASSIGNED = -1


@dataclass
class Archetype:
    id: str
    size: int
    label: list[str] = field(default_factory=list)
    pattern: str = ""
    pattern_share: float = 0.0
    exemplars: list[str] = field(default_factory=list)
    sample_entities: list[str] = field(default_factory=list)
    created: str = ""


# ------------------------------------------------------------------------------- scoring

def csr(rows: Sequence[dict]) -> tuple:
    """Sparse rows ({col: value}) -> (indptr int64, indices int64, data float32)."""
    ptr = np.zeros(len(rows) + 1, dtype=np.int64)
    ind, dat = [], []
    for i, r in enumerate(rows):
        cols = sorted(r)
        ind.extend(cols)
        dat.extend(r[c] for c in cols)
        ptr[i + 1] = len(ind)
    return ptr, np.asarray(ind, dtype=np.int64), np.asarray(dat, dtype=np.float32)


def _as_np(Q) -> tuple:
    p, i, d = Q
    return (np.asarray(p, dtype=np.int64), np.asarray(i, dtype=np.int64),
            np.asarray(d, dtype=np.float64))


def score_dense(centres: np.ndarray, Q, block: int = 4096) -> np.ndarray:
    """B x k float32 cosines of CSR rows against dense unit centres: for each block, gather
    the centre columns of the rows' non-zeros and sum per row with reduceat (float64, in column
    order inside each row, so the result is a fixed function of the input)."""
    p, ind, dat = _as_np(Q)
    B = len(p) - 1
    k = centres.shape[0]
    out = np.zeros((B, k), dtype=np.float32)
    if B == 0 or k == 0:
        return out
    C = np.asarray(centres, dtype=np.float64)
    for lo in range(0, B, block):
        hi = min(B, lo + block)
        a, b = int(p[lo]), int(p[hi])
        if a == b:
            continue
        prod = C[:, ind[a:b]] * dat[a:b]                       # k x nnz
        starts = p[lo:hi] - a
        nonempty = p[lo + 1:hi + 1] > p[lo:hi]
        sums = np.add.reduceat(prod, starts[nonempty], axis=1)  # k x nonempty rows
        blk = np.zeros((k, hi - lo), dtype=np.float64)
        blk[:, nonempty] = sums
        out[lo:hi] = blk.T.astype(np.float32)
    return out


def assign_block(centres, Q, min_sim: float) -> tuple[np.ndarray, np.ndarray]:
    """(archetype index int16, -1 when the best similarity is below min_sim; similarity
    float32) for a block of CSR rows. Ties go to the lower centre index (argmax)."""
    S = score_dense(np.asarray(centres), Q)
    if S.shape[1] == 0:
        n = S.shape[0]
        return np.full(n, UNASSIGNED, dtype=np.int16), np.zeros(n, dtype=np.float32)
    best = np.argmax(S, axis=1)
    sim = S[np.arange(S.shape[0]), best]
    ids = np.where(sim >= min_sim, best, UNASSIGNED).astype(np.int16)
    return ids, sim.astype(np.float32)


# ---------------------------------------------------------------------------------- sample

def sample_threshold(n_rows: int, want: int) -> int:
    """The 32-bit hash threshold that keeps about `want` of `n_rows` rows."""
    if n_rows <= want:
        return M32
    return int(want / n_rows * M32)


def in_sample(session_id: str, threshold: int) -> int | None:
    """The hash order key of a session when it is in the sample, else None."""
    h = hash32(session_id, 29)
    return h if h < threshold else None


# --------------------------------------------------------------------------------------- fit

def _normalise(C: np.ndarray) -> np.ndarray:
    n = np.sqrt((C * C).sum(axis=1, keepdims=True))
    n[n == 0] = 1.0
    return C / n


def _kmeanspp(Q, n: int, k: int, dim: int, rng: random.Random) -> np.ndarray:
    p, ind, dat = _as_np(Q)
    first = rng.randrange(n)
    C = np.zeros((k, dim), dtype=np.float64)
    C[0, ind[p[first]:p[first + 1]]] = dat[p[first]:p[first + 1]]
    best = score_dense(C[:1], (p[:n + 1], ind, dat))[:, 0].astype(np.float64)
    chosen = 1
    while chosen < k:
        d2 = np.maximum(0.0, 1.0 - best) ** 2
        tot = float(d2.sum())
        if tot <= 0:
            break
        r = rng.random() * tot
        j = int(np.searchsorted(np.cumsum(d2), r, side="right"))
        j = min(j, n - 1)
        C[chosen, ind[p[j]:p[j + 1]]] = dat[p[j]:p[j + 1]]
        s = score_dense(C[chosen:chosen + 1], (p[:n + 1], ind, dat))[:, 0].astype(np.float64)
        best = np.maximum(best, s)
        chosen += 1
    return _normalise(C[:chosen])


def fit(rows, cfg: Config, *, dim: int = 2048, prev: Sequence[Archetype] = (),
        prev_centres=None, created: str = "") -> tuple[list[Archetype], np.ndarray, np.ndarray]:
    """Fit centres to sample rows (CSR, already in hash order). Returns (archetypes without
    labels, centres k x dim float32, the sample's assignment), numbered A01, A02, ... by size;
    with `prev`, a new centre takes the id of the most similar old one when that similarity is
    >= 0.8 (greedy, highest first), so ids are stable across refits."""
    p, ind, dat = _as_np(rows)
    n = len(p) - 1
    if n == 0:
        return [], np.zeros((0, dim), dtype=np.float32), np.zeros(0, dtype=np.int16)
    k = min(int(cfg.archetype_k), max(2, n // 50), n)
    rng = random.Random(cfg.seed)
    n_init = min(n, int(cfg.archetype_init))
    C = _kmeanspp((p[:n_init + 1], ind[:p[n_init]], dat[:p[n_init]]), n_init, k, dim, rng)
    k = C.shape[0]
    v = np.zeros(k, dtype=np.float64)
    bs = max(1, int(cfg.archetype_batch))
    pos = 0
    for _ in range(int(cfg.archetype_iters)):
        lo, hi = pos, min(n, pos + bs)
        pos = hi if hi < n else 0
        Qb = (p[lo:hi + 1] - p[lo], ind[p[lo]:p[hi]], dat[p[lo]:p[hi]])
        S = score_dense(C, Qb)
        a = np.argmax(S, axis=1)
        m = np.bincount(a, minlength=k).astype(np.float64)
        acc = np.zeros_like(C)
        row_of = np.repeat(np.arange(hi - lo), np.diff(Qb[0]))
        np.add.at(acc, (a[row_of], Qb[1]), Qb[2])
        upd = m > 0
        C[upd] = (C[upd] * v[upd, None] + acc[upd]) / (v[upd] + m[upd])[:, None]
        v += m
        C = _normalise(C)
    # tidy: final assignment over the whole sample, drop empty, merge near-duplicates
    ids, _sim = assign_block(C, (p, ind, dat), -2.0)
    sizes = np.bincount(ids.astype(np.int64), minlength=k)
    keep = [j for j in range(k) if sizes[j] > 0]
    C = C[keep]
    merged = list(range(len(keep)))
    S = score_dense(C, csr([{int(c): float(x) for c, x in enumerate(row) if x}
                            for row in C])) if len(keep) else np.zeros((0, 0))
    for a_ in range(len(keep)):
        for b_ in range(a_ + 1, len(keep)):
            if merged[b_] == b_ and S[b_, a_] >= cfg.archetype_merge_sim:
                merged[b_] = merged[a_]
    survivors = sorted(set(merged))
    W = np.zeros((len(survivors), C.shape[1]), dtype=np.float64)
    for j, s in enumerate(merged):
        W[survivors.index(s)] += C[j] * sizes[keep[j]]
    C = _normalise(W)
    ids, _sim = assign_block(C, (p, ind, dat), -2.0)
    sizes = np.bincount(ids.astype(np.int64), minlength=len(survivors))
    order = sorted(range(len(survivors)), key=lambda j: (-int(sizes[j]),
                                                         C[j].astype(np.float32).tobytes()))
    C = C[order].astype(np.float32)
    remap = np.zeros(len(order), dtype=np.int16)
    for new, old in enumerate(order):
        remap[old] = new
    ids = remap[ids]
    sizes = sizes[order]
    names = [f"A{j + 1:02d}" for j in range(len(order))]
    if prev and prev_centres is not None and len(prev_centres):
        names = _stable_ids(C, np.asarray(prev_centres, dtype=np.float32), [a.id for a in prev])
    arch = [Archetype(id=names[j], size=int(sizes[j]), created=created) for j in range(len(order))]
    return arch, C, ids


def _stable_ids(C: np.ndarray, P: np.ndarray, prev_ids: Sequence[str]) -> list[str]:
    sims = (C.astype(np.float64) @ P.astype(np.float64).T) if len(P) else np.zeros((len(C), 0))
    pairs = sorted(((-float(sims[i, j]), i, j) for i in range(len(C)) for j in range(len(P))
                    if sims[i, j] >= 0.8))
    names: list[str | None] = [None] * len(C)
    used = set()
    for _s, i, j in pairs:
        if names[i] is None and j not in used:
            names[i] = prev_ids[j]
            used.add(j)
    nums = [int(x[1:]) for x in prev_ids if x[1:].isdigit()]
    nxt = max(nums, default=0) + 1
    for i in range(len(C)):
        if names[i] is None:
            names[i] = f"A{nxt:02d}"
            nxt += 1
    return names  # type: ignore[return-value]


# ------------------------------------------------------------------------------------ labels

class LabelAcc:
    """Per-archetype document frequencies of bounded-vocabulary tokens, exemplars and top
    patterns: integer counts that add across partitions, and exact top-k lists."""

    def __init__(self, k: int) -> None:
        self.k = k
        self.n = [0] * k
        self.df: list[dict[str, int]] = [dict() for _ in range(k)]
        self.ex: list[list] = [[] for _ in range(k)]
        # entity -> its best exemplar item, for sample_entities: the best EXEMPLARS *distinct*
        # entities (the top exemplars are often one busy entity's sessions). Pruned to the best
        # _ENT_KEEP when it reaches 2 x _ENT_KEEP; still exact, since bests only improve and an
        # entity in the final top EXEMPLARS never has _ENT_KEEP better entities ahead of it.
        self.ents: list[dict[str, tuple]] = [dict() for _ in range(k)]
        self.pat: list[dict[str, int]] = [dict() for _ in range(k)]

    def add(self, a: int, tokens: Iterable[str], sim: float, start: float, entity: str,
            sid: str, top_pattern: str) -> None:
        if a < 0:
            return
        self.n[a] += 1
        d = self.df[a]
        for t in tokens:
            if t.startswith(LABEL_PREFIXES):
                d[t] = d.get(t, 0) + 1
        item = (-round(float(sim), 6), start, entity, sid)
        ex = self.ex[a]
        if len(ex) < EXEMPLARS:
            heapq.heappush(ex, _Rev(item))
        elif item < ex[0].v:
            heapq.heapreplace(ex, _Rev(item))
        be = self.ents[a]
        cur = be.get(entity)
        if cur is None or item < cur:
            be[entity] = item
            if len(be) >= 2 * _ENT_KEEP:
                keep = sorted(be.items(), key=lambda kv: kv[1])[:_ENT_KEEP]
                self.ents[a] = dict(keep)
        if top_pattern:
            self.pat[a][top_pattern] = self.pat[a].get(top_pattern, 0) + 1

    def apply(self, arch: list[Archetype]) -> None:
        k = len(arch)
        n_avg = sum(self.n) / max(k, 1)
        tot: dict[str, int] = {}
        for d in self.df:
            for t, c in d.items():
                tot[t] = tot.get(t, 0) + c
        for a, ar in enumerate(arch):
            na = max(self.n[a], 1)
            sc = sorted(((c / na * math.log(1 + n_avg / tot[t]), t) for t, c in self.df[a].items()),
                        key=lambda x: (-round(x[0], 9), x[1]))
            ar.label = [t for _s, t in sc[:LABEL_TOKENS]]
            ex = sorted(x.v for x in self.ex[a])
            ar.exemplars = [x[3] for x in ex]
            best = sorted(self.ents[a].items(), key=lambda kv: kv[1])[:EXEMPLARS]
            ar.sample_entities = [e for e, _it in best]
            if self.pat[a]:
                pid, c = min(self.pat[a].items(), key=lambda kv: (-kv[1], kv[0]))
                ar.pattern, ar.pattern_share = pid, round(c / na, 3)
            else:
                ar.pattern, ar.pattern_share = "", 0.0
            ar.size = self.n[a] or ar.size


class _Rev:
    """Max-heap wrapper for the exemplar top-k (keeps the k smallest items)."""
    __slots__ = ("v",)

    def __init__(self, v) -> None:
        self.v = v

    def __lt__(self, other: "_Rev") -> bool:
        return self.v > other.v


# ------------------------------------------------------------------------------ populations

class Populations:
    """Per archetype (plus the unassigned bucket, the last row) and day: HLLs of session ids
    and of cluster keys, p = 12. Updates are HLL unions, so they are idempotent."""

    def __init__(self, k: int, days: Sequence[str] = (), sess=None, keys=None) -> None:
        self.k = k
        self.days = list(days)
        A = k + 1
        if sess is None or sess.shape[0] != A:
            self.sess = np.zeros((A, len(self.days), 1 << HLL_P), dtype=np.uint8)
            self.keys = np.zeros((A, len(self.days), 1 << HLL_P), dtype=np.uint8)
        else:
            self.sess, self.keys = sess, keys

    def _day(self, day: str) -> int:
        if day in self.days:
            return self.days.index(day)
        self.days.append(day)
        order = sorted(range(len(self.days)), key=lambda i: self.days[i])
        z = np.zeros((self.k + 1, 1, 1 << HLL_P), dtype=np.uint8)
        self.sess = np.concatenate([self.sess, z], axis=1)[:, order]
        self.keys = np.concatenate([self.keys, z], axis=1)[:, order]
        self.days = [self.days[i] for i in order]
        if len(self.days) > MAX_DAYS:
            cut = len(self.days) - MAX_DAYS
            self.days = self.days[cut:]
            self.sess, self.keys = self.sess[:, cut:], self.keys[:, cut:]
        return self.days.index(day)

    def add(self, a: int, day: str, sid: str, ckey: str) -> None:
        row = a if a >= 0 else self.k
        d = self._day(day)
        for arr, h in ((self.sess, hash32(sid, 17)), (self.keys, hash32(ckey, 17))):
            i = h >> (32 - HLL_P)
            w = (h << HLL_P) & 0xFFFFFFFF
            rho = min((33 - w.bit_length()) if w else 33 - HLL_P, 33 - HLL_P)
            if rho > arr[row, d, i]:
                arr[row, d, i] = rho

    def count(self, a: int, day: str, keys: bool = False) -> int:
        if day not in self.days:
            return 0
        row = a if a >= 0 else self.k
        arr = self.keys if keys else self.sess
        h = HyperLogLog(HLL_P, arr[row, self.days.index(day)].tobytes())
        return 0 if h.is_empty() else h.estimate()


def jsd(p: Sequence[float], q: Sequence[float]) -> float:
    """Jensen-Shannon divergence (base 2) of two distributions given as counts, add-one
    smoothed."""
    P = np.asarray(p, dtype=np.float64) + 1.0
    Q = np.asarray(q, dtype=np.float64) + 1.0
    P /= P.sum()
    Q /= Q.sum()
    M = (P + Q) / 2

    def kl(a, b):
        return float(np.sum(a * np.log2(a / b)))
    return round(0.5 * kl(P, M) + 0.5 * kl(Q, M), 6)


def population_report(arch: Sequence[Archetype], pops: Populations, base_days: Sequence[str],
                      live_days: Sequence[str], live: dict, window: tuple[float, float] | None,
                      cfg: Config) -> dict:
    """archetypes[] (with status), vanished[], drift{} for the live window (section 13.5).
    `live` maps archetype index (-1 unassigned) -> [sessions, cluster keys (set or count)]."""
    k = len(arch)
    base_days = [d for d in base_days if d in pops.days]
    nb = max(len(base_days), 1)
    live_total = sum(v[0] for v in live.values())
    hours = 24.0
    if window:
        hours = max(1.0, (window[1] - window[0]) / 3600.0)
    base_counts = [[pops.count(a, d) for d in base_days] for a in range(k)]
    base_unassigned = [pops.count(-1, d) for d in base_days]
    base_tot = [sum(base_counts[a][i] for a in range(k)) + base_unassigned[i]
                for i in range(len(base_days))]
    out, vanished, drift_top = [], [], []
    for a, ar in enumerate(arch):
        shares = [base_counts[a][i] / base_tot[i] for i in range(len(base_days)) if base_tot[i]]
        share_base = sum(shares) / nb if shares else 0.0
        O = live.get(a, [0, 0])[0]
        E = share_base * live_total * min(hours, 24.0) / 24.0 if live_total else 0.0
        z = (O - E) / math.sqrt(E + 1.0)
        present = sum(1 for c in base_counts[a] if c > 0)
        last7 = base_counts[a][-7:]
        status = "stable"
        if abs(z) >= cfg.drift_z and max(O, E) >= cfg.drift_min_sessions:
            status = "drift_up" if z > 0 else "drift_down"
        if (sum(1 for c in last7 if c > 0) >= cfg.vanished_min_days
                and E >= cfg.vanished_min_sessions and O <= 0.05 * E and hours >= 20.0):
            status = "vanished"
        lk = live.get(a, [0, 0])[1]
        lk = len(lk) if isinstance(lk, (set, frozenset)) else int(lk)
        if ((present <= cfg.emerging_max_base_days or share_base < 1e-4) and O > 0
                and lk >= cfg.emerging_min_entities):
            status = "emerging"
        mean = sum(base_counts[a]) / nb
        series = [[d, c] for d, c in zip(base_days, base_counts[a])]
        series += [[d, pops.count(a, d)] for d in live_days if d not in base_days]
        row = {"id": ar.id, "label": list(ar.label), "pattern": ar.pattern,
               "pattern_share": ar.pattern_share, "sample_entities": list(ar.sample_entities),
               "live_sessions": int(O), "live_keys": lk, "base_daily_mean": round(mean, 3),
               "share_live": round(O / live_total, 6) if live_total else 0.0,
               "share_base": round(share_base, 6), "z": round(z, 3), "status": status,
               "days": series}
        out.append(row)
        if status == "vanished":
            vanished.append({"id": ar.id, "label": list(ar.label), "expected": round(E, 1),
                             "observed": int(O), "sample_entities": list(ar.sample_entities)})
        if status in ("drift_up", "drift_down"):
            drift_top.append({"id": ar.id, "z": round(z, 3), "observed": int(O),
                              "expected": round(E, 1)})
    base_mean = [sum(base_counts[a]) / nb for a in range(k)] + [sum(base_unassigned) / nb]
    live_vec = [live.get(a, [0, 0])[0] for a in range(k)] + [live.get(-1, [0, 0])[0]]
    drift_top.sort(key=lambda d: (-abs(d["z"]), d["id"]))
    return {"archetypes": out, "vanished": vanished,
            "drift": {"jsd": jsd(base_mean, live_vec) if k else 0.0, "top": drift_top[:10]}}


def archetype_dicts(arch: Sequence[Archetype]) -> list[dict]:
    return [asdict(a) for a in arch]
