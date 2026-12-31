"""Bounded, mergeable summaries for the pattern layers (DESIGN.md section 13.3).

Everything here is approximate in a documented way and *deterministic*: every hash is seeded
and stable across processes (crc32 of UTF-8, then murmur3's fmix32 finaliser, the recipe of
``embed.token_hash``; never Python's salted ``hash()``), every tie is broken by key, and every
merge is either exact or order-free:

* ``SpaceSaving`` - heavy hitters with at most ``capacity`` counters (Metwally et al.). Exact
  while the number of distinct keys is at most the capacity. Not mergeable under truncation,
  so the engine routes each key to exactly one sketch instead of merging.
* ``CountMin`` - over-estimating counts in a fixed table; merge is element-wise addition.
* ``HyperLogLog`` - distinct counts; merge is element-wise max, which is idempotent (adding the
  same session twice changes nothing), the property that makes pattern-state updates
  idempotent (section 13.10).
* ``KMV`` - k minimum values: a distinct-count estimate that also unions.
* ``top_k_merge`` / ``fixed_sum`` - exact top-k under a total order and exact float sums
  (fixed point), both independent of how the input was split.

This module imports nothing from the package; NumPy is used where it is available (it is the
one hard dependency, but the module stays importable without it for the pure tests).
"""
from __future__ import annotations

import heapq
import math
import zlib
from functools import lru_cache
from itertools import chain
from typing import Any, Iterable, Sequence

try:  # pragma: no cover - depends on the interpreter
    import numpy as np
except ImportError:  # pragma: no cover
    np = None

M32 = 0xFFFFFFFF
HASH_CACHE = 1 << 18


def fmix32(h: int) -> int:
    """murmur3's 32-bit finaliser (embed.token_hash's last step)."""
    h &= M32
    h ^= h >> 16
    h = (h * 0x85EBCA6B) & M32
    h ^= h >> 13
    h = (h * 0xC2B2AE35) & M32
    h ^= h >> 16
    return h


@lru_cache(maxsize=HASH_CACHE)
def hash32(s: str, seed: int = 0) -> int:
    """Stable 32-bit hash of a string: fmix32(crc32(UTF-8) ^ seed-mix). Memoised: session ids,
    entities and motifs are hashed once per process however often they are counted."""
    return fmix32(zlib.crc32(s.encode("utf-8", "surrogatepass")) ^ ((seed * 0x9E3779B1) & M32))


def hash32_raw(s: str, seed: int = 0) -> int:
    """hash32 without the memo (DESIGN.md 30, review R1): for per-request strings that must
    not be kept alive by a cache (the payload shape and raw-form class strings)."""
    return fmix32(zlib.crc32(s.encode("utf-8", "surrogatepass")) ^ ((seed * 0x9E3779B1) & M32))


def _key_hash(key: Any, seed: int) -> int:
    if type(key) is int:
        return fmix32((key ^ (seed * 0x9E3779B1)) & M32 ^ (key >> 32))
    return hash32(str(key), seed)


# ------------------------------------------------------------------------- Space-Saving

class SpaceSaving:
    """Bounded heavy hitters. At most `capacity` counters; a new key replaces the counter with
    the smallest count (ties: the larger key), inheriting count + w and the evicted count as
    its error bound. Exact while the distinct keys seen are at most `capacity`.

    `attach` holds an optional per-counter payload (KMVs, examples); it follows the key and is
    dropped with it on eviction. Keys of one sketch must be mutually comparable (all ints or
    all strings)."""

    __slots__ = ("capacity", "counts", "errors", "attach", "evictions")

    def __init__(self, capacity: int) -> None:
        if capacity <= 0:
            raise ValueError("capacity must be positive")
        self.capacity = int(capacity)
        self.counts: dict = {}
        self.errors: dict = {}
        self.attach: dict = {}
        self.evictions = 0

    def __len__(self) -> int:
        return len(self.counts)

    def __contains__(self, key) -> bool:
        return key in self.counts

    def add(self, key, w: int = 1) -> tuple | None:
        """Count `key` with weight w; returns the evicted (key, count) or None."""
        c = self.counts
        n = c.get(key)
        if n is not None:
            c[key] = n + w
            return None
        if len(c) < self.capacity:
            c[key] = w
            return None
        # the victim: the smallest count, ties to the larger key (two short scans; capacity
        # is small per session, and new keys are rare once the heavy hitters are in)
        m = min(c.values())
        victim = max(k for k, v in c.items() if v == m)
        del c[victim]
        self.errors.pop(victim, None)
        self.attach.pop(victim, None)
        c[key] = m + w
        self.errors[key] = m
        self.evictions += 1
        return victim, m

    def count(self, key) -> int:
        return self.counts.get(key, 0)

    def error(self, key) -> int:
        return self.errors.get(key, 0)

    def top(self, k: int) -> list[tuple[Any, int, int]]:
        """[(key, count, error)] sorted by (-count, key), at most k."""
        items = heapq.nsmallest(k, self.counts.items(), key=lambda kv: (-kv[1], kv[0]))
        return [(key, n, self.errors.get(key, 0)) for key, n in items]


# ----------------------------------------------------------------------------- Count-min

class CountMin:
    """width x depth saturating counters with seeded rows. Only over-estimates. Merge is
    element-wise addition (saturating), exact and order-free."""

    __slots__ = ("width", "depth", "table", "dtype", "cap")

    def __init__(self, width: int = 1 << 20, depth: int = 4, dtype: str = "uint16") -> None:
        if np is None:  # pragma: no cover
            raise ImportError("CountMin needs numpy")
        self.width, self.depth, self.dtype = int(width), int(depth), dtype
        self.table = np.zeros((self.depth, self.width), dtype=dtype)
        self.cap = int(np.iinfo(dtype).max)

    def _cols(self, key) -> list[int]:
        return [_key_hash(key, 101 + d) % self.width for d in range(self.depth)]

    def add(self, key, w: int = 1) -> None:
        t = self.table
        for d, j in enumerate(self._cols(key)):
            v = int(t[d, j]) + w
            t[d, j] = v if v < self.cap else self.cap

    def add_many(self, keys: Iterable, w: int = 1) -> None:
        for k in keys:
            self.add(k, w)

    def estimate(self, key) -> int:
        t = self.table
        return min(int(t[d, j]) for d, j in enumerate(self._cols(key)))

    def merge(self, other: "CountMin") -> None:
        if (other.width, other.depth) != (self.width, self.depth):
            raise ValueError("count-min shapes differ")
        s = self.table.astype(np.uint64) + other.table.astype(np.uint64)
        np.minimum(s, self.cap, out=s)
        self.table = s.astype(self.dtype)


# --------------------------------------------------------------------------- HyperLogLog

def _hll_alpha(m: int) -> float:
    if m == 16:
        return 0.673
    if m == 32:
        return 0.697
    if m == 64:
        return 0.709
    return 0.7213 / (1.0 + 1.079 / m)


class HyperLogLog:
    """Distinct counts in 2^p uint8 registers (p = 4..16). add() takes a 32-bit hash. Merge is
    element-wise max: order-free and idempotent."""

    __slots__ = ("p", "m", "reg")

    def __init__(self, p: int = 12, reg: bytearray | None = None) -> None:
        if not 4 <= p <= 16:
            raise ValueError("p must be 4..16")
        self.p, self.m = p, 1 << p
        self.reg = bytearray(self.m) if reg is None else bytearray(reg)

    def add(self, h: int) -> None:
        p = self.p
        h &= M32
        i = h >> (32 - p)
        w = (h << p) & M32
        rho = (33 - w.bit_length()) if w else (33 - p)
        rho = min(rho, 33 - p)
        if rho > self.reg[i]:
            self.reg[i] = rho

    def add_str(self, s: str) -> None:
        self.add(hash32(s, 17))

    def merge(self, other: "HyperLogLog") -> None:
        if other.p != self.p:
            raise ValueError("HyperLogLog precisions differ")
        if np is not None:
            a = np.frombuffer(self.reg, dtype=np.uint8)
            b = np.frombuffer(other.reg, dtype=np.uint8)
            self.reg = bytearray(np.maximum(a, b).tobytes())
        else:  # pragma: no cover
            self.reg = bytearray(max(x, y) for x, y in zip(self.reg, other.reg))

    def count(self) -> float:
        m = self.m
        if np is not None:
            r = np.frombuffer(self.reg, dtype=np.uint8).astype(np.float64)
            z = float(np.sum(np.exp2(-r)))
            zeros = int(np.count_nonzero(r == 0))
        else:  # pragma: no cover
            z = math.fsum(2.0 ** -x for x in self.reg)
            zeros = self.reg.count(0)
        e = _hll_alpha(m) * m * m / z
        if e <= 2.5 * m and zeros:
            e = m * math.log(m / zeros)          # linear counting for small cardinalities
        return e

    def estimate(self) -> int:
        return int(round(self.count()))

    def copy(self) -> "HyperLogLog":
        return HyperLogLog(self.p, self.reg)

    def is_empty(self) -> bool:
        return not any(self.reg)


# ------------------------------------------------------------------------------------ KMV

class KMV:
    """The k minimum distinct 32-bit hashes. estimate() is exact below k; union keeps the k
    smallest of both (order-free)."""

    __slots__ = ("k", "vals", "_set")

    def __init__(self, k: int = 32) -> None:
        self.k = k
        self.vals: list[int] = []        # a max-heap of the k smallest, as negatives
        self._set: set[int] = set()

    def add(self, h: int) -> None:
        h &= M32
        if h in self._set:
            return
        if len(self.vals) < self.k:
            heapq.heappush(self.vals, -h)
            self._set.add(h)
        elif h < -self.vals[0]:
            old = -heapq.heapreplace(self.vals, -h)
            self._set.discard(old)
            self._set.add(h)

    def union(self, other: "KMV") -> None:
        for v in other.vals:
            self.add(-v)

    def estimate(self) -> int:
        n = len(self.vals)
        if n < self.k:
            return n
        kth = -self.vals[0]
        return int(round((self.k - 1) * (M32 + 1) / max(kth, 1)))

    def sorted(self) -> list[int]:
        return sorted(-v for v in self.vals)


# ----------------------------------------------------------------------- exact helpers

def top_k_merge(parts: Iterable[Sequence], k: int, key) -> list:
    """Exact top-k (smallest by `key`, a total order) of the union of several lists: the same
    answer however the input was split, so it can combine per-partition top-k lists."""
    return heapq.nsmallest(k, chain.from_iterable(parts), key=key)


def fixed_sum(rows, scale: int = 1 << 24):
    """Sum of float rows as int64 fixed point (round(x * scale)): exact and independent of
    order and partitioning. `rows` is an iterable of equal-length float arrays (or one 2-D
    array). Returns an int64 array; divide by `scale` for the float sum."""
    if np is None:  # pragma: no cover
        raise ImportError("fixed_sum needs numpy")
    acc = None
    if hasattr(rows, "ndim") and rows.ndim == 2:
        rows = [rows]
    for r in rows:
        a = np.asarray(r, dtype=np.float64)
        q = np.rint(a * scale).astype(np.int64)
        if q.ndim == 2:
            q = q.sum(axis=0, dtype=np.int64)
        acc = q if acc is None else acc + q
    return acc
