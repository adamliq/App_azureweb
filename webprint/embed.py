"""Fingerprint tokens -> sparse vector, with the signed hashing trick.

Local, dependency-free and deterministic: no session data leaves the box, which matters for
web logs full of client IPs and URLs. Each weighted token is hashed (FNV-1a 32 over UTF-8, then
murmur3's fmix32 finaliser, entraprint verbatim) to a slot ``h % dim`` and a sign (``+1`` when
the top bit is set), the weights are summed per slot in float64 in sorted token order, and the
row is L2-normalised to float32 (``vectors.normalise``). The same hash in JavaScript (Math.imul)
gives the same vectors, so a browser can embed on its own.

Tokens in ``fingerprint.STOP_TOKENS`` (near-universal: ``status:2xx``, ``route:GET /``...) and
in the learned stop-list are skipped: they add nothing to similarity and make the store's
posting lists explode (DESIGN.md section 11.2).

Sessions number in the millions, so the per-token work is cached: ``token_hash`` and the
(slot, sign) pair of each token are memoised (tokens repeat across sessions), and
``embed_csr`` writes a block of rows straight into CSR arrays without building dicts the
caller would only throw away.
"""
from __future__ import annotations

from array import array
from functools import lru_cache
from typing import TYPE_CHECKING, Iterable, Sequence

from . import vectors
from .vectors import SparseRow

if TYPE_CHECKING:  # pragma: no cover
    from .fingerprint import Fingerprint

TOKEN_CACHE = 1 << 18


@lru_cache(maxsize=TOKEN_CACHE)
def token_hash(token: str) -> int:
    """FNV-1a 32-bit over UTF-8, then the murmur3 fmix32 finaliser (entraprint verbatim).
    Trivial to reproduce bit for bit in JavaScript with Math.imul."""
    h = 0x811C9DC5
    for b in token.encode("utf-8"):
        h ^= b
        h = (h * 0x01000193) & 0xFFFFFFFF
    h ^= h >> 16
    h = (h * 0x85EBCA6B) & 0xFFFFFFFF
    h ^= h >> 13
    h = (h * 0xC2B2AE35) & 0xFFFFFFFF
    h ^= h >> 16
    return h


@lru_cache(maxsize=TOKEN_CACHE)
def _slot(token: str, dim: int) -> tuple[int, float]:
    h = token_hash(token)
    return h % dim, (1.0 if h >> 31 else -1.0)


def _hard_stop() -> frozenset[str]:
    """fingerprint.STOP_TOKENS, imported on first use (embed needs fingerprint for that list
    only; importing it lazily keeps embed cheap to import in pool workers)."""
    from .fingerprint import STOP_TOKENS
    return frozenset(STOP_TOKENS)


class HashingEmbedder:
    """Signed hashing embedder producing L2-normalised sparse rows (DESIGN.md section 11.3)."""

    name = "hashing"

    def __init__(self, dim: int = 2048, stop: Iterable[str] = ()) -> None:
        if dim <= 0:
            raise ValueError("dim must be positive")
        self.dim = dim
        self.learned_stop = frozenset(stop)
        self.stop = _hard_stop() | self.learned_stop
        # token -> (slot, sign), or None for a stopped token: one dict probe per token on the
        # hot path. Bounded: cleared when it reaches TOKEN_CACHE entries.
        self._cache: dict[str, tuple[int, float] | None] = {}

    def _slot(self, tok: str) -> tuple[int, float] | None:
        if len(self._cache) >= TOKEN_CACHE:
            self._cache.clear()
        s = None if tok in self.stop else _slot(tok, self.dim)
        self._cache[tok] = s
        return s

    def _sums(self, tokens: dict[str, float]) -> dict[int, float]:
        """Weights summed per slot in float64, tokens in sorted order (a fixed order makes the
        sums bit-identical across processes and languages)."""
        acc: dict[int, float] = {}
        get = acc.get
        cache = self._cache
        for tok in sorted(tokens):
            s = cache.get(tok, False)
            if s is False:
                s = self._slot(tok)
            if s is None:
                continue
            j = s[0]
            acc[j] = get(j, 0.0) + s[1] * tokens[tok]
        return acc

    def embed_one(self, tokens: dict[str, float]) -> SparseRow:
        """One token bag -> {column: float32 value}, sorted by column, L2-normalised."""
        return vectors.normalise(self._sums(tokens))

    def embed(self, fps: Sequence["Fingerprint"]) -> list[SparseRow]:
        return [self.embed_one(fp.tokens) for fp in fps]

    def embed_csr(self, token_bags: Iterable[dict[str, float]]):
        """(indptr int64, indices int32, data float32) for a block of sessions, rows identical to
        embed_one's. NumPy arrays when NumPy is available, else array.array objects of the same
        types (the pure path)."""
        indptr = array("q", [0])
        indices = array("i")
        values: list[float] = []
        for bag in token_bags:
            row = vectors.normalise(self._sums(bag))
            indices.extend(row.keys())
            values.extend(row.values())
            indptr.append(len(indices))
        data = array("f", values)      # already float32-exact, so this is lossless
        if vectors.np is not None and vectors.NUMPY:
            np = vectors.np
            return (np.frombuffer(indptr, dtype=np.int64).copy(),
                    np.frombuffer(indices, dtype=np.int32).copy(),
                    np.frombuffer(data, dtype=np.float32).copy())
        return indptr, indices, data

