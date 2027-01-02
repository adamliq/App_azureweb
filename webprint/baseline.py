"""Per-entity history for the novelty pillar (DESIGN.md section 9).

Per entity (a client IP, an API key, a user) we remember the routes, hosts, methods, UA
families, JA4s, networks, countries and API operations it used successfully, the UTC hours it
usually starts, the status classes it gets, and the size of its largest session. Store-wide we
remember how many entities use each route, UA family and JA4, so "the first client ever to call
this route" can be told from "a new client calling a popular route".

**Only successful requests become history** (the ``ok_*`` lists of a SessionAgg): a scan or a
stuffing run never makes an attacker's routes or networks normal for anyone.

**Bounded**, because per-IP entities run into the millions (neither sibling bounds this):

* a profile is not ten Python sets but one ``array('I')`` of vocabulary ids, each set's slice
  sorted (membership is a bisect), plus bit masks for the hours and status classes: about 250
  bytes a client;
* each set stops at ``profile_set_cap``; a full set is named in ``full`` and no longer used for
  novelty (a client that has used 512 routes is not novel on the 513th);
* idle entities are evicted after ``profile_ttl_days``, and at most ``profile_max_entities``
  are kept (oldest ``last_seen`` first), at the end of a build/extend/learn only;
* popularity remembers at most ``popularity_cap`` entities per key, as 32-bit hashes, for at
  most ``popularity_keys`` keys; the rest go to a count-min sketch that can only over-count,
  so it can only *suppress* a rarity signal, never invent one.
"""
from __future__ import annotations

import gzip
import io
import json
import sys
import zlib
from array import array
from bisect import bisect_left, insort
from collections.abc import Iterable
from pathlib import Path
from typing import TYPE_CHECKING

from . import jsonio
from .vectors import GZ_LEVEL
from .aggregate import SessionAgg, agg_group, site_via_counts

if TYPE_CHECKING:  # pragma: no cover
    from .config import Config

_intern = sys.intern

# The id-array sets, in slice order, and the SessionAgg list each one learns from.
_ARR_SETS = ("routes", "hosts", "methods", "ua_families", "ja4s", "nets", "countries", "apis")
_SOURCES = ("ok_routes", "ok_hosts", "ok_methods", "ok_ua_families", "ok_ja4s", "ok_nets",
            "ok_countries", "ok_apis")
_SETS = _ARR_SETS + ("hours", "status_classes")
_SET_NO = {n: i for i, n in enumerate(_ARR_SETS)}
_FULL_BIT = {n: 1 << i for i, n in enumerate(_SETS)}
STATUS_CLASSES = ("0", "1xx", "2xx", "3xx", "4xx", "5xx")
_SC_BIT = {c: 1 << i for i, c in enumerate(STATUS_CLASSES)}
PROFILE_SHARDS = 64            # profile files on disk: a fixed part of the state format
_EMPTY_OFFSETS = (0,) * (len(_ARR_SETS) + 1)
_POP_TABLES = ("route", "ua", "ja4")


def _gz_text(path: Path):
    """A gzip text writer with mtime 0, so a state file's bytes depend on its content only."""
    return io.TextIOWrapper(gzip.GzipFile(path, "wb", compresslevel=GZ_LEVEL, mtime=0),
                            encoding="utf-8")


def entity_hash(entity: str) -> int:
    """crc32 of the UTF-8 entity: stable across processes (never Python's salted hash())."""
    return zlib.crc32(entity.encode("utf-8"))


def start_hour(ts: float) -> int:
    return int(ts // 3600) % 24


# ------------------------------------------------------------------------------ vocabulary

class Vocab:
    """Append-only str <-> int for one set name; strings interned."""
    __slots__ = ("ids", "strs")

    def __init__(self, strs: Iterable[str] = ()) -> None:
        self.ids: dict[str, int] = {}
        self.strs: list[str] = []
        for s in strs:
            self.id(s)

    def id(self, s: str) -> int:
        i = self.ids.get(s)
        if i is None:
            s = _intern(s)
            i = self.ids[s] = len(self.strs)
            self.strs.append(s)
        return i

    def get(self, s: str) -> int | None:
        return self.ids.get(s)

    def str(self, i: int) -> str:
        return self.strs[i]

    def __len__(self) -> int:
        return len(self.strs)


# ------------------------------------------------------------------------------ profiles

class Profile:
    """One entity's history, compact (section 9). `ids` holds every array set's vocabulary ids,
    set after set, each slice sorted; `offsets[i]:offsets[i+1]` is set i's slice."""
    __slots__ = ("sessions", "first_seen", "last_seen", "max_requests", "max_bytes_out",
                 "hours", "status_classes", "full", "ids", "offsets", "group", "_vocab")

    def __init__(self, vocab: dict[str, Vocab], group: str = "") -> None:
        self.sessions = 0
        self.first_seen = 0.0
        self.last_seen = 0.0
        self.max_requests = 0
        self.max_bytes_out = 0
        self.hours = 0                  # bit h = UTC start hour h
        self.status_classes = 0         # bit per STATUS_CLASSES entry
        self.full = 0                   # bit per _SETS entry
        self.ids = array("I")
        self.offsets = _EMPTY_OFFSETS
        self.group = group
        self._vocab = vocab

    def _slice(self, i: int) -> tuple[int, int]:
        return self.offsets[i], self.offsets[i + 1]

    def has(self, name: str, value: str) -> bool:
        if name == "hours":
            try:
                return bool(self.hours >> int(value) & 1)
            except ValueError:
                return False
        if name == "status_classes":
            return bool(self.status_classes & _SC_BIT.get(value, 0))
        vid = self._vocab[name].get(value)
        if vid is None:
            return False
        lo, hi = self._slice(_SET_NO[name])
        j = bisect_left(self.ids, vid, lo, hi)
        return j < hi and self.ids[j] == vid

    def size(self, name: str) -> int:
        if name == "hours":
            return bin(self.hours).count("1")
        if name == "status_classes":
            return bin(self.status_classes).count("1")
        lo, hi = self._slice(_SET_NO[name])
        return hi - lo

    def set(self, name: str) -> frozenset[str]:
        if name == "hours":
            return frozenset(f"{h:02d}" for h in range(24) if self.hours >> h & 1)
        if name == "status_classes":
            return frozenset(c for c in STATUS_CLASSES if self.status_classes & _SC_BIT[c])
        v = self._vocab[name]
        lo, hi = self._slice(_SET_NO[name])
        return frozenset(v.str(i) for i in self.ids[lo:hi])

    def is_full(self, name: str) -> bool:
        return bool(self.full & _FULL_BIT[name])

    def _merge(self, adds: list[list[int]], cap: int) -> None:
        """Add vocabulary ids per array set (each list in the order values should be admitted);
        a set that reaches `cap` stops growing and is marked full."""
        ids = self.ids
        offs = self.offsets
        out = array("I")
        new_offs = [0]
        for i, extra in enumerate(adds):
            lo, hi = offs[i], offs[i + 1]
            cur = ids[lo:hi]
            if extra and not self.full & (1 << i):
                cur = list(cur)
                n = len(cur)
                for vid in extra:
                    j = bisect_left(cur, vid)
                    if j < n and cur[j] == vid:
                        continue
                    if n >= cap:
                        self.full |= 1 << i
                        break
                    cur.insert(j, vid)
                    n += 1
                out.extend(cur)
            else:
                out.extend(cur)
            new_offs.append(len(out))
        self.ids = out
        self.offsets = tuple(new_offs)


# ------------------------------------------------------------------------------ popularity

class LazyCountMin:
    """The popularity overflow sketch, created on first use (most estates never have
    popularity_keys distinct routes, and the sketch is 8 MB). sketch.CountMin when sketch.py
    provides one with add/estimate; otherwise a minimal local equivalent with the same
    semantics (saturating uint16 counters, seeded rows, only over-estimates)."""
    __slots__ = ("width", "depth", "seed", "cm")

    def __init__(self, width: int = 1 << 20, depth: int = 4, seed: int = 7) -> None:
        self.width, self.depth, self.seed = width, depth, seed
        self.cm = None

    def _make(self):
        if self.cm is None:
            cm = None
            try:
                from .sketch import CountMin
                cm = CountMin(self.width, self.depth, seed=self.seed)
                if not (hasattr(cm, "add") and hasattr(cm, "estimate") and hasattr(cm, "rows")):
                    cm = None
            except (ImportError, TypeError):
                cm = None
            self.cm = cm if cm is not None else _LocalCountMin(self.width, self.depth, self.seed)
        return self.cm

    def add(self, key: str, w: int = 1) -> None:
        self._make().add(key, w)

    def estimate(self, key: str) -> int:
        return self.cm.estimate(key) if self.cm is not None else 0

    @property
    def rows(self):
        return self.cm.rows if self.cm is not None else None

    def set_rows(self, rows) -> None:
        cm = self._make()
        if tuple(cm.rows.shape) == tuple(rows.shape):
            cm.rows[...] = rows


class _LocalCountMin:
    __slots__ = ("width", "depth", "seeds", "rows")

    def __init__(self, width: int, depth: int, seed: int = 7) -> None:
        import numpy as np
        self.width, self.depth = width, depth
        self.seeds = tuple((seed * 0x9E3779B1 + i * 0x85EBCA6B) & 0xFFFFFFFF for i in range(depth))
        self.rows = np.zeros((depth, width), dtype=np.uint16)

    def _cols(self, key: str):
        b = key.encode("utf-8")
        for i, s in enumerate(self.seeds):
            yield i, zlib.crc32(b, s) % self.width

    def add(self, key: str, w: int = 1) -> None:
        for i, c in self._cols(key):
            v = int(self.rows[i, c]) + w
            self.rows[i, c] = 65535 if v > 65535 else v

    def estimate(self, key: str) -> int:
        return min(int(self.rows[i, c]) for i, c in self._cols(key))


class PopularityTable:
    """key -> up to `cap` entity hashes in arrival order; at most `max_keys` keys exactly, the
    rest counted (first sightings per session) in a shared count-min sketch."""

    def __init__(self, name: str, cap: int, max_keys: int, cms=None) -> None:
        self.name = name
        self.cap = cap
        self.max_keys = max_keys
        self.table: dict[str, list[int]] = {}
        self.cms = cms
        self.overflow = 0

    def add(self, key: str, entity: str) -> None:
        lst = self.table.get(key)
        if lst is None:
            if len(self.table) >= self.max_keys:
                if self.cms is not None:
                    self.cms.add(f"{self.name}:{key}")
                self.overflow += 1
                return
            lst = self.table[_intern(key)] = []
        if len(lst) >= self.cap:
            return
        h = entity_hash(entity)
        if h not in lst:
            lst.append(h)

    def count(self, key: str, exclude: str = "") -> int:
        """Entities other than `exclude` using `key`; `cap` means 'at least that many'."""
        lst = self.table.get(key)
        if lst is None:
            if self.cms is not None and len(self.table) >= self.max_keys:
                return min(self.cap, self.cms.estimate(f"{self.name}:{key}"))
            return 0
        n = len(lst)
        if n >= self.cap:
            return self.cap
        return n - (1 if exclude and entity_hash(exclude) in lst else 0)

    def merge(self, other: "PopularityTable") -> None:
        for k, lst in other.table.items():
            mine = self.table.get(k)
            if mine is None:
                if len(self.table) >= self.max_keys:
                    self.overflow += 1
                    continue
                mine = self.table[k] = []
            for h in lst:
                if len(mine) >= self.cap:
                    break
                if h not in mine:
                    mine.append(h)

    def save(self, d: Path, prefix: str) -> None:
        import numpy as np
        keys = list(self.table)
        indptr = np.zeros(len(keys) + 1, dtype=np.int64)
        flat: list[int] = []
        for i, k in enumerate(keys):
            flat.extend(self.table[k])
            indptr[i + 1] = len(flat)
        with _gz_text(d / f"{prefix}_keys.json.gz") as fp:
            json.dump(keys, fp, separators=(",", ":"), ensure_ascii=False)
        np.save(d / f"{prefix}_indptr.npy", indptr)
        np.save(d / f"{prefix}_hashes.npy", np.asarray(flat, dtype=np.uint32))

    def load(self, d: Path, prefix: str) -> None:
        import numpy as np
        kp = d / f"{prefix}_keys.json.gz"
        if not kp.exists():
            return
        with gzip.open(kp, "rt", encoding="utf-8") as fp:
            keys = json.load(fp)
        indptr = np.load(d / f"{prefix}_indptr.npy")
        hashes = np.load(d / f"{prefix}_hashes.npy").tolist()
        self.table = {_intern(k): hashes[int(indptr[i]):int(indptr[i + 1])]
                      for i, k in enumerate(keys)}


class FirstUse:
    """As-of popularity for in-order baselines run in parallel (section 2.3.5): per table and
    key, the first `cap` (start, entity) first uses, merged from the partitions.
    count(table, key, before, exclude) is what a sequential ProfileStore would have answered at
    the session `before` = (start, entity). Keys beyond `max_keys` (by first use) are answered
    from the entries alone (documented approximation: the sequential run would use its
    count-min sketch there, which can only be higher)."""

    def __init__(self, cap: int, max_keys: int = 1_000_000) -> None:
        self.cap = cap
        self.max_keys = max_keys
        self.tables: dict[str, dict[str, list[tuple[float, str]]]] = {t: {} for t in _POP_TABLES}

    def add(self, table: str, key: str, start: float, entity: str) -> None:
        lst = self.tables[table].setdefault(key, [])
        item = (start, entity)
        if len(lst) >= self.cap and item >= lst[-1]:
            return
        for i, (s, e) in enumerate(lst):
            if e == entity:
                if item < (s, e):
                    del lst[i]
                    break
                return
        insort(lst, item)
        if len(lst) > self.cap:
            lst.pop()

    def count(self, table: str, key: str, before: tuple[float, str], exclude: str = "") -> int:
        lst = self.tables[table].get(key)
        if not lst:
            return 0
        n = bisect_left(lst, before)
        if n >= self.cap:
            return self.cap
        return n - sum(1 for _, e in lst[:n] if e == exclude)

    def merge(self, other: "FirstUse") -> None:
        for t, keys in other.tables.items():
            for k, lst in keys.items():
                for s, e in lst:
                    self.add(t, k, s, e)

    @classmethod
    def from_aggs(cls, aggs: Iterable[SessionAgg], cfg: "Config") -> "FirstUse":
        fu = cls(cfg.popularity_cap, cfg.popularity_keys)
        for a in aggs:
            if a.kind not in ("ip", "key", "user"):
                continue
            for t, k in _pop_keys(a):
                fu.add(t, k, a.start, a.entity)
        return fu


def _pop_keys(agg: SessionAgg) -> list[tuple[str, str]]:
    """(table, key) of every global popularity key a session contributes."""
    routes = sorted({r.split("|", 1)[1] for r in agg.ok_routes if "|" in r})
    return ([("route", r) for r in routes] + [("ua", u) for u in agg.ok_ua_families]
            + [("ja4", j) for j in agg.ok_ja4s])


# ------------------------------------------------------------------------------ the store

class ProfileStore:
    def __init__(self, cfg: "Config") -> None:
        self.cfg = cfg
        self.profiles: dict[str, Profile] = {}
        self.vocab: dict[str, Vocab] = {n: Vocab() for n in _ARR_SETS}
        self.cms = LazyCountMin(1 << 20, 4, cfg.seed)
        cap, keys = cfg.popularity_cap, cfg.popularity_keys
        self.route_entities = PopularityTable("route", cap, keys, self.cms)
        self.ua_entities = PopularityTable("ua", cap, keys, self.cms)
        self.ja4_entities = PopularityTable("ja4", cap, keys, self.cms)
        self.site_via: dict[str, list[int]] = {}
        self.window_start: float | None = None
        self._evicted = False

    def _table(self, name: str) -> PopularityTable:
        return {"route": self.route_entities, "ua": self.ua_entities,
                "ja4": self.ja4_entities}[name]

    def get(self, entity: str) -> Profile | None:
        return self.profiles.get(entity)

    def __len__(self) -> int:
        return len(self.profiles)

    def established(self, ts: float) -> bool:
        """True once the store has warmup_days of history before ts. Until then a route or UA
        new to the store most likely existed before the baseline began."""
        return (self.window_start is not None
                and ts - self.window_start >= self.cfg.warmup_days * 86400.0)

    def update(self, agg: SessionAgg) -> None:
        """Counters always; hours and sets from the ok_* lists only. Global popularity from the
        ok lists of ip/key/user sessions. net: and origin: sessions update only site_via and
        their counters: they never build per-entity novelty history."""
        if self.window_start is None or agg.start < self.window_start:
            self.window_start = agg.start
        for site, via, total in site_via_counts(agg):
            sv = self.site_via.setdefault(site, [0, 0])
            sv[0] += via
            sv[1] += total
        p = self.profiles.get(agg.entity)
        if p is None:
            p = self.profiles[agg.entity] = Profile(self.vocab, _intern(agg_group(agg, self.cfg)))
            p.first_seen = agg.start
        p.sessions += 1
        if agg.start < p.first_seen:
            p.first_seen = agg.start
        if agg.end > p.last_seen:
            p.last_seen = agg.end
        if agg.requests > p.max_requests:
            p.max_requests = agg.requests
        if agg.bytes_out > p.max_bytes_out:
            p.max_bytes_out = agg.bytes_out
        if agg.kind not in ("ip", "key", "user") or not agg.last_ok:
            return
        p.hours |= 1 << start_hour(agg.start)
        for c in agg.ok_status_classes:
            p.status_classes |= _SC_BIT.get(c, 0)
        adds = []
        for name, src in zip(_ARR_SETS, _SOURCES):
            v = self.vocab[name]
            adds.append([v.id(x) for x in getattr(agg, src)])
        p._merge(adds, self.cfg.profile_set_cap)
        for t, k in _pop_keys(agg):
            self._table(t).add(k, agg.entity)

    def popularity(self, table: str, key: str, exclude: str = "") -> int:
        """Entities other than `exclude` using a route ("METHOD route"), UA family or JA4;
        popularity_cap means 'at least that many'."""
        return self._table(table).count(key, exclude)

    def fronted(self, site: str) -> bool:
        """The site must only be reached through the front tier: configured, or learned (at
        least fronted_min_requests requests, fronted_share of them via Front Door / APIM)."""
        cfg = self.cfg
        if site in cfg.fronted_sites:
            return True
        sv = self.site_via.get(site)
        return bool(sv) and sv[1] >= cfg.fronted_min_requests and sv[0] >= cfg.fronted_share * sv[1]

    def evict(self, now: float) -> int:
        """Drop profiles idle more than profile_ttl_days before `now`, then the oldest last_seen
        (ties: entity) above profile_max_entities. Called only at the end of build / extend /
        learn, never in the middle of a run (section 2.6)."""
        cut = now - self.cfg.profile_ttl_days * 86400.0
        gone = [e for e, p in self.profiles.items() if p.last_seen < cut]
        for e in gone:
            del self.profiles[e]
        extra = len(self.profiles) - self.cfg.profile_max_entities
        if extra > 0:
            order = sorted(self.profiles.items(), key=lambda kv: (kv[1].last_seen, kv[0]))
            for e, _ in order[:extra]:
                del self.profiles[e]
            gone.extend(e for e, _ in order[:extra])
        if gone:
            self._evicted = True
        return len(gone)

    def merge(self, other: "ProfileStore") -> None:
        """Partition results: entities are disjoint. The other store's vocabulary ids are
        mapped into this store's."""
        maps = {n: [self.vocab[n].id(s) for s in other.vocab[n].strs] for n in _ARR_SETS}
        for e in sorted(other.profiles):
            q = other.profiles[e]
            p = Profile(self.vocab, q.group)
            for s in ("sessions", "first_seen", "last_seen", "max_requests", "max_bytes_out",
                      "hours", "status_classes", "full"):
                setattr(p, s, getattr(q, s))
            adds = []
            for i, n in enumerate(_ARR_SETS):
                lo, hi = q.offsets[i], q.offsets[i + 1]
                adds.append(sorted(maps[n][x] for x in q.ids[lo:hi]))
            full = p.full
            p.full = 0              # _merge skips a full set: its members are copied all the same
            p._merge(adds, 1 << 30)
            p.full = full
            self.profiles[e] = p
        for t in _POP_TABLES:
            self._table(t).merge(other._table(t))
        for site, (v, tot) in other.site_via.items():
            sv = self.site_via.setdefault(site, [0, 0])
            sv[0] += v
            sv[1] += tot
        if other.window_start is not None and (self.window_start is None
                                               or other.window_start < self.window_start):
            self.window_start = other.window_start

    def _rebuild_popularity(self) -> None:
        """After evictions: the popularity tables from the surviving profiles, in entity order."""
        cap, keys = self.cfg.popularity_cap, self.cfg.popularity_keys
        self.cms = LazyCountMin(1 << 20, 4, self.cfg.seed)
        self.route_entities = PopularityTable("route", cap, keys, self.cms)
        self.ua_entities = PopularityTable("ua", cap, keys, self.cms)
        self.ja4_entities = PopularityTable("ja4", cap, keys, self.cms)
        for e in sorted(self.profiles):
            p = self.profiles[e]
            routes = sorted({r.split("|", 1)[1] for r in p.set("routes") if "|" in r})
            for r in routes:
                self.route_entities.add(r, e)
            for u in sorted(p.set("ua_families")):
                self.ua_entities.add(u, e)
            for j in sorted(p.set("ja4s")):
                self.ja4_entities.add(j, e)
        self._evicted = False

    # -- persistence (section 9 / 12.2)
    def save(self, d: Path) -> None:
        """profiles/: vocab.json.gz (only the values still used, sorted, so ids are compact and
        the bytes deterministic), pNN.jsonl.gz by crc32(group) % 64 with one entity per line in
        entity order, site_via.json, meta.json, popularity tables as .npy."""
        import numpy as np
        d = Path(d)
        d.mkdir(parents=True, exist_ok=True)
        if self._evicted:
            self._rebuild_popularity()
        used = {n: set() for n in _ARR_SETS}
        for p in self.profiles.values():
            for i, n in enumerate(_ARR_SETS):
                used[n].update(p.ids[p.offsets[i]:p.offsets[i + 1]])
        new_strs = {n: sorted(self.vocab[n].strs[i] for i in used[n]) for n in _ARR_SETS}
        remap = {n: {self.vocab[n].ids[s]: j for j, s in enumerate(new_strs[n])} for n in _ARR_SETS}
        with _gz_text(d / "vocab.json.gz") as fp:
            fp.write(json.dumps(new_strs, sort_keys=True, separators=(",", ":"), ensure_ascii=False))
        shards: list[list[str]] = [[] for _ in range(PROFILE_SHARDS)]
        for e in sorted(self.profiles):
            p = self.profiles[e]
            sets = {}
            for i, n in enumerate(_ARR_SETS):
                lo, hi = p.offsets[i], p.offsets[i + 1]
                if hi > lo:
                    sets[n] = sorted(remap[n][x] for x in p.ids[lo:hi])
            row = [e, p.sessions, p.first_seen, p.last_seen, p.max_requests, p.max_bytes_out,
                   p.hours, p.status_classes, p.full, sets, p.group]
            shard = zlib.crc32((p.group or e).encode("utf-8")) % PROFILE_SHARDS
            shards[shard].append(json.dumps(row, sort_keys=True, separators=(",", ":"),
                                            ensure_ascii=False))
        for i, lines in enumerate(shards):
            # mtime=0 keeps the gzip bytes deterministic
            with open(d / f"p{i:02d}.jsonl.gz", "wb") as raw:
                with gzip.GzipFile(fileobj=raw, mode="wb", compresslevel=GZ_LEVEL,
                                   mtime=0) as gz:
                    gz.write(("\n".join(lines) + ("\n" if lines else "")).encode("utf-8"))
        (d / "site_via.json").write_text(json.dumps(self.site_via, sort_keys=True,
                                                    separators=(",", ":")))
        (d / "meta.json").write_text(json.dumps({"window_start": self.window_start,
                                                 "shards": PROFILE_SHARDS}, sort_keys=True))
        for t in _POP_TABLES:
            self._table(t).save(d, f"popularity_{t}")
        if self.cms.rows is not None:
            np.save(d / "popularity_cms.npy", np.asarray(self.cms.rows))

    @classmethod
    def load(cls, d: Path, cfg: "Config", *, partition: tuple[int, int] | None = None
             ) -> "ProfileStore":
        """partition=(p, n) keeps only entities whose group is in partition p of n; with
        n == PROFILE_SHARDS only one profile file is read."""
        import numpy as np
        d = Path(d)
        ps = cls(cfg)
        with gzip.open(d / "vocab.json.gz", "rt", encoding="utf-8") as fp:
            strs = json.load(fp)
        ps.vocab = {n: Vocab(strs.get(n, ())) for n in _ARR_SETS}
        files = range(PROFILE_SHARDS)
        if partition is not None and partition[1] == PROFILE_SHARDS:
            files = [partition[0]]
        for i in files:
            fp_path = d / f"p{i:02d}.jsonl.gz"
            if not fp_path.exists():
                continue
            # one shard is 1/64 of the profiles: read it whole and parse each line with
            # jsonio.loads (orjson when installed; the same objects as json.loads)
            with gzip.open(fp_path, "rb") as fp:
                data = fp.read()
            for line in data.split(b"\n"):
                if not line.strip():
                    continue
                (e, sessions, first, last, maxr, maxb, hours, scs, full, sets,
                 group) = jsonio.loads(line)
                if partition is not None and partition[1] != PROFILE_SHARDS:
                    if zlib.crc32((group or e).encode("utf-8")) % partition[1] != partition[0]:
                        continue
                p = Profile(ps.vocab, _intern(group))
                p.sessions, p.first_seen, p.last_seen = sessions, first, last
                p.max_requests, p.max_bytes_out = maxr, maxb
                p.hours, p.status_classes = hours, scs
                ids = array("I")
                offs = [0]
                for n in _ARR_SETS:
                    ids.extend(sets.get(n, ()))
                    offs.append(len(ids))
                p.ids, p.offsets = ids, tuple(offs)
                p.full = full
                ps.profiles[_intern(e)] = p
        sv = d / "site_via.json"
        if sv.exists():
            ps.site_via = {k: list(v) for k, v in json.loads(sv.read_text()).items()}
        meta = d / "meta.json"
        if meta.exists():
            ps.window_start = json.loads(meta.read_text()).get("window_start")
        for t in _POP_TABLES:
            ps._table(t).load(d, f"popularity_{t}")
        cms_path = d / "popularity_cms.npy"
        if cms_path.exists():
            ps.cms.set_rows(np.load(cms_path))
        return ps
