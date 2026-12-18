"""Targeted runs: one client address or range (DESIGN.md section 24, splunk/DESIGN.md 22).

A targeted detect analyses only the sessions of the target's addresses against an existing
baseline. ``parse_targets`` is the one grammar both engines share (``splunk/ui/src/engine/
target.js`` is its port, checked by ``tests/fixtures/ir/vectors.json``): only the normalised
CIDR texts it produces ever reach a search.

The filter (``Target.keep``) runs on views, after correlation, where the batch plan emits a
joined request's views (``parallel._emit_views``). An ``ip:`` view names the client address
that the join and X-Forwarded-For trust rules resolved, so a forged header can neither pull
another client's requests in nor push the target's out.
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from typing import Iterable, Mapping

from .config import NetClassifier, strip_ip_port
from .route import FLAG_BIT

B_XFF = FLAG_BIT["xff_spoof"]

TARGET_VERSION = 1
MAX_TARGETS = 16
MAX_ITEM = 49
MIN_PREFIX = {4: 16, 6: 48}
SEARCH_MIN_PREFIX = {4: 8, 6: 32}
NOT_EVALUATED = ("cluster", "emerging", "vanished", "drift", "archetype_status", "learn")
PARTIAL = ("campaign", "motifs", "batch_popularity", "related", "waf_then_success",
           "distributed", "origin_join", "ips_population")
MESSAGES = {
    "empty": "no address given",
    "too_long": "longer than 49 characters",
    "chars": "only hex digits, '.', ':' and one '/' are allowed (no ports, brackets or zones)",
    "address": "not an IPv4 address (a.b.c.d, no leading zeros) or IPv6 address "
               "(no embedded dotted quad)",
    "prefix": "the prefix must be /0-/32 (IPv4) or /0-/128 (IPv6), with one '/'",
    "too_broad": "too broad: at least /16 (IPv4) or /48 (IPv6)",
    "too_many": "more than 16 addresses or ranges",
    "mapped": "an IPv4-mapped IPv6 address (::ffff:a.b.c.d): give the IPv4 address itself",
}
ERROR_CODES = ("empty", "too_long", "chars", "address", "prefix", "too_broad", "too_many", "mapped")

# ASCII whitespace only, so Python and JS split and trim alike (Unicode whitespace sets differ
# between the two; anything else is a `chars` error).
_WS = " \t\n\r\f\v"
_SPLIT = re.compile(r"[ \t\n\r\f\v,]+")
_CHARS = re.compile(r"[0-9A-Fa-f.:/]*")
_HEX4 = re.compile(r"[0-9A-Fa-f]{1,4}")
_DEC3 = re.compile(r"[0-9]{1,3}")
_BITS = {4: 32, 6: 128}


class TargetError(ValueError):
    """An invalid target; ``errors`` is ``[{"item", "code"}]`` in input order."""

    def __init__(self, errors: list[dict]) -> None:
        self.errors = list(errors)
        super().__init__("invalid target: " + "; ".join(
            f"{e['item']!r} ({e['code']})" for e in self.errors))


def split_items(text: str) -> list[str]:
    """A field of addresses separated by commas and (ASCII) whitespace; empty items dropped."""
    return [x for x in _SPLIT.split(text or "") if x]


def _v4_ok(s: str) -> bool:
    parts = s.split(".")
    if len(parts) != 4:
        return False
    for p in parts:
        if not _DEC3.fullmatch(p) or (len(p) > 1 and p[0] == "0") or int(p) > 255:
            return False
    return True


def _groups_ok(gs: list[str]) -> bool:
    return all(_HEX4.fullmatch(g) for g in gs)


def _v6_ok(s: str) -> bool:
    if "." in s:                       # an embedded dotted quad: str() changed in Python 3.13
        return False
    if "::" in s:
        head, tail = s.split("::", 1)
        if "::" in tail:
            return False
        hs = head.split(":") if head else []
        ts = tail.split(":") if tail else []
        return _groups_ok(hs) and _groups_ok(ts) and len(hs) + len(ts) <= 7
    gs = s.split(":")
    return len(gs) == 8 and _groups_ok(gs)


def _mapped_dotted(s: str) -> bool:
    """IPv6 text ending in a dotted quad whose value is IPv4-mapped (::ffff:1.2.3.4)."""
    head, _, tail = s.rpartition(":")
    if not head or not _v4_ok(tail):
        return False
    q = [int(x) for x in tail.split(".")]
    hexed = f"{head}:{q[0] * 256 + q[1]:x}:{q[2] * 256 + q[3]:x}"
    return _v6_ok(hexed) and ipaddress.IPv6Address(hexed).ipv4_mapped is not None


def _parse_one(item: str, min_prefix: Mapping[int, int], mapped_ok: bool = False):
    """(network, None) or (None, error code) for one trimmed, non-empty item. An IPv4-mapped
    IPv6 address (::ffff:0:0/96) is a `mapped` error unless ``mapped_ok`` (net keys): the
    searches and the engine key IPv4 clients by their IPv4 text."""
    if len(item) > MAX_ITEM:
        return None, "too_long"
    if not _CHARS.fullmatch(item):
        return None, "chars"
    if item.count("/") > 1:
        return None, "prefix"
    addr, slash, pre = item.partition("/")
    version = 6 if ":" in addr else 4
    if slash:
        if not _DEC3.fullmatch(pre) or int(pre) > _BITS[version]:
            return None, "prefix"
        plen = int(pre)
    else:
        plen = _BITS[version]
    if not (_v6_ok(addr) if version == 6 else _v4_ok(addr)):
        return None, ("mapped" if version == 6 and not mapped_ok and _mapped_dotted(addr)
                      else "address")
    net = ipaddress.ip_network(f"{addr}/{plen}", strict=False)
    if version == 6 and not mapped_ok and net.network_address.ipv4_mapped is not None:
        return None, "mapped"
    if plen < min_prefix[version]:
        return None, "too_broad"
    return net, None


def _sort_key(net) -> tuple:
    return (net.version, int(net.network_address), net.prefixlen)


def parse_targets(items: Iterable[str], min_prefix: Mapping[int, int] = MIN_PREFIX
                  ) -> tuple[list[str], list[str], list[dict]]:
    """(cidrs, query, errors) of a list of addresses or CIDRs (splunk/DESIGN.md 22.2)."""
    query: list[str] = []
    errors: list[dict] = []
    nets: dict[str, object] = {}
    for raw in items:
        item = str(raw).strip(_WS)
        if not item:
            continue
        query.append(item)
        net, code = _parse_one(item, min_prefix)
        if code is not None:
            errors.append({"item": item, "code": code})
            continue
        text = str(net)
        if text in nets:
            continue
        if len(nets) >= MAX_TARGETS:
            if not any(e["code"] == "too_many" for e in errors):
                errors.append({"item": item, "code": "too_many"})
            continue
        nets[text] = net
    if not query:
        errors.append({"item": "", "code": "empty"})
    cidrs = [str(n) for n in sorted(nets.values(), key=_sort_key)]
    return cidrs, query, errors


def _net_of(text: str):
    """An ip_network of a canonical "addr/prefix" key, or None (ASN keys, anything else)."""
    if "/" not in text:
        return None
    net, code = _parse_one(text, {4: 0, 6: 0}, mapped_ok=True)
    return net if code is None else None


@dataclass(frozen=True)
class Target:
    cidrs: tuple[str, ...]
    query: tuple[str, ...]
    window: tuple[float, float] | None = None
    _nc: NetClassifier = field(default=None, init=False, repr=False, compare=False)
    _nets: tuple = field(default=(), init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        object.__setattr__(self, "cidrs", tuple(self.cidrs))
        object.__setattr__(self, "query", tuple(self.query))
        if self.window is not None:
            object.__setattr__(self, "window", (float(self.window[0]), float(self.window[1])))
        object.__setattr__(self, "_nc", NetClassifier(self.cidrs))
        object.__setattr__(self, "_nets", tuple(ipaddress.ip_network(c) for c in self.cidrs))

    @classmethod
    def parse(cls, items: Iterable[str], window=None) -> "Target":
        if isinstance(items, str):
            items = split_items(items)
        cidrs, query, errors = parse_targets(items)
        if errors:
            raise TargetError(errors)
        return cls(tuple(cidrs), tuple(query), tuple(window) if window is not None else None)

    # ------------------------------------------------------------------ membership

    def contains(self, ip: str) -> bool:
        ip = strip_ip_port(ip)
        return bool(ip) and self._nc.contains(ip)

    def covers_net(self, key: str) -> bool:
        net = _net_of(key or "")
        if net is None:
            return False
        return any(net.version == c.version and net.subnet_of(c) for c in self._nets)

    def keep_entity(self, entity: str) -> bool:
        if entity.startswith("ip:"):
            return self.contains(entity[3:].split("|", 1)[0])
        if entity.startswith("net:"):
            return self.covers_net(entity[4:])
        return False

    def keep(self, view) -> bool:
        if view.kind == "ip" or view.kind == "net":
            return self.keep_entity(view.entity)
        return False

    def claims(self, r) -> bool:
        """A request not kept that names the target only through a claim the engine does not
        believe (a forged client IP or a spoofed X-Forwarded-For)."""
        return self.contains(r.client_ip) or bool(r.flags & B_XFF and self.contains(r.xff))

    # ---------------------------------------------------------------------- wire

    def payload(self) -> dict:
        return {"cidrs": list(self.cidrs), "query": list(self.query),
                "window": list(self.window) if self.window is not None else None}

    @classmethod
    def from_payload(cls, d: Mapping | None) -> "Target | None":
        if d is None:
            return None
        if isinstance(d, Target):
            return d
        w = d.get("window")
        return cls(tuple(d["cidrs"]), tuple(d.get("query") or ()), tuple(w) if w else None)

    def report(self, stats: Mapping, lives) -> dict:
        """report["target"] (splunk/DESIGN.md 22.6)."""
        from .engine import _iso
        lives = list(lives)
        return {
            "version": TARGET_VERSION,
            "query": list(self.query),
            "cidrs": list(self.cidrs),
            "window": ({"start": _iso(self.window[0]), "end": _iso(self.window[1])}
                       if self.window is not None else None),
            "requests": int(stats.get("target_requests", 0) or 0),
            "other_requests": int(stats.get("target_other_requests", 0) or 0),
            "claimed_requests": int(stats.get("target_claimed_requests", 0) or 0),
            "sessions": len(lives),
            "nets": sorted({x.entity for x in lives if x.kind == "net"}),
            "not_evaluated": list(NOT_EVALUATED),
            "partial": list(PARTIAL),
        }


_FROM_PAYLOAD: dict = {}


def target_of(p) -> Target | None:
    """A worker's Target from its payload, built once per process."""
    if p is None or isinstance(p, Target):
        return p
    key = (tuple(p["cidrs"]), tuple(p.get("query") or ()), tuple(p["window"]) if p.get("window") else None)
    t = _FROM_PAYLOAD.get(key)
    if t is None:
        if len(_FROM_PAYLOAD) > 8:
            _FROM_PAYLOAD.clear()
        t = _FROM_PAYLOAD[key] = Target.from_payload(p)
    return t


__all__ = ["TARGET_VERSION", "MAX_TARGETS", "MIN_PREFIX", "SEARCH_MIN_PREFIX", "NOT_EVALUATED",
           "PARTIAL", "ERROR_CODES", "MESSAGES", "TargetError", "Target", "split_items",
           "parse_targets", "target_of"]
