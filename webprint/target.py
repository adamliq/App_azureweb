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
# what a targeted run without a baseline (splunk/DESIGN.md 22.12) does not compare with past
# behaviour, in report.target.without_baseline
WITHOUT_BASELINE = ("outlier", "seen_before", "novelty", "rarity", "origin_bypass", "motif_novelty",
                    "extras_novelty", "learned_prototypes", "archetype", "campaign_history",
                    "completeness_baseline")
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


def target_params(items) -> list[str]:
    """The target of a job's progress params: the validated CIDRs only (a single address without
    its /32 or /128), never the text as typed; [] when any item is invalid (the job then fails).
    As targetParams in splunk/ui/src/engine/target.js; a string is split into items first."""
    cidrs, _, errors = parse_targets(split_items(items) if isinstance(items, str) else list(items))
    if errors:
        return []
    out = []
    for c in cidrs:
        host = "/128" if ":" in c else "/32"
        out.append(c[:-len(host)] if c.endswith(host) else c)
    return out

# ------------------------------------------------------------- Splunk context (DESIGN.md 28.3)

# Non-global networks for the Splunk context scope and the ip_intel feed (splunk/DESIGN.md
# 26.3): a fixed table rather than ipaddress.is_global, so the answer never changes with the
# Python version (and JS has the same table). The documentation ranges are deliberately absent.
CTX_NON_GLOBAL = tuple(ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "168.63.129.16/32",
    "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/4", "240.0.0.0/4",
    "::/128", "::1/128", "fc00::/7", "fe80::/10", "ff00::/8"))
CTX_RANGE_CIDRS = 64              # a dash range summarises to at most this many CIDRs
CTX_RANGE_REASONS = ("invalid", "mapped", "too_broad", "non_global", "too_many_cidrs")


def ctx_address(text) -> str | None:
    """The canonical text of one address (no prefix, port, brackets, zone or mapped form; no
    leading zeros), or None. Only this output (and CTX_IP_RE) ever reaches context SPL."""
    if not isinstance(text, str):
        return None
    item = text.strip(_WS)
    if not item or "/" in item:
        return None
    net, code = _parse_one(item, {4: 0, 6: 0})
    return None if code else str(net.network_address)


def non_global(net_or_addr) -> bool:
    """Whether an address or network overlaps CTX_NON_GLOBAL."""
    n = (ipaddress.ip_network(net_or_addr, strict=False) if isinstance(net_or_addr, str)
         else net_or_addr)
    return any(n.version == g.version and n.overlaps(g) for g in CTX_NON_GLOBAL)


def _dash_cidrs(text: str):
    a, _, b = text.partition("-")
    x, y = ctx_address(a), ctx_address(b)
    if x is None or y is None:
        return None, "invalid"
    ax, ay = ipaddress.ip_address(x), ipaddress.ip_address(y)
    if ax.version != ay.version or ay < ax:
        return None, "invalid"
    nets = list(ipaddress.summarize_address_range(ax, ay))
    if len(nets) > CTX_RANGE_CIDRS:
        return None, "too_many_cidrs"
    return nets, None


def ctx_range(text, min_prefix: Mapping[int, int]):
    """([(entry text, network)], None) or (None, reason) of one ip_intel range row: a CIDR
    (host bits masked), a dash range a-b (summarised to <= 64 CIDRs) or a single address
    (entry text without /32). Any CIDR under `min_prefix` or overlapping a non-global network
    rejects the whole row (reasons CTX_RANGE_REASONS)."""
    if not isinstance(text, str):
        return None, "invalid"
    item = text.strip(_WS)
    if not item:
        return None, "invalid"
    if "-" in item:
        nets, why = _dash_cidrs(item)
        if why:
            return None, why
    else:
        net, code = _parse_one(item, {4: 0, 6: 0})
        if code:
            return None, "mapped" if code == "mapped" else "invalid"
        nets = [net]
    out = []
    for n in nets:
        if n.prefixlen < min_prefix[n.version]:
            return None, "too_broad"
        if non_global(n):
            return None, "non_global"
        full = n.prefixlen == n.max_prefixlen
        out.append((str(n.network_address) if full else str(n), n))
    return out, None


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

    def report(self, stats: Mapping, lives, baseline: bool = True) -> dict:
        """report["target"] (splunk/DESIGN.md 22.6). baseline=False: a run without a baseline
        (22.12), which names what it did not compare in without_baseline."""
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
            "baseline": "used" if baseline else "none",
            "without_baseline": [] if baseline else list(WITHOUT_BASELINE),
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
           "PARTIAL", "WITHOUT_BASELINE", "ERROR_CODES", "MESSAGES", "TargetError", "Target", "split_items",
           "parse_targets", "target_params", "target_of"]
