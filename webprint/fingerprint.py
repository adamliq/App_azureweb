"""Fingerprints: the Key Signals of one session, its summary text and its weighted tokens.

PLoB writes "Key Signals" first and the session summary after, so the embedding is dominated by
what is unusual about a session rather than by its everyday bulk. Webprint keeps that order: a
fingerprint is a list of signals in three pillars (novelty against the entity's own history,
pace, structure), the features the analyst and UI read, a text for the analyst, and a weighted
token bag for the embedder (DESIGN.md sections 10 and 11).

Hot path (section 2): `fingerprint_agg` runs once per session, millions of times a day. Checks
that need only counters run before those that walk edges, edges are walked once into a small
index, nothing touches the profiles or the aggregate (the function is pure), and the text is
built only when somebody reads `Fingerprint.text` (detection reads it for reported anomalies
only). `tokens_of` is separate so the FPRINT pass never builds text at all.
"""
from __future__ import annotations

import math
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timezone
from functools import lru_cache
from typing import TYPE_CHECKING, Iterable

from .config import (APIM_KEY_ERRORS, APIM_QUOTA_ERRORS, APIM_TOKEN_ERRORS, GOOD_BOTS,
                     WRITE_METHODS, NetClassifier, is_browser, is_scanner, is_scripted)
from .waf import ATTACK_GROUPS
from . import xmetrics

if TYPE_CHECKING:  # imports for annotations only; baseline imports aggregate, not us
    from .aggregate import Edge, SessionAgg
    from .baseline import FirstUse, ProfileStore
    from .config import Config

SEVERITY_WEIGHT = {1: 2.0, 2: 4.0, 3: 6.0}
KIND_NAMES = {"ip": "Client", "key": "API key", "user": "User", "net": "Network",
              "origin": "Origin"}
NOVELTY_KINDS = frozenset({"ip", "key", "user"})
OTHER = "(other)"

# Section 10.3, in table order. catalogue.SIGNAL_IDS and test_fingerprint key off this tuple.
SIGNAL_KINDS: tuple[str, ...] = (
    "new_client", "novel_route", "novel_host", "novel_api_operation", "novel_method",
    "novel_ua_family", "novel_ja4", "novel_network", "novel_country", "unusual_hour",
    "rare_route", "rare_ua", "rare_ja4",
    "machine_speed_crawl", "request_flood", "periodic_beacon", "failure_burst", "volume_spike",
    "path_enumeration", "sensitive_route_probe", "host_sweep", "waf_attack", "waf_bypass_success",
    "waf_rule_family_spread", "bot_manager", "credential_stuffing", "api_key_guessing",
    "token_abuse", "quota_exhaustion", "ip_churn_key", "id_enumeration", "large_response",
    "large_upload", "backend_errors", "scanner_ua", "scripted_client", "client_switch",
    "xff_mismatch", "sni_mismatch", "origin_bypass", "unusual_method", "tls_downgrade",
    "cache_bust", "payload_pattern", "distributed_scan", "distributed_stuffing",
    "waf_then_success", "threat_intel_ip", "agentic_tempo", "adaptive_mutation",
    "stage_progression", "aspnet_probe", "agent_ua", "cisa_ioc",
)
SIGNAL_BIT = {k: 1 << i for i, k in enumerate(SIGNAL_KINDS)}   # store's uint64 signal column
_ORDER = {k: i for i, k in enumerate(SIGNAL_KINDS)}

# Section 11.2: near-universal tokens that only lengthen posting lists.
STOP_TOKENS = frozenset({"status:2xx", "status:3xx", "route:GET /", "static", "cat:afd",
                         "b:404:0", "b:4xx:0", "b:5xx:0", "b:waf:0", "b:burst:0"})
# Learned stop-lists never stop these: they carry the signal direction of the vector.
NEVER_STOP_PREFIXES = ("sig:", "pillar:", "kind:", "waf:", "bot:")
HARD_MOTIF_STOP = frozenset({"R", "R+", "F"})
# 200-answer credential guessing (design 0.1.7 R33): POSTs to one login route, at least this
# many, every one at most LOGIN_REPEAT_IV_MAX s apart on average, the largest answer at most
# LOGIN_REPEAT_SIZE_PCT % of the mean
LOGIN_REPEAT_MIN = 30
LOGIN_REPEAT_IV_MAX = 10
LOGIN_REPEAT_SIZE_PCT = 105
MAX_TAGS_TOKENS = 10


@dataclass
class Signal:
    pillar: str        # "novelty" | "pace" | "structure"
    kind: str          # one of SIGNAL_KINDS
    severity: int      # 1 (weak) .. 3 (strong)
    text: str          # human-readable; goes into the fingerprint text
    details: list[str] = field(default_factory=list)   # display only
    tags: list[str] = field(default_factory=list)      # become tokens; lower-case, no spaces
    refs: list[str] = field(default_factory=list)      # extra catalogue ids beyond SIGNAL_IDS

    def to_dict(self) -> dict:
        return {"pillar": self.pillar, "kind": self.kind, "severity": self.severity,
                "text": self.text, "details": list(self.details), "tags": list(self.tags),
                "refs": list(self.refs)}

    @classmethod
    def from_dict(cls, d: dict) -> "Signal":
        return cls(d["pillar"], d["kind"], int(d["severity"]), d.get("text", ""),
                   list(d.get("details", ())), list(d.get("tags", ())), list(d.get("refs", ())))


class Fingerprint:
    """One session's fingerprint. `text` is built on first access from the features and
    signals (section 10.4) and cached; nothing else needs it."""

    __slots__ = ("session_id", "entity", "display", "kind", "start", "end", "features",
                 "signals", "tokens", "_text")

    def __init__(self, session_id: str, entity: str, display: str, kind: str, start: float,
                 end: float, features: dict, signals: list[Signal], tokens: dict[str, float],
                 text: str | None = None) -> None:
        self.session_id = session_id
        self.entity = entity
        self.display = display
        self.kind = kind
        self.start = start
        self.end = end
        self.features = features
        self.signals = signals
        self.tokens = tokens
        self._text = text

    @property
    def text(self) -> str:
        if self._text is None:
            self._text = render_text(self)
        return self._text

    @property
    def max_severity(self) -> int:
        return max((s.severity for s in self.signals), default=0)

    @property
    def signal_bits(self) -> int:
        b = 0
        for s in self.signals:
            b |= SIGNAL_BIT.get(s.kind, 0)
        return b

    def to_dict(self) -> dict:
        return {"session_id": self.session_id, "entity": self.entity, "display": self.display,
                "kind": self.kind, "start": self.start, "end": self.end,
                "features": self.features, "signals": [s.to_dict() for s in self.signals],
                "text": self.text, "tokens": self.tokens}

    @classmethod
    def from_dict(cls, d: dict) -> "Fingerprint":
        return cls(d["session_id"], d["entity"], d["display"], d["kind"], d["start"], d["end"],
                   d.get("features", {}), [Signal.from_dict(s) for s in d.get("signals", ())],
                   dict(d.get("tokens", {})), d.get("text"))


@dataclass
class BatchStats:
    """What the live batch itself says about popularity, so a page deployed today and visited by
    hundreds of new clients is not 'rare' for each of them. Counts are distinct entities and
    saturate at `cap` (popularity_cap); partitions hold disjoint entities, so counts add."""
    route_entities: dict[str, int] = field(default_factory=dict)  # "METHOD route" → entities
    ua_entities: dict[str, int] = field(default_factory=dict)
    cap: int = 64

    @classmethod
    def from_aggs(cls, aggs: Iterable["SessionAgg"], cap: int = 64) -> "BatchStats":
        acc = _BatchAcc(cap)
        for a in aggs:
            acc.add(a.kind, a.entity, _batch_routes(a), a.ok_ua_families)
        return acc.stats()

    def merge(self, other: "BatchStats") -> None:
        cap = self.cap
        for mine, theirs in ((self.route_entities, other.route_entities),
                             (self.ua_entities, other.ua_entities)):
            for k, n in theirs.items():
                mine[k] = min(cap, mine.get(k, 0) + n)

    def to_dict(self) -> dict:
        return {"route_entities": self.route_entities, "ua_entities": self.ua_entities,
                "cap": self.cap}

    @classmethod
    def from_dict(cls, d: dict) -> "BatchStats":
        return cls(dict(d.get("route_entities", {})), dict(d.get("ua_entities", {})),
                   int(d.get("cap", 64)))


def _batch_routes(a: "SessionAgg") -> tuple[str, ...]:
    return tuple(sorted({r.split("|", 1)[1] for r in a.ok_routes if "|" in r}))


class _BatchAcc:
    """Distinct-entity counting for BatchStats, bounded: each key keeps at most `cap` entity
    names, then only saturates. Used by from_aggs and by the REDUCE stage per partition."""

    __slots__ = ("cap", "routes", "uas")

    def __init__(self, cap: int) -> None:
        self.cap = cap
        self.routes: dict[str, set] = {}
        self.uas: dict[str, set] = {}

    def add(self, kind: str, entity: str, routes: Iterable[str], uas: Iterable[str]) -> None:
        if kind not in NOVELTY_KINDS:
            return
        cap = self.cap
        for table, keys in ((self.routes, routes), (self.uas, uas)):
            for k in keys:
                s = table.get(k)
                if s is None:
                    s = table[k] = set()
                if len(s) < cap:
                    s.add(entity)

    def stats(self) -> BatchStats:
        return BatchStats({k: len(v) for k, v in self.routes.items()},
                          {k: len(v) for k, v in self.uas.items()}, self.cap)


# ------------------------------------------------------------------------------- helpers

def qn(x: float) -> int:
    """Quantise a count: the largest 2**j - 1 <= x (1 → 1, 2 → 1, 3 → 3, 10 → 7, 100 → 63)."""
    n = int(x)
    if n <= 0:
        return 0
    return (1 << ((n + 1).bit_length() - 1)) - 1


def _bucket(x: float) -> str:
    return str(int(math.log2(max(0.0, x) + 1)))


@lru_cache(maxsize=65_536)
def _tag(s: str) -> str:
    return s.strip().lower().replace(" ", "_")


@lru_cache(maxsize=65_536)
def _route_tag(method: str, route: str) -> str:
    return _tag(f"{method}_{route}")


def _ip_of(entity: str) -> str:
    return entity[3:].split("|", 1)[0] if entity.startswith("ip:") else ""


def _pct(n: float, d: float) -> str:
    return f"{100.0 * n / d:.0f}%" if d else "0%"


def _more(xs: list[str], n: int = 3) -> str:
    head = ", ".join(xs[:n])
    return head + (f" (+{len(xs) - n} more)" if len(xs) > n else "")


def _fmt_time(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


_MOTIFS_TS: list = []


def _motifs_timing_shape():
    """motifs.timing_shape resolved once per process (None when motifs.py is absent); a failing
    import on every session cost about a quarter of fingerprint time."""
    if not _MOTIFS_TS:
        try:
            from .motifs import timing_shape as ts_
        except ImportError:
            ts_ = None
        _MOTIFS_TS.append(ts_)
    return _MOTIFS_TS[0]


def timing_shape(agg: "SessionAgg", cfg: "Config") -> str:
    """Section 13.2's session timing shape, first match wins. motifs.timing_shape is the owner;
    this local copy is used only while motifs.py is not importable, and follows the same
    rules."""
    ts_ = _motifs_timing_shape()
    if ts_ is not None:
        return ts_(agg, cfg)
    if (agg.periodic_share >= cfg.period_min_share and agg.period_s > 0
            and agg.jitter_s / agg.period_s <= cfg.period_max_jitter and agg.period_edge):
        return "periodic"
    if agg.think_p50 < cfg.agentic_think_s and agg.requests >= 20 and agg.steps:
        return "machine"
    if agg.tempo >= 30 or agg.burst_routes >= 10:
        return "burst"
    dur = max(agg.end - agg.start, 1.0)
    if agg.requests > 1 and agg.requests / (dur / 300.0) < 1.0:
        return "sparse"
    if 2.0 <= agg.think_p50 <= 300.0:
        return "interactive"
    return "steady"


# ----------------------------------------------------------------------- the fingerprint

class _Ctx:
    """Per-call values shared by the signal checks: profile, popularity lookups, edge index."""

    __slots__ = ("agg", "cfg", "profiles", "profile", "batch", "first_use", "kind", "hist",
                 "novelty", "cold", "edges_by", "sigs")

    def __init__(self, agg, cfg, profiles, batch, first_use, cold: bool = False) -> None:
        self.agg = agg
        self.cfg = cfg
        self.profiles = profiles
        self.profile = profiles.get(agg.entity) if profiles is not None else None
        self.batch = batch
        self.first_use = first_use
        self.kind = agg.kind
        self.hist = self.profile.sessions if self.profile is not None else 0
        self.novelty = agg.kind in NOVELTY_KINDS
        # a targeted run without a baseline (splunk/DESIGN.md 22.12): no novelty signals, as
        # "new" is never claimed against an empty history. Popularity is unchanged.
        self.cold = cold
        self.edges_by: dict[tuple[str, str, str], "Edge"] = {}
        self.sigs: list[Signal] = []

    # history ------------------------------------------------------------------------------
    def usable(self, name: str) -> bool:
        p = self.profile
        return p is not None and not p.is_full(name)

    def known(self, name: str, value: str) -> bool:
        return self.profile.has(name, value)

    # popularity ---------------------------------------------------------------------------
    def popularity(self, table: str, key: str) -> int:
        """Other entities using `key`: baseline (as of this session when first_use is given)
        plus the live batch, saturating at popularity_cap."""
        a = self.agg
        cap = self.cfg.popularity_cap
        if self.first_use is not None:
            base = self.first_use.count(table, key, (a.start, a.entity), a.entity)
        elif self.profiles is not None:
            base = self.profiles.popularity(table, key, a.entity)
        else:
            base = 0
        extra = 0
        b = self.batch
        if b is not None and table != "ja4":
            d = b.route_entities if table == "route" else b.ua_entities
            n = d.get(key, 0)
            if n:
                mine = (key in _batch_routes(a)) if table == "route" else (key in a.ok_ua_families)
                extra = n - (1 if mine and self.novelty else 0)
        return min(cap, base + max(0, extra))

    def add(self, pillar: str, kind: str, sev: int, text: str, details=(), tags=(),
            refs=()) -> Signal:
        s = Signal(pillar, kind, sev, text, list(details), list(tags), list(refs))
        self.sigs.append(s)
        return s


def fingerprint_agg(agg: "SessionAgg", profiles: "ProfileStore | None", cfg: "Config",
                    batch: BatchStats | None = None,
                    first_use: "FirstUse | None" = None, *, cold: bool = False) -> Fingerprint:
    """Pure: no mutation of agg or profiles. Deterministic. With first_use (in-order baselines
    run in parallel, section 2.3.5), store-wide popularity is read as of this session from it
    instead of from the profiles' popularity tables. cold=True (a targeted run without a
    baseline): no novelty signals."""
    c = _Ctx(agg, cfg, profiles, batch, first_use, cold)
    by = c.edges_by
    for e in agg.edges:
        by[(e.host, e.method, e.route)] = e
    _counter_signals(c)
    _novelty(c)
    _edge_signals(c)
    _late_signals(c)
    if _shared_attributable(c):
        c.sigs = [s for s in c.sigs if s.kind not in PER_CLIENT_SIGNALS]
    sigs = sorted(c.sigs, key=lambda s: (-s.severity, _ORDER.get(s.kind, 99)))
    feats = features_of(agg, cfg, c.hist, shared=_shared_attributable(c),
                        good_bot=_verified_good_bot(agg, cfg))
    if agg.xm:
        _known_routes(c, feats)
    return Fingerprint(agg.session_id, agg.entity, agg.display, agg.kind, agg.start, agg.end,
                       feats, sigs, tokens_of(agg, sigs, feats.get("timing", "")))


KNOWN_ROUTES_MAX = 64      # busiest non-static routes whose store-wide popularity is read


def _known_routes(c: "_Ctx", feats: dict) -> None:
    """C.12 targeting: the share of the session's busiest non-static routes (<= 64, by requests)
    that at least pop_min_entities other entities use and that were not all answered 404; None
    (and targeting None) without an established baseline."""
    a = c.agg
    ready = c.profiles is not None and c.profiles.established(a.start)
    feats["baseline_ready"] = ready
    if not ready:
        feats["known_route_share"] = None
        feats["targeting"] = None
        return
    need = int(c.cfg.pop_min_entities)
    n = known = 0
    for e in a.edges:
        if e.host == OTHER or e.static:
            continue
        if n >= KNOWN_ROUTES_MAX:
            break
        n += 1
        if e.s404 < e.requests and c.popularity("route", f"{e.method} {e.route}") >= need:
            known += 1
    feats["known_route_share"] = round(known / n, 3) if n else None
    feats["targeting"] = xmetrics.targeting(known if n else None, n, feats.get("nf_share"))


# Signals that describe one client's behaviour. On a shared key (below) they are judged on the
# clients' own ip: sessions, which hold the same requests.
PER_CLIENT_SIGNALS = frozenset({"id_enumeration", "large_response", "volume_spike",
                                "failure_burst"})


def _shared_attributable(c: "_Ctx") -> bool:
    """A key/user identity whose history spans more than stable_max_networks networks (a public
    client's key, such as a mobile app's) mixes many clients in every session, as an origin:
    session does. When every request of the session also carries a client IP, each request is in
    that client's ip: session as well (the Front Door request of an exact join, or the ip copy of
    the API call), so per-client signals there say who did it and here only repeat it. Without
    client IPs (APIM exports without CallerIpAddress) the key session is the only place to see
    them, and they stay."""
    a, p, cfg = c.agg, c.profile, c.cfg
    if c.kind not in ("key", "user") or p is None or c.hist < cfg.min_history:
        return False
    if p.size("nets") <= cfg.stable_max_networks:
        return False
    return sum(a.ips.values()) >= a.requests


# ------------------------------------------------------------------- counter-only signals

@lru_cache(maxsize=16)
def _good_bot_nets(cidrs: tuple) -> NetClassifier:
    return NetClassifier(cidrs)


def _verified_good_bot(a: "SessionAgg", cfg: "Config") -> bool:
    """The WAF Bot Manager classed every bot row GoodBots, or every user agent is a good bot's
    AND every client IP is in cfg.good_bot_cidrs. A good-bot user agent alone is a claim any
    scraper can make ('curl/8 googlebot', a forged Googlebot UA), so it is not enough."""
    if a.bots:
        return set(a.bots) == {"good"}
    fams = [f for f in a.ua_families if f != OTHER]
    if not fams or not all(GOOD_BOTS.fullmatch(f) for f in fams):
        return False
    ips = a.ips
    if not ips or OTHER in ips or not cfg.good_bot_cidrs:
        return False
    nets = _good_bot_nets(tuple(cfg.good_bot_cidrs))
    return all(nets.contains(ip) for ip in ips)


def _counter_signals(c: _Ctx) -> None:
    a, cfg = c.agg, c.cfg
    n = max(a.requests, 1)
    kind = c.kind
    # pace
    # Fast (many paths in seconds) or sustained (hundreds of paths in minutes: a scanner pacing
    # itself at one path a second is still far beyond any person reading pages).
    sustained = kind != "origin" and a.routes_window >= cfg.crawl_window_routes
    if a.burst_routes >= cfg.crawl_routes or sustained:
        good_only = _verified_good_bot(a, cfg)
        text = (f"{a.burst_routes} distinct paths within {cfg.burst_window:g}s"
                if a.burst_routes >= cfg.crawl_routes else
                f"{a.routes_window} distinct paths within {cfg.agentic_window:g}s")
        c.add("pace", "machine_speed_crawl", 1 if good_only else 3, text + ": machine-speed crawl")
    s429 = sum(e.s429 for e in a.edges)
    if a.tempo >= cfg.flood_requests:
        c.add("pace", "request_flood", 3,
              f"{a.tempo} requests within {cfg.burst_window:g}s: request flood")
    elif a.requests >= cfg.flood_min_requests and s429 / n >= cfg.flood_429_ratio:
        c.add("pace", "request_flood", 3,
              f"{s429} of {a.requests} requests throttled (429): request flood", tags=["429"])
    if a.fail_burst >= cfg.failure_burst:
        ok_login = any(e.login and e.login_ok for e in a.edges)
        s = c.add("pace", "failure_burst", 3 if ok_login else 2,
                  f"{a.fail_burst} authorisation failures (401/403) within "
                  f"{cfg.failure_window:g}s" + ("; a login then succeeded" if ok_login else ""))
        if ok_login:
            s.tags.append("success")
    p = c.profile
    if (p is not None and c.hist >= cfg.min_history and p.max_requests
            and a.requests >= cfg.volume_factor * p.max_requests and a.requests >= cfg.volume_min):
        c.add("pace", "volume_spike", 2,
              f"{a.requests} requests, {a.requests / p.max_requests:.1f}x the largest earlier "
              f"session ({p.max_requests})")
    if kind == "net" and a.distributed:
        mode = a.distributed.get("mode", "scan")
        nets = a.distributed.get("networks", 0)
        tgt = a.distributed.get("target", "")
        k = "distributed_stuffing" if mode == "stuffing" else "distributed_scan"
        c.add("pace", k, 3, f"One of {nets} networks hitting {tgt} at the same time "
              f"({'credential stuffing' if mode == 'stuffing' else 'scanning'})", details=[tgt])
    if (kind not in ("net", "origin") and a.routes_window >= cfg.agentic_routes
            and a.think_p50 <= cfg.agentic_think_s
            and a.static_requests / n <= cfg.agentic_static_max):
        tags = []
        if a.subsecond:
            tags.append("subsecond")
        if not a.static_requests:
            tags.append("nostatic")
        if a.apis:
            tags.append("api")
        c.add("pace", "agentic_tempo", 3,
              f"{a.routes_window} distinct paths within {cfg.agentic_window:g}s, median think "
              f"time {a.think_p50:.2f}s, {_pct(a.static_requests, n)} static: machine-speed tempo",
              tags=tags)
    # structure from counters
    if a.distinct_404_routes >= cfg.enum_404_routes or (
            a.requests >= cfg.enum_min_requests
            and _s404(a) / n >= cfg.enum_404_ratio):
        c.add("structure", "path_enumeration", 3,
              f"404 on {a.distinct_404_routes} distinct paths ({_pct(_s404(a), n)} of "
              f"{a.requests} requests): forced browsing")
    nsens = sum(len(v) for v in a.sensitive.values())
    if nsens >= cfg.sensitive_probe_routes or a.sensitive_ok:
        fams = sorted(a.sensitive)
        text = f"Sensitive paths probed: {_more(fams)}"
        if a.sensitive_ok:
            text += f"; {a.sensitive_ok[0]} answered 2xx"
        tags = [_tag(f) for f in fams]
        if a.sensitive_ok:
            tags.append("success")
        c.add("structure", "sensitive_route_probe", 3, text,
              details=[f"{f}: {', '.join(a.sensitive[f])}" for f in fams] + list(a.sensitive_ok),
              tags=tags)
    attack = sorted(g for g in a.waf_groups if g in ATTACK_GROUPS)
    if attack:
        blocked = sum(e.waf_blocked for e in a.edges) > 0
        detection = any(m.lower().startswith("detect") for m in a.waf_modes)
        tags = [_tag(g) for g in attack]
        if detection:
            tags.append("detection")
        c.add("structure", "waf_attack", 3 if blocked else 2,
              f"WAF matched {_more(attack)} on {sum(e.waf_matched for e in a.edges)} requests"
              + ("" if blocked else " (not blocked)"), tags=tags)
    if a.waf_through >= 1:
        tags = [_tag(g) for g in attack]
        if a.waf_through_ok:
            tags.append("ok")
        c.add("structure", "waf_bypass_success", 3,
              f"{a.waf_through} requests matched an attack rule and still reached the origin"
              + (f" ({a.waf_through_ok} answered 2xx)" if a.waf_through_ok else ""), tags=tags)
    per_group: dict[str, set] = {}
    for r in a.waf_rules:
        g, _, rid = r.rpartition("/")
        if g:
            per_group.setdefault(g, set()).add(rid)
    spread = sorted(g for g, ids in per_group.items() if len(ids) >= cfg.waf_family_rules)
    if spread:
        c.add("structure", "waf_rule_family_spread", 3,
              f"{max(len(per_group[g]) for g in spread)} distinct WAF rules in {spread[0]}: "
              f"payload variations", tags=[_tag(g) for g in spread])
    bsev, btag = 0, []
    if a.bots.get("bad"):
        bsev, btag = 3, ["bad"]
    elif a.challenges.get("issued") and not a.challenges.get("pass"):
        bsev, btag = 2, ["challenge"]
    elif a.bots.get("unknown"):
        bsev, btag = 1, ["unknown"]
    if bsev:
        c.add("structure", "bot_manager", bsev, f"Bot manager: {btag[0]} bot", tags=btag)
    kerr = sum(v for k, v in a.errors.items() if k in APIM_KEY_ERRORS)
    if kerr >= cfg.key_guess_min:
        c.add("structure", "api_key_guessing", 3, f"{kerr} invalid or missing API keys")
    terr = {k: v for k, v in a.errors.items() if k in APIM_TOKEN_ERRORS}
    if sum(terr.values()) >= cfg.key_guess_min:
        rs = sorted(terr)
        c.add("structure", "token_abuse", 2,
              f"{sum(terr.values())} token errors: {_more(rs)}", tags=[_tag(r) for r in rs])
    qerr = sum(v for k, v in a.errors.items() if k in APIM_QUOTA_ERRORS)
    if qerr >= cfg.key_guess_min and kind in NOVELTY_KINDS:
        c.add("structure", "quota_exhaustion", 2, f"{qerr} rate-limit or quota rejections")
    if a.bytes_in >= cfg.large_upload_bytes and a.bytes_in >= cfg.upload_ratio * a.bytes_out:
        c.add("structure", "large_upload", 2,
              f"Sent {a.bytes_in:,} bytes, received {a.bytes_out:,}: large upload")
    fams = [f for f in a.ua_families if f != OTHER]
    scanners = sorted(f for f in fams if is_scanner(f))
    if scanners:
        c.add("structure", "scanner_ua", 3, f"Scanner user agent: {_more(scanners)}",
              tags=[_tag(f) for f in scanners])
    scripted = sorted(f for f in fams if is_scripted(f) and not is_scanner(f))
    new_scripted = [f for f in scripted
                    if not (c.usable("ua_families") and c.known("ua_families", f))]
    if new_scripted:
        c.add("structure", "scripted_client", 1, f"Scripted client: {_more(new_scripted)}",
              tags=[_tag(f) for f in new_scripted])
    if kind == "ip":
        browsers = sorted(f for f in fams if is_browser(f))
        if browsers and scripted:
            c.add("structure", "client_switch", 2,
                  f"Browser ({browsers[0]}) and scripted client ({scripted[0]}) in one session",
                  tags=[_tag(browsers[0]), _tag(scripted[0])])
        xff = a.xff or {}
        bog, distinct = int(xff.get("bogon", 0) or 0), int(xff.get("client_ips", 0) or 0)
        if bog or distinct >= cfg.xff_rotate:
            tags = (["bogon"] if bog else []) + (["rotating"] if distinct >= cfg.xff_rotate else [])
            c.add("structure", "xff_mismatch", 2,
                  f"Forwarded client address spoofed ({distinct} distinct"
                  + (f", {bog} private" if bog else "") + ")",
                  details=list(xff.get("examples", ()))[:5], tags=tags)
    if a.sni_mismatch > 0:
        c.add("structure", "sni_mismatch", 3,
              f"{a.sni_mismatch} requests with a TLS SNI different from the Host header")
    if c.profiles is not None and a.direct:
        sites = sorted(s for s in a.direct if c.profiles.fronted(s))
        if sites:
            c.add("structure", "origin_bypass", 3,
                  f"{sum(a.direct[s] for s in sites)} requests straight to {_more(sites)}, "
                  f"which is normally reached only through Front Door / APIM",
                  tags=[_tag(s) for s in sites])
    if a.unusual_methods:
        ms = sorted(m for m in a.unusual_methods if m != OTHER) or sorted(a.unusual_methods)
        c.add("structure", "unusual_method", 2, f"Unusual HTTP methods: {_more(ms)}",
              tags=[_tag(m) for m in ms])
    if a.old_tls > 0 or a.http10_browser > 0:
        tags = (["tls1.0"] if a.old_tls else []) + (["http1.0"] if a.http10_browser else [])
        c.add("structure", "tls_downgrade", 1,
              f"Old protocol: {a.old_tls} requests on TLS 1.0/1.1, {a.http10_browser} browser "
              f"requests on HTTP/1.0", tags=tags)
    # The miss share is over requests the cache judged (HIT or MISS kinds): requests the WAF
    # blocked (N/A) or routes that are never cached (CONFIG_NOCACHE) cannot be busting it.
    miss = judged = 0
    for k, v in a.cache.items():
        ku = k.upper()
        if "MISS" in ku:
            miss += v
            judged += v
        elif "HIT" in ku:
            judged += v
    if judged >= cfg.cache_bust_min and miss / judged >= cfg.cache_bust_ratio:
        qsets = sum(e.qkey_sets for e in a.edges)
        if qsets / n >= cfg.cache_bust_qkey_ratio:
            c.add("structure", "cache_bust", 2,
                  f"{_pct(miss, judged)} cache misses with {qsets} distinct query shapes: "
                  "cache busting")
    if a.payloads:
        npay = sum(a.payloads.values())
        unseen = (not a.waf_actions) or any(k in a.categories for k in ("apim", "app"))
        if unseen:
            kinds = sorted(k for k in a.payloads if k != OTHER)
            c.add("structure", "payload_pattern", 3 if a.s5xx_after_attack > 0 else 2,
                  f"{npay} requests carry injection markers ({_more(kinds)}) where no WAF "
                  f"judged them", tags=[_tag(k) for k in kinds])
    if a.waf_then_success:
        w = a.waf_then_success[0]
        c.add("structure", "waf_then_success", 3,
              f"Blocked by the WAF on {w.get('blocked_on')}, then {w.get('route')} succeeded on "
              f"{w.get('ok_on')} {w.get('after_s')}s later",
              details=[f"{x.get('route')} {x.get('blocked_on')} -> {x.get('ok_on')}"
                       for x in a.waf_then_success])
    if a.threat:
        c.add("structure", "threat_intel_ip", 3, f"Threat-intel match: {_more(list(a.threat))}",
              details=list(a.threat))
    if (a.mutation_routes >= cfg.mutation_min_routes and a.moved_on >= 1):
        tags = []
        if a.mutation_methods:
            tags.append("methods")
        if a.mutation_encoded:
            tags.append("encoding")
        tags.append("moved_on")
        if a.mutation_through:
            tags.append("through")
        c.add("structure", "adaptive_mutation", 3 if a.mutation_through > 0 else 2,
              f"Retried {a.mutation_routes} paths with up to {a.mutation_max} variations after "
              f"failures, then moved on ({a.moved_on})", details=list(a.mutation_examples),
              tags=tags)
    st = a.stages or {}
    if len(st) >= 3 and ("exploit" in st or "post" in st) and a.stage_order_ok:
        firsts = [float(v[0]) for v in st.values()]
        t0 = float(st["recon"][0]) if "recon" in st else min(firsts)
        if max(firsts) - t0 <= cfg.stage_window:
            names = [s for s in ("recon", "probe", "exploit", "post") if s in st]
            tags = list(names)
            if "recon" in st and "exploit" in st and float(st["exploit"][0]) - t0 < 600:
                tags.append("fast")
            c.add("structure", "stage_progression", 3,
                  "Attack stages in order: " + " > ".join(
                      f"{s} +{float(st[s][0]) - a.start:.0f}s" for s in names), tags=tags)
    asp = a.aspnet or {}
    asp_sens_ok = any(r in a.sensitive.get(f, ()) for f in ("aspnet_diag", "aspnet_internal")
                      for r in (x.split(" ", 1)[-1] for x in a.sensitive_ok))
    if (a.aspnet_routes >= cfg.aspnet_min_routes or asp.get("tilde", 0) >= cfg.tilde_min
            or a.viewstate_500 > 0):
        kinds = sorted(k for k in asp if k != OTHER)
        sev = 3 if (a.viewstate_ok_after_500 > 0 or asp_sens_ok) else 2
        c.add("structure", "aspnet_probe", sev,
              f"ASP.NET / IIS probing on {a.aspnet_routes} paths ({_more(kinds)})"
              + (f"; {a.viewstate_500} ViewState posts answered 500" if a.viewstate_500 else ""),
              tags=[_tag(k) for k in kinds])
    if a.agent_ua:
        c.add("structure", "agent_ua", 3, f"User agent claims an agent framework: {_more(a.agent_ua)} "
              "(client-written; not attribution)",
              tags=[_tag(x) for x in a.agent_ua])
    if a.cisa:
        _cisa_signal(c, a.cisa)


def _cisa_signal(c: _Ctx, d: dict) -> None:
    """cisa_ioc (DESIGN.md 26.5): severity 3 strong, 2 medium, 1 weak or authorized. The text
    names categories and roles, never indicator values (they reach prompts)."""
    from . import cisa
    st = cisa.summary_strength(d)
    role = cisa.summary_role(d)
    sev = 1 if d["authorized"] else {"strong": 3, "medium": 2}.get(st, 1)
    cats = sorted(d["cats"])
    rule = d["ids"][0].split(":", 1)[0][1:] if d["ids"] else ""
    text = f"CISA ARTEX indicators (rule {rule}): " + ", ".join(cats)
    roles = [n for n, k in zip(("ip attributed", "ip shared egress", "ip claimed"), d["roles"]) if k]
    if roles:
        text += "; " + ", ".join(roles)
    if d["authorized"]:
        text += "; authorized testing"
    if cisa.claim_only(cats):
        text += cisa.CLAIM_NOTE
    tags = [f"cisa:{x}" for x in cats] + [f"cisa:{st}"]
    if d["authorized"]:
        # no role tags: an authorized test never satisfies the pattern on its address alone
        tags.append("cisa:authorized")
    else:
        tags += [t for t, k in zip(("cisa:ip_attributed", "cisa:ip_shared", "cisa:ip_claimed"),
                                   d["roles"]) if k]
    c.add("structure", "cisa_ioc", sev, text, details=list(d["ids"]), tags=tags,
          refs=cisa.catalogue_refs(d))


def _s404(a: "SessionAgg") -> int:
    return sum(e.s404 for e in a.edges if not e.static)


# ------------------------------------------------------------------------------- novelty

def _novelty(c: _Ctx) -> None:
    a, cfg, kind = c.agg, c.cfg, c.kind
    if not c.novelty or c.cold:
        return
    p = c.profile
    if c.hist < cfg.min_history:
        c.add("novelty", "new_client", 1,
              f"New {KIND_NAMES.get(kind, kind).lower()}: {c.hist} earlier sessions",
              tags=[kind])
    else:
        if c.usable("routes"):
            novel = [r for r in a.ok_routes if not c.known("routes", r)]
            if novel:
                sev, tags, shown = 2, [], []
                for r in novel:
                    host, _, mr = r.partition("|")
                    method, _, route = mr.partition(" ")
                    e = c.edges_by.get((host, method, route))
                    if e is not None and (e.sensitive or (method in WRITE_METHODS and e.script)):
                        sev = 3
                    if len(tags) < 5:
                        tags.append(_route_tag(method, route))
                        shown.append(mr)
                c.add("novelty", "novel_route", sev,
                      f"{len(novel)} routes this client never used successfully before: "
                      f"{_more(shown)}", details=novel[:20], tags=tags)
        if c.usable("hosts"):
            novel = [h for h in a.ok_hosts if not c.known("hosts", h)]
            if novel:
                c.add("novelty", "novel_host", 2, f"New hosts: {_more(novel)}",
                      tags=[_tag(h) for h in novel[:5]])
        if c.usable("apis"):
            novel = [x for x in a.ok_apis if not c.known("apis", x)]
            if novel:
                writes = {f"{e.api}/{e.operation}" for e in a.edges
                          if e.api and e.method in WRITE_METHODS}
                c.add("novelty", "novel_api_operation",
                      3 if any(x in writes for x in novel) else 2,
                      f"New API operations: {_more(novel)}", tags=[_tag(x) for x in novel[:5]])
        if c.usable("methods"):
            novel = [m for m in a.ok_methods if not c.known("methods", m)]
            if novel:
                c.add("novelty", "novel_method",
                      2 if any(m in ("PUT", "PATCH", "DELETE") for m in novel) else 1,
                      f"New HTTP methods: {_more(novel)}", tags=[_tag(m) for m in novel])
        if c.usable("ua_families"):
            novel = sorted(f for f in a.ua_families if f != OTHER and not c.known("ua_families", f))
            if novel:
                c.add("novelty", "novel_ua_family", 1 if kind == "ip" else 2,
                      f"New client software: {_more(novel)}", tags=[_tag(f) for f in novel[:5]])
        if c.usable("ja4s"):
            novel = sorted(j for j in a.ja4s if j != OTHER and not c.known("ja4s", j))
            if novel:
                c.add("novelty", "novel_ja4", 1 if kind == "ip" else 2,
                      f"New TLS fingerprints: {_more(novel)}")
        if kind in ("key", "user"):
            if c.usable("nets") and p.size("nets") <= cfg.stable_max_networks:
                novel = sorted(n for n in a.nets if n != OTHER and not c.known("nets", n))
                if novel:
                    c.add("novelty", "novel_network", 2, f"New networks: {_more(novel)}",
                          tags=[_tag(n) for n in novel[:5]])
            if a.countries and c.usable("countries"):
                novel = sorted(x for x in a.countries if x != OTHER
                               and not c.known("countries", x))
                if novel:
                    c.add("novelty", "novel_country", 2, f"New countries: {_more(novel)}",
                          tags=[_tag(x) for x in novel])
            hours = sorted(int(h) for h in p.set("hours"))
            if hours:
                h = datetime.fromtimestamp(a.start, tz=timezone.utc).hour
                if min(min(abs(h - x), 24 - abs(h - x)) for x in hours) > 1:
                    c.add("novelty", "unusual_hour", 1,
                          f"Active at {h:02d}:00 UTC, outside its usual hours", tags=[f"{h:02d}"])
    # store-wide rarity
    if c.profiles is None or not c.profiles.established(a.start):
        return
    rare_max = cfg.rare_max_entities
    seen: dict[str, int] = {}
    for r in a.ok_routes:
        _, _, mr = r.partition("|")
        e = c.edges_by.get(tuple(_split_route(r)))
        seen[mr] = seen.get(mr, 0) + (e.requests if e is not None else 0)
    rare, sev, tags = [], 2, []
    own = {}       # "METHOD route" -> the entity already used it (its habit, not a rarity)
    if c.usable("routes"):
        for r in a.ok_routes:
            _, _, mr = r.partition("|")
            own[mr] = own.get(mr, False) or c.known("routes", r)
    for mr in sorted(seen):
        if seen[mr] < cfg.rare_route_min_requests or own.get(mr):
            continue
        if c.popularity("route", mr) <= rare_max:
            rare.append(mr)
            method, _, route = mr.partition(" ")
            if method in WRITE_METHODS and any(e.script for e in a.edges
                                               if e.method == method and e.route == route):
                sev = 3
            if len(tags) < 5:
                tags.append(_route_tag(method, route))
    if rare:
        c.add("novelty", "rare_route", sev,
              f"{len(rare)} routes almost no other client uses: {_more(rare)}", details=rare[:20],
              tags=tags)
    rare_ua = sorted(f for f in a.ua_families if f not in ("none", OTHER)
                     and c.popularity("ua", f) <= rare_max)
    if rare_ua:
        c.add("novelty", "rare_ua", 1, f"Rare client software: {_more(rare_ua)}",
              tags=[_tag(f) for f in rare_ua[:5]])
    rare_j = sorted(j for j in a.ja4s if j != OTHER and c.popularity("ja4", j) <= rare_max)
    if rare_j:
        c.add("novelty", "rare_ja4", 1, f"Rare TLS fingerprint: {_more(rare_j)}")


def _split_route(r: str) -> tuple[str, str, str]:
    host, _, mr = r.partition("|")
    method, _, route = mr.partition(" ")
    return host, method, route


# -------------------------------------------------------------------- edge-walk signals

def _edge_signals(c: _Ctx) -> None:
    """Everything that needs a walk over the edges, in one pass."""
    a, cfg, kind = c.agg, c.cfg, c.kind
    route_hosts: dict[str, list] = {}
    beacon: list = []
    idenum: list = []
    login_failed = login_ok = 0
    backend = 0
    beacon_ok = kind not in ("net", "origin")
    routes_usable = c.usable("routes")
    for e in a.edges:
        if e.host == OTHER:
            continue
        login_failed += e.login_failed
        login_ok += e.login_ok
        backend += e.s5xx + e.s0
        if e.static:
            continue
        if e.route != "/":
            route_hosts.setdefault(f"{e.method} {e.route}", []).append(e)
        if (beacon_ok and e.requests >= cfg.beacon_min and e.iv_mean >= cfg.beacon_min_iv
                and e.iv_cv is not None and e.iv_cv <= cfg.beacon_cv):
            key = f"{e.host}|{e.method} {e.route}"
            if not (routes_usable and c.known("routes", key)):
                pop = c.popularity("route", f"{e.method} {e.route}")
                if not (pop >= cfg.popular_route_entities and e.ok / e.requests >= 0.9):
                    beacon.append(e)
        if e.distinct_ids >= cfg.id_enum_ids:
            mix = (e.s2xx > 0) + (e.s401_403 > 0) + (e.s404 > 0)
            if mix >= 2 or e.ids_monotonic:
                idenum.append(e)
    if beacon:
        e = beacon[0]
        c.add("pace", "periodic_beacon", 3,
              f"{e.method} {e.route} every {e.iv_mean:.0f}s ({e.requests} times, "
              f"variation {100 * (e.iv_cv or 0):.0f}%): beacon or web-shell polling",
              details=[f"{x.method} {x.route} iv={x.iv_mean:.1f}s" for x in beacon],
              tags=[_route_tag(e.method, e.route), f"iv:{int(e.iv_mean)}"])
    sweep = sorted((r for r, es in route_hosts.items()
                    if len({x.host for x in es}) >= cfg.host_sweep_hosts),
                   key=lambda r: (-len(route_hosts[r]), r))
    if sweep:
        es = route_hosts[sweep[0]]
        req = sum(x.requests for x in es)
        most404 = sum(x.s404 for x in es) * 2 > req
        m, _, rt = sweep[0].partition(" ")
        c.add("structure", "host_sweep", 3 if most404 else 2,
              f"{sweep[0]} requested on {len({x.host for x in es})} hosts: host sweep",
              tags=[_route_tag(m, rt)])
    attempts = login_failed + login_ok
    if attempts >= cfg.stuffing_min and login_failed / attempts >= cfg.stuffing_fail_ratio:
        s = c.add("structure", "credential_stuffing", 3,
                  f"{attempts} login attempts, {_pct(login_failed, attempts)} failed"
                  + (f"; {login_ok} succeeded" if login_ok else ""))
        if login_ok:
            s.tags.append("success")
    elif attempts >= cfg.stuffing_min and not login_failed:
        # design 0.1.7 R33: credential guessing against a sign-in that answers every failure
        # with 200 - many POSTs to one login route at machine pace, every answer 2xx and of a
        # near-constant size (no success-looking change). Status-inferred support for
        # credential_stuffing; the response body is never logged.
        for e in a.edges:
            n = e.requests
            if (e.host != OTHER and e.login and e.method == "POST" and n >= LOGIN_REPEAT_MIN
                    and e.login_failed == 0 and e.s2xx * 10 >= n * 9
                    and e.max_bytes_out * n * 100 <= e.bytes_out * LOGIN_REPEAT_SIZE_PCT
                    and e.last - e.first <= LOGIN_REPEAT_IV_MAX * (n - 1)):
                c.add("structure", "credential_stuffing", 2,
                      f"{n} sign-in POSTs to {e.route} answered 2xx with a near-constant "
                      "response size at machine pace: password guessing against a sign-in "
                      "that answers failures with 200 (status-inferred)",
                      tags=["login_post_repeat", _route_tag(e.method, e.route)])
                break
    if idenum:
        e = idenum[0]
        tags = [_route_tag(e.method, e.route)]
        if e.ids_monotonic:
            tags.append("monotonic")
        c.add("structure", "id_enumeration", 3,
              f"{e.distinct_ids} distinct ids on {e.method} {e.route}"
              + (" in increasing order" if e.ids_monotonic else "") + ": object enumeration",
              details=list(e.ids_sample), tags=tags)
    n = max(a.requests, 1)
    backend += sum(v for k, v in a.errors.items() if k.startswith("Origin"))
    # Server errors right after attack requests are evidence at any share (a handful of 500s
    # among an injection run is the exploitation attempt); otherwise they must be a large share.
    after = a.s5xx_after_attack >= cfg.backend_error_min
    if backend >= cfg.backend_error_min and (after or backend / n >= cfg.backend_error_ratio):
        sev = 3 if a.s5xx_after_attack > 0 else 2
        if kind == "origin":
            sev = min(sev, 2)
        c.add("structure", "backend_errors", sev,
              f"{backend} server errors or failed origin calls ({_pct(backend, n)})"
              + ("; after attack requests (possible exploitation; a 5xx is not proof)" if a.s5xx_after_attack else ""))


def _late_signals(c: _Ctx) -> None:
    """Signals whose severity depends on other signals."""
    a, cfg, kind = c.agg, c.cfg, c.kind
    have = {s.kind for s in c.sigs}
    p = c.profile
    if kind in ("key", "user") and len([x for x in a.nets if x != OTHER]) >= cfg.key_ip_churn:
        if p is None or c.hist == 0 or p.size("nets") <= cfg.stable_max_networks:
            c.add("structure", "ip_churn_key", 3 if "novel_ua_family" in have else 2,
                  f"Used from {len(a.nets)} different networks in one session")
    big = a.bytes_out >= cfg.large_response_bytes
    if (not big and p is not None and c.hist >= cfg.min_history and p.max_bytes_out
            and a.bytes_out >= cfg.large_response_factor * p.max_bytes_out
            and a.bytes_out >= 1_000_000):
        big = True
    if big:
        sev = 3 if (have & {"waf_attack", "id_enumeration"} or a.sensitive_ok) else 2
        c.add("structure", "large_response", sev, f"Received {a.bytes_out:,} bytes: large download")


# ------------------------------------------------------------------- features and tokens

def features_of(agg: "SessionAgg", cfg: "Config", history: int = 0, *, shared: bool = False,
                good_bot: bool = False) -> dict:
    a = agg
    edges = [e for e in a.edges if e.host != OTHER]
    ok = sum(e.ok for e in edges)
    top = [f"{e.method} {e.route} x{e.requests}" for e in edges[:8]]
    stages = {s: round(float(v[0]) - a.start, 3) for s, v in sorted((a.stages or {}).items())}
    f = {
        "requests": a.requests,
        "duration_s": round(a.end - a.start, 3),
        "distinct_routes": a.distinct_routes,
        "distinct_hosts": len(a.hosts),
        "ok_ratio": round(ok / a.requests, 4) if a.requests else 0.0,
        "s4xx": sum(e.s4xx for e in edges), "s404": sum(e.s404 for e in edges),
        "s401_403": sum(e.s401_403 for e in edges), "s429": sum(e.s429 for e in edges),
        "s5xx": sum(e.s5xx for e in edges),
        "waf_matched": sum(e.waf_matched for e in edges),
        "waf_blocked": sum(e.waf_blocked for e in edges),
        "bytes_in": a.bytes_in, "bytes_out": a.bytes_out,
        "burst_routes": a.burst_routes, "tempo": a.tempo,
        "top_routes": top,
        "top_hosts": [h for h, _ in sorted(a.hosts.items(), key=lambda kv: (-kv[1], kv[0]))[:3]],
        "status_classes": dict(sorted(a.status_classes.items())),
        "ua_families": dict(sorted(a.ua_families.items())),
        "categories": dict(sorted(a.categories.items())),
        "ips": dict(sorted(a.ips.items(), key=lambda kv: (-kv[1], kv[0]))[:10]),
        "nets": dict(sorted(a.nets.items(), key=lambda kv: (-kv[1], kv[0]))[:10]),
        "history_sessions": history,
        "timing": timing_shape(a, cfg),
        "think_p50": a.think_p50, "period_s": a.period_s, "jitter_s": a.jitter_s,
        "routes_window": a.routes_window,
        "motifs": [m[0] for m in a.motifs[:3]],
        "step_head": a.step_head,
        "stages": stages,
        "mutation_examples": list(a.mutation_examples),
    }
    met = xmetrics.metrics(a, cfg, shared=shared, good_bot=good_bot)
    if met is not None:
        f.update(met)
    if a.bots:
        f["bots"] = dict(sorted(a.bots.items()))   # the analyst's good-bot cap reads it
    if a.kind == "net":
        f["targets"] = dict(sorted(a.targets.items()))
    return f


def tokens_of(agg: "SessionAgg", signals: list[Signal], timing: str = "") -> dict[str, float]:
    """The weighted token bag of section 11.1, accumulated with += in a fixed order: signals in
    their sorted order, then the session's behaviour. A fixed function of the aggregate (and
    the signals), so it can be computed in any process."""
    a = agg
    t: dict[str, float] = {}

    def add(tok: str, w: float) -> None:
        t[tok] = t.get(tok, 0.0) + w

    for s in signals:
        w = SEVERITY_WEIGHT.get(s.severity, 2.0)
        add("sig:" + s.kind, w)
        add("pillar:" + s.pillar, w / 2)
        for tag in s.tags[:MAX_TAGS_TOKENS]:
            add(f"sig:{s.kind}:{tag}", w / 2)
    add("kind:" + a.kind, 2.0)
    routes: dict[str, int] = {}
    any_static = False
    for e in a.edges:
        if e.host == OTHER:
            continue
        if e.static:
            any_static = True
            continue
        k = f"{e.method} {e.route}"
        routes[k] = routes.get(k, 0) + e.requests
    for k, n in sorted(routes.items(), key=lambda kv: (-kv[1], kv[0]))[:30]:
        add("route:" + k, 1.0 + math.log1p(qn(n)))
    for h, n in sorted(a.hosts.items()):
        if h != OTHER:
            add("host:" + h, 0.5 + 0.5 * math.log1p(qn(n)))
    apis_seen = set()
    for x, n in sorted(a.apis.items()):
        if x == OTHER:
            continue
        api = x.split("/", 1)[0]
        if api not in apis_seen:
            apis_seen.add(api)
            add("api:" + api, 1.0)
        add("op:" + x, 0.5 + 0.5 * math.log1p(qn(n)))
    for sc in sorted(a.status_classes):
        if sc != OTHER:
            add("status:" + sc, 0.5)
    for r, n in sorted(a.errors.items()):
        if r != OTHER:
            add("err:" + r, 0.5 + 0.5 * math.log1p(qn(n)))
    for g in sorted(a.waf_groups):
        if g != OTHER:
            add("waf:" + g, 2.0)
    for r in sorted(a.waf_rules):
        if r != OTHER:
            add("waf:rule:" + r.rpartition("/")[2], 0.5)
    for m in sorted(a.waf_modes):
        if m != OTHER:
            add("waf:mode:" + m.lower(), 0.5)
    for b in sorted(a.bots):
        if b != OTHER:
            add("bot:" + b, 1.0)
    scripted = False
    for f in sorted(a.ua_families):
        if f == OTHER:
            continue
        add("ua:" + f, 1.0)
        scripted = scripted or is_scripted(f)
    if scripted:
        add("scripted", 1.0)
    for j in sorted(a.ja4s):
        if j != OTHER:
            add("ja4:" + j, 1.0)
    for cc in sorted(a.countries):
        if cc != OTHER:
            add("country:" + cc, 1.0)
    for asn in sorted(a.asns):
        if asn != OTHER:
            add("asn:" + (asn[2:] if asn.startswith("AS") else asn), 0.5)
    if a.kind in ("key", "user", "net"):
        for ip, _ in sorted(a.ips.items(), key=lambda kv: (-kv[1], kv[0]))[:10]:
            if ip != OTHER:
                add("ip:" + ip, 0.15)
    nq = 0
    for e in a.edges:
        if nq >= 10:
            break
        if e.query_keys:
            add("qkeys:" + ",".join(e.query_keys), 0.3)
            nq += 1
    for cat in sorted(a.categories):
        if cat != OTHER:
            add("cat:" + cat, 0.5)
    nm = 0
    for m in a.motifs:
        if nm >= 3:
            break
        if m and m[0] not in HARD_MOTIF_STOP:
            add("motif:" + m[0], 0.5)
            nm += 1
    if timing:
        add("timing:" + timing, 0.5)
    if len(a.stages or ()) >= 2:
        for s in sorted(a.stages):
            add("stage:" + s, 0.5)
    for k in sorted(a.aspnet or ()):
        if k != OTHER:
            add("aspnet:" + k, 1.0)
    if any_static:
        add("static", 0.3)
    s404 = sum(e.s404 for e in a.edges)
    s4xx = sum(e.s4xx for e in a.edges)
    s5xx = sum(e.s5xx for e in a.edges)
    swaf = sum(e.waf_matched for e in a.edges)
    for name, x in (("req", a.requests), ("routes", a.distinct_routes), ("404", s404),
                    ("4xx", s4xx), ("5xx", s5xx), ("waf", swaf), ("out", a.bytes_out / 10_000),
                    ("burst", a.burst_routes)):
        add(f"b:{name}:{_bucket(x)}", 1.0)
    return t


def render_text(fp: Fingerprint) -> str:
    """Section 10.4's text: Key Signals first, then the session summary."""
    f = fp.features
    sig = " | ".join(s.text for s in fp.signals) or "none"
    dur = int(round(fp.end - fp.start))
    hosts = ", ".join(f.get("top_hosts", ())) or "no host"
    routes = "; ".join(f.get("top_routes", ())[:5])
    classes = ", ".join(f"{k} {v}" for k, v in f.get("status_classes", {}).items()) or "none"
    uas = ", ".join(f.get("ua_families", {})) or "no user agent"
    out = (f"Key Signals: {sig} . Session Summary: {KIND_NAMES.get(fp.kind, fp.kind)} "
           f"{fp.display} active from {_fmt_time(fp.start)} for {dur}s. {f.get('requests', 0)} "
           f"requests to {hosts} ({routes}). Status {classes}. WAF {f.get('waf_matched', 0)}/"
           f"{f.get('waf_blocked', 0)}. {uas}. Sent {f.get('bytes_in', 0)}, received "
           f"{f.get('bytes_out', 0)}.")
    timing = f.get("timing", "")
    if f.get("step_head") or timing:
        per = ""
        if f.get("period_s"):
            per = f", period {f['period_s']:.1f}s ± {f.get('jitter_s', 0.0):.1f}s"
        out += f" Sequence {f.get('step_head') or '-'} ({timing or 'steady'}{per})."
    st = f.get("stages") or {}
    if st:
        out += " Stages " + ", ".join(f"{k} +{v:.0f}s" for k, v in
                                      sorted(st.items(), key=lambda kv: (kv[1], kv[0]))) + "."
    return out


# ------------------------------------------------------------------------------ stop-list

def learn_stop_tokens(df: Counter | dict, sessions: int, cfg: "Config") -> list[str]:
    """Section 11.2: tokens in more than stop_df of the baseline sessions, when the baseline has
    at least stop_min_sessions, except the signal-carrying prefixes. Sorted."""
    if sessions < cfg.stop_min_sessions:
        return []
    lim = cfg.stop_df * sessions
    return sorted(t for t, n in df.items() if n > lim and not t.startswith(NEVER_STOP_PREFIXES))


def doc_freq(df: Counter, tokens: dict[str, float]) -> None:
    """Add one session's tokens (each once) to a document-frequency counter."""
    df.update(tokens.keys())
