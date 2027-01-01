"""Session aggregates: the portable intermediate representation (DESIGN.md section 8).

Everything the fingerprint needs comes from a ``SessionAgg``, so aggregates can be exported,
reloaded, or produced by another system (an ADX ``summarize``) without the raw logs. They are
built by an incremental accumulator, ``SessionAcc``, that the sessionizer feeds one request at
a time: nothing keeps the requests of a session, only counters, a few capped sets, three
sliding windows and one ``EdgeAcc`` per (host, METHOD, route). A browsing session costs a few
KB whatever its length, so millions of open sessions fit in memory and a 4-hour crawl costs no
more than a 4-minute one (section 2.2).

Bounds (section 2.6), so one enormous session cannot exhaust memory: 64 values per counter
field (then "(other)"), ``edge_cap`` edges (then one "(other)" edge), 4 096 ids per edge,
``profile_set_cap`` values per ``ok_*`` list, 65 536 distinct routes, small caps on samples.
Caps cut *evidence*, never counts.

The list-based helpers ``max_distinct_in_window`` / ``max_count_in_window`` (entraprint's) are
kept as the reference the accumulator's deque windows are tested against.

Across sessions (section 8.3), each function has a whole-list form for small inputs and a scale
form for the parallel plan, giving the same marks:

* ``drop_benign_nets`` / ``NetGroupFilter``: a net: session of nothing but users' own 404s and
  401s, followed by a success from the same network, is noise (entraprint's drop_typos);
* ``mark_distributed`` / ``distributed_marks``: many thin networks on one target within a day
  are one distributed scan or stuffing run (entraprint's mark_spray);
* ``mark_waf_then_success`` / ``BlockIndex``: blocked by the WAF on one host, then answered on
  the same route on another host or straight at the origin (COR-003).
"""
from __future__ import annotations

import math
import sys
from bisect import bisect_right
from collections import Counter, deque
from collections.abc import Iterable, Iterator
from copy import deepcopy
from dataclasses import asdict, dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import TYPE_CHECKING, NamedTuple

from .config import (
    AFD_ONLY_CATS,
    APIM_KEY_ERRORS,
    APIM_TOKEN_ERRORS,
    BROWSERS,
    PERIOD_BASE,
    PERIOD_RATIO,
    STEP_SYMBOLS,
    UNUSUAL_METHODS,
    Config,
    is_bogon,
    subnet_of,
)
from . import cisa
from .xmetrics import XAcc
from .enrich import net_key
from .parser import WebRequest
from .route import FLAG_BIT, PAYLOAD_KINDS
from .sessionize import Session, View, session_id
from .waf import ATTACK_GROUPS

if TYPE_CHECKING:  # pragma: no cover
    from .sessionize import Factory

_intern = sys.intern

SCHEMA_VERSION = 3              # 3: marks (design 0.1.7 6.4); 2: xm; 1 and 2 still read
SCHEMA_READ = (1, 2, 3)
AGGS_FORMAT = 2                 # aggregate files: header line + one session per line (12.1)

# Caps (section 2.2 / 2.6)
FIELD_CAP = 64                  # values per counter field, then "(other)"
IDS_CAP = 4096                  # distinct ids per edge
QSET_CAP = 1024                 # distinct query-key tuples per edge
QKEYS_CAP = 16
EDGE_ERRORS_CAP = 16
ROUTES_CAP = 65_536             # distinct non-static routes / 404 routes per session
SENS_ROUTES = 5                 # routes kept per sensitive family
SENS_OK = 10
XFF_IPS = 64
SMALL_SET = 16                  # direct hosts, threat entries, WAF match variables
PEERS_TOP = 16
IVH_BUCKETS = 32                # interval-histogram buckets per edge
OTHER = "(other)"
OTHER_EDGE = (OTHER, "-", OTHER)
WAF_SUCCESS_MAX = 10

B_STATIC = FLAG_BIT["static"]
B_SECRET = FLAG_BIT["secret"]
B_LOGIN = FLAG_BIT["login"]
B_SCRIPT = FLAG_BIT["script"]
B_XFF = FLAG_BIT["xff_spoof"]
B_DIRECT = FLAG_BIT["direct"]
B_SNI = FLAG_BIT["sni_mismatch"]
B_SCANNER = FLAG_BIT["known_scanner"]
B_WAF_ONLY = FLAG_BIT["waf_only"]     # status 0 there means "no access row", not "no answer"
# the logged front tier of a forwarded back-tier row (marks, review F2), first match wins
_VIA_FRONT = ((FLAG_BIT["via_agw"], "agw"), (FLAG_BIT["via_apim"], "apim"),
              (FLAG_BIT["via_afd"], "afd"))
_PAYLOADS = tuple((FLAG_BIT[f"payload:{k}"], _intern(k)) for k in PAYLOAD_KINDS)
_PAYLOAD_MASK = 0
for _b, _ in _PAYLOADS:
    _PAYLOAD_MASK |= _b
_READ_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
_LOGIN_FAIL = frozenset({400, 401, 403, 429})
_LOGIN_OK = frozenset({301, 302, 303})
# step symbols of the probe stage (section 13.2): an "E" after one of these is exploitation
_PROBE_SYMS = frozenset(i for i, s in enumerate(STEP_SYMBOLS) if s in "BMPlK")
_SYM_A = STEP_SYMBOLS.index("A") if "A" in STEP_SYMBOLS else -1
_SYM_F = STEP_SYMBOLS.index("F")

# Counter fields of the flat counter dict (field number -> SessionAgg attribute)
_FIELDS = ("categories", "hosts", "resources", "methods", "status_classes", "ua_families", "ja4s",
           "ips", "nets", "asns", "countries", "apis", "subscriptions", "tls", "http_versions",
           "cache", "errors", "waf_groups", "waf_rules", "waf_modes", "waf_actions", "waf_custom",
           "bots", "challenges", "unusual_methods", "payloads", "direct", "targets", "peers")
(F_CAT, F_HOST, F_RES, F_METHOD, F_STATUS, F_UA, F_JA4, F_IP, F_NET, F_ASN, F_COUNTRY, F_API,
 F_SUB, F_TLS, F_HTTP, F_CACHE, F_ERR, F_WGROUP, F_WRULE, F_WMODE, F_WACT, F_WCUSTOM, F_BOT,
 F_CHAL, F_UNUSUAL, F_PAYLOAD, F_DIRECT, F_TARGET, F_PEER) = range(len(_FIELDS))
_OTHER_KEYS = tuple((f, OTHER) for f in range(len(_FIELDS)))
# the request signature (SessionAcc.add): which counter field each position feeds; fields in
# _SIG_ALWAYS are counted even when empty
_SIG_FIELDS = (F_CAT, F_HOST, F_RES, F_METHOD, F_STATUS, F_UA, F_JA4, F_IP, F_NET, F_ASN,
               F_COUNTRY, F_API, F_SUB, F_TLS, F_HTTP, F_CACHE, F_ERR, F_UNUSUAL)
_SIG_ALWAYS = frozenset({F_CAT, F_HOST, F_METHOD, F_STATUS, F_UA})
SIG_CAP = 4096                  # distinct request signatures per session before per-field counting
RID_SESSION_CAP = 32            # distinct resource ids per ip: session (Threat IPs, DESIGN.md 25.5)
RID_RULES_CAP = 256             # WAF rule labels per resource id of an ip: session (DESIGN.md 27.4)
RULES_OVER = "\x00"             # rid_rules key of {"hits": n}, the rule hits beyond RID_RULES_CAP

# ok_* lists (what successful requests used: only these become history)
_OK = ("ok_routes", "ok_hosts", "ok_methods", "ok_ua_families", "ok_ja4s", "ok_nets",
       "ok_countries", "ok_apis", "ok_status_classes")
(O_ROUTE, O_HOST, O_METHOD, O_UA, O_JA4, O_NET, O_COUNTRY, O_API, O_STATUS) = range(len(_OK))
_OK_SIG_FIELDS = (O_HOST, O_METHOD, O_UA, O_JA4, O_NET, O_COUNTRY, O_API, O_STATUS)

# Interval histogram (section 13.2): bucket b holds gaps in [BASE * RATIO**b, BASE * RATIO**(b+1))
_IV_EDGES = tuple(PERIOD_BASE * PERIOD_RATIO ** i for i in range(400))


def _iv_bucket(gap: float) -> int:
    b = bisect_right(_IV_EDGES, gap) - 1
    return b if b > 0 else 0


# ------------------------------------------------------------------------------ output form

@dataclass
class Edge:
    host: str
    method: str
    route: str
    category: str = ""
    api: str = ""
    operation: str = ""
    static: bool = False
    sensitive: str = ""
    secret: bool = False
    login: bool = False
    script: bool = False
    requests: int = 0
    ok: int = 0
    s2xx: int = 0
    s3xx: int = 0
    s4xx: int = 0
    s5xx: int = 0
    s0: int = 0
    s401_403: int = 0
    s404: int = 0
    s429: int = 0
    waf_matched: int = 0
    waf_blocked: int = 0
    waf_through: int = 0
    bytes_in: int = 0
    bytes_out: int = 0
    max_bytes_out: int = 0
    lat_sum: float = 0.0
    lat_max: float = 0.0
    first: float = 0.0
    last: float = 0.0
    iv_mean: float = 0.0
    iv_cv: float | None = None
    distinct_ids: int = 0
    ids_sample: list[str] = field(default_factory=list)
    ids_monotonic: bool = False
    qkey_sets: int = 0
    query_keys: list[str] = field(default_factory=list)
    login_failed: int = 0
    login_ok: int = 0
    errors: dict[str, int] = field(default_factory=dict)
    period_s: float = 0.0
    jitter_s: float = 0.0
    periodic_share: float = 0.0


@dataclass
class SessionAgg:
    session_id: str
    entity: str
    display: str
    kind: str
    start: float
    end: float
    requests: int
    truncated: int
    last_ok: float = 0.0
    # origin:app sessions only: App Service requests joined to their Front Door / APIM request.
    # They count towards the site's front-tier share (site_via) and nothing else; `requests`
    # and every other field describe the unjoined requests only (section 7.1).
    joined: int = 0
    edges: list[Edge] = field(default_factory=list)
    categories: dict[str, int] = field(default_factory=dict)
    hosts: dict[str, int] = field(default_factory=dict)
    resources: dict[str, int] = field(default_factory=dict)
    methods: dict[str, int] = field(default_factory=dict)
    status_classes: dict[str, int] = field(default_factory=dict)
    ua_families: dict[str, int] = field(default_factory=dict)
    ja4s: dict[str, int] = field(default_factory=dict)
    ips: dict[str, int] = field(default_factory=dict)
    nets: dict[str, int] = field(default_factory=dict)
    asns: dict[str, int] = field(default_factory=dict)
    countries: dict[str, int] = field(default_factory=dict)
    apis: dict[str, int] = field(default_factory=dict)
    subscriptions: dict[str, int] = field(default_factory=dict)
    tls: dict[str, int] = field(default_factory=dict)
    http_versions: dict[str, int] = field(default_factory=dict)
    cache: dict[str, int] = field(default_factory=dict)
    errors: dict[str, int] = field(default_factory=dict)
    waf_groups: dict[str, int] = field(default_factory=dict)
    waf_rules: dict[str, int] = field(default_factory=dict)
    waf_modes: dict[str, int] = field(default_factory=dict)
    waf_actions: dict[str, int] = field(default_factory=dict)
    waf_custom: dict[str, int] = field(default_factory=dict)
    waf_vars: list[str] = field(default_factory=list)
    bots: dict[str, int] = field(default_factory=dict)
    challenges: dict[str, int] = field(default_factory=dict)
    waf_through: int = 0
    waf_through_ok: int = 0
    bytes_in: int = 0
    bytes_out: int = 0
    burst_routes: int = 0
    tempo: int = 0
    fail_burst: int = 0
    distinct_routes: int = 0
    distinct_404_routes: int = 0
    sensitive: dict[str, list[str]] = field(default_factory=dict)
    sensitive_ok: list[str] = field(default_factory=list)
    s5xx_after_attack: int = 0
    payloads: dict[str, int] = field(default_factory=dict)
    xff: dict = field(default_factory=dict)
    sni_mismatch: int = 0
    direct: dict[str, int] = field(default_factory=dict)
    direct_hosts: list[str] = field(default_factory=list)
    unusual_methods: dict[str, int] = field(default_factory=dict)
    old_tls: int = 0
    http10_browser: int = 0
    threat: list[str] = field(default_factory=list)
    ok_routes: list[str] = field(default_factory=list)
    ok_hosts: list[str] = field(default_factory=list)
    ok_methods: list[str] = field(default_factory=list)
    ok_ua_families: list[str] = field(default_factory=list)
    ok_ja4s: list[str] = field(default_factory=list)
    ok_nets: list[str] = field(default_factory=list)
    ok_countries: list[str] = field(default_factory=list)
    ok_apis: list[str] = field(default_factory=list)
    ok_status_classes: list[str] = field(default_factory=list)
    targets: dict[str, int] = field(default_factory=dict)
    peers: dict[str, int] = field(default_factory=dict)
    known_scanner: bool = False
    distributed: dict = field(default_factory=dict)
    waf_then_success: list[dict] = field(default_factory=list)
    motifs: list[list] = field(default_factory=list)
    route_motifs: list[list] = field(default_factory=list)
    step_head: str = ""
    steps: int = 0
    gap_hist: list[int] = field(default_factory=list)
    subsecond: int = 0
    think_p50: float = 0.0
    period_s: float = 0.0
    jitter_s: float = 0.0
    periodic_share: float = 0.0
    period_edge: str = ""
    routes_window: int = 0
    static_requests: int = 0
    mutation_routes: int = 0
    mutation_max: int = 0
    moved_on: int = 0
    mutation_through: int = 0
    mutation_examples: list[str] = field(default_factory=list)
    mutation_methods: int = 0
    mutation_encoded: int = 0
    stages: dict[str, list] = field(default_factory=dict)
    stage_order_ok: bool = False
    uploads: list[str] = field(default_factory=list)
    shell_calls: int = 0
    aspnet: dict[str, int] = field(default_factory=dict)
    aspnet_routes: int = 0
    viewstate_500: int = 0
    viewstate_ok_after_500: int = 0
    agent_ua: list[str] = field(default_factory=list)
    origins: list[str] = field(default_factory=list)   # origin hosts / App Service computers
                                                       #   reached, lower-case, <= 8 (MotifAcc)
    # Threat IPs (DESIGN.md section 25, splunk/DESIGN.md 23.3)
    first_block: float = 0.0        # smallest ts of a request the WAF blocked; 0.0 = none
    ok_after_block: int = 0         # 2xx/3xx unblocked requests added after a block was seen
    forwarded: int = 0              # ip: views only: requests whose address is not the peer
    # ip: views only: "<cat>|<resourceId>" -> the 17-slot vector assets.R_* (DESIGN.md 27.4;
    # [requests, blocked, ...] as in 25.5, older aggregates have the first 2), cat afd
    # (WAF-only requests too), apim or app; <= RID_SESSION_CAP ids, the rest under "(other)"
    resource_ids: dict[str, list] = field(default_factory=dict)
    # CISA rule indicators (DESIGN.md 26.5): None, or cisa.SummaryAcc.to_dict() of the hit
    # requests ({"cats", "roles", "clause", "ids" <= 32, "req", "first", "last", "authorized"})
    cisa: dict | None = None
    # asset engagement (DESIGN.md 27.4, ip: views): per sorted edge, a uint32 bit mask over the
    # session's non-(other) rid keys in code point order; per rid key the WAF rule labels of
    # its front requests (<= RID_RULES_CAP; the hits beyond it as {"\x00": {"hits": n}}).
    # Absent in older aggregates (read as partial)
    edge_rm: list = field(default_factory=list)
    rid_rules: dict = field(default_factory=dict)
    # execution metrics (schema 2, DESIGN.md 13.14): xmetrics.XAcc.finish(), None in schema-1
    # aggregates (their sessions are "older_aggregate" for the classification)
    xm: dict | None = None
    # ARTEX marks (schema 3, design 0.1.7 6.4): artex.MAcc.finish(), {} when none (and in
    # older aggregates); never kept in baseline state (review R6)
    marks: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        """Equal to dataclasses.asdict (plus "v"), about 10x faster: the values are plain
        containers of scalars (and Edges), copied by _plain without asdict's per-value
        dataclass checks."""
        d = {}
        for f in _AGG_FIELDS:
            v = getattr(self, f)
            t = type(v)
            d[f] = v if t is str or t is int or t is float or t is bool or v is None \
                else _plain(v)
        d["v"] = SCHEMA_VERSION
        return d

    def to_wire(self) -> tuple:
        """A marshal-able tuple (schema version, field values in declaration order, edges as
        tuples) for the private spills between pipeline stages: no per-key dict is built and
        marshal copies the values. Never a persistent format (to_dict is)."""
        vals = [getattr(self, f) for f in _AGG_FIELDS]
        vals[_EDGES_AT] = [tuple([getattr(e, f) for f in _EDGE_FIELDS]) for e in self.edges]
        return (SCHEMA_VERSION, *vals)

    @classmethod
    def from_wire(cls, t: tuple) -> "SessionAgg":
        if t[0] != SCHEMA_VERSION:
            raise ValueError(f"SessionAgg wire version {t[0]!r}, expected {SCHEMA_VERSION}")
        vals = list(t[1:])
        vals[_EDGES_AT] = [Edge(*e) for e in vals[_EDGES_AT]]
        return cls(*vals)

    @classmethod
    def from_dict(cls, d: dict) -> "SessionAgg":
        """Reads schema 1, 2 and 3 (a schema-1 aggregate has xm None; before 3, marks {});
        rejects any other "v" with
        ValueError (no silent misreads); unknown keys ignored."""
        if d.get("v") not in SCHEMA_READ:
            raise ValueError(f"SessionAgg schema version {d.get('v')!r}, expected {SCHEMA_VERSION}")
        known = cls.__dataclass_fields__
        kw = {k: v for k, v in d.items() if k in known}
        ef = Edge.__dataclass_fields__
        kw["edges"] = [Edge(**{k: v for k, v in e.items() if k in ef}) for e in d.get("edges", ())]
        return cls(**kw)


_AGG_FIELDS = tuple(SessionAgg.__dataclass_fields__)
_EDGE_FIELDS = tuple(Edge.__dataclass_fields__)
_EDGES_AT = _AGG_FIELDS.index("edges")
_SCALARS = (str, int, float, bool, type(None))


def _plain(v):
    """A deep copy of v as asdict would make it (lists, dicts, tuples, Edge dataclasses)."""
    t = type(v)
    if t in _SCALARS:
        return v
    if t is list:
        return [x if type(x) in _SCALARS else _plain(x) for x in v]
    if t is dict:
        return {(k if type(k) in _SCALARS else _plain(k)): (x if type(x) in _SCALARS
                                                            else _plain(x))
                for k, x in v.items()}
    if t is tuple:
        return tuple(x if type(x) in _SCALARS else _plain(x) for x in v)
    if t is Edge:
        return {f: (x if type(x) in _SCALARS else _plain(x))
                for f in _EDGE_FIELDS for x in (getattr(v, f),)}
    return asdict(v) if hasattr(v, "__dataclass_fields__") else deepcopy(v)


# ------------------------------------------------------------------------------ helpers

@lru_cache(maxsize=4096)
def _rule_labels(rules: tuple[str, ...], groups: tuple[str, ...]) -> tuple[str, ...]:
    """"GROUP/ruleid" for each rule id of a verdict. A verdict keeps rule ids and groups
    separately, so the group of a DRS rule is found by its numeric family (942xxx is SQLI,
    ...), a bot rule by the Bots group, anything else by elimination."""
    out = []
    for rid in rules:
        g = ""
        fam = _DRS_FAMILY.get(rid[:3]) if rid[:3].isdigit() else None
        if fam:
            g = next((x for x in groups if x.upper().startswith(fam)), "")
        elif rid.startswith("Bot"):
            g = next((x for x in groups if x.endswith("Bots")), "")
        elif rid[:2] == "99" and rid.isdigit():
            g = next((x for x in groups if x.startswith("MS-ThreatIntel")), "")
        if not g:
            rest = [x for x in groups if x not in ("BLOCKING",)]
            g = rest[0] if len(rest) == 1 else ("custom" if "custom" in groups else
                                                 (rest[0] if rest else "?"))
        out.append(_intern(f"{g}/{rid}"))
    return tuple(out)


_DRS_FAMILY = {"911": "METHOD", "913": "SCANNER", "920": "PROTOCOL-ENF", "921": "PROTOCOL-ATT",
               "930": "LFI", "931": "RFI", "932": "RCE", "933": "PHP", "934": "NODEJS",
               "941": "XSS", "942": "SQLI", "943": "FIX", "944": "JAVA", "949": "BLOCKING"}


@lru_cache(maxsize=65_536)
def _agent_hits(ua: str, agents: tuple[str, ...]) -> tuple[str, ...]:
    """The agent_uas entries contained in a raw user agent (case-insensitive)."""
    if not ua or not agents:
        return ()
    low = ua.lower()
    return tuple(a for a in agents if a and a.lower() in low)


@lru_cache(maxsize=262_144)
def _net(ip: str, asn: int, v4: int, v6: int) -> str:
    if asn:
        return _intern(f"AS{asn}")
    return _intern(subnet_of(ip, v4, v6)) if ip else ""


class _Params:
    """The Config values the accumulators read per request, resolved once per config."""
    __slots__ = ("bw", "fw", "aw", "ecap", "small", "pcap", "agents", "v4", "v6", "beacon_min",
                 "cisa", "auth")

    def __init__(self, cfg: Config) -> None:
        self.bw = float(cfg.burst_window)
        self.fw = float(cfg.failure_window)
        self.aw = float(cfg.agentic_window)
        self.ecap = max(1, int(cfg.edge_cap))
        self.small = int(cfg.stuffing_small_body)
        self.pcap = int(cfg.profile_set_cap)
        self.agents = tuple(cfg.agent_uas or ())
        self.v4 = int(cfg.net_prefix_v4)
        self.v6 = int(cfg.net_prefix_v6)
        self.beacon_min = int(cfg.beacon_min)
        self.cisa = cisa.for_cfg(cfg)
        self.auth = cisa.authorizer(cfg)


_PARAMS: dict[int, tuple] = {}
_DEFAULT_CFG: list = []


def _params(cfg: Config) -> _Params:
    p = _PARAMS.get(id(cfg))
    if p is not None and p[0] is cfg:
        return p[1]
    if len(_PARAMS) > 64:
        _PARAMS.clear()
    pp = _Params(cfg)
    _PARAMS[id(cfg)] = (cfg, pp)
    return pp


def _default_cfg() -> Config:
    if not _DEFAULT_CFG:
        _DEFAULT_CFG.append(Config())
    return _DEFAULT_CFG[0]


_MOTIFS: list = []


def _motifs():
    """motifs.py, when present (imported on first use so this module does not depend on it at
    import time); None otherwise, and the sequence fields of SessionAgg keep their defaults."""
    if not _MOTIFS:
        try:
            from . import motifs as m
            if not hasattr(m, "MotifAcc") or not hasattr(m, "step_symbol"):
                m = None
        except ImportError:
            m = None
        _MOTIFS.append(m)
    return _MOTIFS[0]


def interval_timing(ivh: dict, gaps: int) -> tuple[float, float, float]:
    """(period_s, jitter_s, periodic_share) from an edge's interval histogram (section 13.2):
    the three adjacent buckets with the most gaps are the mode window (ties: the earlier one);
    the period is the mean gap inside it and the jitter its population standard deviation;
    gaps in the buckets around 2x and 3x the period are missed beats."""
    if not ivh or gaps <= 0:
        return 0.0, 0.0, 0.0
    best_b, best_n = None, -1
    for b in sorted(ivh):
        n = sum(ivh[x][0] for x in (b - 1, b, b + 1) if x in ivh)
        if n > best_n:
            best_b, best_n = b, n
    win = [ivh[x] for x in (best_b - 1, best_b, best_b + 1) if x in ivh]
    n = sum(w[0] for w in win)
    s = sum(w[1] for w in win)
    ss = sum(w[2] for w in win)
    period = s / n
    var = ss / n - period * period
    jitter = math.sqrt(var) if var > 0 else 0.0
    missed = 0
    used = {best_b - 1, best_b, best_b + 1}
    for mult in (2, 3):
        c = _iv_bucket(period * mult)
        for x in (c - 1, c, c + 1):
            if x in ivh and x not in used:
                used.add(x)
                missed += ivh[x][0]
    return period, jitter, (n + missed) / gaps


# ------------------------------------------------------------------------------ accumulators

def _ek(e, k) -> None:
    """Note on edge `e` that one of its requests credited rid key `k` (EdgeAcc.rks, first-seen
    order; DESIGN.md 27.4)."""
    ks = e.rks
    if ks is None:
        e.rks = [k]
    elif k not in ks:
        ks.append(k)


def _cap_put(d: dict, k, n: int, cap: int) -> int:
    """d[k] += n among the `cap` smallest keys (code point). Returns the count dropped: n when k
    is beyond them, the evicted key's count when k displaces the largest, else 0. The kept keys
    and their counts, and so the total dropped, do not depend on the arrival order."""
    if k in d:
        d[k] += n
        return 0
    if len(d) < cap:
        d[k] = n
        return 0
    m = max(d)
    if k > m:
        return n
    x = d.pop(m)
    d[k] = n
    return x


def _ioc_rank(m, r) -> int:
    """0..3: cisa.RANK of the strength of this one record's content categories, without
    category "ip" (the roles @a/@c and text mentions of listed addresses: an address is a
    column property, never a per-resource reason; DESIGN.md 27.4). Not Info.strength, which
    includes them."""
    inf = m.info(r.ioc, r.category)
    cats = tuple(x for x in inf.cats if x[0] != "ip")
    return cisa.RANK.get(cisa.strength_of(cats, inf.clause if cats else ""), 0)


class EdgeAcc:
    """One (host, METHOD, route) of a session, accumulated (section 2.2)."""
    __slots__ = ("host", "method", "route", "category", "api", "operation", "static", "sensitive",
                 "secret", "login", "script", "idx", "req", "ok", "s2", "s3", "s4", "s5", "s0",
                 "s4013", "s404", "s429", "wm", "wb", "wt", "bin", "bout", "maxout", "lat_sum",
                 "lat_max", "first", "last", "k", "mean", "m2", "ids", "last_id", "mono_up",
                 "mono_pairs", "qsets", "qkeys", "errors", "ivh", "ivh_over", "lfail", "lok",
                 "rks")

    def __init__(self, r: WebRequest, idx: int, other: bool = False) -> None:
        if other:
            self.host, self.method, self.route = OTHER_EDGE
            self.category = self.api = self.operation = self.sensitive = ""
            self.static = self.secret = self.login = self.script = False
        else:
            f = r.flags
            self.host, self.method, self.route = r.host, r.method, r.route
            self.category, self.api, self.operation = r.category, r.api, r.operation
            self.static = bool(f & B_STATIC)
            self.sensitive = r.sensitive
            self.secret = bool(f & B_SECRET)
            self.login = bool(f & B_LOGIN)
            self.script = bool(f & B_SCRIPT)
        self.idx = idx
        self.req = self.ok = self.s2 = self.s3 = self.s4 = self.s5 = self.s0 = 0
        self.s4013 = self.s404 = self.s429 = self.wm = self.wb = self.wt = 0
        self.bin = self.bout = self.maxout = 0
        self.lat_sum = self.lat_max = 0.0
        self.first = self.last = r.ts
        self.k = 0
        self.mean = self.m2 = 0.0
        self.ids = None
        self.last_id = None
        self.mono_up = self.mono_pairs = 0
        self.qsets = None
        self.qkeys = None
        self.errors = None
        self.ivh = None
        self.ivh_over = 0
        self.lfail = self.lok = 0
        self.rks = None

    def add(self, r: WebRequest, late: bool, small: int, through: bool) -> None:
        s = r.status
        self.req += 1
        if 200 <= s < 400 and not (r.waf is not None and r.waf.blocked):
            self.ok += 1
        if s == 499 or (s == 0 and not r.flags & B_WAF_ONLY):
            self.s0 += 1
        elif s < 300:
            if s >= 200:
                self.s2 += 1
        elif s < 400:
            self.s3 += 1
        elif s < 500:
            self.s4 += 1
            if s == 404:
                self.s404 += 1
            elif s == 401 or s == 403:
                self.s4013 += 1
            elif s == 429:
                self.s429 += 1
        else:
            self.s5 += 1
        w = r.waf
        if w is not None:
            if w.matched:
                self.wm += 1
            if w.blocked:
                self.wb += 1
            if through:
                self.wt += 1
        self.bin += r.bytes_in
        bo = r.bytes_out
        self.bout += bo
        if bo > self.maxout:
            self.maxout = bo
        lat = r.latency_ms
        self.lat_sum += lat
        if lat > self.lat_max:
            self.lat_max = lat
        ts = r.ts
        if not late and self.req > 1:
            gap = ts - self.last
            # Welford's online mean / variance of the gaps
            self.k += 1
            d = gap - self.mean
            self.mean += d / self.k
            self.m2 += d * (gap - self.mean)
            ivh = self.ivh
            if ivh is None:
                ivh = self.ivh = {}
            b = _iv_bucket(gap)
            cell = ivh.get(b)
            if cell is not None:
                cell[0] += 1
                cell[1] += gap
                cell[2] += gap * gap
            elif len(ivh) < IVH_BUCKETS:
                ivh[b] = [1, gap, gap * gap]
            else:
                self.ivh_over += 1
        if ts > self.last:
            self.last = ts
        elif ts < self.first:
            self.first = ts
        ids = r.ids
        if ids:
            st = self.ids
            if st is None:
                st = self.ids = set()
            if len(st) < IDS_CAP:
                st.update(ids)
            v = ids[0]
            if v.isdigit():
                n = int(v)
                if self.last_id is not None:
                    self.mono_pairs += 1
                    if n > self.last_id:
                        self.mono_up += 1
                self.last_id = n
        qk = r.query_keys
        if qk:
            qs = self.qsets
            if qs is None:
                qs = self.qsets = set()
                self.qkeys = set()
            if len(qs) < QSET_CAP:
                qs.add(qk)
            kk = self.qkeys
            if len(kk) < QKEYS_CAP:
                for x in qk:
                    if len(kk) >= QKEYS_CAP:
                        break
                    kk.add(x)
        e = r.error
        if e:
            er = self.errors
            if er is None:
                er = self.errors = {}
            if e in er:
                er[e] += 1
            elif len(er) < EDGE_ERRORS_CAP:
                er[e] = 1
        if self.login and r.method not in _READ_METHODS:
            if s in _LOGIN_FAIL or (s == 200 and bo < small):
                self.lfail += 1
            elif s in _LOGIN_OK or s == 200:
                self.lok += 1

    def to_edge(self, beacon_min: int) -> Edge:
        k = self.k
        mean = self.mean if k >= 1 else 0.0
        cv = (math.sqrt(self.m2 / k) / mean if mean > 0 else None) if k >= 2 else None
        ids = self.ids or ()
        period = jitter = share = 0.0
        if self.req >= beacon_min and self.ivh:
            period, jitter, share = interval_timing(self.ivh, k)
        return Edge(
            host=self.host, method=self.method, route=self.route, category=self.category,
            api=self.api, operation=self.operation, static=self.static, sensitive=self.sensitive,
            secret=self.secret, login=self.login, script=self.script, requests=self.req,
            ok=self.ok, s2xx=self.s2, s3xx=self.s3, s4xx=self.s4, s5xx=self.s5, s0=self.s0,
            s401_403=self.s4013, s404=self.s404, s429=self.s429, waf_matched=self.wm,
            waf_blocked=self.wb, waf_through=self.wt, bytes_in=self.bin, bytes_out=self.bout,
            max_bytes_out=self.maxout, lat_sum=self.lat_sum, lat_max=self.lat_max,
            first=self.first, last=self.last, iv_mean=mean, iv_cv=cv, distinct_ids=len(ids),
            ids_sample=sorted(ids)[:8],
            ids_monotonic=self.mono_pairs >= 2 and self.mono_up >= 0.9 * self.mono_pairs,
            qkey_sets=len(self.qsets or ()), query_keys=sorted(self.qkeys or ())[:QKEYS_CAP],
            login_failed=self.lfail, login_ok=self.lok, errors=dict(sorted((self.errors or {}).items())),
            period_s=period, jitter_s=jitter, periodic_share=share)


class SessionAcc:
    """The accumulator behind every SessionAgg (section 2.2). A Sessionizer factory:
    SessionAcc(view, start) (default Config) or acc_factory(cfg). add() is O(1) amortised;
    finish(cfg) builds the schema-v1 aggregate once."""

    __slots__ = ("entity", "kind", "display", "start", "last", "n", "truncated", "late", "p", "cfg",
                 "c", "cn", "edges", "tw", "tempo", "rw", "rwc", "burst", "fw", "fail", "aw", "awc",
                 "rwin", "ok", "routes", "routes_over", "r404", "r404_over", "sens", "sens_ok",
                 "xff_n", "xff_ips", "xff_bogon", "dhosts", "threat", "waf_vars", "attack_seen",
                 "s5xx_aa", "waf_through", "waf_through_ok", "bytes_in", "bytes_out", "sni",
                 "old_tls", "http10", "static_n", "last_ok", "scanner", "agent", "mot", "probed",
                 "sig", "oksig", "joined", "fb", "oab", "fwd", "addr", "nblk", "rids", "cx",
                 "rrules", "rrules_over", "xm", "mk", "mk_on")

    def __init__(self, view: View, start: float, cfg: Config | None = None) -> None:
        cfg = cfg if cfg is not None else _default_cfg()
        self.cfg = cfg
        self.p = _params(cfg)
        self.entity, self.kind, self.display = view.entity, view.kind, view.display
        self.start = self.last = start
        # Threat IPs counters (section 25): first block, successes after it, forwarded requests
        self.fb = 0.0
        self.oab = self.fwd = self.nblk = 0
        self.addr = view.entity[3:].split("|", 1)[0] if view.kind == "ip" else ""
        self.rids: dict = {}
        self.rrules = {}
        self.rrules_over = 0
        self.cx = None              # cisa.SummaryAcc of the requests with indicator hits
        self.n = self.truncated = self.late = 0
        self.c: dict = {}
        self.cn = [0] * len(_FIELDS)
        self.edges: dict = {}
        self.tw: deque = deque()
        self.rw: deque = deque()
        self.rwc: dict = {}
        self.fw: deque = deque()
        self.aw: deque = deque()
        self.awc: dict = {}
        self.tempo = self.burst = self.fail = self.rwin = 0
        self.joined = 0
        self.ok: list = [None] * len(_OK)
        self.routes: set = set()
        self.r404: set = set()
        self.routes_over = self.r404_over = 0
        self.sens: dict = {}
        self.sens_ok: set = set()
        self.xff_n = self.xff_bogon = 0
        self.xff_ips: set = set()
        self.dhosts: set = set()
        self.threat: set = set()
        self.waf_vars: set = set()
        self.attack_seen = False
        self.s5xx_aa = self.waf_through = self.waf_through_ok = 0
        self.bytes_in = self.bytes_out = 0
        self.sni = self.old_tls = self.http10 = self.static_n = 0
        self.last_ok = 0.0
        self.scanner = False
        self.agent: set = set()
        self.probed = False
        self.sig: dict | None = {}
        self.oksig: dict | None = {}
        m = _motifs()
        self.mot = m.MotifAcc(cfg) if m is not None else None
        self.xm = XAcc(cfg) if m is not None else None
        # marks (design 0.1.7 6.4): counted once per request - in its ip: or origin: view,
        # or in a key / user view of a request with no ip: view; never in net: copies
        self.mk = None
        self.mk_on = cfg.marks_enabled and (
            view.kind in ("ip", "origin") or (view.kind in ("key", "user") and not any(
                p.startswith("ip:") for p in view.peers)))

    # -- counters
    def _cnt(self, f: int, v: str, w: int = 1) -> None:
        c = self.c
        k = (f, v)
        if k in c:
            c[k] += w
        elif self.cn[f] < FIELD_CAP:
            c[k] = w
            self.cn[f] += 1
        else:
            k = _OTHER_KEYS[f]
            c[k] = c.get(k, 0) + w

    def _ok(self, f: int, v: str) -> None:
        s = self.ok[f]
        if s is None:
            s = self.ok[f] = set()
        if len(s) < self.p.pcap:
            s.add(v)

    def _sig_cnt(self, k: tuple, n: int) -> None:
        cnt = self._cnt
        for f, v in zip(_SIG_FIELDS, k):
            if v or f in _SIG_ALWAYS:
                cnt(f, v, n)
        tls = k[13]
        if tls == "1.0" or tls == "1.1":
            self.old_tls += n
        if k[14] == "1.0" and k[5] in BROWSERS:
            self.http10 += n

    def _explode(self) -> None:
        sg, self.sig = self.sig, None
        if sg:
            for k, n in sg.items():
                self._sig_cnt(k, n)

    def _ok_sig(self, k: tuple) -> None:
        okf = self._ok
        for f, v in zip(_OK_SIG_FIELDS, k):
            if v:
                okf(f, v)

    def _explode_ok(self) -> None:
        osg, self.oksig = self.oksig, None
        if osg:
            for k in osg:
                self._ok_sig(k)

    def truncate(self, r: WebRequest, view: View) -> None:
        """A request after cfg.window: counted, not analysed."""
        self.truncated += 1

    def _rid(self, k: str, ts: float, st: int, blocked: bool, ok: bool, oab: bool,
             joined: bool, wdet: bool, iocr: int) -> str:
        """One request towards resource key "<cat>|<resourceId>" (RID_SESSION_CAP keys, the
        rest under OTHER); returns the key counted. The vector is assets.R_* (DESIGN.md
        27.4): requests, blocked, ok, ok after block, joined, 2xx, 3xx, 401/403, 404, other
        4xx, 5xx, none, WAF detect, first, last, CISA hits, qualifying CISA hits."""
        rc = self.rids.get(k)
        if rc is None:
            if len(self.rids) >= RID_SESSION_CAP:
                k = OTHER
                rc = self.rids.get(k)
            if rc is None:
                rc = self.rids[k] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, ts, ts, 0, 0]
        rc[0] += 1
        if blocked:
            rc[1] += 1
        if ok:
            rc[2] += 1
            if oab:
                rc[3] += 1
        if joined:
            rc[4] += 1
        if 200 <= st < 300:
            rc[5] += 1
        elif 300 <= st < 400:
            rc[6] += 1
        elif st == 401 or st == 403:
            rc[7] += 1
        elif st == 404:
            rc[8] += 1
        elif 400 <= st < 500:
            rc[9] += 1
        elif st >= 500:
            rc[10] += 1
        else:
            rc[11] += 1
        if wdet:
            rc[12] += 1
        if ts < rc[13]:
            rc[13] = ts
        if ts > rc[14]:
            rc[14] = ts
        if iocr:
            rc[15] += 1
            if iocr >= 2:
                rc[16] += 1
        return k

    def _rids(self, r: WebRequest, e: "EdgeAcc", w, cat: str, s: int, ok: bool, ts: float,
              ip: str) -> None:
        """The resource ids of one request of an ip: session (DESIGN.md 25.5, 27.4)."""
        p = self.p
        blk = w is not None and w.blocked
        fb = self.fb
        # an APIM row with an exact Front Door join is credited through its front request
        # (the two can share this session: count it once); its backend arrives as the front
        # row's origin_rid2 (DESIGN.md 27.3)
        if cat == "apim" and r.corr == "exact":
            return
        iocr = _ioc_rank(p.cisa, r) if r.ioc and p.cisa is not None else 0
        if iocr >= 2 and (blk or (bool(p.auth) and p.auth(ip, r.user, r.ua, ts))):
            # a WAF-blocked or cisa_authorized hit is never a "got through" reason (27.4)
            iocr = 1
        rid = r.resource_id
        if rid:
            k = self._rid(("afd|" if cat == "waf" else "agw|" if cat == "agwf" else cat + "|")
                          + rid, ts, s, blk, ok,
                          ok and fb > 0 and ts >= fb, False,
                          w is not None and w.matched and not blk, iocr)
            _ek(e, k)
            if w is not None and w.rules and k != OTHER:
                rr = self.rrules.get(k)
                if rr is None:
                    rr = self.rrules[k] = {}
                for lab in _rule_labels(w.rules, w.groups):
                    self.rrules_over += _cap_put(rr, lab, 1, RID_RULES_CAP)
        # the APIM service or App Service site a join tied this front request to: the backend
        # the request reached also counts as targeted, with the origin's status
        for orid in (r.origin_rid, r.origin_rid2):
            if orid:
                sb = r.origin_status or s
                okb = 200 <= sb < 400 and not blk
                _ek(e, self._rid(orid, ts, sb, False, okb, okb and fb > 0 and ts >= fb, True,
                                 False, iocr))

    # -- the hot path
    def add(self, r: WebRequest, view: View) -> None:
        p = self.p
        cnt = self._cnt
        ts = r.ts
        self.n += 1
        late = ts < self.last
        if late:
            self.late += 1
        else:
            self.last = ts
        if r.corr and self.kind == "origin" and r.category == "app":
            # An App Service request joined to its Front Door / APIM request: the front request
            # already carries it (origin status, sub-status) in the client's own session. Here
            # it only counts towards the site's front-tier share; mixing every client's
            # scanning, enumeration and downloads into one site session would make the site
            # itself look like an attacker.
            self.joined += 1
            return
        xm = self.xm
        if xm is not None and not (self.kind == "ip" and r.corr == "exact"
                                   and r.category == "apim"):
            xm.tadd(r, ts)          # traffic features (design 0.1.7 section 4): every request
        f = r.flags
        if r.marks and self.mk_on and not (r.corr == "exact" and r.category == "apim"):
            mk = self.mk
            if mk is None:
                from .artex import MAcc
                mk = self.mk = MAcc(self.cfg.marks_ids_max)
            w = r.waf
            back = ""
            if self.kind == "origin":
                for b, k in _VIA_FRONT:
                    if f & b:
                        back = k
                        break
            mk.add(r.marks, ts, r.category, r.host,
                   bool(f & _PAYLOAD_MASK) or (w is not None and w.matched
                                               and not ATTACK_GROUPS.isdisjoint(w.groups)),
                   back)
        s = r.status
        static = f & B_STATIC
        route = r.route
        host = r.host
        method = r.method
        sc = r.status_class
        fam = r.ua_family
        ip = r.socket_ip or (r.xff if not f & B_XFF else "") or r.client_ip
        if r.ioc and p.cisa is not None and not (self.kind == "ip" and r.corr == "exact"
                                                 and r.category == "apim"):
            cx = self.cx
            if cx is None:
                cx = self.cx = cisa.SummaryAcc(p.cisa)
            cx.add(r.ioc, r.category, ts, bool(p.auth) and p.auth(ip, r.user, r.ua, ts))
        net = _net(ip, r.asn, p.v4, p.v6) if ip else ""
        api = _api_key(r.api, r.operation) if r.api else ""
        # The plain counters of a request go in as one signature tuple: most requests of a
        # session share host, client, UA, status class, ..., so this is one dict update
        # instead of ~15. Signatures are exploded into the per-field counters (in first-seen
        # order, so the 64-value caps admit the same values) at finish, or when there are
        # too many distinct ones.
        k = (r.category, host, r.resource, method, sc, fam, r.ja4, ip, net,
             net if r.asn else "", r.country, api, r.subscription, r.tls, r.http_version,
             r.cache, r.error, method if method in UNUSUAL_METHODS else "")
        sg = self.sig
        if sg is not None:
            if k in sg:
                sg[k] += 1
            elif len(sg) < SIG_CAP:
                sg[k] = 1
            else:
                self._explode()
                self._sig_cnt(k, 1)
        else:
            self._sig_cnt(k, 1)
        self.bytes_in += r.bytes_in
        self.bytes_out += r.bytes_out
        # WAF
        w = r.waf
        through = False
        if w is not None:
            for g in w.groups:
                cnt(F_WGROUP, g)
            for lab in _rule_labels(w.rules, w.groups):
                cnt(F_WRULE, lab)
            if w.mode:
                cnt(F_WMODE, w.mode)
            if w.final_action:
                cnt(F_WACT, w.final_action)
            for x in w.custom:
                cnt(F_WCUSTOM, x)
            if w.bot:
                cnt(F_BOT, w.bot)
            if w.challenge:
                cnt(F_CHAL, w.challenge)
            if w.match_vars and len(self.waf_vars) < SMALL_SET:
                for x in w.match_vars:
                    if len(self.waf_vars) < SMALL_SET:
                        self.waf_vars.add(x)
            if w.matched:
                self.attack_seen = True
                # matched by an attack rule, not blocked, and the origin answered (2xx or 5xx)
                if (not w.blocked and (200 <= s < 300 or s >= 500)
                        and not ATTACK_GROUPS.isdisjoint(w.groups)):
                    through = True
                    self.waf_through += 1
                    if s < 300:
                        self.waf_through_ok += 1
        if f & _PAYLOAD_MASK:
            self.attack_seen = True
            for bit, kind in _PAYLOADS:
                if f & bit:
                    cnt(F_PAYLOAD, kind)
        if self.attack_seen and (s >= 500 or (s == 0 and not f & B_WAF_ONLY)):
            self.s5xx_aa += 1
        # front tier
        if f & B_XFF:
            self.xff_n += 1
            cip = r.xff if r.category == "apim" else r.client_ip     # the claimed address
            if len(self.xff_ips) < XFF_IPS:
                self.xff_ips.add(cip)
            if _bogon(cip):
                self.xff_bogon += 1
        if f & B_DIRECT:
            cnt(F_DIRECT, r.resource or host)
            if len(self.dhosts) < SMALL_SET:
                self.dhosts.add(host)
        if f & B_SNI:
            self.sni += 1
        if f & B_SCANNER:
            self.scanner = True
        if r.threat and len(self.threat) < SMALL_SET:
            self.threat.add(r.threat)
        if p.agents and r.ua:
            hits = _agent_hits(r.ua, p.agents)
            if hits:
                self.agent.update(hits)
        # sensitive routes
        fam_s = r.sensitive
        if fam_s:
            rs = self.sens.get(fam_s)
            if rs is None:
                rs = self.sens[fam_s] = set()
            if len(rs) < SENS_ROUTES:
                rs.add(route)
            if f & B_SECRET and 200 <= s < 300 and len(self.sens_ok) < SENS_OK:
                self.sens_ok.add(f"{method} {route}")
        # edges
        key = (host, method, route)
        edges = self.edges
        e = edges.get(key)
        new_e = False
        if e is None:
            if len(edges) < p.ecap:
                new_e = True
                e = edges[key] = EdgeAcc(r, len(edges))
            else:
                e = edges.get(OTHER_EDGE)
                if e is None:
                    e = edges[OTHER_EDGE] = EdgeAcc(r, len(edges), other=True)
        e.add(r, late, p.small, through)
        # what successful requests used
        ok = 200 <= s < 400 and not (w is not None and w.blocked)
        if w is not None and w.blocked:
            self.nblk += 1
            if self.fb == 0.0 or ts < self.fb:
                self.fb = ts
        elif ok and self.fb and ts >= self.fb:
            self.oab += 1
        if self.addr:
            cat = r.category
            if self.addr != (r.socket_ip if cat in AFD_ONLY_CATS else r.client_ip):
                self.fwd += 1
            self._rids(r, e, w, cat, s, ok, ts, ip)
        if ok:
            if ts > self.last_ok:
                self.last_ok = ts
            if not static:
                rs = self.ok[O_ROUTE]
                if rs is None:
                    rs = self.ok[O_ROUTE] = set()
                if len(rs) < p.pcap:
                    rs.add(f"{host}|{method} {route}")
            ok_k = (host, method, fam, r.ja4, net, r.country, api, sc)
            osg = self.oksig
            if osg is not None:
                if ok_k not in osg:
                    if len(osg) < SIG_CAP:
                        osg[ok_k] = None
                    else:
                        self._explode_ok()
                        self._ok_sig(ok_k)
            else:
                self._ok_sig(ok_k)
        # distinct routes and sliding windows (time-ordered requests only)
        if static:
            self.static_n += 1
        else:
            if len(self.routes) < ROUTES_CAP:
                self.routes.add(route)
            elif route not in self.routes:
                self.routes_over += 1
            if s == 404:
                if len(self.r404) < ROUTES_CAP:
                    self.r404.add(route)
                elif route not in self.r404:
                    self.r404_over += 1
        if not late:
            # same comparison as the list-based reference (t - first > window), so the
            # windows agree to the last floating-point bit
            tw = self.tw
            tw.append(ts)
            bw = p.bw
            while ts - tw[0] > bw:
                tw.popleft()
            if len(tw) > self.tempo:
                self.tempo = len(tw)
            if not static:
                self.burst = _slide(self.rw, self.rwc, ts, route, bw, self.burst)
                self.rwin = _slide(self.aw, self.awc, ts, route, p.aw, self.rwin)
            if s == 401 or s == 403:
                fw = self.fw
                fw.append(ts)
                fwin = p.fw
                while ts - fw[0] > fwin:
                    fw.popleft()
                if len(fw) > self.fail:
                    self.fail = len(fw)
        # targets and peers of the view
        if view.target:
            cnt(F_TARGET, view.target)
        for x in view.peers:
            cnt(F_PEER, x)
        # sequences, timing, retries and stages
        mot = self.mot
        if mot is not None:
            sym = _MOT[0].step_symbol(r, self.probed)
            mot.add(r, e.idx, sym, ts)
            if sym != _SYM_F:
                self.xm.add(r, sym, ts, new_e)
            if not self.probed and (sym in _PROBE_SYMS or (sym == _SYM_A and method not in _READ_METHODS)):
                self.probed = True

    # -- output
    def finish(self, cfg: Config | None = None) -> SessionAgg:
        cfg = cfg if cfg is not None else self.cfg
        p = _params(cfg)
        self._explode()
        self._explode_ok()
        per: list[dict] = [{} for _ in _FIELDS]
        for (f, v), n in self.c.items():
            per[f][v] = n
        d = {name: dict(sorted(per[i].items())) for i, name in enumerate(_FIELDS)}
        peers = sorted(d["peers"].items(), key=lambda kv: (-kv[1], kv[0]))[:PEERS_TOP]
        d["peers"] = dict(sorted(peers))
        edge_accs = sorted(self.edges.values(), key=lambda e: e.idx)
        edges = [ea.to_edge(p.beacon_min) for ea in edge_accs]
        okl = {name: sorted(s) if s else [] for name, s in zip(_OK, self.ok)}
        xff = {}
        if self.xff_n:
            xff = {"spoofed": self.xff_n, "client_ips": len(self.xff_ips), "bogon": self.xff_bogon,
                   "examples": sorted(self.xff_ips)[:5]}
        agg = SessionAgg(
            session_id=session_id(self.entity, self.start), entity=self.entity,
            display=self.display, kind=self.kind, start=self.start, end=self.last,
            requests=self.n - self.joined, truncated=self.truncated, last_ok=self.last_ok,
            joined=self.joined,
            edges=sorted(edges, key=lambda e: (-e.requests, e.host, e.method, e.route)),
            waf_vars=sorted(self.waf_vars), waf_through=self.waf_through,
            waf_through_ok=self.waf_through_ok, bytes_in=self.bytes_in, bytes_out=self.bytes_out,
            burst_routes=self.burst, tempo=self.tempo, fail_burst=self.fail,
            distinct_routes=len(self.routes) + self.routes_over,
            distinct_404_routes=len(self.r404) + self.r404_over,
            sensitive={k: sorted(v) for k, v in sorted(self.sens.items())},
            sensitive_ok=sorted(self.sens_ok), s5xx_after_attack=self.s5xx_aa, xff=xff,
            sni_mismatch=self.sni, direct_hosts=sorted(self.dhosts), old_tls=self.old_tls,
            http10_browser=self.http10, threat=sorted(self.threat), known_scanner=self.scanner,
            routes_window=self.rwin, static_requests=self.static_n, agent_ua=sorted(self.agent),
            first_block=self.fb, ok_after_block=self.oab, forwarded=self.fwd,
            resource_ids={k: list(v) for k, v in sorted(self.rids.items())},
            cisa=self.cx.to_dict() if self.cx is not None else None,
            **d, **okl)
        if self.addr and self.rids:
            # DESIGN.md 27.4: edge_rm[i] is the bit mask of the rid keys the i-th (sorted) edge
            # carried, bit j for the j-th non-(other) key in code point order (<= 32 keys)
            ki = {k: i for i, k in enumerate(k for k in sorted(self.rids) if k != OTHER)}
            order = sorted(range(len(edges)), key=lambda i: (-edges[i].requests, edges[i].host,
                                                             edges[i].method, edges[i].route))
            em = []
            for i in order:
                m = 0
                for k in edge_accs[i].rks or ():
                    j = ki.get(k)
                    if j is not None:
                        m |= 1 << j
                em.append(m)
            agg.edge_rm = em
            rr = {k: dict(sorted(v.items())) for k, v in sorted(self.rrules.items())}
            if self.rrules_over:
                # the rule hits the label cap dropped, under the key "\x00" (no rid key; it
                # sorts first): FPRINT adds them to dropped.rules_over (DESIGN.md 27.4)
                rr = {RULES_OVER: {"hits": self.rrules_over}, **rr}
            agg.rid_rules = rr
        # the session's timing from its best periodic edge (motifs.py refines this)
        best = None
        for e in edges:
            if e.requests >= p.beacon_min and e.periodic_share > 0:
                score = e.periodic_share * math.log2(e.requests)
                if best is None or score > best[0]:
                    best = (score, e)
        if best is not None:
            e = best[1]
            agg.period_s, agg.jitter_s, agg.periodic_share = e.period_s, e.jitter_s, e.periodic_share
            agg.period_edge = f"{e.method} {e.route}"
        if self.mot is not None:
            self.mot.finish(agg, edge_accs, cfg)
            agg.xm = self.xm.finish(agg.step_head)
        if self.mk is not None:
            # review R22: a session with an upload or web-shell signal makes all its IDs
            # attack-like
            agg.marks = self.mk.finish(bool(agg.uploads) or agg.shell_calls > 0)
        return agg


_MOT = _MOTIFS      # SessionAcc.add reads the module through this alias (set by _motifs())


def _slide(dq: deque, counts: dict, ts: float, key: str, window: float, best: int) -> int:
    """Sliding window of (ts, key) with a key -> count dict: returns max(best, distinct keys)."""
    dq.append((ts, key))
    counts[key] = counts.get(key, 0) + 1
    while ts - dq[0][0] > window:
        _, k = dq.popleft()
        n = counts[k] - 1
        if n:
            counts[k] = n
        else:
            del counts[k]
    n = len(counts)
    return n if n > best else best


@lru_cache(maxsize=65_536)
def _api_key(api: str, op: str) -> str:
    return _intern(f"{api}/{op}")


@lru_cache(maxsize=65_536)
def _bogon(ip: str) -> bool:
    return is_bogon(ip)


def acc_factory(cfg: Config) -> "Factory":
    """A Sessionizer factory that builds SessionAccs with this config."""
    def make(view: View, start: float) -> SessionAcc:
        return SessionAcc(view, start, cfg)
    return make


def aggregate(s: Session, cfg: Config) -> SessionAgg:
    """Feeds s.events through a SessionAcc (small inputs, tests, `show`)."""
    view = View(s.kind, s.entity, s.display)
    acc = SessionAcc(view, s.start, cfg)
    for r in s.events:
        acc.add(r, view)
    acc.truncated = s.truncated_events
    # first-seen order (Counter keeps it), so the 64-value cap admits the same values as a
    # SessionAcc fed request by request
    for t, n in s.targets.items():
        acc._cnt(F_TARGET, t, n)
    for t, n in s.peers.items():
        acc._cnt(F_PEER, t, n)
    return acc.finish(cfg)


# ------------------------------------------------------------------------------ windows (reference)

def max_distinct_in_window(times_keys: list[tuple[float, str]], window: float) -> int:
    """Sliding window: the largest number of distinct keys seen within `window` seconds."""
    best, lo = 0, 0
    counts: Counter = Counter()
    for t, k in times_keys:
        counts[k] += 1
        while t - times_keys[lo][0] > window:
            ok = times_keys[lo][1]
            counts[ok] -= 1
            if counts[ok] == 0:
                del counts[ok]
            lo += 1
        best = max(best, len(counts))
    return best


def max_count_in_window(times: list[float], window: float) -> int:
    """The largest number of events within any `window` seconds (times sorted)."""
    best, lo = 0, 0
    for hi, t in enumerate(times):
        while t - times[lo] > window:
            lo += 1
        best = max(best, hi - lo + 1)
    return best


# ------------------------------------------------------------------------------ files

def write_aggs(path: Path, aggs: Iterable[SessionAgg], cfg: Config) -> int:
    """gzip JSONL when the name ends in .gz (plain JSONL otherwise): a header line
    {"webprint_aggs": 2, "config": {...}}, then one to_dict() per line, written with
    dumps_compact. Returns the number of sessions written."""
    from .jsonio import dumps_compact, open_any
    n = 0
    with open_any(Path(path), "wt") as fp:
        fp.write(dumps_compact({"webprint_aggs": AGGS_FORMAT, "config": cfg.to_dict()}) + "\n")
        for a in aggs:
            fp.write(dumps_compact(a.to_dict()) + "\n")
            n += 1
    return n


def iter_aggs(path: Path) -> Iterator[SessionAgg]:
    """Streams either aggregate-file format: the line format above, or the older single object
    {"webprint_aggs": 1, "config": ..., "sessions": [...]} (small files)."""
    from .jsonio import loads, open_any
    with open_any(Path(path), "rb") as fp:
        first = fp.readline()
        if not first.strip():
            return
        try:
            head = loads(first)
        except ValueError:
            head = None
        if isinstance(head, dict) and head.get("webprint_aggs") == AGGS_FORMAT:
            for line in fp:
                if line.strip():
                    yield SessionAgg.from_dict(loads(line))
            return
        rest = first + fp.read()
    doc = loads(rest)
    if not isinstance(doc, dict) or "webprint_aggs" not in doc:
        raise ValueError(f"{path}: not a webprint aggregate file")
    for d in doc.get("sessions", ()):
        yield SessionAgg.from_dict(d)


# ------------------------------------------------------------------------------ across sessions

def agg_group(agg: SessionAgg, cfg: Config) -> str:
    """The partition group of a session (section 2.3.2): the network of an ip: session (its most
    frequent net key), the key of a net: session, the entity for the other kinds."""
    if agg.kind == "net":
        return agg.entity[4:]
    if agg.kind == "ip":
        if agg.nets:
            return min(agg.nets.items(), key=lambda kv: (-kv[1], kv[0]))[0]
        ip = agg.entity[3:].split("|", 1)[0]
        return net_key(ip, 0, cfg) or agg.entity
    return agg.entity


def _benign_net(agg: SessionAgg, cfg: Config) -> bool:
    """Nothing but 404/401(403) answers, no WAF match, no payload, few targets."""
    if agg.kind != "net" or len(agg.targets) > cfg.distributed_max_targets or agg.payloads:
        return False
    refused = 0
    for e in agg.edges:
        if e.waf_matched:
            return False
        refused += e.s404 + e.s401_403
    return refused == agg.requests


def _ip_subnet(agg: SessionAgg, cfg: Config) -> str:
    """The /24 (/64) of an ip: session's address."""
    return subnet_of(agg.entity[3:].split("|", 1)[0], cfg.net_prefix_v4, cfg.net_prefix_v6)


def _net_subnets(agg: SessionAgg, cfg: Config) -> set[str]:
    """The /24s (/64s) a net: session's requests came from. With ASN enrichment a net: session
    is a whole ISP or cloud provider; its own subnets are what "the same network" means."""
    v4, v6 = cfg.net_prefix_v4, cfg.net_prefix_v6
    out = {subnet_of(ip, v4, v6) for ip in agg.ips if ip != OTHER}
    out.discard("")
    return out or {agg.entity[4:]}


def _typo(agg: SessionAgg, latest: dict[str, float], cfg: Config) -> bool:
    """A held net: session that a later OK request from its own subnet explains: one client
    (one IP) mistyped a URL or a password, then carried on. Several clients failing together
    are not a typo, even when one of them then gets in (a credential-stuffing kit's winner)."""
    if not _benign_net(agg, cfg):
        return False
    ips = [ip for ip in agg.ips if ip != OTHER]
    if len(ips) > 1 or OTHER in agg.ips:
        return False
    return any(latest.get(s, 0.0) > agg.start for s in _net_subnets(agg, cfg))


class NetGroupFilter:
    """drop_benign_nets for one partition group, fed in (entity, start) order: ip: sessions
    (which sort before net: ones) leave at once and record the latest ok time of their /24
    (/64); net: sessions are held until end_group(). Memory per group: the held sessions and
    one float per /24 with an OK request."""

    def __init__(self, cfg: Config) -> None:
        self.cfg = cfg
        self.latest_ok: dict[str, float] = {}
        self.held: list[SessionAgg] = []

    def feed(self, agg: SessionAgg) -> SessionAgg | None:
        if agg.kind == "net":
            self.held.append(agg)
            return None
        if agg.kind == "ip" and agg.last_ok:
            s = _ip_subnet(agg, self.cfg)
            if agg.last_ok > self.latest_ok.get(s, 0.0):
                self.latest_ok[s] = agg.last_ok
        return agg

    def end_group(self) -> list[SessionAgg]:
        out = [a for a in self.held if not _typo(a, self.latest_ok, self.cfg)] \
            if self.held else []
        self.held = []
        self.latest_ok = {}
        return out


def drop_benign_nets(aggs: list[SessionAgg], cfg: Config) -> list[SessionAgg]:
    """entraprint's drop_typos for the web: a net: session is dropped when it touched at most
    distributed_max_targets targets, its requests were only 404/401/403 with no WAF match and no
    payload, they came from one IP, and an ip: session in its /24 (/64) had an ok request after
    it started.
    (A user mistypes a URL or a password, then carries on.) The /24 is used even with ASN
    enrichment: one customer of an ISP browsing successfully says nothing about the others.
    Order is kept."""
    latest: dict[str, float] = {}
    for a in aggs:
        if a.kind == "ip" and a.last_ok:
            s = _ip_subnet(a, cfg)
            if a.last_ok > latest.get(s, 0.0):
                latest[s] = a.last_ok
    return [a for a in aggs if not (a.kind == "net" and _typo(a, latest, cfg))]


class ThinNet(NamedTuple):
    """What mark_distributed needs of a thin net: session (a projection, section 2.3.5)."""
    session_id: str
    start: float
    mode: str               # "stuffing" | "scan"
    targets: tuple[str, ...]
    ckey: str               # the network (cluster key)
    subnets: tuple[str, ...] = ()   # its /24s (/64s): what is counted as distinct networks


def thin_net(agg: SessionAgg, cfg: Config) -> ThinNet | None:
    if agg.kind != "net" or not agg.targets or len(agg.targets) > cfg.distributed_max_targets:
        return None
    attempts = sum(e.login_failed + e.login_ok for e in agg.edges)
    attempts += sum(n for k, n in agg.errors.items() if k in APIM_KEY_ERRORS or k in APIM_TOKEN_ERRORS)
    mode = "stuffing" if attempts * 2 > agg.requests else "scan"
    return ThinNet(agg.session_id, agg.start, mode, tuple(sorted(agg.targets)), agg.entity[4:],
                   tuple(sorted(_net_subnets(agg, cfg))))


def distributed_marks(thins: Iterable[ThinNet], cfg: Config) -> dict[str, dict]:
    """For each (mode, target): thin sessions in start order, a sliding window of
    distributed_window over their starts, and the number of distinct networks (/24s or /64s,
    also inside one ASN-keyed net: session) in it. Every
    session of a window with >= distributed_networks networks is marked; a session in several
    qualifying windows or targets keeps the largest (ties: the smaller target)."""
    by: dict[tuple[str, str], list[ThinNet]] = {}
    for t in thins:
        for tg in t.targets:
            by.setdefault((t.mode, tg), []).append(t)
    need = int(cfg.distributed_networks)
    win = float(cfg.distributed_window)
    best: dict[str, tuple] = {}
    for (mode, target) in sorted(by):
        lst = sorted(by[(mode, target)], key=lambda t: (t.start, t.session_id))
        n = len(lst)
        if sum(len(t.subnets) or 1 for t in lst) < need:
            continue
        lo = 0
        cnt: Counter = Counter()
        los = [0] * n
        ds = [0] * n
        for hi, t in enumerate(lst):
            for k in t.subnets or (t.ckey,):
                cnt[k] += 1
            while t.start - lst[lo].start > win:
                for k in lst[lo].subnets or (lst[lo].ckey,):
                    cnt[k] -= 1
                    if not cnt[k]:
                        del cnt[k]
                lo += 1
            los[hi] = lo
            ds[hi] = len(cnt) if len(cnt) >= need else 0
        # session i lies in windows hi = i .. H(i), the last hi whose window starts at or
        # before i; both ends move forward with i, so a monotone deque gives each maximum
        dq: deque = deque()
        h = 0
        for i in range(n):
            while h < n and los[h] <= i:
                while dq and ds[dq[-1]] <= ds[h]:
                    dq.pop()
                dq.append(h)
                h += 1
            while dq and dq[0] < i:
                dq.popleft()
            d = ds[dq[0]] if dq else 0
            if d:
                sid = lst[i].session_id
                cand = (-d, target, mode)
                if sid not in best or cand < best[sid]:
                    best[sid] = cand
    return {sid: {"mode": m, "networks": -nd, "target": tg} for sid, (nd, tg, m) in best.items()}


def mark_distributed(aggs: list[SessionAgg], cfg: Config) -> None:
    """entraprint's mark_spray for the web: many thin networks on one target within
    distributed_window are one distributed scan or stuffing run (section 8.3)."""
    thins = [t for t in (thin_net(a, cfg) for a in aggs) if t is not None]
    marks = distributed_marks(thins, cfg)
    for a in aggs:
        m = marks.get(a.session_id)
        if m is not None:
            a.distributed = m


class WafBlock(NamedTuple):
    entity: str
    net: str                # /24 (/64) of an ip: entity, else ""
    host: str
    route: str
    ts: float


def _ip_net(entity: str, cfg: Config) -> str:
    if not entity.startswith("ip:"):
        return ""
    return subnet_of(entity[3:].split("|", 1)[0], cfg.net_prefix_v4, cfg.net_prefix_v6)


def waf_blocks(agg: SessionAgg, cfg: Config) -> list[WafBlock]:
    """The WAF-blocked (host, route) pairs of a session; the time is the edge's first request
    (the earliest the block can have happened)."""
    if agg.kind in ("net", "origin"):
        return []
    net = _ip_net(agg.entity, cfg)
    return [WafBlock(agg.entity, net, e.host, e.route, e.first)
            for e in agg.edges if e.waf_blocked and not e.static and e.host != OTHER]


class BlockIndex:
    """WAF blocks keyed by (entity, route) and (/24, route), at most `cap` entries, earliest
    kept (section 2.6). add() everything, then check()."""

    def __init__(self, cap: int = 1_000_000) -> None:
        self.cap = cap
        self.blocks: list[WafBlock] = []
        self.truncated = 0
        self._idx: dict | None = None

    def add(self, b: WafBlock) -> None:
        self.blocks.append(b)
        self._idx = None
        if len(self.blocks) >= 2 * self.cap:
            self._trim()

    def _trim(self) -> None:
        """Keep the `cap` earliest blocks. Bounds memory while blocks arrive (the cap used to
        apply only at the first check(), after every block was held). The sort is stable, so
        trimming early keeps exactly the blocks one sort of everything would keep."""
        self.blocks.sort(key=lambda b: (b.ts, b.entity, b.host, b.route))
        if len(self.blocks) > self.cap:
            self.truncated += len(self.blocks) - self.cap
            del self.blocks[self.cap:]

    def _index(self) -> dict:
        if self._idx is None:
            self._trim()
            idx: dict = {}
            for b in self.blocks:
                idx.setdefault(("e", b.entity, b.route), []).append(b)
                if b.net:
                    idx.setdefault(("n", b.net, b.route), []).append(b)
            self._idx = idx
        return self._idx

    def __len__(self) -> int:
        return len(self.blocks)

    def check(self, agg: SessionAgg, cfg: Config) -> list[dict]:
        """COR-003 for one session: its ok edges on a route that was blocked for the same
        entity (or /24) on another host, or answered by the origin directly, within
        waf_success_window after the block."""
        if agg.kind in ("net", "origin") or not self.blocks:
            return []
        idx = self._index()
        win = float(cfg.waf_success_window)
        nets = {_ip_net(agg.entity, cfg)} if agg.kind == "ip" else {
            subnet_of(ip, cfg.net_prefix_v4, cfg.net_prefix_v6) for ip in agg.ips if ip != OTHER}
        nets.discard("")
        found: dict[tuple, float] = {}
        for e in agg.edges:
            if not e.ok or e.static or e.host == OTHER:
                continue
            cands = list(idx.get(("e", agg.entity, e.route), ()))
            for n in sorted(nets):
                cands.extend(idx.get(("n", n, e.route), ()))
            for b in cands:
                if b.host == e.host and e.category != "app":
                    continue
                t_ok = e.first if e.first >= b.ts else (e.last if e.last >= b.ts else None)
                if t_ok is None or t_ok - b.ts > win:
                    continue
                k = (e.route, b.host, e.host)
                after = t_ok - b.ts
                if k not in found or after < found[k]:
                    found[k] = after
        out = [{"route": r, "blocked_on": bh, "ok_on": oh, "after_s": round(a, 3)}
               for (r, bh, oh), a in sorted(found.items(), key=lambda kv: (kv[1], kv[0]))]
        return out[:WAF_SUCCESS_MAX]


def mark_waf_then_success(aggs: list[SessionAgg], cfg: Config) -> None:
    """COR-003 over a whole list (section 8.3)."""
    idx = BlockIndex()
    for a in aggs:
        for b in waf_blocks(a, cfg):
            idx.add(b)
    if not len(idx):
        return
    for a in aggs:
        res = idx.check(a, cfg)
        if res:
            a.waf_then_success = res


def to_aggs(sessions: list, cfg: Config) -> list[SessionAgg]:
    """Small inputs: aggregate every session (Session or SessionAcc), then drop_benign_nets,
    mark_distributed, mark_waf_then_success. Sorted by (start, entity)."""
    aggs = [s.finish(cfg) if isinstance(s, SessionAcc) else aggregate(s, cfg) for s in sessions]
    aggs = [a for a in aggs if a.requests]      # origin sessions of joined requests only
    aggs.sort(key=lambda a: (a.start, a.entity))
    aggs = drop_benign_nets(aggs, cfg)
    mark_distributed(aggs, cfg)
    mark_waf_then_success(aggs, cfg)
    return aggs


# ------------------------------------------------------------------------------ projections

def site_via_counts(agg: SessionAgg) -> list[tuple[str, int, int]]:
    """(site, via front tier, total) contributions of one session (section 9): origin:app/<site>
    sessions count as via; origin-direct requests (`direct`) count only in the total."""
    out: dict[str, list[int]] = {}
    if agg.kind == "origin" and agg.entity.startswith("origin:app/"):
        site = agg.entity[len("origin:app/"):]
        n = agg.categories.get("app", agg.requests) + agg.joined
        out[site] = [n, n]
    for site, n in agg.direct.items():
        c = out.setdefault(site, [0, 0])
        c[1] += n
    return [(s, v, t) for s, (v, t) in sorted(out.items())]


class Projections(NamedTuple):
    """What one session contributes to the parent's cross-session work (section 2.3.5)."""
    session_id: str
    start: float
    entity: str
    thin: ThinNet | None
    blocks: tuple[WafBlock, ...]
    batch_routes: tuple[str, ...]       # "METHOD route" (ip/key/user, ok routes)
    batch_uas: tuple[str, ...]          # ok UA families (ip/key/user)
    first_use: tuple[tuple[str, str], ...]   # (table, key): route / ua / ja4
    site_via: tuple[tuple[str, int, int], ...]


def projections(agg: SessionAgg, cfg: Config) -> Projections:
    routes: tuple = ()
    uas: tuple = ()
    fu: tuple = ()
    if agg.kind in ("ip", "key", "user"):
        routes = tuple(sorted({r.split("|", 1)[1] for r in agg.ok_routes if "|" in r}))
        uas = tuple(agg.ok_ua_families)
        fu = (tuple(("route", r) for r in routes) + tuple(("ua", u) for u in uas)
              + tuple(("ja4", j) for j in agg.ok_ja4s))
    return Projections(agg.session_id, agg.start, agg.entity, thin_net(agg, cfg),
                       tuple(waf_blocks(agg, cfg)), routes, uas, fu, tuple(site_via_counts(agg)))
