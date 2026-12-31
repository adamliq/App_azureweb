"""Execution metrics of a session (DESIGN.md section 13.14, classification metrics C.1-C.13).

``XAcc`` rides in every ``SessionAcc`` next to ``MotifAcc`` and sees each **active** request
(a non-static request, step symbol other than ``F``) once, in sessionizer order. Its work per
request is O(1) amortised and its state is bounded whatever the session's length:

* two sliding rate windows (60 s and 900 s) over one list of timestamps with a head index per
  window (the 60 s window is a suffix of the 900 s one), and a new-route window (60 s); each
  window holds at most ``rate_deque_cap`` timestamps (beyond that the oldest are dropped, the
  count saturates at the cap and ``*_sat`` is set);
* a min-heap of in-flight end times (``ts + latency``) capped at ``conc_cap``;
* Welford's running mean and M2 of the inter-request gaps (no sum of squares, so no
  cancellation on long sessions);
* the reaction matrix: 9 trigger rows (the 2xx/3xx row and 8 failure kinds) x 6 reactions,
  the 8 failure rows allocated on the first failure;
* a ring of at most ``recover_k`` pending failures for error recovery;
* the first rate-limit, challenge or block event and what followed it;
* at most 256 (route, query-key name) pairs, 64 hosts and the first 8 routes.

``XAcc.finish`` writes ``SessionAgg.xm`` (schema 2; ``None`` in older aggregates). ``metrics``
derives the public C.* values from it and the aggregate; ``completeness`` gives the session's
telemetry completeness ``tc``. Both are pure functions of their inputs.

Determinism (PARITY.md): integer counters first; floats are computed in a fixed order with
+, -, *, / and ``sqrt`` only (correctly rounded in both runtimes), then rounded with
``round`` / ``pyRound``. There is no ``log``, ``exp`` or fractional ``pow``. The JS twin is
``splunk/ui/src/engine/xmetrics.js``.

Nothing here reads a query value, a body, a cookie or a raw user agent: query-key *names*,
route templates, status codes, timestamps, latencies and the referer *host* only.
"""
from __future__ import annotations

import math
from array import array
from bisect import bisect_left
from heapq import heappop, heappush
from typing import TYPE_CHECKING

from .config import BROWSERS, FRONT_CATS, STEP_SYMBOLS, Config
from .route import FLAG_BIT, PAYLOAD_MASK, qpol_names, route_family
from .sketch import hash32, hash32_raw
from .waf import ATTACK_GROUPS

if TYPE_CHECKING:  # pragma: no cover
    from .aggregate import SessionAgg
    from .parser import WebRequest

XM_VERSION = 3           # 3: xm.traffic (design 0.1.7 sections 4, 5); 2 still reads
CLASSIFY_VERSION = 2      # anomalies[].classification, report.classify

# Trigger classes (rows of the reaction matrix). "ok" is any 2xx/3xx answer.
TRIGGERS = ("ok", "D", "B", "N", "Q", "E", "K", "l", "CH")
T_OK, T_D, T_B, T_N, T_Q, T_E, T_K, T_L, T_CH = range(len(TRIGGERS))
TRIGGER_NAMES = {"ok": "2xx/3xx", "D": "401/403", "B": "WAF block", "N": "404 / other 4xx",
                 "Q": "429 / rate limit", "E": "5xx / no answer", "K": "APIM key or token error",
                 "l": "failed login", "CH": "Bot Manager challenge"}
# Reactions of the next active request, first match wins.
REACTIONS = ("stop", "pause", "retry", "mutate", "sibling", "jump")
R_STOP, R_PAUSE, R_RETRY, R_MUTATE, R_SIBLING, R_JUMP = range(len(REACTIONS))
NR = len(REACTIONS)
LIMIT_KIND = {T_Q: "rate", T_CH: "challenge", T_B: "block"}
POST_LIMIT = ("abandon", "pass", "pause", "slow", "persist", "continue")

_SYM_TRIG = [-1] * len(STEP_SYMBOLS)
for _s, _t in (("D", T_D), ("B", T_B), ("N", T_N), ("Q", T_Q), ("E", T_E), ("K", T_K),
               ("l", T_L), ("R", T_OK), ("I", T_OK), ("W", T_OK), ("L", T_OK), ("X", T_OK),
               ("U", T_OK)):
    _SYM_TRIG[STEP_SYMBOLS.index(_s)] = _t

B_DOUBLE = FLAG_BIT["double_encoded"]
B_WAF_ONLY = FLAG_BIT["waf_only"]
B_WRITE = FLAG_BIT["write"]
_HP_LOGGED = 1 << 15                   # parser.HP_LOGGED (APIM request headers logged)
_HP_AL = 1 << 1                        # parser.HP_BIT["accept-language"]
_HP_SF = 1 << 5                        # parser.HP_BIT["sec-fetch-site"]

PARAMS_CAP = 256
HOSTS_CAP = 64
ROUTES_HEAD = 8
WIN_60 = 60.0
WIN_900 = 900.0
SEQ_MIN = 10             # active requests needed for a sequence signature

# What these logs cannot show (report.classify.telemetry.not_measurable)
NOT_MEASURABLE = (
    ("payload_contents", "bodies and query values redacted at parse time; only a "
                         "non-reversible shape hash of the query is kept for comparison"),
    ("state_handling", "cookies and tokens stripped; no app session id"),
    ("js_execution", "no browser telemetry"),
    ("link_following", "no HTML or link graph; referer is a client claim"),
    ("app_authz", "no application logs"),
    ("mfa_outcome", "Entra MFA result not parsed"),
    ("field_names", "bodies redacted"),
)
NOT_MEASURABLE_YET = (
    ("objective_similarity", "route-set sketch not built (later stage)"),
)
# The largest latency counted (ms): a longer, infinite or NaN value is not a measured latency
# (origin timeouts are at most a few minutes), so it never holds a slot in the in-flight heap.
LAT_MAX_MS = 600000.0
# Telemetry inputs of tc: (name, weight); "front" ones apply only to Front Door / WAF sessions
TC_INPUTS = (("ms_ts", 2), ("status", 2), ("latency", 1), ("referer", 1), ("waf", 2),
             ("bot_manager", 1), ("ja4", 1), ("baseline", 1))
_TC_FRONT = frozenset({"waf", "bot_manager", "ja4"})
# parse_stats counters of the telemetry fields (summed per web request; mergeable)
FIELD_COUNTERS = (("ms_ts", "f_ms_ts"), ("latency", "f_latency"), ("referer", "f_referer"),
                  ("ja4", "f_ja4"), ("ua", "f_ua"), ("status", "f_status0"), ("bot", "f_bot"),
                  ("payload_shape", "f_pshape"), ("preredacted", "f_q_preredacted"))


def trigger_of(sym: int, r: "WebRequest") -> int:
    """The trigger class of an active request: a Bot Manager challenge issued, else by step
    symbol (401/403, WAF block, 404/4xx, 429, 5xx, APIM key error, failed login), else ok for a
    2xx/3xx symbol; -1 for the rest (WAF matches, payloads, sensitive probes answered non-2xx,
    web-shell calls), which neither trigger nor count as ok."""
    w = r.waf
    if w is not None and w.challenge == "issued":
        return T_CH
    return _SYM_TRIG[sym]


def count_fields(stats, r: "WebRequest") -> None:
    """The telemetry field counters of one web request (parse_stats, report.classify)."""
    stats["f_requests"] += 1
    ts = r.ts
    if ts != int(ts):
        stats["f_ms_ts"] += 1
    if 0 < r.latency_ms <= LAT_MAX_MS:
        stats["f_latency"] += 1
    if r.referer_host:
        stats["f_referer"] += 1
    if r.ja4:
        stats["f_ja4"] += 1
    if r.ua:
        stats["f_ua"] += 1
    if r.status == 0 and not r.flags & B_WAF_ONLY:
        stats["f_status0"] += 1
    w = r.waf
    if w is not None and w.bot:
        stats["f_bot"] += 1
    if r.pshape:
        stats["f_pshape"] += 1
    cat = r.category
    if cat == "agw" or cat == "agwf":
        # Application Gateway logs whole seconds (design 0.1.7 section 3.7): its share of
        # sub-second timestamps, shown apart on the data card
        stats["f_agw"] += 1
        if ts != int(ts):
            stats["f_ms_ts_agw"] += 1


COMPACT = 1024           # a window list drops its expired head once it is this long


# ---------------------------------------------------------------- reaction to failures (30)
# DESIGN.md 30 (design 2.3-2.4 with review R3, R5, R9-R13): the pause after a failure, the
# rephrasing after a WAF block and the request that follows a request-shape error, in fixed,
# bounded state allocated on the first failure. Only integers, the class-string hashes of the
# parser (pshape, penc), route and host strings by reference and query-key tuples by reference
# are kept: never a value.
REACT_SAMPLES = 32       # first reactions kept per pool (display quantiles only)
REACT_SHAPES = 32        # shape table (open addressing; 0 = empty)
REACT_ROUTES = 8         # route ring of the shape table, and the rephrase / rule-shift route sets
REACT_FOLLOW_RING = 8    # pending request-shape errors
# histogram bins of a reaction (s): [0,.25) [.25,.5) [.5,1) [1,2) [2,4) [4,7) [7,10] (10,20)
# [20,60) [60,inf); the 1 s and 10 s band edges are bin edges, so decisions read the histogram
REACT_BINS = (0.25, 0.5, 1.0, 2.0, 4.0, 7.0, 10.0, 20.0, 60.0)
NBINS = len(REACT_BINS) + 1
REACT_SHAPE_ERR = (400, 405, 411, 412, 415, 422)
POOLS = ("block", "error")
_SHAPE_SAT = 255         # route slot: the route ring is full (comparisons are conservative)


def react_bin(x: float) -> int:
    if x < 0.25:
        return 0
    if x < 0.5:
        return 1
    if x < 1.0:
        return 2
    if x < 2.0:
        return 3
    if x < 4.0:
        return 4
    if x < 7.0:
        return 5
    if x <= 10.0:
        return 6
    if x < 20.0:
        return 7
    if x < 60.0:
        return 8
    return 9


class _Pool:
    """Reactions to one failure pool: histogram, Welford over all, the first REACT_SAMPLES."""
    __slots__ = ("n", "hist", "wmean", "wm2", "samp", "overlap", "retry_x", "no_lat",
                 "lat_ambig", "coarse")

    def __init__(self) -> None:
        self.n = self.overlap = self.retry_x = self.no_lat = self.lat_ambig = self.coarse = 0
        self.hist = array("I", bytes(4 * NBINS))
        self.wmean = self.wm2 = 0.0
        self.samp = array("d")

    def add(self, x: float, nolat: bool, ambig: bool, coarse: bool) -> None:
        n = self.n = self.n + 1
        self.hist[react_bin(x)] += 1
        d = x - self.wmean
        self.wmean += d / n
        self.wm2 += d * (x - self.wmean)
        if len(self.samp) < REACT_SAMPLES:
            self.samp.append(x)
        if nolat:
            self.no_lat += 1
        if ambig:
            self.lat_ambig += 1
        if coarse:
            self.coarse += 1

    def out(self) -> dict:
        srt = sorted(self.samp)
        m = len(srt)
        med = p10 = p90 = None
        if m:
            med = srt[m // 2] if m % 2 else (srt[m // 2 - 1] + srt[m // 2]) / 2
            p10 = srt[int(math.floor(0.1 * (m - 1)))]
            p90 = srt[int(math.ceil(0.9 * (m - 1)))]
        return {"n": self.n, "hist": list(self.hist), "wmean": self.wmean, "wm2": self.wm2,
                "median_s": med, "p10_s": p10, "p90_s": p90, "overlap": self.overlap,
                "retry_x": self.retry_x, "no_lat": self.no_lat, "lat_ambig": self.lat_ambig,
                "coarse": self.coarse}


class RAcc:
    """Bounded reaction state of one session (allocated on its first failure)."""
    __slots__ = ("pools", "bk", "backoff", "sh", "shr", "ring", "nring", "rp_routes",
                 "rs_routes", "shapes_sat", "after_block", "rephrased", "reencoded",
                 "identical", "repeated", "replayed", "switched", "noshape", "rule_shift",
                 "waf_pairs", "fr", "frt", "shape_errors", "revisited", "follows", "new_max",
                 "body_only", "follow_unknown", "tied")

    def __init__(self) -> None:
        self.pools = (_Pool(), _Pool())
        # backoff chain: [host, route, failures, last ts, first gap, prev gap, ratio run,
        # non-decreasing, shape of the first, same shape]
        self.bk = None
        self.backoff = False
        self.sh = array("I", bytes(4 * REACT_SHAPES))
        self.shr = array("B", bytes(REACT_SHAPES))
        self.ring = array("I", bytes(4 * REACT_ROUTES))
        self.nring = 0
        self.rp_routes: list = []
        self.rs_routes: list = []
        self.shapes_sat = False
        self.after_block = self.rephrased = self.reencoded = self.identical = 0
        self.repeated = self.replayed = self.switched = self.noshape = 0
        self.rule_shift = self.waf_pairs = 0
        # follow ring: [route, query keys (the request's own tuple), method, ts, write-no-query]
        self.fr: list = []
        self.frt = 0
        self.shape_errors = self.revisited = self.follows = self.new_max = 0
        self.body_only = self.follow_unknown = 0
        self.tied = 0

    # -- shape table
    def route_slot(self, rh: int) -> int:
        ring = self.ring
        for i in range(self.nring):
            if ring[i] == rh:
                return i
        if self.nring < REACT_ROUTES:
            ring[self.nring] = rh
            self.nring += 1
            return self.nring - 1
        return _SHAPE_SAT

    def seen(self, h: int) -> int:
        """The route slot a shape (or rule-set) hash was first seen on; -1 when unseen."""
        sh = self.sh
        i = h & (REACT_SHAPES - 1)
        for _ in range(REACT_SHAPES):
            v = sh[i]
            if v == 0:
                return -1
            if v == h:
                return self.shr[i]
            i = (i + 1) & (REACT_SHAPES - 1)
        return -1

    def remember(self, h: int, slot: int) -> None:
        sh = self.sh
        i = h & (REACT_SHAPES - 1)
        for _ in range(REACT_SHAPES):
            v = sh[i]
            if v == h:
                return
            if v == 0:
                sh[i] = h
                self.shr[i] = slot
                return
            i = (i + 1) & (REACT_SHAPES - 1)
        self.shapes_sat = True

    def out(self) -> dict:
        both = sorted(list(self.pools[0].samp) + list(self.pools[1].samp))
        m = len(both)
        bq = {"median_s": None, "p10_s": None, "p90_s": None}
        if m:
            bq = {"median_s": both[m // 2] if m % 2 else (both[m // 2 - 1] + both[m // 2]) / 2,
                  "p10_s": both[int(math.floor(0.1 * (m - 1)))],
                  "p90_s": both[int(math.ceil(0.9 * (m - 1)))]}
        return {"pools": {POOLS[i]: self.pools[i].out() for i in range(2)}, "both": bq,
                "backoff": self.backoff,
                "rp": {"after_block": self.after_block, "rephrased": self.rephrased,
                       "routes": len(self.rp_routes), "reencoded": self.reencoded,
                       "identical": self.identical, "repeated": self.repeated,
                       "replayed": self.replayed, "switched": self.switched,
                       "noshape": self.noshape, "rule_shift": self.rule_shift,
                       "rule_shift_routes": len(self.rs_routes), "waf_pairs": self.waf_pairs,
                       "shapes_sat": self.shapes_sat},
                "fw": {"shape_errors": self.shape_errors, "revisited": self.revisited,
                       "follows": self.follows, "new_max": self.new_max,
                       "body_only": self.body_only, "follow_unknown": self.follow_unknown},
                "tied": self.tied}


def _attack_groups(w) -> tuple:
    if w is None or not w.groups:
        return ()
    return tuple(g for g in w.groups if g in ATTACK_GROUPS)




# ------------------------------------------------- traffic features (design 0.1.7 sections 4-5)
# Descriptive per-session state, fixed-size and lazily allocated (review R38): TAcc on the first
# of a second distinct user agent, a repeated parameter name or an APIM header set; SAcc on the
# first attack request (payload kinds) with a payload shape (review R21). Only integers, hashes
# and query-parameter *names* (already in query_keys) are kept: never a value.
UA_SLOTS = 64            # distinct user agents per session (more: ua_over)
UA_RING = 64             # (ts, hash) of the last requests, for the most UAs in ua_window_s
HPP_NAMES = 8            # repeated parameter names kept per session
HSETS = 4                # header sets kept per session (more: hs_over)
PV_SHAPES = 64           # payload shapes per session (more: over)
PV_FAMS = 8              # route families per session (more: fam_over)
PV_BINS = 10             # histogram of q >> 5 (whole bits per character)
PV_KMV = 32              # distinct shapes beyond the table: the 32 smallest shape hashes (KMV),
                         #   so "distinct / n" is not capped by PV_SHAPES on a long session
_U16 = 65535


def ua_hash(ua: str) -> int:
    """The user-agent hash of the traffic features: hash32(ua, 7), the empty UA 1 ("none")."""
    return (hash32(ua, 7) or 1) if ua else 1


def _tied(a: float, b: float) -> bool:
    """Two requests in the same whole second (review R31): their order is arbitrary."""
    return a == b and a == int(a)


class TAcc:
    """User agents, repeated parameters and header sets of one session."""
    __slots__ = ("uh", "uc", "uf", "un", "over", "rt", "rh", "ri", "rn", "win", "sw",
                 "hpp", "hconf", "hrep", "hnames", "hs", "hsc", "hs_over")

    def __init__(self) -> None:
        self.uh = array("I", bytes(4 * UA_SLOTS))
        self.uc = array("H", bytes(2 * UA_SLOTS))
        self.uf = array("I", bytes(4 * UA_SLOTS))       # first-seen second of each UA
        self.un = 0
        self.over = 0
        self.rt = array("d", bytes(8 * UA_RING))
        self.rh = array("I", bytes(4 * UA_RING))
        self.ri = self.rn = 0
        self.win = 1
        self.sw = 0
        self.hpp = self.hconf = self.hrep = 0
        self.hnames: dict | None = None
        self.hs: list = []
        self.hsc: list = []
        self.hs_over = 0

    def ua_add(self, h: int, ts: float, n: int = 1) -> bool:
        """Count n requests of UA h; True when h is new to the session."""
        uh = self.uh
        for i in range(self.un):
            if uh[i] == h:
                c = self.uc[i] + n
                self.uc[i] = c if c < _U16 else _U16
                return False
        if self.un < UA_SLOTS:
            i = self.un
            uh[i] = h
            self.uc[i] = n if n < _U16 else _U16
            self.uf[i] = int(ts) if ts > 0 else 0
            self.un += 1
        else:
            self.over = self.over + n if self.over + n < _U16 else _U16
        return True

    def ring(self, h: int, ts: float, changed: bool, window: float) -> None:
        i = self.ri
        self.rt[i] = ts
        self.rh[i] = h
        self.ri = (i + 1) % UA_RING
        if self.rn < UA_RING:
            self.rn += 1
        if changed:
            seen = set()
            rt, rh = self.rt, self.rh
            for j in range(self.rn):
                if ts - rt[j] < window and rt[j] <= ts:
                    seen.add(rh[j])
            if len(seen) > self.win:
                self.win = len(seen)

    def out(self) -> dict:
        tab = [[self.uh[i], self.uc[i], self.uf[i]] for i in range(self.un)]
        hn = self.hnames or {}
        return {"tab": tab, "over": self.over, "win": self.win, "sw": self.sw,
                "hpp": [self.hpp, self.hconf, self.hrep],
                "hpp_names": sorted(hn.items()),
                "hs": [[h, c] for h, c in zip(self.hs, self.hsc)], "hs_over": self.hs_over}


class SAcc:
    """Payload structure of a session's attack requests (design 5.2 with R16, R21, R31)."""
    __slots__ = ("n", "sh", "shc", "shf", "ns", "over", "fams", "famc", "fam_over", "hq",
                 "nq", "qs", "qq", "rs", "react", "tied", "kmv")

    def __init__(self) -> None:
        self.n = 0
        self.sh = array("I", bytes(4 * PV_SHAPES))
        self.shc = array("H", bytes(2 * PV_SHAPES))
        self.shf = array("B", bytes(PV_SHAPES))
        self.ns = 0
        self.over = 0
        self.fams: list = []
        self.famc = array("I", bytes(4 * PV_FAMS))
        self.fam_over = 0
        self.hq = array("I", bytes(4 * PV_BINS))
        self.nq = self.qs = self.qq = self.rs = 0
        self.react = self.tied = 0
        self.kmv: list = []

    def fam_slot(self, fam: str) -> int:
        fl = self.fams
        for i, x in enumerate(fl):
            if x == fam:
                return i
        if len(fl) < PV_FAMS:
            fl.append(fam)
            return len(fl) - 1
        return -1

    def seen(self, h: int) -> int:
        sh = self.sh
        for i in range(self.ns):
            if sh[i] == h:
                return i
        return -1

    def add(self, ps: int, pst: int, fam: str, after_fail: bool, tied: bool) -> None:
        self.n += 1
        fi = self.fam_slot(fam)
        if fi >= 0:
            self.famc[fi] += 1
        else:
            self.fam_over += 1
        km = self.kmv
        j = bisect_left(km, ps)
        if j == len(km) or km[j] != ps:
            if len(km) < PV_KMV:
                km.insert(j, ps)
            elif ps < km[-1]:
                km.insert(j, ps)
                km.pop()
        i = self.seen(ps)
        if after_fail:
            if tied:
                self.tied += 1
            elif i < 0:
                self.react += 1
        if i < 0:
            if self.ns < PV_SHAPES:
                i = self.ns
                self.sh[i] = ps
                self.ns += 1
            else:
                self.over += 1
        if i >= 0:
            c = self.shc[i] + 1
            self.shc[i] = c if c < _U16 else _U16
            if fi >= 0:
                self.shf[i] |= 1 << fi
        if pst:
            q = pst & 255
            b = q >> 5
            self.hq[b if b < PV_BINS else PV_BINS - 1] += 1
            self.nq += 1
            self.qs += q
            self.qq += q * q
            self.rs += (pst >> 8) & 255

    def out(self) -> dict:
        top = max(self.shc[:self.ns]) if self.ns else 0
        fc = sorted(self.famc[:len(self.fams)], reverse=True)
        sweep = 0
        for i in range(self.ns):
            m = self.shf[i]
            if m & (m - 1):
                sweep += 1
        # the distinct shapes: exact while the table holds them, else the KMV estimate
        # floor((k - 1) * 2^32 / kth) in doubles (as traffic._Kmv; review R17), at least ns
        d = self.ns
        if self.over and len(self.kmv) >= PV_KMV:
            est = math.floor(float(PV_KMV - 1) * 4294967296.0 / float(self.kmv[-1]))
            d = est if est > d else d + 1
        elif self.over:
            d = len(self.kmv)
        return {"n": self.n, "distinct": self.ns, "distinct_est": d, "top": top,
                "over": self.over,
                "hq": list(self.hq), "nq": self.nq, "q_sum": self.qs, "q_sq": self.qq,
                "rep_sum": self.rs, "routes": len(self.fams) + (1 if self.fam_over else 0),
                "focus": sum(fc[:2]), "sweep": sweep, "react": self.react, "tied": self.tied}


class XAcc:
    """Per-session execution-metric state (see the module docstring)."""

    __slots__ = ("pause_s", "idle_s", "bgap", "bmin", "cap", "ccap", "rk",
                 "m", "ms", "last", "gn", "gmean", "gm2", "zero", "pn", "psum", "act", "idle",
                 "gmax", "brun", "bt0", "bursts", "breq", "blen", "bdur",
                 "tw", "h60", "h900", "r60", "s60", "r900", "s900", "nw", "hn", "nr60", "snr",
                 "latn", "heap", "cmax", "cn", "csat", "params", "psat", "hosts", "refn",
                 "refself", "stu", "ja4n", "okrow", "rm", "pt", "ph", "pr", "pm", "pq", "pd", "pf", "ring", "recov", "recn",
                 "lim", "lts", "pa", "r60b", "r60a", "nafter", "passed", "await_gap",
                 "routes", "rx", "okh", "okev", "oknn", "pend", "plat", "pts", "ppe", "pps",
                 "pst", "pfl", "pwm", "pwr", "pag", "prered", "rk_lat", "rk_win", "rk_fwin", "rk_new",
                 "rk_lo", "rk_hi", "rk_apim",
                 # traffic features (design 0.1.7): the first UA (hash, requests, first second),
                 # the previous request's UA and time, the header presence OR / AND, browser
                 # requests without logged accept-language / sec-fetch-site, the lazy TAcc and
                 # SAcc, and the UA window
                 "u0", "u0n", "u0t", "uph", "upt", "tn", "hpo", "hpa", "bal", "bsf", "tr", "sa",
                 "uwin")

    def __init__(self, cfg: Config) -> None:
        self.pause_s = float(cfg.pause_s)
        self.idle_s = float(cfg.idle_s)
        self.bgap = float(cfg.burst_gap)
        self.bmin = max(1, int(cfg.burst_min))
        self.cap = max(1, int(cfg.rate_deque_cap))
        self.ccap = max(1, int(cfg.conc_cap))
        self.rk = max(1, int(cfg.recover_k))
        self.m = 0
        self.ms = False
        self.last = None
        self.gn = self.zero = self.pn = self.idle = 0
        self.gmean = self.gm2 = self.psum = self.act = self.gmax = 0.0
        self.brun = self.bursts = self.breq = self.blen = 0
        self.bt0 = self.bdur = 0.0
        self.tw = array("d")            # active timestamps of the last 900 s (from h900)
        self.h60 = self.h900 = 0
        self.nw = None                  # timestamps of new routes (from hn), on first use
        self.hn = 0
        self.r60 = self.r900 = self.nr60 = 0
        self.s60 = self.s900 = self.snr = False
        self.latn = self.cmax = self.cn = 0
        self.heap: list | None = None
        self.csat = False
        self.params: set | None = None
        self.psat = False
        self.hosts: set = set()
        self.refn = self.refself = self.stu = self.ja4n = 0
        self.okrow = [0] * NR
        self.rm = None                  # the 8 failure rows, allocated on the first failure
        # the previous active request: trigger (-2 = none yet), host, route, method, query keys,
        # double-encoded flag, route family (slots, so the hot path allocates nothing)
        self.pt = -2
        self.ph = self.pr = self.pm = self.pf = ""
        self.pq = ()
        self.pd = False
        self.ring: list = []            # pending failures [trigger, host, fam, k]
        self.recov = self.recn = 0
        self.lim = -1                   # trigger of the first limit event, -1 = none yet
        self.lts = 0.0
        self.pa = None
        self.r60b = self.r60a = self.nafter = 0
        self.passed = self.await_gap = False
        self.routes: list = []
        # reaction to failures (DESIGN.md 30): the RAcc on the first failure or attack request,
        # the histogram of reactions to 2xx/3xx, parameter additions after a 2xx/3xx, and the
        # previous request's end time, latency, start, shape hashes, status, flags and WAF view
        self.rx: RAcc | None = None
        self.okh = None
        self.okev = self.oknn = self.prered = 0
        self.pend = self.pts = 0.0
        self.plat = 0.0
        self.ppe = self.pps = self.pst = self.pfl = self.pwr = 0
        self.pwm = False
        self.pag: tuple = ()
        self.rk_lat = float(cfg.react_lat_ambig_s) * 1000.0
        self.rk_win = float(cfg.react_rephrase_window_s)
        self.rk_fwin = float(cfg.react_follow_window_s)
        self.rk_new = int(cfg.react_follow_new_max)
        self.rk_lo = float(cfg.react_backoff_lo)
        self.rk_hi = float(cfg.react_backoff_hi)
        self.rk_apim = frozenset(x.lower() for x in cfg.react_apim_validation)
        self.u0 = self.u0n = self.uph = self.tn = self.bal = self.bsf = 0
        self.u0t = self.upt = 0.0
        self.hpo = 0
        self.hpa = -1
        self.tr: TAcc | None = None
        self.sa: SAcc | None = None
        self.uwin = float(cfg.ua_window_s)

    def _tacc(self) -> TAcc:
        t = self.tr
        if t is None:
            t = self.tr = TAcc()
            if self.u0n:
                t.ua_add(self.u0, self.u0t, self.u0n)
                t.ring(self.u0, self.upt, False, self.uwin)
        return t

    def tadd(self, r: "WebRequest", ts: float) -> None:
        """The traffic features of one request (every request of the session, static ones
        too; design 0.1.7 section 4)."""
        self.tn += 1
        h = ua_hash(r.ua)
        t = self.tr
        changed = False
        if t is None:
            if self.u0n == 0:
                self.u0, self.u0n, self.u0t = h, 1, ts
            elif h == self.u0:
                self.u0n += 1
            else:
                t = self._tacc()
        if t is not None:
            changed = h != self.uph and self.tn > 1
            t.ua_add(h, ts)
            t.ring(h, ts, changed, self.uwin)
            if changed and not _tied(ts, self.upt):
                t.sw += 1
        self.uph = h
        self.upt = ts
        hp = r.hpres
        self.hpo |= hp
        self.hpa = hp if self.hpa < 0 else self.hpa & hp
        if hp & _HP_LOGGED and r.ua_family in BROWSERS:
            if not hp & _HP_AL:
                self.bal += 1
            if not hp & _HP_SF:
                self.bsf += 1
        qp = r.qpol
        if qp:
            t = self._tacc()
            t.hpp += 1
            if qp >> 4 & 15:
                t.hconf += 1
            rp = qp >> 8 & 255
            if rp > t.hrep:
                t.hrep = rp
            hn = t.hnames
            if hn is None:
                hn = t.hnames = {}
            for k in qpol_names(qp, r.query_keys):
                if k in hn:
                    hn[k] += 1
                elif len(hn) < HPP_NAMES:
                    hn[k] = 1
        hs = r.hset
        if hs:
            t = self._tacc()
            try:
                i = t.hs.index(hs)
                t.hsc[i] += 1
            except ValueError:
                if len(t.hs) < HSETS:
                    t.hs.append(hs)
                    t.hsc.append(1)
                else:
                    t.hs_over += 1

    def traffic_out(self) -> dict:
        t = self.tr
        if t is not None:
            out = t.out()
        else:
            out = {"tab": [[self.u0, min(self.u0n, _U16), int(self.u0t)]] if self.u0n else [],
                   "over": 0, "win": 1 if self.u0n else 0, "sw": 0, "hpp": [0, 0, 0],
                   "hpp_names": [], "hs": [], "hs_over": 0}
        out["n"] = self.tn
        out["hp_or"] = self.hpo
        out["hp_and"] = self.hpa if self.hpa >= 0 else 0
        out["bcm"] = [self.bal, self.bsf]
        out["pv"] = self.sa.out() if self.sa is not None else None
        out["prered"] = self.prered
        return out

    def _row(self, t: int) -> list:
        if t == T_OK:
            return self.okrow
        rm = self.rm
        if rm is None:
            rm = self.rm = [[0] * NR for _ in range(len(TRIGGERS) - 1)]
        return rm[t - 1]

    def _close_burst(self, end: float) -> None:
        n = self.brun
        if n >= self.bmin:
            self.bursts += 1
            self.breq += n + 1
            if n + 1 > self.blen:
                self.blen = n + 1
            d = end - self.bt0
            if d > self.bdur:
                self.bdur = d
        self.brun = 0

    # ---------------------------------------------------------------------- hot path
    def add(self, r: "WebRequest", sym: int, ts: float, new_edge: bool) -> None:
        k = self.m = self.m + 1
        f = r.flags
        w = r.waf
        host = r.host
        route = r.route
        if not self.ms and ts != int(ts):
            self.ms = True
        if r.status == 0 or f & B_WAF_ONLY:
            self.stu += 1
        if r.ja4:
            self.ja4n += 1
        hs = self.hosts
        if host not in hs and len(hs) < HOSTS_CAP:
            hs.add(host)
        ref = r.referer_host
        if ref:
            self.refn += 1
            if ref.lower() in hs:
                self.refself += 1
        if k <= ROUTES_HEAD:
            self.routes.append(route)
        qk = r.query_keys
        newn = 0                # query-key names new on this route (-1: unknown, saturated)
        if qk:
            if self.psat:
                newn = -1
            else:
                ps = self.params
                if ps is None:
                    ps = self.params = set()
                for q in qk:
                    pk = route + "\x00" + q
                    if pk not in ps:
                        if len(ps) < PARAMS_CAP:
                            ps.add(pk)
                            newn += 1
                        else:
                            self.psat = True
                            newn = -1
                            break
        # gaps (time-ordered requests only; a late one is a step without a gap)
        last = self.last
        late = last is not None and ts < last
        g = None
        if not late:
            if last is not None:
                g = ts - last
                n = self.gn = self.gn + 1
                mean = self.gmean
                d = g - mean
                mean += d / n
                self.gmean = mean
                self.gm2 += d * (g - mean)
                if g == 0.0:
                    self.zero += 1
                ps_ = self.pause_s
                if g < ps_:
                    self.act += g
                else:
                    self.pn += 1
                    self.psum += g
                    self.act += ps_
                if g >= self.idle_s:
                    self.idle += 1
                if g > self.gmax:
                    self.gmax = g
                if g < self.bgap:
                    if self.brun == 0:
                        self.bt0 = last
                    self.brun += 1
                elif self.brun:
                    self._close_burst(last)
            self.last = ts
            # rate windows: half-open [ts - w, ts], at most cap timestamps each
            tw = self.tw
            tw.append(ts)
            n = len(tw)
            cap = self.cap
            h = self.h900
            while ts - tw[h] >= WIN_900:
                h += 1
            h6 = self.h60
            if h6 < h:
                h6 = h
            while ts - tw[h6] >= WIN_60:
                h6 += 1
            if n - h > cap:
                h = n - cap
                self.s900 = True
            if n - h6 > cap:
                h6 = n - cap
                self.s60 = True
            if n - h > self.r900:
                self.r900 = n - h
            if n - h6 > self.r60:
                self.r60 = n - h6
            if h > COMPACT and h * 2 > n:
                del tw[:h]
                h6 -= h
                h = 0
            self.h900 = h
            self.h60 = h6
            if new_edge:
                nw = self.nw
                if nw is None:
                    nw = self.nw = array("d")
                nw.append(ts)
                n = len(nw)
                h = self.hn
                while ts - nw[h] >= WIN_60:
                    h += 1
                if n - h > cap:
                    h = n - cap
                    self.snr = True
                if n - h > self.nr60:
                    self.nr60 = n - h
                if h > COMPACT and h * 2 > n:
                    del nw[:h]
                    h = 0
                self.hn = h
        # concurrency: in-flight requests from start time + latency (half-open)
        lat = r.latency_ms
        if 0 < lat <= LAT_MAX_MS:
            self.latn += 1
            if not late:
                hp = self.heap
                if hp is None:
                    hp = self.heap = []
                while hp and hp[0] <= ts:
                    heappop(hp)
                if hp:
                    self.cn += 1
                if len(hp) < self.ccap:
                    heappush(hp, ts + lat / 1000.0)
                else:
                    self.csat = True
                if len(hp) > self.cmax:
                    self.cmax = len(hp)
        # reaction of this request to the previous one (trigger_of, inlined)
        trig = T_CH if w is not None and w.challenge == "issued" else _SYM_TRIG[sym]
        fam = route_family(route)
        dbl = (f & B_DOUBLE) != 0
        method = r.method
        t0 = self.pt
        if t0 >= 0:
            if g is not None and g >= self.pause_s:
                rx = R_PAUSE
            elif host == self.ph and route == self.pr:
                rx = (R_RETRY if method == self.pm and qk == self.pq and dbl == self.pd
                      else R_MUTATE)
            elif host == self.ph and fam == self.pf:
                rx = R_SIBLING
            else:
                rx = R_JUMP
            if t0 == T_OK:
                self.okrow[rx] += 1
            else:
                self._row(t0)[rx] += 1
        # reaction to failures (DESIGN.md 30)
        if qk and not r.pshape:
            self.prered += 1        # a query without a shape: redacted before ingestion
        lat_j = lat if 0 < lat <= LAT_MAX_MS else 0.0
        if t0 == T_OK and not late:
            d = ts - self.pend
            # an identical repeat after a success is polling, not a reaction (as identical
            # retries after a failure are never thinking); reactions to successes count only
            # once a failure has been reacted to (self.rm): the contrast compares the same
            # phase, not a fast crawl before the first failure
            if d >= 0.0 and self.rm is not None and not (host == self.ph and route == self.pr and method == self.pm
                                 and qk == self.pq and dbl == self.pd
                                 and r.pshape == self.pps):
                okh = self.okh
                if okh is None:
                    okh = self.okh = array("I", bytes(4 * NBINS))
                okh[react_bin(d)] += 1
            if newn > 0 and route == self.pr:
                self.okev += 1
                if newn >= 4 or self.okev >= 3:
                    self.oknn += 1
        rxa = self.rx
        if rxa is None and (trig > 0 or f & PAYLOAD_MASK or (w is not None and w.matched)):
            rxa = self.rx = RAcc()
        if rxa is not None:
            self._react(rxa, r, t0, trig, ts, late, host, route, fam, method, qk, dbl, f, w,
                        lat_j, newn)
        # payload structure (S; design 0.1.7 section 5.2 with R21, R31): attack requests only
        if f & PAYLOAD_MASK and r.pshape:
            sa = self.sa
            if sa is None:
                sa = self.sa = SAcc()
            ps_ = self.pst
            sa.add(r.pshape, r.pstat, fam,
                   t0 > -2 and not late and fam == self.pf
                   and ((400 <= ps_ < 500 and ps_ != 404) or ps_ >= 500),
                   _tied(ts, self.pts))
        self.pts = ts
        self.plat = lat_j
        self.pend = ts + lat_j / 1000.0 if lat_j else ts
        self.ppe = r.penc
        self.pps = r.pshape
        self.pst = r.status
        self.pfl = f
        self.pwm = w is not None and w.matched
        self.pag = _attack_groups(w)
        self.pwr = (hash32_raw("|".join(w.rules), 2) or 1) if w is not None and w.rules else 0
        self.pt = trig
        self.ph = host
        self.pr = route
        self.pm = method
        self.pq = qk
        self.pd = dbl
        self.pf = fam
        # error recovery: a 2xx/3xx on the family of a recent failure
        ring = self.ring
        if ring:
            rk = self.rk
            while ring and k - ring[0][3] > rk:
                del ring[0]
            if trig == T_OK and ring:
                keep = []
                for e in ring:
                    if e[1] == host and e[2] == fam:
                        self.recov |= 1 << (e[0] - 1)
                        self.recn += 1
                    else:
                        keep.append(e)
                self.ring = ring = keep
        if trig > 0:
            ring.append([trig, host, fam, k])
            if len(ring) > self.rk:
                del ring[0]
        # the first rate limit, challenge or block, and what followed it
        if self.lim < 0:
            if trig >= T_B and (trig == T_Q or trig == T_CH or trig == T_B) and not late:
                self.lim = trig
                self.lts = ts
                self.r60b = len(self.tw) - self.h60 - 1
                self.await_gap = True
        else:
            self.nafter += 1
            if w is not None and w.challenge == "pass":
                self.passed = True
            if not late:
                if self.await_gap:
                    self.pa = g
                    self.await_gap = False
                if ts < self.lts + WIN_60:
                    self.r60a += 1

    def _react(self, rx: RAcc, r, t0: int, trig: int, ts: float, late: bool, host: str,
               route: str, fam: str, method: str, qk: tuple, dbl: bool, f: int, w,
               lat_j: float, newn: int) -> None:
        """The per-request reaction work (design 2.3 with review R3, R9-R12)."""
        same_req = (host == self.ph and route == self.pr and method == self.pm
                    and qk == self.pq and dbl == self.pd)
        # (T) the pause after a failure of the block (WAF block, 403) or error (404 / other
        # 4xx, APIM key) pool; 401, failed logins, 429, 5xx and challenges are not pooled
        pool = (0 if t0 == T_B or (t0 == T_D and self.pst == 403)
                else 1 if t0 == T_N or t0 == T_K else -1)
        if pool >= 0 and not late:
            pl = rx.pools[pool]
            d = ts - self.pend
            if d < 0.0:
                pl.overlap += 1
            elif same_req and r.pshape == self.pps:
                pl.retry_x += 1
            else:
                lmax = lat_j if lat_j > self.plat else self.plat
                pl.add(d, self.plat == 0.0, lmax > self.rk_lat,
                       ts == int(ts) and self.pts == int(self.pts))
        # backoff: consecutive failures on one (host, route) with nothing in between
        bk = rx.bk
        if trig > 0 and not late:
            if bk is not None and bk[0] == host and bk[1] == route:
                g = ts - bk[3]
                n = bk[2] + 1
                bk[2] = n
                bk[3] = ts
                if n == 2:
                    bk[4] = bk[5] = g
                else:
                    gp = bk[5]
                    if gp > 0.0 and gp * self.rk_lo <= g <= gp * self.rk_hi:
                        bk[6] += 1
                        if bk[6] >= 3:
                            rx.backoff = True
                    else:
                        bk[6] = 0
                    bk[7] = bk[7] and g >= gp
                    bk[9] = bk[9] and r.pshape == bk[8]
                    if bk[9] and bk[7] and bk[4] > 0.0 and g >= 4.0 * bk[4]:
                        rx.backoff = True
                    bk[5] = g
            else:
                rx.bk = [host, route, 1, ts, 0.0, 0.0, 0, True, r.pshape, True]
        elif bk is not None:
            rx.bk = None
        # (P) rephrasing after a WAF block: attack-to-attack pairs on the route family
        ag = _attack_groups(w)
        att_j = bool(f & PAYLOAD_MASK) or (bool(f & B_WAF_ONLY) and bool(ag))
        slot = -1
        tie = _tied(ts, self.pts)
        if tie and (t0 == T_B or (t0 == T_D and self.pwm)):
            rx.tied += 1        # same whole second: the order is arbitrary (review R31)
        if (t0 == T_B or (t0 == T_D and self.pwm)) and not late and not tie and host == self.ph \
                and fam == self.pf and ts - self.pts <= self.rk_win:
            pf_ = self.pfl
            pag = self.pag
            att_i = bool(pf_ & PAYLOAD_MASK) or (bool(pf_ & B_WAF_ONLY) and bool(pag))
            wr_j = (hash32_raw("|".join(w.rules), 2) or 1) if w is not None and w.rules else 0
            if pag and ag:
                rx.waf_pairs += 1
                if wr_j != self.pwr and not set(pag).isdisjoint(ag):
                    rx.rule_shift += 1
                    rh = hash32(route, 4)
                    if rh not in rx.rs_routes and len(rx.rs_routes) < REACT_ROUTES:
                        rx.rs_routes.append(rh)
            if att_i and att_j:
                rx.after_block += 1
                rh = hash32(route, 4)
                slot = rx.route_slot(rh)
                psi, psj = self.pps, r.pshape
                if psi == 0 or psj == 0:
                    # a rule set seen on another route, reached by a rule change: a replayed
                    # list (one rule hit on every route is an ordinary attack, not a replay)
                    sl = rx.seen(wr_j) if wr_j and pag and ag and wr_j != self.pwr else -1
                    if sl >= 0 and sl != slot and sl != _SHAPE_SAT and slot != _SHAPE_SAT:
                        rx.replayed += 1
                    else:
                        rx.noshape += 1
                elif r.penc == self.ppe and psj == psi:
                    # the same shape in the same encoding (penc alone collapses every escape)
                    rx.identical += 1
                elif psj == psi:
                    rx.reencoded += 1
                else:
                    ki, kj = pf_ & PAYLOAD_MASK, f & PAYLOAD_MASK
                    if not ((ki and kj) or (pag and ag)):
                        rx.noshape += 1
                    elif not (ki & kj) and set(pag).isdisjoint(ag):
                        rx.switched += 1
                    else:
                        sl = rx.seen(psj)
                        if sl < 0:
                            if rx.shapes_sat:
                                rx.repeated += 1
                            else:
                                rx.rephrased += 1
                                if rh not in rx.rp_routes and len(rx.rp_routes) < REACT_ROUTES:
                                    rx.rp_routes.append(rh)
                        elif sl != slot and sl != _SHAPE_SAT and slot != _SHAPE_SAT:
                            rx.replayed += 1
                        else:
                            rx.repeated += 1
        if att_j:
            if slot < 0:
                slot = rx.route_slot(hash32(route, 4))
            if r.pshape:
                rx.remember(r.pshape, slot)
            if ag and w.rules:
                rx.remember(hash32_raw("|".join(w.rules), 2) or 1, slot)
        # (F) the request after a request-shape error on the same route
        fr = rx.fr
        if fr:
            win = self.rk_fwin
            while fr and ts - fr[0][3] > win:
                del fr[0]
            for i in range(len(fr) - 1, -1, -1):
                e = fr[i]
                if e[0] == route and _tied(ts, e[3]):
                    rx.tied += 1    # review R31: a same-second pair is no reaction
                    continue
                if e[0] == route:
                    del fr[i]
                    rx.revisited += 1
                    iq = e[1]
                    sup = qk != iq and set(qk).issuperset(iq) and method == e[2]
                    if sup and newn < 0:
                        rx.follow_unknown += 1
                    elif sup and 1 <= newn <= self.rk_new:
                        rx.follows += 1
                        if newn > rx.new_max:
                            rx.new_max = newn
                    elif e[4]:
                        rx.body_only += 1
                    break
        if not f & B_WAF_ONLY and (r.status in REACT_SHAPE_ERR or (
                r.error_source and r.error_source.lower() in self.rk_apim)):
            rx.shape_errors += 1
            fr.append([route, qk, method, ts, bool(f & B_WRITE) and not qk])
            if len(fr) > REACT_FOLLOW_RING:
                del fr[0]

    # ------------------------------------------------------------------------- output
    def finish(self, step_head: str) -> dict:
        if self.last is not None:
            self._close_burst(self.last)
        if self.pt >= 0:
            self._row(self.pt)[R_STOP] += 1
        rm = None
        if self.rm is not None:
            rm = list(self.okrow)
            for row in self.rm:
                rm.extend(row)
        lim = None
        if self.lim >= 0:
            lim = {"kind": LIMIT_KIND[self.lim], "ts": self.lts, "pause_after_s": self.pa,
                   "r60_before": self.r60b, "r60_after": self.r60a, "n_after": self.nafter,
                   "passed": self.passed}
        sig = None
        if self.m >= SEQ_MIN:
            txt = step_head + "\n" + "\n".join(self.routes)
            sig = f"{hash32(txt, 0):08x}{hash32(txt, 1):08x}"
        return {"v": XM_VERSION, "m": self.m, "res": "ms" if self.ms else "1s",
                "r60_max": self.r60, "r60_sat": self.s60,
                "r900_max": self.r900, "r900_sat": self.s900,
                "bursts": self.bursts, "burst_req": self.breq, "burst_len_max": self.blen,
                "burst_dur_max": self.bdur,
                "gap_n": self.gn, "gap_mean": self.gmean, "gap_m2": self.gm2,
                "zero_gaps": self.zero, "pauses": self.pn, "pause_sum": self.psum,
                "active_s": self.act, "idle_n": self.idle, "gap_max": self.gmax,
                "lat_n": self.latn, "conc_max": self.cmax, "conc_n": self.cn,
                "conc_sat": self.csat,
                "new_routes_60_max": self.nr60, "new_routes_sat": self.snr,
                "params_n": len(self.params) if self.params is not None else 0,
                "params_sat": self.psat,
                "ref_n": self.refn, "ref_self": self.refself,
                "status_unknown": self.stu, "ja4_n": self.ja4n,
                "rm": rm, "recovered": self.recov, "recover_n": self.recn,
                "abandon": self.pt > 0,
                "limit": lim, "seq_sig": sig, "react": self._react_out(),
                "traffic": self.traffic_out()}

    def _react_out(self) -> dict | None:
        rx, okh = self.rx, self.okh
        if rx is None and okh is None:
            return None
        out = rx.out() if rx is not None else {"pools": None, "both": None, "backoff": False,
                                               "rp": None, "fw": None}
        out["ok_hist"] = list(okh) if okh is not None else [0] * NBINS
        out["ok_newnames"] = self.oknn
        out["prered"] = self.prered
        return out


# ------------------------------------------------------------------------------ derived

def _r(x: float, nd: int) -> float:
    return round(x, nd)


def _popcount(x: int) -> int:
    n = 0
    while x:
        n += x & 1
        x >>= 1
    return n


def reaction_stats(rm: list | None, cfg: Config) -> dict:
    """The response-conditioned adaptation values (C.9) from the 54-int matrix (row-major,
    rows TRIGGERS, columns REACTIONS). rca_dep[t] is the total-variation distance between the
    reactions to trigger t and the reactions to a 2xx/3xx, with integer arithmetic up to one
    final division; only for rows with at least rca_min reactions (and rca_min ok ones)."""
    out = {"rca_n": 0, "rca_dep": {}, "rca_fixed": {}, "rca_dep_max": None, "rca_classes": 0,
           "rca_branching": 0}
    if rm is None:
        return out
    rows = [rm[i * NR:(i + 1) * NR] for i in range(len(TRIGGERS))]
    ok = rows[T_OK]
    n_ok = sum(ok)
    mn = max(1, int(cfg.rca_min))
    dmin = float(cfg.rca_dep_min)
    dep, fixed = {}, {}
    dom = set()
    best = None
    classes = 0
    rca_n = 0
    for t in range(1, len(TRIGGERS)):
        row = rows[t]
        n_t = sum(row)
        rca_n += n_t
        if n_t < mn:
            continue
        mx = max(row)
        fixed[TRIGGERS[t]] = _r(mx / n_t, 3)
        if n_ok < mn:
            continue
        num = 0
        for r in range(NR):
            num += abs(row[r] * n_ok - ok[r] * n_t)
        v = num / (2 * n_t * n_ok)
        dep[TRIGGERS[t]] = _r(v, 3)
        if best is None or v > best:
            best = v
        if v >= dmin:
            classes += 1
            dom.add(row.index(mx))
    out["rca_n"] = rca_n
    out["rca_dep"] = dep
    out["rca_fixed"] = fixed
    out["rca_dep_max"] = _r(best, 3) if best is not None else None
    out["rca_classes"] = classes
    out["rca_branching"] = len(dom)
    return out


def post_limit(lim: dict | None, rm: list | None) -> str | None:
    """What followed the first limit event (C.11), first match wins."""
    if lim is None:
        return None
    if lim["n_after"] <= 1:
        return "abandon"
    if lim["passed"]:
        return "pass"
    pa = lim["pause_after_s"]
    if pa is not None and pa >= 60.0:
        return "pause"
    if lim["n_after"] >= 5 and lim["r60_after"] * 2 <= lim["r60_before"]:
        return "slow"
    if rm is not None:
        tot = [0] * NR
        for t in (T_Q, T_CH, T_B):
            for r in range(NR):
                tot[r] += rm[t * NR + r]
        mx = max(tot)
        if mx > 0 and tot.index(mx) in (R_RETRY, R_MUTATE):
            return "persist"
    return "continue"


def _ua_browser(agg: "SessionAgg") -> bool:
    """The session's most used UA family (ties: code point order) is a browser."""
    best, bn = "", -1
    for fam_, n in sorted(agg.ua_families.items()):
        if n > bn:
            best, bn = fam_, n
    return best in BROWSERS


def metrics(agg: "SessionAgg", cfg: Config, *, shared: bool = False,
            good_bot: bool = False) -> dict | None:
    """The public C.* values of one session, in a fixed key order; None for an older
    aggregate (no xm). A value of None means "not measured", never 0. `react` is the
    reaction-to-failures block (react.evaluate; DESIGN.md 30); `shared` marks a key / user
    identity mixing many clients, `good_bot` a verified good bot (fingerprint)."""
    x = agg.xm
    if not x:
        return None
    m = x["m"]
    dur = agg.end - agg.start
    out: dict = {}
    out["res"] = x["res"]
    out["active_requests"] = m
    # C.1 rate and bursts
    out["r60_max"] = x["r60_max"]
    out["r60_sat"] = x["r60_sat"]
    out["r900_max"] = x["r900_max"]
    out["r900_sat"] = x["r900_sat"]
    rpm = 60.0 * m / (dur if dur > 60.0 else 60.0)
    out["rpm_mean"] = _r(rpm, 2)
    out["peak_avg"] = _r(x["r60_max"] / (rpm if rpm > 1.0 else 1.0), 2) if dur >= 300.0 else None
    out["bursts"] = x["bursts"]
    out["burst_len_max"] = x["burst_len_max"]
    out["burst_dur_max"] = _r(x["burst_dur_max"], 3)
    out["burst_share"] = _r(x["burst_req"] / m, 3) if m else None
    # C.2 timing variation
    gn = x["gap_n"]
    mean = x["gap_mean"]
    out["gap_n"] = gn
    out["gap_mean"] = _r(mean, 3) if gn else None
    out["gap_cv"] = (_r(math.sqrt(x["gap_m2"] / gn) / mean, 3)
                     if gn >= int(cfg.cv_min_gaps) and mean > 0.0 else None)
    out["zero_gap_share"] = _r(x["zero_gaps"] / gn, 3) if gn else None
    out["pauses"] = x["pauses"]
    out["pause_share"] = _r(x["pause_sum"] / dur, 3) if dur > 0.0 else None
    # C.3 concurrency (needs latency on most requests)
    lat_cov = _r(x["lat_n"] / m, 3) if m else 0.0
    out["lat_cov"] = lat_cov
    measured = lat_cov >= 0.8
    out["conc_max"] = x["conc_max"] if measured else None
    out["conc_share"] = (_r(x["conc_n"] / x["lat_n"], 3) if measured and x["lat_n"] else None)
    out["conc_sat"] = x["conc_sat"] if measured else None
    out["conc_coarse"] = measured and x["res"] == "1s"
    # C.4 duration and continuity
    act = x["active_s"]
    out["active_s"] = _r(act, 3)
    out["idle_n"] = x["idle_n"]
    out["idle_max_s"] = _r(x["gap_max"], 3) if gn else None
    # C.5 discovery
    per_min = act / 60.0
    if per_min < 1.0:
        per_min = 1.0
    dr = agg.distinct_routes
    out["new_routes_60_max"] = x["new_routes_60_max"]
    out["new_routes_sat"] = x["new_routes_sat"]
    out["disc_rate"] = _r(dr / per_min, 2)
    out["params_n"] = x["params_n"]
    out["params_sat"] = x["params_sat"]
    out["params_rate"] = _r(x["params_n"] / per_min, 2)
    out["selectivity"] = _r(dr / m, 3) if m else None
    # C.6 navigation (a client claim)
    out["ref_self_share"] = _r(x["ref_self"] / m, 3) if m else None
    out["ref_none_share"] = _r((m - x["ref_n"]) / m, 3) if m else None
    # C.7 sequence
    out["seq_sig"] = x["seq_sig"]
    # C.8 payload diversity (kinds and rule ids only: contents are redacted)
    out["payload_kinds"] = sum(1 for k in agg.payloads if k != "(other)")
    rules = [r for r in agg.waf_rules if r != "(other)"]
    out["waf_rule_n"] = len(rules)
    out["waf_family_n"] = len({r.partition("/")[0] for r in rules})
    # C.9 response-conditioned adaptation
    rs = reaction_stats(x["rm"], cfg)
    out["rca_n"] = rs["rca_n"]
    out["rca_dep_max"] = rs["rca_dep_max"]
    out["rca_classes"] = rs["rca_classes"]
    out["rca_branching"] = rs["rca_branching"]
    out["rca_dep"] = rs["rca_dep"]
    out["rca_fixed"] = rs["rca_fixed"]
    out["rca_matrix"] = list(x["rm"]) if x["rm"] is not None else None
    # C.10 error recovery
    out["recover_n"] = x["recover_n"]
    out["recover_classes"] = _popcount(x["recovered"])
    out["recovered"] = [TRIGGERS[t + 1] for t in range(len(TRIGGERS) - 1)
                        if x["recovered"] >> t & 1]
    out["abandon_after_fail"] = x["abandon"]
    # C.11 challenge and limit response
    lim = x["limit"]
    out["limit_kind"] = lim["kind"] if lim else None
    out["pause_after_s"] = (_r(lim["pause_after_s"], 3)
                            if lim and lim["pause_after_s"] is not None else None)
    out["r60_before"] = lim["r60_before"] if lim else None
    out["r60_after"] = lim["r60_after"] if lim else None
    out["post_limit"] = post_limit(lim, x["rm"])
    # C.12 targeting, browser fidelity, accounts
    d404 = agg.distinct_404_routes
    out["nf_share"] = _r(d404 / dr, 3) if dr else None
    n = agg.requests
    out["static_share"] = _r(agg.static_requests / n, 3) if n else None
    browser = _ua_browser(agg)
    out["ua_browser"] = browser
    out["browser_inconsistent"] = (browser and n >= 20 and (
        agg.static_requests == 0 or (m > 0 and (m - x["ref_n"]) * 10 >= 9 * m)
        or agg.http10_browser > 0 or agg.old_tls > 0))
    accts = sum(1 for p in agg.peers if p.startswith("key:") or p.startswith("user:"))
    out["accounts_n"] = accts
    # C.13 inputs of tc
    out["status_unknown_share"] = _r(x["status_unknown"] / m, 3) if m else None
    out["ja4_share"] = _r(x["ja4_n"] / m, 3) if m else None
    # reaction to failures (DESIGN.md 30): the derived block only (no samples, no hashes)
    from .react import evaluate
    out["react"] = evaluate(x, out, cfg, kind=agg.kind, shared=shared, good_bot=good_bot,
                            ua_families=agg.ua_families, ja4s=agg.ja4s, requests=agg.requests)
    # traffic features (design 0.1.7 section 4): descriptive only, read by nothing that scores
    from .traffic import session_block
    out["traffic"] = session_block(x, cfg, kind=agg.kind, good_bot=good_bot, ja4s=agg.ja4s,
                                   ja4_share=out["ja4_share"], ua_families=agg.ua_families)
    return out


# Keys of metrics() that are not scalars (kept out of the compact classification.metrics)
METRIC_SUMMARY_KEYS = ("res", "r60_max", "r900_max", "peak_avg", "bursts", "gap_cv", "conc_max",
                       "conc_share", "disc_rate", "params_n", "rca_dep_max", "rca_classes",
                       "rca_branching", "recover_classes", "post_limit", "ref_self_share",
                       "known_route_share", "targeting", "rca_matrix")


def targeting(known: int | None, distinct: int, nf_share: float | None) -> str | None:
    """C.12: app_specific, generic or mixed from the known-route share and the 404 share;
    None without a baseline."""
    if known is None or distinct <= 0:
        return None
    ks = known / distinct
    nf = nf_share if nf_share is not None else 0.0
    if ks >= 0.6 and nf <= 0.2 and distinct >= 10:
        return "app_specific"
    if nf >= 0.5 and ks <= 0.2:
        return "generic"
    return "mixed"


def completeness(met: dict | None, front: bool, ctx: dict) -> dict:
    """Telemetry completeness of one session (C.13): tc in [0, 1] (2 dp), the weighted share
    of the inputs available, and `missing`, the inputs that were not. Front Door inputs (WAF
    verdicts, Bot Manager, JA4) are left out for sessions with no Front Door or WAF request.
    ctx: the run's {"referer", "waf", "bot"} availability; the baseline input is the session's
    own "baseline_ready" (an established baseline at its start). `cap`: the highest execution
    confidence tc allows ("low", "medium" or None for no cap)."""
    if met is None:
        return {"tc": None, "res": None, "missing": ["older_aggregate"], "cap": None}
    avail = {"ms_ts": met["res"] == "ms",
             "status": met["status_unknown_share"] is not None
             and met["status_unknown_share"] <= 0.5,
             "latency": met["lat_cov"] >= 0.8,
             "referer": bool(ctx.get("referer")),
             "waf": bool(ctx.get("waf")),
             "bot_manager": bool(ctx.get("bot")),
             "ja4": met["ja4_share"] is not None and met["ja4_share"] >= 0.5,
             "baseline": bool(met.get("baseline_ready"))}
    tot = got = 0
    missing = []
    for name, w in TC_INPUTS:
        if not front and name in _TC_FRONT:
            continue
        tot += w
        if avail[name]:
            got += w
        else:
            missing.append(name)
    tc = _r(got / tot, 2) if tot else 0.0
    cap = "low" if tc < 0.4 else "medium" if tc < 0.7 else None
    return {"tc": tc, "res": met["res"], "missing": missing, "cap": cap}


def is_front(features: dict) -> bool:
    """The session has Front Door, Application Gateway or WAF requests (the inputs WAF, Bot
    Manager and JA4 apply)."""
    cats = features.get("categories") or {}
    return any(c in cats for c in FRONT_CATS)


def run_context(parse_stats: dict, sources: dict) -> dict:
    """The run-level availability completeness() reads: referer logged, WAF records, Bot
    Manager rows. WAF records joined to Front Door requests are counted under `afd` in
    `sources`, so the parsed WAF record counter (parse_stats `waf`) is read too."""
    return {"referer": bool(parse_stats.get("f_referer")),
            "waf": bool(parse_stats.get("waf") or sources.get("waf") or parse_stats.get("agwf")
                         or sources.get("agwf")),
            "bot": bool(parse_stats.get("f_bot"))}


def classification_block(features: dict, ctx: dict) -> dict:
    """anomalies[].classification of this version: the compact metrics and the telemetry
    completeness. The attack and execution assessments come with the classifier."""
    met = features if "res" in features else None
    mets = ({k: features[k] for k in METRIC_SUMMARY_KEYS if k in features}
            if met is not None else None)
    return {"version": CLASSIFY_VERSION, "metrics": mets,
            "completeness": completeness(met, is_front(features), ctx)}


def report_block(parse_stats: dict) -> dict:
    """report.classify of this version: the telemetry field shares and what is not measurable."""
    return {"version": CLASSIFY_VERSION, "telemetry": telemetry(parse_stats)}


def telemetry(parse_stats: dict) -> dict:
    """report.classify.telemetry: field shares of the web requests parsed, and what the logs
    cannot show."""
    n = int(parse_stats.get("f_requests", 0) or 0)
    fields = {}
    for name, key in FIELD_COUNTERS:
        c = int(parse_stats.get(key, 0) or 0)
        if name == "status":
            fields[name] = _r((n - c) / n, 3) if n else None
        elif name == "preredacted":
            fields[name] = _r(min(c, n) / n, 3) if n else None
        else:
            fields[name] = _r(c / n, 3) if n else None
    rec = []
    if n and not parse_stats.get("f_ja4"):
        rec.append("enable JA4 logging on Front Door Premium")
    rec.append("log a pseudonymous app session id")
    return {"requests": n, "fields": fields,
            "not_measurable": [{"id": i, "why": w} for i, w in NOT_MEASURABLE],
            "not_measurable_yet": [{"id": i, "why": w} for i, w in NOT_MEASURABLE_YET],
            "recommend": rec}
