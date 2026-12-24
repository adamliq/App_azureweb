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
from heapq import heappop, heappush
from typing import TYPE_CHECKING

from .config import BROWSERS, STEP_SYMBOLS, Config
from .route import FLAG_BIT, route_family
from .sketch import hash32

if TYPE_CHECKING:  # pragma: no cover
    from .aggregate import SessionAgg
    from .parser import WebRequest

XM_VERSION = 1
CLASSIFY_VERSION = 1      # anomalies[].classification, report.classify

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

PARAMS_CAP = 256
HOSTS_CAP = 64
ROUTES_HEAD = 8
WIN_60 = 60.0
WIN_900 = 900.0
SEQ_MIN = 10             # active requests needed for a sequence signature

# What these logs cannot show (report.classify.telemetry.not_measurable)
NOT_MEASURABLE = (
    ("payload_contents", "bodies and query values redacted at parse time"),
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
                  ("ja4", "f_ja4"), ("ua", "f_ua"), ("status", "f_status0"), ("bot", "f_bot"))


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


COMPACT = 1024           # a window list drops its expired head once it is this long




class XAcc:
    """Per-session execution-metric state (see the module docstring)."""

    __slots__ = ("pause_s", "idle_s", "bgap", "bmin", "cap", "ccap", "rk",
                 "m", "ms", "last", "gn", "gmean", "gm2", "zero", "pn", "psum", "act", "idle",
                 "gmax", "brun", "bt0", "bursts", "breq", "blen", "bdur",
                 "tw", "h60", "h900", "r60", "s60", "r900", "s900", "nw", "hn", "nr60", "snr",
                 "latn", "heap", "cmax", "cn", "csat", "params", "psat", "hosts", "refn",
                 "refself", "stu", "ja4n", "okrow", "rm", "pt", "ph", "pr", "pm", "pq", "pd", "pf", "ring", "recov", "recn",
                 "lim", "lts", "pa", "r60b", "r60a", "nafter", "passed", "await_gap",
                 "routes")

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
        if qk and not self.psat:
            ps = self.params
            if ps is None:
                ps = self.params = set()
            for q in qk:
                pk = route + "\x00" + q
                if pk not in ps:
                    if len(ps) < PARAMS_CAP:
                        ps.add(pk)
                    else:
                        self.psat = True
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
                "limit": lim, "seq_sig": sig}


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


def metrics(agg: "SessionAgg", cfg: Config) -> dict | None:
    """The public C.* values of one session, in a fixed key order; None for an older
    aggregate (no xm). A value of None means "not measured", never 0."""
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
    """The session has Front Door or WAF requests (the inputs WAF, Bot Manager and JA4 apply)."""
    cats = features.get("categories") or {}
    return "afd" in cats or "waf" in cats


def run_context(parse_stats: dict, sources: dict) -> dict:
    """The run-level availability completeness() reads: referer logged, WAF records, Bot
    Manager rows. WAF records joined to Front Door requests are counted under `afd` in
    `sources`, so the parsed WAF record counter (parse_stats `waf`) is read too."""
    return {"referer": bool(parse_stats.get("f_referer")),
            "waf": bool(parse_stats.get("waf") or sources.get("waf")),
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
