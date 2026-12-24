"""Sequences, timing, retries and stages of a session (DESIGN.md section 13.2).

A ``MotifAcc`` rides in every ``SessionAcc`` and sees each request once, in the same O(1)
step: it maps the request to a **step symbol** (one letter of ``config.STEP_SYMBOLS``),
collapses runs, counts n-gram **motifs** in a bounded Space-Saving summary, keeps a gap
histogram, follows **adaptive retries** per route (variations after failures, then moving on:
a response-dependent retry signature, also produced by conventional tools), the first time of
each attack **stage**, uploads, and the generic ASP.NET / IIS indicators. ``finish`` writes the bounded summaries into the ``SessionAgg``.

Hot-path rules (section 2.4): during ``add`` everything is small integers (a symbol is an
index, a route step is the edge's insertion index, an n-gram is one packed ``int``); strings
are built only in ``finish`` and only for the few motifs that are kept. Nothing keeps a
request.

Symbol rules, first match wins (``step_symbol``):

=====  ==========================================================  ======================
 Sym    Request                                                     Stage
=====  ==========================================================  ======================
 F      static asset (no WAF match, no payload)                     (not in sequences)
 X      2xx on a secret-bearing sensitive route                     exploit
 U      2xx write to a script route (an upload)                     exploit
 C      write to a route this session uploaded to, or ``cmd`` /     post
        ``exec`` query key on a script route (not WAF-blocked)
 B      WAF blocked                                                 probe
 M      WAF matched, not blocked                                    probe (exploit on 2xx/5xx)
 P      payload marker without a WAF verdict                        probe
 A      ASP.NET / IIS indicator                                     recon (GET) / probe
 S      sensitive route, not answered 2xx                           recon
 l / L  failed / successful login attempt (section 8.1 rule)        probe / -
 K      APIM key or token error                                     probe
 Q      429                                                         -
 E      5xx or status 0                                             exploit after a probe
 N      404, or another 4xx that is not 401/403/429                 recon
 D      401 / 403                                                   recon
 W      other 2xx write                                             -
 I      2xx read of a route with ids                                -
 R      any other 2xx/3xx read                                      -
=====  ==========================================================  ======================
"""
from __future__ import annotations

import math
import sys
from bisect import bisect_right
from typing import TYPE_CHECKING, Sequence

from .config import (APIM_KEY_ERRORS, APIM_TOKEN_ERRORS, STAGES, STEP_SYMBOLS, Config)
from .route import ASPNET_MASK, FLAG_BIT, PAYLOAD_MASK
from .sketch import SpaceSaving

if TYPE_CHECKING:  # pragma: no cover
    from .aggregate import SessionAgg
    from .parser import WebRequest

_intern = sys.intern

SYM = {s: i for i, s in enumerate(STEP_SYMBOLS)}
(S_X, S_U, S_C, S_B, S_M, S_P, S_A, S_S, S_l, S_L, S_K, S_Q, S_E, S_N, S_D, S_W, S_I, S_R,
 S_F) = (SYM[s] for s in "XUCBMPASlLKQENDWIRF")
N_SYM = len(STEP_SYMBOLS)

B_STATIC = FLAG_BIT["static"]
B_SECRET = FLAG_BIT["secret"]
B_LOGIN = FLAG_BIT["login"]
B_SCRIPT = FLAG_BIT["script"]
B_DOUBLE = FLAG_BIT["double_encoded"]
B_WAF_ONLY = FLAG_BIT["waf_only"]    # a WAF-only request's status 0 is "unknown", not a failure
B_VIEWSTATE = FLAG_BIT["aspnet:viewstate"]
_ASPNET_BITS = tuple((FLAG_BIT[f], _intern(f.split(":", 1)[1])) for f in
                     (x for x in FLAG_BIT if x.startswith("aspnet:")))

_READS = frozenset({"GET", "HEAD", "OPTIONS"})
_UPLOAD_METHODS = frozenset({"POST", "PUT", "PATCH", "MKCOL"})
_APIM_ERR = frozenset(APIM_KEY_ERRORS | APIM_TOKEN_ERRORS)
_LOGIN_FAIL = frozenset({400, 401, 403, 429})
_LOGIN_OK = frozenset({301, 302, 303})
_FAILED = frozenset({400, 401, 403, 405, 406, 415, 422, 429})
_SHELL_KEYS = frozenset({"cmd", "exec", "command", "c"})
_METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "PROPFIND", "MKCOL",
            "TRACE", "OTHER")
_METHOD_BIT = {m: 1 << i for i, m in enumerate(_METHODS)}

# stage of each symbol (-1: none). M and E depend on the request (see _stage_of).
STAGE_IDX = {s: i for i, s in enumerate(STAGES)}
R_RECON, R_PROBE, R_EXPLOIT, R_POST = range(4)
_STAGE = [-1] * N_SYM
for _s, _st in (("X", R_EXPLOIT), ("U", R_EXPLOIT), ("C", R_POST), ("B", R_PROBE),
                ("M", R_PROBE), ("P", R_PROBE), ("S", R_RECON), ("l", R_PROBE), ("K", R_PROBE),
                ("N", R_RECON), ("D", R_RECON)):
    _STAGE[SYM[_s]] = _st

# Session gap histogram: 16 buckets, bucket 0 < 0.125 s ... bucket 15 >= 2 h.
GAP_EDGES = (0.125, 0.25, 0.5, 1.0, 2.0, 4.0, 8.0, 15.0, 30.0, 60.0, 120.0, 300.0, 600.0,
             1800.0, 7200.0)
GAP_BUCKETS = len(GAP_EDGES) + 1

HEAD_LEN = 24
UPLOADS_MAX = 8
VARIANTS_MAX = 64
ROUTE_MOTIF_TOP = 4
ASPNET_ROUTES_CAP = 4096
ORIGINS_MAX = 8
_ELEM_BITS = 13                      # 12 bits of symbol / edge index + 1 run bit
_ELEM_MASK = (1 << _ELEM_BITS) - 1


# ----------------------------------------------------------------------------- symbols

def step_symbol(r: "WebRequest", probed: bool = False) -> int:
    """Index into STEP_SYMBOLS for one request (precedence as in the module table). Pure and
    cheap: integer tests on flags, status and the WAF verdict, no string work beyond two set
    probes. `probed` is accepted for the interface; the stage of E is decided in MotifAcc."""
    f = r.flags
    s = r.status
    w = r.waf
    matched = w is not None and w.matched
    if f & B_STATIC and not matched and not f & PAYLOAD_MASK:
        return S_F
    ok = 200 <= s < 300
    m = r.method
    if ok and f & B_SECRET:
        return S_X
    if f & B_SCRIPT:
        if ok and m in _UPLOAD_METHODS:
            return S_U
        if (r.query_keys and not _SHELL_KEYS.isdisjoint(r.query_keys)
                and not (w is not None and w.blocked)):
            return S_C          # a blocked shell call never ran: it is a probe (B)
    if w is not None:
        if w.blocked:
            return S_B
        if matched:
            return S_M
    if f & PAYLOAD_MASK:
        return S_P
    if f & ASPNET_MASK:
        return S_A
    if r.sensitive and not ok:
        return S_S
    if f & B_LOGIN and m not in _READS:
        bo = r.bytes_out
        if s in _LOGIN_FAIL or (s == 200 and bo < 2048):
            return S_l
        if s in _LOGIN_OK or s == 200:
            return S_L
    if r.error and r.error in _APIM_ERR:
        return S_K
    if s == 429:
        return S_Q
    if s >= 500 or (s == 0 and not f & B_WAF_ONLY):
        return S_E
    if s == 401 or s == 403:
        return S_D
    if s >= 400:
        return S_N
    if ok and m not in _READS:
        return S_W
    if ok and r.ids:
        return S_I
    return S_R


def _elem_text(e: int, steps: Sequence[str] | None) -> str:
    v, run = e >> 1, e & 1
    t = steps[v] if steps is not None else STEP_SYMBOLS[v]
    return t + "+" if run else t


def motif_text(packed: int, n: int, kind: str, steps: Sequence[str] | None = None) -> str:
    """The text of a packed n-gram: "N+>S>X" (class) or "GET /a>POST /b+" (route, where `steps`
    maps an edge index to "METHOD route"). The packed int holds its own length, so motifs
    shorter than n (a whole short sequence) decode too."""
    elems = []
    x = packed
    while x > _ELEM_MASK:
        elems.append(x & _ELEM_MASK)
        x >>= _ELEM_BITS
    ln = x
    elems = elems[:ln][::-1]
    return ">".join(_elem_text(e, steps if kind == "route" else None) for e in elems)


def _pack(elems: Sequence[int]) -> int:
    p = len(elems)
    for e in elems:
        p = (p << _ELEM_BITS) | e
    return p


# -------------------------------------------------------------------------- the accumulator

class _Seq:
    """One collapsed sequence with n-gram counting: an open element (value, run) and the last
    n-1 closed ones. An element is closed (its run mark final) when a different value arrives."""
    __slots__ = ("n", "cur", "run", "win", "closed", "ss", "head")

    def __init__(self, n: int, cap: int, head: bool) -> None:
        self.n = n
        self.cur = -1
        self.run = 0
        self.win: list[int] = []
        self.closed = 0
        self.ss = SpaceSaving(cap)
        self.head: list[int] | None = [] if head else None

    def push(self, v: int) -> None:
        if v == self.cur:
            self.run = 1
            return
        if self.cur >= 0:
            self._close()
        self.cur, self.run = v, 0

    def _close(self) -> None:
        e = (self.cur << 1) | self.run
        win = self.win
        win.append(e)
        self.closed += 1
        n = self.n
        if len(win) > n:
            del win[0]
        if len(win) == n:
            self.ss.add(_pack(win))
        h = self.head
        if h is not None and len(h) < HEAD_LEN:
            h.append(e)

    def finish(self) -> None:
        if self.cur >= 0:
            self._close()
            self.cur = -1
        if 0 < self.closed < self.n:           # a short sequence is its own motif
            self.ss.add(_pack(self.win))


class MotifAcc:
    """Per-session sequence state (section 2.2 layout). add() is O(1) amortised and does
    integer work only; finish() fills the SessionAgg fields of section 8.2."""

    __slots__ = ("prev", "run", "win", "rwin", "cm", "rm", "head", "gaps", "sub", "last_ts",
                 "routes", "uploads", "stg", "aspnet", "vs500", "cfg", "nreq", "last_route",
                 "asp_routes", "asp_over", "shell", "vs_routes", "vs_ok", "probed", "ecap",
                 "origins", "chain")

    def __init__(self, cfg: Config) -> None:
        self.cfg = cfg
        self.cm = _Seq(max(1, int(cfg.motif_n)), max(1, int(cfg.motif_session_cap)), True)
        self.rm = _Seq(max(1, int(cfg.route_motif_n)), max(1, int(cfg.motif_session_cap)), False)
        # the spec's slot names, kept for the layout; the sequences live in cm / rm
        self.prev = self.run = 0
        self.win = self.rwin = self.head = None
        self.gaps = [0] * GAP_BUCKETS
        self.sub = 0
        self.last_ts = None
        self.routes: dict = {}          # (host, route) -> route retry state (a list)
        self.uploads: dict = {}         # (host, route) -> "METHOD route"
        self.stg: list = [None] * len(STAGES)     # [first ts, count]
        self.chain: list = [None] * len(STAGES)   # progression times (_chain)
        self.aspnet: dict = {}
        self.asp_routes: set = set()
        self.asp_over = 0
        self.vs500 = 0
        self.vs_routes: set = set()
        self.vs_ok = 0
        self.shell = 0
        self.nreq = 0                   # non-static requests seen (orders routes for moved_on)
        self.last_route = None
        self.probed = False
        self.ecap = max(1, int(cfg.edge_cap))
        self.origins: set = set()       # origin hosts and App Service computers (kill-chain joins)

    # ---------------------------------------------------------------------- hot path
    def add(self, r: "WebRequest", edge_no: int, sym: int, ts: float) -> None:
        f = r.flags
        if sym == S_F:
            return                       # static: counted by SessionAcc, not a step
        if len(self.origins) < ORIGINS_MAX:
            if r.backend_host:
                self.origins.add(r.backend_host.lower())
            if r.computer:
                self.origins.add(r.computer.lower())
        s = r.status
        m = r.method
        host_route = (r.host, r.route)
        # an upload makes later writes to that route web-shell calls
        if sym != S_U and m not in _READS and self.uploads and host_route in self.uploads:
            sym = S_C
        if sym == S_C:
            self.shell += 1
        elif sym == S_U and len(self.uploads) < UPLOADS_MAX:
            self.uploads.setdefault(host_route, f"{m} {r.route}")
        # sequences
        self.cm.push(sym)
        self.rm.push(edge_no if edge_no < 4096 else 4095)
        # gaps between consecutive non-static requests (time-ordered ones only)
        lt = self.last_ts
        if lt is not None and ts >= lt:
            g = ts - lt
            self.gaps[bisect_right(GAP_EDGES, g)] += 1
            if g < 1.0:
                self.sub += 1
        if lt is None or ts >= lt:
            self.last_ts = ts
        # stages
        st = _STAGE[sym]
        if sym == S_M and (200 <= s < 300 or s >= 500):
            st = R_EXPLOIT
        elif sym == S_A:
            st = R_RECON if m in _READS else R_PROBE
        elif sym == S_E:
            st = R_EXPLOIT if self.probed else -1
        if st >= 0:
            x = self.stg[st]
            if x is None:
                self.stg[st] = [ts, 1]
            else:
                x[1] += 1
                if ts < x[0]:
                    x[0] = ts
            if st == R_PROBE:
                self.probed = True
            self._chain(st, ts)
        # ASP.NET / IIS indicators
        if f & ASPNET_MASK:
            for bit, kind in _ASPNET_BITS:
                if f & bit:
                    self.aspnet[kind] = self.aspnet.get(kind, 0) + 1
            if len(self.asp_routes) < ASPNET_ROUTES_CAP:
                self.asp_routes.add(host_route)
            elif host_route not in self.asp_routes:
                self.asp_over += 1
        if m == "POST" and s == 500 and r.route.endswith(".aspx") and self._viewstate(r):
            self.vs500 += 1
            self.vs_routes.add(host_route)
        elif 200 <= s < 300 and self.vs_routes and host_route in self.vs_routes:
            self.vs_ok += 1
        # adaptive retries per (host, route)
        self.nreq += 1
        w = r.waf
        blocked = w is not None and w.blocked
        failed = blocked or s in _FAILED or s >= 500 or (s == 0 and not f & B_WAF_ONLY)
        variant = (r.query_keys, f & PAYLOAD_MASK, bool(f & B_DOUBLE), r.bytes_in.bit_length() // 2)
        mb = _METHOD_BIT.get(m, _METHOD_BIT["OTHER"])
        rs = self.routes.get(host_route)
        if rs is None:
            if len(self.routes) >= self.ecap:
                self.last_route = None
                return
            # [methods, variants (set, created on the 2nd request), prev failed, prev variant,
            #  prev method, retry_var, blocked seen, last status, last seq, first variant,
            #  double-encoded variants]
            self.routes[host_route] = [mb, None, failed, variant, mb, 0, blocked, s, self.nreq,
                                       variant, 1 if variant[2] else 0]
        else:
            rs[0] |= mb
            vs = rs[1]
            if vs is None:
                vs = rs[1] = {rs[9]}
            if variant not in vs and len(vs) < VARIANTS_MAX:
                vs.add(variant)
                if variant[2]:
                    rs[10] += 1
            if rs[2] and (variant != rs[3] or mb != rs[4]):
                rs[5] += 1
            rs[2], rs[3], rs[4] = failed, variant, mb
            if blocked:
                rs[6] = True
            rs[7], rs[8] = s, self.nreq
        self.last_route = host_route

    def _chain(self, st: int, ts: float) -> None:
        """Stage progression: chain[i] is the first time of stage i seen once every lower
        stage seen so far has its own chain time at or before it (stage_slack allowed). A
        lower stage that starts later moves the bar: higher chain times before it are dropped
        and must be seen again. The stages are in order when every stage seen has a chain
        time, so a secret read during reconnaissance (an early 'exploit') does not hide a
        recon > probe > exploit progression that follows, while stages that only ever occur
        out of order still fail. Requests arrive in time order within a session."""
        ch = self.chain
        if ch[st] is not None:
            return
        slack = self.cfg.stage_slack
        stg = self.stg
        for j in range(st):
            if stg[j] is not None and (ch[j] is None or ch[j] > ts + slack):
                return
        ch[st] = ts
        for k in range(st + 1, len(ch)):
            if ch[k] is not None and ch[k] < ts - slack:
                ch[k] = None

    @staticmethod
    def _viewstate(r: "WebRequest") -> bool:
        if r.flags & B_VIEWSTATE:
            return True
        w = r.waf
        return w is not None and any("__viewstate" in v.lower() for v in w.match_vars)

    # ------------------------------------------------------------------------- output
    def finish(self, agg: "SessionAgg", edges: Sequence, cfg: Config) -> None:
        cm, rm = self.cm, self.rm
        cm.finish()
        rm.finish()
        agg.motifs = [[motif_text(k, cm.n, "class"), n] for k, n, _e in cm.ss.top(cfg.motif_top_k)]
        steps = [f"{e.method} {e.route}" for e in edges] if rm.ss.counts else []
        agg.route_motifs = [[motif_text(k, rm.n, "route", steps), n]
                            for k, n, _e in rm.ss.top(ROUTE_MOTIF_TOP)]
        agg.step_head = ">".join(_elem_text(e, None) for e in (cm.head or ()))
        agg.steps = cm.closed
        agg.gap_hist = list(self.gaps)
        agg.subsecond = self.sub
        agg.think_p50 = round(gap_median(self.gaps), 3)
        # retries and mutation
        mv, mr = cfg.mutation_variants, cfg.mutation_retries
        mut = []
        for key, rs in self.routes.items():
            nv = len(rs[1]) if rs[1] is not None else 1
            if nv >= mv and rs[5] >= mr:
                mut.append((key, rs, nv))
        agg.mutation_routes = len(mut)
        agg.mutation_max = max((nv for _k, _r, nv in mut), default=0)
        agg.moved_on = sum(1 for _k, rs, _nv in mut if rs[8] < self.nreq)
        agg.mutation_through = sum(1 for _k, rs, _nv in mut
                                   if rs[6] and (200 <= rs[7] < 300 or rs[7] >= 500))
        agg.mutation_methods = sum(1 for _k, rs, _nv in mut if bin(rs[0]).count("1") >= 2)
        agg.mutation_encoded = sum(rs[10] for _k, rs, _nv in mut)
        ex = sorted(mut, key=lambda t: (-t[2], t[0][1], t[0][0]))[:5]
        agg.mutation_examples = [
            f"{'|'.join(x for x in _METHODS if rs[0] & _METHOD_BIT[x])} {k[1]} ({nv} variants)"
            for k, rs, nv in ex]
        # stages
        agg.stages = {STAGES[i]: [x[0], x[1]] for i, x in enumerate(self.stg) if x is not None}
        agg.stage_order_ok = (any(x is not None for x in self.stg)
                              and all(c is not None for x, c in zip(self.stg, self.chain)
                                      if x is not None))
        agg.uploads = sorted(self.uploads.values())
        agg.shell_calls = self.shell
        agg.aspnet = dict(sorted(self.aspnet.items()))
        agg.aspnet_routes = len(self.asp_routes) + self.asp_over
        agg.viewstate_500 = self.vs500
        agg.viewstate_ok_after_500 = self.vs_ok
        if hasattr(agg, "origins"):
            agg.origins = sorted(self.origins)


def gap_median(hist: Sequence[int]) -> float:
    """The median gap read from the histogram by linear interpolation inside its bucket
    (deterministic, no timestamp list). The open last bucket spans [7200, 14400)."""
    total = sum(hist)
    if total <= 0:
        return 0.0
    rank = total / 2.0
    cum = 0
    for b, c in enumerate(hist):
        if c and cum + c >= rank:
            lo = GAP_EDGES[b - 1] if b > 0 else 0.0
            hi = GAP_EDGES[b] if b < len(GAP_EDGES) else GAP_EDGES[-1] * 2
            return lo + (hi - lo) * (rank - cum) / c
        cum += c
    return GAP_EDGES[-1]


def timing_shape(agg: "SessionAgg", cfg: Config) -> str:
    """The session timing shape, first match wins: periodic, machine, burst, sparse,
    interactive, steady (section 13.2)."""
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


def timing_token(agg: "SessionAgg", shape: str) -> str:
    """The campaign-signature timing component (section 13.7): p<log2 period> for periodic,
    m for machine, b<log2(tempo + 1)> for burst, else the shape."""
    if shape == "periodic" and agg.period_s > 0:
        return f"p{round(math.log2(agg.period_s))}"
    if shape == "machine":
        return "m"
    if shape == "burst":
        return f"b{int(math.log2(agg.tempo + 1))}"
    return shape


# ------------------------------------------------------------------- list-based reference

def reference_sequence(syms: Sequence[int]) -> list[tuple[int, int]]:
    """The collapsed sequence [(symbol, run)] of a list of symbols (static ones dropped): the
    reference the packed n-grams are tested against."""
    out: list[tuple[int, int]] = []
    for s in syms:
        if s == S_F:
            continue
        if out and out[-1][0] == s:
            out[-1] = (s, 1)
        else:
            out.append((s, 0))
    return out


def reference_motifs(syms: Sequence[int], n: int) -> dict[str, int]:
    seq = reference_sequence(syms)
    txt = [STEP_SYMBOLS[s] + ("+" if r else "") for s, r in seq]
    if not txt:
        return {}
    if len(txt) < n:
        return {">".join(txt): 1}
    out: dict[str, int] = {}
    for i in range(len(txt) - n + 1):
        k = ">".join(txt[i:i + n])
        out[k] = out.get(k, 0) + 1
    return out
