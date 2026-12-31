"""Traffic features: user-agent rotation and site-wide spikes, repeated parameter names and
request-header sets (design 0.1.7 section 4 with review corrections R17, R18, R29, R30, R38).

They are **descriptive**: no signal, risk factor, pattern, verdict, execution label, campaign or
High-fidelity family reads them (decision D1). A user agent is client-written, so rotation is
observed behaviour over client-written values, never attribution; repeated parameter names are
common in multi-select forms and never called an attack (R30).

Per session (``session_block``) the input is ``xm["traffic"]`` (xmetrics.TAcc / traffic_out);
per run (``SiteAcc``, one per detect partition, merged in the parent) the distinct user agents
per time bucket (a KMV sketch, exact below ``ua_kmv_k``), the repeated-parameter totals, the
APIM header sets and the per-address roll-up for the Threat IPs rows (``ips.rows[].traffic``).

Determinism: integers and comparisons first; the few shares use ``/`` and ``round``; the KMV
estimate is ``floor((k - 1) * 2**32 / kth)`` in IEEE doubles (R17); medians are the lower
median. Nothing here reads a value: user-agent hashes, header-name-set hashes, parameter names
(already in query_keys) and counts only.
"""
from __future__ import annotations

import math
from bisect import bisect_left, insort

from .config import BROWSERS
from .parser import EXPECTED_HEADERS, HP_AFD, HP_APP, HP_LOGGED

TRAFFIC_VERSION = 1
UA_STATES = ("rotating", "rotating_or_shared", "not_rotating", "contra:stable_clients")
UA_TEXT = {
    "rotating": "many user agents from one address, switching between requests, with at most "
                "two TLS fingerprints (one client rotating its user-agent claim)",
    "rotating_or_shared": "many user agents from one address (rotation by one client, or "
                          "several clients behind NAT)",
    "contra:stable_clients": "several user agents, each used for many requests (several "
                             "clients behind one address, or one client cycling a few user "
                             "agents)",
}
HPP_TEXT = ("repeated parameter names (common in multi-select forms; can also be HTTP parameter "
            "pollution)")
MISSING = ("few_requests", "no_ua", "not_ip", "good_bot", "older_aggregate", "pre_redacted",
           "no_headers", "no_baseline", "older_baseline", "short_history", "small_population")
SET_CAP = 1024                # header sets kept per run (more: hset_over)
SET_TOP = 50                  # rare sets reported
IP_UA_SLOTS = 8               # user agents per address in the Threat IPs roll-up (R38)
IP_NAMES = 4                  # repeated parameter names per address
SPIKE_TOP = 5                 # addresses listed per spike bucket
MAX_BUCKETS = 400
CAPS_NOTE = "user agents are client-written; header names and parameter names only, no values"


def _cfg(cfg, k):
    return cfg[k] if isinstance(cfg, dict) else getattr(cfg, k)


def _r(x: float, nd: int) -> float:
    return round(x, nd)


def lower_median(xs) -> int:
    s = sorted(xs)
    return s[(len(s) - 1) // 2] if s else 0


def _hex(h: int) -> str:
    return f"hs:{h:08x}"


def _names(mask: int) -> list:
    return [n for i, n in enumerate(EXPECTED_HEADERS) if mask >> i & 1]


# ------------------------------------------------------------------------------ per session

def ua_rotation(tr: dict, cfg, *, kind: str = "ip", good_bot: bool = False,
                ja4s: dict | None = None, ja4_share: float | None = None,
                ua_families: dict | None = None) -> dict:
    """The user-agent block of one session (design 4.1 with R29): distinct UAs, the most in
    one ua_window_s, consecutive switches (across different seconds, R31), the median requests
    per UA and the state."""
    tab = tr.get("tab") or []
    n = int(tr.get("n") or 0)
    distinct = len(tab)
    capped = bool(tr.get("over"))
    counts = [c for _, c, _ in tab]
    med = lower_median(counts)
    sw = int(tr.get("sw") or 0)
    fams = ua_families or {}
    nb = sum(c for f, c in fams.items() if f in BROWSERS)
    tot = sum(fams.values())
    out = {"distinct": distinct, "capped": capped, "window_max": int(tr.get("win") or 0),
           "switches": sw, "switch_share": _r(sw / (n - 1), 3) if n > 1 else None,
           "per_ua_median": med, "browser_share": _r(nb / tot, 3) if tot else None,
           "state": None, "missing": []}
    if kind != "ip":
        out["missing"].append("not_ip")
        return out
    if good_bot:
        out["missing"].append("good_bot")
        return out
    if n < int(_cfg(cfg, "ua_rot_min_req")):
        out["missing"].append("few_requests")
        return out
    if distinct == 1 and tab[0][0] == 1:
        out["missing"].append("no_ua")
        return out
    many = distinct >= int(_cfg(cfg, "ua_rot_min_distinct"))
    rot = (many and out["window_max"] >= int(_cfg(cfg, "ua_rot_min_window"))
           and sw >= _cfg(cfg, "ua_rot_switch_share") * (n - 1))
    light = med <= int(_cfg(cfg, "ua_rot_med_max"))       # each UA used only a few times
    if many and not light:
        out["state"] = "contra:stable_clients"
    elif rot:
        # where JA4 is logged, one client rotating its claim keeps at most two TLS stacks;
        # without JA4, rotation and many clients behind NAT cannot be told apart (R29)
        j = [x for x, c in (ja4s or {}).items() if x != "(other)" and c > 0]
        logged = ja4_share is not None and ja4_share >= 0.5
        out["state"] = ("rotating" if logged and len(j) <= 2 and not capped
                        else "rotating_or_shared")
    else:
        out["state"] = "not_rotating"
    return out


def hpp_block(tr: dict) -> dict:
    """Repeated parameter names of one session (design 4.2, R30): counts and names only."""
    h = tr.get("hpp") or [0, 0, 0]
    names = sorted(tr.get("hpp_names") or [], key=lambda kv: (-kv[1], kv[0]))
    out = {"requests": h[0], "conflicting": h[1], "max_repeat": h[2],
           "names": [k for k, _ in names[:8]], "missing": []}
    if not h[0] and tr.get("prered"):
        out["missing"].append("pre_redacted")
    return out


def headers_block(tr: dict) -> dict:
    """Header names and presence of one session (design 4.3): the sources that log headers,
    the header sets (APIM), the expected headers always / sometimes present, and browser
    user agents (a client claim) without accept-language / sec-fetch-site - counted only for
    a header the session's API logged at least once ("logged for this API")."""
    hor, hand = int(tr.get("hp_or") or 0), int(tr.get("hp_and") or 0)
    out = {"sources": [], "sets": [], "sets_over": int(tr.get("hs_over") or 0),
           "always": [], "sometimes": [], "browser_claim_missing": {}, "missing": []}
    if not hor:
        out["missing"].append("no_headers")
        return out
    if hor & HP_LOGGED:
        out["sources"].append("apim")
    if hor & HP_APP:
        out["sources"].append("app")
    if hor & HP_AFD:
        out["sources"].append("afd")
    out["sets"] = [_hex(h) for h, _ in sorted(tr.get("hs") or [], key=lambda x: (-x[1], x[0]))]
    out["always"] = _names(hand)
    out["sometimes"] = _names(hor & ~hand)
    bal, bsf = (tr.get("bcm") or [0, 0])[:2]
    if hor & HP_LOGGED:
        bcm = {}
        if hor & (1 << EXPECTED_HEADERS.index("accept-language")):
            bcm["accept-language"] = bal
        if hor & (1 << EXPECTED_HEADERS.index("sec-fetch-site")):
            bcm["sec-fetch-site"] = bsf
        out["browser_claim_missing"] = bcm
    return out


def session_block(xm: dict | None, cfg, *, kind: str, good_bot: bool, ja4s: dict | None,
                  ja4_share: float | None, ua_families: dict | None) -> dict:
    """features["traffic"] of one session; missing older_aggregate for an xm before v3."""
    tr = (xm or {}).get("traffic") if xm else None
    if not tr:
        return {"v": TRAFFIC_VERSION, "missing": ["older_aggregate"]}
    return {"v": TRAFFIC_VERSION,
            "ua": ua_rotation(tr, cfg, kind=kind, good_bot=good_bot, ja4s=ja4s,
                              ja4_share=ja4_share, ua_families=ua_families),
            "hpp": hpp_block(tr), "headers": headers_block(tr), "missing": []}


def compact(block: dict | None, pv_state: str | None) -> dict | None:
    """results[].traffic: {ua: [n, state], hpp: [requests, conflicting], hs: sets, pv}."""
    if not isinstance(block, dict) or "ua" not in block:
        return None
    ua, hp, hd = block["ua"], block["hpp"], block["headers"]
    return {"ua": [ua["distinct"], ua["state"]], "hpp": [hp["requests"], hp["conflicting"]],
            "hs": len(hd["sets"]), "pv": pv_state}


# ------------------------------------------------------------------------------ per run

def bucket_unit(window) -> tuple[str, int, int]:
    """(unit, first bucket number, buckets) of the UA series: hourly for a window of at most
    14 days, else daily; at most MAX_BUCKETS (design 4.1)."""
    if not window:
        return "hour", 0, 0
    a, b = float(window[0]), float(window[1])
    u = 3600 if b - a <= 14 * 86400 else 86400
    b0 = math.floor(a / u)
    nb = min(MAX_BUCKETS, math.floor(b / u) - b0 + 1)
    return ("hour" if u == 3600 else "day"), b0, nb


class _Kmv:
    """The k smallest distinct 32-bit hashes (k minimum values); exact below k."""
    __slots__ = ("v", "extra")

    def __init__(self) -> None:
        self.v: list = []
        self.extra = 0              # UAs beyond a session's table (not identified: counted)

    def add(self, h: int, k: int) -> None:
        v = self.v
        i = bisect_left(v, h)
        if i < len(v) and v[i] == h:
            return
        if len(v) < k:
            v.insert(i, h)
        elif h < v[-1]:
            v.insert(i, h)
            v.pop()

    def merge(self, o: "_Kmv", k: int) -> None:
        for h in o.v:
            self.add(h, k)
        self.extra += o.extra

    def estimate(self, k: int) -> int:
        v = self.v
        if len(v) < k:
            return len(v) + self.extra
        return math.floor(float(k - 1) * 4294967296.0 / float(v[-1])) + self.extra


class SiteAcc:
    """The run-level traffic partials of one detect partition (ip: sessions only: each web
    request is in at most one ip: view, and via_afd / via_proxy rows are origin: views, R17)."""

    def __init__(self, window, cfg) -> None:
        self.unit, self.b0, self.nb = bucket_unit(window)
        self.u = 3600 if self.unit == "hour" else 86400
        self.k = int(_cfg(cfg, "ua_kmv_k"))
        self.buckets: dict = {}
        self.hpp = [0, 0, 0]                 # requests, conflicting, addresses
        self.logged = {"apim": 0, "app": 0, "afd": 0}
        self.sets: dict = {}                 # hset -> [entity hashes (<= 3), requests]
        self.set_over = 0
        self.pop: set = set()                # entities with a header set (APIM population)
        self.ips: dict = {}                  # address -> per-IP roll-up (lazy, R38)

    def _bucket(self, sec: int) -> int:
        if not self.nb:
            return -1
        b = math.floor(sec / self.u) - self.b0
        return b if 0 <= b < self.nb else -1

    def add(self, entity: str, addr: str, xm: dict | None, rot_state: str | None,
            probe_only: bool = False) -> None:
        tr = (xm or {}).get("traffic") if xm else None
        if not tr or probe_only:
            return
        k = self.k
        per_b: dict = {}
        for h, _c, first in tr.get("tab") or ():
            b = self._bucket(first)
            if b < 0:
                continue
            kb = self.buckets.get(b)
            if kb is None:
                kb = self.buckets[b] = _Kmv()
            kb.add(h, k)
            per_b[b] = per_b.get(b, 0) + 1
        over = int(tr.get("over") or 0)
        if over and tr.get("tab"):
            b = self._bucket(tr["tab"][-1][2])
            if b >= 0:
                self.buckets.setdefault(b, _Kmv()).extra += over
        h = tr.get("hpp") or [0, 0, 0]
        self.hpp[0] += h[0]
        self.hpp[1] += h[1]
        hor = int(tr.get("hp_or") or 0)
        if hor & HP_LOGGED:
            self.logged["apim"] |= hor
        if hor & HP_APP:
            self.logged["app"] |= hor
        if hor & HP_AFD:
            self.logged["afd"] |= hor
        eh = None
        for hs, c in tr.get("hs") or ():
            if eh is None:
                from .sketch import hash32
                eh = hash32(entity, 13)
                self.pop.add(eh)
            e = self.sets.get(hs)
            if e is None:
                if len(self.sets) >= SET_CAP:
                    self.set_over += 1
                    continue
                e = self.sets[hs] = [[], 0]
            if eh not in e[0] and len(e[0]) < 3:
                e[0].append(eh)
            e[1] += c
        # the per-address roll-up (R38: only addresses with two UAs or repeated parameters)
        tab = tr.get("tab") or ()
        if not addr or (len(tab) < 2 and not h[0]):
            return
        ip = self.ips.get(addr)
        if ip is None:
            ip = self.ips[addr] = {"ua": [], "ua_sat": False, "win": 0, "rot": 0,
                                   "hpp": [0, 0, 0], "names": {}, "best": [0, -1]}
        for hh, _c, _f in tab:
            if hh not in ip["ua"]:
                if len(ip["ua"]) < IP_UA_SLOTS:
                    ip["ua"].append(hh)
                else:
                    ip["ua_sat"] = True
        if over:
            ip["ua_sat"] = True
        w = int(tr.get("win") or 0)
        if w > ip["win"]:
            ip["win"] = w
        if rot_state in ("rotating", "rotating_or_shared"):
            ip["rot"] += 1
        ip["hpp"][0] += h[0]
        ip["hpp"][1] += h[1]
        if h[2] > ip["hpp"][2]:
            ip["hpp"][2] = h[2]
        for name, c in tr.get("hpp_names") or ():
            nm = ip["names"]
            if name in nm:
                nm[name] += c
            elif len(nm) < IP_NAMES:
                nm[name] = c
        for b, c in sorted(per_b.items()):
            if c > ip["best"][0]:
                ip["best"] = [c, b]

    # -- spill form and merge (partitions are merged in partition order)
    def to_tuple(self) -> tuple:
        return (self.unit, self.b0, self.nb,
                sorted((b, kb.v, kb.extra) for b, kb in self.buckets.items()),
                list(self.hpp), dict(self.logged),
                sorted((h, e[0], e[1]) for h, e in self.sets.items()), self.set_over,
                sorted(self.pop), sorted(self.ips.items()))

    def merge_tuple(self, t: tuple) -> None:
        k = self.k
        for b, vs, extra in t[3]:
            kb = self.buckets.get(b)
            if kb is None:
                kb = self.buckets[b] = _Kmv()
            for h in vs:
                kb.add(h, k)
            kb.extra += extra
        for i in range(2):
            self.hpp[i] += t[4][i]
        for s, m in t[5].items():
            self.logged[s] |= m
        for h, ents, req in t[6]:
            e = self.sets.get(h)
            if e is None:
                if len(self.sets) >= SET_CAP:
                    self.set_over += 1
                    continue
                e = self.sets[h] = [[], 0]
            for x in ents:
                if x not in e[0] and len(e[0]) < 3:
                    e[0].append(x)
            e[1] += req
        self.set_over += t[7]
        self.pop.update(t[8])
        for addr, ip in t[9]:
            cur = self.ips.get(addr)
            if cur is None:
                self.ips[addr] = ip
                continue
            for hh in ip["ua"]:
                if hh not in cur["ua"]:
                    if len(cur["ua"]) < IP_UA_SLOTS:
                        cur["ua"].append(hh)
                    else:
                        cur["ua_sat"] = True
            cur["ua_sat"] = cur["ua_sat"] or ip["ua_sat"]
            cur["win"] = max(cur["win"], ip["win"])
            cur["rot"] += ip["rot"]
            cur["hpp"][0] += ip["hpp"][0]
            cur["hpp"][1] += ip["hpp"][1]
            cur["hpp"][2] = max(cur["hpp"][2], ip["hpp"][2])
            for name, c in sorted(ip["names"].items()):
                if name in cur["names"]:
                    cur["names"][name] += c
                elif len(cur["names"]) < IP_NAMES:
                    cur["names"][name] = c
            if ip["best"][0] > cur["best"][0] or (ip["best"][0] == cur["best"][0]
                                                  and 0 <= ip["best"][1] < cur["best"][1]):
                cur["best"] = list(ip["best"])

    # -- report
    def report(self, cfg, *, baseline: bool, older_baseline: bool = True) -> dict:
        k = self.k
        series = [[b, self.buckets[b].estimate(k)] for b in sorted(self.buckets)]
        spikes = []
        hist: list = []
        n_hist = int(_cfg(cfg, "ua_spike_hist"))
        missing = []
        for b, d in series:
            if len(hist) < int(_cfg(cfg, "ua_spike_min_hist")):
                if "short_history" not in missing:
                    missing.append("short_history")
            else:
                med = lower_median(hist[-n_hist:])
                if d >= int(_cfg(cfg, "ua_spike_min")) and d >= _cfg(cfg, "ua_spike_ratio") * med:
                    tops = sorted(((ip["best"][0], a) for a, ip in self.ips.items()
                                   if ip["best"][1] == b), key=lambda x: (-x[0], x[1]))
                    spikes.append({
                        "bucket": b, "distinct": d, "median": med,
                        "ratio": _r(d / med, 2) if med else None,
                        "previous": len(hist[-n_hist:]),
                        "top_ips": [{"ip": a, "distinct": c} for c, a in tops[:SPIKE_TOP]],
                        "top_ips_note": "addresses whose busiest bucket is this one",
                        "text": (f"distinct user agents rose to {d} in this {self.unit} "
                                 f"({_r(d / med, 1) if med else '-'} x the median of the "
                                 f"previous {len(hist[-n_hist:])} {self.unit}s)")})
            hist.append(d)
        pop = len(self.pop)
        sets = []
        set_missing = []
        min_pop = int(_cfg(cfg, "hset_rare_min_pop"))
        if not self.sets:
            set_missing.append("no_headers")
        elif pop < min_pop:
            set_missing.append("small_population")
        else:
            for h in sorted(self.sets):
                ents, req = self.sets[h]
                ne = len(ents)
                if ne <= int(_cfg(cfg, "hset_rare_max_entities")) and \
                        ne < _cfg(cfg, "hset_rare_share") * pop:
                    sets.append({"set": _hex(h), "entities": ne, "requests": req,
                                 "state": "rare"})
            sets.sort(key=lambda x: (x["entities"], -x["requests"], x["set"]))
            sets = sets[:SET_TOP]
        # novelty against a baseline needs profiles that carry header sets (not in 0.1.7's
        # state format): always "older_baseline" with a baseline, "no_baseline" without
        set_missing.append("older_baseline" if baseline else "no_baseline")
        logged = {s: _names(m) for s, m in sorted(self.logged.items()) if m}
        return {"version": TRAFFIC_VERSION,
                "ua_series": {"unit": self.unit, "b0": self.b0, "buckets": series,
                              "spikes": spikes, "missing": missing},
                "hpp": {"requests": self.hpp[0], "conflicting": self.hpp[1],
                        "ips": sum(1 for ip in self.ips.values() if ip["hpp"][0]),
                        "text": HPP_TEXT},
                "headers": {"logged": logged, "population": pop, "sets": sets,
                            "sets_seen": len(self.sets), "sets_over": self.set_over,
                            "missing": set_missing},
                "caveats": [CAPS_NOTE]}

    def ip_row(self, addr: str) -> dict | None:
        """ips.rows[].traffic of an address (None when it has no traffic state)."""
        ip = self.ips.get(addr)
        if ip is None:
            return None
        names = sorted(ip["names"].items(), key=lambda kv: (-kv[1], kv[0]))
        rot = ip["rot"]
        return {"ua": {"distinct": len(ip["ua"]), "capped": ip["ua_sat"],
                       "rotating_sessions": rot, "max_window": ip["win"],
                       "state": "rotating_sessions" if rot else None},
                "hpp": {"requests": ip["hpp"][0], "conflicting": ip["hpp"][1],
                        "max_repeat": ip["hpp"][2], "names": [k for k, _ in names]}}
