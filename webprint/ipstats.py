"""Threat IPs: per-IP metrics of one detect run (DESIGN.md section 25, splunk/DESIGN.md 23).

`report.ips` answers "which client addresses attacked us in this window, how hard, with what,
against which assets, and did the WAF stop them?" from the run's own data only: the live
window's sessions and extra-source episodes, and the baseline profiles for "seen before".

Where it runs (splunk/DESIGN.md 23.6):

* REDUCE: three SessionAcc counters (aggregate.py) and the thin tallies of the ip: sessions the
  sessionizer drops under min_events_ip (`thin_add`, written by `thin_records`);
* X-REDUCE: the sign-in tally (extras.reduce_events(signins=));
* FPRINT, per partition: `IpPart.add` for each ip: session in (start, entity) order, then
  `IpPart.close` writes one partial per address to a spill, in address order. An address's
  sessions all sit in one partition (ip: views group by network);
* the parent, after the pattern layers: `build` streams the spills and the thin tallies once
  (merged by address), sums the population totals over every address and keeps the rows:
  every anomalous address (up to IPS_ANOMALOUS_MAX) and the IPS_TOP others by requests;
* the analyst: `finish` fills the verdict-dependent fields (idempotent).

No request is kept anywhere; the parent holds the kept partials and the bucket arrays.
"""
from __future__ import annotations

import heapq
import math
from array import array
from bisect import bisect_left, bisect_right
from collections.abc import Iterable, Iterator, Sequence
from pathlib import Path

from . import assets as _assets
from . import cisa
from . import classify as _classify
from . import rollup
from .classify_rules import MATRIX_COLS
from .config import AFD_ONLY_CATS, KILL_CHAIN, subnet_of
from .parallel import read_run, write_run
from .parser import parse_resource_id

IPS_VERSION = 6                # 2: rows[].cisa, totals.cisa, caps.cisa, other.cisa_ips, data.cisa
                               # 3: rows[].classify (two-axis rollup, DESIGN.md 13.14 F.5)
                               # 4: rows[].timeline, timeline, caps.timeline (per-IP time lapse)
                               # 5: rows[].classify.react (reaction to failures, DESIGN.md 30)
IPS_TOP = 500                 # non-anomalous IPs kept, by requests
IPS_ANOMALOUS_MAX = 2000      # anomalous IPs kept, by (max severity, anomalies, requests)
IPS_CISA_MAX = 2000           # CISA-qualifying IPs kept, by (strength, requests, address)
LIST_CAP = 16                 # names per list in a row
HOSTS_COUNT_CAP = 256         # assets.n_hosts counts distinct Host values up to this
THIN_HOURS_CAP = 64           # hours per thin tally (the smallest; every hour of a <= 2-day window)
THIN_DAYS_CAP = 400           # UTC days per thin tally (the smallest)
SIGNIN_IPS_MAX = 200_000
ASSETS_MAX = 25
GEO_TOP = 10
RES_ROW_CAP = 16              # resources listed per row (the rest counted in resources_more)
RES_TOTAL_CAP = 100           # totals.resources.rows
RES_SUB_CAP = 50              # totals.resources.subscriptions
RES_RG_CAP = 100              # totals.resources.resource_groups
# resource type by provider (DESIGN.md 25.5); otherwise by the record category
_RES_PROVIDER = {"microsoft.cdn/profiles": "frontdoor", "microsoft.network/frontdoors": "frontdoor",
                 "microsoft.network/frontdoorwebapplicationfirewallpolicies": "waf",
                 "microsoft.apimanagement/service": "apim", "microsoft.web/sites": "appservice",
                 "microsoft.network/applicationgateways": "appgateway",
                 "microsoft.network/applicationgatewaywebapplicationfirewallpolicies": "waf"}
_RES_CAT = {"afd": "frontdoor", "waf": "frontdoor", "apim": "apim", "app": "appservice",
            "agw": "appgateway", "agwf": "appgateway"}
DUR_EDGES = (60, 600, 3600, 14400, 86400)
REQ_EDGES = (10, 100, 1000, 10000)
SPRAY_MIN_PATHS, SPRAY_MIN_PPM, SPRAY_MIN_HOSTS = 50, 10.0, 3
# per-IP time lapse (rows[].timeline, IPS_VERSION 4): a session counts in the bucket of its
# start; the step comes from the address's own span and every step divides every larger one
TL_STEPS = (60, 300, 900, 3600, 86400)
TL_BUCKETS_MAX = 400          # buckets per row (a span over 400 days folds 1 d x 2^k)
TL_POINTS_MAX = 40_000        # stored points (sparse rows + thin triples) over all rows
TL_COLS = ("i", "started", "active", "anomalous", "requests", "blocked", "s2xx", "s3xx", "s4xx",
           "s5xx", "s_none", "waf_detect", "waf_challenge", "waf_log", "waf_allow", "max_sev",
           "tier_max", "exec_mask")
TL_TIERS = ("none", "low", "medium", "high")
_TL_N = 10                    # session_tally values per key

OTHER = "(other)"
TYPES = ("OUTLIER", "CLUSTER", "PATTERN", "CAMPAIGN")
VERDICT_RANK = {"benign": 0, "suspicious": 1, "likely_malicious": 2}
_MAL_STAGES = ("probe", "exploit", "post")
_GEO_STATUS = ("asn", "geo", "asn+geo")
# WAF final actions (waf.normalise_action) -> the row's waf columns
_CHALLENGE = ("jschallengeblock", "jschallengeissued", "jschallenge", "redirect")
_LOG = ("log", "anomalyscoring")
_ALLOW = ("allow", "jschallengepass", "jschallengevalid")
# a thin tally: [sessions, requests, first, last, bytes_in, bytes_out, blocked, forwarded,
#                active, hours, days, cisa, rid]; hours and days map an hour (day) number to the
#                requests of the thin sessions that started in it (0 for the ones a session
#                only spans); cisa: None or the cisa.ip_new() tally of the thin sessions with
#                indicator hits (weak only: qualifying ones are kept by the Sessionizer);
#                rid: {"<cat>|<resourceId>": [requests, blocked]} of the ASSETS_THIN_RIDS
#                smallest keys, the rest under "(other)" (DESIGN.md 27.5; sorted pairs in
#                the record; records written before T_CISA / T_RID are padded)
T_SES, T_REQ, T_FIRST, T_LAST, T_BIN, T_BOUT, T_BLK, T_FWD, T_ACT, T_HOURS, T_DAYS, T_CISA, T_RID = \
    range(13)
_AZ_SITE = ".azurewebsites.net"


# ------------------------------------------------------------------------------ helpers

def address_of(entity: str) -> str:
    """"ip:a|ua" -> "a" (also without the UA family)."""
    return entity[3:].split("|", 1)[0]


def window_unit(window: Sequence[float] | None) -> tuple[str, float, int]:
    """(unit, t0, buckets) of a window (first, last): hourly buckets when the window touches
    at most 2 UTC days, daily otherwise; ("day", 0.0, 0) with no window."""
    if not window:
        return "day", 0.0, 0
    a, b = float(window[0]), float(window[1])
    n_days = math.floor(b / 86400) - math.floor(a / 86400) + 1
    u = 3600 if n_days <= 2 else 86400
    b0 = math.floor(a / u)
    return ("hour" if u == 3600 else "day"), float(b0 * u), math.floor(b / u) - b0 + 1


def _add_small(s: set, v: str, cap: int = LIST_CAP) -> None:
    """Keep the `cap` smallest values (code point order) of everything added: the result does
    not depend on the order of the additions."""
    if v in s:
        return
    if len(s) < cap:
        s.add(v)
        return
    m = max(s)
    if v < m:
        s.remove(m)
        s.add(v)


def median(vals: Sequence[float]) -> float | None:
    """The middle value of the sorted values, (a+b)/2 for an even count, round(x, 3); None
    for no values."""
    if not vals:
        return None
    v = sorted(vals)
    n = len(v)
    m = v[n // 2] if n % 2 else (v[n // 2 - 1] + v[n // 2]) / 2
    return round(m, 3)


def _top_key(d: dict) -> str:
    """The key with the largest count ("" or "(other)" never), ties by code point; "" when
    none."""
    best, bn = "", 0
    for k, n in d.items():
        if not k or k == OTHER:
            continue
        if n > bn or (n == bn and k < best):
            best, bn = k, n
    return best


def mitre_split(s: str) -> tuple[str, str]:
    """"T1190 Exploit Public-Facing Application" -> ("T1190", "Exploit Public-Facing
    Application"): the first whitespace-delimited token and the rest."""
    parts = str(s).split(None, 1)
    if not parts:
        return "", ""
    return parts[0], (parts[1].strip() if len(parts) > 1 else "")


def resource_entry(key: str) -> dict:
    """"<cat>|<resourceId>" (SessionAgg.resource_ids) -> {id, type, subscription,
    resource_group, provider, name}: type from the provider when it is a known one, else from
    the category (afd and WAF records -> "frontdoor", apim -> "apim", app -> "appservice")."""
    cat, _, rid = key.partition("|")
    p = parse_resource_id(rid)
    typ = _RES_PROVIDER.get(p["provider"] or "") or _RES_CAT.get(cat, cat)
    return {"id": rid, "type": typ, "subscription": p["subscription"],
            "resource_group": p["resource_group"], "provider": p["provider"], "name": p["name"]}


def _res_sort(e: dict) -> tuple:
    return (-e["requests"], e["id"], e["type"])


def known_nets(profiles, cfg) -> frozenset:
    """The /24 (/64) of every ip: profile address of the baseline, built afresh on each call
    (once per detect run): a live pipeline learns and evicts profiles between polls, so a
    cache keyed on the store could keep an evicted network or miss a learned one."""
    v4, v6 = int(cfg.net_prefix_v4), int(cfg.net_prefix_v6)
    nets = set()
    for e in profiles.profiles:
        if e.startswith("ip:"):
            nets.add(subnet_of(address_of(e), v4, v6))
    return frozenset(nets)


def site_name(host: str) -> str:
    """An App Service host as its site name ("legacy-reports.azurewebsites.net" and
    "legacy-reports.scm.azurewebsites.net" -> "legacy-reports"), so assets.app_sites holds one
    kind of value whether the site was seen on an App Service edge or as a direct-to-origin
    resource; any other host (a custom domain) as it is."""
    if host.endswith(_AZ_SITE) and len(host) > len(_AZ_SITE):
        return host[:-len(_AZ_SITE)].split(".", 1)[0]
    return host


def session_tally(a) -> tuple:
    """(s2xx, s3xx, s4xx, s5xx, s0, blocked, waf_detect, waf_challenge, waf_log, waf_allow) of
    one session: what IpAcc.add adds to st and waf (the same order as st + waf)."""
    s2 = s3 = s4 = s5 = s0 = blk = 0
    for ed in a.edges:
        s2 += ed.s2xx
        s3 += ed.s3xx
        s4 += ed.s4xx
        s5 += ed.s5xx
        s0 += ed.s0
        blk += ed.waf_blocked
    wa = a.waf_actions or {}
    return (s2, s3, s4, s5, s0, blk, max(0, wa.get("block", 0) - blk),
            sum(wa.get(k, 0) for k in _CHALLENGE), sum(wa.get(k, 0) for k in _LOG),
            sum(wa.get(k, 0) for k in _ALLOW))


def timeline_step(first: float, last: float) -> tuple[int, int, int]:
    """(step, t0, nb) of an address's time lapse over [first, last]: 1 m / 5 m / 15 m / 1 h / 1 d
    by span, then 1 d x 2^k so that there are at most TL_BUCKETS_MAX buckets. Monotone in the
    span, and every step divides every larger one, so partials re-key exactly."""
    span = last - first
    step = (60 if span <= 7200 else 300 if span <= 28800 else 900 if span <= 172800
            else 3600 if span <= 1209600 else 86400)
    f, g = math.floor(first / step), math.floor(last / step)
    while g - f + 1 > TL_BUCKETS_MAX:
        step *= 2
        f, g = math.floor(first / step), math.floor(last / step)
    return step, f * step, g - f + 1


# ------------------------------------------------------------------------------ thin tallies

def _cap_put(d: dict, k: int, n: int, cap: int) -> bool:
    """d[k] += n, keeping the `cap` smallest keys. An evicted key is larger than every key kept
    after it, so it never comes back: the kept keys' counts are exact and do not depend on the
    order of the calls. False when k was not kept (nor is any larger key)."""
    if k in d:
        d[k] += n
        return True
    if len(d) < cap:
        d[k] = n
        return True
    m = max(d)
    if k > m:
        return False
    del d[m]
    d[k] = n
    return True


def _cap_span(d: dict, a: int, b: int, n: int, cap: int) -> None:
    """Keys a..b into d (the cap of _cap_put), the n requests on a."""
    for k in range(a, b + 1):
        if not _cap_put(d, k, n if k == a else 0, cap):
            break


def thin_add(tally: dict, acc) -> None:
    """Sessionizer on_drop hook (REDUCE, purpose "detect"): fold one dropped ip: session (a
    SessionAcc) into tally[address]: sums, and the hours and UTC days it covers with its
    requests on its start hour and day (THIN_HOURS_CAP / THIN_DAYS_CAP smallest)."""
    addr = acc.addr if getattr(acc, "addr", "") else address_of(acc.entity)
    start, last = acc.start, acc.last
    t = tally.get(addr)
    if t is None:
        t = tally[addr] = [0, 0, start, last, 0, 0, 0, 0, 0.0, {}, {}, None, {}]   # .. T_RID
    t[T_SES] += 1
    t[T_REQ] += acc.n
    if start < t[T_FIRST]:
        t[T_FIRST] = start
    if last > t[T_LAST]:
        t[T_LAST] = last
    t[T_BIN] += acc.bytes_in
    t[T_BOUT] += acc.bytes_out
    t[T_BLK] += acc.nblk
    t[T_FWD] += acc.fwd
    t[T_ACT] += last - start
    _cap_span(t[T_HOURS], math.floor(start / 3600), math.floor(last / 3600), acc.n,
              THIN_HOURS_CAP)
    _cap_span(t[T_DAYS], math.floor(start / 86400), math.floor(last / 86400), acc.n,
              THIN_DAYS_CAP)
    rids = getattr(acc, "rids", None)
    if rids:
        _assets.thin_rid_add(t[T_RID], rids)
    cx = getattr(acc, "cx", None)
    if cx is not None:
        if t[T_CISA] is None:
            t[T_CISA] = cisa.ip_new()
        cisa.ip_add(t[T_CISA], cx.to_dict())


def thin_records(tally: dict) -> list:
    """The tallies as (address, list) records sorted by address; hours and days as sorted
    [key, requests] pairs."""
    out = []
    for addr in sorted(tally):
        t = tally[addr]
        out.append((addr, t[:T_HOURS] + [[[k, n] for k, n in sorted(t[T_HOURS].items())],
                                         [[k, n] for k, n in sorted(t[T_DAYS].items())],
                                         t[T_CISA],
                                         [[k, list(v)] for k, v in sorted(t[T_RID].items())]]))
    return out


# ------------------------------------------------------------------------------ partials

class IpAcc:
    """One address's partial from its ip: sessions (in (start, entity) order) and its thin
    tally: sums, small capped sets and the success-after-block stream state. No request is
    kept."""

    __slots__ = ("first", "last", "act", "days", "bks", "breq", "req", "ses", "bin", "bout",
                 "st", "waf", "sab", "fbs", "mot", "maxsev", "att", "hosts", "nh", "afd", "apis",
                 "apps", "origins", "direct", "paths", "fwd", "spoof", "known", "asns", "ctry",
                 "rids", "thin", "cisa", "cells", "tlg", "k1", "tl")

    def __init__(self) -> None:
        self.first = self.last = 0.0
        self.act = 0.0
        self.days: set = set()
        self.bks: set = set()
        self.breq: dict = {}
        self.req = self.ses = self.bin = self.bout = 0
        self.st = [0, 0, 0, 0, 0]          # 2xx 3xx 4xx 5xx none
        self.waf = [0, 0, 0, 0, 0]         # block detect challenge log allow
        self.sab = 0
        self.fbs = 0.0                      # the stream's first block (min first_block > 0)
        self.mot = None                     # first probe / exploit / post motif time
        self.maxsev = 0
        self.att: dict = {}                 # attack id -> [sessions, requests, blocked, ok]
        self.hosts: set = set()
        self.nh: set = set()
        self.afd: set = set()
        self.apis: set = set()
        self.apps: set = set()
        self.origins: set = set()
        self.direct = False
        self.paths = 0
        self.fwd = self.spoof = 0
        self.known = False
        self.asns: dict = {}
        self.ctry: dict = {}
        self.rids: dict = {}                # "<cat>|<resourceId>" -> [requests, blocked]
        self.thin = None
        self.cisa = None                    # cisa.ip_new() tally of the sessions with hits
        self.cells: dict = {}               # rid key -> asset cell (assets.cell_add, DESIGN.md 27.5)
        # the time lapse fold: step (0 = no session), the only key while tl is None (its tally
        # is st + waf), else (keys, 10 values per key) sorted by key
        self.tlg = 0
        self.k1 = 0
        self.tl = None

    def add(self, a, att: str | None, known: bool, maxsev: int, u: int, b0: int, nb: int,
            geo: bool = False, assets: bool = True) -> None:
        fbs0 = self.fbs         # the success-after-block stream before this session (cells)
        s, e = a.start, a.end
        had = self.ses > 0
        if not had:
            self.first, self.last = s, e
        else:
            if s < self.first:
                self.first = s
            if e > self.last:
                self.last = e
        tal = session_tally(a)
        self._tl_add(s, tal, had)
        self.ses += 1
        self.act += e - s
        self.days.update(range(math.floor(s / 86400), math.floor(e / 86400) + 1))
        if nb > 0:
            lo = min(max(math.floor(s / u) - b0, 0), nb - 1)
            hi = min(max(math.floor(e / u) - b0, 0), nb - 1)
            self.bks.update(range(lo, hi + 1))
            self.breq[lo] = self.breq.get(lo, 0) + a.requests
        self.req += a.requests
        self.bin += a.bytes_in
        self.bout += a.bytes_out
        st, w = self.st, self.waf
        for i in range(5):
            st[i] += tal[i]
            w[i] += tal[5 + i]
        blk = tal[5]
        ok = 0
        for ed in a.edges:
            ok += ed.ok
            h = ed.host
            if h == OTHER:
                continue
            cat = ed.category
            if cat in AFD_ONLY_CATS:          # Front Door hosts (AGW hosts are in `hosts`)
                if ed.ok > 0:
                    _add_small(self.afd, h)
            elif cat == "app":
                if ed.ok > 0:
                    _add_small(self.apps, site_name(h))
            elif cat == "apim":
                if ed.api:
                    _add_small(self.apis, ed.api)
        # success after the address's first block, streamed (splunk/DESIGN.md 23.4)
        fb = a.first_block
        if self.fbs == 0.0:
            if fb > 0:
                self.fbs = fb
                self.sab += a.ok_after_block
        else:
            if s > self.fbs:
                self.sab += ok
            elif fb > 0:
                self.sab += a.ok_after_block
            if 0 < fb < self.fbs:
                self.fbs = fb
        stg = a.stages
        if stg:
            for k in _MAL_STAGES:
                v = stg.get(k)
                if v:
                    t = v[0]
                    if self.mot is None or t < self.mot:
                        self.mot = t
        if maxsev > self.maxsev:
            self.maxsev = maxsev
        if att:
            c = self.att.get(att)
            if c is None:
                c = self.att[att] = [0, 0, 0, 0]
            c[0] += 1
            c[1] += a.requests
            c[2] += blk
            c[3] += ok
        for h in a.ok_hosts:
            _add_small(self.hosts, h)
        nh = self.nh
        if len(nh) < HOSTS_COUNT_CAP:
            for h in a.hosts:
                if h and h != OTHER and len(nh) < HOSTS_COUNT_CAP:
                    nh.add(h)
        if a.direct:
            for k in a.direct:
                if k and k != OTHER:
                    self.direct = True
                    _add_small(self.apps, k)
        for o in a.origins:
            _add_small(self.origins, o)
        self.paths += a.distinct_routes
        self.fwd += a.forwarded
        if a.xff:
            self.spoof += int(a.xff.get("spoofed", 0) or 0)
        if known:
            self.known = True
        rids = a.resource_ids
        if rids:
            for k, c in rids.items():
                if k == OTHER:
                    continue
                m = self.rids.get(k)
                if m is None:
                    self.rids[k] = [c[0], c[1]]
                else:
                    m[0] += c[0]
                    m[1] += c[1]
        if geo:
            for src, dst in ((a.asns, self.asns), (a.countries, self.ctry)):
                for k, n in src.items():
                    dst[k] = dst.get(k, 0) + n
        d = getattr(a, "cisa", None)
        if d:
            if self.cisa is None:
                self.cisa = cisa.ip_new()
            cisa.ip_add(self.cisa, d)
        if assets:
            _assets.cell_add(self.cells, a, att, fbs0,
                             min(max(math.floor(s / u) - b0, 0), nb - 1) if nb > 0 else -1)

    # -- the time lapse fold (rows[].timeline): order-free under add and merge
    def _tl_add(self, s: float, tal: tuple, had: bool) -> None:
        """One session's tally under the key of its start, after first/last took it in."""
        g = timeline_step(self.first, self.last)[0]
        if g > self.tlg:
            self._tl_rekey(g)
        k = math.floor(s / g)
        if self.tl is None:
            if not had:
                self.k1 = k
                return
            if k == self.k1:
                return
            self.tl = (array("q", [self.k1]), array("q", self.st + self.waf))
            self.k1 = 0
        _tl_put(self.tl, k, tal)

    def _tl_rekey(self, g: int) -> None:
        """Every key to the larger step g (a multiple of tlg): k -> floor(k * tlg / g), equal
        neighbours merged; one key left goes back to the single-key form."""
        old, self.tlg = self.tlg, g
        if not old:
            return
        if self.tl is None:
            self.k1 = self.k1 * old // g
            return
        keys, vals = _tl_rekeyed(self.tl, old, g)
        if len(keys) == 1:
            self.tl, self.k1 = None, keys[0]
        else:
            self.tl = (keys, vals)

    def _tl_pairs(self, g: int) -> tuple:
        """(keys, vals) at step g (>= tlg) without changing self."""
        if self.tl is None:
            return (array("q", [self.k1 * self.tlg // g]), array("q", self.st + self.waf))
        if g == self.tlg:
            return self.tl
        return _tl_rekeyed(self.tl, self.tlg, g)

    def _tl_merge(self, o: "IpAcc", first: float, last: float) -> None:
        """o's time lapse into self's (both with sessions), at the step of the union span;
        before st and waf are summed."""
        g = timeline_step(first, last)[0]
        ak, av = self._tl_pairs(g)
        bk, bv = o._tl_pairs(g)
        keys, vals = array("q"), array("q")
        i = j = 0
        n = _TL_N
        while i < len(ak) or j < len(bk):
            if j >= len(bk) or (i < len(ak) and ak[i] < bk[j]):
                keys.append(ak[i])
                vals.extend(av[i * n:(i + 1) * n])
                i += 1
            elif i >= len(ak) or bk[j] < ak[i]:
                keys.append(bk[j])
                vals.extend(bv[j * n:(j + 1) * n])
                j += 1
            else:
                keys.append(ak[i])
                vals.extend(x + y for x, y in zip(av[i * n:(i + 1) * n], bv[j * n:(j + 1) * n]))
                i += 1
                j += 1
        self.tlg = g
        if len(keys) == 1:
            self.tl, self.k1 = None, keys[0]
        else:
            self.tl, self.k1 = (keys, vals), 0

    def tl_json(self) -> dict:
        """The time lapse fold as plain JSON (the "ipstats_timeline" vectors): the step, the
        sorted keys and each key's 10 values (the single-key form as one key with st + waf)."""
        if not self.tlg:
            return {"step": 0, "keys": [], "vals": []}
        keys, vals = self._tl_pairs(self.tlg)
        return {"step": self.tlg, "keys": list(keys),
                "vals": [list(vals[i * _TL_N:(i + 1) * _TL_N]) for i in range(len(keys))]}

    def merge(self, o: "IpAcc") -> None:
        """Another partial of the same address (only mixed log + aggregate-file input can split
        an address over two parts): sums, unions; the success-after-block streams are summed."""
        if o.ses:
            if self.ses == 0:
                self.first, self.last = o.first, o.last
                self.tlg, self.k1 = o.tlg, o.k1
                self.tl = None if o.tl is None else (array("q", o.tl[0]), array("q", o.tl[1]))
            else:
                first, last = min(self.first, o.first), max(self.last, o.last)
                self._tl_merge(o, first, last)
                self.first, self.last = first, last
        self.ses += o.ses
        self.act += o.act
        self.days |= o.days
        self.bks |= o.bks
        for b, n in o.breq.items():
            self.breq[b] = self.breq.get(b, 0) + n
        self.req += o.req
        self.bin += o.bin
        self.bout += o.bout
        self.st = [x + y for x, y in zip(self.st, o.st)]
        self.waf = [x + y for x, y in zip(self.waf, o.waf)]
        self.sab += o.sab
        if o.fbs and (not self.fbs or o.fbs < self.fbs):
            self.fbs = o.fbs
        if o.mot is not None and (self.mot is None or o.mot < self.mot):
            self.mot = o.mot
        self.maxsev = max(self.maxsev, o.maxsev)
        for k, c in o.att.items():
            m = self.att.setdefault(k, [0, 0, 0, 0])
            for i in range(4):
                m[i] += c[i]
        for name in ("hosts", "afd", "apis", "apps", "origins"):
            s = getattr(self, name)
            for v in getattr(o, name):
                _add_small(s, v)
        for h in o.nh:
            if len(self.nh) < HOSTS_COUNT_CAP:
                self.nh.add(h)
        self.direct = self.direct or o.direct
        self.paths += o.paths
        self.fwd += o.fwd
        self.spoof += o.spoof
        self.known = self.known or o.known
        for src, dst in ((o.asns, self.asns), (o.ctry, self.ctry)):
            for k, n in src.items():
                dst[k] = dst.get(k, 0) + n
        for k, c in o.rids.items():
            m = self.rids.setdefault(k, [0, 0])
            m[0] += c[0]
            m[1] += c[1]
        if o.cisa is not None:
            self.cisa = cisa.ip_merge(self.cisa, o.cisa)
        _assets.cells_merge(self.cells, o.cells)
        if o.thin is not None:
            self.add_thin(o.thin)

    def add_thin(self, t: list) -> None:
        t = list(t)
        if len(t) <= T_CISA:            # a thin record written before T_CISA
            t.append(None)
        if len(t) <= T_RID:             # ... and before T_RID
            t.append({})
        if isinstance(t[T_RID], list):
            t[T_RID] = {k: list(v) for k, v in t[T_RID]}
        if self.thin is None:
            self.thin = t
            return
        m = self.thin
        _assets.thin_rid_merge(m[T_RID], t[T_RID])
        m[T_CISA] = cisa.ip_merge(m[T_CISA], t[T_CISA])
        for i in (T_SES, T_REQ, T_BIN, T_BOUT, T_BLK, T_FWD):
            m[i] += t[i]
        m[T_FIRST] = min(m[T_FIRST], t[T_FIRST])
        m[T_LAST] = max(m[T_LAST], t[T_LAST])
        m[T_ACT] += t[T_ACT]
        for i, cap in ((T_HOURS, THIN_HOURS_CAP), (T_DAYS, THIN_DAYS_CAP)):
            d: dict = {}
            for k, n in list(m[i]) + list(t[i]):
                d[k] = d.get(k, 0) + n
            m[i] = [[k, d[k]] for k in sorted(d)[:cap]]

    def to_tuple(self) -> tuple:
        return (self.first, self.last, self.act, self.days, self.bks, self.breq, self.req,
                self.ses, self.bin, self.bout, self.st, self.waf, self.sab, self.fbs, self.mot,
                self.maxsev, self.att, self.hosts, self.nh, self.afd, self.apis, self.apps,
                self.origins, self.direct, self.paths, self.fwd, self.spoof, self.known,
                self.asns, self.ctry, self.rids, self.cisa, self.cells,
                # appended (read by length): the time lapse fold
                (self.tlg, self.k1, self.tl[0].tobytes() if self.tl is not None else b"",
                 self.tl[1].tobytes() if self.tl is not None else b""))

    def to_json(self) -> dict:
        """The partial as plain JSON (sets sorted, the bucket map as [bucket, requests] pairs):
        the form the vectors compare (tests/fixtures/ir/vectors.json "ipstats")."""
        return {"first": self.first, "last": self.last, "active": self.act,
                "days": sorted(self.days), "buckets": sorted(self.bks),
                "bucket_requests": [[b, n] for b, n in sorted(self.breq.items())],
                "requests": self.req, "sessions": self.ses, "bytes_in": self.bin,
                "bytes_out": self.bout, "status": list(self.st), "waf": list(self.waf),
                "success_after_block": self.sab, "first_block": self.fbs,
                "first_motif": self.mot, "max_severity": self.maxsev,
                "attacks": [[k, list(v)] for k, v in sorted(self.att.items())],
                "hosts": sorted(self.hosts), "n_hosts": len(self.nh), "afd": sorted(self.afd),
                "apim_apis": sorted(self.apis), "app_sites": sorted(self.apps),
                "origins": sorted(self.origins), "direct": self.direct, "paths": self.paths,
                "forwarded": self.fwd, "spoofed": self.spoof, "known": self.known,
                "asns": dict(sorted(self.asns.items())),
                "countries": dict(sorted(self.ctry.items())),
                "resources": [[k, list(v)] for k, v in sorted(self.rids.items())],
                "cisa": _cisa_json(self.cisa)}

    @classmethod
    def from_tuple(cls, t: Sequence) -> "IpAcc":
        x = cls.__new__(cls)
        (x.first, x.last, x.act, x.days, x.bks, x.breq, x.req, x.ses, x.bin, x.bout, x.st,
         x.waf, x.sab, x.fbs, x.mot, x.maxsev, x.att, x.hosts, x.nh, x.afd, x.apis, x.apps,
         x.origins, x.direct, x.paths, x.fwd, x.spoof, x.known, x.asns, x.ctry, x.rids,
         x.cisa, x.cells) = t[:33] if len(t) > 32 else (*t, {})     # spills before cells: {}
        x.st, x.waf = list(x.st), list(x.waf)
        x.thin = None
        x.tlg, x.k1, x.tl = 0, 0, None              # spills before the time lapse: none
        if len(t) > 33:
            x.tlg, x.k1, kb, vb = t[33]
            if kb:
                keys, vals = array("q"), array("q")
                keys.frombytes(kb)
                vals.frombytes(vb)
                x.tl = (keys, vals)
        return x


def _cisa_json(x: dict | None):
    """A CISA tally as plain sorted JSON (vectors)."""
    if not x:
        return None
    return {"sum": x["sum"], "ses": list(x["ses"]), "auth": x["auth"],
            "cats": dict(sorted(x["cats"].items())),
            "ids": [[k, list(x["ids"][k])] for k in sorted(x["ids"], key=cisa.idnum)]}


def _tl_put(tl: tuple, k: int, tal: Sequence[int]) -> None:
    """tal added under key k of a sorted (keys, vals) fold: sessions come in start order, so
    the common case appends or bumps the last key; an earlier start is inserted in place."""
    keys, vals = tl
    n = _TL_N
    m = len(keys)
    if m and keys[m - 1] == k:
        i = m - 1
    elif not m or k > keys[m - 1]:
        keys.append(k)
        vals.extend(tal)
        return
    else:
        i = bisect_left(keys, k)
        if keys[i] != k:
            keys.insert(i, k)
            vals[i * n:i * n] = array("q", tal)
            return
    for c in range(n):
        vals[i * n + c] += tal[c]


def _tl_rekeyed(tl: tuple, old: int, g: int) -> tuple:
    """(keys, vals) of a fold at step `old` re-keyed to step g (a multiple of old)."""
    keys, vals = tl
    n = _TL_N
    nk, nv = array("q"), array("q")
    for i, k in enumerate(keys):
        k2 = k * old // g
        if nk and nk[-1] == k2:
            b = (len(nk) - 1) * n
            for c in range(n):
                nv[b + c] += vals[i * n + c]
        else:
            nk.append(k2)
            nv.extend(vals[i * n:(i + 1) * n])
    return nk, nv


def ip_cisa(acc: IpAcc) -> dict | None:
    """The address's whole CISA tally: its sessions' and its thin sessions'."""
    th = acc.thin
    tc = th[T_CISA] if th and len(th) > T_CISA else None
    if acc.cisa is None:
        return tc
    if tc is None:
        return acc.cisa
    return cisa.ip_merge(cisa.ip_merge(None, acc.cisa), tc)


class IpPart:
    """The Threat IPs fold of one detect partition (FPRINT): one IpAcc per address."""

    def __init__(self, window: Sequence[float] | None, geo: bool = False,
                 assets: bool = True) -> None:
        unit, t0, nb = window_unit(window)
        self.u = 3600 if unit == "hour" else 86400
        self.b0 = math.floor(t0 / self.u) if nb else 0
        self.nb = nb
        self.geo = geo
        self.assets = assets            # Config.assets_enabled: keep asset cells
        self.accs: dict[str, IpAcc] = {}

    def add(self, a, att: str | None, known: bool, maxsev: int = 0) -> None:
        """One ip: session (in (start, entity) order), its first attack/abuse match id (or
        None), whether its entity has a baseline profile, and its fingerprint's max
        severity."""
        addr = address_of(a.entity)
        acc = self.accs.get(addr)
        if acc is None:
            acc = self.accs[addr] = IpAcc()
        acc.add(a, att, known, maxsev, self.u, self.b0, self.nb, self.geo, self.assets)

    def close(self, spill: Path, compress: bool = False) -> int:
        """Write every partial, in address order, to `spill`; the number of addresses."""
        accs = self.accs
        write_run(Path(spill), ((k, accs[k].to_tuple()) for k in sorted(accs)), compress)
        n = len(accs)
        self.accs = {}
        return n


def signins_from_episodes(episodes: Iterable[dict] | None) -> dict:
    """The sign-in tally of a list of episodes (the iterable form of detect: LivePipeline's
    qualifying episodes of one poll)."""
    out: dict = {}
    for d in episodes or ():
        if d.get("source") != "aad_signin":
            continue
        ip = str(d.get("key", ""))[len("x:aad_signin|"):]
        if not ip:
            continue
        c = out.setdefault(ip, [0, 0])
        c[0] += int(d.get("fail", 0) or 0)
        c[1] += int(d.get("ok", 0) or 0)
    return out


# ------------------------------------------------------------------------------ the parent

def _stream(spills: Sequence[Path], thins: Sequence[Path]) -> Iterator[tuple[str, IpAcc]]:
    """(address, merged IpAcc) in address order over every partial spill and thin file."""
    its = [((r[0], 0, r[1]) for r in read_run(Path(p))) for p in spills if Path(p).exists()]
    its += [((r[0], 1, r[1]) for r in read_run(Path(p))) for p in thins if Path(p).exists()]
    cur, acc = None, None
    for addr, tag, payload in heapq.merge(*its, key=lambda r: (r[0], r[1])):
        if addr != cur:
            if acc is not None:
                yield cur, acc
            cur, acc = addr, None
        if tag == 0:
            x = IpAcc.from_tuple(payload)
            if acc is None:
                acc = x
            else:
                acc.merge(x)
        else:
            if acc is None:
                acc = IpAcc()
            acc.add_thin(payload)
    if acc is not None:
        yield cur, acc


class _Top:
    """Heap item for the top IPS_TOP non-anomalous addresses by (-requests, ip): the heap's
    root is the worst kept one."""
    __slots__ = ("req", "ip", "acc")

    def __init__(self, req: int, ip: str, acc: IpAcc) -> None:
        self.req, self.ip, self.acc = req, ip, acc

    def __lt__(self, o: "_Top") -> bool:      # "worse than"
        return self.req < o.req or (self.req == o.req and self.ip > o.ip)


def _first_bucket(bset) -> int:
    return min(bset) if bset else -1


def build(*, lives, types, prun, spills: Sequence[Path], thins: Sequence[Path] = (),
          signins: dict | None = None, window, state, report: dict, stats=None,
          targeted: bool = False, defs: Sequence | None = None,
          campaigns: dict | None = None, merged: dict | None = None,
          compared: bool = True) -> dict:
    """The report.ips block of a detect run (splunk/DESIGN.md 23.2-23.5); verdict-dependent
    fields are None until `finish`. Also sets report["assets"] (DESIGN.md 27), None when
    cfg.assets_enabled is off. `campaigns` ({address: [campaign ids]}) and `merged` ({id:
    merged_into}) stand in for `prun` in run_case. compared=False (a targeted run without a
    baseline, splunk/DESIGN.md 22.12): seen-before is not answered, so every row's baseline,
    totals.baseline, totals.new_malicious, series.new and compare.*.new are None."""
    cfg = state.cfg
    unit, t0, nb = window_unit(window)
    u = 3600 if unit == "hour" else 86400
    b0 = math.floor(t0 / u) if nb else 0
    v4, v6 = int(cfg.net_prefix_v4), int(cfg.net_prefix_v6)
    nets = known_nets(state.profiles, cfg) if compared else frozenset()
    stats = stats or {}
    sources = report.get("sources") or {}
    n_signin = int(sources.get("aad_signin", 0) or 0) or int(stats.get("extras_aad_signin", 0))
    n_mde = int(sources.get("mde_proc", 0) or 0) or int(stats.get("extras_mde_proc", 0))
    sig_on = n_signin > 0
    signins = signins or {}
    geo_on = report.get("enrichment") in _GEO_STATUS

    # -- anomalous addresses from the parent's live columns
    an: dict[str, list] = {}       # addr -> [anomalies, types set, first flagged start, att ids]
    for j, x in enumerate(lives):
        if x.kind != "ip" or not types[j]:
            continue
        addr = address_of(x.entity)
        c = an.get(addr)
        if c is None:
            c = an[addr] = [0, set(), x.start, set()]
        c[0] += 1
        c[1].update(types[j])
        if x.start < c[2]:
            c[2] = x.start
        att = x.pat[1] if x.pat else None
        if att:
            c[3].add(att[0])
    rank: dict[str, list] = {a: [0, 0] for a in an}     # addr -> [max severity, requests]
    if an:
        for x in lives:
            if x.kind == "ip":
                r = rank.get(address_of(x.entity))
                if r is not None:
                    if x.maxsev > r[0]:
                        r[0] = x.maxsev
                    r[1] += x.requests
    order = sorted(an, key=lambda a: (-rank[a][0], -an[a][0], -rank[a][1], a))
    keep_an = set(order[:IPS_ANOMALOUS_MAX])
    cut_an = len(order) - len(keep_an)

    # -- one pass over every address: population sums and the kept partials
    T = {"ips": 0, "thin_ips": 0, "thin_requests": 0, "sessions": 0, "requests": 0,
         "bytes_in": 0, "bytes_out": 0, "blocked_requests": 0, "waf_detect": 0,
         "success_after_block": 0, "ips_success_after_block": 0, "direct_to_origin": 0,
         "forwarded": 0, "spoofed": 0, "ips_forwarded": 0, "rows_total": 0}
    base = {"returning": 0, "new_in_known_net": 0, "new": 0}
    aggr = {"spray": 0, "focused": 0}
    s_ips, s_new, s_req = [0] * nb, [0] * nb, [0] * nb
    hist_d, hist_r = [0] * (len(DUR_EDGES) + 1), [0] * (len(REQ_EDGES) + 1)
    sides = _compare_sides(window, unit, nb)
    side_ips = [0] * len(sides)
    geo_asn: dict = {}
    geo_ctry: dict = {}
    sig_matched = 0
    res: dict[str, list] = {}      # "<cat>|<id>" -> [requests, ips, blocked]
    res_sub: dict = {}             # subscription -> ips
    res_rg: dict = {}              # (subscription, resource group) -> ips
    kept: dict[str, IpAcc] = {}
    top: list[_Top] = []
    cm = cisa.for_cfg(cfg)
    ct = _CisaTotals() if cm is not None else None
    ccand: list = []               # (-strength rank, -requests, addr, acc) of qualifying rows
    rc0 = report.get("cisa")
    st = ((rc0.get("status") if isinstance(rc0, dict) else None) or cisa.status(cm, stats)
          if cm is not None else "off")
    data_cisa = st == "on" or st.startswith("partial")
    # Front Door WAF or Application Gateway firewall records (agwf), as xmetrics.run_context
    data_waf = bool(int(stats.get("waf", 0) or 0) or int(sources.get("waf", 0) or 0)
                    or int(stats.get("agwf", 0) or 0) or int(sources.get("agwf", 0) or 0))
    # asset engagement (DESIGN.md 27.6): every address with a resource id, regular and thin
    apop = _assets.AssetPop(nb, cisa_on=data_cisa, data_waf=data_waf) \
        if cfg.assets_enabled else None
    for addr, acc in _stream(spills, thins):
        th = acc.thin
        reg = acc.ses > 0
        req = acc.req + (th[T_REQ] if th else 0)
        cx = ip_cisa(acc) if ct is not None else None
        if cx is not None:
            ct.add(addr, cx, reg)
        T["ips"] += 1
        T["sessions"] += acc.ses + (th[T_SES] if th else 0)
        T["requests"] += req
        T["bytes_in"] += acc.bin + (th[T_BIN] if th else 0)
        T["bytes_out"] += acc.bout + (th[T_BOUT] if th else 0)
        T["blocked_requests"] += acc.waf[0] + (th[T_BLK] if th else 0)
        T["waf_detect"] += acc.waf[1]
        T["success_after_block"] += acc.sab
        if acc.sab > 0:
            T["ips_success_after_block"] += 1
        if acc.direct:
            T["direct_to_origin"] += 1
        fwd = acc.fwd + (th[T_FWD] if th else 0)
        T["forwarded"] += fwd
        T["spoofed"] += acc.spoof
        if fwd > 0:
            T["ips_forwarded"] += 1
        if addr in signins:
            sig_matched += 1
        bset = _buckets_of(acc, u, b0, nb)
        if nb:
            for b in bset:
                s_ips[b] += 1
            for b, n in acc.breq.items():
                s_req[b] += n
            if th:
                for b, n in _thin_requests(th, u, b0, nb):
                    s_req[b] += n
            for i, (lo, hi) in enumerate(sides):
                if any(lo <= b < hi for b in bset):
                    side_ips[i] += 1
        if apop is not None:
            apop.add(addr, acc, an.get(addr), reg)
        if not reg:
            T["thin_ips"] += 1
            T["thin_requests"] += req
            continue
        T["rows_total"] += 1
        if acc.rids:
            subs, rgs = set(), set()
            for k, c in acc.rids.items():
                r = res.get(k)
                if r is None:
                    r = res[k] = [0, 0, 0]
                r[0] += c[0]
                r[1] += 1
                r[2] += c[1]
                p = parse_resource_id(k.partition("|")[2])
                subs.add(p["subscription"])
                rgs.add((p["subscription"], p["resource_group"]))
            for x in subs:
                res_sub[x] = res_sub.get(x, 0) + 1
            for x in rgs:
                res_rg[x] = res_rg.get(x, 0) + 1
        if compared:
            cls = _baseline(acc, addr, nets, v4, v6)
            base[cls] += 1
            if cls == "new" and bset:
                s_new[min(bset)] += 1
        first, last, act = _span(acc)
        hist_d[bisect_right(DUR_EDGES, round(last - first, 3))] += 1
        hist_r[bisect_right(REQ_EDGES, req)] += 1
        aggr[_aggr(acc, act)[2]] += 1
        if geo_on:
            for key, cnt in ((_top_key(acc.asns), geo_asn), (_top_key(acc.ctry), geo_ctry)):
                if key:
                    cnt[key] = cnt.get(key, 0) + 1
        if addr in an:
            if addr in keep_an:
                kept[addr] = acc
            continue
        if cx is not None and cisa.qualifies(cx["sum"]):
            ccand.append((-cisa.RANK[cisa.summary_strength(cx["sum"])], -req, addr, acc))
            continue
        item = _Top(req, addr, acc)
        if len(top) < IPS_TOP:
            heapq.heappush(top, item)
        elif top[0] < item:
            heapq.heapreplace(top, item)
    ccand.sort(key=lambda t: t[:3])
    for _r, nreq, addr, acc in ccand[:IPS_CISA_MAX]:
        kept[addr] = acc
    cut_cisa = len(ccand) - min(len(ccand), IPS_CISA_MAX)
    for _r, nreq, addr, acc in ccand[IPS_CISA_MAX:]:
        # a qualifying address beyond the CISA cap still competes for the top by requests
        item = _Top(-nreq, addr, acc)
        if len(top) < IPS_TOP:
            heapq.heappush(top, item)
        elif top[0] < item:
            heapq.heapreplace(top, item)
    del ccand
    for it in top:
        kept[it.ip] = it.acc
    del top

    # -- campaigns of the kept addresses
    camps: dict[str, set] = {}
    if prun is not None:
        for j, cid in prun.member_of.items():
            x = lives[j]
            if x.kind == "ip":
                addr = address_of(x.entity)
                if addr in kept:
                    camps.setdefault(addr, set()).add(cid)
    kcs = {}
    pats_of: dict[str, set] = {}
    devices_of = getattr(prun, "devices_of", {}) if prun is not None else {}
    if prun is not None:
        for cs in camps.values():
            for cid in cs:
                c = prun.ps.campaigns.get(cid)
                kcs[cid] = (c.kill_chain or {}) if c is not None else {}
                pats_of[cid] = set(c.patterns) if c is not None else set()
    if defs is None:
        defs = prun.ctx.defs if prun is not None and prun.ctx.lib else ()
    defs = {d.id: d for d in defs}
    # web stages of the reported anomalies, by address
    an_stages: dict[str, set] = {}
    for a in report.get("anomalies") or ():
        if a.get("kind") == "ip":
            addr = address_of(a.get("entity", ""))
            if addr in kept:
                an_stages.setdefault(addr, set()).update(
                    s for s in (a.get("stages") or {}) if s in KILL_CHAIN)

    # -- the sessions of the kept addresses, for the two-axis rollup (13.14 F.5)
    # ... and for the time lapse: (start, end, requests, maxsev, cls, flagged), lives order
    ses_of: dict[str, list] = {}
    tl_of: dict[str, list] = {}
    member_of = prun.member_of if prun is not None else {}
    for j, x in enumerate(lives):
        if x.kind != "ip":
            continue
        addr = address_of(x.entity)
        if addr not in kept:
            continue
        xr = getattr(x, "xr", None) or (None, None, None, None)
        cls, end = getattr(x, "cls", 0), getattr(x, "end", x.start)
        ses_of.setdefault(addr, []).append({
            "cls": cls, "start": x.start, "end": end,
            "requests": x.requests, "entity": x.entity, "seq": xr[0], "post": xr[2],
            "camp": member_of.get(j), "peers": getattr(x, "peers", ()),
            "rx": getattr(x, "rx", 0), "sid": getattr(x, "sid", None)})
        if nb:
            tl_of.setdefault(addr, []).append((x.start, end, x.requests, x.maxsev, cls,
                                               bool(types[j])))

    # -- the rows
    names: dict[str, set] = {}
    rows = []
    for addr, acc in kept.items():
        info = an.get(addr)
        row = _row(addr, acc, info, cfg, nets, v4, v6, u, b0, nb, sig_on, signins, geo_on,
                   defs, names)
        if not compared:
            row["baseline"] = None
        cids = sorted(camps.get(addr, ()))
        devs: set = set()
        full = full_obs = full_inf = False
        stg = set(an_stages.get(addr, ()))
        mit = set(row["mitre"])
        for cid in cids:
            for dv in devices_of.get(cid, ()):
                _add_small(devs, dv)
            kc = kcs.get(cid) or {}
            full = full or bool(kc.get("full_chain"))
            full_obs = full_obs or bool(kc.get("full_chain_observed"))
            full_inf = full_inf or bool(kc.get("full_chain_inferred"))
            if kc.get("confirmed_by"):
                # an attack of this address is corroborated by each of its campaigns that holds
                # that pattern and a post-exploitation backend episode joined at strong confidence
                for at in row["attacks"]:
                    if at["id"] in pats_of.get(cid, ()):
                        at["corroborated"] += 1
            stg.update(s for s in (kc.get("stages") or {}) if s in KILL_CHAIN)
            for m in kc.get("mitre") or ():
                tid, nm = mitre_split(m)
                if tid:
                    mit.add(tid)
                    names.setdefault(tid, set()).add(nm)
        row["stages"] = [s for s in KILL_CHAIN if s in stg]
        row["mitre"] = sorted(mit)
        row["devices"] = sorted(devs)
        row["campaigns"] = cids[:LIST_CAP]
        row["full_chain"] = full
        # an address with both kinds of campaign reports observed only
        row["full_chain_observed"] = full_obs
        row["full_chain_inferred"] = full_inf and not full_obs
        row["cisa"] = cisa.ip_row(ip_cisa(acc)) if ct is not None else None
        row["classify"] = rollup.address(ses_of.get(addr, []), cfg)
        # no window: no time lapse (ips.timeline.rows_with = 0)
        row["timeline"] = _row_timeline(acc, tl_of.get(addr, ()), u) if nb else None
        rows.append(row)
    rows.sort(key=lambda r: (-r["anomalies"], -r["requests"], r["ip"]))
    tl_block = _timeline_cap(rows)

    # -- totals, other, series, compare, histograms
    lm_none = None
    totals = {
        "ips": T["ips"], "thin_ips": T["thin_ips"], "thin_requests": T["thin_requests"],
        "sessions": T["sessions"], "requests": T["requests"], "bytes_in": T["bytes_in"],
        "bytes_out": T["bytes_out"], "anomalous": len(an),
        "likely_malicious": lm_none, "suspicious": lm_none, "benign_anomalous": lm_none,
        "verdicts_complete": cut_an == 0 and not report.get("anomalies_truncated"),
        "baseline": base if compared else None, "new_malicious": lm_none,
        "blocked_requests": T["blocked_requests"],
        "blocked_share": round(T["blocked_requests"] / T["requests"], 4) if T["requests"] else 0.0,
        "waf_detect": T["waf_detect"],
        "success_after_block": T["success_after_block"],
        "ips_success_after_block": T["ips_success_after_block"],
        "malicious_blocked": lm_none, "median_time_to_block_s": lm_none,
        "median_time_to_detect_s": lm_none,
        "aggressiveness": aggr,
        "attribution": {"direct": T["requests"] - T["forwarded"], "forwarded": T["forwarded"],
                        "spoofed_claims": T["spoofed"], "ips_forwarded": T["ips_forwarded"]},
        "direct_to_origin": T["direct_to_origin"],
        "signins": None,
        "resources": _resource_totals(res, res_sub, res_rg),
        "cisa": None,
    }
    if ct is not None:
        totals["cisa"] = ct.totals(cm, st)
        rc = report.get("cisa")
        if isinstance(rc, dict) and rc.get("hits") is not None:
            ct.fill_hits(rc, cm)
    if sig_on:
        totals["signins"] = {
            "failed": sum(c[0] for c in signins.values()),
            "ok": sum(c[1] for c in signins.values()), "ips": len(signins),
            "ips_without_web": None if targeted else len(signins) - sig_matched}
    other = {"ips": T["ips"] - len(rows),
             "sessions": T["sessions"] - sum(r["sessions"] for r in rows),
             "requests": T["requests"] - sum(r["requests"] for r in rows),
             "bytes_in": T["bytes_in"] - sum(r["bytes_in"] for r in rows),
             "bytes_out": T["bytes_out"] - sum(r["bytes_out"] for r in rows),
             "blocked_requests": T["blocked_requests"] - sum(r["waf"]["block"] for r in rows),
             "anomalous": cut_an,
             "cisa_ips": (ct.matching - sum(1 for r in rows if r["cisa"] is not None)
                          if ct is not None else 0)}
    compare = None
    if nb and sides:
        basis = "half" if _n_days(window) == 1 else "day"
        compare = {"basis": basis}
        for i, name in enumerate(("previous", "current")):
            lo, hi = sides[i]
            compare[name] = {"from": lo, "to": hi, "ips": side_ips[i], "new": sum(s_new[lo:hi]) if compared else None,
                             "requests": sum(s_req[lo:hi]), "malicious": None}
    mitre_names = {}
    for tid in sorted(names):
        cands = [n for n in names[tid] if n]
        mitre_names[tid] = min(cands, key=lambda n: (len(n), n)) if cands else ""
    out = {
        "version": IPS_VERSION, "unit": unit, "t0": t0, "buckets": nb,
        "data": {"waf": data_waf, "signin": sig_on, "defender": n_mde > 0, "cisa": data_cisa},
        "caps": {"anomalous": IPS_ANOMALOUS_MAX, "top": IPS_TOP, "cisa": IPS_CISA_MAX,
                 "timeline": {"buckets_per_row": TL_BUCKETS_MAX, "points": TL_POINTS_MAX}},
        "rows_total": T["rows_total"], "rows_kept": len(rows),
        "totals": totals,
        "series": {"ips": s_ips, "new": s_new if compared else None, "requests": s_req,
                   "malicious": None},
        "compare": compare,
        "hist": {"duration_edges_s": list(DUR_EDGES), "duration": hist_d,
                 "requests_edges": list(REQ_EDGES), "requests": hist_r},
        "other": other,
        "attack_types": None, "assets": None,
        "mitre": mitre_names,
        "timeline": tl_block,
        "rows": rows,
    }
    if geo_on:
        out["geo"] = {"asn": _geo_list(geo_asn), "country": _geo_list(geo_ctry)}
    report["assets"] = None
    if apop is not None:
        if prun is not None:
            merged = {cid: c.merged_into for cid, c in prun.ps.campaigns.items()
                      if c.merged_into}
        else:
            camps = {a: set(v) for a, v in (campaigns or {}).items() if a in kept}
            merged = dict(merged or {})
        report["assets"] = _assets.build(
            apop, kept=kept, an=an, rank=rank, camps=camps, merged=merged, defs=defs, unit=unit,
            t0=t0, nb=nb, data_waf=data_waf, data_cisa=data_cisa, targeted=targeted,
            rows_not_kept=cut_an, n_addresses=T["ips"], cisa_of=ip_cisa)
    return out


def _row_timeline(acc: IpAcc, lv: Sequence[tuple], u: int) -> dict:
    """rows[].timeline of a kept address: the sparse buckets of its sessions at the step of its
    own span (the step of acc.tlg), by the bucket each session started in; `active` counts the
    sessions running in a bucket; status and WAF from the IpAcc fold; the thin sessions as
    [start, unit, requests] triples (hours or days, never split by status)."""
    step, t0, nb = timeline_step(acc.first, acc.last)
    b0 = t0 // step
    hi = nb - 1
    started, anom, req, msev = [0] * nb, [0] * nb, [0] * nb, [0] * nb
    tier, exm, diff = [-1] * nb, [0] * nb, [0] * (nb + 1)
    for s, e, rq, ms, cls, flagged in lv:
        i = min(max(math.floor(s / step) - b0, 0), hi)
        ie = min(max(math.floor(e / step) - b0, 0), hi)
        started[i] += 1
        req[i] += rq
        if flagged:
            anom[i] += 1
        if ms > msev[i]:
            msev[i] = ms
        c = _classify.unpack(cls)
        tr = _classify._TIER[c["a"]]
        if tr > tier[i]:
            tier[i] = tr
        exm[i] |= 1 << MATRIX_COLS.index(c["p"])
        diff[i] += 1
        diff[ie + 1] -= 1
    keys, vals = acc._tl_pairs(step)
    tal: dict = {}
    missing = len(lv) != acc.ses
    for n, k in enumerate(keys):
        i = k - b0
        if not 0 <= i < nb:
            missing = True
            i = min(max(i, 0), hi)
        v = vals[n * _TL_N:(n + 1) * _TL_N]
        w = tal.get(i)
        tal[i] = list(v) if w is None else [x + y for x, y in zip(w, v)]
    out = []
    zero = (0,) * _TL_N
    act = 0
    for i in range(nb):
        act += diff[i]
        t = tal.get(i)
        if started[i] or act > 0 or req[i] or t is not None:
            t = t or zero
            out.append([i, started[i], act, anom[i], req[i], t[5], t[0], t[1], t[2], t[3], t[4],
                        t[6], t[7], t[8], t[9], msev[i], tier[i], exm[i]])
    return {"step": step, "t0": t0, "nb": nb, "rows": out, "thin": _row_thin(acc.thin, u),
            "tally_missing": 1 if missing else 0}


def _row_thin(th, u: int) -> list:
    """[start_s, unit_s, requests] of a thin tally in the window's unit (_thin_keys), the
    requests of keys past the cap on the last kept key (as _thin_requests)."""
    if not th:
        return []
    pairs, ku = _thin_keys(th, u)
    d: dict = {}
    rest = th[T_REQ]
    for k, n in pairs:
        if n:
            d[k] = d.get(k, 0) + n
            rest -= n
    if rest > 0:
        last = pairs[-1][0] if pairs else math.floor(th[T_FIRST] / ku)
        d[last] = d.get(last, 0) + rest
    return [[k * ku, ku, d[k]] for k in sorted(d)]


def _timeline_cap(rows: list) -> dict:
    """The points cap in build order (finish re-sorts later and never touches a timeline): a
    row whose points would pass TL_POINTS_MAX gets timeline None and timeline_omitted; a later,
    smaller row can still fit. The ips.timeline block."""
    pts = with_ = omitted = 0
    for r in rows:
        tl = r["timeline"]
        if tl is None:
            continue
        n = len(tl["rows"]) + len(tl["thin"])
        if pts + n > TL_POINTS_MAX:
            r["timeline"] = None
            r["timeline_omitted"] = True
            omitted += 1
        else:
            pts += n
            with_ += 1
    return {"version": 1, "basis": "session_start", "steps": list(TL_STEPS),
            "cols": list(TL_COLS), "exec_bits": list(MATRIX_COLS), "tiers": list(TL_TIERS),
            "tier_basis": "signals", "buckets_max": TL_BUCKETS_MAX, "points_max": TL_POINTS_MAX,
            "rows_with": with_, "rows_total": len(rows), "points": pts, "omitted_rows": omitted}


class _CisaTotals:
    """totals.cisa and report.cisa.hits from every address's CISA tally (11.5, 11.6)."""

    def __init__(self) -> None:
        self.matching = self.qualifying = self.thin = self.req = self.auth_ips = 0
        self.by_st = [0, 0, 0]          # addresses by merged strength
        self.roles = [0, 0, 0]          # addresses attributed / shared / claimed
        self.ses = [0, 0, 0]            # sessions by strength
        self.auth_ses = 0
        self.cat_ips: dict = {}
        self.cat_req: dict = {}
        self.cat_ses: dict = {}
        self.ids: dict = {}             # base id -> [sessions, ips, first, last]

    def add(self, addr: str, x: dict, reg: bool) -> None:
        s = x["sum"]
        if not s:
            return
        self.matching += 1
        if not reg:
            self.thin += 1
        if cisa.qualifies(s):
            self.qualifying += 1
        stg = cisa.summary_strength(s)
        if stg in cisa.STRENGTHS:
            self.by_st[cisa.STRENGTHS.index(stg)] += 1
        for i in range(3):
            if s["roles"][i]:
                self.roles[i] += 1
            self.ses[i] += x["ses"][i]
        if s["authorized"]:
            self.auth_ips += 1
        self.auth_ses += x["auth"]
        self.req += s["req"]
        for c, v in s["cats"].items():
            self.cat_ips[c] = self.cat_ips.get(c, 0) + 1
            self.cat_req[c] = self.cat_req.get(c, 0) + v[0] + v[1] + v[2]
        for c, n in x["cats"].items():
            self.cat_ses[c] = self.cat_ses.get(c, 0) + n
        for b, v in x["ids"].items():
            w = self.ids.get(b)
            if w is None:
                self.ids[b] = [v[0], 1, v[1], v[2]]
            else:
                w[0] += v[0]
                w[1] += 1
                w[2] = min(w[2], v[1])
                w[3] = max(w[3], v[2])

    def totals(self, m, status: str) -> dict:
        return {"tables": [m.tag], "status": status, "ips_matching": self.matching,
                "ips_qualifying": self.qualifying, "ips_strong": self.by_st[0],
                "ips_medium": self.by_st[1], "ips_weak": self.by_st[2],
                "ips_attributed": self.roles[0], "ips_shared_egress": self.roles[1],
                "ips_claimed": self.roles[2], "ips_authorized": self.auth_ips,
                "thin_ips": self.thin, "requests": self.req,
                "by_category": dict(sorted(self.cat_ips.items()))}

    def fill_hits(self, rc: dict, m) -> None:
        """report.cisa.hits (the session and address fields) and the indicators' sessions,
        ips, first and last (web ip: sessions; ids as kept by the session summaries)."""
        h = rc["hits"]
        h["requests"] = self.req
        h["by_category"] = {c: {"requests": self.cat_req[c], "sessions": self.cat_ses.get(c, 0),
                                "ips": self.cat_ips[c]} for c in sorted(self.cat_ips)}
        h["by_strength"] = {"strong": self.ses[0], "medium": self.ses[1], "weak": self.ses[2]}
        h["sessions"] = sum(self.ses)
        h["ips"] = self.matching
        h["ips_attributed"] = self.roles[0]
        h["ips_shared_egress"] = self.roles[1]
        h["ips_claimed"] = self.roles[2]
        h["weak_only_sessions"] = self.ses[2]
        h["authorized_sessions"] = self.auth_ses
        cisa.fill_indicators(rc, m, self.ids)


def _resource_totals(res: dict, res_sub: dict, res_rg: dict) -> dict:
    """totals.resources (DESIGN.md 25.5): every resource the addresses with a row reached, its
    requests, unique addresses and blocked requests (malicious_ips is filled by finish), and
    the subscription and resource-group rollups; each list capped, `total` counts them all."""
    ents = []
    sub_t: dict = {}
    rg_t: dict = {}
    for k, (rq, n, bk) in res.items():
        e = resource_entry(k)
        e.update(requests=rq, ips=n, malicious_ips=None, blocked=bk)
        ents.append(e)
        for key, tab in ((e["subscription"], sub_t), ((e["subscription"], e["resource_group"]),
                                                       rg_t)):
            t = tab.get(key)
            if t is None:
                t = tab[key] = [0, 0, 0]
            t[0] += rq
            t[1] += bk
            t[2] += 1
    ents.sort(key=_res_sort)
    subs = [{"subscription": k, "requests": t[0], "ips": res_sub.get(k, 0),
             "malicious_ips": None, "blocked": t[1], "resources": t[2]}
            for k, t in sub_t.items()]
    subs.sort(key=lambda d: (-d["requests"], d["subscription"] or ""))
    rgs = [{"subscription": k[0], "resource_group": k[1], "requests": t[0],
            "ips": res_rg.get(k, 0), "malicious_ips": None, "blocked": t[1], "resources": t[2]}
           for k, t in rg_t.items()]
    rgs.sort(key=lambda d: (-d["requests"], d["subscription"] or "", d["resource_group"] or ""))
    return {"total": len(ents), "rows": ents[:RES_TOTAL_CAP],
            "subscriptions": subs[:RES_SUB_CAP], "resource_groups": rgs[:RES_RG_CAP]}


def _row_resources(acc: IpAcc) -> tuple[list, int]:
    ents = []
    for k, (rq, bk) in acc.rids.items():
        e = resource_entry(k)
        e.update(requests=rq, blocked=bk)
        ents.append(e)
    ents.sort(key=_res_sort)
    return ents[:RES_ROW_CAP], max(0, len(ents) - RES_ROW_CAP)


def _geo_list(cnt: dict) -> list:
    top = sorted(cnt.items(), key=lambda kv: (-kv[1], kv[0]))[:GEO_TOP]
    return [[k, n, None] for k, n in top]


def _bk(t: float, u: int, b0: int, nb: int) -> int:
    return min(max(math.floor(t / u) - b0, 0), nb - 1)


def _thin_keys(th: list, u: int) -> tuple[list, int]:
    """The thin tally's [key, requests] pairs in the window's unit (hours for an hourly
    window, UTC days for a daily one) and the key's length in seconds."""
    return (th[T_HOURS], 3600) if u == 3600 else (th[T_DAYS], 86400)


def _thin_requests(th: list, u: int, b0: int, nb: int) -> list[tuple[int, int]]:
    """(bucket, requests) of a thin tally: each thin session's requests in the bucket it
    started in; the requests of keys past the cap (none in an hourly window) in the last kept
    key's bucket, so the series always sums to the tally's requests."""
    pairs, ku = _thin_keys(th, u)
    out = []
    rest = th[T_REQ]
    for k, n in pairs:
        if n:
            out.append((_bk(k * ku, u, b0, nb), n))
            rest -= n
    if rest > 0:
        last = pairs[-1][0] if pairs else math.floor(th[T_FIRST] / ku)
        out.append((_bk(last * ku, u, b0, nb), rest))
    return out


def _buckets_of(acc: IpAcc, u: int, b0: int, nb: int) -> set:
    th = acc.thin
    if not th or not nb:
        return acc.bks
    s = set(acc.bks)
    pairs, ku = _thin_keys(th, u)
    for k, _n in pairs:
        s.add(_bk(k * ku, u, b0, nb))
    return s


def _span(acc: IpAcc) -> tuple[float, float, float]:
    """(first, last, active seconds unrounded) over the sessions and the thin tally."""
    th = acc.thin
    if acc.ses:
        first, last, act = acc.first, acc.last, acc.act
        if th:
            first, last, act = min(first, th[T_FIRST]), max(last, th[T_LAST]), act + th[T_ACT]
    else:
        first, last, act = th[T_FIRST], th[T_LAST], th[T_ACT]
    return first, last, act


def _baseline(acc: IpAcc, addr: str, nets: frozenset, v4: int, v6: int) -> str:
    if acc.known:
        return "returning"
    return "new_in_known_net" if subnet_of(addr, v4, v6) in nets else "new"


def _aggr(acc: IpAcc, act: float) -> tuple[int, float, str]:
    """(paths, paths per minute rounded, "spray" | "focused")."""
    ppm = round(acc.paths / max(act / 60, 1), 2)
    spray = (acc.paths >= SPRAY_MIN_PATHS
             and (ppm >= SPRAY_MIN_PPM or len(acc.nh) >= SPRAY_MIN_HOSTS))
    return acc.paths, ppm, ("spray" if spray else "focused")


def _n_days(window) -> int:
    return math.floor(window[1] / 86400) - math.floor(window[0] / 86400) + 1 if window else 0


def _compare_sides(window, unit: str, nb: int) -> list[tuple[int, int]]:
    """[previous, current] half-open bucket ranges (splunk/DESIGN.md 23.5); [] when none. A
    window inside one UTC day compares its own first and second half (h = buckets // 2 hours
    each; the middle hour of an odd count is in neither), so both sides always hold data; a
    single-hour window has no compare."""
    if not nb:
        return []
    nd = _n_days(window)
    if nd == 1:
        h = nb // 2
        if not h:
            return []
        return [(0, h), (nb - h, nb)]
    if nd == 2:
        off = math.floor(window[0] / 3600) % 24
        mid = min(24 - off, nb)
        return [(0, mid), (mid, nb)]
    return [(nb - 2, nb - 1), (nb - 1, nb)]


def _row(addr: str, acc: IpAcc, info, cfg, nets, v4, v6, u, b0, nb, sig_on: bool,
         signins: dict, geo_on: bool, defs: dict, names: dict) -> dict:
    th = acc.thin
    first, last, act = _span(acc)
    req = acc.req + (th[T_REQ] if th else 0)
    blocked = acc.waf[0] + (th[T_BLK] if th else 0)
    fwd = acc.fwd + (th[T_FWD] if th else 0)
    days = set(acc.days)
    if th:
        days.update(d for d, _n in th[T_DAYS])
    paths, ppm, aggr = _aggr(acc, act)
    n_an = info[0] if info else 0
    tset = info[1] if info else ()
    # first malicious request, time to detect and to block (splunk/DESIGN.md 23.4)
    fm = ttd = ttb = None
    if n_an:
        cands = [t for t in (acc.mot, acc.fbs if acc.fbs > 0 else None) if t is not None]
        fm = min(cands) if cands else info[2]
        ttd = round(fm - first, 3)
        if acc.fbs > 0:
            ttb = round(max(0.0, acc.fbs - fm), 3)
    attacks = []
    mit: set = set()
    flagged_att = info[3] if info else ()
    for aid, c in acc.att.items():
        if aid not in flagged_att:
            continue
        d = defs.get(aid)
        ids = set()
        for m in (d.mitre if d is not None else ()):
            tid, nm = mitre_split(m)
            if tid:
                ids.add(tid)
                names.setdefault(tid, set()).add(nm)
        mit |= ids
        attacks.append({"id": aid, "sessions": c[0], "requests": c[1], "blocked": c[2],
                        "failed": max(0, c[1] - c[2] - c[3]), "succeeded": c[3],
                        "succeeded_basis": "status_2xx", "corroborated": 0,
                        "mitre": sorted(ids)})
    attacks.sort(key=lambda a: (-a["requests"], a["id"]))
    sg = None
    if sig_on:
        c = signins.get(addr)
        sg = {"failed": c[0] if c else 0, "ok": c[1] if c else 0}
    st, w = acc.st, acc.waf
    row = {
        "ip": addr, "net": subnet_of(addr, v4, v6),
        "first_seen": first, "last_seen": last,
        "duration_s": round(last - first, 3), "active_s": round(act, 3),
        "days_seen": len(days), "buckets": sorted(_buckets_of(acc, u, b0, nb)),
        "baseline": _baseline(acc, addr, nets, v4, v6),
        "requests": req, "sessions": acc.ses + (th[T_SES] if th else 0),
        "bytes_in": acc.bin + (th[T_BIN] if th else 0),
        "bytes_out": acc.bout + (th[T_BOUT] if th else 0),
        "status": {"2xx": st[0], "3xx": st[1], "4xx": st[2], "5xx": st[3], "none": st[4]},
        "waf": {"block": blocked, "detect": w[1], "challenge": w[2], "log": w[3], "allow": w[4]},
        "success_after_block": acc.sab,
        "signins": sg,
        "anomalies": n_an, "types": [t for t in TYPES if t in tset],
        "max_severity": acc.maxsev,
        "verdict": None, "max_risk": None,
        "attacks": attacks, "stages": [], "mitre": sorted(mit),
        "assets": {"hosts": sorted(acc.hosts), "n_hosts": len(acc.nh), "afd": sorted(acc.afd),
                   "apim_apis": sorted(acc.apis), "app_sites": sorted(acc.apps),
                   "origins": sorted(acc.origins)},
        "direct_to_origin": acc.direct,
        "devices": [], "campaigns": [], "full_chain": False,
        "full_chain_observed": False, "full_chain_inferred": False,
        "paths": paths, "paths_per_min": ppm, "aggressiveness": aggr,
        "first_malicious": fm, "time_to_detect_s": ttd, "time_to_block_s": ttb,
        "attribution": {"direct": req - fwd, "forwarded": fwd, "spoofed_claims": acc.spoof,
                        "direct_share": round((req - fwd) / req, 4) if req else 0.0},
    }
    row["resources"], row["resources_more"] = _row_resources(acc)
    if geo_on:
        row["asn"] = _top_key(acc.asns)
        row["country"] = _top_key(acc.ctry)
    return row


# ------------------------------------------------------------------------------ finish

def finish(report: dict) -> None:
    """End of analyse_all: each row's verdict and max_risk from the report's ip: anomalies,
    the verdict totals, series.malicious, compare.*.malicious, attack_types, assets,
    geo likely_malicious and the final row order. Idempotent."""
    ips = report.get("ips")
    if not isinstance(ips, dict) or not isinstance(ips.get("rows"), list):
        return
    best: dict[str, list] = {}
    for a in report.get("anomalies") or ():
        if a.get("kind") != "ip":
            continue
        an = a.get("analysis") or {}
        v, r = an.get("verdict"), an.get("risk_score")
        addr = address_of(a.get("entity", ""))
        b = best.get(addr)
        if b is None:
            b = best[addr] = [None, None]
        if v is not None and (b[0] is None or VERDICT_RANK.get(v, -1) > VERDICT_RANK.get(b[0], -1)):
            b[0] = v
        if r is not None and (b[1] is None or r > b[1]):
            b[1] = r
    rows = ips["rows"]
    for row in rows:
        b = best.get(row["ip"])
        row["verdict"], row["max_risk"] = (b[0], b[1]) if b else (None, None)
    # the IP allow-list (DESIGN.md 29): suppressed rows (marked, with anomalies, no conflict)
    # keep their verdict and risk but leave the totals and rankings and sort last. Without
    # report.allowlist the set is empty and everything below is exactly as before.
    allow = "allowlist" in report
    sup = ({r["ip"] for r in rows if isinstance(r.get("allowlist"), dict)
            and not r["allowlist"].get("conflict") and r["anomalies"] > 0} if allow else set())
    rows.sort(key=lambda r: (r["ip"] in sup, -(r["max_risk"] if r["max_risk"] is not None else -1),
                             -r["anomalies"], -r["requests"], r["ip"]))
    kept = [r for r in rows if r["ip"] not in sup] if sup else rows
    lm = [r for r in kept if r["verdict"] == "likely_malicious"]
    t = ips["totals"]
    t["likely_malicious"] = len(lm)
    t["suspicious"] = sum(1 for r in kept if r["verdict"] == "suspicious")
    t["benign_anomalous"] = sum(1 for r in kept if r["verdict"] == "benign")
    if allow:
        t["allowlisted"] = len(sup)
    # None when seen-before was not compared (a targeted run without a baseline)
    t["new_malicious"] = (None if t.get("baseline") is None
                          else sum(1 for r in lm if r["baseline"] == "new"))
    ttb = [r["time_to_block_s"] for r in lm if r["time_to_block_s"] is not None]
    t["malicious_blocked"] = len(ttb)
    t["median_time_to_block_s"] = median(ttb)
    t["median_time_to_detect_s"] = median([r["time_to_detect_s"] for r in lm
                                           if r["time_to_detect_s"] is not None])
    nb = ips.get("buckets", 0)
    mal = [0] * nb
    for r in lm:
        for b in r["buckets"]:
            if 0 <= b < nb:
                mal[b] += 1
    ips["series"]["malicious"] = mal
    cmp_ = ips.get("compare")
    if cmp_:
        for side in ("previous", "current"):
            s = cmp_[side]
            s["malicious"] = sum(1 for r in lm
                                 if any(s["from"] <= b < s["to"] for b in r["buckets"]))
    # attack types
    at: dict[str, dict] = {}
    for r in kept:
        mal_r = r["verdict"] == "likely_malicious"
        for a in r["attacks"]:
            d = at.get(a["id"])
            if d is None:
                d = at[a["id"]] = {"id": a["id"], "ips": 0, "likely_malicious": 0, "sessions": 0,
                                   "requests": 0, "blocked": 0, "failed": 0, "succeeded": 0,
                                   "succeeded_basis": "status_2xx", "corroborated": 0,
                                   "mitre": set()}
            d["ips"] += 1
            d["likely_malicious"] += mal_r
            for k in ("sessions", "requests", "blocked", "failed", "succeeded"):
                d[k] += a[k]
            d["corroborated"] += a.get("corroborated", 0)
            d["mitre"].update(a["mitre"])
    ats = sorted(at.values(), key=lambda d: (-d["ips"], -d["requests"], d["id"]))
    for d in ats:
        d["mitre"] = sorted(d["mitre"])
    ips["attack_types"] = ats
    # targeted assets, over anomalous rows
    assets: dict[tuple, list] = {}
    for r in kept:
        if not r["anomalies"]:
            continue
        mal_r = r["verdict"] == "likely_malicious"
        A = r["assets"]
        seen = set()
        for kind, vals in (("host", A["hosts"]), ("api", A["apim_apis"]), ("app", A["app_sites"]),
                           ("origin", A["origins"]), ("device", r["devices"])):
            for v in vals:
                k = (kind, v)
                if k in seen:
                    continue
                seen.add(k)
                c = assets.setdefault(k, [0, 0])
                c[0] += 1
                c[1] += mal_r
    top = sorted(assets.items(), key=lambda kv: (-kv[1][1], -kv[1][0], kv[0][0], kv[0][1]))
    ips["assets"] = [{"kind": k[0], "name": k[1], "ips": c[0], "likely_malicious": c[1]}
                     for k, c in top[:ASSETS_MAX]]
    rt = t.get("resources")
    if isinstance(rt, dict):
        m_res: dict = {}
        m_sub: dict = {}
        m_rg: dict = {}
        for r in lm:
            subs, rgs = set(), set()
            for e in r.get("resources") or ():
                k = (e["id"], e["type"])
                m_res[k] = m_res.get(k, 0) + 1
                subs.add(e["subscription"])
                rgs.add((e["subscription"], e["resource_group"]))
            for x in subs:
                m_sub[x] = m_sub.get(x, 0) + 1
            for x in rgs:
                m_rg[x] = m_rg.get(x, 0) + 1
        for e in rt.get("rows") or ():
            e["malicious_ips"] = m_res.get((e["id"], e["type"]), 0)
        for e in rt.get("subscriptions") or ():
            e["malicious_ips"] = m_sub.get(e["subscription"], 0)
        for e in rt.get("resource_groups") or ():
            e["malicious_ips"] = m_rg.get((e["subscription"], e["resource_group"]), 0)
    geo = ips.get("geo")
    if isinstance(geo, dict):
        for field, rk in (("asn", "asn"), ("country", "country")):
            for e in geo.get(field) or ():
                e[2] = sum(1 for r in lm if r.get(rk) == e[0])


__all__ = ["IPS_VERSION", "IPS_TOP", "IPS_ANOMALOUS_MAX", "LIST_CAP", "HOSTS_COUNT_CAP",
           "THIN_HOURS_CAP", "THIN_DAYS_CAP", "SIGNIN_IPS_MAX", "site_name", "DUR_EDGES", "REQ_EDGES", "address_of",
           "window_unit", "known_nets", "thin_add", "thin_records", "IpAcc", "IpPart", "build",
           "finish", "median", "signins_from_episodes", "resource_entry", "RES_ROW_CAP",
           "TL_STEPS", "TL_BUCKETS_MAX", "TL_POINTS_MAX", "TL_COLS", "timeline_step",
           "session_tally"]


# ------------------------------------------------------------------------------ test vectors

def run_case(inp: dict) -> dict:
    """report.ips of a hand-built input, without the engine (tests and the `ipstats` vectors
    of tests/fixtures/ir/vectors.json, splunk/DESIGN.md 23.12). `inp`:

    * aggs: SessionAgg.to_dict() in (start, entity) order; pats: the first attack/abuse match
      id (or None) per agg; maxsev: per agg; types: the anomaly types per agg ([] = none);
    * profiles: baseline entities (known, and known_nets from their ip: addresses);
    * thin: {address: thin tally}; signins: {ip: [fail, ok]}; window: [first, last] | None;
    * report: the report fields build/finish read (sources, enrichment, anomalies with
      kind/entity/stages/analysis, anomalies_truncated); stats; targeted; cfg (Config
      overrides); caps: [IPS_ANOMALOUS_MAX, IPS_TOP(, IPS_CISA_MAX)] overrides;
    * campaigns: {address: [campaign ids]}, merged: {campaign id: merged_into}, assets_caps:
      {"ASSETS_<CAP>": value} overrides (report.assets, DESIGN.md 27.11); compared: False for
      a targeted run without a baseline (default True); tl_points: a TL_POINTS_MAX override.

    Returns {"partials": {address: IpAcc.to_json()}, "ips": the detect block, "assets":
    report.assets, "finished": the block after finish}."""
    import copy
    import json
    import tempfile
    from types import SimpleNamespace as NS

    from .aggregate import SessionAgg
    from .config import Config

    g = globals()
    acaps = inp.get("assets_caps") or {}
    for k in acaps:
        if not k.startswith("ASSETS_") or not hasattr(_assets, k):
            raise ValueError(f"assets_caps: unknown cap {k!r}")
    asaved = {k: getattr(_assets, k) for k in acaps}
    for k, v in acaps.items():
        setattr(_assets, k, int(v))
    saved = (g["IPS_ANOMALOUS_MAX"], g["IPS_TOP"], g["IPS_CISA_MAX"])
    tl_saved = g["TL_POINTS_MAX"]
    if inp.get("tl_points") is not None:
        g["TL_POINTS_MAX"] = int(inp["tl_points"])
    if inp.get("caps"):
        c = list(inp["caps"]) + list(saved[len(inp["caps"]):])
        g["IPS_ANOMALOUS_MAX"], g["IPS_TOP"], g["IPS_CISA_MAX"] = c[:3]
    try:
        cfg = Config(**(inp.get("cfg") or {}))
        aggs = [SessionAgg.from_dict(d) for d in inp.get("aggs", ())]
        n = len(aggs)
        pats = inp.get("pats") or [None] * n
        sevs = inp.get("maxsev") or [0] * n
        types = [list(t) for t in (inp.get("types") or [[] for _ in range(n)])]
        profiles = NS(profiles={e: True for e in inp.get("profiles", ())})
        state = NS(cfg=cfg, profiles=profiles)
        window = tuple(inp["window"]) if inp.get("window") else None
        report = copy.deepcopy(inp.get("report") or {})
        report.setdefault("sources", {})
        report.setdefault("anomalies", [])
        report.setdefault("enrichment", "off")
        with tempfile.TemporaryDirectory(prefix="wp-ips-") as td:
            part = IpPart(window, report["enrichment"] in _GEO_STATUS)
            for a, att, ms in zip(aggs, pats, sevs):
                if a.kind == "ip":
                    part.add(a, att, a.entity in profiles.profiles, ms)
            partials = {k: part.accs[k].to_json() for k in sorted(part.accs)}
            spill = Path(td) / "ips00000.run"
            part.close(spill)
            thin = Path(td) / "t00000.run"
            write_run(thin, [(k, list(v)) for k, v in sorted((inp.get("thin") or {}).items())])
            lives = [NS(kind=a.kind, entity=a.entity, start=a.start, end=a.end, cls=0,
                        requests=a.requests, maxsev=ms,
                        pat=(None, (att, 0.0, "high") if att else None))
                     for a, att, ms in zip(aggs, pats, sevs)]
            from .patterns import load_library
            ips = build(lives=lives, types=types, prun=None, spills=[spill], thins=[thin],
                        defs=load_library(cfg),
                        signins={k: list(v) for k, v in (inp.get("signins") or {}).items()},
                        window=window, state=state, report=report,
                        stats=inp.get("stats") or {}, targeted=bool(inp.get("targeted")),
                        campaigns=inp.get("campaigns"), merged=inp.get("merged"),
                        compared=bool(inp.get("compared", True)))
        built = json.loads(json.dumps(ips))
        report["ips"] = ips
        finish(report)
        return {"partials": partials, "ips": built,
                "assets": json.loads(json.dumps(report["assets"])),
                "finished": json.loads(json.dumps(report["ips"]))}
    finally:
        g["IPS_ANOMALOUS_MAX"], g["IPS_TOP"], g["IPS_CISA_MAX"] = saved
        g["TL_POINTS_MAX"] = tl_saved
        for k, v in asaved.items():
            setattr(_assets, k, v)
