"""Joins between the four web categories (DESIGN.md section 6.1).

One client request leaves up to four traces: the Front Door access row, any number of Front Door
WAF rows (one per matched rule), an API Management gateway row, and the App Service row at the
origin. Joined, they say what the WAF thought of a request *and* what the origin answered;
apart, a blocked request looks like a 403 with no reason, and an App Service 500 behind Front
Door has no client.

| # | Join | How |
|---|------|-----|
| 1 | AFD access <-> WAF | exact, ``trackingReference``, 1:N, within ``join_ttl``; WAF rows with no access row become one synthetic ``waf_only`` request |
| 2 | AFD <-> APIM | exact, APIM's logged ``X-Azure-Ref`` header is the AFD ``trackingReference`` |
| 3 | AFD <-> App Service | heuristic: origin host + path, a time window, the AFD backend range; nearest in time wins |
| 4 | origin-direct | negative: who reached App Service (or APIM) without the front tier |
| 5 | APIM -> App Service | heuristic, as 3, from the gateway VIPs |
| 1x | Application Gateway access <-> firewall | exact, ``transactionId`` ("x:" keys, never meeting a Front Door "t:" key), 1:N, within ``join_ttl``; firewall rows with no access row become one ``waf_only`` request of category ``agwf``; an explicit Blocked / Detected action sets the mode, the access row's WAFMode fills the rest (design 0.1.7 R32) |

The joins are written once, as functions over one **join group** (every item sharing a join key,
in ``(ts, id)`` order), and driven three ways: by the JOIN stage of the parallel plan, by the
small-input reference ``correlate()``, and by the streaming ``Correlator``. Memory is one group
(exact joins) or one route's requests inside the heuristic time window (joins 3 and 5).

Map-time work (``premark``) needs no partner: the origin-direct flags of join 4, ``xff_spoof``,
``known_scanner``, and the ``hostile`` bit of a request that needs no join. ``finalize`` sets
``hostile`` once a request's WAF verdict is known (section 7.3).
"""
from __future__ import annotations

import heapq
from bisect import bisect_left, insort
from collections import Counter, defaultdict, deque
from collections.abc import Iterable, Iterator, Sequence
from functools import lru_cache
from typing import TYPE_CHECKING, NamedTuple, Union

from .config import (
    AFD_ONLY_CATS,
    AGW_CATS,
    HOSTILE_AFD_ERRORS,
    HOSTILE_AGW_ERRORS,
    HOSTILE_APIM_ERRORS,
    VIEWSTATE_KEYS,
    NetClassifier,
    strip_ip_port,
)
from .parser import WebRequest, unwire, wire
from .route import FLAG_BIT, PAYLOAD_MASK, classify, template
from .waf import WafHit, verdict
from . import cisa

if TYPE_CHECKING:  # pragma: no cover
    from .config import Config

B_STATIC = FLAG_BIT["static"]
B_HOSTILE = FLAG_BIT["hostile"]
B_WAF_ONLY = FLAG_BIT["waf_only"]
B_VIA_AFD = FLAG_BIT["via_afd"]
B_VIA_APIM = FLAG_BIT["via_apim"]
B_DIRECT = FLAG_BIT["direct"]
B_XFF = FLAG_BIT["xff_spoof"]
B_ALLOW = FLAG_BIT["allow"]
B_SCANNER = FLAG_BIT["known_scanner"]
B_VIEWSTATE = FLAG_BIT["aspnet:viewstate"]
B_VIA_PROXY = FLAG_BIT["via_proxy"]
B_VIA_AGW = FLAG_BIT["via_agw"]
# aspnet indicators that are probing when they do not get a 2xx (section 7.3)
B_ASPNET_PROBE = FLAG_BIT["aspnet:tilde"] | FLAG_BIT["aspnet:diag"] | FLAG_BIT["aspnet:bin"]
_HOSTILE_STATUS = frozenset({401, 403, 405, 429})
_HOSTILE_ERRORS = HOSTILE_APIM_ERRORS | HOSTILE_AFD_ERRORS | HOSTILE_AGW_ERRORS

# Heuristic joins: the origin request lies in [front.ts - latency - 5 s, front.ts + 2 s]; the
# latency term is capped at LATENCY_CAP so the window (and the sweep's memory) is bounded.
LATENCY_CAP = 240.0
WINDOW_BEFORE = 5.0
WINDOW_AFTER = 2.0
B_HORIZON = LATENCY_CAP + WINDOW_BEFORE + WINDOW_AFTER   # facts this far after an app row may match



class BFact(NamedTuple):
    """What the heuristic join needs from a forwarded front-tier request (section 2.3.2): the
    full request travels once, through its own shard; only this goes to the b: shard."""
    key: str             # "b:<origin host>|<origin path>"
    ts: float
    id: str              # the front request's id
    latency_ms: float
    ua_family: str
    side: str            # "afd" | "apim"
    group: str = ""      # partition group of the front request's primary view
    entity: str = ""     # its primary view entity (the patch target)
    # an exactly joined APIM request (parallel plan only, DESIGN.md 27.3): (group, entity, ts,
    # id) of its Front Door row's primary view, the target of the origin_rid2 patch
    front: tuple = ()

    @property
    def ref(self) -> str:
        """The value an App Service row records in `ref`: the AFD trackingReference (the AFD id
        without its "afd|" prefix), or the APIM request id."""
        return self.id[4:] if self.side == "afd" and self.id.startswith("afd|") else self.id


class Patch(NamedTuple):
    """A heuristic-join result for a front request that lives elsewhere (another shard)."""
    group: str
    entity: str
    ts: float
    id: str
    origin_status: int
    sub_status: str
    origin_rid: str = ""     # "app|<resourceId>" of the joined App Service row (DESIGN.md 25.5)
    # DESIGN.md 27.3: a patch for the Front Door row of an exactly joined APIM request, which
    # sets only its origin_rid2 (to origin_rid); `front` is BFact.front of the APIM request
    rid2_only: bool = False
    front: tuple = ()


Item = Union[WebRequest, WafHit]


# --------------------------------------------------------------------------- config context

@lru_cache(maxsize=32)
def classifier(cidrs: tuple[str, ...]) -> NetClassifier | None:
    """One NetClassifier per CIDR list (None for an empty list), shared so its per-IP cache
    survives across calls and configs."""
    return NetClassifier(cidrs) if cidrs else None


class _Ctx:
    """What the joins need from a Config, resolved once per config (classifiers, sets)."""
    __slots__ = ("cfg", "key", "afd", "vips", "trusted", "allow", "scanners", "behind", "ttl",
                 "cisa", "sup", "agw")

    def __init__(self, cfg: "Config", key: tuple) -> None:
        self.cfg = cfg
        self.key = key
        self.afd = classifier(tuple(cfg.afd_backend))
        self.vips = classifier(tuple(cfg.apim_vips))
        self.trusted = classifier(tuple(cfg.trusted_proxies))
        self.allow = classifier(tuple(cfg.allow_cidrs))
        self.scanners = classifier(tuple(cfg.known_scanners))
        self.behind = bool(cfg.apim_behind_afd)
        self.ttl = float(cfg.join_ttl)
        self.cisa = cisa.for_cfg(cfg)
        self.sup = cisa.suppress_map(cfg.cisa_suppress) if cfg.cisa_suppress else None
        self.agw = classifier(tuple(cfg.agw_subnets or ()))


_CTX: dict[int, _Ctx] = {}
_CTX_FIELDS = ("afd_backend", "apim_vips", "trusted_proxies", "allow_cidrs", "known_scanners")


def _snapshot(cfg: "Config") -> tuple:
    # identity and length of each list of _CTX_FIELDS plus the two scalars: a few operations
    # per call (written out: this runs once per request), and a list replaced or appended to
    # is noticed
    a, v, t, al, k = (cfg.afd_backend, cfg.apim_vips, cfg.trusted_proxies, cfg.allow_cidrs,
                      cfg.known_scanners)
    cr, cs, ag = cfg.cisa_rules, cfg.cisa_suppress, cfg.agw_subnets
    return (id(a), len(a), id(v), len(v), id(t), len(t), id(al), len(al), id(k), len(k),
            cfg.apim_behind_afd, cfg.join_ttl, id(cr), len(cr), id(cs), len(cs), id(ag),
            len(ag or ()))


def ctx(cfg: "Config") -> _Ctx:
    c = _CTX.get(id(cfg))
    snap = _snapshot(cfg)
    if c is not None and c.cfg is cfg and c.key == snap:
        return c
    if len(_CTX) > 64:
        _CTX.clear()
    c = _CTX[id(cfg)] = _Ctx(cfg, snap)
    return c


def _in(nc: NetClassifier | None, ip: str) -> bool:
    return nc is not None and bool(ip) and nc.contains(ip)


# -------------------------------------------------------------------------- per-request work

def is_hostile(r: WebRequest) -> bool:
    """Section 7.3: WAF match, a refusing status, a hostile error, a payload marker, or an
    ASP.NET probing indicator that was not answered 2xx."""
    w = r.waf
    if w is not None and w.matched:
        return True
    s = r.status
    if s in _HOSTILE_STATUS or (s == 404 and not r.flags & B_STATIC):
        return True
    if r.error and r.error in _HOSTILE_ERRORS:
        return True
    f = r.flags
    if f & PAYLOAD_MASK:
        return True
    return bool(f & B_ASPNET_PROBE) and not 200 <= s < 300


@lru_cache(maxsize=4096)
def _names_viewstate(match_vars: tuple[str, ...]) -> bool:
    for v in match_vars:
        low = v.lower()
        for k in VIEWSTATE_KEYS:
            if k in low:
                return True
    return False


def finalize(r: WebRequest) -> WebRequest:
    """Set the bits that need the WAF verdict: aspnet:viewstate from a WAF match variable
    naming a ViewState field, then hostile. Returns r itself when nothing changes."""
    f = r.flags
    w = r.waf
    if w is not None and w.match_vars and _names_viewstate(w.match_vars):
        f |= B_VIEWSTATE
    r2 = r._replace(flags=f) if f != r.flags else r
    h = is_hostile(r2)
    f2 = (f | B_HOSTILE) if h else (f & ~B_HOSTILE)
    return r2._replace(flags=f2) if f2 != f else r2


def join_key(r: Item) -> str:
    """The join key of an item after premark: "t:<trackingReference>" for AFD access rows, WAF
    rows and APIM rows that logged X-Azure-Ref; "w:<id>" for a WAF row without a
    trackingReference (it can only become a WAF-only request); "b:<host>|<path>" for App
    Service rows forwarded by the front tier; "" when the request needs no join."""
    if type(r) is WafHit:
        if r.src == "agwf":
            return "x:" + r.tracking_ref if r.tracking_ref else "w:" + r.id
        return "t:" + r.tracking_ref if r.tracking_ref else "w:" + r.id
    cat = r.category
    if cat == "afd" or cat == "apim":
        return "t:" + r.tracking_ref if r.tracking_ref else ""
    if cat == "agw":       # Application Gateway transactionId ("x:": never meets a "t:" key)
        return "x:" + r.tracking_ref if r.tracking_ref else ""
    if cat == "app" and r.flags & (B_VIA_AFD | B_VIA_APIM):
        return b_key(r.host, r.path)
    return ""


@lru_cache(maxsize=131_072)
def b_key(host: str, path: str) -> str:
    return f"b:{host.lower()}|{path.lower()}"


def _apim_client(c: _Ctx, caller: str, chain: str) -> tuple[str, bool]:
    """(the client address an APIM request's X-Forwarded-For can be trusted for, spoofed).

    The header is the client's to write: only a hop appended by a trusted proxy means anything.
    When the caller (CallerIpAddress) is Front Door's backend or a trusted proxy (or unknown),
    the client is the right-most hop that is not itself a trusted proxy. When the caller is
    anyone else, the header is a claim the caller made about itself: the caller is the client,
    and the claimed first hop is kept only for the xff_spoof evidence (spoofed=True)."""
    hops = [h for h in (strip_ip_port(x) for x in chain.split(",")) if h]
    if not hops:
        return "", False
    if caller and not (_in(c.afd, caller) or _in(c.trusted, caller)):
        return (hops[0], True) if hops[0] != caller else ("", False)
    for h in reversed(hops):
        if not (_in(c.afd, h) or _in(c.trusted, h)):
            return h, False
    return "", False


def premark(r: WebRequest, cfg: "Config") -> WebRequest:
    """Map-time flags (join 4, xff_spoof, known_scanner) and, for a request that needs no join,
    the hostile bit. Pure; returns r itself when nothing changes."""
    c = ctx(cfg)
    f = r.flags
    cat = r.category
    cip = r.client_ip
    if cat in AFD_ONLY_CATS:
        sip = r.socket_ip
        if cip and sip and cip != sip and not _in(c.trusted, sip):
            f |= B_XFF
    elif cat in AGW_CATS:
        # clientIP is the TCP peer: behind Front Door or another proxy it is that proxy, and
        # the access log has no X-Forwarded-For (design 0.1.7 section 3.5)
        if cip:
            if _in(c.afd, cip):
                f |= B_VIA_AFD
            elif _in(c.trusted, cip):
                f |= B_VIA_PROXY
    elif cat == "app":
        if cip:
            if _in(c.afd, cip):
                f |= B_VIA_AFD
            elif _in(c.vips, cip):
                f |= B_VIA_APIM
            elif _in(c.agw, cip):
                f |= B_VIA_AGW
            elif not (f & B_ALLOW or _in(c.trusted, cip) or _in(c.allow, cip)):
                f |= B_DIRECT
    xff = r.xff
    if cat == "apim":
        if cip and _in(c.afd, cip):
            f |= B_VIA_AFD
        elif (c.behind and cip and not r.tracking_ref and not f & B_ALLOW
              and not _in(c.trusted, cip)):
            f |= B_DIRECT      # with an X-Azure-Ref the decision waits for join 2
        if xff:
            xff, spoof = _apim_client(c, cip, xff)
            if spoof:
                f |= B_XFF
    if c.scanners is not None:
        ip = r.socket_ip or (xff if not f & B_XFF else "") or cip
        if ip and c.scanners.contains(ip):
            f |= B_SCANNER
    if c.cisa is not None:
        ioc = _ioc_roles(c, r, r.socket_ip or (xff if not f & B_XFF else "") or cip)
        if ioc != r.ioc:
            r = r._replace(ioc=ioc)
    if xff != r.xff:
        r = r._replace(flags=f, xff=xff)
    elif f != r.flags:
        r = r._replace(flags=f)
    if not join_key(r):
        r = finalize(r)
    return r


def _ioc_roles(c: _Ctx, r: WebRequest, best: str) -> str:
    """The request's item field `ioc` with the engine's IP roles (DESIGN.md 26.3): a listed
    best address (after premark: Front Door socket IP, else a trusted forwarded hop, else the
    logged client IP) is attributed (@a); the other listed IP fields of the request (client
    IP, socket IP, every X-Forwarded-For hop as logged) are claimed (@c). Ids cisa_suppress
    silences for the request's category are left out (not counted: the parser counts the
    record's text ids)."""
    m = c.cisa
    ips = [r.socket_ip, r.client_ip]
    if r.xff:
        ips.extend(strip_ip_port(x) for x in r.xff.split(","))
    bid = m.ip_id(best) if best else ""
    roles = []
    for ip in ips:
        if ip:
            i = m.ip_id(ip)
            if i:
                roles.append(i + ("@a" if i == bid else "@c"))
    if not roles:
        return r.ioc
    if c.sup:
        cat = r.category
        roles = [x for x in roles if not _suppressed(c.sup, x, cat)]
    return cisa.merge(r.ioc, roles)


def _suppressed(sup: dict, x: str, cat: str) -> bool:
    b = x.split("@", 1)[0]
    return b in sup and (sup[b] is None or cat in sup[b])


def _hits_marks(hits) -> str:
    """The marks of the first firewall row that has any (the rows of one request share one
    requestUri; review R25: counted once)."""
    for h in hits:
        if h.marks:
            return h.marks
    return ""


def _hits_ioc(hits) -> list[str]:
    return [x for h in hits if h.ioc for x in h.ioc.split(";")]


def b_fact(r: WebRequest, cfg: "Config", group: str = "", entity: str = "") -> BFact | None:
    """The heuristic-join fact of a front request: an AFD request forwarded to an origin
    (join 3), or an APIM request with a backend host when apim_vips is set (join 5)."""
    if r.category == "afd":
        if not r.origin_forwarded or not r.backend_host:
            return None
        return BFact(b_key(r.backend_host, r.backend_path or r.path), r.ts, r.id, r.latency_ms,
                     r.ua_family, "afd", group, entity)
    if r.category == "apim" and r.backend_host and cfg.apim_vips:
        return BFact(b_key(r.backend_host, r.backend_path or "/"), r.ts, r.id, r.latency_ms,
                     r.ua_family, "apim", group, entity)
    return None


# --------------------------------------------------------------------------- joins 1 and 2

def _sort_key(x) -> tuple:
    return (x.ts, x.id)


def _waf_only(hits: Sequence[WafHit], cfg: "Config") -> WebRequest:
    """One synthetic request from the WAF rows of one trackingReference that found no access
    row within join_ttl: method "-", status 403 when blocked (else 0), IPs from the rows."""
    h0 = hits[0]
    v = verdict(hits)
    route, ids = template(h0.path or "/")
    bits, family = classify("-", h0.path or "/", "", cfg, qkeys=h0.query_keys)
    if bits & B_STATIC:
        ids = ()
    rid = "wafonly|" + (h0.tracking_ref or h0.id)
    r = WebRequest(rid, h0.src, h0.ts, h0.resource, h0.host, "-", h0.path, route, h0.query_keys,
                   ids, 403 if v.blocked else 0, client_ip=h0.client_ip, socket_ip=h0.socket_ip,
                   tracking_ref=h0.tracking_ref, waf=v, flags=bits | B_WAF_ONLY, sensitive=family,
                   resource_id=h0.resource_id, ioc=cisa.merge("", _hits_ioc(hits)),
                   pshape=h0.pshape, penc=h0.penc, qpol=h0.qpol, pstat=h0.pstat,
                   marks=_hits_marks(hits))
    return finalize(premark(r, cfg))


def _agw_modes(hits: Sequence[WafHit], mode: str, stats: Counter) -> list[WafHit]:
    """Application Gateway firewall rows with their mode (design 0.1.7 R32): an explicit
    action wins (Blocked = prevention, Detected = detection: AGW supports per-site and per-URI
    policies); the access row's WAFMode fills the mode of Matched, Allowed and other rows only.
    A disagreement is counted agw_mode_conflict."""
    if not mode:
        return list(hits)
    out = []
    for h in hits:
        if not h.mode:
            h = h._replace(mode=mode)
        elif h.mode != mode:
            stats["agw_mode_conflict"] += 1
        out.append(h)
    return out


def join_t_group(items: Sequence[Item], cfg: "Config", stats: Counter) -> list[WebRequest]:
    """Joins 1 and 2 for one trackingReference. `items` are in (ts, id) order and premarked.
    The access row gets the verdict of the WAF rows within join_ttl of it; APIM rows get their
    exact join (ref, corr="exact", xff from the AFD socket IP when not logged) and give the
    access row its origin_status; WAF rows beyond join_ttl (or with no access row) become one
    WAF-only request. Adjacent duplicate ids are dropped first."""
    c = ctx(cfg)
    afd: list[WebRequest] = []
    apim: list[WebRequest] = []
    hits: list[WafHit] = []
    prev = None
    for it in items:
        if it.id == prev:
            stats["duplicates"] += 1
            continue
        prev = it.id
        if type(it) is WafHit:
            hits.append(it)
        elif it.category == "afd" or it.category == "agw":
            afd.append(it)
        else:
            apim.append(it)
    out: list[WebRequest] = []
    far = hits
    if afd:
        access = afd[0]
        if hits:
            ttl = c.ttl
            near = [h for h in hits if abs(h.ts - access.ts) <= ttl]
            far = [h for h in hits if abs(h.ts - access.ts) > ttl]
            if near and access.category == "agw":
                near = _agw_modes(near, access.waf_mode, stats)
                stats["agw_join"] += 1
            if near:
                v = verdict(near)
                hio = _hits_ioc(near)
                # the WAF rows' text indicators (details) belong to the request they judged
                afd = [a._replace(waf=v, ioc=cisa.merge(a.ioc, hio)) if hio else
                       a._replace(waf=v) for a in afd]
                # marks are counted once per joined request (design 0.1.7 R25): the access
                # row's own, else (its query not logged) the first firewall row's
                if not afd[0].marks:
                    hm = _hits_marks(near)
                    if hm:
                        afd[0] = afd[0]._replace(marks=hm)
        if apim:
            # several access rows for one reference should not happen; the first one joins
            afd[0] = afd[0]._replace(origin_status=apim[0].status, origin_rid=(
                "apim|" + apim[0].resource_id if apim[0].resource_id else ""))
            access = afd[0]
            # the Front Door socket IP is what the client cannot forge: it wins over any
            # header the APIM row logged
            fip = access.socket_ip
            if fip and access.client_ip and _in(c.trusted, fip):
                fip = access.client_ip
            apim = [a._replace(ref=access.tracking_ref, corr="exact",
                               xff=fip or (a.xff if not a.flags & B_XFF else ""),
                               flags=a.flags & ~(B_DIRECT | B_XFF) if fip
                               else a.flags & ~B_DIRECT) for a in apim]
            if fip and c.cisa is not None:
                # the Front Door socket IP is now the APIM request's attributed address
                fid = c.cisa.ip_id(fip)
                if fid and not (c.sup and _suppressed(c.sup, fid, "apim")):
                    apim = [a._replace(ioc=cisa.merge(a.ioc, [fid + "@a"])) for a in apim]
            aio = [x for a in apim if a.ioc for x in a.ioc.split(";")]
            if aio:
                # one request seen by Front Door and APIM: the access row carries the APIM
                # row's ids too (ip: sessions count the request once, aggregate.SessionAcc)
                afd[0] = afd[0]._replace(ioc=cisa.merge(afd[0].ioc, aio))
        out.extend(finalize(a._replace(waf_mode="") if a.waf_mode else a) for a in afd)
    elif apim and c.behind:
        # X-Azure-Ref logged but no Front Door row: not reached through Front Door after all
        fixed = []
        for a in apim:
            if (a.client_ip and not a.flags & (B_VIA_AFD | B_ALLOW)
                    and not _in(c.trusted, a.client_ip)):
                a = a._replace(flags=a.flags | B_DIRECT)
            fixed.append(a)
        apim = fixed
    out.extend(finalize(a) for a in apim)
    if far:
        out.append(_waf_only(far, cfg))
        stats["waf_only"] += 1
    out.sort(key=_sort_key)
    return out


# --------------------------------------------------------------------------- joins 3 and 5

class Facts:
    """The BFacts of one b: key in (ts, id) order, with a moving left edge (facts that can no
    longer match are skipped, then compacted away) and the ids already joined."""
    __slots__ = ("items", "lo", "used")

    def __init__(self) -> None:
        self.items: list[BFact] = []
        self.lo = 0
        self.used: set[str] = set()

    def add(self, f: BFact) -> None:
        items = self.items
        if not items or _sort_key(items[-1]) <= _sort_key(f):
            items.append(f)                 # the usual case: facts arrive in time order
        else:
            insort(items, f, lo=self.lo, key=_sort_key)

    def __len__(self) -> int:
        return len(self.items) - self.lo

    def last_ts(self) -> float:
        return self.items[-1].ts if len(self) else float("-inf")


def _ts(f: BFact) -> float:
    return f.ts


def _match(a: WebRequest, F: Facts) -> tuple[WebRequest, Patch | None]:
    """Join one App Service row: the nearest unused fact of the right side whose window holds
    it (ties: lower id). Rows are matched in (ts, id) order, so facts with ts < a.ts -
    WINDOW_AFTER are dropped from the left first: later rows cannot match them either. The
    search walks outward from a.ts and stops once the distance exceeds the best match, so a
    busy route costs a few comparisons per row, not a scan of the window."""
    t = a.ts
    items = F.items
    lo = F.lo
    n = len(items)
    edge = t - WINDOW_AFTER
    used = F.used
    while lo < n and items[lo].ts < edge:
        used.discard(items[lo].id)
        lo += 1
    if lo > 4096 and lo > n // 2:
        del items[:lo]
        n -= lo
        lo = 0
    F.lo = lo
    if lo >= n:
        return a, None
    side = "afd" if a.flags & B_VIA_AFD else "apim"
    i = bisect_left(items, t, lo=lo, key=_ts)
    j, k = i - 1, i
    inf = float("inf")
    best = None
    best_k = None
    while True:
        dl = t - items[j].ts if j >= lo else inf
        dr = items[k].ts - t if k < n else inf
        if dl <= dr:
            d, f = dl, (items[j] if j >= lo else None)
            j -= 1
        else:
            d, f = dr, items[k]
            k += 1
        if f is None or d > B_HORIZON or (best_k is not None and d > best_k[0]):
            break
        if f.side != side or f.id in used:
            continue
        lat = f.latency_ms / 1000.0
        if lat > LATENCY_CAP:
            lat = LATENCY_CAP
        if not (f.ts - lat - WINDOW_BEFORE <= t <= f.ts + WINDOW_AFTER):
            continue
        key = (d, f.id)
        if best_k is None or key < best_k:
            best, best_k = f, key
    if best is None:
        return a, None
    used.add(best.id)
    corr = "strong" if side == "afd" and a.ua_family == best.ua_family else "weak"
    a = a._replace(ref=best.ref, corr=corr)
    return a, Patch(best.group, best.entity, best.ts, best.id, a.status, a.sub_status,
                    "app|" + a.resource_id if a.resource_id else "", False, best.front)


class JoinBSweep:
    """Joins 3 and 5 for one "b:<host>|<path>" key as a resumable sweep over time (0.1.9,
    design 6.4; correlate.js BSweep). `feed` takes the items in (ts, id) order; an App Service
    row is matched once every fact that could match it has been seen (B_HORIZON later), in
    (ts, id) order, so each fact joins at most one row. `drain(cut)` matches the rows whose
    horizon ended before `cut` (inf: all of them); `state(cut, low)` is what a later cell of a
    sliced build needs, and JoinBSweep(state) resumes it. The one-shot (`run`) feeds every item
    and drains to inf, so both builds run this one implementation."""
    __slots__ = ("F", "pending", "prev", "prev_ts")

    def __init__(self, state: dict | None = None) -> None:
        self.F = Facts()
        self.pending: deque = deque()
        self.prev = None
        self.prev_ts = None
        if state is not None:
            self.F.items = [BFact(*f) for f in state["facts"]]
            self.F.used = set(state["used"])
            self.pending = deque(unwire(a) for a in state["pending"])
            self.prev = state["prev"]
            self.prev_ts = state["prev_ts"]

    def feed(self, it: Union[WebRequest, BFact], stats: Counter, out: list) -> None:
        """One item; the rows it lets match (and their patches) are appended to `out`."""
        # 0.1.9 (review R4): a duplicate has the id and the ts of the item before it, as
        # _reduce_part's (entity, ts, id) check; a same-ts pair always sits in one slice
        if it.id == self.prev and it.ts == self.prev_ts and type(it) is WebRequest:
            stats["duplicates"] += 1
            return
        self.prev = it.id
        self.prev_ts = it.ts
        t = it.ts
        pending = self.pending
        while pending and pending[0].ts + B_HORIZON < t:
            a, p = _match(pending.popleft(), self.F)
            out.append(a)
            if p is not None:
                out.append(p)
        if type(it) is BFact:
            self.F.add(it)
        else:
            pending.append(it)

    def drain(self, cut: float, out: list) -> None:
        """Match the pending rows whose horizon ends before `cut` (inf: every one)."""
        pending = self.pending
        while pending and pending[0].ts + B_HORIZON < cut:
            a, p = _match(pending.popleft(), self.F)
            out.append(a)
            if p is not None:
                out.append(p)

    def state(self, cut: float, low: float = float("inf")) -> dict | None:
        """What a later cell needs after drain(cut), or None when nothing can be read again. A
        later row has ts >= min(pending, `low` (the oldest unswept item), cut), so a fact before
        that minus WINDOW_AFTER is never reached: the left edge moves over those facts and drops
        their used ids in order, exactly as _match would (review R3)."""
        lowa = min(cut, low)
        for a in self.pending:
            if a.ts < lowa:
                lowa = a.ts
        edge = lowa - WINDOW_AFTER
        F = self.F
        items, lo = F.items, F.lo
        while lo < len(items) and items[lo].ts < edge:
            F.used.discard(items[lo].id)
            lo += 1
        F.lo = lo
        facts = items[lo:]
        if not self.pending and not facts and low == float("inf"):
            return None
        return {"facts": [tuple(f) for f in facts], "used": sorted(F.used),
                "pending": [wire(a) for a in self.pending], "prev": self.prev,
                "prev_ts": self.prev_ts}

    def run(self, items: Iterable[Union[WebRequest, BFact]], stats: Counter
            ) -> Iterator[Union[WebRequest, Patch]]:
        """Every item, then the end: the one-shot."""
        out: list = []
        for it in items:
            self.feed(it, stats, out)
            if out:
                yield from out
                out.clear()
        self.drain(float("inf"), out)
        yield from out


def join_b_group(items: Iterable[Union[WebRequest, BFact]], cfg: "Config", stats: Counter
                 ) -> Iterator[Union[WebRequest, Patch]]:
    """Joins 3 and 5 for one "b:<host>|<path>" key, as a sweep over time (JoinBSweep.run).
    `items` are App Service requests and BFacts in (ts, id) order. App Service requests come
    out with ref/corr set; matched facts come out as Patches. Memory is the facts and rows
    inside the window."""
    return JoinBSweep().run(items, stats)


# --------------------------------------------------------------------------- batch reference

def correlate(items: Iterable[Item], cfg: "Config", stats: Counter | None = None
              ) -> list[WebRequest]:
    """Small-input reference: group by join key in memory, run the group functions, apply the
    patches, return requests sorted by (ts, id). WAF hits are consumed. Patches are applied to
    the request itself here (so view copies made later carry them); the parallel plan applies
    them to the primary view only (section 2.3.3)."""
    if stats is None:
        stats = Counter()
    groups: dict[str, list] = defaultdict(list)
    plain: list[WebRequest] = []
    for it in items:
        if type(it) is WebRequest:
            it = premark(it, cfg)
        elif type(it) is not WafHit:
            continue                     # extra-source events are not web requests
        k = join_key(it)
        if k:
            groups[k].append(it)
        else:
            plain.append(it)
    out: list[WebRequest] = []
    plain.sort(key=_sort_key)
    prev = None
    for r in plain:
        if r.id == prev:
            stats["duplicates"] += 1
            continue
        prev = r.id
        out.append(r)
    bitems: dict[str, list] = defaultdict(list)
    for k in sorted(groups):
        g = groups[k]
        g.sort(key=_sort_key)
        if k[0] == "b":
            bitems[k].extend(g)
            continue
        for r in join_t_group(g, cfg, stats):
            out.append(r)
            f = b_fact(r, cfg)
            if f is not None:
                bitems[f.key].append(f)
    for r in plain:
        if r.category == "apim":
            f = b_fact(r, cfg)
            if f is not None:
                bitems[f.key].append(f)
    patches: dict[str, Patch] = {}
    for k in sorted(bitems):
        g = bitems[k]
        g.sort(key=_sort_key)
        for x in join_b_group(g, cfg, stats):
            if type(x) is Patch:
                patches[x.id] = x
            else:
                out.append(x)
    if patches:
        for i, r in enumerate(out):
            p = patches.pop(r.id, None)
            if p is not None:
                out[i] = apply_patch(r, p)
        stats["patch_orphans"] += len(patches)
    # DESIGN.md 27.3: the backend an exactly joined APIM request reached, onto its Front Door
    # row (origin_rid2); with several APIM rows per reference the first in (ts, id) order wins
    be: dict[str, str] = {}
    for r in sorted((r for r in out if r.category == "apim" and r.corr == "exact"
                     and r.origin_rid and r.ref), key=_sort_key):
        be.setdefault(r.ref, r.origin_rid)
    if be:
        for i, r in enumerate(out):
            o2 = be.get(r.tracking_ref) if r.tracking_ref else None
            if o2 and rid2_target(r) and o2 != r.origin_rid:
                out[i] = r._replace(origin_rid2=o2)
    out.sort(key=_sort_key)
    return out


def rid2_target(r: WebRequest) -> bool:
    """A Front Door row joined exactly to an APIM request (join 2), which can carry the
    backend that APIM request reached as origin_rid2 (DESIGN.md 27.3)."""
    return r.category in AFD_ONLY_CATS and r.origin_rid.startswith("apim|")


def apply_patch(r: WebRequest, p: Patch) -> WebRequest:
    """origin_status (and the joined row's resource id) always; sub_status only when the front
    request has none. A rid2_only patch sets origin_rid2 of an exact-join Front Door row that
    has none yet (the first in (ts, id) order of its APIM rows wins, as in correlate())."""
    if p.rid2_only:
        if p.origin_rid and not r.origin_rid2 and rid2_target(r) and p.origin_rid != r.origin_rid:
            return r._replace(origin_rid2=p.origin_rid)
        return r
    # a front row that no longer joins an APIM request (an App Service patch replaced its
    # origin_rid) drops an origin_rid2 an earlier patch gave it, as correlate() never sets it
    if r.sub_status or not p.sub_status:
        r = r._replace(origin_status=p.origin_status, origin_rid=p.origin_rid)
    else:
        r = r._replace(origin_status=p.origin_status, sub_status=p.sub_status,
                       origin_rid=p.origin_rid)
    if r.origin_rid2 and (not rid2_target(r) or r.origin_rid2 == r.origin_rid):
        r = r._replace(origin_rid2="")
    return r


# --------------------------------------------------------------------------- streaming

class _TGroup:
    __slots__ = ("items", "min_ts", "max_ts", "gen")

    def __init__(self, gen: int) -> None:
        self.items: list = []
        self.min_ts = float("inf")
        self.max_ts = float("-inf")
        self.gen = gen


class Correlator:
    """Streaming joins with TTL buffers keyed by join key. Fed in arrival order; releases a
    request once the watermark (newest ts seen - cfg.lateness) has passed request.ts +
    cfg.join_ttl, in (ts, id) order from a heap, and only when no open join group holds an
    earlier request, so downstream accumulators see time order.

    A t: group closes when the watermark passes its newest member + join_ttl, and goes through
    join_t_group. An App Service row is matched (join_b_group's rule, per key in (ts, id)
    order) once the watermark passes its ts + B_HORIZON, when every fact that could match it
    has arrived; its patch reaches the front request while that request is still buffered
    (join_ttl > B_HORIZON). Buffers are bounded by join_buffer_max: above it the oldest group
    closes and the oldest requests are released early (stats['join_forced'])."""

    def __init__(self, cfg: "Config") -> None:
        self.cfg = cfg
        self.stats: Counter = Counter()
        self.ttl = float(cfg.join_ttl)
        self.lateness = float(cfg.lateness)
        self.cap = max(1, int(cfg.join_buffer_max))
        self.maxts = float("-inf")
        self.wm = float("-inf")
        self._gen = 0
        self.tg: dict[str, _TGroup] = {}
        self.tclose: list = []          # (max_ts + ttl, gen, key)
        self.topen: list = []           # (min_ts, gen, key)
        self.facts: dict[str, Facts] = {}
        self.bapps: list = []           # (ts, id, key) of App Service rows awaiting their match
        self.pending: dict[str, WebRequest] = {}
        self.out: list = []             # (ts, id) of pending requests
        self.n_items = 0                # items held in t: groups
        self.grouped: set[str] = set()  # ids of front requests with a fact, still in a t: group
        self.deferred: dict[str, Patch] = {}   # patches for those, applied when the group closes
        # DESIGN.md 27.3: tracking ref -> [Front Door row id, (ts, id) of the APIM row that set
        # its origin_rid2] for exact-join front rows still pending
        self.fdref: dict[str, list] = {}

    def __len__(self) -> int:
        return len(self.pending) + self.n_items

    # -- intake
    def push(self, item: Item) -> list[WebRequest]:
        """Requests released by this push (possibly none)."""
        ts = item.ts
        if ts > self.maxts:
            self.maxts = ts
            self.wm = ts - self.lateness
        if type(item) is WebRequest:
            item = premark(item, self.cfg)
            f = b_fact(item, self.cfg)
            if f is not None:
                F = self.facts.get(f.key)
                if F is None:
                    F = self.facts[f.key] = Facts()
                F.add(f)
                if item.tracking_ref:
                    self.grouped.add(item.id)
        elif type(item) is not WafHit:
            return self._advance()
        k = join_key(item)
        if not k or k[0] == "b":
            if item.id in self.pending:
                self.stats["duplicates"] += 1
                return self._advance()
            self.pending[item.id] = item
            heapq.heappush(self.out, (item.ts, item.id))
            if k:
                heapq.heappush(self.bapps, (item.ts, item.id, k))
        else:
            g = self.tg.get(k)
            if g is None:
                self._gen += 1
                g = self.tg[k] = _TGroup(self._gen)
            g.items.append(item)
            self.n_items += 1
            if ts < g.min_ts:
                g.min_ts = ts
                heapq.heappush(self.topen, (ts, g.gen, k))
            if ts > g.max_ts:
                g.max_ts = ts
                heapq.heappush(self.tclose, (ts + self.ttl, g.gen, k))
        return self._advance()

    def flush(self) -> list[WebRequest]:
        """Release everything (end of input), in (ts, id) order."""
        for k in sorted(self.tg, key=lambda x: (self.tg[x].min_ts, x)):
            self._close(k)
        self.tclose.clear()
        self.topen.clear()
        self._match_apps(float("inf"))
        out = []
        while self.out:
            _, rid = heapq.heappop(self.out)
            r = self.pending.pop(rid, None)
            if r is not None:
                out.append(r)
        self.facts.clear()
        self.grouped.clear()
        self.fdref.clear()
        self.stats["patch_orphans"] += len(self.deferred)
        self.deferred.clear()
        return out

    # -- internals
    def _close(self, k: str) -> None:
        g = self.tg.pop(k)
        self.n_items -= len(g.items)
        g.items.sort(key=_sort_key)
        rows = join_t_group(g.items, self.cfg, self.stats)
        for r in rows:
            if r.tracking_ref and rid2_target(r):
                self.fdref[r.tracking_ref] = [r.id, None]
        for r in rows:
            if r.id in self.pending:
                self.stats["duplicates"] += 1
                continue
            if self.grouped:
                self.grouped.discard(r.id)
                p = self.deferred.pop(r.id, None)
                if p is not None:
                    r = apply_patch(r, p)
            self.pending[r.id] = r
            heapq.heappush(self.out, (r.ts, r.id))
        for r in rows:
            if r.category == "apim" and r.corr == "exact":
                x = self.pending.get(r.id)
                if x is not None and x.origin_rid:
                    self._rid2(x)

    def _rid2(self, a: WebRequest) -> None:
        """An exactly joined APIM row `a` got its origin_rid: its Front Door row (still pending,
        join_ttl > B_HORIZON) takes it as origin_rid2 unless an earlier APIM row gave one."""
        fr = self.fdref.get(a.ref)
        f = self.pending.get(fr[0]) if fr is not None else None
        if f is None:
            self.stats["assets_rid2_missed"] += 1
            return
        if not rid2_target(f):
            return              # an App Service patch made it a front row of another join
        key = (a.ts, a.id)
        if fr[1] is not None and fr[1] <= key:
            return
        if a.origin_rid != f.origin_rid:
            fr[1] = key
            self.pending[fr[0]] = f._replace(origin_rid2=a.origin_rid)

    def _match_apps(self, limit: float) -> None:
        """Match the App Service rows with ts <= limit, in (ts, id) order."""
        bapps = self.bapps
        pending = self.pending
        while bapps and bapps[0][0] <= limit:
            _, rid, k = heapq.heappop(bapps)
            a = pending.get(rid)
            if a is None:
                continue
            F = self.facts.get(k)
            if F is None:
                continue
            a2, p = _match(a, F)
            pending[rid] = a2
            if p is not None:
                front = pending.get(p.id)
                if front is not None:
                    front = pending[p.id] = apply_patch(front, p)
                    if front.category == "apim" and front.corr == "exact" and front.origin_rid:
                        self._rid2(front)
                elif p.id in self.grouped:
                    self.deferred[p.id] = p     # its join group has not closed yet
                else:
                    self.stats["patch_orphans"] += 1

    def _open_min(self) -> float:
        """The earliest ts held by an open t: group (lazy heap: stale entries are dropped)."""
        topen = self.topen
        tg = self.tg
        while topen:
            mts, gen, k = topen[0]
            g = tg.get(k)
            if g is not None and g.gen == gen and g.min_ts == mts:
                return mts
            heapq.heappop(topen)
        return float("inf")

    def _advance(self) -> list[WebRequest]:
        wm = self.wm
        ttl = self.ttl
        tg = self.tg
        # 1. close t: groups whose newest member is join_ttl behind the watermark
        tclose = self.tclose
        while tclose and tclose[0][0] <= wm:
            _, gen, k = heapq.heappop(tclose)
            g = tg.get(k)
            if g is not None and g.gen == gen and g.max_ts + ttl <= wm:
                self._close(k)
        # 2. heuristic joins for App Service rows whose candidate facts have all arrived
        self._match_apps(wm - min(B_HORIZON, ttl))
        # 3. forget fact lists nobody can match any more
        if len(self.facts) > 4096:
            horizon = wm - ttl - B_HORIZON
            for k in [k for k, F in self.facts.items() if F.last_ts() < horizon]:
                del self.facts[k]
        if len(self.fdref) > 4096 + 2 * len(self.pending):
            # front rows already released can no longer take an origin_rid2
            pending = self.pending
            self.fdref = {k: v for k, v in self.fdref.items() if v[0] in pending}
        out: list[WebRequest] = []
        # 4. bound the buffers: close the oldest group or release the oldest request early
        while len(self) > self.cap:
            g_ts = self._open_min()
            top = self.out[0][0] if self.out else float("inf")
            if g_ts <= top and g_ts < float("inf"):
                k = self.topen[0][2]
                self.stats["join_forced"] += len(tg[k].items)
                self._close(k)
                continue
            if not self.out:
                break
            self._match_apps(top)
            _, rid = heapq.heappop(self.out)
            r = self.pending.pop(rid, None)
            if r is not None:
                self.stats["join_forced"] += 1
                out.append(r)
        # 5. release in (ts, id) order
        heap = self.out
        pending = self.pending
        open_min = self._open_min()
        while heap:
            ts, rid = heap[0]
            if ts + ttl > wm or ts >= open_min:
                break
            heapq.heappop(heap)
            r = pending.pop(rid, None)
            if r is not None:
                out.append(r)
        return out
