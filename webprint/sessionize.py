"""Who did it, and when did they start: entities, views and sessions (DESIGN.md section 7).

PLoB fingerprints what a *logged-on identity* does. A web log has no logon, and its identities
are weaker: the client IP (trustworthy only as Front Door's ``socketIp``), an API Management
subscription, an APIM or App Service user name, the source network, and, behind the front tier,
the site itself. Every request therefore yields one **primary view** and zero or more
**copies**, and each view is sessionized on its own:

* the primary entity, by category (``ip:``, ``key:``, ``user:``, ``origin:``);
* an ``ip:`` copy of an API call made with a key or a user, when no exact Front Door join
  already put it in that IP's session;
* a ``net:`` copy of every hostile request, so "one request each from 400 residential IPs"
  becomes one session that can be analysed (entraprint's ``probe:`` sessions);
* a ``user:`` copy of an App Service request that carries a user name.

A session starts with an entity's first request after ``idle_gap`` without requests, or when
the current one is older than ``max_session``; the whole session is analysed (``window=0``)
unless ``--window`` restores PLoB's first-minutes view. Sessions never hold requests
themselves: a **factory** gives the session object (``aggregate.SessionAcc`` in production, the
list-keeping ``Session`` for tests and ``show``), and the drivers only call its ``add``:

* ``Sessionizer`` for input sorted by ``(entity, ts, id)`` (the REDUCE stage): one entity open;
* ``StreamingSessionizer`` for ``watch``: open sessions per entity, closed by a watermark;
* ``sessionize()``, the small-input convenience over a Sessionizer.
"""
from __future__ import annotations

import heapq
import sys
from collections import Counter
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field
from datetime import datetime, timezone
from functools import lru_cache
from typing import TYPE_CHECKING, NamedTuple, Protocol

from .config import AFD_ONLY_CATS, AGW_CATS, APIM_KEY_ERRORS
from .correlate import B_VIA_AFD, B_VIA_AGW, B_VIA_APIM, B_VIA_PROXY, classifier
from .enrich import net_key
from .parser import WebRequest
from .route import FLAG_BIT

if TYPE_CHECKING:  # pragma: no cover
    from .config import Config

_intern = sys.intern
B_ALLOW = FLAG_BIT["allow"]
B_XFF = FLAG_BIT["xff_spoof"]
_B_HOSTILE = FLAG_BIT["hostile"]
VIEW_CACHE = 65_536
SID_CACHE = 65_536


class View(NamedTuple):
    """One entity a request is counted for (section 7.1)."""
    kind: str                     # "ip" | "key" | "user" | "net" | "origin"
    entity: str                   # "ip:198.51.100.23", "key:contoso-apim/partner-acme", ...
    display: str
    target: str = ""              # net copies: the route or key the copy was about
    group: str = ""               # partition group: net_key for ip:/net:, else the entity
    peers: tuple[str, ...] = ()   # the other view entities of the same request


# ------------------------------------------------------------------------------ entity names

@lru_cache(maxsize=VIEW_CACHE)
def _names(kind: str, key: str) -> tuple[str, str]:
    """(entity, display) of one entity, built once and interned. Displays depend on the entity
    only, so they are the same whichever request was seen first."""
    if kind == "ip":
        ip, _, fam = key.partition("|")
        display = f"{ip} ({fam})" if fam else ip
    elif kind == "key":
        res, _, sub = key.partition("/")
        display = f"API key {sub} ({res})"
    elif kind == "user":
        if key.startswith("app/"):
            site, _, user = key[4:].partition("/")
            display = f"User {user} (App Service {site})"
        else:
            res, _, user = key.partition("/")
            display = f"User {user} ({res})"
    elif kind == "net":
        display = f"Hostile requests from {key}"
    else:   # origin
        what, _, res = key.partition("/")
        display = (f"Front-tier traffic to App Service {res}" if what == "app"
                   else f"API calls without a client identity ({res})" if what == "apim"
                   else f"Proxied traffic to Application Gateway {res}" if what == "agw"
                   else f"Traffic to {res}")
    return _intern(f"{kind}:{key}"), _intern(display)


@lru_cache(maxsize=SID_CACHE)
def _sid_time(start: float) -> str:
    return datetime.fromtimestamp(start, tz=timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def session_id(entity: str, start: float) -> str:
    """f"{entity}@{start:%Y%m%dT%H%M%SZ}" (UTC), with the timestamp formatting cached."""
    return f"{entity}@{_sid_time(start)}"


def group_key(kind: str, entity: str, ip: str, asn: int, cfg: "Config") -> str:
    """The partition group of a view (section 2.3.2): ip: and net: entities group by network,
    so an ip: session and the net: session of its network meet in one reduce task; key:,
    user: and origin: entities are their own group."""
    if kind == "net":
        return entity[4:]
    if kind == "ip":
        return net_key(ip, asn, cfg) or entity
    return entity


class _VCtx:
    __slots__ = ("cfg", "key", "afd", "trusted", "vips", "shared", "ipua", "wants", "net_view")

    def __init__(self, cfg: "Config", key: tuple) -> None:
        self.cfg = cfg
        self.key = key
        self.afd = classifier(tuple(cfg.afd_backend))
        self.trusted = classifier(tuple(cfg.trusted_proxies))
        self.vips = classifier(tuple(cfg.apim_vips))
        self.shared = frozenset(s.lower() for s in cfg.shared_subscriptions)
        self.ipua = cfg.entity_mode == "ip+ua"
        self.wants = {k: cfg.wants(k) for k in ("ip", "key", "user", "net", "origin")}
        self.net_view = bool(cfg.net_view)


_VCTX: dict[int, _VCtx] = {}


def _vctx(cfg: "Config") -> _VCtx:
    key = (id(cfg.afd_backend), len(cfg.afd_backend), id(cfg.trusted_proxies),
           len(cfg.trusted_proxies), id(cfg.apim_vips), len(cfg.apim_vips),
           id(cfg.shared_subscriptions), len(cfg.shared_subscriptions), cfg.entity_mode,
           cfg.kinds, cfg.net_view)
    c = _VCTX.get(id(cfg))
    if c is not None and c.cfg is cfg and c.key == key:
        return c
    if len(_VCTX) > 64:
        _VCTX.clear()
    c = _VCTX[id(cfg)] = _VCtx(cfg, key)
    return c


def _proxy(c: _VCtx, ip: str) -> bool:
    return any(nc is not None and nc.contains(ip) for nc in (c.afd, c.trusted, c.vips))


def views(r: WebRequest, cfg: "Config") -> list[View]:
    """The views of one request, primary first, then copies; [] when every kind is filtered
    out (cfg.kinds). Entity strings and displays come from a bounded cache."""
    c = _vctx(cfg)
    cat = r.category
    f = r.flags
    allow = f & B_ALLOW
    ip = ""                 # the client IP the primary view (or the ip copy) is about
    out: list[tuple[str, str]] = []      # (kind, key) of every view, primary first
    if cat in AFD_ONLY_CATS:
        ip = r.socket_ip or r.client_ip
        if r.socket_ip and r.client_ip and c.trusted is not None and c.trusted.contains(r.socket_ip):
            ip = r.client_ip
        out.append(("ip", ip) if ip else ("origin", "afd/" + (r.resource or r.host)))
    elif cat == "apim":
        if not allow:
            # premark resolved X-Forwarded-For: a trusted hop, or (B_XFF) a spoofed claim that
            # never names the client
            xff = r.xff if not f & B_XFF else ""
            ip = xff or r.client_ip
            if ip and not xff and _proxy(c, ip):
                ip = ""
        sub = r.subscription
        if sub and sub.lower() not in c.shared:
            out.append(("key", f"{r.resource}/{sub}"))
        elif r.user:
            out.append(("user", f"{r.resource}/{r.user}"))
        if out:
            # the ip copy of an API call, unless an exact Front Door join already put the
            # request in that IP's session
            if ip and r.corr != "exact":
                out.append(("ip", ip))
        elif ip:
            out.append(("ip", ip))
        else:
            out.append(("origin", "apim/" + r.resource))
    elif cat in AGW_CATS:
        # Application Gateway: clientIP is the TCP peer; a row from Front Door or a trusted
        # proxy is about the gateway, never an attacker address (design 0.1.7 section 3.5)
        if f & (B_VIA_AFD | B_VIA_PROXY) or allow or not r.client_ip:
            out.append(("origin", "agw/" + (r.resource or r.host)))
        else:
            ip = r.client_ip
            out.append(("ip", ip))
    else:   # app
        if f & (B_VIA_AFD | B_VIA_APIM | B_VIA_AGW) or allow or not r.client_ip:
            out.append(("origin", "app/" + r.resource))
        else:
            ip = r.client_ip
            out.append(("ip", ip))
        if r.user:
            out.append(("user", f"app/{r.resource}/{r.user}"))
    # net copy of a hostile request with a known client IP (not for origin: primaries)
    if c.net_view and f & _B_HOSTILE and ip and out[0][0] != "origin" and not _proxy(c, ip):
        nk = net_key(ip, r.asn, cfg)
        if nk:
            out.append(("net", nk))
    ipua = c.ipua
    wants = c.wants
    res: list[View] = []
    for kind, key in out:
        if not wants[kind]:
            continue
        target = ""
        if kind == "ip":
            group = net_key(key, r.asn, cfg) or key
            if ipua:
                key = f"{key}|{r.ua_family}"
        elif kind == "net":
            group = key
            target = (("key:" + (r.subscription or r.resource))
                      if cat == "apim" and r.error in APIM_KEY_ERRORS else r.route)
        else:
            group = ""
        entity, display = _names(kind, key)
        res.append(View(kind, entity, display, target, group or entity))
    if len(res) > 1:
        ents = tuple(v.entity for v in res)
        res = [v._replace(peers=tuple(e for e in ents if e != v.entity)) for v in res]
    return res



# ---------------------------------------------------------------------------------- sessions

def cisa_summary(s) -> dict | None:
    """The CISA summary (cisa.SummaryAcc.to_dict) of a session accumulator: SessionAcc keeps
    one (`cx`); a list Session is summarised from its requests (no authorization)."""
    cx = getattr(s, "cx", None)
    if cx is not None:
        return cx.to_dict()
    ev = getattr(s, "events", None)
    if not ev:
        return None
    acc = None
    for r in ev:
        if r.ioc:
            if acc is None:
                from . import cisa
                acc = cisa.SummaryAcc(cisa.default())
            acc.add(r.ioc, r.category, r.ts)
    return acc.to_dict() if acc is not None else None


def cisa_keep(s) -> bool:
    """An ip: session under min_events_ip is kept when its CISA indicators qualify (medium or
    strong, or an attributed non-shared address; DESIGN.md 26.5): a single request from a
    listed address is not noise. Weak-only ones stay thin (counted through ipstats T_CISA)."""
    if getattr(s, "cx", 0) is None:
        return False
    d = cisa_summary(s)
    if d is None:
        return False
    from . import cisa
    return cisa.qualifies(d)


@dataclass
class Session:
    """A list-keeping session for small inputs (tests, `show --entity`, debugging)."""
    entity: str
    kind: str
    display: str
    start: float
    events: list[WebRequest] = field(default_factory=list)
    targets: Counter = field(default_factory=Counter)   # net: what the copies targeted
    peers: Counter = field(default_factory=Counter)     # other view entities of the same requests
    truncated_events: int = 0                           # requests after `window`

    @classmethod
    def new(cls, view: View, start: float) -> "Session":
        """The Factory form: Session.new(view, start)."""
        return cls(view.entity, view.kind, view.display, start)

    @property
    def end(self) -> float:
        return self.events[-1].ts if self.events else self.start

    @property
    def last(self) -> float:
        return self.end

    @property
    def n(self) -> int:
        return len(self.events)

    @property
    def session_id(self) -> str:
        return session_id(self.entity, self.start)

    def add(self, r: WebRequest, view: View) -> None:
        self.events.append(r)
        if view.target:
            self.targets[view.target] += 1
        for p in view.peers:
            self.peers[p] += 1

    def truncate(self, r: WebRequest, view: View) -> None:
        self.truncated_events += 1


class SessionLike(Protocol):
    """What a factory returns (Session, aggregate.SessionAcc)."""
    entity: str
    kind: str
    start: float
    n: int

    def add(self, r: WebRequest, view: View) -> None: ...
    def truncate(self, r: WebRequest, view: View) -> None: ...


Factory = Callable[[View, float], SessionLike]      # (view, start) -> empty session


def _factory(f) -> Factory:
    # Session itself is accepted as a factory for convenience: Session(view, start) is not its
    # dataclass signature, so route it to Session.new
    return Session.new if f is Session else f


class _Open:
    """One open session and the driver's own bookkeeping for it."""
    __slots__ = ("s", "start", "last", "gen")

    def __init__(self, s, start: float, gen: int) -> None:
        self.s = s
        self.start = start
        self.last = start
        self.gen = gen


class Sessionizer:
    """Batch driver over input sorted by (entity, ts, id): only the current entity's session is
    open. Splits on idle_gap and max_session, applies window (later requests are only counted,
    through the session's truncate()), drops sessions under min_events_ip (ip:) / min_events
    (others). Yields closed sessions in input order; the REDUCE stage re-sorts its output by
    (start, entity)."""

    def __init__(self, cfg: "Config", factory: Factory,
                 on_drop: Callable[[SessionLike], None] | None = None) -> None:
        self.cfg = cfg
        self.factory = _factory(factory)
        self.idle = float(cfg.idle_gap)
        self.maxs = float(cfg.max_session or 0.0)
        self.window = float(cfg.window or 0.0)
        self.min_ip = int(cfg.min_events_ip)
        self.min_other = int(cfg.min_events)
        # called with each ip: session dropped under min_events_ip (Threat IPs thin tallies,
        # DESIGN.md section 25)
        self.on_drop = on_drop
        self.cur = None
        self.entity = None
        self.start = 0.0
        self.last = 0.0

    def _keep(self, s) -> bool:
        if s.kind == "ip":
            if s.n >= self.min_ip or cisa_keep(s):
                return True
            if self.on_drop is not None:
                self.on_drop(s)
            return False
        return s.n >= self.min_other

    def feed(self, view: View, r: WebRequest) -> Iterator[SessionLike]:
        closed = self.feed_one(view, r)
        if closed is not None:
            yield closed

    def feed_one(self, view: View, r: WebRequest) -> SessionLike | None:
        """feed() without the generator (the REDUCE hot loop): the session this request
        closed, if it was kept, else None."""
        ts = r.ts
        cur = self.cur
        closed = None
        if (cur is None or view.entity != self.entity or ts - self.last > self.idle
                or (self.maxs and ts - self.start > self.maxs)):
            if cur is not None and self._keep(cur):
                closed = cur
            cur = self.cur = self.factory(view, ts)
            self.entity = view.entity
            self.start = self.last = ts
        elif ts > self.last:
            self.last = ts
        if self.window and ts - self.start > self.window:
            cur.truncate(r, view)
        else:
            cur.add(r, view)
        return closed

    def close(self) -> Iterator[SessionLike]:
        cur, self.cur, self.entity = self.cur, None, None
        if cur is not None and self._keep(cur):
            yield cur


def sessionize(requests: Iterable[WebRequest], cfg: "Config",
               factory: Factory = Session) -> list[SessionLike]:
    """Small batch: views of every request, sorted by (entity, ts, id), through a Sessionizer.
    Result sorted by (start, entity)."""
    keyed = []
    i = 0
    for r in requests:
        for v in views(r, cfg):
            keyed.append((v.entity, r.ts, r.id, i, v, r))
            i += 1
    keyed.sort(key=lambda x: x[:4])
    sz = Sessionizer(cfg, factory)
    out: list = []
    for _, _, _, _, v, r in keyed:
        out.extend(sz.feed(v, r))
    out.extend(sz.close())
    out.sort(key=lambda s: (s.start, s.entity))
    return out


class StreamingSessionizer:
    """Open sessions per entity, for `watch`. push() returns the sessions closed by this
    request (idle gap or max_session reached); advance(watermark) closes sessions idle for
    idle_gap before the watermark or older than max_session, found through a heap of
    deadlines (lazy: one entry per open session, re-pushed when it went stale), so advance
    costs O(closed log n), not a scan. A request for an entity with no open session whose ts is
    before the last watermark starts a new session (stats['late']). Bounded by
    max_open_sessions: above it the longest-idle tenth closes early (stats['forced_close'])."""

    def __init__(self, cfg: "Config", factory: Factory,
                 on_drop: Callable[[SessionLike], None] | None = None) -> None:
        self.cfg = cfg
        self.factory = _factory(factory)
        self.idle = float(cfg.idle_gap)
        self.maxs = float(cfg.max_session or 0.0)
        self.window = float(cfg.window or 0.0)
        self.min_ip = int(cfg.min_events_ip)
        self.min_other = int(cfg.min_events)
        # called with each ip: session dropped under min_events_ip (Threat IPs thin tallies,
        # DESIGN.md section 25)
        self.on_drop = on_drop
        self.cap = max(1, int(cfg.max_open_sessions))
        self.open: dict[str, _Open] = {}
        self.heap: list = []              # (deadline, gen, entity)
        self.stats: Counter = Counter()
        self.wm = float("-inf")
        self._gen = 0

    def _deadline(self, o: _Open) -> float:
        d = o.last + self.idle
        if self.maxs:
            d = min(d, o.start + self.maxs)
        return d

    def _keep(self, s) -> bool:
        if s.kind == "ip":
            if s.n >= self.min_ip or cisa_keep(s):
                return True
            if self.on_drop is not None:
                self.on_drop(s)
            return False
        return s.n >= self.min_other

    def push(self, view: View, r: WebRequest) -> list[SessionLike]:
        ts = r.ts
        e = view.entity
        o = self.open.get(e)
        closed: list = []
        if o is not None and (ts - o.last > self.idle or (self.maxs and ts - o.start > self.maxs)):
            del self.open[e]
            if self._keep(o.s):
                closed.append(o.s)
            o = None
        if o is None:
            if ts < self.wm:
                self.stats["late"] += 1
            self._gen += 1
            o = self.open[e] = _Open(self.factory(view, ts), ts, self._gen)
            heapq.heappush(self.heap, (self._deadline(o), o.gen, e))
            if len(self.open) > self.cap:
                closed.extend(self._force())
        if ts > o.last:
            o.last = ts
        if self.window and ts - o.start > self.window:
            o.s.truncate(r, view)
        else:
            o.s.add(r, view)
        return closed

    def advance(self, watermark: float) -> list[SessionLike]:
        """Close sessions whose deadline (last + idle_gap, or start + max_session) is before the
        watermark, i.e. no later request could still join them. Sorted by (start, entity)."""
        if watermark > self.wm:
            self.wm = watermark
        heap = self.heap
        closed = []
        while heap and heap[0][0] < watermark:
            d, gen, e = heapq.heappop(heap)
            o = self.open.get(e)
            if o is None or o.gen != gen:
                continue                      # closed already
            nd = self._deadline(o)
            if nd > d:                        # it got requests since: re-queue
                heapq.heappush(heap, (nd, gen, e))
                continue
            del self.open[e]
            if self._keep(o.s):
                closed.append(o.s)
        closed.sort(key=lambda s: (s.start, s.entity))
        return closed

    def _force(self) -> list[SessionLike]:
        """Close the longest-idle tenth of the open sessions (ties: entity)."""
        n = len(self.open) - int(self.cap * 0.9)
        victims = sorted(self.open.items(), key=lambda kv: (kv[1].last, kv[0]))[:max(1, n)]
        out = []
        for e, o in victims:
            del self.open[e]
            self.stats["forced_close"] += 1
            if self._keep(o.s):
                out.append(o.s)
        return out

    def flush(self) -> list[SessionLike]:
        out = [o.s for o in self.open.values() if self._keep(o.s)]
        self.open.clear()
        self.heap.clear()
        out.sort(key=lambda s: (s.start, s.entity))
        return out

    def __len__(self) -> int:
        return len(self.open)
