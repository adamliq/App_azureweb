"""Asset engagement: report.assets v1, the Assets tab (DESIGN.md section 27).

For each Azure resource on the request path (Front Door, its WAF, APIM, App Service), which
risky addresses and campaigns engaged it, how far they got and how that changed over the
window. The work is spread over the existing stages:

* REDUCE (aggregate.SessionAcc): a 17-slot vector per resource id of an ip: session (R_*),
  `edge_rm` (which ids each edge carried) and `rid_rules` (WAF rule labels per id);
* FPRINT (ipstats.IpAcc.add -> cell_add): one cell per address and resource id, merged
  order-free across partials and spilled with them;
* REDUCE thin tally (ipstats.thin_add -> thin_rid_add): [requests, blocked] per id of the
  sessions the Sessionizer dropped;
* parent (ipstats.build): AssetPop over every address in the stream, then build() over the
  kept report.ips addresses.

Every sort is by code point and every number an integer (plus `round(x, 4)` shares), so the JS
port (splunk/ui/src/engine/assets.js) gives the same canonical bytes.
"""
from __future__ import annotations

import logging
import zlib
from bisect import bisect_left

from . import cisa
from .sketch import fmix32

log = logging.getLogger("webprint.assets")

ASSETS_VERSION = 1
ASSETS_LAYER_ROWS = 12
ASSETS_COLS = 128
ASSETS_CELLS = 1000
ASSETS_KMV = 64
ASSETS_RULES = 4
ASSETS_RULES_KEYS = 256
ASSETS_MITRE = 6
ASSETS_HOSTS = 4
ASSETS_POP_MAX = 10000
ASSETS_GROUP_SAMPLE = 8
ASSETS_SERIES_MAX = 400
ASSETS_THIN_RIDS = 4
ASSETS_CAMP_ITERS = 16

LAYERS = ("frontdoor", "waf", "apim", "appservice", "other")
_LAYER_OF = {n: i for i, n in enumerate(LAYERS)}
_KNOWN_PROVIDERS = ("microsoft.cdn/profiles", "microsoft.network/frontdoors",
                    "microsoft.network/frontdoorwebapplicationfirewallpolicies",
                    "microsoft.apimanagement/service", "microsoft.web/sites")
_BACKEND_LAYERS = (2, 3)
OTHER = "(other)"
SPECIAL = "\x00"         # cells[SPECIAL] = [rid_other_requests, rules_over, partial_sessions]
T_RID = 12               # ipstats.T_RID: the thin tally's {rid key: [requests, blocked]}

# rid vector (REDUCE, 3.1): SessionAgg.resource_ids values
(R_REQ, R_BLK, R_OK, R_OAB, R_JOIN, R_2XX, R_3XX, R_4013, R_404, R_4XX, R_5XX, R_0, R_WDET,
 R_FIRST, R_LAST, R_IOC, R_IOCQ) = range(17)
RV = 17
# cell (FPRINT, 3.3): rid sums + these
C_SAB, C_W2S, C_PART, C_KMV, C_BK, C_ATT, C_RULES, C_HOSTS = range(RV, RV + 8)

# flags (4.2)
F_W2S, F_ATT_OK, F_CISA = 1, 2, 4
F_BLOCK, F_AUTH, F_DETECT, F_ATT, F_SAB = 8, 16, 32, 64, 128
F_CISA_WEAK, F_JOINED, F_5XX, F_PARTIAL, F_PATHS_EST, F_VIRTUAL = 256, 512, 1024, 2048, 4096, 8192
_RED = F_W2S | F_ATT_OK | F_CISA
_AMBER = F_BLOCK | F_AUTH | F_DETECT | F_ATT | F_SAB

CELL_FIELDS = ["row", "col", "outcome", "flags", "requests", "blocked", "paths", "ips"]
COL_FIELDS = ["kind", "key", "members", "anomalous", "max_severity", "outcome", "cisa",
              "cisa_attr", "requests", "sab"]
_DETAIL_SUMS = (("ok", R_OK), ("joined", R_JOIN), ("waf_detect", R_WDET), ("s2xx", R_2XX),
                ("s3xx", R_3XX), ("s401_403", R_4013), ("s404", R_404), ("s4xx", R_4XX),
                ("s5xx", R_5XX), ("s0", R_0), ("ioc", R_IOC), ("iocq", R_IOCQ))


# ------------------------------------------------------------------------------ helpers

def path_hash(s: str) -> int:
    """Unmemoised fmix32(crc32(UTF-8)) (= sketch.hash32(s, 0) without the lru_cache)."""
    return fmix32(zlib.crc32(s.encode("utf-8", "surrogatepass")))


def kmv_add(v: list, h: int) -> None:
    """The ASSETS_KMV smallest distinct hashes, sorted."""
    k = ASSETS_KMV
    i = bisect_left(v, h)
    if i < len(v) and v[i] == h:
        return
    if len(v) < k:
        v.insert(i, h)
    elif i < k:
        v.insert(i, h)
        v.pop()


def kmv_union(v: list, o: list) -> None:
    k = ASSETS_KMV
    for h in o:
        if len(v) >= k and h >= v[-1]:
            break
        kmv_add(v, h)


def kmv_est(v: list) -> tuple[int, bool]:
    """(estimate, exact): integer floor, no float rounding (JS: (a - a % b) / b)."""
    k = ASSETS_KMV
    n = len(v)
    if n < k:
        return n, True
    return ((k - 1) << 32) // max(v[-1], 1), False


def cap_put(d: dict, key, n: int, cap: int) -> int:
    """d[key] += n among the `cap` smallest keys (code point). Returns the count dropped: n when
    key is beyond them, the evicted key's count when it displaces the largest, else 0. The kept
    keys keep exact counts, so the total dropped is the same in any arrival order."""
    if key in d:
        d[key] += n
        return 0
    if len(d) < cap:
        d[key] = n
        return 0
    m = max(d)
    if key > m:
        return n
    x = d.pop(m)
    d[key] = n
    return x


def small_put(lst: list, v: str) -> None:
    """Sorted list of the ASSETS_HOSTS + 1 smallest distinct strings (code point): the detail
    shows ASSETS_HOSTS of them, the one more says the list is cut (`hosts_more`)."""
    cap = ASSETS_HOSTS + 1
    i = bisect_left(lst, v)
    if i < len(lst) and lst[i] == v:
        return
    if len(lst) < cap:
        lst.insert(i, v)
    elif i < cap:
        lst.insert(i, v)
        lst.pop()


def pad_rid(v) -> list:
    """A rid vector of an older aggregate ([requests, blocked]) padded with zeros."""
    if len(v) >= RV:
        return v
    return list(v) + [0] * (RV - len(v))


def entry(key: str, cache: dict) -> dict:
    """ipstats.resource_entry of a rid key plus its layer and by_category (4.1), memoised in
    `cache` (one per run)."""
    e = cache.get(key)
    if e is None:
        from .ipstats import resource_entry
        e = dict(resource_entry(key))
        e["layer"] = _LAYER_OF.get(e["type"], 4)
        e["by_category"] = (e["provider"] or "") not in _KNOWN_PROVIDERS
        cache[key] = e
    return e


def _new_cell() -> list:
    return [0] * RV + [0, 0, 0, [], {}, {}, {}, []]


# ------------------------------------------------------------------------------ FPRINT fold

def cell_add(cells: dict, a, att, fbs0: float, bkt: int) -> None:
    """One ip: session into the address's cells (end of IpAcc.add; fbs0 = the stream's first
    block before this session; bkt = the session's start bucket or -1)."""
    rids = a.resource_ids
    if not rids:
        return
    sp = cells.get(SPECIAL)
    if sp is None:
        sp = cells[SPECIAL] = [0, 0, 0]
    edges = a.edges
    em = getattr(a, "edge_rm", None) or []
    detail = len(em) == len(edges) and all(len(v) >= RV for v in rids.values())
    if not detail:
        sp[2] += 1
    rr = getattr(a, "rid_rules", None) or {}
    fb, s = a.first_block, a.start
    keys = [k for k in sorted(rids) if k != OTHER]     # bit i of edge_rm = keys[i]
    cl = []
    for k in keys:
        v = pad_rid(rids[k])
        c = cells.get(k)
        if c is None:
            c = cells[k] = _new_cell()
        cl.append(c)
        for i in range(R_FIRST):
            c[i] += v[i]
        if v[R_FIRST] and (not c[R_FIRST] or v[R_FIRST] < c[R_FIRST]):
            c[R_FIRST] = v[R_FIRST]
        if v[R_LAST] > c[R_LAST]:
            c[R_LAST] = v[R_LAST]
        c[R_IOC] += v[R_IOC]
        c[R_IOCQ] += v[R_IOCQ]
        if not detail:
            c[C_PART] += 1
        # success after the ADDRESS's first block (IpAcc.add branches)
        if fbs0 == 0.0:
            if fb > 0:
                c[C_SAB] += v[R_OAB]
        elif s > fbs0:
            c[C_SAB] += v[R_OK]
        elif fb > 0:
            c[C_SAB] += v[R_OAB]
        if bkt >= 0:
            c[C_BK][bkt] = c[C_BK].get(bkt, 0) + v[R_REQ]
        if att:
            m = c[C_ATT].get(att)
            if m is None:
                c[C_ATT][att] = [v[R_REQ], v[R_OK]]
            else:
                m[0] += v[R_REQ]
                m[1] += v[R_OK]
        for lab, n in (rr.get(k) or {}).items():
            sp[1] += cap_put(c[C_RULES], lab, n, ASSETS_RULES_KEYS)
    # the rule hits REDUCE's per-session label cap dropped (aggregate.RULES_OVER)
    sp[1] += (rr.get(SPECIAL) or {}).get("hits", 0)
    if OTHER in rids:
        sp[0] += rids[OTHER][R_REQ]
    if detail:
        for i, ed in enumerate(edges):
            m = em[i]
            if not m:
                continue
            ph = None
            if not ed.static and ed.host != OTHER:
                ph = path_hash(f"{ed.host}|{ed.method} {ed.route}")
            j = 0
            while m:
                if m & 1:
                    c = cl[j]
                    if ph is not None:
                        kmv_add(c[C_KMV], ph)
                    if ed.host != OTHER:
                        small_put(c[C_HOSTS], ed.host)
                j += 1
                m >>= 1
        # COR-003 waf_then_success, scoped to the resources of its ok edges (4.2)
        for w in (a.waf_then_success or ()):
            mm = 0
            for i, ed in enumerate(edges):
                if ed.host == w["ok_on"] and ed.route == w["route"] and ed.ok > 0:
                    mm |= em[i]
            j = 0
            while mm:
                if mm & 1:
                    cl[j][C_W2S] += 1
                j += 1
                mm >>= 1


def cell_merge(c: list, o: list) -> int:
    """o into c; returns the rule hits the label cap dropped."""
    for i in range(R_FIRST):
        c[i] += o[i]
    if o[R_FIRST] and (not c[R_FIRST] or o[R_FIRST] < c[R_FIRST]):
        c[R_FIRST] = o[R_FIRST]
    if o[R_LAST] > c[R_LAST]:
        c[R_LAST] = o[R_LAST]
    for i in (R_IOC, R_IOCQ, C_SAB, C_W2S, C_PART):
        c[i] += o[i]
    if c[C_KMV] is None or o[C_KMV] is None:
        c[C_KMV] = None
    else:
        kmv_union(c[C_KMV], o[C_KMV])
    for b, n in o[C_BK].items():
        c[C_BK][b] = c[C_BK].get(b, 0) + n
    for aid, (r, ok) in o[C_ATT].items():
        m = c[C_ATT].setdefault(aid, [0, 0])
        m[0] += r
        m[1] += ok
    over = 0
    for lab, n in o[C_RULES].items():
        over += cap_put(c[C_RULES], lab, n, ASSETS_RULES_KEYS)
    for h in o[C_HOSTS]:
        small_put(c[C_HOSTS], h)
    return over


def copy_cell(c: list) -> list:
    x = list(c)
    x[C_KMV] = list(c[C_KMV]) if c[C_KMV] is not None else None
    x[C_BK] = dict(c[C_BK])
    x[C_ATT] = {a: list(m) for a, m in c[C_ATT].items()}
    x[C_RULES] = dict(c[C_RULES])
    x[C_HOSTS] = list(c[C_HOSTS])
    return x


def cells_merge(cells: dict, o: dict) -> None:
    for k, x in o.items():
        if k == SPECIAL:
            sp = cells.setdefault(SPECIAL, [0, 0, 0])
            for i in range(3):
                sp[i] += x[i]
        elif k in cells:
            over = cell_merge(cells[k], x)
            if over:
                cells.setdefault(SPECIAL, [0, 0, 0])[1] += over
        else:
            cells[k] = copy_cell(x)


def thin_rid_add(m: dict, rids: dict) -> None:
    """Thin tally T_RID: {key: [requests, blocked]}, the ASSETS_THIN_RIDS smallest keys;
    requests of dropped keys and of (other) under OTHER (outside the cap)."""
    for k, v in rids.items():
        if k != OTHER:
            cur = m.get(k)
            if cur is not None:
                cur[0] += v[R_REQ]
                cur[1] += v[R_BLK]
                continue
            if len(m) - (OTHER in m) < ASSETS_THIN_RIDS:
                m[k] = [v[R_REQ], v[R_BLK]]
                continue
            big = max(x for x in m if x != OTHER)
            if k < big:
                o = m.pop(big)
                m[k] = [v[R_REQ], v[R_BLK]]
                v = [o[0], o[1]]
        x = m.setdefault(OTHER, [0, 0])
        x[0] += v[R_REQ] if len(v) > 2 else v[0]
        x[1] += v[R_BLK] if len(v) > 2 else v[1]


def thin_rid_merge(m: dict, o) -> None:
    items = o.items() if isinstance(o, dict) else o
    for k, v in items:
        if k == OTHER:
            x = m.setdefault(OTHER, [0, 0])
            x[0] += v[0]
            x[1] += v[1]
        else:
            thin_rid_add(m, {k: [v[0], v[1]] + [0] * (RV - 2)})


# ------------------------------------------------------------------------------ outcome

def outcome_of(c: list, flagged, cisa_on: bool, virtual: bool = False) -> tuple[int, int]:
    """(tier 0 none / 1 seen / 2 denied / 3 got through, flags) of one cell (4.2)."""
    f = 0
    if c[C_W2S] > 0:
        f |= F_W2S
    if flagged and c[C_ATT]:
        for aid, (_r, ok) in c[C_ATT].items():
            if aid in flagged:
                f |= F_ATT
                if ok > 0:
                    f |= F_ATT_OK
    if cisa_on:
        if c[R_IOCQ] > 0:
            f |= F_CISA
        elif c[R_IOC] > 0:
            f |= F_CISA_WEAK
    if c[R_BLK] > 0:
        f |= F_BLOCK
    if c[R_4013] > 0:
        f |= F_AUTH
    if c[R_WDET] > 0:
        f |= F_DETECT
    if c[C_SAB] > 0:
        f |= F_SAB
    if c[R_JOIN] > 0:
        f |= F_JOINED
    if c[R_REQ] > 0 and 10 * c[R_5XX] > c[R_REQ]:
        f |= F_5XX
    if c[C_PART] > 0:
        f |= F_PARTIAL
    if virtual:
        f |= F_VIRTUAL
    if f & _RED:
        o = 3
    elif f & _AMBER:
        o = 2
    else:
        o = 1 if c[R_REQ] > 0 else 0
    if o == 3 and (virtual or c[C_PART] > 0):
        o = 2
    return o, f


def virtual_cell(fd: list) -> list | None:
    """The "WAF on <profile>" cell of a Front Door cell: what the WAF judged (4.4)."""
    n = fd[R_BLK] + fd[R_WDET]
    if n <= 0:
        return None
    c = _new_cell()
    c[R_REQ] = n
    c[R_BLK] = fd[R_BLK]
    c[R_WDET] = fd[R_WDET]
    c[R_4013] = fd[R_BLK]
    c[C_SAB] = fd[C_SAB]
    c[C_PART] = fd[C_PART]
    c[R_FIRST], c[R_LAST] = fd[R_FIRST], fd[R_LAST]
    c[C_RULES] = dict(fd[C_RULES])
    c[C_HOSTS] = list(fd[C_HOSTS])
    c[C_KMV] = None
    return c


def vkey(fd_key: str) -> str:
    return "waf@" + fd_key


# ------------------------------------------------------------------------------ parent

_POP_SUMS = ("ips", "thin_ips", "anom", "req", "blk", "ok", "join", "wdet", "s4013", "ips_blk",
             "sab", "sab_ips", "w2s_ips", "cisa_ips", "through_na", "part")


class _Pop:
    __slots__ = _POP_SUMS + ("kmv", "oc", "series")

    def __init__(self, nb: int) -> None:
        for f in _POP_SUMS:
            setattr(self, f, 0)
        self.kmv: list | None = []
        self.oc = [0, 0, 0]
        self.series = [0] * nb


class AssetPop:
    """Per-resource population over every address with engagement (parent stream, 5)."""

    def __init__(self, nb: int, cisa_on: bool, data_waf: bool) -> None:
        self.entries: dict = {}             # rid key -> entry()
        self.nb = nb
        self.cisa_on = cisa_on
        self.data_waf = data_waf
        self.pop: dict[str, _Pop] = {}
        self.vpop: dict[str, _Pop] = {}
        self.n_ips = 0
        self.n_thin = 0
        self.n_anom = 0
        self.dropped = {"resources_over": 0, "rid_other_requests": 0, "rules_over": 0,
                        "partial_sessions": 0, "thin_no_resource": 0}
        self.over: set = set()              # keys beyond ASSETS_POP_MAX (refused or evicted)
        self.mx: dict = {}                  # id(pop dict) -> its largest key while it is full

    def _get(self, d: dict, k: str) -> _Pop | None:
        """The population of key k; the ASSETS_POP_MAX smallest keys are kept, so the kept set
        and `over` (every other key, counted once) do not depend on the arrival order."""
        p = d.get(k)
        if p is None:
            if len(d) >= ASSETS_POP_MAX:
                m = self.mx.get(id(d))
                if m is None:
                    m = max(d)
                if k > m:
                    self.over.add(k)
                    self.mx[id(d)] = m
                    self.dropped["resources_over"] = len(self.over)
                    return None
                del d[m]
                self.over.add(m)
                self.dropped["resources_over"] = len(self.over)
                self.mx[id(d)] = None
            p = d[k] = _Pop(self.nb)
            if len(d) >= ASSETS_POP_MAX and self.mx.get(id(d)) is None:
                self.mx[id(d)] = max(d)
        return p

    def _fold(self, p: _Pop, c: list, o: int, f: int, anom: bool, virtual: bool) -> None:
        p.ips += 1
        p.anom += anom
        p.req += c[R_REQ]
        p.blk += c[R_BLK]
        p.ok += c[R_OK]
        p.join += c[R_JOIN]
        p.wdet += c[R_WDET]
        p.s4013 += c[R_4013]
        p.ips_blk += c[R_BLK] > 0
        p.sab += c[C_SAB]
        p.sab_ips += c[C_SAB] > 0
        p.w2s_ips += c[C_W2S] > 0
        p.cisa_ips += (f & F_CISA) > 0
        p.part += c[C_PART] > 0
        if c[C_KMV] is None:
            p.kmv = None
        elif p.kmv is not None:
            kmv_union(p.kmv, c[C_KMV])
        if o:
            p.oc[o - 1] += 1
        if o == 3 and not anom:
            p.through_na += 1
        if anom and not virtual:
            for b, n in c[C_BK].items():
                p.series[b] += n

    def _thin(self, p: _Pop, req: int, blk: int, anom: bool, has_cell: bool,
              cell_blk: int = 0) -> None:
        p.req += req
        p.blk += blk
        if has_cell:
            if blk > 0 and cell_blk <= 0:
                p.ips_blk += 1          # blocked only in its thin sessions
            return
        p.ips += 1
        p.thin_ips += 1
        p.anom += anom
        p.ips_blk += blk > 0
        p.oc[1 if blk > 0 else 0] += 1

    def add(self, addr: str, acc, info, regular: bool = True) -> None:
        """One address of the parent stream (merged IpAcc with its thin tally); `info` is
        its an[] entry (None: not anomalous), `regular`: it has ip: sessions of its own."""
        cells = acc.cells or {}
        th = acc.thin
        trid = th[T_RID] if th is not None and len(th) > T_RID and th[T_RID] else {}
        if isinstance(trid, list):
            trid = {k: v for k, v in trid}
        if not regular and not any(k != OTHER for k in trid):
            self.dropped["thin_no_resource"] += 1
        if not any(k != SPECIAL for k in cells) and not any(k != OTHER for k in trid):
            if OTHER in trid:
                self.dropped["rid_other_requests"] += trid[OTHER][0]
            return
        flagged = info[3] if info else ()
        anom = info is not None
        self.n_ips += 1
        self.n_anom += anom
        if not any(k != SPECIAL for k in cells):
            self.n_thin += 1
        for k, c in cells.items():
            if k == SPECIAL:
                self.dropped["rid_other_requests"] += c[0]
                self.dropped["rules_over"] += c[1]
                self.dropped["partial_sessions"] += c[2]
                continue
            o, f = outcome_of(c, flagged, self.cisa_on)
            p = self._get(self.pop, k)
            if p is not None:
                self._fold(p, c, o, f, anom, False)
            if self.data_waf and entry(k, self.entries)["type"] == "frontdoor":
                vc = virtual_cell(c)
                if vc is not None:
                    vo, vf = outcome_of(vc, (), self.cisa_on, True)
                    vp = self._get(self.vpop, vkey(k))
                    if vp is not None:
                        self._fold(vp, vc, vo, vf, anom, True)
        for k, (req, blk) in trid.items():
            if k == OTHER:
                self.dropped["rid_other_requests"] += req
                continue
            p = self._get(self.pop, k)
            c = cells.get(k)
            if p is not None:
                self._thin(p, req, blk, anom, c is not None, c[R_BLK] if c is not None else 0)
            if self.data_waf and blk > 0 and entry(k, self.entries)["type"] == "frontdoor":
                vp = self._get(self.vpop, vkey(k))
                if vp is not None:
                    hc = c is not None and virtual_cell(c) is not None
                    self._thin(vp, blk, blk, anom, hc, c[R_BLK] if hc else 0)


def _lv(n: int) -> int:
    return int(n).bit_length()


def risk_of(p: _Pop) -> int:
    """Integer only, non-saturating on typical days (5.2)."""
    r = 6 * _lv(p.oc[2]) + 3 * _lv(p.oc[1]) + 2 * _lv(p.anom) + \
        ((30 * p.oc[2]) // p.ips if p.ips else 0) + (10 if p.sab > 0 else 0) + \
        (15 if p.cisa_ips > 0 else 0)
    return min(100, r)


def band_of(r: int) -> str:
    return "high" if r >= 60 else "medium" if r >= 30 else "low" if r > 0 else "none"


def _series(s: list, step: int) -> list:
    if step == 1:
        return list(s)
    return [sum(s[i:i + step]) for i in range(0, len(s), step)]


def _row_out(key, p, layer, kind, folded, e, targeted, step, fd_name="") -> dict:
    virtual = kind == "virtual"
    if e is None:
        e = {"id": None, "name": f"(more {LAYERS[layer]})", "type": LAYERS[layer],
             "provider": None, "subscription": None, "resource_group": None,
             "by_category": False}
    r = risk_of(p)
    if folded or p.kmv is None:
        pe, pex = None, None
    else:
        pe, pex = kmv_est(p.kmv)
    backend = layer in _BACKEND_LAYERS
    return {
        "key": key, "id": e["id"],
        "name": ("WAF on " + fd_name) if virtual else e["name"],
        "type": "waf" if virtual else e["type"], "layer": layer,
        "provider": e["provider"], "subscription": e["subscription"],
        "resource_group": e["resource_group"], "by_category": e["by_category"],
        "virtual": virtual, "waf_only": kind == "waf_only", "folded": folded,
        "ips": None if folded else p.ips, "thin_ips": None if folded else p.thin_ips,
        "anomalous_ips": None if folded else p.anom,
        "requests": p.req, "blocked": p.blk,
        "blocked_share": None if (virtual or backend) else
        (round(p.blk / p.req, 4) if p.req else 0.0),
        "denied_share": round(p.s4013 / p.req, 4) if p.req else 0.0,
        "ips_blocked": None if folded else p.ips_blk, "ok": p.ok, "joined": p.join,
        "waf_detect": p.wdet, "sab": p.sab, "sab_ips": None if folded else p.sab_ips,
        "w2s_ips": None if folded else p.w2s_ips,
        "through_not_anomalous": None if folded else p.through_na,
        "paths": pe, "paths_exact": pex, "partial_ips": p.part,
        "outcome_pairs": list(p.oc), "cisa_ips": p.cisa_ips, "risk": r,
        "band": None if targeted else band_of(r),
        "join_partial": bool(targeted and layer == 3),
        "series": None if virtual else _series(p.series, step)}


def _sum_pop(ps: list, nb: int) -> _Pop:
    x = _Pop(nb)
    x.kmv = None
    for p in ps:
        for f in _POP_SUMS:
            setattr(x, f, getattr(x, f) + getattr(p, f))
        x.oc = [a + b for a, b in zip(x.oc, p.oc)]
        x.series = [a + b for a, b in zip(x.series, p.series)]
    return x


def _resolve(cid: str, merged: dict) -> str:
    seen = set()
    while cid in merged and merged[cid] and cid not in seen:
        seen.add(cid)
        cid = merged[cid]
    return cid


def collapse(cand_camps: dict, merged: dict) -> dict:
    """{ip: campaign} (5.3): merged_into chains resolved; each IP joins its eligible campaign
    with the most assigned members (ties: smallest id); iterated to a fixed point
    (<= ASSETS_CAMP_ITERS rounds); groups left with < 2 members dissolve."""
    cs = {ip: sorted({_resolve(c, merged) for c in v}) for ip, v in cand_camps.items() if v}
    cnt: dict = {}
    for v in cs.values():
        for c in v:
            cnt[c] = cnt.get(c, 0) + 1
    assign: dict = {}
    for _ in range(ASSETS_CAMP_ITERS):
        new = {}
        for ip in sorted(cs):
            el = [c for c in cs[ip] if cnt.get(c, 0) >= 2]
            if el:
                new[ip] = min(el, key=lambda c: (-cnt[c], c))
        cnt2: dict = {}
        for c in new.values():
            cnt2[c] = cnt2.get(c, 0) + 1
        if new == assign:
            break
        assign, cnt = new, cnt2
    sizes: dict = {}
    for c in assign.values():
        sizes[c] = sizes.get(c, 0) + 1
    return {ip: c for ip, c in assign.items() if sizes[c] >= 2}


def build(apop: AssetPop, *, kept: dict, an: dict, rank: dict, camps: dict, merged: dict,
          defs: dict, unit: str, t0: float, nb: int, data_waf: bool, data_cisa: bool,
          targeted: bool, rows_not_kept: int, n_addresses: int,
          cisa_of=None) -> dict:
    from .ipstats import RES_ROW_CAP, mitre_split
    cisa_on = apop.cisa_on
    pop = apop.pop
    step = -(-nb // ASSETS_SERIES_MAX) if nb > ASSETS_SERIES_MAX else 1
    # ---- rows (4.1)
    by_layer: dict[int, list] = {i: [] for i in range(len(LAYERS))}
    for k, p in pop.items():
        e = entry(k, apop.entries)
        by_layer[e["layer"]].append((k, p, "waf_only" if e["layer"] == 1 else "real"))
    n_virtual = 0
    if data_waf:
        for vk, p in apop.vpop.items():
            by_layer[1].append((vk, p, "virtual"))
    rows, row_of, folded_n = [], {}, 0
    for li in range(len(LAYERS)):
        items = sorted(by_layer[li], key=lambda t: (-t[1].anom, -risk_of(t[1]), -t[1].req, t[0]))
        keep, rest = items[:ASSETS_LAYER_ROWS], items[ASSETS_LAYER_ROWS:]
        for k, p, kind in keep:
            if kind == "virtual":
                e = entry(k[4:], apop.entries)
                rows.append(_row_out(k, p, li, kind, 0, e, targeted, step,
                                     e["name"] or e["id"]))
                n_virtual += 1
            else:
                rows.append(_row_out(k, p, li, kind, 0, entry(k, apop.entries), targeted,
                                     step))
            row_of[k] = len(rows) - 1
        if rest:
            folded_n += len(rest)
            ri = len(rows)
            rows.append(_row_out(f"(more):{LAYERS[li]}", _sum_pop([t[1] for t in rest], nb), li,
                                 "folded", len(rest), None, targeted, step))
            for k, _p, _v in rest:
                row_of[k] = ri
    has_virtual_pop = bool(apop.vpop) and data_waf

    def addr_cells(addr: str, flagged) -> dict:
        """{row: [cell, tier, flags, [seen, denied, through] pairs, keys]}: the address's cells
        per shown row. A folded row merges several keys: its tier is the worst of the keys'
        own tiers and its flags their union (each key judged alone, as AssetPop counted its
        outcome_pairs), so "other" stays exact and the result does not depend on key order."""
        out: dict = {}
        for k, c in kept[addr].cells.items():
            if k == SPECIAL:
                continue
            todo = [(k, c, False)]
            if has_virtual_pop and entry(k, apop.entries)["type"] == "frontdoor":
                vc = virtual_cell(c)
                if vc is not None:
                    todo.append((vkey(k), vc, True))
            for kk, cc, virt in todo:
                ri = row_of.get(kk)
                if ri is None:
                    continue
                o, f = outcome_of(cc, flagged, cisa_on, virt)
                x = out.get(ri)
                if x is None:
                    x = out[ri] = [copy_cell(cc), o, f, [0, 0, 0], 0]
                else:
                    cell_merge(x[0], cc)
                    x[1] = max(x[1], o)
                    x[2] |= f
                if o:
                    x[3][o - 1] += 1
                x[4] += 1
        return out

    cand: dict = {}
    ip_rows: dict = {}
    for addr in sorted(kept):
        acc = kept[addr]
        # the rows of an address whose Threat IPs row lists only RES_ROW_CAP resources: the
        # Threat IPs resource filter matches them here (virtual: the Front Door key blocked)
        rids = getattr(acc, "rids", None) or {}
        if len(rids) > RES_ROW_CAP:
            rs = set()
            for k, v in rids.items():
                ri = row_of.get(k)
                if ri is not None and not rows[ri]["folded"]:
                    rs.add(ri)
                if v[1] > 0:
                    ri = row_of.get(vkey(k))
                    if ri is not None and not rows[ri]["folded"]:
                        rs.add(ri)
            if rs:
                ip_rows[addr] = sorted(rs)
        info = an.get(addr)
        flagged = info[3] if info else ()
        cs = addr_cells(addr, flagged)
        if not cs:
            continue
        oc = {ri: (x[1], x[2]) for ri, x in cs.items()}
        cx = cisa_of(acc) if (cisa_of is not None and cisa_on) else None
        cxs = cx["sum"] if cx else None
        cand[addr] = {"cells": cs, "oc": oc, "anom": 1 if info else 0,
                      "worst": max(o for o, _f in oc.values()),
                      "cisa": cisa.RANK.get(cisa.summary_strength(cxs), 0) if cxs else 0,
                      "cattr": 1 if cxs and cxs["roles"][0] > 0 else 0,
                      "sev": rank[addr][0] if addr in rank else acc.maxsev,
                      "anomalies": info[0] if info else 0, "req": acc.req, "sab": acc.sab,
                      "flagged": flagged}
    # ---- campaign collapse (5.3)
    group_of = collapse({a: camps.get(a, ()) for a in cand}, merged)
    members: dict = {}
    for addr in sorted(group_of):
        members.setdefault(group_of[addr], []).append(addr)
    items = []
    for addr, x in cand.items():
        if addr not in group_of:
            items.append({"kind": 0, "key": addr, "ips": [addr], "anom": x["anom"],
                          "worst": x["worst"], "cisa": x["cisa"], "cattr": x["cattr"],
                          "sev": x["sev"], "anomalies": x["anomalies"], "req": x["req"],
                          "sab": x["sab"]})
    for cid, ms in members.items():
        xs = [cand[a] for a in ms]
        items.append({"kind": 1, "key": cid, "ips": ms, "anom": sum(x["anom"] for x in xs),
                      "worst": max(x["worst"] for x in xs), "cisa": max(x["cisa"] for x in xs),
                      "cattr": max(x["cattr"] for x in xs), "sev": max(x["sev"] for x in xs),
                      "anomalies": sum(x["anomalies"] for x in xs),
                      "req": sum(x["req"] for x in xs), "sab": sum(x["sab"] for x in xs)})
    items.sort(key=lambda it: (-min(it["anom"], 1), -it["worst"], -it["cisa"], -it["sev"],
                               -it["anomalies"], -it["req"], it["key"]))
    # ---- columns and cells under the two caps (5.4)
    cols, cells_out, det_out, groups = [], [], [], {}
    cut_items = []
    for it in items:
        if len(cols) >= ASSETS_COLS:
            cut_items.append(it)
            continue
        per_row: dict = {}
        for addr in it["ips"]:
            x = cand[addr]
            for ri, (c, o, f, pairs, nk) in x["cells"].items():
                mit = set()
                for aid in c[C_ATT]:
                    if aid in x["flagged"]:
                        d = defs.get(aid)
                        for m in (d.mitre if d is not None else ()):
                            tid = mitre_split(m)[0]
                            if tid:
                                mit.add(tid)
                cur = per_row.get(ri)
                if cur is None:
                    cur = per_row[ri] = [copy_cell(c), o, f, 0, [0, 0, 0], mit, 0]
                else:
                    cell_merge(cur[0], c)
                    cur[1] = max(cur[1], o)
                    cur[2] |= f
                    cur[5] |= mit
                cur[3] += 1
                for j in range(3):
                    cur[4][j] += pairs[j]
                cur[6] += nk
        if len(cells_out) + len(per_row) > ASSETS_CELLS:
            cut_items.append(it)
            continue
        ci = len(cols)
        if it["kind"] == 1:
            groups[it["key"]] = {"members": len(it["ips"]),
                                 "sample": it["ips"][:ASSETS_GROUP_SAMPLE]}
        worst = 0
        for ri in sorted(per_row):
            c, o, f, nips, oc, mit, nk = per_row[ri]
            worst = max(worst, o)
            if c[C_KMV] is None or (c[C_PART] > 0 and not c[C_KMV]):
                pe = None
            else:
                pe, pex = kmv_est(c[C_KMV])
                if not pex:
                    f |= F_PATHS_EST
            cells_out.append([ri, ci, o, f, c[R_REQ], c[R_BLK], pe, nips])
            d = {}
            for name, i in _DETAIL_SUMS:
                if c[i]:
                    d[name] = c[i]
            if c[C_SAB]:
                d["sab"] = c[C_SAB]
            if c[C_PART]:
                d["partial"] = c[C_PART]
                d["ok"] = None
                d["sab"] = None
            if c[C_W2S]:
                d["w2s"] = c[C_W2S]
            if c[R_FIRST]:
                d["first"] = c[R_FIRST]
            if c[R_LAST]:
                d["last"] = c[R_LAST]
            if nk > 1:
                d["oc"] = oc            # address-resource pairs by tier (several keys or IPs)
            rules = sorted(c[C_RULES].items(), key=lambda kv: (-kv[1], kv[0]))[:ASSETS_RULES]
            if rules:
                d["rules"] = [[k, n] for k, n in rules]
            if len(c[C_RULES]) > ASSETS_RULES:
                d["rules_more"] = len(c[C_RULES]) - ASSETS_RULES
            ms = sorted(mit)
            if ms:
                d["mitre"] = ms[:ASSETS_MITRE]
            if len(ms) > ASSETS_MITRE:
                d["mitre_more"] = len(ms) - ASSETS_MITRE
            if c[C_HOSTS]:
                d["hosts"] = c[C_HOSTS][:ASSETS_HOSTS]
            if len(c[C_HOSTS]) > ASSETS_HOSTS:
                d["hosts_more"] = True
            det_out.append(d)
        cols.append([it["kind"], it["key"], len(it["ips"]), it["anom"], it["sev"], worst,
                     it["cisa"], it["cattr"], it["req"], it["sab"]])
    cells_cut = 0
    for it in cut_items:
        rs = set()
        for addr in it["ips"]:
            rs.update(cand[addr]["cells"])
        cells_cut += len(rs)
    dropped = {"resources_folded": folded_n, "resources_over": apop.dropped["resources_over"],
               "cols_cut": len(cut_items), "cols_cut_ips": sum(len(i["ips"]) for i in cut_items),
               "cells_cut": cells_cut, "rows_not_kept": rows_not_kept,
               "rid_other_requests": apop.dropped["rid_other_requests"],
               "thin_no_resource": apop.dropped["thin_no_resource"], "rules_over": apop.dropped["rules_over"],
               "partial_sessions": apop.dropped["partial_sessions"]}
    reason = None
    if not rows:
        reason = "no_addresses" if n_addresses == 0 else "no_resource_ids"
    any_anom = any(c[3] > 0 for c in cols)
    out = {
        "version": ASSETS_VERSION, "unit": unit, "t0": t0, "buckets": nb, "series_step": step,
        "detail": apop.dropped["partial_sessions"] == 0, "targeted": bool(targeted),
        "partial": ["campaign", "origin_join", "waf_then_success"] if targeted else [],
        "reason": reason,
        "data": {"waf": bool(data_waf), "cisa": bool(data_cisa)},
        "defaults": {"anomalous_only": bool(any_anom and not targeted)},
        "caps": {"layer_rows": ASSETS_LAYER_ROWS, "cols": ASSETS_COLS, "cells": ASSETS_CELLS,
                 "kmv": ASSETS_KMV, "rules": ASSETS_RULES, "mitre": ASSETS_MITRE,
                 "hosts": ASSETS_HOSTS, "series": ASSETS_SERIES_MAX},
        "layers": list(LAYERS),
        "totals": {"resources": len(pop), "rows": len(rows), "ips": apop.n_ips,
                   "thin_ips": apop.n_thin, "anomalous_ips": apop.n_anom,
                   "virtual_waf": n_virtual, "candidates": len(cand), "columns": len(items)},
        "rows": rows,
        "cols": {"fields": COL_FIELDS, "data": cols},
        "groups": groups,
        "cells": {"fields": CELL_FIELDS, "data": cells_out, "detail": det_out},
        "ip_rows": ip_rows,
        "dropped": dropped,
    }
    log.info("assets: %d rows of %d resources (%d folded), %d of %d columns (%d cut, %d cells "
             "cut), %d requests under (other) ids, %d partial sessions", len(rows),
             len(pop) + n_virtual, folded_n, len(cols), len(items), len(cut_items), cells_cut,
             dropped["rid_other_requests"], dropped["partial_sessions"])
    return out
