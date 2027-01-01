"""The run-level ARTEX marks: per-session accumulation, partition partials, the extras marks
stream and ``report.artex`` (design 0.1.7 sections 6.3-6.6, 7.3-7.6 with review R2, R3, R6,
R22-R26, R28).

Everything here is **descriptive**: nothing feeds a signal, score, verdict, attack tier,
campaign key or membership, High-fidelity family or AI state. A shown worker ID is a lead
("worker-ID-like token; lead, not attribution"), at most ``strong`` by corroboration of its own
kind; a name token is client-written text. Absence is never "not ARTEX": an empty block says
which sources were not in the run.

Flow (one code path for the CLI, ``ir run`` and the JS twin in stage E):

* ``MAcc`` (per open session, lazy): the session's marks -> ``SessionAgg.marks`` (schema 3);
  a request counts toward a worker only when it is attack-like (R22: a payload marker, a joined
  WAF attack-group match, or a session with an upload or web-shell signal), the rest is kept
  only for the namespace guard;
* ``XMarks`` (per X-REDUCE partition, merged in the parent): extras events that carry marks;
  bare IDs into a bounded map (R24), named events into a bounded stream, odd prefixes (7.6);
* ``PartAcc`` (per detect partition): the sessions' marks, bounded, spilled and merged;
* ``build`` (parent): scores, confidence, the namespace guard, the authorised-tester rule,
  name classes, generic prefixes, per-IP and per-campaign roll-ups.
"""
from __future__ import annotations

from typing import Iterable

from . import marks as M

ARTEX_VERSION = 1
NAMES_MAX = 16                  # name classes per session
LIT_MAX = 8                     # literals per name class
LOOT_MAX = 8                    # loot names per session / worker
SQL_MAX = 16                    # SQL identifiers per session
HOSTS_MAX = 4                   # hosts per worker per session
PART_OCC_MAX = 20000            # kept occurrences per partition (worker, name)
PART_SQL_MAX = 5000
PART_LOOT_MAX = 2000
FAM_MAX = 4096                  # (host, digits) families tracked for the namespace guard
IDS_TRACK_MAX = 65536           # IDs tracked for the client-count guard
X_IDS_MAX = 4096                # extras bare-ID map (R24; counted marks_extra_ids_over)
X_PREFIX_MAX = 4096
NAMES_REPORT_MAX = 64
BY_IP_MAX = 200
GENERIC_MAX = 20
LIST_MAX = 8


def _wbits(flags: int) -> list:
    return [n for b, n in ((M.F_TASK, "task_path"), (M.F_KW, "keyword"), (M.F_LOOT, "loot"))
            if flags & b]


# ------------------------------------------------------------------------- per session

class MAcc:
    """The marks of one open session (lazy: created on the first request with marks)."""
    __slots__ = ("w", "l", "n", "q", "over", "cap")

    def __init__(self, cap: int) -> None:
        self.w: dict = {}
        self.l: list = []
        self.n: dict = {}
        self.q: dict = {}
        self.over = 0
        self.cap = cap

    def add(self, marks: str, ts: float, cat: str, host: str, attack: bool,
            back: str = "") -> None:
        """`back`: the front tier ("afd", "apim", "agw") that forwarded this back-tier row (an
        origin: view of an App Service or Application Gateway row), "" otherwise: the front
        tier's own row is the same request (review F2)."""
        d = _parse(marks)
        fb = M.F_BACK.get(back, 0)
        nb = M.N_BACK.get(back, 0)
        bit = M.SRC_BIT.get("web:" + cat, 0)
        ws = self.w
        for wid, (t, kw) in d["w"].items():
            e = ws.get(wid)
            if e is None:
                if len(ws) >= self.cap:
                    self.over += 1
                    continue
                e = ws[wid] = [0, ts, ts, 0, "", 0, []]
            e[0] += 1
            if ts < e[1]:
                e[1] = ts
            if ts > e[2]:
                e[2] = ts
            e[3] |= ((M.F_TASK if t else 0) | (M.F_KW if kw else 0)
                     | (M.F_ATTACK if attack else 0) | fb)
            if t and not e[4]:
                e[4] = t
            e[5] |= bit
            if host and host not in e[6] and len(e[6]) < HOSTS_MAX:
                e[6].append(host)
        for wid, lh, lp in d["l"]:
            e = ws.get(wid)
            if e is not None:
                e[3] |= M.F_LOOT
            for x in self.l:
                if x[0] == wid and x[1] == lh and x[2] == lp:
                    x[3] += 1
                    break
            else:
                if len(self.l) < LOOT_MAX:
                    self.l.append([wid, lh, lp, 1])
        for k in d["n"]:
            cls, lit = split_name(k)
            e = self.n.get(cls)
            if e is None:
                if len(self.n) >= NAMES_MAX:
                    self.over += 1
                    continue
                e = self.n[cls] = [0, ts, ts, 0, 0, []]
            e[0] += 1
            if ts < e[1]:
                e[1] = ts
            if ts > e[2]:
                e[2] = ts
            e[3] |= bit
            if attack:
                e[4] |= M.N_ATTACK
            e[4] |= nb
            if not lit:
                e[4] |= M.N_WITHHELD
            elif lit not in e[5] and len(e[5]) < LIT_MAX:
                e[5].append(lit)
        for x in d["q"]:
            if x in self.q:
                self.q[x] += 1
            elif len(self.q) < SQL_MAX:
                self.q[x] = 1

    def finish(self, session_attack: bool) -> dict:
        """SessionAgg.marks: {"w": {id: [count, first, last, flags, task, srcmask, hosts]},
        "l": [[id, host, path, count]], "n": {class: [count, first, last, srcmask, flags,
        literals <= LIT_MAX]},
        "q": {ident: count}, "o": over} (empty parts left out)."""
        out: dict = {}
        if self.w:
            if session_attack:
                for e in self.w.values():
                    e[3] |= M.F_ATTACK
            out["w"] = {k: self.w[k] for k in sorted(self.w)}
        if self.l:
            out["l"] = self.l
        if self.n:
            if session_attack:
                for e in self.n.values():
                    e[4] |= M.N_ATTACK
            out["n"] = {k: self.n[k] for k in sorted(self.n)}
        if self.q:
            out["q"] = dict(sorted(self.q.items()))
        if self.over:
            out["o"] = self.over
        return out


_PCACHE: dict = {}


def split_name(key: str) -> tuple[str, str]:
    """(class, literal) of a name key: 'artx_3f9a1c2e' -> ('artx_<hex8>', 'artx_3f9a1c2e');
    '~cls' -> (cls, '') (withheld, R2); '#h~cls' -> (cls, 'h:h') (hashed, R3)."""
    if key[:1] == "~":
        return key[1:], ""
    if key[:1] == "#":
        h, _, cls = key[1:].partition("~")
        return cls, "h:" + h
    return M.name_class(key), key


def _parse(marks: str) -> dict:
    d = _PCACHE.get(marks)
    if d is None:
        if len(_PCACHE) > 8192:
            _PCACHE.clear()
        d = _PCACHE[marks] = M.parse(marks)
    return d


# --------------------------------------------------------------------- extras (X-REDUCE)

class XMarks:
    """The marks of extras events of one X-REDUCE partition (or the whole run, merged):
    stream: named events (task path, loot, keyword, name) as (source, ts, ip, actor, device,
    marks), at most cfg.marks_extra_max (then the first per (marks, device) is kept and the
    rest counted); ids: bare and named worker IDs -> [count, first, last, devices <= 4,
    srcmask] (<= X_IDS_MAX, R24); prefixes: odd prefixes (7.6) -> [count, srcmask, first,
    last, ips <= 4]."""
    __slots__ = ("stream", "ids", "prefixes", "over", "ids_over", "seen", "cap")

    def __init__(self, cap: int) -> None:
        self.stream: list = []
        self.ids: dict = {}
        self.prefixes: dict = {}
        self.over = self.ids_over = 0
        self.seen: set = set()
        self.cap = cap

    def add_event(self, ev) -> None:
        mk = ev.marks
        if not mk:
            return
        d = _parse(mk)
        bit = M.SRC_BIT.get(ev.source, 0)
        for wid in d["w"]:
            self._id(wid, ev.ts, ev.device or ev.ip, bit)
        for p in d["p"]:
            e = self.prefixes.get(p)
            if e is None:
                if len(self.prefixes) >= X_PREFIX_MAX:
                    continue
                e = self.prefixes[p] = [0, 0, ev.ts, ev.ts, []]
            e[0] += 1
            e[1] |= bit
            e[2] = min(e[2], ev.ts)
            e[3] = max(e[3], ev.ts)
            if ev.ip and ev.ip not in e[4] and len(e[4]) < 4:
                e[4].append(ev.ip)
        if M.keep_class(mk) == "mark" or d["n"]:
            self._stream((ev.source, ev.ts, ev.ip, ev.actor, ev.device, mk))

    def _id(self, wid: str, ts: float, dev: str, bit: int, n: int = 1) -> None:
        e = self.ids.get(wid)
        if e is None:
            if len(self.ids) >= X_IDS_MAX:
                self.ids_over += 1
                return
            e = self.ids[wid] = [0, ts, ts, [], 0]
        e[0] += n
        e[1] = min(e[1], ts)
        e[2] = max(e[2], ts)
        if dev and dev not in e[3] and len(e[3]) < 4:
            e[3].append(dev)
        e[4] |= bit

    def _stream(self, t: tuple) -> None:
        if len(self.stream) < self.cap:
            self.stream.append(t)
            return
        k = (t[5], t[4])
        if k in self.seen or len(self.seen) >= self.cap:
            self.over += 1
            return
        self.seen.add(k)
        self.over += 1

    def to_tuple(self) -> tuple:
        return (self.stream, self.ids, self.prefixes, self.over, self.ids_over)

    def merge_tuple(self, t) -> None:
        if not t:
            return
        stream, ids, prefixes, over, ids_over = t
        for x in stream:
            self._stream(tuple(x))
        for wid, e in ids.items():
            c = self.ids.get(wid)
            if c is None:
                if len(self.ids) >= X_IDS_MAX:
                    self.ids_over += 1
                    continue
                self.ids[wid] = [e[0], e[1], e[2], list(e[3]), e[4]]
                continue
            c[0] += e[0]
            c[1] = min(c[1], e[1])
            c[2] = max(c[2], e[2])
            for dv in e[3]:
                if dv not in c[3] and len(c[3]) < 4:
                    c[3].append(dv)
            c[4] |= e[4]
        for p, e in prefixes.items():
            c = self.prefixes.get(p)
            if c is None:
                if len(self.prefixes) >= X_PREFIX_MAX:
                    continue
                self.prefixes[p] = [e[0], e[1], e[2], e[3], list(e[4])]
            else:
                c[0] += e[0]
                c[1] |= e[1]
                c[2] = min(c[2], e[2])
                c[3] = max(c[3], e[3])
                for ip in e[4]:
                    if ip not in c[4] and len(c[4]) < 4:
                        c[4].append(ip)
        self.over += over
        self.ids_over += ids_over


def tap(events: Iterable, acc: "XMarks | None") -> Iterable:
    """The events of an X-REDUCE stream with their marks folded into `acc`; "mark" and
    "mark_id" events stop here (never an episode, never the kill chain)."""
    for ev in events:
        if acc is not None and ev.marks:
            acc.add_event(ev)
        if ev.kind in ("mark", "mark_id"):
            continue
        yield ev


# ---------------------------------------------------------------------- detect partition

def _ndig(wid: str) -> int:
    return len(wid) - 1


class PartAcc:
    """The sessions' marks of one detect partition (bounded; spilled as artex*.run)."""
    __slots__ = ("fam", "idips", "occ", "loot", "names", "sql", "over", "older")

    def __init__(self) -> None:
        self.fam: dict = {}
        self.idips: dict = {}
        self.occ: list = []
        self.loot: list = []
        self.names: list = []
        self.sql: list = []
        self.over = 0
        self.older = 0

    def add(self, entity: str, kind: str, sid: str, marks: dict | None, cfg) -> None:
        if not marks:
            return
        ip = entity[3:].split("|", 1)[0] if kind == "ip" else ""
        nsmax = cfg.worker_ns_max_ids + 1
        for wid, e in (marks.get("w") or {}).items():
            for h in e[6]:
                k = h + "|" + str(_ndig(wid))
                s = self.fam.get(k)
                if s is None:
                    if len(self.fam) >= FAM_MAX:
                        s = None
                    else:
                        s = self.fam[k] = set()
                if s is not None and len(s) < nsmax:
                    s.add(wid)
            if ip:
                s = self.idips.get(wid)
                if s is None and len(self.idips) < IDS_TRACK_MAX:
                    s = self.idips[wid] = set()
                if s is not None and len(s) < cfg.worker_ns_min_ips:
                    s.add(ip)
            elif wid not in self.idips and len(self.idips) < IDS_TRACK_MAX:
                self.idips[wid] = set()
            if not e[3] & (M.F_ATTACK | M.F_TASK | M.F_KW | M.F_LOOT):
                continue
            if len(self.occ) >= PART_OCC_MAX:
                self.over += 1
                continue
            self.occ.append((wid, entity, sid, e[0], e[1], e[2], e[3], e[4], e[5],
                             tuple(e[6])))
        for x in marks.get("l") or ():
            if len(self.loot) < PART_LOOT_MAX:
                self.loot.append((x[0], x[1], x[2], x[3], entity, sid))
        for k, e in (marks.get("n") or {}).items():
            if len(self.names) >= PART_OCC_MAX:
                self.over += 1
                continue
            self.names.append((k, entity, sid, e[0], e[1], e[2], e[3], e[4],
                               tuple(e[5]) if len(e) > 5 else ()))
        for x, n in (marks.get("q") or {}).items():
            if len(self.sql) < PART_SQL_MAX:
                self.sql.append((x, entity, sid, n))

    def to_tuple(self) -> tuple:
        return ({k: sorted(v) for k, v in self.fam.items()},
                {k: sorted(v) for k, v in self.idips.items()},
                self.occ, self.loot, self.names, self.sql, self.over, self.older)

    def merge_tuple(self, t, cfg) -> None:
        fam, idips, occ, loot, names, sql, over, older = t
        nsmax = cfg.worker_ns_max_ids + 1
        for k, v in fam.items():
            s = self.fam.get(k)
            if s is None:
                if len(self.fam) >= FAM_MAX:
                    continue
                s = self.fam[k] = set()
            for x in v:
                if len(s) >= nsmax:
                    break
                s.add(x)
        for k, v in idips.items():
            s = self.idips.get(k)
            if s is None:
                if len(self.idips) >= IDS_TRACK_MAX:
                    continue
                s = self.idips[k] = set()
            for x in v:
                if len(s) >= cfg.worker_ns_min_ips:
                    break
                s.add(x)
        for name, cap, src in (("occ", PART_OCC_MAX * 4, occ), ("loot", PART_LOOT_MAX * 4, loot),
                               ("names", PART_OCC_MAX * 4, names), ("sql", PART_SQL_MAX * 4, sql)):
            dst = getattr(self, name)
            room = cap - len(dst)
            if room < len(src):
                self.over += len(src) - max(room, 0)
            dst.extend(tuple(x) for x in src[:max(room, 0)])
        self.over += over
        self.older += older


# ------------------------------------------------------------------------------ report

def _addr(entity: str) -> str:
    return entity[3:].split("|", 1)[0] if entity.startswith("ip:") else ""


def _kinds(mask: int) -> list:
    return [k for k in M.SRC_KINDS if mask & M.SRC_BIT[k]]


def _push(lst: list, v, cap: int = LIST_MAX) -> None:
    if v and v not in lst and len(lst) < cap:
        lst.append(v)


def _round(x: float) -> float:
    return round(x, 3)


def empty_block(cfg, sources: dict) -> dict:
    return {"version": ARTEX_VERSION, "config": config_echo(cfg), "workers": [], "loot": [],
            "suppressed": {"app_namespace": 0, "not_attack_like": 0, "authorized": 0,
                           "relation_only": 0, "back_tier": 0},
            "names": {"tokens": [], "by_ip": {}, "authorized": [], "benign": [],
                      "caveat": M.CAVEAT},
            "generic": [], "layout": [], "sources": sources, "gaps": list(M.GAPS),
            "caveats": [M.WORKER_LEAD, M.NAME_LEAD, "marks never change a score, verdict, "
                        "tier or campaign", "absence is not evidence"],
            "truncated": 0}


def config_echo(cfg) -> dict:
    return {k: getattr(cfg, k) for k in (
        "worker_show_min", "worker_strong_min", "worker_near", "worker_first_within_s",
        "worker_lifetime_s", "worker_multi_host_s", "worker_ns_max_ids", "worker_ns_min_ips",
        "marks_ids_max", "marks_report_max", "marks_extra_max")}


def sources_block(web: dict, extras_counts: dict, extra_enabled: Iterable[str]) -> dict:
    """{web: {cat: records}, <extra source>: "in_run" | "not_in_run"}: a source not in the
    run is "not_in_run", never 0."""
    out = {"web": {c: int(n) for c, n in sorted(web.items()) if n}}
    for s in M.EXTRA_KINDS:
        out[s] = "in_run" if extras_counts.get(s) else "not_in_run"
    return out


def build(part: PartAcc, x: XMarks | None, cfg, *, window, member_of: dict, sources: dict,
          auth=None) -> tuple[dict, dict, dict]:
    """(report.artex, {ip: ips.rows[].artex}, {campaign id: campaigns[].artex}).
    `member_of`: session id -> campaign id; `auth`: cisa.authorizer(cfg) or None."""
    out = empty_block(cfg, sources)
    span = (window[1] - window[0]) if window else 0.0
    long_run = span >= 3 * cfg.worker_lifetime_s
    if x is None:
        x = XMarks(cfg.marks_extra_max)

    def authorized(ip: str, ts: float) -> bool:
        return bool(auth) and bool(ip) and auth(ip, "", "", ts)

    # ---- back-tier rows (review F2): a forwarded row of an origin: view is the same request
    # as its front tier's row; with a front tier of another kind in the run it is not counted
    # again (no second source, no second host, no doubled count)
    web_in = {k for k, n in ((sources or {}).get("web") or {}).items() if n}
    fb_on = sum(M.F_BACK[k] for k in M.FRONT_KINDS if k in web_in)
    nb_on = sum(M.N_BACK[k] for k in M.FRONT_KINDS if k in web_in)
    back_sids: set = set()
    back_ids: set = set()
    back_n = 0

    # ---- worker candidates: web occurrences
    cand: dict = {}

    def c_of(wid: str) -> dict:
        c = cand.get(wid)
        if c is None:
            c = cand[wid] = {"id": wid, "req": 0, "first": None, "last": None, "flags": 0,
                             "task": "", "mask": 0, "hosts": [], "ips": [], "ents": [],
                             "camps": [], "sight": [], "loot": [], "web": False}
        return c

    def seen(c, first, last, n, flags, task, mask, hosts, ip, camp, kind_key):
        c["req"] += n
        c["first"] = first if c["first"] is None else min(c["first"], first)
        c["last"] = last if c["last"] is None else max(c["last"], last)
        c["flags"] |= flags
        if task and not c["task"]:
            c["task"] = task
        c["mask"] |= mask
        for h in hosts:
            _push(c["hosts"], h)
        _push(c["ips"], ip)
        _push(c["camps"], camp, 4)
        c["sight"].append((kind_key, first))

    for (wid, ent, sid, n, first, last, flags, task, mask, hosts) in part.occ:
        if flags & fb_on:
            back_sids.add(sid)
            back_ids.add(wid)
            back_n += 1
            continue
        c = c_of(wid)
        c["web"] = True
        _push(c["ents"], ent, 64)
        for h in hosts or ("",):
            seen(c, first, last, n, flags, task, mask, (h,) if h else (), _addr(ent),
                 member_of.get(sid), ("web", h))
    for (wid, lh, lp, n, ent, sid) in part.loot:
        if wid in cand and sid not in back_sids:
            for y in cand[wid]["loot"]:
                if y["host"] == lh and y["path"] == lp:
                    y["n"] += n
                    break
            else:
                if len(cand[wid]["loot"]) < LOOT_MAX:
                    cand[wid]["loot"].append({"host": lh, "path": lp, "n": n})
    # ---- namespace guard (web IDs without their own evidence)
    ns_sup = set()
    nsmax = cfg.worker_ns_max_ids
    for wid, c in cand.items():
        if c["flags"] & (M.F_TASK | M.F_KW | M.F_LOOT):
            continue
        big = any(len(part.fam.get(h + "|" + str(_ndig(wid)), ())) > nsmax for h in c["hosts"])
        many = len(part.idips.get(wid, ())) >= cfg.worker_ns_min_ips
        if big or many:
            ns_sup.add(wid)
    # ---- extras: named events add candidates; bare IDs join shown web IDs only (R24)
    layout = []
    for (src, ts, ip, actor, dev, mk) in x.stream:
        d = _parse(mk)
        for wid, (t, kw) in d["w"].items():
            flags = (M.F_TASK if t else 0) | (M.F_KW if kw else 0)
            if any(lw == wid for lw, _, _ in d["l"]):
                flags |= M.F_LOOT
            if not flags:
                continue
            c = c_of(wid)
            seen(c, ts, ts, 1, flags, t, M.SRC_BIT.get(src, 0), (dev,) if dev else (), ip,
                 None, (src, dev or ip))
            if src == "mde_proc" and t and dev:
                _push(layout, {"device": dev, "id": wid,
                               "text": M.HOST_LAYOUT.format(device=dev)}, 16)
        for wid, lh, lp in d["l"]:
            if wid in cand and len(cand[wid]["loot"]) < LOOT_MAX and not any(
                    y["host"] == lh and y["path"] == lp for y in cand[wid]["loot"]):
                cand[wid]["loot"].append({"host": lh, "path": lp, "n": 1})
    for wid, e in x.ids.items():
        c = cand.get(wid)
        if c is None:
            continue
        for k in _kinds(e[4]):
            for dv in e[3] or [""]:
                c["sight"].append(((k, dv), e[1]))
        c["mask"] |= e[4]
        for dv in e[3]:
            _push(c["hosts"], dv)
    # ---- not attack-like (R22): IDs seen only on ordinary requests
    not_attack = sum(1 for wid in part.idips if wid not in cand and wid not in back_ids)
    # ---- score
    near, within = cfg.worker_near, cfg.worker_first_within_s
    live = {w: c for w, c in cand.items() if w not in ns_sup}
    by_link: dict = {}
    for w, c in live.items():
        for ip in c["ips"]:
            by_link.setdefault("i:" + ip, []).append(w)
        for cp in c["camps"]:
            by_link.setdefault("c:" + cp, []).append(w)
    rows = []
    for w, c in live.items():
        reasons, missing = [], []
        score = 0
        if c["flags"] & M.F_TASK:
            score += 3
            reasons.append("task_path")
        if c["flags"] & M.F_KW:
            score += 2
            reasons.append("keyword")
        if c["flags"] & M.F_LOOT:
            # a decoded loot name i<id>_<host>__<path> is as specific as a keyword nearby
            # (review F1); it is not a strong-evidence item
            score += 2
            reasons.append("loot")
        num = int(w[1:])
        peers = set()
        for k in ["i:" + ip for ip in c["ips"]] + ["c:" + cp for cp in c["camps"]]:
            peers.update(by_link.get(k, ()))
        peers.discard(w)
        if any(abs(int(o[1:]) - num) <= near and abs(live[o]["first"] - c["first"]) <= within
               for o in peers):
            score += 1
            reasons.append("near_id")
        keys = {}
        for kk, t in c["sight"]:
            keys.setdefault(kk, t)
        multi = multi_host = False
        ks = list(keys.items())
        for i in range(len(ks)):
            for j in range(i + 1, len(ks)):
                (ka, ta), (kb, tb) = ks[i], ks[j]
                ext = ka[0] != "web" or kb[0] != "web"
                if ext and abs(ta - tb) > within:
                    continue
                multi = True
                if abs(ta - tb) <= cfg.worker_multi_host_s:
                    multi_host = True
        if multi:
            score += 1
            reasons.append("multi_host")
        if not long_run:
            missing.append("short_run")
        elif c["last"] - c["first"] < cfg.worker_lifetime_s:
            score += 1
            reasons.append("short_lifetime")
        rows.append((w, c, score, reasons, missing, multi_host, peers))
    # a worker is shown only with an anchor of its own (review F4): near_id and short_lifetime
    # describe relations and timing, not the token, and a scanner crawling a small i<digits>
    # catalogue earns both on every ID
    anchor = ("task_path", "keyword", "loot", "multi_host")
    relation_only = sum(1 for w, c, s, r, *_ in rows
                        if s >= cfg.worker_show_min and not any(a in r for a in anchor))
    shown = {w for w, c, s, r, *_ in rows
             if s >= cfg.worker_show_min and any(a in r for a in anchor)}
    workers = []
    for w, c, score, reasons, missing, multi_host, peers in rows:
        if w not in shown:
            continue
        concurrent = any(o in shown and live[o]["first"] <= c["last"]
                         and c["first"] <= live[o]["last"] for o in peers)
        ev = [k for k, on in (("multi_host", multi_host), ("concurrent", concurrent),
                              ("task_path", bool(c["flags"] & M.F_TASK)),
                              ("keyword", bool(c["flags"] & M.F_KW))) if on]
        conf = "strong" if len(ev) >= cfg.worker_strong_min else "lead"
        auth_ = bool(c["ips"]) and all(authorized(ip, c["first"]) for ip in c["ips"])
        workers.append({
            "id": w, "score": score, "conf": conf, "reasons": reasons, "evidence": ev,
            "missing": missing, "task": c["task"], "keyword": bool(c["flags"] & M.F_KW),
            "hosts": sorted(c["hosts"])[:LIST_MAX], "sources": _kinds(c["mask"]),
            "ips": sorted(c["ips"])[:LIST_MAX], "campaigns": sorted(c["camps"])[:4],
            "first": _round(c["first"]), "last": _round(c["last"]), "requests": c["req"],
            "loot": c["loot"][:LOOT_MAX], "authorized": "cisa" if auth_ else None,
            "wording": M.WORKER_LEAD})
    workers.sort(key=lambda r: (-r["score"], r["first"], r["id"]))
    if len(workers) > cfg.marks_report_max:
        out["truncated"] = len(workers) - cfg.marks_report_max
        workers = workers[:cfg.marks_report_max]
    out["suppressed"] = {"app_namespace": len(ns_sup), "not_attack_like": not_attack,
                         "authorized": sum(1 for r in workers if r["authorized"]),
                         "relation_only": relation_only, "back_tier": back_n}
    out["workers"] = [r for r in workers if not r["authorized"]]
    out["workers_authorized"] = [r for r in workers if r["authorized"]]
    out["loot"] = [{"id": r["id"], **y} for r in workers for y in r["loot"]][:64]
    out["layout"] = layout
    shown_ids = {r["id"] for r in workers}
    # ---- generic odd prefix (7.6)
    pre: dict = {}

    def p_of(p):
        e = pre.get(p)
        if e is None:
            e = pre[p] = {"prefix": p, "kinds": set(), "examples": [], "ips": [],
                          "first": None, "camps": []}
        return e

    for (ident, ent, sid, n) in part.sql:
        p = M.odd_prefix(ident)
        if p:
            e = p_of(p)
            e["kinds"].add("web:sql")
            _push(e["examples"], ident, 4)
            _push(e["ips"], _addr(ent))
            _push(e["camps"], member_of.get(sid), 4)
    for p, e in x.prefixes.items():
        if p in pre:
            g = pre[p]
            for k in _kinds(e[1]):
                g["kinds"].add(k)
            for ip in e[4]:
                _push(g["ips"], ip)
    generic = []
    for p, e in sorted(pre.items()):
        if len(e["kinds"]) >= 2 and "web:sql" in e["kinds"]:
            auth_ = bool(e["ips"]) and all(authorized(ip, window[0] if window else 0.0)
                                           for ip in e["ips"] if ip)
            generic.append({"prefix": p, "kinds": sorted(e["kinds"]),
                            "examples": e["examples"], "ips": sorted(x_ for x_ in e["ips"] if x_),
                            "conf": "low", "named": p in M.KEYWORDS,
                            "authorized": "cisa" if auth_ else None,
                            "wording": "the same unusual prefix in several source kinds; "
                                       "generic pattern, lower confidence"})
    generic = generic[:GENERIC_MAX]
    out["generic"] = generic
    named_multi = {g["prefix"] for g in generic if g["named"] and not g["authorized"]}
    # ---- names
    toks: dict = {}

    def t_of(cls):
        e = toks.get(cls)
        if e is None:
            e = toks[cls] = {"class": cls, "literals": [], "count": 0, "kinds": set(),
                             "ips": [], "first": None, "last": None, "attack": False,
                             "camps": [], "lit_kinds": {}}
        return e

    def name_seen(cls, lits, n, first, last, mask, attack, ip, camp):
        e = t_of(cls)
        e["count"] += n
        e["first"] = first if e["first"] is None else min(e["first"], first)
        e["last"] = last if e["last"] is None else max(e["last"], last)
        ks = _kinds(mask)
        e["kinds"].update(ks)
        e["attack"] = e["attack"] or attack
        for lit in lits:
            _push(e["literals"], lit)
            if not M.is_bare(lit):
                e["lit_kinds"].setdefault(lit, set()).update(ks)
        _push(e["ips"], ip)
        _push(e["camps"], camp, 4)
        return e

    ip_workers_web: dict = {}
    for r in workers:
        for ip in r["ips"]:
            ip_workers_web.setdefault(ip, set()).update(
                k for k in r["sources"] if k.startswith("web:"))
    for (cls, ent, sid, n, first, last, mask, flags, lits) in part.names:
        if flags & nb_on:
            out["suppressed"]["back_tier"] += 1
            continue
        name_seen(cls, lits, n, first, last, mask, bool(flags & M.N_ATTACK), _addr(ent),
                  member_of.get(sid))
    for (src, ts, ip, actor, dev, mk) in x.stream:
        for key in _parse(mk)["n"]:
            cls, lit = split_name(key)
            name_seen(cls, (lit,) if lit else (), 1, ts, ts, M.SRC_BIT.get(src, 0), True, ip,
                      None)
    tokens, auth_l, benign = [], [], []
    by_ip: dict = {}
    for cls, e in sorted(toks.items()):
        pent = cls.startswith("pentest")
        ips = [ip for ip in e["ips"] if ip]
        auth_ = bool(ips) and all(authorized(ip, e["first"]) for ip in ips)
        with_workers = any(ip in ip_workers_web and (ip_workers_web[ip] & e["kinds"])
                           for ip in ips)
        cross = not pent and any(len(k) >= 2 for k in e["lit_kinds"].values())
        gen = (not pent and not M.is_bare(cls)
               and cls.split("_", 1)[0].split("-", 1)[0] in named_multi)
        why = [w for w, on in (("with_workers", with_workers), ("cross_source", cross),
                               ("odd_prefix", gen)) if on]
        d = {"class": cls, "literals": e["literals"], "count": e["count"],
             "sources": sorted(e["kinds"]), "ips": sorted(ips)[:LIST_MAX],
             "campaigns": sorted(c for c in e["camps"] if c)[:4],
             "first": _round(e["first"]), "last": _round(e["last"]),
             "authorized": "cisa" if auth_ else None, "conf": "strong" if why else "lead",
             "because": why, "wording": M.NAME_LEAD}
        if pent and not auth_:
            d["note"] = M.PENTEST_NOTE
        if auth_:
            d["note"] = M.AUTHORIZED_NOTE
            auth_l.append(d)
        elif pent and not e["attack"]:
            benign.append(d)
        else:
            tokens.append(d)
        if not auth_:
            for ip in ips:
                b = by_ip.setdefault(ip, {"count": 0, "classes": [], "pivot": "ip:" + ip,
                                          "note": M.PIVOT_NOTE})
                b["count"] += e["count"]
                _push(b["classes"], cls)
    tokens.sort(key=lambda d: (0 if d["conf"] == "strong" else 1, -d["count"], d["class"]))
    out["names"] = {"tokens": tokens[:NAMES_REPORT_MAX], "authorized": auth_l[:NAMES_REPORT_MAX],
                    "benign": benign[:NAMES_REPORT_MAX],
                    "by_ip": dict(sorted(by_ip.items(), key=lambda kv: (-kv[1]["count"],
                                                                       kv[0]))[:BY_IP_MAX]),
                    "caveat": M.CAVEAT}
    if len(tokens) > NAMES_REPORT_MAX:
        out["truncated"] += len(tokens) - NAMES_REPORT_MAX
    out["parts_over"] = part.over + x.over
    out["extras_ids_over"] = x.ids_over
    # ---- per IP and per campaign roll-ups
    ip_rows: dict = {}
    for r in out["workers"]:
        for ip in r["ips"]:
            v = ip_rows.setdefault(ip, {"workers": [], "strong": 0, "names": [], "best": "lead"})
            _push(v["workers"], r["id"])
            if r["conf"] == "strong":
                v["strong"] += 1
                v["best"] = "strong"
    for d in tokens:
        for ip in d["ips"]:
            v = ip_rows.setdefault(ip, {"workers": [], "strong": 0, "names": [], "best": "lead"})
            _push(v["names"], d["class"])
            if d["conf"] == "strong":
                v["best"] = "strong"
    camp_rows: dict = {}
    for r in out["workers"]:
        for cp in r["campaigns"]:
            v = camp_rows.setdefault(cp, {"workers": 0, "strong": 0, "names": 0, "generic": 0,
                                          "conf": "lead"})
            v["workers"] += 1
            if r["conf"] == "strong":
                v["strong"] += 1
                v["conf"] = "strong"
    for d in tokens:
        for cp in d["campaigns"]:
            v = camp_rows.setdefault(cp, {"workers": 0, "strong": 0, "names": 0, "generic": 0,
                                          "conf": "lead"})
            v["names"] += 1
            if d["conf"] == "strong":
                v["conf"] = "strong"
    for g in generic:
        for cp in pre[g["prefix"]]["camps"]:
            if cp:
                v = camp_rows.setdefault(cp, {"workers": 0, "strong": 0, "names": 0,
                                              "generic": 0, "conf": "lead"})
                v["generic"] += 1
    _ = shown_ids
    return out, ip_rows, camp_rows


def join_campaign_ips(camp_rows: dict, campaigns: list, ip_rows: dict) -> None:
    """Campaign extras joins by address (6.4 a): a campaign whose member addresses have marks
    (extras sightings included) gets them, when not already counted."""
    for c in campaigns or ():
        cid = c.get("id")
        ips = [ip for ip in (c.get("ips") or ()) if isinstance(ip, str)]
        for ip in ips:
            v = ip_rows.get(ip)
            if v is None or cid in camp_rows:
                continue
            camp_rows[cid] = {"workers": len(v["workers"]), "strong": v["strong"],
                              "names": len(v["names"]), "generic": 0, "conf": v["best"]}


def strip_for_baseline(agg) -> None:
    """Review R6: marks never reach baseline state."""
    if getattr(agg, "marks", None):
        agg.marks = {}


# ------------------------------------------------------------------------------ vectors

def constants() -> dict:
    """The marks grammar and tables for the JS twin (generated/tables.json "marks"): regex
    sources (Python syntax, ASCII; pyre.js converts them), the exclusions, the stop-list, the
    caps and the fixed wording."""
    return {
        "version": ARTEX_VERSION, "marks_version": M.MARKS_VERSION,
        "re": {"worker": M.WORKER_SRC, "task": M.TASK_SRC, "loot": M.LOOT_SRC,
               "name": M.NAME_SRC, "sql": M.SQL_SRC, "gate": M.GATE_SRC, "pct": M.PCT_SRC,
               "spl_gate": M.SPL_GATE_SRC, "chunk": M.CHUNK_SRC, "prefix": M.PREFIX_SRC,
               "secret_param": M.SECRET_PARAM_SRC},
        "excluded_ids": list(M.EXCLUDED_IDS), "keywords": list(M.KEYWORDS),
        "startexp": M.STARTEXP, "prefix_stop": list(M.PREFIX_STOP),
        "src_kinds": list(M.SRC_KINDS),
        "caps": {"memo_max": M.MEMO_MAX, "text_max": M.TEXT_MAX, "token_max": M.TOKEN_MAX,
                 "loot_max": M.LOOT_MAX, "req_marks_max": M.REQ_MARKS_MAX,
                 "req_loot_max": M.REQ_LOOT_MAX, "req_sql_max": M.REQ_SQL_MAX,
                 "query_pairs_max": M.QUERY_PAIRS_MAX, "decode_rounds": M.DECODE_ROUNDS,
                 "names_max": NAMES_MAX, "lit_max": LIT_MAX, "loot_session_max": LOOT_MAX,
                 "sql_max": SQL_MAX, "hosts_max": HOSTS_MAX, "part_occ_max": PART_OCC_MAX,
                 "part_sql_max": PART_SQL_MAX, "part_loot_max": PART_LOOT_MAX,
                 "fam_max": FAM_MAX, "ids_track_max": IDS_TRACK_MAX, "x_ids_max": X_IDS_MAX,
                 "x_prefix_max": X_PREFIX_MAX, "names_report_max": NAMES_REPORT_MAX,
                 "by_ip_max": BY_IP_MAX, "generic_max": GENERIC_MAX, "list_max": LIST_MAX},
        "wording": {"caveat": M.CAVEAT, "worker": M.WORKER_LEAD, "name": M.NAME_LEAD,
                    "pentest": M.PENTEST_NOTE, "authorized": M.AUTHORIZED_NOTE,
                    "pivot": M.PIVOT_NOTE, "layout": M.HOST_LAYOUT},
        "gaps": list(M.GAPS)}


# synthetic, hostile and decoy values only (contoso, documentation ranges, invented IDs)
SCAN_CASES = (
    "/app/data/tasks/7/i314", "C:\\Windows\\Temp\\i329\\artex_relay.log",
    "type C:\\Users\\Public\\i322_web01__C__Users_jdoe__Desktop__notes.txt",
    "/downloads/drivers/I386/readme.txt", "/support/StartExperiencesApp/faq",
    "0x9fa3artx77e2c41b", "i686", "v=i64", "/item/i48213", "/reports/pentest-2026-q4.pdf",
    "1' UNION SELECT 'artx_3f9a1c2e',NULL--", "xY9_artx_k2LmQ0pZ7aa", "abc318", "0xi318f",
    "i0164", "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhcnRleCJ9.c2lnbmF0dXJlX2FydGV4",
    "Ab9C_i123_xYz8Lm", "artx9f2e", "artexpert", "ARTEX-Relay", "artex_drop_12",
    "artex_" + "a" * 20, "x_artex", "start" + "experience" + "artex",
    "3f2504e0-4f89-11d3-9a0c-0305e82c3301/i314", "i314\n", "i314\r\n", "i314\u2028",
    "i314\u0085", "\uff49\uff13\uff11\uff14", "\u017fartex", "artex\u212a", "\u0130314",
    "a\u00a0i314", "\ufeffi314", "i314\x1c", "C__Users_bob__x.txt", "/i12345678",
    "pentest-canary-run", "tasks/0/i99", "\\\\srv\\share\\tasks\\12\\i0042\\out",
    "i322_web01__C__Users__alice__OneDrive - Contoso__a@b.example__x.txt",
    "i322_mac01__Users__alice__eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.sig_x",
)
WEB_CASES = (
    ("/go/click.aspx", "cid=1%27%3BCREATE%20TABLE%20artex_drop_3(c1%20int)--", False, True),
    ("/x", "password=pentest_summer&q=i314", False, False),
    ("/x", "q=i314&q=i315", True, False),
    ("/x", "c=%2569314", False, False),
    ("/item/i48213", "", False, False),
    ("/go/click.aspx", "cid=1%27%3BSELECT%20%2A%20FROM%20zqvault_keys--", False, True),
    ("/f.ashx", "q=C%3A%5CWindows%5CTemp%5Ci329%5Cartex_relay.log", False, False),
    ("/a%252Fi314", "", False, False),
    ("/x", "state=xY9_artx_k2LmQ0pZ7aa&token=artx_3f9a1c2e", False, False),
    ("/a", "x=%61rtex_out&y=%2561rtx_dbg", False, False),
    ("/tasks/7/%69314", "id=%69322%2Fx", False, False),
    ("/login", "password=pentest_hunter&pwd=artx_letmein_now&api_key=artex_sk9f8e7d6c", False,
     False),
    ("/a", "password=i314_web01__zzsecret1&pw=pentest_summer2026&q=i322_web01__C__x.txt", False,
     False),
    ("/a%2", "q=%zz%61", False, False),
)
LOOT_CASES = ("C__Users_bob__x.txt", "C__Users__alice__OneDrive - Contoso__x.docx",
              "Users__alice__Library__a.txt", "home__bob__.ssh__id", "D__data__a@b.example",
              "C__x__eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.sig", "a" * 260)


def vectors() -> dict:
    """generated/marks_vectors.json: scan, web_marks, loot decoding, name classes, prefixes,
    keep classes, and one MAcc -> PartAcc -> build run on hand-made sessions."""
    from .config import Config
    cfg = Config()
    out = {"scan": [[t, [list(map(list, x)) for x in M._scan(t)]] for t in SCAN_CASES],
           "gate": [[t, M.gate(t), M.spl_gate(t)] for t in SCAN_CASES],
           "web": [[list(c), M.web_marks(*c)] for c in WEB_CASES],
           "loot": [[t, M.decode_loot(t)] for t in LOOT_CASES],
           "class": [[t, M.name_class(t)] for t in ("artx_3f9a1c2e", "artex_drop_12",
                                                     "pentest-2026-q4", "artex", "artx_12345678",
                                                     "artex-relay-db", "artx_3F9A1C2E")],
           "secret_class": [[t, M.secret_class(t)] for t in (
               "artx_3f9a1c2e", "artex_drop_12", "pentest-2026-q4", "artex", "artx_letmein_now",
               "artex_sk9f8e7d6c", "pentest-hijack-check")],
           "prefix": [[t, M.odd_prefix(t)] for t in ("zqvault_keys", "users_x", "artex-relay",
                                                      "abc_x", "averyveryverylongprefix_x",
                                                      "Zqvault-Keys", "")],
           "keep": [[t, M.keep_class(t)] for t in ("w:i314", "w:i314!t7", "n:artex", "p:zq",
                                                    "w:i314!k;p:x", "")]}
    out["build"] = _build_case(cfg)
    return out


def _build_case(cfg) -> dict:
    sessions = []
    t0 = 1794689000.0
    reqs = [("ip:203.0.113.77", "s1", [("w:i314!t7", 0, True), ("w:i322;l:i322|web01|C:\\x.txt",
                                                                 30, True),
                                         ("n:artx_3f9a1c2e;w:i329!k", 60, True),
                                         ("q:artex_drop_1", 70, True)]),
            ("ip:198.51.100.10", "s2", [("w:i48213", 5, False)]),
            ("ip:198.51.100.200", "s3", [("n:pentest-2026-q4", 9, False)])]
    part = PartAcc()
    for ent, sid, rs in reqs:
        m = MAcc(cfg.marks_ids_max)
        for mk, dt, att in rs:
            m.add(mk, t0 + dt, "agw", "portal.contoso.test", att)
        d = m.finish(False)
        sessions.append([ent, sid, d])
        part.add(ent, "ip", sid, d, cfg)
    x = XMarks(cfg.marks_extra_max)

    class _E:
        def __init__(self, source, ts, ip, device, marks, kind="mark"):
            self.source, self.ts, self.ip, self.actor, self.device = source, ts, ip, "", device
            self.marks, self.kind = marks, kind
    for e in (_E("mde_proc", t0 + 40, "", "web01", "w:i314!t7"),
              _E("dns", t0 + 90, "10.0.2.20", "", "n:artex-relay;p:artex"),
              _E("aks_audit", t0 + 95, "10.0.3.4", "", "n:artex-relay;p:artex"),
              _E("mde_proc", t0 + 45, "", "web01", "w:i322", "mark_id")):
        x.add_event(e)
    blk, ips, camps = build(part, x, cfg, window=(t0, t0 + 3600),
                            member_of={"s1": "C1"}, sources={"web": {"agw": 7}})
    return {"sessions": sessions, "x": list(x.to_tuple()), "report": blk, "ips": ips,
            "campaigns": camps}
