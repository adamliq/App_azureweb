"""CISA rule indicator matching (DESIGN.md section 26; the browser port is engine/cisa.js).

A compiled table (``webprint.rules``) is matched against the *raw* record, before any
redaction or projection, and only indicator ids leave this module:

* ``Matcher.slot(rec, src)``: the ids of the record's text fields (T / O) and slot-only IP
  fields (S, ``id@a``), clause-filtered, priority-capped at ``max_ids`` and sorted by id number:
  what SPL writes into IR slot f29 (with the table tag, ``Matcher.cell``) and redaction stores
  in the record key ``webprintCisa``;
* ``Matcher.roles(rec, src)``: the IP-field roles of the raw record (``id@a`` attributed,
  ``id@c`` claimed); the engine makes web roles itself after the X-Forwarded-For trust
  (``correlate._ioc_roles``), extra sources take them from the record (``parse_extra``);
* ``merge(slot, roles)``: the item field ``ioc`` (one entry per id, ``@a`` > ``@c`` > mention);
* ``Matcher.info(ioc, src)``: what one request contributes to a session (categories with
  their confidence, roles, clause), from which ``strength`` is computed.

Matching (design 1.6): every field value is folded (ASCII A-Z plus the table's fold_extra:
U+212A KELVIN SIGN -> k, U+017F LONG S -> s, as Splunk's caseless match folds them), a trie
gate over all gated needles is tested per field (a per-value cache for values shorter than
``cache_max_len``), and only on a gate hit are the needle occurrences confirmed with their
modes' boundaries (the occurrences are found by the gate itself, ``_scan``). The same results
come from engine/cisa.js and the generated SPL (``webprint.ir``).
"""
from __future__ import annotations

import ipaddress
import json
import re
from functools import lru_cache
from typing import NamedTuple

from . import rules as _rules

CELL_RE = re.compile(r"^(c\d+)@([0-9a-f]{12})\|(c\d+:\d+(?:@a)?(?:;c\d+:\d+(?:@a)?)*)$")
TAG_RE = re.compile(r"^(c\d+)@([0-9a-f]{12})$")
KEY = "webprintCisa"            # the record key redaction / row_to_record write
KEY_LOWER = "webprintcisa"
TIER = {"high": 0, "medium": 1, "low": 2}
RANK = {"strong": 3, "medium": 2, "weak": 1, "": 0}
STRENGTHS = ("strong", "medium", "weak")
CONF_IDX = {"high": 0, "medium": 1, "low": 2}
WEB = ("afd", "waf", "apim", "app", "agw", "agwf")

_HEX = frozenset("0123456789abcdef")
_DIG = frozenset("0123456789")
_ALNUM = frozenset("0123456789abcdefghijklmnopqrstuvwxyz")
_CLS = {"hash": _HEX, "domain": _ALNUM | {"-"}, "ipv6": _HEX | {":"}, "token": _ALNUM,
        "token_": _ALNUM | {"_"}}
_FOLD = str.maketrans({chr(c): chr(c + 32) for c in range(65, 91)})


def fold(s: str, tr: dict = _FOLD) -> str:
    """ASCII A-Z -> a-z plus the table's fold_extra (`tr`: fold_table(); default none), nothing
    else. fold_extra maps the two non-ASCII letters Splunk's caseless match() folds onto an
    ASCII letter (U+212A KELVIN SIGN -> k, U+017F LONG S -> s; pinned by the docker e2e), so
    every engine folds as the SPL projection does. One character to one: offsets keep."""
    return s.lower() if s.isascii() else s.translate(tr)


def fold_table(extra: dict | None) -> dict:
    """The str.translate table of fold(): ASCII A-Z plus a table's fold_extra."""
    if not extra:
        return _FOLD
    tr = dict(_FOLD)
    for k, v in extra.items():
        if len(k) != 1 or len(v) != 1:
            raise ValueError(f"fold_extra maps one character to one: {k!r} -> {v!r}")
        tr[ord(k)] = v
    return tr


def idnum(x: str) -> int:
    """The number of an id ('c261455:320@a' -> 320)."""
    return int(x.split(":", 1)[1].split("@", 1)[0])


def cell(v) -> str:
    """A field value as matched text: strings verbatim, objects/arrays as compact JSON
    (ensure_ascii off, as Splunk's json_extract writes them), booleans True/False."""
    if v is None:
        return ""
    t = type(v)
    if t is str:
        return v
    if t is bool:
        return "True" if v else "False"
    if t is dict or t is list:
        return splunk_json(json.dumps(v, separators=(",", ":"), ensure_ascii=False))
    return str(v)


_JSON_ESC = re.compile(r"\\(.)|[\u2028\u2029]", re.S)


def _json_esc(m) -> str:
    e = m.group(1)
    if e is None:
        return "\\u%04x" % ord(m.group(0))
    return "\\u0008" if e == "b" else m.group(0)


def splunk_json(s: str) -> str:
    """Compact JSON as Splunk's json_extract writes it: json.dumps(ensure_ascii=False) except
    U+0008 as \\u0008 (not \\b) and U+2028 / U+2029 escaped as \\u2028 / \\u2029 (the only three
    of the characters a docker check compared that differ). An escape's last hex digit then
    sits left of a needle in every engine alike (review F3: Python, the browser and SPL agree)."""
    if "\\b" not in s and "\u2028" not in s and "\u2029" not in s:
        return s
    return _JSON_ESC.sub(_json_esc, s)


def _maybe_json(v):
    if isinstance(v, str) and v[:1] in "[{":
        try:
            return json.loads(v)
        except ValueError:
            return v
    return v


def _ci(d, name_lower: str):
    """The value of the first key equal to name ignoring case, in key order (the IR's mvfind
    over lower-cased json_keys)."""
    if not isinstance(d, dict):
        return None
    for k, x in d.items():
        if type(k) is str and k.lower() == name_lower:
            return x
    return None


def _esc_before(s: str, i: int) -> bool:
    return i >= 3 and s[i - 3] == "%" and s[i - 2] in _HEX and s[i - 1] in _HEX


def bounded(s: str, i: int, j: int, mode: str, lb: bool, rb: bool) -> bool:
    """Is the occurrence s[i:j] of a needle in folded text s bounded for its mode (1.6.3)."""
    if mode == "substring":
        return True
    if mode == "ipv4":
        if i > 0 and not _esc_before(s, i):
            a = s[i - 1]
            if a in _DIG or (a == "." and i >= 2 and s[i - 2] in _DIG):
                return False
        if j < len(s):
            b = s[j]
            if b in _DIG or (b == "." and j + 1 < len(s) and s[j + 1] in _DIG):
                return False
        return True
    cls = _CLS[mode]
    if lb and i > 0 and s[i - 1] in cls and not _esc_before(s, i):
        return False
    if rb and j < len(s) and s[j] in cls:
        return False
    return True


def trie_regex(words) -> str:
    """A trie-factored alternation of literal words (the gate; also generated into SPL)."""
    trie: dict = {}
    for w in words:
        d = trie
        for ch in w:
            d = d.setdefault(ch, {})
        d[""] = {}

    def rx(d):
        alts, opt = [], False
        for ch in sorted(d):
            if ch == "":
                opt = True
                continue
            alts.append(re.escape(ch) + rx(d[ch]))
        if not alts:
            return ""
        if opt:
            return "(?:" + "|".join(alts) + ")?"
        return alts[0] if len(alts) == 1 else "(?:" + "|".join(alts) + ")"
    return rx(trie)


def _groups(words) -> tuple:
    """((trie regex, trie) per first character of `words`, in first-character order)."""
    by: dict[str, list] = {}
    for w in words:
        by.setdefault(w[0], []).append(w)
    return tuple((re.compile(trie_regex(ws)), _needle_trie(ws)) for _, ws in sorted(by.items()))


def _needle_trie(words) -> dict:
    """{char: {...}} with the word itself under the key "" where a word ends."""
    root: dict = {}
    for w in words:
        d = root
        for ch in w:
            d = d.setdefault(ch, {})
        d[""] = w
    return root


def needle_key(n: str):
    return (-len(n), n)


def boundary_mode(ind: dict) -> tuple[str, bool, bool]:
    """(boundary mode, check left, check right) of an indicator: token mode bounds only a side
    whose edge character (of the original value) is in the class; other modes both sides."""
    mode = ind["mode"]
    if mode == "token":
        bm = "token_" if ind["list"] == "keywords_2" else "token"
        v = fold(ind["value"])
        cls = _CLS[bm]
        return bm, v[0] in cls, v[-1] in cls
    return mode, True, True


def merge(slot: str, roles) -> str:
    """The item field: slot ids and role ids, one entry per id (@a > @c > mention), sorted by
    id number."""
    if not roles:
        return slot
    best: dict[str, str] = {}
    for x in (slot.split(";") if slot else []) + list(roles):
        if not x:
            continue
        i, _, r = x.partition("@")
        p = best.get(i)
        if p is None or r == "a" or (r == "c" and p == ""):
            best[i] = r
    return ";".join(i + ("@" + r if r else "") for i, r in
                    sorted(best.items(), key=lambda kv: idnum(kv[0])))


class Info(NamedTuple):
    """What one request (or record) with item field `ioc` contributes (4.1)."""
    cats: tuple            # ((category, conf index 0 high / 1 medium / 2 low), ...) per category
    attributed: bool       # a role @a on a listed address that is not shared egress
    shared: bool           # a role @a on a shared-egress address
    claimed: bool          # a role @c
    clause: str            # "strong" | "medium" | ""
    ids: tuple             # ids (with roles) in priority order (tier, id number)
    strength: str          # of this request alone


class Result(NamedTuple):
    src: str
    slot: str
    roles: tuple
    ioc: str
    strength: str
    clause: str
    attributed: bool
    shared_egress: bool
    claimed: bool
    qualifies: bool


class Matcher:
    """One compiled table."""

    def __init__(self, table: dict) -> None:
        t = self.t = table
        self._ftr = fold_table(t.get("fold_extra"))
        self.prefix = t["prefix"]
        self.digest = t["digest"]
        self.tag = f"{self.prefix}@{self.digest[:12]}"
        # earlier revisions whose stored cells keep their ids (compile.COMPAT_DIGESTS)
        self.compat = frozenset(d[:12] for d in t.get("compat_digests", ()))
        self.max_ids = t["max_ids"]
        self.cache_max = t["cache_max_len"]
        self.ind = {i["id"]: i for i in t["indicators"]}
        self.list_of = {i["id"]: i["list"] for i in t["indicators"]}
        self.clauses = [tuple(c) for c in t["clauses"]]
        self.multi = [c for c in self.clauses if len(c) > 1]
        self.single = frozenset(c[0] for c in self.clauses if len(c) == 1)
        self.anchor = dict(t["anchor"])
        self.host = frozenset(t["host_sources"])
        omin = t["opaque_min_len"]
        entries: dict[str, list] = {}
        gated, opaque, gateless = set(), set(), set()
        for i in t["indicators"]:
            bm, lb, rb = boundary_mode(i)
            for n in i["needles"]:
                entries.setdefault(n, []).append((i["id"], bm, lb, rb))
                (gated if i["gate"] else gateless).add(n)
            if i["gate"] and min(len(n) for n in i["needles"]) >= omin:
                opaque.update(i["needles"])
        self.entries = entries
        self.gated = sorted(gated, key=needle_key)
        self.opaque = sorted(opaque, key=needle_key)
        self.gateless = sorted(gateless, key=needle_key)
        self.gate_src = trie_regex(self.gated)
        self.ogate_src = trie_regex(self.opaque)
        self.gate = re.compile(self.gate_src)
        self.ogate = re.compile(self.ogate_src)
        # the scan (_scan_groups): the needles grouped by first character, one trie regex and
        # one trie per group. A regex whose words share a literal first character is searched
        # by the regex engine's fast literal scan (about 3x the single gate's speed), and
        # each start it finds is walked in the group's trie: work grows with the occurrences,
        # not with one str.find per needle over the whole value (review F4). Same answer as
        # the gate followed by _scan.
        self._ggroups = _groups(self.gated)
        self._ogroups = _groups(self.opaque)
        self.ipset: dict = {}
        for i in t["indicators"]:
            if i["category"] == "ip":
                self.ipset[ipaddress.ip_address(i["value"])] = i["id"]
        v6 = []
        for x in t["ipset"]["v6"]:
            a = ipaddress.ip_address(x)
            v6 += [re.escape(a.compressed), re.escape(a.exploded)]
        alts = [re.escape(x) for x in t["ipset"]["v4"]] + v6
        # [0-9], not \d: Splunk PCRE's \d is ASCII-only, Python's is any Unicode digit (F5)
        self.s_re_src = r"^\[?(" + "|".join(alts) + r")\]?(?::[0-9]+)?$"
        self.s_re = re.compile(self.s_re_src, re.I)
        self.fields = {s: [tuple(f) for f in fs] for s, fs in t["fields"].items()}
        # pre-split field paths: (path, top-level?, first part lower-cased, rest, class, role)
        self._fplan = {}
        for s_, fs in self.fields.items():
            plan = []
            for path, cls, role in fs:
                top = path.startswith("r.")
                parts = (path[2:] if top else path).split(".")
                plan.append((path, top, parts[0].lower(), tuple(parts[1:]), cls, role))
            self._fplan[s_] = plan
        self.h_text = frozenset(t["headers_text"])
        self.h_opaque = frozenset(t["headers_opaque"])
        self._hits = lru_cache(maxsize=65536)(self._field_hits)
        self._ohits = lru_cache(maxsize=65536)(self._ofield_hits)
        self.ip_id = lru_cache(maxsize=65536)(self._ip_id)
        self.info = lru_cache(maxsize=16384)(self._info)
        self.tiers = lru_cache(maxsize=16384)(self._tiers)

    # ------------------------------------------------------------------ the event (2.1)
    def event(self, rec: dict, src: str):
        """(text values, opaque values, [(field, value, role)] IP fields, [values] S fields)."""
        p = rec.get("properties")
        if p is None:
            p = rec.get("Properties")
        p = _maybe_json(p)
        web = src in WEB
        if web:
            if not isinstance(p, dict):
                p = rec
            from .parser import _shape
            shp = _shape(() if p is rec else tuple(rec), tuple(p))
        else:
            if not isinstance(p, dict):
                p = {}
            shp = None
        tx: list = []
        op: list = []
        ips: list = []
        sips: list = []
        lookup = self._lookup
        for path, top, first, rest, cls, role in self._fplan.get(src, ()):
            if path == "@hdr" or path == "@xff":
                h = self._lookup(rec, p, "requestheaders", shp)
                for n, v in _headers(h):
                    if path == "@xff":
                        if n.lower() == "x-forwarded-for":
                            for hop in v.split(","):
                                hop = hop.strip()
                                if hop:
                                    ips.append(("xff", hop, role))
                        continue
                    tx.append(n)
                    ln = n.lower()
                    if v:
                        if ln in self.h_text:
                            tx.append(v)
                        elif ln in self.h_opaque:
                            op.append(v)
                continue
            v = _ci(rec, first) if top else lookup(rec, p, first, shp)
            for k in rest:
                v = _maybe_json(v)
                v = v.get(k) if isinstance(v, dict) else None
            if cls == "T" or cls == "O":
                s = cell(v)
                if s:
                    (tx if cls == "T" else op).append(s)
            elif cls == "I":
                s = cell(v).strip()
                if s:
                    ips.append((path, s, role))
            else:
                s = cell(v).strip()
                if s:
                    sips.append(s)
        return tx, op, ips, sips

    @staticmethod
    def _lookup(rec, p, low: str, shp):
        if shp is not None:                       # web: the parser's own lookup
            pk, tk = shp.get(low, (None, None))
            v = p.get(pk) if pk is not None else None
            if v is None and tk is not None and p is not rec:
                v = rec.get(tk)
            return v
        v = _ci(p, low)
        if v is None:
            v = _ci(rec, low)
        return v

    # ------------------------------------------------------------------- text matching
    def _scan(self, s: str, needles) -> set:
        out: set = set()
        entries = self.entries
        for n in needles:
            k = s.find(n)
            if k < 0:
                continue
            ln = len(n)
            for id_, mode, lb, rb in entries[n]:
                if id_ in out:
                    continue
                j = k
                while j >= 0:
                    if bounded(s, j, j + ln, mode, lb, rb):
                        out.add(id_)
                        break
                    j = s.find(n, j + 1)
        return out

    def _scan_groups(self, s: str, groups) -> set:
        """The ids of every bounded occurrence in s of the needles of `groups` (_groups): for
        each group, each position where one of its needles starts (its regex searched from
        the previous start + 1) is walked in its trie."""
        out: set = set()
        entries = self.entries
        n = len(s)
        for rx, trie in groups:
            mt = rx.search(s)
            while mt is not None:
                p = mt.start()
                d = trie
                k = p
                while k < n:
                    d = d.get(s[k])
                    if d is None:
                        break
                    k += 1
                    w = d.get("")
                    if w is not None:
                        for id_, mode, lb, rb in entries[w]:
                            if id_ not in out and bounded(s, p, k, mode, lb, rb):
                                out.add(id_)
                mt = rx.search(s, p + 1)
        return out

    def _field_hits(self, v: str) -> frozenset:
        return frozenset(self._scan_groups(fold(v, self._ftr), self._ggroups))

    def _ofield_hits(self, v: str) -> frozenset:
        return frozenset(self._scan_groups(fold(v, self._ftr), self._ogroups))

    def text_ids(self, tx, op) -> set:
        """Clause-filtered ids of the text (T) and opaque (O) values of one record."""
        hit: set = set()
        cm = self.cache_max
        for v in tx:
            h = self._hits(v) if len(v) < cm else self._field_hits(v)
            if h:
                hit |= h
        for v in op:
            h = self._ohits(v) if len(v) < cm else self._ofield_hits(v)
            if h:
                hit |= h
        if not hit:
            return hit
        lo = self.list_of
        lists = {lo[i] for i in hit}
        if any(a in lists for a in self.anchor.values()):      # e.g. --noform: test 'session'
            for v in tx:
                hit |= self._scan(fold(v, self._ftr), self.gateless)
            lists = {lo[i] for i in hit}
        ok = set(self.single & lists)
        for c in self.multi:
            if all(x in lists for x in c):
                ok.update(c)
        return {i for i in hit if lo[i] in ok}

    # ---------------------------------------------------------------------- IP fields
    def _ip_id(self, s: str) -> str:
        """The id of a listed address in an IP field ('' when not listed): port, brackets and
        zone stripped, strict parse, IPv4-mapped IPv6 as IPv4 (1.6.7)."""
        s = s.strip()
        if s.startswith("[") and "]" in s:
            s = s[1:s.index("]")]
        elif s.count(":") == 1:
            s = s.split(":")[0]
        s = s.split("%")[0]
        try:
            a = ipaddress.ip_address(s)
        except ValueError:
            return ""
        if a.version == 6 and a.ipv4_mapped:
            a = a.ipv4_mapped
        return self.ipset.get(a, "")

    def s_id(self, s: str) -> str:
        """A slot-only IP field: the anchored regex SPL uses, then the canonical lookup."""
        m = self.s_re.match(s)
        return self._ip_id(m.group(1)) if m else ""

    # -------------------------------------------------------------------- the record
    def clause_of(self, ids) -> str:
        lists = {self.list_of[i.split("@", 1)[0]] for i in ids}
        k12 = "keywords_1" in lists and "keywords_2" in lists
        k37 = all(f"keywords_{k}" in lists for k in range(3, 8))
        if k37:
            return "strong"
        if k12:
            unt = any(self.ind[i.split("@", 1)[0]]["value"] == "UNTRUSTED_OUTPUT" for i in ids)
            return "strong" if unt else "medium"
        return ""

    def conf(self, id_: str, src: str, clause: str) -> str:
        """The confidence of a hit for the source class and the record's clause strength."""
        ind = self.ind[id_]
        lst = ind["list"]
        if lst == "keywords_2":
            return "high" if clause == "strong" else "medium"
        return ind["confidence"]["host" if src in self.host else "web"]

    def _prio(self, id_: str, src: str, clause: str) -> tuple:
        c = self.conf(id_, src, clause)
        lst = self.list_of[id_]
        member = clause == "strong" and lst in ("keywords_1", "keywords_2", "keywords_3",
                                                 "keywords_4", "keywords_5", "keywords_6",
                                                 "keywords_7")
        return (0 if c == "high" or member else TIER[c], idnum(id_))

    def slot_of(self, text: set, sips, src: str) -> str:
        sl: dict[str, str] = {i: "" for i in text}
        for v in sips:
            i = self.s_id(v)
            if i:
                sl[i] = "@a"
        if not sl:
            return ""
        clause = self.clause_of(text) if text else ""
        if len(sl) > self.max_ids:
            kept = sorted(sl, key=lambda i: self._prio(i, src, clause))[:self.max_ids]
        else:
            kept = sl
        return ";".join(i + sl[i] for i in sorted(kept, key=idnum))

    def slot(self, rec: dict, src: str) -> str:
        """The record's slot ids (no tag): text + slot-only IP hits, capped and sorted."""
        tx, op, _, sips = self.event(rec, src)
        return self.slot_of(self.text_ids(tx, op), sips, src)

    def cell(self, rec: dict, src: str) -> str:
        """IR f29 / the record key: '' or '<tag>|<slot>'."""
        s = self.slot(rec, src)
        return self.tag + "|" + s if s else ""

    def roles_of(self, ips) -> list[str]:
        roles: dict[str, str] = {}
        for _, v, role in ips:
            i = self.ip_id(v)
            if i and roles.get(i) != "a":
                roles[i] = role
        return sorted((i + "@" + r for i, r in roles.items()), key=idnum)

    def roles(self, rec: dict, src: str) -> list[str]:
        """Roles of the record's own IP fields (attributed / claimed as 2.1 names them)."""
        return self.roles_of(self.event(rec, src)[2])

    def ipset_hit(self, rec: dict, src: str) -> bool:
        """Any IP field (I or S) of the record matches the anchored IP-set regex SPL uses for
        the extras keep rule (wp_xipset), so raw and IR runs drop the same records."""
        _, _, ips, sips = self.event(rec, src)
        return any(self.s_id(v) for _, v, _ in ips) or any(self.s_id(v) for v in sips)

    # -------------------------------------------------------------------- strength (4.1)
    def _info(self, ioc: str, src: str) -> Info:
        ids = ioc.split(";")
        base = [x.split("@", 1)[0] for x in ids]
        text = [b for b, x in zip(base, ids) if "@" not in x]
        clause = self.clause_of(text) if text else ""
        cats: dict[str, int] = {}
        att = sh = cl = False
        for b, x in zip(base, ids):
            ind = self.ind[b]
            cat = ind["category"]
            if "@" in x:
                if x.endswith("@a"):
                    if ind["shared_egress"]:
                        sh = True
                    else:
                        att = True
                else:
                    cl = True
                c = 2
            elif cat == "ip":
                # a listed address mentioned in text: medium, but a shared-egress address only
                # low (weighted like a claimed one: shown, never an anomaly on its own, egress.py)
                c = 2 if ind["shared_egress"] else 1
            else:
                c = CONF_IDX[self.conf(b, src, clause)]
            if c < cats.get(cat, 3):
                cats[cat] = c
        prio = tuple(sorted(ids, key=lambda x: self._prio(x.split("@", 1)[0], src, clause)))
        ct = tuple(sorted(cats.items()))
        return Info(ct, att, sh, cl, clause, prio, strength_of(ct, clause))

    def _tiers(self, ioc: str, src: str) -> tuple:
        """((id with role, priority key (tier, id number)), ...) of an item field, for the
        order-independent id caps of sessions, rows and episodes (1.6.8)."""
        ids = ioc.split(";")
        text = [x for x in ids if "@" not in x]
        clause = self.clause_of(text) if text else ""
        return tuple((x, self._prio(x.split("@", 1)[0], src, clause)) for x in ids)

    def evaluate(self, rec: dict, src: str) -> Result:
        """Everything for one raw record (tests, vectors, `rules test`)."""
        tx, op, ips, sips = self.event(rec, src)
        text = self.text_ids(tx, op)
        slot = self.slot_of(text, sips, src)
        roles = self.roles_of(ips)
        ioc = merge(slot, roles)
        # strength from the uncapped hits (the cap only drops ids when > max_ids)
        full = merge(";".join(sorted(text, key=idnum)), roles + [
            i + "@a" for i in (self.s_id(v) for v in sips) if i])
        if full:
            inf = self.info(full, src)
            st, att, sh, cl, clause = inf.strength, inf.attributed, inf.shared, inf.claimed, \
                inf.clause
        else:
            st, att, sh, cl, clause = "", False, False, False, ""
        return Result(src, slot, tuple(roles), ioc, st, clause, att, sh, cl,
                      st in ("strong", "medium") or att)

    # ------------------------------------------------------------------- stored keys
    def validate(self, stored) -> tuple[str, str]:
        """A stored key / IR cell -> (slot ids known to this table, status): status '' (ok or
        empty), 'digest' (another table revision: ids ignored), 'bad' (malformed: ignored)."""
        if stored is None or stored == "":
            return "", ""
        if not isinstance(stored, str):
            return "", "bad"
        m = CELL_RE.match(stored)
        if not m:
            return "", "bad"
        if m.group(1) != self.prefix or (m.group(2) != self.digest[:12]
                                         and m.group(2) not in self.compat):
            return "", "digest"
        ids = [x for x in m.group(3).split(";") if x.split("@", 1)[0] in self.ind]
        ids = sorted(dict.fromkeys(ids), key=idnum)
        return ";".join(ids), ""

    def describe(self, id_: str, src: str = "afd") -> dict:
        ind = self.ind[id_.split("@", 1)[0]]
        return {"id": ind["id"], "list": ind["list"], "category": ind["category"],
                "confidence": dict(ind["confidence"]), "value": ind["value"],
                "mode": ind["mode"], "shared_egress": ind["shared_egress"]}

    def meta(self) -> dict:
        """report.cisa.tables[] entry (11.5)."""
        t = self.t
        r = t["rule"]
        cats: dict[str, int] = {}
        for i in t["indicators"]:
            cats[i["category"]] = cats.get(i["category"], 0) + 1
        return {"tag": self.tag, "prefix": self.prefix, "digest": self.digest,
                "rule": {k: r.get(k) for k in ("id", "title", "incident", "tlp", "author",
                                               "date", "modified", "level", "status")},
                "provenance": dict(t["provenance"]), "indicators": len(t["indicators"]),
                "by_category": dict(sorted(cats.items())), "coverage": t["coverage"],
                "not_observable": list(t["not_observable"])}


def strength_of(cats, clause: str) -> str:
    """strong: a high hit, a strong clause, or >= 2 categories with medium hits; medium: a
    medium hit or a medium clause; weak: only low hits (4.1). `cats`: ((category, best conf
    index), ...)."""
    if not cats:
        return ""
    if clause == "strong" or any(c == 0 for _, c in cats):
        return "strong"
    med = sum(1 for _, c in cats if c == 1)
    if med >= 2:
        return "strong"
    if med or clause == "medium":
        return "medium"
    return "weak"


def session_strength(cats: dict, clause: str) -> str:
    """The strength of merged per-category counters {cat: [high, medium, low]}."""
    best = tuple(sorted((c, 0 if v[0] else 1 if v[1] else 2) for c, v in cats.items()
                        if v[0] or v[1] or v[2]))
    return strength_of(best, clause)


def _headers(h) -> list[tuple[str, str]]:
    """APIM requestHeaders (object, JSON text, or [{name, value}] list) -> [(name, value)]."""
    h = _maybe_json(h)
    out = []
    if isinstance(h, dict):
        out = [(str(k), cell(v)) for k, v in h.items()]
    elif isinstance(h, list):
        for x in h:
            if isinstance(x, dict):
                n = x.get("name")
                if n is None:
                    n = x.get("Name")
                if isinstance(n, str):
                    v = x.get("value")
                    if v is None:
                        v = x.get("Value")
                    out.append((n, cell(v)))
    return out


_MATCHERS: dict = {}


def matcher(prefixes) -> Matcher | None:
    """The matcher of cfg.cisa_rules (None when empty). One table is supported per run."""
    key = tuple(prefixes or ())
    if not key:
        return None
    m = _MATCHERS.get(key)
    if m is None:
        if len(key) != 1:
            raise ValueError("exactly one CISA rule table can be enabled (cisa_rules)")
        m = _MATCHERS[key] = Matcher(_rules.table(key[0]))
    return m


def for_cfg(cfg) -> Matcher | None:
    return matcher(getattr(cfg, "cisa_rules", None) or ())


def default() -> Matcher:
    return matcher(_rules.DEFAULT_RULES)


# ------------------------------------------------------------------- parser integration

def suppress_map(entries) -> dict:
    """cfg.cisa_suppress -> {id: frozenset of sources, or None for every source}."""
    out: dict = {}
    for e in entries or ():
        srcs = e.get("sources")
        out[e["id"]] = frozenset(srcs) if srcs else None
    return out


def apply_suppress(ids: str, src: str, sup: dict, stats) -> str:
    """The ids of `ids` ('id[@r];...') that cisa_suppress does not silence for `src`;
    each silenced id is counted in stats['cisa_suppressed']."""
    keep = []
    for x in ids.split(";"):
        b = x.split("@", 1)[0]
        if b in sup and (sup[b] is None or src in sup[b]):
            stats["cisa_suppressed"] += 1
            continue
        keep.append(x)
    return ";".join(keep)


def stored_key(rec: dict):
    """The record's webprintCisa value, None when the key is absent (a raw record)."""
    v = rec.get(KEY)
    if v is None:
        v = rec.get(KEY_LOWER)
    return v


def record_slot(m: Matcher, rec: dict, src: str, stats, sup: dict | None = None) -> str:
    """The slot ids of a record entering the engine (no tag). A record with the key
    webprintCisa (redaction output, IR records) is never matched again: the stored ids are
    validated (a malformed key is counted cisa_bad_key, another table revision
    cisa_stale_key, and their ids are ignored); a raw record is matched (count_hits counts
    the record)."""
    v = stored_key(rec)
    if v is not None:
        ids, st = m.validate(v)
        if st:
            stats["cisa_bad_key" if st == "bad" else "cisa_stale_key"] += 1
    else:
        ids = m.slot(rec, src)
    if ids and sup:
        ids = apply_suppress(ids, src, sup, stats)
    return ids


HIT_PREFIX = "cisa_hit:"        # parse_stats keys cisa_hit:<id>|<src> (moved to report.cisa)


def count_hits(stats, src: str, ioc: str, extra=()) -> None:
    """A record with indicator hits (its ids `ioc` plus `extra` ids, e.g. the listed addresses
    of a web record's IP fields): cisa_records, cisa_records_<src>, and per id
    cisa_hit:<id>|<src> (report.cisa.indicators[].by_source)."""
    if not ioc and not extra:
        return
    ids = {x.split("@", 1)[0] for x in ioc.split(";") if x} if ioc else set()
    ids.update(extra)
    if not ids:
        return
    stats["cisa_records"] += 1
    stats["cisa_records_" + src] += 1
    for i in ids:
        stats[HIT_PREFIX + i + "|" + src] += 1


def item_ip_ids(m: "Matcher", item, sup: dict | None = None) -> list[str]:
    """The listed addresses among a web item's IP fields (client IP, socket IP, every logged
    X-Forwarded-For hop), as ids, without the ids cisa_suppress silences for its category."""
    out = []
    for ip in (item.client_ip, item.socket_ip):
        if ip:
            i = m.ip_id(ip)
            if i:
                out.append(i)
    xff = getattr(item, "xff", "")
    if xff:
        for h in xff.split(","):
            h = h.strip()
            if h:
                i = m.ip_id(h)
                if i:
                    out.append(i)
    if out and sup:
        cat = getattr(item, "category", "waf")
        out = [i for i in out if not (i in sup and (sup[i] is None or cat in sup[i]))]
    return out


SLICE_CATEGORY = "webprint:slice"


def count_slice(m: Matcher | None, rec: dict, stats) -> None:
    """An IR slice's end tag -> cisa_slices_on (the engine's table), _off (the _nocisa
    macros), _untagged (IR v1/v2: text indicators not evaluated) or _stale (another table
    revision: its text ids are ignored)."""
    if m is None:
        return
    v = rec.get(KEY) or ""
    if v == m.tag:
        k = "on"
    elif v == "off":
        k = "off"
    elif TAG_RE.match(v):
        k = "stale"
    else:
        k = "untagged"
    stats["cisa_slices_" + k] += 1


def status(m: Matcher | None, stats) -> str:
    """report.cisa.status from the parse counters (DESIGN.md 26.6)."""
    if m is None:
        return "off"
    g = stats.get if hasattr(stats, "get") else (lambda k, d=0: d)
    if g("cisa_slices_off", 0) and not (g("cisa_slices_on", 0) or g("cisa_slices_stale", 0)
                                         or g("cisa_slices_untagged", 0)):
        return "off"
    why = []
    if g("cisa_slices_off", 0):
        why.append("some IR slices were fetched with the CISA macros off")
    if g("cisa_slices_untagged", 0):
        why.append("text indicators not evaluated (IR v1/v2 slices)")
    if g("cisa_slices_stale", 0) or g("cisa_stale_key", 0):
        why.append(f"indicators from another table revision ignored (engine {m.tag})")
    if g("cisa_bad_key", 0):
        why.append("malformed stored indicator keys ignored")
    return "partial: " + "; ".join(why) if why else "on"


# ------------------------------------------------------------------ engine summaries (4.1)

def _until_ts(v) -> float:
    """cisa_authorized `until` (an ISO date or date-time, UTC when naive) -> epoch seconds;
    inf when absent."""
    if not v:
        return float("inf")
    from datetime import datetime, timezone
    s = str(v).strip()
    if len(s) == 10:
        s += "T23:59:59"
    d = datetime.fromisoformat(s.replace("Z", "+00:00"))
    if d.tzinfo is None:
        d = d.replace(tzinfo=timezone.utc)
    return d.timestamp()


class Authorizer:
    """cfg.cisa_authorized: a request is authorized ARTEX testing when its attributed address
    is in an entry's cidr or its identity (UPN / appId, case-insensitive) equals the entry's
    identity, the entry's ua (if any) occurs in the user agent (case-insensitive), and the
    request is not after the entry's until (4.4)."""

    def __init__(self, entries) -> None:
        self.entries = []
        for e in entries or ():
            net = ipaddress.ip_network(str(e["cidr"]), strict=False) if e.get("cidr") else None
            self.entries.append((net, str(e.get("identity") or "").lower(),
                                 str(e.get("ua") or "").lower(), _until_ts(e.get("until"))))

    def __bool__(self) -> bool:
        return bool(self.entries)

    def __call__(self, ip: str, identity: str, ua: str, ts: float) -> bool:
        a = None
        if ip:
            try:
                a = ipaddress.ip_address(ip.split("%")[0])
                if a.version == 6 and a.ipv4_mapped:
                    a = a.ipv4_mapped
            except ValueError:
                a = None
        idl = (identity or "").lower()
        ual = (ua or "").lower()
        for net, ident, u, until in self.entries:
            if ts > until:
                continue
            if not ((net is not None and a is not None and a.version == net.version
                     and a in net) or (ident and idl == ident)):
                continue
            if u and u not in ual:
                continue
            return True
        return False


_AUTH: dict = {}


def authorizer(cfg) -> Authorizer:
    entries = getattr(cfg, "cisa_authorized", None) or ()
    key = json.dumps(entries, sort_keys=True, default=str)
    a = _AUTH.get(key)
    if a is None:
        if len(_AUTH) > 32:
            _AUTH.clear()
        a = _AUTH[key] = Authorizer(entries)
    return a


SESSION_IDS = 32


class SummaryAcc:
    """The CISA summary of a session (or an episode): per category request counters by
    confidence tier, role request counters, the strongest clause, the ids kept by priority
    (order independent), the hit requests and their time range, authorization (4.1, 11.6).
    ``to_dict`` gives {"cats": {cat: [high, medium, low]}, "roles": [attributed, shared,
    claimed], "clause", "ids" (<= cap, id-number order), "req", "first", "last",
    "authorized"} (authorized: every hit request was authorized)."""

    __slots__ = ("m", "cap", "cats", "roles", "clause", "ids", "req", "first", "last", "auth")

    def __init__(self, m: "Matcher", cap: int = SESSION_IDS) -> None:
        self.m = m
        self.cap = cap
        self.cats: dict = {}
        self.roles = [0, 0, 0]
        self.clause = ""
        self.ids: dict = {}
        self.req = 0
        self.first = self.last = 0.0
        self.auth = True

    def add(self, ioc: str, src: str, ts: float, authorized: bool = False) -> None:
        inf = self.m.info(ioc, src)
        for cat, c in inf.cats:
            v = self.cats.get(cat)
            if v is None:
                v = self.cats[cat] = [0, 0, 0]
            v[c] += 1
        if inf.attributed:
            self.roles[0] += 1
        if inf.shared:
            self.roles[1] += 1
        if inf.claimed:
            self.roles[2] += 1
        if RANK[inf.clause] > RANK[self.clause]:
            self.clause = inf.clause
        ids = self.ids
        for x, k in self.m.tiers(ioc, src):
            ids_add(ids, x, k)
        if len(ids) > 4 * self.cap:
            self.ids = trim_ids(ids, self.cap)
        if not self.req or ts < self.first:
            self.first = ts
        if not self.req or ts > self.last:
            self.last = ts
        self.req += 1
        if not authorized:
            self.auth = False

    def to_dict(self) -> dict | None:
        if not self.req:
            return None
        return {"cats": {k: list(v) for k, v in sorted(self.cats.items())},
                "roles": list(self.roles), "clause": self.clause,
                "ids": emit_ids(self.ids, self.cap), "req": self.req, "first": self.first,
                "last": self.last, "authorized": self.auth}


def ids_add(ids: dict, x: str, k: tuple) -> None:
    """ids: {base id: [priority key, role]} keeping the best key and role (@a > @c > '')."""
    b, _, r = x.partition("@")
    p = ids.get(b)
    if p is None:
        ids[b] = [k, r]
        return
    if k < p[0]:
        p[0] = k
    if r == "a" or (r == "c" and p[1] == ""):
        p[1] = r


def trim_ids(ids: dict, cap: int) -> dict:
    keep = sorted(ids.items(), key=lambda kv: kv[1][0])[:cap]
    return {b: list(v) for b, v in keep}


def emit_ids(ids: dict, cap: int) -> list:
    """The cap best ids by priority key, in id-number order, with their roles."""
    keep = sorted(ids.items(), key=lambda kv: kv[1][0])[:cap]
    return [b + ("@" + v[1] if v[1] else "") for b, v in sorted(keep, key=lambda kv: idnum(kv[0]))]


def merge_summary(a: dict | None, b: dict | None, m: "Matcher", cap: int = SESSION_IDS,
                  idem: bool = False) -> dict | None:
    """Two summaries (to_dict form) merged; ids re-selected by priority from both lists (the
    tier of an id in a list is recomputed without its clause: a strong clause member keeps
    tier 0 only through `clause`). Counters (cats, roles, req) add; with `idem` they take the
    maximum instead, so merging a summary in twice changes nothing (campaigns)."""
    if not a:
        return dict(b) if b else None
    if not b:
        return dict(a)
    op = max if idem else (lambda x, y: x + y)
    cats = {k: list(v) for k, v in a["cats"].items()}
    for k, v in b["cats"].items():
        w = cats.setdefault(k, [0, 0, 0])
        for i in range(3):
            w[i] = op(w[i], v[i])
    clause = a["clause"] if RANK[a["clause"]] >= RANK[b["clause"]] else b["clause"]
    ids: dict = {}
    for x in list(a["ids"]) + list(b["ids"]):
        ids_add(ids, x, id_key(m, x, clause))
    return {"cats": dict(sorted(cats.items())),
            "roles": [op(a["roles"][i], b["roles"][i]) for i in range(3)], "clause": clause,
            "ids": emit_ids(ids, cap), "req": op(a["req"], b["req"]),
            "first": min(a["first"], b["first"]), "last": max(a["last"], b["last"]),
            "authorized": bool(a["authorized"] and b["authorized"])}


def id_key(m: "Matcher", x: str, clause: str) -> tuple:
    """The priority key of a summary id: web confidence (high on a host source only counts as
    high when the summary has the category at high), a strong clause makes list members tier
    0."""
    return m._prio(x.split("@", 1)[0], "afd", clause)


def summary_strength(d: dict | None) -> str:
    return session_strength(d["cats"], d["clause"]) if d else ""


def summary_role(d: dict | None) -> str:
    """'attributed' | 'shared' | 'claimed' | '' (the strongest IP role of a summary)."""
    if not d:
        return ""
    r = d["roles"]
    return "attributed" if r[0] else "shared" if r[1] else "claimed" if r[2] else ""


def qualifies(d: dict | None) -> bool:
    """A summary needs attention (sessionize keep, pattern, Threat IPs keep set): medium or
    strong strength, or an attributed non-shared address."""
    if not d:
        return False
    return summary_strength(d) in ("strong", "medium") or d["roles"][0] > 0


def summary_categories(d: dict | None) -> dict:
    """{category: hit requests} of a summary."""
    if not d:
        return {}
    return {k: v[0] + v[1] + v[2] for k, v in sorted(d["cats"].items())}


def catalogue_refs(d: dict | None) -> list[str]:
    """The CISA catalogue ids a summary evidences (catalogue.CISA_CATEGORY_IDS; ip by role;
    a clause adds CISA-010, or CISA-011 for the keywords_3..7 command-line clause)."""
    if not d:
        return []
    from .catalogue import CISA_CATEGORY_IDS
    out = set()
    for cat in d["cats"]:
        if cat == "ip":
            r = d["roles"]
            if r[0]:
                out.add("CISA-001")
            if r[1] or r[2] or d["cats"]["ip"][1]:
                out.add("CISA-002")
        elif cat in CISA_CATEGORY_IDS:
            out.add(CISA_CATEGORY_IDS[cat])
    if d["clause"]:
        out.add("CISA-011" if d["clause"] == "strong" and "cmdline" in d["cats"] and
                "tool" not in d["cats"] else "CISA-010")
    return sorted(out)


def matcher_of_ids(ids) -> "Matcher | None":
    """The matcher of the table an id list comes from (its prefix), None when unknown."""
    for x in ids or ():
        p = x.split(":", 1)[0]
        try:
            return matcher((p,))
        except (KeyError, ValueError):
            return None
    return None


# --------------------------------------------------------- per-address tallies (11.6)

def ip_new() -> dict:
    """An address's CISA tally over its ip: sessions: the merged summary, sessions by
    strength [strong, medium, weak], authorized sessions, sessions per category, and per id
    [sessions, first, last]."""
    return {"sum": None, "ses": [0, 0, 0], "auth": 0, "cats": {}, "ids": {}}


def ip_add(x: dict, d: dict | None) -> dict:
    """One session summary (SummaryAcc.to_dict) into tally x; returns x."""
    if not d:
        return x
    m = matcher_of_ids(d["ids"])
    x["sum"] = merge_summary(x["sum"], d, m) if m is not None else (x["sum"] or dict(d))
    st = summary_strength(d)
    if st in STRENGTHS:
        x["ses"][STRENGTHS.index(st)] += 1
    if d["authorized"]:
        x["auth"] += 1
    for c in d["cats"]:
        x["cats"][c] = x["cats"].get(c, 0) + 1
    ids = x["ids"]
    for i in d["ids"]:
        b = i.split("@", 1)[0]
        v = ids.get(b)
        if v is None:
            ids[b] = [1, d["first"], d["last"]]
        else:
            v[0] += 1
            v[1] = min(v[1], d["first"])
            v[2] = max(v[2], d["last"])
    return x


def ip_merge(x: dict | None, y: dict | None) -> dict | None:
    """Two tallies of one address (partials, thin) merged."""
    if not y:
        return x
    if not x:
        return {"sum": dict(y["sum"]) if y["sum"] else None, "ses": list(y["ses"]),
                "auth": y["auth"], "cats": dict(y["cats"]),
                "ids": {k: list(v) for k, v in y["ids"].items()}}
    s = y["sum"]
    m = matcher_of_ids(s["ids"]) if s else None
    x["sum"] = merge_summary(x["sum"], s, m) if m is not None else (x["sum"] or s)
    x["ses"] = [a + b for a, b in zip(x["ses"], y["ses"])]
    x["auth"] += y["auth"]
    for c, n in y["cats"].items():
        x["cats"][c] = x["cats"].get(c, 0) + n
    for b, v in y["ids"].items():
        w = x["ids"].get(b)
        if w is None:
            x["ids"][b] = list(v)
        else:
            w[0] += v[0]
            w[1] = min(w[1], v[1])
            w[2] = max(w[2], v[2])
    return x


ROW_IDS = 16


def ip_row(x: dict | None) -> dict | None:
    """report.ips.rows[].cisa of an address's tally (11.6); None without a hit."""
    if not x or not x["sum"]:
        return None
    s = x["sum"]
    m = matcher_of_ids(s["ids"])
    ids: dict = {}
    for i in s["ids"]:
        ids_add(ids, i, id_key(m, i, s["clause"]) if m is not None else (2, idnum(i)))
    shown = emit_ids(ids, ROW_IDS)
    return {"ids": shown, "ids_more": max(0, len(x["ids"]) - len(shown)),
            "categories": summary_categories(s), "strength": summary_strength(s),
            "attributed": s["roles"][0] > 0, "claimed": s["roles"][2] > 0,
            "shared_egress": s["roles"][1] > 0, "authorized": bool(s["authorized"]),
            "requests": s["req"], "first": s["first"], "last": s["last"]}



SOURCES = ("afd", "waf", "apim", "app", "agw", "agwf", "mde_proc", "kv", "aad_audit",
           "aad_signin", "graph")
INDICATORS_MAX = 500

# Categories the client writes into request text (DESIGN.md 13.14): a hit on them alone is
# attack evidence, never attribution of who or what generated the traffic.
CLAIM_CATEGORIES = frozenset({"ua", "string", "tool"})
CLAIM_NOTE = " (client-written indicator: attack evidence, not AI attribution)"


def claim_only(categories) -> bool:
    """True when every category of a hit (a cisa dict's categories or cats) is client-written."""
    return bool(categories) and all(c in CLAIM_CATEGORIES for c in categories)


def indicator_source(category: str, by_source, host) -> str:
    """Who controls the evidence of a report.cisa.indicators entry: host (seen by a host
    source such as Defender), intel (a listed address), infra (a TLS fingerprint the edge
    computed) or claim (text the client wrote)."""
    if any(s in host for s in by_source):
        return "host"
    if category == "ip":
        return "intel"
    if category == "ja4":
        return "infra"
    return "claim"


def report_base(m: "Matcher | None", stats) -> dict:
    """report.cisa (11.5) from the parse counters; the session and address fields of `hits`
    and the indicators' sessions / ips / first / last are filled by ipstats.build
    (fill_indicators). The cisa_hit: counters and cisa_slices_on are taken out of `stats`
    (after the status is derived): a run on complete IR slices and the same run on raw
    records have identical parse_stats."""
    st = status(m, stats)
    stats.pop("cisa_slices_on", None)
    hit_keys = [k for k in list(stats) if k.startswith(HIT_PREFIX)]
    per: dict = {}
    for k in hit_keys:
        i, _, src = k[len(HIT_PREFIX):].partition("|")
        per.setdefault(i, {})[src] = int(stats.pop(k))
    if m is None:
        return {"status": "off", "tables": [], "hits": None, "indicators": []}
    g = stats.get
    hits = {"records": int(g("cisa_records", 0)), "requests": 0,
            "by_source": {s: int(g("cisa_records_" + s, 0)) for s in SOURCES
                          if g("cisa_records_" + s, 0)},
            "by_category": {}, "by_strength": {"strong": 0, "medium": 0, "weak": 0},
            "sessions": 0, "ips": 0, "ips_attributed": 0, "ips_shared_egress": 0,
            "ips_claimed": 0, "extras_events": int(g("cisa_extras_events", 0)),
            "weak_only_sessions": 0, "suppressed": int(g("cisa_suppressed", 0)),
            "authorized_sessions": 0}
    rc = {"status": st, "tables": [m.meta()], "hits": hits, "indicators": []}
    rc["_per_source"] = per
    fill_indicators(rc, m, {})
    return rc


def fill_indicators(rc: dict, m: "Matcher", ids: dict) -> None:
    """report.cisa.indicators: every hit id (parse counters by source, session ids with
    [sessions, ips, first, last], the table's shared_egress flag) in id-number order,
    <= INDICATORS_MAX."""
    per = rc.get("_per_source") or {}
    keys = set(per) | {i for i in ids if i in m.ind}
    out = []
    for i in sorted(keys, key=idnum)[:INDICATORS_MAX]:
        ind = m.ind.get(i)
        if ind is None:
            continue
        v = ids.get(i)
        bs = dict(sorted((per.get(i) or {}).items()))
        out.append({"id": i, "list": ind["list"], "category": ind["category"],
                    "confidence": dict(ind["confidence"]), "value": ind["value"],
                    "by_source": bs, "source": indicator_source(ind["category"], bs, m.host),
                    "sessions": v[0] if v else 0, "ips": v[1] if v else 0,
                    "first": v[2] if v else None, "last": v[3] if v else None,
                    "shared_egress": bool(ind["shared_egress"])})
    rc["indicators"] = out


def report_final(rc: dict) -> dict:
    """Drops the private fields of report_base."""
    rc.pop("_per_source", None)
    return rc


def anomaly_cisa(d: dict) -> dict:
    """anomaly.cisa (4.6) of a session summary; `corroborated` is set by the engine
    (analyst.cisa_corroborated) once patterns and campaigns are known."""
    tables = sorted({x.split(":", 1)[0] for x in d["ids"]})
    out = {"tables": tables, "ids": list(d["ids"]), "categories": summary_categories(d),
           "strength": summary_strength(d), "ip": summary_role(d), "clause": d["clause"],
           "corroborated": False, "authorized": bool(d["authorized"])}
    ja4 = category_confidence(d["cats"].get("ja4"))
    if ja4:
        # the JA4 hits' own confidence (classification D.3 (d)); `strength` is session-wide
        # and can come from client-written hits
        out["ja4_confidence"] = ja4
    return out


def category_confidence(v) -> str:
    """'high' | 'medium' | 'low' | '' of one category's [high, medium, low] hit counters."""
    if not v:
        return ""
    return "high" if v[0] else "medium" if v[1] else "low" if v[2] else ""


def episode_cisa(d: dict | None) -> dict | None:
    """episode.cisa / campaign.cisa (4.5): {ids, categories, strength}, plus the IP role and
    authorization."""
    if not d:
        return None
    out = dict(d)
    out["ids"] = list(d["ids"])
    out["categories"] = summary_categories(d)
    out["strength"] = summary_strength(d)
    out["ip"] = summary_role(d)
    return out


def union_cisa(items, cap: int = SESSION_IDS) -> dict | None:
    """The union of episode / session cisa dicts (summary fields) as an episode_cisa dict:
    campaign.cisa (ids <= 32 by priority). Idempotent (counters take the maximum): a campaign
    re-absorbs its members on every detect, so the same member must not count twice."""
    acc = None
    for d in items:
        if not d:
            continue
        base = {k: d[k] for k in ("cats", "roles", "clause", "ids", "req", "first", "last",
                                  "authorized")}
        m = matcher_of_ids(base["ids"])
        acc = merge_summary(acc, base, m, cap, idem=True) if m is not None else (acc or base)
    return episode_cisa(acc)
