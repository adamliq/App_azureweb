"""The generated SPL of CISA indicator matching (DESIGN.md 26.5; splunk/DESIGN.md 24).

``web_block(m, value)`` / ``extras_block(m, value)`` return the bodies of the macros
``webprint_cisa_web`` / ``webprint_cisa_extras``: eval pipelines over the pre-projection fields
of a record (``webprint_ir_web_pre`` / ``webprint_ir_extras_pre`` have run) that set
``wp_ioc`` to the IR f29 cell (``<tag>|<ids>`` or null) and, for extra sources, ``wp_xipset``
(1 when an IP field is a listed address; the drop guard). The result equals
``cisa.Matcher.cell`` on the raw record (the docker e2e compares them row for row):

1. ``wp_ct`` / ``wp_co``: the text (T) and opaque (O) values joined with a newline (no needle
   contains one, so boundaries at a join are boundaries at a field edge);
2. a gate: trie-factored literal alternations (chunks <= GATE_CHUNK characters) over every
   gated needle on ``wp_ct``, over the >= 16-character needles on ``wp_co``; rows that miss it
   (nearly all) skip the rest (their text is blanked);
3. buckets of <= BUCKET ids (literal alternations); an id's own regex, with its mode's
   boundaries as look-arounds, runs only when its bucket hit;
4. the gate-less list (``session``) runs only when its anchor (``--noform``) hit;
5. clause flags per multi-list clause; ids of an unsatisfied clause are removed; the clause
   strength (``UNTRUSTED_OUTPUT`` -> strong) sets the cap tier of the keywords lists;
6. slot-only IP fields (S): an anchored IP-set regex and a case map to the id, ``@a``;
7. priority cap: keys ``tier*10000+n`` sorted, the first ``max_ids`` kept, re-sorted by id
   number.

Only ASCII case folding happens in Python and the browser; ``match(.., "(?i)..")`` is what
Splunk does (the e2e pins U+212A / U+017F, table ``fold_extra``).
"""
from __future__ import annotations

import ipaddress
import re

GATE_CHUNK = 8000
BUCKET = 32
NL = 'urldecode("%0A")'

_CLASS = {"hash": "0-9a-f", "domain": "0-9a-z\\-", "ipv6": "0-9a-f:", "token": "0-9a-z",
          "token_": "0-9a-z_"}
_ESC_LEFT = "(?<=%[0-9a-f]{2})"


def esc(s: str) -> str:
    """A literal for PCRE: every ASCII character that is not a letter or digit is escaped."""
    return "".join("\\" + c if c.isascii() and not c.isalnum() else c for c in s)


def spl_str(s: str) -> str:
    return '"' + s.replace("\\", "\\\\").replace('"', '\\"') + '"'


def trie(words) -> str:
    t: dict = {}
    for w in words:
        d = t
        for ch in w:
            d = d.setdefault(ch, {})
        d[""] = {}

    def rx(d):
        alts, opt = [], False
        for ch in sorted(d):
            if ch == "":
                opt = True
                continue
            alts.append(esc(ch) + rx(d[ch]))
        if not alts:
            return ""
        if opt:
            return "(?:" + "|".join(alts) + ")?"
        return alts[0] if len(alts) == 1 else "(?:" + "|".join(alts) + ")"
    return rx(t)


def chunks(words, limit: int = GATE_CHUNK) -> list[str]:
    """Trie regexes of consecutive groups of `words` (sorted), each <= limit characters."""
    words = sorted(set(words))
    out: list[str] = []
    cur: list[str] = []
    for w in words:
        if cur and len(trie(cur + [w])) > limit:
            out.append(trie(cur))
            cur = []
        cur.append(w)
    if cur:
        out.append(trie(cur))
    return out


def id_regex(ind: dict, needles) -> str:
    """One indicator: its needles with the mode's boundaries (design 1.6.3)."""
    from .cisa import boundary_mode
    alt = "(?:" + "|".join(esc(n) for n in sorted(needles, key=lambda n: (-len(n), n))) + ")"
    mode, lb, rb = boundary_mode(ind)
    if mode == "substring":
        return alt
    if mode == "ipv4":
        return ("(?:" + _ESC_LEFT + "|(?<![0-9])(?<![0-9]\\.))" + alt + "(?![0-9]|\\.[0-9])")
    c = _CLASS[mode]
    left = "(?:" + _ESC_LEFT + "|(?<![" + c + "]))" if lb else ""
    right = "(?![" + c + "])" if rb else ""
    return left + alt + right


def _alt(nums) -> str:
    return "^(?:" + "|".join(str(n) for n in nums) + ")$"


def _n(id_: str) -> int:
    return int(id_.split(":", 1)[1])


def spl_text(s: str) -> str:
    """An SPL string expression of `s` that keeps macros.conf ASCII: non-ASCII runs are
    urldecode("%XX..") pieces joined with '.' (as ir.py writes the en dash)."""
    parts, cur, asc = [], "", True
    for ch in s:
        a = ch.isascii()
        if cur and a != asc:
            parts.append((asc, cur))
            cur = ""
        asc = a
        cur += ch
    if cur:
        parts.append((asc, cur))
    out = []
    for a, run in parts:
        if a:
            out.append(spl_str(run))
        else:
            out.append('urldecode("' + "".join(f"%{b:02X}" for b in run.encode("utf-8")) + '")')
    return " . ".join(out) if out else '""'


def _match(field: str, rx: str) -> str:
    return f"match({field}, {spl_text('(?i)' + rx)})"


_FIELD = re.compile(r"wp_\w+")


def sval(x: str) -> str:
    """`x` as a string-typed value for mvappend / mvmap: Splunk refuses the JSON type of
    json_extract there ("The arguments to the 'mvappend' function are invalid"); `"" . x` is a
    string and keeps a null. Fields and mvmap()s (already strings) are left as they are."""
    if _FIELD.fullmatch(x) or x.startswith(("mvmap(", '"" . ')):
        return x
    return f'"" . {x}'


def _join(values: list[str]) -> str:
    if not values:
        return '""'
    return f"coalesce(mvjoin({_mv(values)}, {NL}), \"\")"


def _mv(values: list[str]) -> str:
    """mvappend of string-typed values (Splunk refuses a one-argument mvappend, and drops
    JSON-typed arguments without a word)."""
    vs = [sval(v) for v in values]
    return vs[0] if len(vs) == 1 else "mvappend(" + ", ".join(vs) + ")"


def _case(branches: list[tuple[str, str]], default: str = '""') -> str:
    if not branches:
        return default
    return "case(" + ", ".join(f"{c}, {e}" for c, e in branches) + f", true(), {default})"


def _texts(m, value, srcs) -> tuple[str, str]:
    """(wp_ct expression, wp_co expression) over the sources of one macro."""
    tb, ob = [], []
    for s in srcs:
        t, o = [], []
        for path, cls, _ in m.fields[s]:
            if cls not in ("T", "O"):
                continue
            te, oe = value(s, path)
            (t if cls == "T" else o).extend(te)
            o.extend(oe)
        tb.append((f'cat=="{s}"', _join(t)))
        if o:
            ob.append((f'cat=="{s}"', _join(o)))
    return _case(tb), _case(ob)


def core_block(m) -> str:
    """webprint_cisa_core: steps 2-5, shared by the web and the extras block."""
    return " | ".join(_core(m))


def _core(m) -> list[str]:
    """The matching steps after wp_ct / wp_co are set; leaves wp_ioc text ids in wp_h."""
    t = m.t
    ind = {i["id"]: i for i in t["indicators"]}
    gated = [i for i in t["indicators"] if i["gate"]]
    omin = t["opaque_min_len"]
    opaque = [i for i in gated if min(len(n) for n in i["needles"]) >= omin]
    gateless = [i for i in t["indicators"] if not i["gate"]]
    steps = []
    gate = [_match("wp_ct", c) for c in chunks(n for i in gated for n in i["needles"])]
    gate += [_match("wp_co", c) for c in chunks(n for i in opaque for n in i["needles"])]
    steps.append("eval wp_g=if(" + " OR ".join(gate) + ", 1, 0)")
    steps.append('eval wp_ct=if(wp_g==1, wp_ct, ""), wp_co=if(wp_g==1, wp_co, "")')
    # buckets and per-id tests
    tests = []
    bks = []
    for name, field, group in (("b", "wp_ct", gated), ("o", "wp_co", opaque)):
        for k in range(0, len(group), BUCKET):
            grp = group[k:k + BUCKET]
            bn = f"wp_{name}{k // BUCKET:02d}"
            words = [n for i in grp for n in i["needles"]]
            bks.append(f"{bn}=if(wp_g==1 AND {_match(field, trie(words))}, 1, 0)")
            for i in grp:
                tests.append(f'if({bn}==1 AND {_match(field, id_regex(i, i["needles"]))}, '
                             f'"{_n(i["id"])}", null())')
    steps.append("eval " + ", ".join(bks))
    steps.append("eval wp_h=mvdedup(mvappend(" + ", ".join(tests) + "))")
    for i in gateless:                          # 'session': only after its anchor hit
        anchor = m.anchor.get(i["list"])
        aids = [_n(x["id"]) for x in t["indicators"] if x["list"] == anchor]
        steps.append(f'eval wp_h=if(isnotnull(mvfind(wp_h, "{_alt(aids)}")) AND '
                     f'{_match("wp_ct", id_regex(i, i["needles"]))}, '
                     f'mvappend(wp_h, "{_n(i["id"])}"), wp_h)')
    # clauses
    flags = []
    lists_multi = []
    for c in m.multi:
        for lst in c:
            if lst not in lists_multi:
                lists_multi.append(lst)
    fl = {}
    for k, lst in enumerate(lists_multi):
        nums = [_n(x["id"]) for x in t["indicators"] if x["list"] == lst]
        fl[lst] = f"wp_k{k}"
        flags.append(f'wp_k{k}=if(isnotnull(mvfind(wp_h, "{_alt(nums)}")), 1, 0)')
    if flags:
        steps.append("eval " + ", ".join(flags))
        conds = []
        for c in m.multi:
            nums = [_n(x["id"]) for x in t["indicators"] if x["list"] in c]
            ok = " AND ".join(f"{fl[lst]}==1" for lst in c)
            conds.append(f'match(wp_h, "{_alt(nums)}") AND NOT ({ok})')
        steps.append("eval wp_h=mvmap(wp_h, if(" + " OR ".join(conds) + ", null(), wp_h))")
        # clause strength (Matcher.clause_of)
        k37 = [c for c in m.multi if len(c) == 5]
        k12 = [c for c in m.multi if len(c) == 2]
        br = []
        for c in k37:
            br.append((" AND ".join(f"{fl[x]}==1" for x in c), '"strong"'))
        for c in k12:
            both = " AND ".join(f"{fl[x]}==1" for x in c)
            unt = [_n(x["id"]) for x in t["indicators"] if x["value"] == "UNTRUSTED_OUTPUT"]
            br.append((f'{both} AND isnotnull(mvfind(wp_h, "{_alt(unt)}"))', '"strong"'))
            br.append((both, '"medium"'))
        steps.append("eval wp_cs=" + _case(br))
    else:
        steps.append('eval wp_cs=""')
    return steps


def _ip_case(m) -> str:
    """lower(<an address the anchored regex captured>) -> its id number."""
    br = []
    for i in m.t["indicators"]:
        if i["category"] != "ip":
            continue
        a = ipaddress.ip_address(i["value"])
        for sp in sorted({a.compressed, a.exploded} if a.version == 6 else {str(a)}):
            br.append(f'wp_x=="{sp.lower()}", "{_n(i["id"])}a"')
    return "case(" + ", ".join(br) + ")"


def _tiers(m, srcs) -> str:
    """The cap tier of an entry of wp_h ('<n>' or '<n>a'): 0 high (for the source class) or a
    member of a strong clause, 1 medium, 2 low (Matcher._prio)."""
    t = m.t
    klists = ("keywords_1", "keywords_2", "keywords_3", "keywords_4", "keywords_5",
              "keywords_6", "keywords_7")
    kn = [_n(i["id"]) for i in t["indicators"] if i["list"] in klists]

    def static(cls: str) -> tuple[list[int], list[int]]:
        t0, t1 = [], []
        for i in t["indicators"]:
            if i["list"] == "keywords_2":
                c = "medium"                 # high only in a strong clause (handled first)
            else:
                c = i["confidence"][cls]
            (t0 if c == "high" else t1 if c == "medium" else []).append(_n(i["id"]))
        return t0, t1

    def expr(cls: str) -> str:
        t0, t1 = static(cls)
        return (f'case(match(wp_e, "a$"), 2, match(wp_e, "{_alt(t0)}"), 0, '
                f'match(wp_e, "{_alt(t1)}"), 1, true(), 2)')
    host = [s for s in srcs if s in m.host]
    web_e, host_e = expr("web"), expr("host")
    base = web_e if not host else f'if(cat=="{host[0]}", {host_e}, {web_e})' \
        if web_e != host_e else web_e
    return (f'if(wp_cs=="strong" AND match(wp_e, "{_alt(kn)}"), 0, {base})')


def _finish(m, srcs, with_s: bool) -> list[str]:
    steps = []
    if with_s:
        # wp_xs: S-field ids ('<n>a'); a text mention of the same id is dropped (@a wins)
        steps.append('eval wp_h=mvmap(wp_h, if(isnotnull(mvfind(wp_xs, "^" . wp_h . "a$")), '
                     'null(), wp_h))')
        steps.append("eval wp_h=mvappend(wp_h, wp_xs)")
    tier = _tiers(m, srcs).replace("wp_e", "wp_h")
    steps.append(f'eval wp_h=mvmap(wp_h, printf("%05d", ({tier}) * 10000 + '
                 f'tonumber(replace(wp_h, "a$", ""))) . if(match(wp_h, "a$"), "a", ""))')
    steps.append(f"eval wp_h=mvindex(mvsort(wp_h), 0, {m.max_ids - 1})")
    steps.append('eval wp_h=mvsort(mvmap(wp_h, substr(wp_h, 2)))')
    steps.append(f'eval wp_ioc=if(mvcount(wp_h) > 0, "{m.tag}|" . mvjoin(mvmap(wp_h, '
                 f'"{m.prefix}:" . tostring(tonumber(replace(wp_h, "a$", ""))) . '
                 f'if(match(wp_h, "a$"), "@a", "")), ";"), null())')
    return steps


def web_block(m, value) -> str:
    """webprint_cisa_web. value(src, path) -> [SPL expressions] of a T/O field."""
    from .cisa import WEB
    web = [s for s in WEB if s in m.fields]
    ct, co = _texts(m, value, web)
    steps = [f"eval wp_ct={ct}, wp_co={co}", "`webprint_cisa_core`"] + _finish(m, web, False)
    steps.append("fields - wp_ct wp_co wp_g wp_b* wp_o* wp_h wp_k* wp_cs")
    return " | ".join(steps)


def extras_block(m, value, ip_value) -> str:
    """webprint_cisa_extras. ip_value(src, path) -> SPL expression of an I/S field."""
    srcs = [s for s in ("mde_proc", "kv", "aad_audit", "aad_signin", "graph") if s in m.fields]
    ct, co = _texts(m, value, srcs)
    steps = [f"eval wp_ct={ct}, wp_co={co}", "`webprint_cisa_core`"]
    s_br, i_br = [], []
    for s in srcs:
        sv = [ip_value(s, p) for p, cls, _ in m.fields[s] if cls == "S"]
        iv = [ip_value(s, p) for p, cls, _ in m.fields[s] if cls in ("I", "S")]
        if sv:
            s_br.append((f'cat=="{s}"', _mv(sv)))
        if iv:
            i_br.append((f'cat=="{s}"', _mv(iv)))
    rx = spl_str("(?i)" + m.s_re_src)
    steps.append("eval wp_xv=" + _case(s_br, "null()") + ", wp_xi=" + _case(i_br, "null()"))
    steps.append(f"eval wp_xv=mvmap(wp_xv, trim(wp_xv)), wp_xi=mvmap(wp_xi, trim(wp_xi))")
    steps.append(f"eval wp_xipset=if(isnotnull(mvfind(wp_xi, {rx})), 1, null())")
    steps.append(f"eval wp_xs=mvmap(wp_xv, if(match(wp_xv, {rx}), "
                 f"lower(replace(wp_xv, {rx}, \"\\\\1\")), null()))")
    steps.append(f"eval wp_xs=mvdedup(mvmap(wp_xs, {_ip_case(m).replace('wp_x==', 'wp_xs==')}))")
    steps += _finish(m, srcs, True)
    steps.append("fields - wp_ct wp_co wp_g wp_b* wp_o* wp_h wp_k* wp_cs wp_xv wp_xi wp_xs")
    return " | ".join(steps)
