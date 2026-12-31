"""The Splunk context searches (DESIGN.md section 28; splunk/DESIGN.md 26.5): SPL builders,
the generated ``webprint_ctx_*`` macros, the probe searches, the notable macro plan, job message
classification and the mapping of search results to ``ctx_input`` rows.

``splunk/ui/src/ingest/context_spl.js`` is the byte-equal port of everything here but the
macros (which ship in macros.conf); ``ir.vectors()["context"]`` holds the shared vectors.

Only four kinds of value are ever interpolated (3.2): addresses that pass ``ctx_address`` and
CTX_IP_RE, /16 buckets of two decimal octets, field names that pass ``context.field_ok`` (as
``'name'``) and integers from code. Everything else is a constant of this module. No macro
definition, ``fields_list`` value, rule name or user text ever reaches a search; a builder
raises ValueError on anything else, and on a search longer than CTX_SPL_MAX bytes.
"""
from __future__ import annotations

import json
import re
from typing import Mapping, Sequence

from . import context as C
from .target import CTX_NON_GLOBAL, _parse_one, ctx_address

CTX_SPL_MAX = 131072
CTX_TI_UNION_MAX = 250000     # variant C reads every bare row: 60 % of the IR web search at about 250k (docker 14.3)
CTX_SPL_RULES_PER_IP = 64
CTX_NB_ROWS_MAX = 5000
CTX_CHUNK_V4 = 250
CTX_CANARY_IPS = 16
CTX_B16_MAX = 2000
CTX_PREPASS_CAPS = (20000, 2000, 2000, 50000)     # wp_pri 0 (conn), 1 (xff), 2 (extra), 3 (guard)
CTX_MACRO_DEPTH = 3
CTX_JOB = {"exec_mode": "normal", "ttl": 300, "auto_cancel": 300}

_V4 = r"(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])"
CTX_IP_RE = re.compile(r"(?:%s\.){3}%s|[0-9a-f:]{2,39}" % (_V4, _V4))
_B16_RE = re.compile(r"%s\.%s" % (_V4, _V4))
_LOOKUP_OPT = ("disabled", "time")            # emitted under these fixed names when present
_URGENCY = ('case(lower(urgency)=="critical", 5, lower(urgency)=="high", 4, '
            'lower(urgency)=="medium", 3, lower(urgency)=="low", 2, '
            'lower(urgency)=="informational", 1, lower(severity)=="critical", 5, '
            'lower(severity)=="high", 4, lower(severity)=="medium", 3, lower(severity)=="low", 2, '
            'lower(severity)=="informational", 1, true(), 0)')
PLANS = ("prefix_search", "prefix_pipe", "single", "noterm", "raw")
VARIANTS = ("A2", "C")
NOTABLE_FIRST_RE = re.compile(r'^\s*(search\s+)?index\s*=\s*"?notable"?\s*$')
_MACRO_CALL_RE = re.compile(r"^\s*`([A-Za-z0-9_]{1,100})`\s*$")
_SEARCH_START_RE = re.compile(r"^\s*search\b")


# ------------------------------------------------------------------------------ validation

def check_ip(a) -> str:
    """An address that may reach SPL: canonical (ctx_address) and CTX_IP_RE; else ValueError."""
    if not isinstance(a, str) or not CTX_IP_RE.fullmatch(a) or ctx_address(a) != a:
        raise ValueError(f"not a canonical address: {a!r}")
    return a


def check_field(f) -> str:
    if not C.field_ok(f):
        raise ValueError(f"not a valid field name: {f!r}")
    return f


def check_int(x) -> int:
    if isinstance(x, bool) or not isinstance(x, int) or abs(x) >= 10 ** 12:
        raise ValueError(f"not an integer: {x!r}")
    return x


def _cap(spl: str) -> str:
    if len(spl.encode("utf-8")) > CTX_SPL_MAX:
        raise ValueError(f"search longer than {CTX_SPL_MAX} bytes")
    return spl


def _ver(a: str) -> int:
    return 6 if ":" in a else 4


def split_scope(ips: Sequence[str], chunk: int = CTX_CHUNK_V4) -> list[tuple[str, list[str]]]:
    """[("v4", chunk), ..., ("v6", all)] of scope addresses: IPv4 sorted numerically in chunks
    of `chunk`, all IPv6 (at most CTX_V6_MAX) in one search."""
    v4 = sorted((check_ip(a) for a in ips if _ver(a) == 4), key=C.ipkey)
    v6 = sorted((check_ip(a) for a in ips if _ver(a) == 6), key=C.ipkey)
    out = [("v4", v4[i:i + chunk]) for i in range(0, len(v4), chunk)]
    if v6:
        out.append(("v6", v6))
    return out


def _v4list(ips) -> list[str]:
    ips = list(ips)
    for a in ips:
        if _ver(check_ip(a)) != 4:
            raise ValueError(f"not an IPv4 address: {a!r}")
    return sorted(ips, key=C.ipkey)


def _v6list(ips) -> list[str]:
    ips = list(ips)
    for a in ips:
        if _ver(check_ip(a)) != 6:
            raise ValueError(f"not an IPv6 address: {a!r}")
    return sorted(ips, key=C.ipkey)


def terms(v4: Sequence[str]) -> str:
    """(TERM(a*) OR ...) of IPv4 addresses (sorted numerically)."""
    ips = _v4list(v4)
    if not ips:
        raise ValueError("no addresses")
    return "(" + " OR ".join(f"TERM({a}*)" for a in ips) + ")"


def _in_list(vals: Sequence[str]) -> str:
    return ", ".join(f'"{v}"' for v in vals)


# ------------------------------------------------------------------------------ 5.1

def normaliser(fields: Sequence[str], v4: Sequence[str] | None = None,
               v6: Sequence[str] | None = None) -> str:
    """5.1: one row per (event, address) of the chunk, wp_fs = the matched field indexes."""
    fields = [check_field(f) for f in fields]
    if not 1 <= len(fields) <= 12 or len(set(fields)) != len(fields):
        raise ValueError("1..12 unique fields")
    if (v4 is None) == (v6 is None):
        raise ValueError("an IPv4 chunk or the IPv6 list")
    parts = []
    for i, f in enumerate(fields):
        parts.append(f"eval wp_v{i}=split(replace(mvjoin('{f}', \",\"), \"[\\s;]+\", \",\"), \",\")")
        parts.append(f'eval wp_v{i}=mvmap(wp_v{i}, "{i}|" . wp_v{i})')
    cx = "wp_v0" if len(fields) == 1 else \
        "mvappend(" + ", ".join(f"wp_v{i}" for i in range(len(fields))) + ")"
    parts.append(f"eval wp_cx={cx}")
    parts.append("eval wp_cx=mvmap(wp_cx, lower(trim(wp_cx)))")
    parts.append(r'eval wp_cx=mvmap(wp_cx, replace(wp_cx, "^(\d+)\|\s*\[([^\]]*)\].*$", "\1|\2"))')
    parts.append(r'eval wp_cx=mvmap(wp_cx, replace(wp_cx, "^(\d+)\|(\d+\.\d+\.\d+\.\d+):\d+$", "\1|\2"))')
    if v4 is not None:
        ips = _v4list(v4)
        if not ips:
            raise ValueError("no addresses")
        parts.append(r'eval wp_cx=mvfilter(in(replace(wp_cx, "^\d+\|", ""), ' + _in_list(ips) + "))")
    else:
        ips = _v6list(v6)
        if not ips:
            raise ValueError("no addresses")
        parts.append(r"eval wp_cx=mvmap(wp_cx, case(" + ", ".join(
            r'cidrmatch("%s/128", replace(wp_cx, "^\d+\|", "")), replace(wp_cx, "\|.*$", "") . "|%s"'
            % (a, a) for a in ips) + ", true(), null()))")
    parts.append(r'eval wp_ip=mvdedup(mvmap(wp_cx, replace(wp_cx, "^\d+\|", "")))')
    parts.append("where isnotnull(wp_ip)")
    parts.append("mvexpand wp_ip")
    parts.append(r'eval wp_fs=mvjoin(mvsort(mvdedup(mvmap(wp_cx, if(replace(wp_cx, "^\d+\|", "")==wp_ip, '
                 r'replace(wp_cx, "\|.*$", ""), null())))), ",")')
    return " | ".join(parts)


def _rule_caps(table: str) -> str:
    return (f"sort 0 wp_ip -n wp_rule wp_fs | streamstats count AS wp_rn BY wp_ip "
            f"| eventstats count AS wp_rt BY wp_ip | where wp_rn <= {CTX_SPL_RULES_PER_IP} "
            f"| eval rmore=max(0, wp_rt - {CTX_SPL_RULES_PER_IP}) | head {CTX_NB_ROWS_MAX + 1} "
            f"| table {table}")


# ------------------------------------------------------------------------------ 5.5 notables

def notable_first(plan: str, v4: Sequence[str] | None = None, all_v4: Sequence[str] | None = None) -> str:
    """5.5a: the first line of a notable search by plan (v4 None: the IPv6 search)."""
    if plan not in PLANS:
        raise ValueError(f"unknown plan {plan!r}")
    t = terms(v4) if v4 is not None else None
    if plan == "prefix_search":
        return "search index=notable " + (t + " " if t else "") + "| `notable`"
    if plan == "prefix_pipe":
        return "search index=notable " + (t + " " if t else "") + "| search `notable`"
    if plan == "single":
        return "`notable`" + (" | search " + terms(all_v4) if v4 is not None else "")
    if plan == "noterm":
        return "`notable`"
    return "search index=notable" + (" " + t if t else "")


def notables_search(plan: str, fields: Sequence[str], start: int, end: int,
                    v4: Sequence[str] | None = None, v6: Sequence[str] | None = None) -> str:
    """5.5: one notable search for an IPv4 chunk (v4) or all IPv6 (v6). `start`/`end`: the
    window bounds. With plan `single` or `noterm`, `v4` is every IPv4 address of the scope."""
    S, E = check_int(start), check_int(end)
    first = notable_first(plan, v4, v4) if v4 is not None else notable_first(plan)
    lab = ('eval wp_lab=json_object("k", substr("000000000000" . floor(_time), -12) . "|" . '
           'coalesce(wp_eid, ""), "t", coalesce(rule_name, rule_title, wp_rule), '
           '"s", coalesce(wp_sl, ""), "o", coalesce(wp_ow, ""), "d", coalesce(disposition, ""), '
           '"e", coalesce(wp_eid, ""), "et", tostring(floor(_time)))')
    parts = [
        first,
        normaliser(fields, v4=v4, v6=v6),
        'eval wp_rule=coalesce(search_name, source, rule_name, "(unknown)")',
        f'eval wp_b=case(_time < {S}, "prior", _time < {E}, "in", true(), "after")',
        f"eval wp_u={_URGENCY}",
        "eval wp_se=mvindex(status_end, -1), wp_sl=mvindex(status_label, -1), "
        "wp_ow=mvindex(owner, -1)",
        'eval wp_open=case(isnull(wp_se), null(), lower(wp_se)=="true" OR wp_se=="1", 0, true(), 1)',
        'eval wp_eid=if(match(event_id, "^[A-Za-z0-9._:@-]{1,200}$"), event_id, null())',
        f"eval wp_h=if(_time >= {S} - 86400 AND _time < {E} + 86400, floor(_time / 3600), null())",
        lab,
        # stats takes eval expressions only inside eval(), which the bundle may not contain:
        # the 0/1 flags are fields first (docker gate 14.3: sum(if(...)) is a null field)
        'eval wp_np=if(wp_b=="prior", 1, 0), wp_ni=if(wp_b=="in", 1, 0), '
        'wp_na=if(wp_b=="after", 1, 0), wp_no=if(wp_open==1, 1, 0), wp_nu=if(isnull(wp_open), 1, 0)',
        "stats count AS n sum(wp_np) AS n_prior sum(wp_ni) AS n_in sum(wp_na) AS n_after "
        "sum(wp_no) AS n_open sum(wp_nu) AS n_unknown max(wp_u) AS u_max min(_time) AS first "
        "max(_time) AS last values(wp_h) AS hours max(wp_lab) AS lab BY wp_ip wp_rule wp_fs",
        _rule_caps("wp_ip wp_rule wp_fs n n_prior n_in n_after n_open n_unknown u_max first last "
                   "hours lab rmore"),
    ]
    return _cap(" | ".join(parts))


# ------------------------------------------------------------------------------ 5.6 risk

def risk_search(fields: Sequence[str], start: int, v4: Sequence[str] | None = None,
                v6: Sequence[str] | None = None) -> str:
    S = check_int(start)
    first = "search index=risk" + (" " + terms(v4) if v4 is not None else "")
    parts = [
        first, normaliser(fields, v4=v4, v6=v6),
        'eval wp_rule=coalesce(search_name, source, "(unknown)")',
        f"eval wp_rs=tonumber(risk_score), wp_np=if(_time < {S}, 1, 0)",
        "stats sum(wp_rs) AS score count AS n "
        "sum(wp_np) AS n_prior min(_time) AS first max(_time) AS last "
        "BY wp_ip wp_rule wp_fs",
        _rule_caps("wp_ip wp_rule wp_fs score n n_prior first last rmore"),
    ]
    return _cap(" | ".join(parts))


# ------------------------------------------------------------------------------ 5.7 threat_activity

def threat_activity_search(v4: Sequence[str] | None = None, v6: Sequence[str] | None = None) -> str:
    first = "search index=threat_activity" + (" " + terms(v4) if v4 is not None else "")
    parts = [
        first, normaliser(["threat_match_value"], v4=v4, v6=v6),
        'eval wp_c=coalesce(threat_collection, "(unknown)")',
        "stats count AS n min(_time) AS first max(_time) AS last BY wp_ip wp_c",
        "sort 0 wp_ip wp_c", f"head {CTX_NB_ROWS_MAX + 1}", "table wp_ip wp_c n first last",
    ]
    return _cap(" | ".join(parts))


# ------------------------------------------------------------------------------ 5.2 TI ranges

def lookup_fields(fields_list) -> list[str]:
    """The optional ip_intel fields (disabled, time) its fields_list has, in fixed order;
    nothing of fields_list itself is ever interpolated."""
    have = set(x for x in (fields_list or ()) if isinstance(x, str))
    return [f for f in _LOOKUP_OPT if f in have]


def ti_range_search(fields_list=()) -> str:
    """5.2: the CIDR, dash and IPv6 rows of ip_intel, CIDR first, each kind capped."""
    opt = lookup_fields(fields_list)
    cap = {"cidr": C.CTX_TI_CIDR_MAX + 1, "dash": C.CTX_TI_DASH_MAX + 1, "v6": C.CTX_TI_V6_MAX + 1}
    return _cap(" | ".join([
        '| inputlookup ip_intel where ip="*/*" OR ip="*:*" OR ip="*-*"',
        'eval wp_kind=case(like(ip, "%/%"), "cidr", like(ip, "%-%"), "dash", true(), "v6")',
        'eval wp_o=case(wp_kind=="cidr", 0, wp_kind=="dash", 1, true(), 2)',
        "sort 0 wp_o ip threat_key",
        "streamstats count AS wp_rn BY wp_kind",
        f'where (wp_kind=="cidr" AND wp_rn<={cap["cidr"]}) OR (wp_kind=="dash" AND '
        f'wp_rn<={cap["dash"]}) OR (wp_kind=="v6" AND wp_rn<={cap["v6"]})',
        "table " + " ".join(["ip", "threat_key", "description", "weight"] + opt + ["wp_kind",
                                                                                    "wp_rn"]),
    ]))


def ti_noncanonical_search() -> str:
    """5.2: the bare rows that are not canonical IPv4 text (counted, shown, never fed)."""
    return ('| inputlookup ip_intel where NOT ip="*/*" NOT ip="*:*" NOT ip="*-*" '
            '| where NOT match(ip, "^(25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)(\\.(25[0-5]|2[0-4]\\d|'
            '1\\d\\d|[1-9]?\\d)){3}$") | stats count AS n')


# ------------------------------------------------------------------------------ 5.3 pre-pass

def _variant(variant: str, fields_list, by_extra: str) -> tuple[str, list[str]]:
    """(the A2 or C join on wp_ip, its table fields). Rows after it: wp_hit 1 carry TI fields."""
    opt = lookup_fields(fields_list)
    if variant == "A2":
        out = " ".join(f"{f} AS wp_{'x' if f == 'disabled' else 't'}" for f in opt)
        join = ("lookup ip_intel ip AS wp_ip OUTPUT threat_key AS wp_tk "
                "| eval wp_hit=if(isnull(wp_tk), 0, 1) "
                "| appendpipe [| where wp_hit==1 | mvexpand wp_tk "
                "| lookup ip_intel ip AS wp_ip threat_key AS wp_tk OUTPUT ip AS wp_lip "
                "description AS wp_d weight AS wp_w" + (" " + out if out else "") +
                " | eval wp_w=tostring(wp_w), wp_hit=2] "
                "| where wp_hit!=1 | eval wp_hit=if(wp_hit==2, 1, 0)")
        return join, ["wp_tk", "wp_lip", "wp_d", "wp_w"] + \
            [("wp_x" if f == "disabled" else "wp_t") for f in opt]
    if variant != "C":
        raise ValueError(f"unknown variant {variant!r}")
    x = 'coalesce(disabled, "")' if "disabled" in opt else '""'
    t = 'coalesce(time, "")' if "time" in opt else '""'
    join = ("eval wp_w0=1 "
            '| inputlookup append=true ip_intel where NOT ip="*/*" NOT ip="*-*" '
            "| eval wp_rd=if(isnull(wp_w0), 1, 0) | eventstats sum(wp_rd) AS wp_read "
            "| eval wp_ip=if(isnull(wp_w0), lower(trim(ip)), wp_ip) "
            '| eval wp_r=if(isnull(wp_w0), json_object("l", ip, "k", threat_key, '
            '"d", coalesce(description, ""), "w", if(isnull(weight), "", tostring(weight)), '
            f'"x", {x}, "t", {t}), null()) '
            f"| stats max(wp_w0) AS wp_w0 values(roles) AS roles max(n) AS n{by_extra} "
            "max(wp_read) AS wp_read list(wp_r) AS wp_r BY wp_ip "
            "| where wp_w0==1 | eval wp_hit=if(isnotnull(wp_r), 1, 0)")
    return join, ["wp_r", "wp_read"]


def b16_buckets(ranges) -> list[str]:
    """The distinct /16 buckets ("a.b") of range rows' valid IPv4 entries (display minimum), in
    numeric order, at most CTX_B16_MAX (and whether there were more), plus whether any IPv6
    range exists: (buckets, truncated, has_v6)."""
    b16: set[tuple[int, int]] = set()
    has_v6 = False
    for row in ranges or ():
        ip = row.get("ip") if isinstance(row, Mapping) else None
        ents, why = C.ctx_range(ip, C.CTX_DISPLAY_MIN_PREFIX)
        if why:
            continue
        for _, net in ents:
            if net.version == 6:
                has_v6 = True
                continue
            lo = int(net.network_address) >> 16
            hi = int(net.broadcast_address) >> 16
            for k in range(lo, hi + 1):
                b16.add((k >> 8, k & 255))
                if len(b16) > CTX_B16_MAX:
                    break
    out = [f"{a}.{b}" for a, b in sorted(b16)]
    return out[:CTX_B16_MAX], len(out) > CTX_B16_MAX, has_v6


def ti_prepass_search(variant: str, buckets: Sequence[str], has_v6: bool, fields_list=(),
                      target: Sequence[str] | None = None) -> str:
    """5.3: exact ip_intel hits of the window's addresses (by role), the distinct-address count
    and the window addresses in the ranges' /16 buckets (the guard rows), capped per
    priority so an X-Forwarded-For flood never pushes out client or socket hits."""
    from .ir import target_terms
    bk = []
    for b in buckets:
        if not isinstance(b, str) or not _B16_RE.fullmatch(b):
            raise ValueError(f"not a /16 bucket: {b!r}")
        bk.append(b)
    if len(bk) > CTX_B16_MAX:
        raise ValueError("too many /16 buckets")
    head = "`webprint_base` `webprint_web_terms`"
    where = None
    if target:
        cidrs = []
        for c in target:
            net, code = _parse_one(c, {4: 0, 6: 0}) if isinstance(c, str) else (None, "chars")
            if code or str(net) != c or "/" not in c:
                raise ValueError(f"not a normalised CIDR: {c!r}")
            cidrs.append(c)
        t = target_terms(cidrs)
        if t:
            head += " " + t
        where = "where " + " OR ".join(f'cidrmatch("{c}", wp_ip)' for c in cidrs)
    cond = []
    if bk:
        cond.append("in(wp_b16, " + _in_list(bk) + ")")
    if has_v6:
        cond.append('wp_b16=="v6"')
    join, vf = _variant(variant, fields_list, " max(wp_total) AS wp_total max(wp_g) AS wp_g")
    c0, c1, c2, c3 = CTX_PREPASS_CAPS
    parts = [head + " | `webprint_ctx_web_ips`",
             "stats count AS n BY wp_cx",
             'rex field=wp_cx "^(?<wp_role>[a-z]+)\\|(?<wp_ip>.+)$"',
             "stats sum(n) AS n values(wp_role) AS roles BY wp_ip"]
    if where:
        parts.append(where)
    parts += [
        "eventstats count AS wp_total",
        'eval wp_b16=if(match(wp_ip, ":"), "v6", replace(wp_ip, "^(\\d+\\.\\d+)\\..*$", "\\1"))',
        "eval wp_g=if(" + (" OR ".join(cond) if cond else "1==0") + ", 1, 0)",
        join,
        "where wp_hit==1 OR wp_g==1",
        'eval wp_pri=case(wp_hit==1 AND isnotnull(mvfind(roles, "^(client|socket)$")), 0, '
        'wp_hit==1 AND isnotnull(mvfind(roles, "^xff$")), 1, wp_hit==1, 2, true(), 3)',
        "sort 0 wp_pri wp_ip",
        "streamstats count AS wp_rn BY wp_pri",
        f"where (wp_pri==0 AND wp_rn<={c0 + 1}) OR (wp_pri==1 AND wp_rn<={c1 + 1}) OR "
        f"(wp_pri==2 AND wp_rn<={c2 + 1}) OR (wp_pri==3 AND wp_rn<={c3 + 1})",
        "table " + " ".join(["wp_ip", "roles", "n", "wp_total", "wp_g", "wp_pri", "wp_rn"] + vf),
    ]
    return _cap(" | ".join(parts))


def ti_display_search(variant: str, ips: Sequence[str], fields_list=()) -> str:
    """5.4: the exact ip_intel rows of every scope address in one job (display mode)."""
    al = sorted((check_ip(a) for a in ips), key=C.ipkey)
    if not al:
        raise ValueError("no addresses")
    join, vf = _variant(variant, fields_list, "")
    parts = ['| makeresults', f'eval wp_ip=split("{",".join(al)}", ",")', "mvexpand wp_ip",
             'eval roles="display", n=0', join, "where wp_hit==1",
             "table " + " ".join(["wp_ip", "roles", "n"] + vf)]
    return _cap(" | ".join(parts))


# ------------------------------------------------------------------------------ probes (4)

def probe_requests(variant: str | None = None) -> dict:
    """P1-P7: REST GETs (paths, in the webprint namespace) and probe searches."""
    out = {
        "P1": {"get": "/services/apps/local/SplunkEnterpriseSecuritySuite"},
        "P2": {"get": "/servicesNS/-/webprint/configs/conf-macros/notable",
               # POST only (GET is 405 on 10.6); the parsed text is already expanded, so it
               # tells a readable macro from a missing one, never the prefix form (single)
               "parser": "/servicesNS/-/webprint/search/parser", "parser_q": "search `notable`"},
        "P3": {"get": "/servicesNS/-/webprint/data/transforms/lookups/ip_intel"},
        "P4": {"search": "| eventcount summarize=false index=notable index=risk "
                         "index=threat_activity | stats sum(count) AS n BY index"},
        "P5": {"search": "| inputlookup ip_intel max=1 | stats count AS n"},
        "P6": {"search": "| tstats min(_time) AS t WHERE index=notable OR index=risk BY index"},
    }
    if variant == "C":
        # the bare rows the C pre-pass reads (its union skips ranges and dash rows): the same
        # filter, so read_rows can be compared with it (docker gate 14.3)
        out["P7"] = {"search": f'| inputlookup ip_intel where NOT ip="*/*" NOT ip="*-*" '
                               f"max={CTX_TI_UNION_MAX + 1} | stats count AS n"}
    return out


def macro_get(name: str) -> str:
    if not _MACRO_CALL_RE.fullmatch(f"`{name}`"):
        raise ValueError(f"not a macro name: {name!r}")
    return f"/servicesNS/-/webprint/configs/conf-macros/{name}"


def canary_searches(plan: str, v4: Sequence[str], fields: Sequence[str]) -> tuple[str, str]:
    """(with TERM, without TERM) counts per address of the first CTX_CANARY_IPS IPv4 scope
    addresses over the whole look-back (C3); a higher count without TERM gives plan noterm."""
    ips = _v4list(v4)[:CTX_CANARY_IPS]
    norm = normaliser(fields, v4=ips)
    tail = "stats count AS n BY wp_ip | table wp_ip n"
    if plan == "raw":
        with_t, without = notable_first("raw", ips), "search index=notable"
    else:
        with_t = notable_first(plan if plan in ("prefix_search", "prefix_pipe") else "prefix_pipe", ips)
        without = "`notable`"
    return (_cap(f"{with_t} | {norm} | {tail}"), _cap(f"{without} | {norm} | {tail}"))


def first_segment(definition: str) -> str:
    """The text of a definition before its first pipe outside double quotes."""
    q = False
    i = 0
    while i < len(definition):
        ch = definition[i]
        if ch == "\\" and q:
            i += 2
            continue
        if ch == '"':
            q = not q
        elif ch == "|" and not q:
            return definition[:i]
        i += 1
    return definition


def macro_plan(chain: Sequence[str | None], mode: str = "auto") -> str:
    """The notable plan (4) from the macro resolution chain: `chain[0]` the `notable` macro's
    definition (None: missing), each next one the definition of the previous first segment's
    zero-argument macro (None: not readable). The texts are only matched, never stored."""
    if mode == "raw" or not chain or chain[0] is None:
        return "raw"
    seg = first_segment(chain[0])
    for d in list(chain[1:])[:CTX_MACRO_DEPTH]:
        if not _MACRO_CALL_RE.fullmatch(seg):
            break
        if d is None:
            return "single"
        seg = first_segment(d)
    if _MACRO_CALL_RE.fullmatch(seg) or not NOTABLE_FIRST_RE.fullmatch(seg):
        return "single"
    # the expanded text starts with the final first segment: "search index=notable ..." takes
    # "| `notable`" after the prefix, a bare "index=notable ..." needs "| search `notable`"
    return "prefix_search" if _SEARCH_START_RE.match(seg) else "prefix_pipe"


def macro_next(definition: str | None) -> str | None:
    """The zero-argument macro a definition's first segment calls, or None."""
    if not isinstance(definition, str):
        return None
    m = _MACRO_CALL_RE.fullmatch(first_segment(definition))
    return m.group(1) if m else None


def canary_plan(plan: str, with_term: Mapping[str, int], without_term: Mapping[str, int]) -> tuple[str, str]:
    """(plan, term_check): noterm when any address counts more without TERM; inconclusive
    when every count is 0 (TERM kept)."""
    if plan in ("single", "noterm"):
        return plan, "skipped"
    keys = set(with_term) | set(without_term)
    if any(without_term.get(k, 0) > with_term.get(k, 0) for k in keys):
        return "noterm", "failed"
    if not any(without_term.get(k, 0) or with_term.get(k, 0) for k in keys):
        return plan, "inconclusive"
    return plan, "ok"


# ------------------------------------------------------------------------------ job messages

_BENIGN_WARN = (re.compile(r"^No matching fields exist"), re.compile(r"^Assuming implicit lookup table"))
_NO_MACRO = re.compile(r"macro .*notable.* cannot be found", re.IGNORECASE)
_NO_LOOKUP = (re.compile(r"Could not construct lookup '?ip_intel\b"),
              re.compile(r"lookup table '?ip_intel'? (requires|is invalid)"))
_NO_ACCESS = re.compile(r"permission|not authorized|insufficient", re.IGNORECASE)
_INCOMPLETE = re.compile(r"results might be incomplete", re.IGNORECASE)


def classify_job(messages: Sequence[Mapping], failed: bool = False, http_status: int | None = None) -> dict:
    """{status: ok|partial|error, reason, partial: [...], status_unknown, retry_raw} of a done
    job's messages ([{type, text}]) per section 4. Message text is matched, never kept."""
    out = {"status": "ok", "reason": None, "partial": [], "status_unknown": False,
           "retry_raw": False}
    if http_status == 401:
        out.update(status="error", reason="session_expired")
        return out
    texts = [(str(m.get("type") or "").upper(), str(m.get("text") or ""))
             for m in messages or () if isinstance(m, Mapping)]
    if failed or http_status == 403:
        for _, t in texts:
            if _NO_MACRO.search(t):
                out.update(status="error", reason="no_macro", retry_raw=True)
                return out
        for _, t in texts:
            if any(r.search(t) for r in _NO_LOOKUP):
                out.update(status="error", reason="no_lookup")
                return out
        if http_status == 403 or any(_NO_ACCESS.search(t) for _, t in texts):
            out.update(status="error", reason="no_access")
            return out
        out.update(status="error", reason="error")
        return out
    for _, t in texts:
        if any(r.search(t) for r in _NO_LOOKUP):
            out.update(status="error", reason="no_lookup")
            return out
    warn = False
    for ty, t in texts:
        if "incident_review" in t:
            out["status_unknown"] = True
        if ty in ("ERROR", "FATAL") or _INCOMPLETE.search(t):
            warn = True
        elif ty == "WARN" and not any(r.search(t) for r in _BENIGN_WARN):
            warn = True
    if warn:
        out.update(status="partial", partial=["warnings"])
    return out


# ------------------------------------------------------------------------------ results -> input

def _s(v):
    """A Splunk result value as kept in the input: a string, a list of strings, or None."""
    if isinstance(v, list):
        return [x for x in v if isinstance(x, str)]
    return v if isinstance(v, str) else None


def notable_rows(results: Sequence[Mapping], user: str | None) -> list[dict]:
    """5.5 result rows -> ctx_input notables rows. The label is parsed and its owner reduced
    to its class here, so no owner name is ever kept (UX17)."""
    out = []
    for r in results or ():
        if not isinstance(r, Mapping):
            continue
        try:
            lab = json.loads(r.get("lab")) if isinstance(r.get("lab"), str) else {}
        except ValueError:
            lab = {}
        if not isinstance(lab, dict):
            lab = {}
        eid = lab.get("e")
        row = {"wp_ip": _s(r.get("wp_ip")), "wp_rule": _s(r.get("wp_rule")), "fs": _s(r.get("wp_fs")),
               "title": _s(lab.get("t")), "status": _s(lab.get("s")),
               "owner": C.owner_class(lab.get("o"), user),
               "disposition": _s(lab.get("d")),
               "event_id": eid if isinstance(eid, str) and C.EVENT_ID_RE.fullmatch(eid) else None,
               "event_time": _s(lab.get("et"))}
        for k in ("n", "n_prior", "n_in", "n_after", "n_open", "n_unknown", "u_max", "first",
                  "last", "hours", "rmore"):
            row[k] = _s(r.get(k))
        out.append(row)
    return out


def risk_rows(results: Sequence[Mapping]) -> list[dict]:
    return [{"wp_ip": _s(r.get("wp_ip")), "wp_rule": _s(r.get("wp_rule")), "fs": _s(r.get("wp_fs")),
             "score": _s(r.get("score")), "n": _s(r.get("n")), "n_prior": _s(r.get("n_prior")),
             "first": _s(r.get("first")), "last": _s(r.get("last")), "rmore": _s(r.get("rmore"))}
            for r in results or () if isinstance(r, Mapping)]


def activity_rows(results: Sequence[Mapping]) -> list[dict]:
    return [{"wp_ip": _s(r.get("wp_ip")), "wp_c": _s(r.get("wp_c")), "n": _s(r.get("n")),
             "first": _s(r.get("first")), "last": _s(r.get("last"))}
            for r in results or () if isinstance(r, Mapping)]


def truncated_ips(results: Sequence[Mapping], chunk: Sequence[str]) -> list[str]:
    """The chunk addresses a capped result may have cut (C9): none below the row cap, else
    every address >= the last wp_ip returned (by numeric order)."""
    rows = [r for r in results or () if isinstance(r, Mapping)]
    if len(rows) <= CTX_NB_ROWS_MAX:
        return []
    last = rows[CTX_NB_ROWS_MAX - 1].get("wp_ip")
    if not isinstance(last, str) or ctx_address(last) != last:
        return sorted(chunk, key=C.ipkey)
    k = C.ipkey(last)
    return sorted((a for a in chunk if C.ipkey(a) >= k), key=C.ipkey)


def prepass_split(results: Sequence[Mapping], variant: str) -> dict:
    """5.3 rows -> the ctx_input ti fields {exact, guard, window_total, read_rows, truncated}."""
    exact, guard_rows = [], []
    n_pri = [0, 0, 0, 0]
    g_cut = False
    total = None
    read = None
    keys = ("wp_tk", "wp_lip", "wp_d", "wp_w", "wp_x", "wp_t") if variant == "A2" else ("wp_r",)
    for r in results or ():
        if not isinstance(r, Mapping):
            continue
        pri = C.count(r.get("wp_pri"))
        if pri is None or pri > 3:
            continue
        n_pri[pri] += 1
        if total is None and C.count(r.get("wp_total")) is not None:
            total = r.get("wp_total")
        if read is None and C.count(r.get("wp_read")) is not None:
            read = r.get("wp_read")
        if pri < 3 and n_pri[pri] <= CTX_PREPASS_CAPS[pri]:
            row = {"wp_ip": _s(r.get("wp_ip")), "roles": _s(r.get("roles")), "n": _s(r.get("n"))}
            for k in keys:
                if k in r:
                    row[k] = _s(r.get(k))
            if variant == "C" and "wp_r" not in row:
                row["wp_r"] = []
            exact.append(row)
        # guard rows: the kept exact hits in the ranges' buckets plus up to 50,000 wp_pri 3 rows.
        # The pri 3 cap counts pri 3 rows only; a cut hit priority may have cut guard addresses
        # too, so any cap reached marks the guard truncated (X12: no silent cap)
        if n_pri[pri] > CTX_PREPASS_CAPS[pri]:
            g_cut = True
        elif r.get("wp_g") == "1" or pri == 3:
            guard_rows.append({"wp_ip": _s(r.get("wp_ip")), "n": _s(r.get("n"))})
    return {"exact": exact, "guard": {"rows": guard_rows, "truncated": g_cut},
            "window_total": total if total is not None else "0", "read_rows": read,
            "truncated": {"exact": n_pri[0] > CTX_PREPASS_CAPS[0] or n_pri[2] > CTX_PREPASS_CAPS[2],
                          "xff": n_pri[1] > CTX_PREPASS_CAPS[1], "read": False}}


def _validate_vectors() -> list:
    """context.validate_input on hand-edited inputs (review F7, CTX-SEC-2): [input, the
    validated input or {"error": message}]. Integral floats are written as such (800.0), so
    JS reads them as ints; unknown keys (an owner name hidden in one) are dropped."""
    def base():
        return {"format": C.CTX_INPUT_FORMAT, "version": 1, "fetched_at": 1797300000,
                "settings": {"enabled": True, "lookback_days": 90.0, "owners": ["alice"]},
                "es": {"present": True, "version": "8.2.1", "admin": "alice"},
                "window": [1797206400.0, 1797292800], "scope_ips": ["198.51.100.7"],
                "x_top": {"owner": "alice"},
                "ti": {"status": "ok", "mode": "feed", "variant": "C", "window_total": "10",
                       "lookup": {"filter": False, "acl_app": "SA-ThreatIntelligence",
                                  "junk": "alice"},
                       "exact": [{"wp_ip": "198.51.100.7", "roles": ["client"], "n": 800.0,
                                  "wp_r": ["{}"], "assignee": "alice"}],
                       "ranges": [{"ip": "198.51.100.0/24", "threat_key": "k", "weight": 40.0,
                                   "x": 1}],
                       "guard": {"rows": [{"wp_ip": "198.51.100.9", "n": "1", "o": "alice"}],
                                 "truncated": False, "who": "alice"},
                       "truncated": {"exact": False, "xff": False, "read": None},
                       "extra": "alice"},
                "notables": {"status": "partial", "partial": ["failed"], "status_unknown": None,
                             "failed_ips": ["198.51.100.7"], "assignee": "alice",
                             "rows": [{"wp_ip": "198.51.100.7", "wp_rule": "R",
                                       "owner": "alice.admin", "x_owner_name": "alice.admin",
                                       "n": "1", "hours": ["1"], "nested": {"a": "alice"},
                                       "mixed": ["a", {"b": "alice"}]},
                                      {"wp_ip": "198.51.100.8", "owner": " "}]},
                "risk": {"status": "ok", "rows": [{"wp_ip": "198.51.100.7", "score": 1.5,
                                                   "owner": "alice"}]},
                "threat_activity": None}

    def edit(path, value):
        d = base()
        o = d
        for k in path[:-1]:
            o = o[k]
        o[path[-1]] = value
        return d
    cases = [base(),
             edit(("ti", "guard", "truncated"), []), edit(("ti", "truncated"), {"read": {}}),
             edit(("ti", "truncated"), []), edit(("ti", "guard", "rows"), ["client"]),
             edit(("ti", "exact"), "x"), edit(("ti", "lookup"), "x"),
             edit(("ti", "lookup", "filter"), "1"), edit(("es", "present"), 1),
             edit(("notables",), 3), edit(("notables", "status_unknown"), "true"),
             edit(("risk", "rows"), [["198.51.100.7"]]), edit(("window",), {"a": 1}),
             edit(("settings",), []), edit(("settings", "lookback_days"), 90.5),
             edit(("settings", "max_ips"), 10.0), edit(("ti", "guard"), None),
             edit(("format",), "x")]
    out = []
    for d in cases:
        try:
            out.append([d, C.validate_input(json.loads(json.dumps(d)))[0]])
        except ValueError as e:
            out.append([d, {"error": str(e)}])
    return out


# ------------------------------------------------------------------------------ the macros (12)

def macros() -> dict[str, str]:
    """webprint_ctx_web_ips and webprint_ctx_extra_ips (webprint's own data only): wp_cx =
    "role|address" of every client, socket and X-Forwarded-For address (text capped at
    parser.MAX_XFF) of a web row, and the sign-in, audit, Key Vault and Graph caller addresses
    of an extra-source row, normalised as 5.1 does."""
    from .ir import EXTRA_SLOTS, _spl_web_value, _spl_x_value
    from .parser import MAX_XFF

    def norm(v: str) -> list[str]:
        return [f"eval {v}=mvmap({v}, lower(trim({v})))",
                f'eval {v}=mvmap({v}, replace(replace({v}, "^\\[([^\\]]*)\\].*$", "\\1"), '
                f'"^(\\d+\\.\\d+\\.\\d+\\.\\d+):\\d+$", "\\1"))']

    web = ["`webprint_ir_web_pre`",
           'eval wp_cl=case(cat=="afd" OR cat=="waf" OR cat=="agw" OR cat=="agwf", ' +
           _spl_web_value("clientip") +
           ', cat=="apim", ' + _spl_web_value("calleripaddress") + ', cat=="app", ' +
           _spl_web_value("cip") + ")",
           'eval wp_so=if(cat=="afd" OR cat=="waf", ' + _spl_web_value("socketip") + ", null())",
           'eval wp_xh=if(cat=="apim", mvjoin(wp_hp, " "), null())',
           'rex field=wp_xh max_match=0 "(?i)\\[\\s*\\"x-forwarded-for\\"\\s*,\\s*\\"(?<wp_xff>[^\\"]*)\\""',
           f'eval wp_xff=if(isnull(wp_xff), null(), split(substr(mvjoin(wp_xff, ","), 1, {MAX_XFF}), ","))']
    for v in ("wp_cl", "wp_so", "wp_xff"):
        web += norm(v)
    web += ['eval wp_cx=mvappend(mvmap(wp_cl, "client|" . wp_cl), mvmap(wp_so, "socket|" . wp_so), '
            'mvmap(wp_xff, "xff|" . wp_xff))',
            "where isnotnull(wp_cx)", "fields wp_cx"]
    slot = {s: {x.name: x for x in v} for s, v in EXTRA_SLOTS.items()}
    ib = _spl_x_value(slot["aad_audit"]["initiatedBy"])
    extra = ["`webprint_ir_extras_pre`",
             "eval wp_xa=case("
             f'cat=="aad_signin", coalesce({_spl_x_value(slot["aad_signin"]["ipAddress"])}, '
             f'{_spl_x_value(slot["aad_signin"]["callerIpAddress"])}), '
             f'cat=="aad_audit", coalesce(json_extract({ib}, "user.ipAddress"), '
             f'json_extract({ib}, "app.ipAddress")), '
             f'cat=="kv", {_spl_x_value(slot["kv"]["callerIpAddress"])}, '
             f'cat=="graph", {_spl_x_value(slot["graph"]["ipAddress"])})',
             'eval wp_xr=case(cat=="aad_signin", "signin", cat=="aad_audit", "audit", '
             'cat=="kv", "kv", cat=="graph", "graph")']
    extra += norm("wp_xa")
    extra += ['eval wp_cx=mvmap(wp_xa, wp_xr . "|" . wp_xa)', "where isnotnull(wp_cx)",
              "fields wp_cx"]
    return {"webprint_ctx_web_ips": " | ".join(web),
            "webprint_ctx_extra_ips": " | ".join(extra)}


# ------------------------------------------------------------------------------ plan (CLI)

def plan_searches(ctx_input: Mapping, settings: Mapping) -> list[tuple[str, str]]:
    """Every search of a context input's settings and scope, in run order (for review)."""
    out: list[tuple[str, str]] = []
    w = ctx_input.get("window") or [0, 0]
    S, E = int(C.tval(w[0]) or 0), int(C.tval(w[1]) or 0)
    ti = ctx_input.get("ti") or {}
    lk = ti.get("lookup") or {}
    fl = lk.get("fields") if isinstance(lk, Mapping) else ()
    variant = ti.get("variant") if ti.get("variant") in VARIANTS else "C"
    for k, v in probe_requests(variant).items():
        if "search" in v:
            out.append((f"probe {k}", v["search"]))
    if settings["ti_mode"] != "off":
        out.append(("ti ranges", ti_range_search(fl)))
        out.append(("ti noncanonical", ti_noncanonical_search()))
    if settings["ti_mode"] == "feed":
        bk, _, has6 = b16_buckets(ti.get("ranges") or ())
        tgt = ctx_input.get("target")
        out.append(("ti prepass", ti_prepass_search(variant, bk, has6, fl,
                                                    tgt if isinstance(tgt, list) and tgt else None)))
    scope_ips = list(ctx_input.get("scope_ips") or ())
    if settings["ti_mode"] == "display" and scope_ips:
        out.append(("ti display", ti_display_search(variant, scope_ips, fl)))
    nb = ctx_input.get("notables") or {}
    plan = nb.get("plan") if nb.get("plan") in PLANS else "raw"
    parts = split_scope(scope_ips, settings["chunk"])
    allv4 = [a for k, c in parts if k == "v4" for a in c]
    for kind, chunk in parts:
        key = {"v4": chunk} if kind == "v4" else {"v6": chunk}
        if settings["notables"]:
            if plan in ("single", "noterm") and kind == "v4":
                if chunk is parts[0][1]:
                    out.append(("notables v4 (all)", notables_search(
                        plan, settings["notable_fields"], S, E, v4=allv4)))
            else:
                out.append((f"notables {kind}", notables_search(plan, settings["notable_fields"],
                                                                 S, E, **key)))
        if settings["risk"]:
            out.append((f"risk {kind}", risk_search(settings["risk_fields"], S, **key)))
        if settings["threat_activity"]:
            out.append((f"threat_activity {kind}", threat_activity_search(**key)))
    return out


# ------------------------------------------------------------------------------ vectors

def spl_vectors() -> dict:
    """The SPL builder vectors (ir.vectors()["context"]): name, args, the exact text or error."""
    v4 = ["203.0.113.150", "198.51.100.7", "192.0.2.10"]
    v6 = ["2001:db8::150", "2001:db8::1"]
    f6 = list(C.DEFAULTS["notable_fields"])
    calls = []
    for plan in PLANS:
        calls.append(["notables_search", [plan, f6, 1797206400, 1797292800], {"v4": v4}])
        calls.append(["notables_search", [plan, ["src", "dest"], 1797206400, 1797292800], {"v6": v6}])
    calls += [
        ["notables_search", ["prefix_pipe", ["src"], 1797206400, 1797292800], {"v4": ["203.0.113.150"]}],
        ["risk_search", [["risk_object", "threat_object"], 1797206400], {"v4": v4}],
        ["risk_search", [["risk_object"], 1797206400], {"v6": v6}],
        ["threat_activity_search", [], {"v4": v4}],
        ["threat_activity_search", [], {"v6": v6}],
        ["ti_range_search", [["_key", "ip", "description", "threat_key", "weight"]], {}],
        ["ti_range_search", [["ip", "time", "disabled", "weight", "x\" | delete"]], {}],
        ["ti_noncanonical_search", [], {}],
        ["ti_prepass_search", ["A2", ["198.51", "203.0"], False, ["ip", "disabled"]], {}],
        ["ti_prepass_search", ["C", ["198.51"], True, ["ip", "disabled", "time"]], {}],
        ["ti_prepass_search", ["C", [], False, []], {"target": ["203.0.113.150/32"]}],
        ["ti_prepass_search", ["A2", [], True, []], {"target": ["2001:db8::/48"]}],
        ["ti_display_search", ["A2", v4 + v6, []], {}],
        ["ti_display_search", ["C", v4, ["time"]], {}],
        ["canary_searches", ["prefix_search", v4, ["src", "dest"]], {}],
        ["canary_searches", ["raw", v4, ["src"]], {}],
        ["terms", [v4], {}],
        ["split_scope", [v4 + v6 + ["203.0.113.1"], 2], {}],
        ["b16_buckets", [[{"ip": "198.51.100.0/24"}, {"ip": "45.0.0.0/15"}, {"ip": "2001:db8::/48"},
                          {"ip": "192.0.2.64-192.0.2.79"}, {"ip": "10.0.0.0/8"}, {"ip": "x"}]], {}],
        ["probe_requests", ["C"], {}],
        ["probe_requests", [None], {}],
        # injection and validation corpus (3.2, fuzz): each must raise
        ["notables_search", ["raw", ["src"], 1, 2], {"v4": ['1.2.3.4" | delete']}],
        ["notables_search", ["raw", ["src"], 1, 2], {"v4": ["203.0.113.007"]}],
        ["notables_search", ["raw", ["src"], 1, 2], {"v4": ["2001:db8::1"]}],
        ["notables_search", ["raw", ["src"], 1, 2], {"v6": ["2001:DB8::1"]}],
        ["notables_search", ["raw", ["src`x`"], 1, 2], {"v4": v4}],
        ["notables_search", ["raw", ["wp_ip"], 1, 2], {"v4": v4}],
        ["notables_search", ["raw", ["WP_x"], 1, 2], {"v4": v4}],
        ["notables_search", ["raw", ["_raw"], 1, 2], {"v4": v4}],
        ["notables_search", ["raw", ["src]"], 1, 2], {"v4": v4}],
        ["notables_search", ["raw", ["s\u0455c"], 1, 2], {"v4": v4}],
        ["notables_search", ["raw", ["src", "src"], 1, 2], {"v4": v4}],
        ["notables_search", ["raw", ["src"], 1.5, 2], {"v4": v4}],
        ["notables_search", ["raw", ["src"], 1, 2], {"v4": []}],
        ["notables_search", ["bogus", ["src"], 1, 2], {"v4": v4}],
        ["notables_search", ["raw", ["src"], 1, 2], {"v4": ["1.2.3.4\u00a0"]}],
        ["ti_prepass_search", ["C", ["198.51|x"], False, []], {}],
        ["ti_prepass_search", ["C", ["256.1"], False, []], {}],
        ["ti_prepass_search", ["B", [], False, []], {}],
        ["ti_prepass_search", ["C", [], False, []], {"target": ["203.0.113.7/24"]}],
        ["ti_display_search", ["C", ["::ffff:1.2.3.4"], []], {}],
        ["notables_search", ["raw", ["src"], 1797206400, 1797292800],
         {"v4": ["%d.%d.%d.%d" % (11 + i // 65536, i // 256 % 256, i % 256, 1) for i in range(5000)]}],
    ]
    out = []
    for name, args, kw in calls:
        fn = globals()[name]
        try:
            got = fn(*args, **kw)
            res = {"ok": list(got) if isinstance(got, tuple) else got}
        except ValueError as e:
            res = {"error": str(e)}
        out.append({"fn": name, "args": args, "kw": kw, **res})
    plans = []
    for chain, mode in [([None], "auto"), (["index=notable | eval x=1"], "auto"),
                        (["search index=notable | eval x=1"], "auto"),
                        (['search index="notable" | eval x=1'], "raw"),
                        (["`get_notable_index` | eval x=1", "index=notable"], "auto"),
                        (["`get_notable_index` | eval x=1", "search index=notable"], "auto"),
                        (["`get_notable_index` | eval x=1", None], "auto"),
                        (["`a` | eval", "`b`", "`c`", "`d`", "index=notable"], "auto"),
                        (["`a` | eval", "`b`", "index=notable"], "auto"),
                        (["index=notable OR index=risk | eval x=1"], "auto"),
                        (["| tstats count WHERE index=notable"], "auto"),
                        (['index=notable "a|b" | eval x=1'], "auto"),
                        (['search index=notable"x" | eval'], "auto")]:
        plans.append([chain, mode, macro_plan(chain, mode)])
    msgs = []
    for m, failed, http in [([], False, None),
                            ([{"type": "WARN", "text": "No matching fields exist."}], False, None),
                            ([{"type": "WARN", "text": "Search results might be incomplete: peer idx2 is down."}], False, None),
                            ([{"type": "INFO", "text": "The search results might be incomplete"}], False, None),
                            ([{"type": "ERROR", "text": "some error"}], False, None),
                            ([{"type": "WARN", "text": "Could not load lookup incident_review"}], False, None),
                            ([{"type": "ERROR", "text": "Error in 'SearchParser': The search specifies a macro 'notable' that cannot be found."}], True, None),
                            ([{"type": "ERROR", "text": "Could not construct lookup 'ip_intel, ip'"}], False, None),
                            ([{"type": "ERROR", "text": "The lookup table 'ip_intel' requires a .csv or KV store"}], True, None),
                            ([{"type": "ERROR", "text": "User is not authorized"}], True, None),
                            ([], False, 401), ([], True, 403), ([], True, None)]:
        msgs.append([m, failed, http, classify_job(m, failed, http)])
    lab = json.dumps({"k": "001797211000|AAA", "t": "SQL", "s": "New", "o": "jdoe", "d": "",
                      "e": "AAA@@notable@@1", "et": "1797211000"})
    rows = [{"wp_ip": "203.0.113.150", "wp_rule": "R", "wp_fs": "0", "n": "1", "n_prior": "0",
             "n_in": "1", "n_after": "0", "n_open": "1", "n_unknown": "0", "u_max": "4",
             "first": "1797211000", "last": "1797211000", "hours": ["499225"], "lab": lab,
             "rmore": "0"},
            {"wp_ip": "203.0.113.151", "wp_rule": "R", "wp_fs": "0,1", "n": "1", "lab": "{bad",
             "hours": "499225"},
            {"wp_ip": "203.0.113.152", "wp_rule": "R", "wp_fs": "0", "n": "1",
             "lab": json.dumps({"o": "analyst1", "e": "<b>x</b>"})},
            {"wp_ip": "203.0.113.153", "wp_rule": "R", "wp_fs": "0", "n": "1",
             "lab": json.dumps({"o": " Unassigned "})}]
    conv = {"notable_rows": [rows, "analyst1", notable_rows(rows, "analyst1")],
            "prepass_split": [
                [[{"wp_ip": "203.0.113.150", "roles": ["client", "xff"], "n": "3", "wp_total": "9",
                   "wp_g": "1", "wp_pri": "0", "wp_tk": "a", "wp_lip": "203.0.113.150",
                   "wp_d": "d", "wp_w": "5"},
                  {"wp_ip": "198.51.100.9", "roles": "client", "n": "1", "wp_total": "9",
                   "wp_g": "1", "wp_pri": "3"},
                  {"wp_ip": "x", "wp_pri": "9"}], "A2"],
                prepass_split([{"wp_ip": "203.0.113.150", "roles": ["client", "xff"], "n": "3",
                                "wp_total": "9", "wp_g": "1", "wp_pri": "0", "wp_tk": "a",
                                "wp_lip": "203.0.113.150", "wp_d": "d", "wp_w": "5"},
                               {"wp_ip": "198.51.100.9", "roles": "client", "n": "1",
                                "wp_total": "9", "wp_g": "1", "wp_pri": "3"},
                               {"wp_ip": "x", "wp_pri": "9"}], "A2")],
            "truncated_ips": [["203.0.113.150"], truncated_ips([{"wp_ip": "203.0.113.150"}],
                                                              ["203.0.113.150"])]}
    return {"calls": out, "macro_plans": plans, "messages": msgs, "conversions": conv,
            "validate_input": _validate_vectors(),
            "canary": [[p, w, wo, list(canary_plan(p, w, wo))] for p, w, wo in [
                ("prefix_pipe", {"a": 3}, {"a": 3}), ("prefix_pipe", {"a": 1}, {"a": 4}),
                ("prefix_search", {}, {}), ("single", {"a": 1}, {"a": 9}),
                ("raw", {"a": 0}, {"a": 0, "b": 0})]],
            "constants": {"CTX_SPL_MAX": CTX_SPL_MAX, "CTX_TI_UNION_MAX": CTX_TI_UNION_MAX,
                          "CTX_SPL_RULES_PER_IP": CTX_SPL_RULES_PER_IP,
                          "CTX_NB_ROWS_MAX": CTX_NB_ROWS_MAX, "CTX_CHUNK_V4": CTX_CHUNK_V4,
                          "CTX_CANARY_IPS": CTX_CANARY_IPS, "CTX_B16_MAX": CTX_B16_MAX,
                          "CTX_PREPASS_CAPS": list(CTX_PREPASS_CAPS),
                          # kept out of the bundled tables (the app carries no such literals)
                          "CTX_NON_GLOBAL": [str(n) for n in CTX_NON_GLOBAL]}}
