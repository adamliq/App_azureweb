"""Splunk context: ES notables, ES threat intel (``ip_intel``) and the risk index per observed IP
(DESIGN.md section 28; splunk/DESIGN.md 26).

Two layers (X6). A *context input* (``ctx_input`` v1, the file ``--context-input`` reads) holds
what the Splunk searches returned, as Splunk returned it (strings), plus the settings and the
scope it was fetched for. ``build`` turns a report and an input into ``report.context`` and the
rows' ``ctx`` keys; it is pure (no clock, no I/O), and ``splunk/ui/src/engine/context.js`` is
its byte-identical port (``tests/fixtures/context/vectors.json``).

Only ``ip_intel`` ever changes a verdict, and only through ``threat_list``: the guarded exact
hits and ranges are appended to the run's ``cfg.threat_ips`` before detect (WEB-031), never to a
baseline. Notables, risk and ``threat_activity`` are display-only.

Everything Splunk returns is data, not instructions: text is sanitised (``clean``) and capped,
counts and times must match strict grammars, event ids are re-validated, and an owner is kept
only as its class (``unassigned | assigned | you``), never as a name. Only ``ctx_address``
output and validated field names ever reach SPL (``context_spl``).
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import math
import re
import sys
from pathlib import Path
from typing import Mapping

from .target import CTX_NON_GLOBAL, ctx_address, ctx_range, non_global  # noqa: F401

CTX_VERSION = 1
CTX_INPUT_VERSION = 1
CTX_INPUT_FORMAT = "webprint.ctx_input"
CTX_IPS_MAX = 2500
CTX_V6_MAX = 250
CTX_TI_HITS_MAX = 20000
CTX_TI_XFF_MAX = 2000
CTX_TI_CIDR_MAX = 10000
CTX_TI_DASH_MAX = 2000
CTX_TI_V6_MAX = 10000
CTX_TI_DASH_CIDRS = 64
CTX_TI_PER_IP = 4
CTX_TI_HITS_LIST = 2000
CTX_RULES_PER_IP = 8
CTX_RISK_RULES_PER_IP = 5
CTX_RULES_TOP = 32
CTX_EXCLUDED_LIST = 8
CTX_GUARD_ROWS = 50000
CTX_GUARD_RANGE_MIN = 256
CTX_GUARD_TOTAL_MIN = 500
CTX_NEAR_S = 3600
CTX_SHARED_SESSIONS = 20
CTX_TEXT = 256
CTX_NAME = 128
CTX_DISPLAY_MIN_PREFIX = {4: 8, 6: 32}
# import limits of a context input file (6.6)
CTX_INPUT_MAX_BYTES = 64 << 20
CTX_INPUT_MAX_ROWS = 200000
# no cache for a window that ends within this many seconds of now (C23)
CTX_RECENT_S = 3600

ROLES = ("client", "socket", "xff", "signin", "audit", "kv", "graph")
CONN = ("client", "socket")
SIDE_OF = {"src": "src", "src_ip": "src", "threat_object": "src", "dest": "dest",
           "dest_ip": "dest", "risk_object": "object", "all_risk_objects": "object"}
RISK_SIDE_OF = {"risk_object": "object", "threat_object": "threat", "src": "threat",
                "src_ip": "threat"}
STATUSES = ("ok", "partial", "not_available", "error", "off")
REASONS = ("disabled", "no_es", "no_macro", "no_lookup", "not_shared", "no_index", "no_access",
           "empty", "session_expired", "timeout", "interrupted", "too_large", "error",
           "not_splunk")
PARTIAL_ORDER = ("failed", "truncated", "warnings", "lookback_clamped", "too_broad_effect",
                 "guard_truncated", "lookup_filter_ignored", "read_truncated", "noterm")
OWNER_CLASSES = ("unassigned", "assigned", "you")
SOURCES = ("ti", "notables", "risk", "threat_activity")
# settings removed from the draft: dropped with a warning when a stored or imported file has them
REMOVED_SETTINGS = ("owners", "ir_link", "namespace")

_WS = " \t\n\r\f\v"
_STRIP = set([0x00AD, 0x061C, 0x180E, 0x2028, 0x2029, 0xFEFF]
             + list(range(0x200B, 0x2010)) + list(range(0x202A, 0x202F))
             + list(range(0x2060, 0x2065)) + list(range(0x2066, 0x206A)))
EVENT_ID_RE = re.compile(r"[A-Za-z0-9._:@-]{1,200}")
INT_RE = re.compile(r"[0-9]{1,12}")
TIME_RE = re.compile(r"[0-9]{1,12}(?:\.[0-9]{1,6})?")
SCORE_RE = re.compile(r"-?[0-9]{1,12}(?:\.[0-9]{1,6})?")
WEIGHT_RE = re.compile(r"-?[0-9]{1,6}(?:\.0{1,6})?")
FIELD_RE = re.compile(r"[A-Za-z][A-Za-z0-9_]{0,63}")
_HOUR_RE = re.compile(r"[0-9]{1,8}")
_BENIGN_RE = re.compile(r"benign|false.?positive")


# ------------------------------------------------------------------------------ values (6.3)

def clean(s, cap: int):
    """Untrusted text: ASCII whitespace -> space; C0, DEL, C1, surrogates, noncharacters,
    bidi and zero-width controls removed; spaces collapsed and trimmed; capped at `cap` code
    points (cap-1, rstrip, "…"). Empty or not a string -> None."""
    if not isinstance(s, str):
        return None
    out = []
    for ch in s:
        o = ord(ch)
        if ch in _WS:
            out.append(" ")
        elif o < 0x20 or 0x7F <= o <= 0x9F or 0xD800 <= o <= 0xDFFF or o in _STRIP:
            continue
        elif 0xFDD0 <= o <= 0xFDEF or (o & 0xFFFE) == 0xFFFE:
            continue
        else:
            out.append(ch)
    t = re.sub(" +", " ", "".join(out)).strip(" ")
    if not t:
        return None
    if len(t) > cap:
        t = t[:cap - 1].rstrip(" ") + "\u2026"
    return t


def weight(v):
    """A TI weight: -?[0-9]{1,6}(.0{1,6})? text, an int or an integral float, clamped 0..100;
    anything else (bool included) -> None."""
    if v is None or isinstance(v, bool):
        return None
    if isinstance(v, int):
        x = v
    elif isinstance(v, float):
        if not math.isfinite(v) or not v.is_integer():
            return None
        x = int(v)
    elif isinstance(v, str):
        s = v.strip(_WS)
        if not WEIGHT_RE.fullmatch(s):
            return None
        x = int(s.split(".")[0])
    else:
        return None
    return max(0, min(100, x))


def count(v):
    """[0-9]{1,12} text or a non-bool int in 0..10^12, else None."""
    if isinstance(v, bool):
        return None
    if isinstance(v, int):
        return v if 0 <= v < 10 ** 12 else None
    if isinstance(v, str) and INT_RE.fullmatch(v):
        return int(v)
    return None


def tval(v):
    """An epoch time: [0-9]{1,12}(.[0-9]{1,6})? text or a finite number, as float; else None."""
    if isinstance(v, bool):
        return None
    if isinstance(v, (int, float)):
        return float(v) if math.isfinite(v) and 0 <= v < 1e12 else None
    if isinstance(v, str) and TIME_RE.fullmatch(v):
        return float(v)
    return None


def score(v):
    """A risk score: -?[0-9]{1,12}(.[0-9]{1,6})? text or a finite number; empty -> 0.0;
    anything else -> None (counted in bad_scores, summed as 0)."""
    if isinstance(v, bool):
        return None
    if isinstance(v, (int, float)):
        return float(v) if math.isfinite(v) and abs(v) < 1e12 else None
    if isinstance(v, str) and SCORE_RE.fullmatch(v):
        return float(v)
    if v is None or v == "":
        return 0.0
    return None


def mv(v) -> list:
    """A Splunk multivalue: None -> [], a string -> [it], a list -> its strings."""
    if v is None:
        return []
    if isinstance(v, list):
        return [x for x in v if isinstance(x, str)]
    return [v] if isinstance(v, str) else []


_FOLD = str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz")


def fold(s: str) -> str:
    """ASCII-only case folding (X9: the same in every Python and JS version)."""
    return s.translate(_FOLD)


def rule_match(patterns, *names) -> bool:
    """Whether a cleaned rule name or title matches a pattern (ASCII case-fold; a trailing `*`
    is a prefix match)."""
    for p in patterns:
        q = fold(p)
        for n in names:
            if n is None:
                continue
            f = fold(n)
            if (q.endswith("*") and f.startswith(q[:-1])) or f == q:
                return True
    return False


def ipkey(a: str) -> tuple:
    x = ipaddress.ip_address(a)
    return (x.version, int(x))


def netkey(n) -> tuple:
    return (n.version, int(n.network_address), n.prefixlen)


# ------------------------------------------------------------------------------ settings (8)

DEFAULTS = {
    "enabled": False, "ti_mode": "feed", "notables": True, "risk": True, "threat_activity": False,
    "lookback_days": 90, "notable_fields": ["src", "src_ip", "dest", "dest_ip", "risk_object",
                                            "threat_object"],
    "risk_fields": ["risk_object", "threat_object"], "exclude_rules": ["webprint*"],
    "ti_derived_rules": ["Threat - Threat Activity Detected*", "Threat Activity Detected*",
                         "Threat - Threat List Activity*", "Threat - Threat Intelligence*"],
    "notable_mode": "auto", "max_ips": 2500, "chunk": 250, "concurrency": 2,
    "cache_ttl_s": 900, "include_private": False, "ti_min_prefix_v4": 16, "ti_min_prefix_v6": 32,
    "ti_min_weight": 1, "ti_max_age_days": 0, "ti_guard": True, "ti_xff": True, "targeted": True,
}
_RANGES = {"lookback_days": (1, 365), "max_ips": (1, 2500), "chunk": (50, 500),
           "concurrency": (1, 3), "cache_ttl_s": (0, 86400), "ti_min_prefix_v4": (8, 32),
           "ti_min_prefix_v6": (32, 128), "ti_min_weight": (0, 100), "ti_max_age_days": (0, 3650)}
_BOOLS = ("enabled", "notables", "risk", "threat_activity", "include_private", "ti_guard",
          "ti_xff", "targeted")
_ENUMS = {"ti_mode": ("feed", "display", "off"), "notable_mode": ("auto", "macro", "raw")}
_LISTS = {"notable_fields": (1, 12), "risk_fields": (1, 6)}
_PATS = {"exclude_rules": 64, "ti_derived_rules": 64}
SETTINGS_ERRORS = ("type", "enum", "range", "length", "field", "duplicate", "pattern")
# the settings that change what the searches return (the cache key, 6.6)
SEARCH_SETTINGS = ("ti_mode", "notables", "risk", "threat_activity", "lookback_days",
                   "notable_fields", "risk_fields", "notable_mode", "max_ips", "chunk",
                   "include_private", "targeted")


def field_ok(x) -> bool:
    """A field name that may reach SPL (3.2): ^[A-Za-z][A-Za-z0-9_]{0,63}$, not wp_*."""
    return isinstance(x, str) and FIELD_RE.fullmatch(x) is not None and \
        not fold(x).startswith("wp_")


def settings_from_dict(d: Mapping) -> tuple[dict, dict, list]:
    """(settings, errors {key: code}, dropped unknown keys sorted). An invalid value keeps the
    default and records its error code (SETTINGS_ERRORS)."""
    s = json.loads(json.dumps(DEFAULTS))
    errs: dict = {}
    dropped = sorted(k for k in d if k not in DEFAULTS)
    for k, v in d.items():
        if k not in DEFAULTS:
            continue
        if k in _BOOLS:
            if isinstance(v, bool):
                s[k] = v
            else:
                errs[k] = "type"
        elif k in _ENUMS:
            if v in _ENUMS[k]:
                s[k] = v
            else:
                errs[k] = "enum"
        elif k in _RANGES:
            lo, hi = _RANGES[k]
            if isinstance(v, int) and not isinstance(v, bool) and lo <= v <= hi:
                s[k] = v
            else:
                errs[k] = "range"
        elif k in _LISTS:
            lo, hi = _LISTS[k]
            if not isinstance(v, list) or not lo <= len(v) <= hi:
                errs[k] = "length"
            elif not all(field_ok(x) for x in v):
                errs[k] = "field"
            elif len(set(v)) != len(v):
                errs[k] = "duplicate"
            else:
                s[k] = list(v)
        elif k in _PATS:
            if not isinstance(v, list) or len(v) > _PATS[k]:
                errs[k] = "length"
            elif not all(isinstance(x, str) and 1 <= len(x) <= 128 and clean(x, 129) == x
                         and "*" not in x[:-1] for x in v):
                errs[k] = "pattern"
            else:
                s[k] = list(v)
    return s, errs, dropped


def settings_warnings(dropped) -> list[str]:
    """The warnings for keys dropped from a stored or imported settings object."""
    out = []
    for k in dropped:
        if k in REMOVED_SETTINGS:
            out.append(f"setting {k!r} is no longer supported and was dropped")
        else:
            out.append(f"unknown setting {clean(k, 64)!r} was dropped")
    return out


# ------------------------------------------------------------------------------ scope (6.2)

def _cfg_get(cfg, key):
    if cfg is None:
        return None
    if isinstance(cfg, Mapping):
        return cfg.get(key)
    return getattr(cfg, key, None)


def scope(report: Mapping, cfg, settings: Mapping) -> tuple[list[str], dict]:
    """(the addresses the post-pass looks up, counters): the report.ips rows whose ip is
    canonical, global (unless include_private) and outside the AFD backend, trusted proxies
    and APIM VIPs; by (anomalous, max_risk, requests, ip); at most max_ips, IPv6 at most 250."""
    rows = (report.get("ips") or {}).get("rows") or []
    infra = []
    for key in ("afd_backend", "trusted_proxies", "apim_vips"):
        for e in _cfg_get(cfg, key) or ():
            try:
                infra.append(ipaddress.ip_network(e, strict=False))
            except ValueError:
                continue
    st = {"rows": len(rows), "invalid": 0, "non_global": 0, "infra": 0, "v6_skipped": 0}
    cand = []
    for r in rows:
        a = ctx_address(r.get("ip"))
        if a is None or a != r.get("ip"):
            st["invalid"] += 1
            continue
        x = ipaddress.ip_address(a)
        if not settings["include_private"] and non_global(a):
            st["non_global"] += 1
            continue
        if any(x.version == n.version and x in n for n in infra):
            st["infra"] += 1
            continue
        cand.append(r)
    cand.sort(key=lambda r: (-(r.get("anomalies", 0) > 0),
                             -(r.get("max_risk") if r.get("max_risk") is not None else -1),
                             -r.get("requests", 0), r["ip"]))
    out, v6 = [], 0
    for r in cand:
        if len(out) >= settings["max_ips"]:
            break
        if ":" in r["ip"]:
            if v6 >= CTX_V6_MAX:
                st["v6_skipped"] += 1
                continue
            v6 += 1
        out.append(r["ip"])
    st["cap"] = settings["max_ips"]
    st["ips"] = len(out)
    return out, st


def scope_digest(scope_ips) -> str:
    return hashlib.sha256("\n".join(scope_ips).encode("utf-8")).hexdigest()


# ------------------------------------------------------------------------------ TI (6.4)

def _feed_of(lip, k, d, w, x, t) -> dict:
    return {"lip": lip, "k": clean(k if isinstance(k, str) else None, CTX_NAME),
            "d": clean(d if isinstance(d, str) else None, CTX_TEXT), "w": weight(w),
            "x": isinstance(x, str) and fold(x.strip(_WS)) in ("1", "true"), "t": tval(t)}


def _first(v):
    vals = mv(v)
    if not vals:
        return None, 0
    vals = sorted(vals)
    return vals[0], len(vals) - 1


def _feed_drop(f: dict, settings: Mapping, fetched_at: float):
    """The rejection reason of one feed row (disabled, expired, low_weight) or None."""
    if f["x"]:
        return "disabled"
    if settings["ti_max_age_days"] and f["t"] is not None and \
            f["t"] < fetched_at - settings["ti_max_age_days"] * 86400:
        return "expired"
    if (1 if f["w"] is None else f["w"]) < settings["ti_min_weight"]:
        return "low_weight"
    return None


def ti_parse(ti: Mapping, settings: Mapping, fetched_at: float) -> dict:
    """The TI part of an input -> {hits, ranges, rejected, truncated} (pure). Exact rows come
    as variant A2 (one row per feed) or C (wp_r JSON objects); each feed must be an exact
    listing of the address (ctx_address(lip) == wp_ip)."""
    rej: dict = {}

    def bump(k, n=1):
        rej[k] = rej.get(k, 0) + n

    hits: dict = {}
    for row in ti.get("exact") or ():
        if not isinstance(row, Mapping):
            bump("bad_row")
            continue
        a = row.get("wp_ip")
        if not isinstance(a, str) or ctx_address(a) != a:
            bump("invalid")
            continue
        n = count(row.get("n"))
        if n is None:
            bump("bad_row")
            continue
        roles = sorted(set(r for r in mv(row.get("roles")) if r in ROLES))
        feeds = []
        if "wp_r" in row:                                # variant C: JSON objects
            for js in mv(row.get("wp_r")):
                try:
                    o = json.loads(js)
                except ValueError:
                    bump("bad_row")
                    continue
                if not isinstance(o, dict):
                    bump("bad_row")
                    continue
                feeds.append(_feed_of(o.get("l"), o.get("k"), o.get("d"), o.get("w"),
                                      o.get("x"), o.get("t")))
        else:                                            # variant A2: one row per feed
            k, _ = _first(row.get("wp_tk"))
            d, dd = _first(row.get("wp_d"))
            w, dw = _first(row.get("wp_w"))
            lip, _ = _first(row.get("wp_lip"))
            x, _ = _first(row.get("wp_x"))
            t, _ = _first(row.get("wp_t"))
            if dd or dw:
                bump("multivalue", max(dd, dw))
            feeds.append(_feed_of(lip, k, d, w, x, t))
        h = hits.setdefault(a, {"roles": set(), "n": 0, "feeds": []})
        h["roles"].update(roles)
        h["n"] = max(h["n"], n)
        h["feeds"].extend(feeds)

    out_hits = {}
    for a, h in hits.items():
        keep = []
        for f in h["feeds"]:
            if ctx_address(f["lip"] if isinstance(f["lip"], str) else None) != a:
                bump("not_exact")
                continue
            if f["k"] is None:
                bump("invalid")
                continue
            why = _feed_drop(f, settings, fetched_at)
            if why:
                bump(why)
                continue
            keep.append(f)
        byk: dict = {}
        for f in sorted(keep, key=lambda f: (f["k"], f["d"] or "",
                                             -1 if f["w"] is None else f["w"])):
            if f["k"] in byk:
                byk[f["k"]]["dup"] += 1
            else:
                byk[f["k"]] = {"k": f["k"], "d": f["d"], "w": f["w"], "dup": 0}
        if not byk:
            continue
        if non_global(a):
            bump("non_global")
            continue
        roles = sorted(h["roles"])
        kind = "conn" if any(r in CONN for r in roles) else ("xff" if "xff" in roles else "extra")
        out_hits[a] = {"roles": roles, "n": h["n"], "kind": kind,
                       "feeds": [byk[k] for k in sorted(byk)]}

    ranges, seen = [], set()
    caps = {"cidr": CTX_TI_CIDR_MAX, "dash": CTX_TI_DASH_MAX, "v6": CTX_TI_V6_MAX}
    nkind = {"cidr": 0, "dash": 0, "v6": 0}
    trunc: dict = {}
    mp = {4: settings["ti_min_prefix_v4"], 6: settings["ti_min_prefix_v6"]}
    if settings["ti_mode"] == "display":
        mp = dict(CTX_DISPLAY_MIN_PREFIX)
    for row in ti.get("ranges") or ():
        if not isinstance(row, Mapping):
            bump("bad_row")
            continue
        ip = row.get("ip")
        kind = "dash" if isinstance(ip, str) and "-" in ip else (
            "cidr" if isinstance(ip, str) and "/" in ip else "v6")
        nkind[kind] += 1
        if nkind[kind] > caps[kind]:
            trunc[kind] = True
            continue
        ents, why = ctx_range(ip, mp)
        if why:
            bump(why)
            continue
        f = _feed_of(None, row.get("threat_key"), row.get("description"), row.get("weight"),
                     row.get("disabled"), row.get("time"))
        if f["k"] is None:
            bump("invalid")
            continue
        why = _feed_drop(f, settings, fetched_at)
        if why:
            bump(why)
            continue
        for text, net in ents:
            key = (text, f["k"])
            if key in seen:
                bump("duplicate")
                continue
            seen.add(key)
            ranges.append({"entry": text, "net": net, "k": f["k"], "d": f["d"], "w": f["w"],
                           "kind": kind})
    ranges.sort(key=lambda r: (netkey(r["net"]), r["k"]))
    tr = ti.get("truncated")
    for k in ("exact", "xff", "read"):
        if isinstance(tr, Mapping) and tr.get(k) is True:      # a flag is a JSON true (F7)
            trunc[k] = True
    return {"hits": out_hits, "ranges": ranges, "rejected": dict(sorted(rej.items())),
            "truncated": dict(sorted(trunc.items()))}


def _contains(net, a: str) -> bool:
    x = ipaddress.ip_address(a)
    return x.version == net.version and x in net


def guard(parsed: dict, ti: Mapping, settings: Mapping) -> tuple[list, dict]:
    """(fed range list, guard info): the blast-radius guard of the feed (6.4 step 4). Exact
    hits are always fed (bounded by the xff cap)."""
    rngs = parsed["ranges"]
    info = {"window_total": count(ti.get("window_total")) or 0, "truncated": False,
            "dropped": [], "range_effect": 0, "total_dropped": False}
    if not settings["ti_guard"] or not rngs:
        return rngs, info
    g = ti.get("guard") if isinstance(ti.get("guard"), Mapping) else {}
    if g.get("truncated") is True:
        info["truncated"] = True
        return [], info
    addrs = sorted({a for a in (x.get("wp_ip") for x in g.get("rows") or ()
                                if isinstance(x, Mapping))
                    if isinstance(a, str) and ctx_address(a) == a}, key=ipkey)
    wt = info["window_total"]
    per_max = max(CTX_GUARD_RANGE_MIN, wt // 100)
    fed, union = [], set()
    eff: dict = {}
    for r in rngs:
        if r["entry"] not in eff:
            eff[r["entry"]] = sorted(a for a in addrs if _contains(r["net"], a))
    for r in rngs:
        m = eff[r["entry"]]
        if len(m) > per_max:
            info["dropped"].append([r["entry"], len(m)])
            continue
        fed.append(r)
        union.update(m)
    exact = set(parsed["hits"])
    only = union - exact
    info["range_effect"] = len(only)
    if len(only) > wt * 5 // 100 and len(only) >= CTX_GUARD_TOTAL_MIN:
        info["total_dropped"] = True
        top = sorted({r["entry"]: len(eff[r["entry"]]) for r in fed}.items(),
                     key=lambda x: (-x[1], x[0]))
        info["dropped"].extend([[e, n] for e, n in top[:5]])
        fed = []
    dd: dict = {}
    for e, n in info["dropped"]:
        dd[e] = n
    info["dropped"] = [[e, dd[e]] for e in sorted(dd, key=lambda e: (-dd[e], e))][:16]
    return fed, info


def threat_list(ctx_input: Mapping, static, settings: Mapping | None = None):
    """(the run's cfg.threat_ips, stats): `static` as given, then the fed exact hits (conn, and
    xff up to CTX_TI_XFF_MAX when ti_xff) by address, then the guarded ranges. Nothing is fed
    unless ti_mode is feed, the input's ti.mode is feed and its status is ok or partial."""
    settings = settings or settings_from_dict(ctx_input.get("settings") or {})[0]
    ti = ctx_input.get("ti") or {}
    lst = list(static)
    present = set(lst)
    st = {"static": len(lst), "exact": 0, "xff": 0, "ranges": 0, "skipped_dup": 0}
    if settings["ti_mode"] != "feed" or ti.get("status") not in ("ok", "partial") or \
            ti.get("mode") != "feed":
        st.update(entries=len(lst), sha256=None, fed=False)
        return lst, st
    p = ti_parse(ti, settings, tval(ctx_input.get("fetched_at")) or 0.0)
    fed_ranges, _ = guard(p, ti, settings)
    ex = sorted((a for a, h in p["hits"].items() if h["kind"] == "conn"
                 or (h["kind"] == "xff" and settings["ti_xff"])),
                key=lambda a: (0 if p["hits"][a]["kind"] == "conn" else 1, ipkey(a)))
    nx = 0
    exact_entries = []
    for a in ex:
        if p["hits"][a]["kind"] == "xff":
            nx += 1
            if nx > CTX_TI_XFF_MAX:
                continue
        exact_entries.append(a)
    exact_entries.sort(key=ipkey)
    for a in exact_entries:
        if a in present:
            st["skipped_dup"] += 1
            continue
        present.add(a)
        lst.append(a)
        st["xff" if p["hits"][a]["kind"] == "xff" else "exact"] += 1
    for r in fed_ranges:
        if r["entry"] in present:
            st["skipped_dup"] += 1
            continue
        present.add(r["entry"])
        lst.append(r["entry"])
        st["ranges"] += 1
    st["entries"] = len(lst)
    st["sha256"] = hashlib.sha256("\n".join(lst).encode("utf-8")).hexdigest()
    st["fed"] = True
    return lst, st


# ------------------------------------------------------------------------------ build (6.5)

def _r2(x: float) -> float:
    return round(x, 2)


def _status(src: Mapping, extra_partial) -> tuple:
    s = src.get("status")
    s = s if s in STATUSES else "error"
    reason = src.get("reason") if src.get("reason") in REASONS else None
    if s in ("not_available", "error", "off") and reason is None:
        reason = "error" if s == "error" else ("disabled" if s == "off" else "error")
    pr = sorted(set(x for x in mv(src.get("partial")) if x in PARTIAL_ORDER) | set(extra_partial),
                key=PARTIAL_ORDER.index)
    if s == "ok" and pr:
        s = "partial"
    if s not in ("ok", "partial"):
        pr = []
    msg = clean(src.get("message"), 300) if isinstance(src.get("message"), str) else None
    return s, reason if s not in ("ok", "partial") else None, msg, pr


def _signals_by_addr(report: Mapping) -> dict:
    out: dict = {}
    for a in report.get("anomalies") or ():
        if a.get("kind") != "ip":
            continue
        addr = (a.get("entity") or "")[3:].split("|", 1)[0]
        for s in a.get("signals") or ():
            out.setdefault(addr, []).append((int(s.get("severity", 0)), s.get("kind", "")))
    return out


def _src(ctx_input: Mapping, name: str) -> Mapping:
    v = ctx_input.get(name)
    return v if isinstance(v, Mapping) else {"status": "off", "reason": "disabled"}


def build(report: Mapping, ctx_input: Mapping | None, cfg):
    """(report.context, {ip: row ctx}) of a report and a context input, or None without an
    input. Raises ValueError for an input that is not a ctx_input v1, has invalid settings or
    was fetched for another report (its scope_ips differ from this report's scope)."""
    if ctx_input is None:
        return None
    if not isinstance(ctx_input, Mapping) or ctx_input.get("format") != CTX_INPUT_FORMAT or \
            ctx_input.get("version") != CTX_INPUT_VERSION:
        raise ValueError("not a context input")
    settings, errs, _ = settings_from_dict(ctx_input.get("settings") or {})
    if errs:
        raise ValueError("invalid settings in context input")
    sc, sc_st = scope(report, cfg, settings)
    if list(ctx_input.get("scope_ips") or []) != sc:
        raise ValueError("context input was fetched for another report")
    insc = set(sc)
    rows_by_ip = {r["ip"]: r for r in (report.get("ips") or {}).get("rows") or []}
    sig = _signals_by_addr(report)
    fetched = tval(ctx_input.get("fetched_at")) or 0.0
    win = ctx_input.get("window")
    if not isinstance(win, list) or len(win) != 2:
        win = [0, 0]
    w0, w1 = (tval(x) or 0.0 for x in win)
    lb = settings["lookback_days"]
    req_earliest = math.floor(w0) - lb * 86400
    ips: dict = {}

    def slot(a):
        return ips.setdefault(a, {})

    # ---- TI
    ti = _src(ctx_input, "ti")
    tst, treason, tmsg, tpr = _status(ti, [])
    ti_out = {"status": tst, "reason": treason, "message": tmsg, "partial": tpr,
              "mode": settings["ti_mode"]}
    ti_ok = tst in ("ok", "partial")
    if ti_ok:
        p = ti_parse(ti, settings, fetched)
        feed = settings["ti_mode"] == "feed" and ti.get("mode") == "feed"
        fed_ranges, ginfo = guard(p, ti, settings) if feed else (p["ranges"], None)
        _, tl = threat_list(ctx_input, _cfg_get(cfg, "threat_ips") or [], settings)
        fed_set = set()
        if feed:
            fl, _ = threat_list(ctx_input, [], settings)
            fed_set = set(fl)
        extra = []
        if p["truncated"]:
            extra.append("read_truncated" if p["truncated"].get("read") else "truncated")
        if ginfo and (ginfo["dropped"] or ginfo["total_dropped"]):
            extra.append("too_broad_effect")
        if ginfo and ginfo["truncated"]:
            extra.append("guard_truncated")
        lk = ti.get("lookup") or {}
        if isinstance(lk, Mapping) and lk.get("filter") is True and ti.get("variant") == "C":
            extra.append("lookup_filter_ignored")
        tst, treason, tmsg, tpr = _status(ti, extra)
        nk = {"cidr": 0, "dash": 0, "v6": 0}
        for r in p["ranges"]:
            nk[r["kind"]] += 1
        ti_out.update(
            status=tst, partial=tpr,
            variant=ti.get("variant") if ti.get("variant") in ("A2", "C") else None,
            exact_hits=sum(1 for h in p["hits"].values() if h["kind"] == "conn"),
            xff_hits=sum(1 for h in p["hits"].values() if h["kind"] == "xff"),
            extras_only=sum(1 for h in p["hits"].values() if h["kind"] == "extra"),
            ranges=nk, rejected=p["rejected"], truncated=p["truncated"],
            guard=None if ginfo is None else {k: ginfo[k] for k in (
                "window_total", "range_effect", "truncated", "total_dropped", "dropped")},
            feed=None if not feed else {k: tl[k] for k in (
                "static", "exact", "xff", "ranges", "entries", "skipped_dup", "sha256")})

        def entries_for(a):
            ents = []
            h = p["hits"].get(a)
            if h:
                for f in h["feeds"]:
                    ents.append({"entry": a, "threat_key": f["k"], "description": f["d"],
                                 "weight": f["w"], "fed": a in fed_set})
            for r in p["ranges"]:
                if _contains(r["net"], a):
                    ents.append({"entry": r["entry"], "threat_key": r["k"], "description": r["d"],
                                 "weight": r["w"], "fed": r["entry"] in fed_set})
            return ents

        for a in sc:
            ents = entries_for(a)
            if ents:
                ws = [e["weight"] for e in ents if e["weight"] is not None]
                h = p["hits"].get(a)
                slot(a)["ti"] = {"entries": ents[:CTX_TI_PER_IP],
                                 "more": max(0, len(ents) - CTX_TI_PER_IP),
                                 "w": max(ws) if ws else None, "fed": any(e["fed"] for e in ents),
                                 "seen_in": h["roles"] if h else []}
        hl = []
        korder = {"conn": 0, "xff": 1}
        for a in sorted(p["hits"], key=lambda a: (korder.get(p["hits"][a]["kind"], 2), ipkey(a))):
            h = p["hits"][a]
            row = rows_by_ip.get(a)
            ws = [f["w"] for f in h["feeds"] if f["w"] is not None]
            if row is not None:
                att = "attributed"
            elif h["kind"] == "xff":
                att = "claimed"
            else:
                att = "unlisted"
            web031 = None if row is None else any(k == "threat_intel_ip" for _, k in sig.get(a, ()))
            hl.append({"ip": a, "keys": [f["k"] for f in h["feeds"]][:CTX_TI_PER_IP],
                       "w": max(ws) if ws else None, "seen_in": h["roles"], "requests": h["n"],
                       "fed": a in fed_set, "row": row is not None, "attribution": att,
                       "web031": web031})
        ti_out["hits"] = {"total": len(hl), "list": hl[:CTX_TI_HITS_LIST]}

    # ---- notables
    nb = _src(ctx_input, "notables")
    fields = settings["notable_fields"]
    mode = nb.get("mode") if nb.get("mode") in ("macro", "raw") else "raw"
    nb_failed = set(a for a in mv(nb.get("failed_ips")) if a in insc)
    eff = tval(nb.get("effective_earliest"))
    nextra = []
    if nb_failed:
        nextra.append("failed")
    if count(nb.get("truncated_ips")):
        nextra.append("truncated")
    if mv(nb.get("warnings")):
        nextra.append("warnings")
    if eff is not None and eff > req_earliest + 60:
        nextra.append("lookback_clamped")
    if nb.get("plan") == "noterm":
        nextra.append("noterm")
    nst, nreason, nmsg, npr = _status(nb, nextra)
    nb_ok = nst in ("ok", "partial")
    status_known = nb_ok and mode == "macro" and nb.get("status_unknown") is not True
    nb_out = {"status": nst, "reason": nreason, "message": nmsg, "partial": npr,
              "mode": mode if nb_ok else None, "plan": nb.get("plan") if nb_ok else None,
              "status_known": status_known,
              "urgency_source": ("urgency" if mode == "macro" else "severity") if nb_ok else None,
              "effective_earliest": eff if nb_ok else None,
              "requested_earliest": float(req_earliest)}
    rules_roll: dict = {}
    if nb_ok:
        rej = oos = 0
        excl_n, excl_rules = 0, {}
        per: dict = {}
        for row in nb.get("rows") or ():
            if not isinstance(row, Mapping):
                rej += 1
                continue
            a = row.get("wp_ip")
            a = a if isinstance(a, str) else None      # a list is not an address (as JS Set.has)
            if a not in insc or a in nb_failed:
                oos += 1
                continue
            cnts = {k: count(row.get(k)) for k in ("n", "n_prior", "n_in", "n_after", "n_open",
                                                   "n_unknown", "u_max", "rmore")}
            if any(cnts[k] is None for k in ("n", "n_prior", "n_in", "n_after")) or cnts["n"] == 0:
                rej += 1
                continue
            rule = clean(row.get("wp_rule"), CTX_NAME) or "(unknown)"
            title = clean(row.get("title"), CTX_NAME) or rule
            if rule_match(settings["exclude_rules"], rule, title):
                excl_n += cnts["n"]
                excl_rules[rule] = excl_rules.get(rule, 0) + cnts["n"]
                continue
            fs = set()
            for x in row.get("fs").split(",") if isinstance(row.get("fs"), str) else []:
                if INT_RE.fullmatch(x) and int(x) < len(fields):
                    fs.add(fields[int(x)])
            sides = sorted(set(SIDE_OF.get(f, "other") for f in fs))
            g = per.setdefault(a, {}).setdefault(rule, {
                "rule": rule, "title": title, "n": 0, "prior": 0, "in": 0, "after": 0, "open": 0,
                "unknown": 0, "urgency": 0, "first": None, "last": None, "sides": set(),
                "by_side": {}, "hours": set(), "lab": None, "rmore": 0,
                "tm": rule_match(settings["ti_derived_rules"], rule, title)})
            g["n"] += cnts["n"]
            g["prior"] += cnts["n_prior"]
            g["in"] += cnts["n_in"]
            g["after"] += cnts["n_after"]
            g["open"] += cnts["n_open"] or 0
            g["unknown"] += cnts["n_unknown"] if cnts["n_unknown"] is not None else cnts["n"]
            g["urgency"] = max(g["urgency"], min(5, cnts["u_max"] or 0))
            g["rmore"] = max(g["rmore"], cnts["rmore"] or 0)
            f, l = tval(row.get("first")), tval(row.get("last"))
            if f is not None:
                g["first"] = f if g["first"] is None else min(g["first"], f)
            if l is not None:
                g["last"] = l if g["last"] is None else max(g["last"], l)
            g["sides"].update(sides)
            for s in sides:
                g["by_side"][s] = g["by_side"].get(s, 0) + cnts["n"]
            for h in mv(row.get("hours")):
                if _HOUR_RE.fullmatch(h):
                    g["hours"].add(int(h))
            et = tval(row.get("event_time"))
            eid0 = row.get("event_id")
            eid = eid0 if isinstance(eid0, str) and EVENT_ID_RE.fullmatch(eid0) else None
            lab = (et if et is not None else -1.0, eid or "", {
                "status": clean(row.get("status"), CTX_NAME) if mode == "macro" else None,
                "owner": owner_of_input(row.get("owner")) if mode == "macro" else None,
                "disposition": clean(row.get("disposition"), CTX_NAME) if mode == "macro" else None,
                "event_id": eid, "event_time": et})
            if g["lab"] is None or (lab[0], lab[1]) > (g["lab"][0], g["lab"][1]):
                g["lab"] = lab
        nb_out.update(
            rejected_rows=rej, out_of_scope=oos, excluded=excl_n,
            excluded_rules=[[r, n] for r, n in sorted(excl_rules.items(),
                                                      key=lambda x: (-x[1], x[0]))][:CTX_EXCLUDED_LIST],
            failed=len(nb_failed), truncated_ips=count(nb.get("truncated_ips")) or 0,
            chunks=count(nb.get("chunks")) or 0,
            warnings=[clean(m, 300) for m in mv(nb.get("warnings"))][:4])
        for a in sorted(per, key=ipkey):
            rr = per[a]
            row = rows_by_ip.get(a, {})
            fs0, ls0 = tval(row.get("first_seen")), tval(row.get("last_seen"))
            ind = [g for g in rr.values() if not g["tm"]]
            tm = [g for g in rr.values() if g["tm"]]
            near = None
            if fs0 is not None and ls0 is not None:
                lo, hi = fs0 - CTX_NEAR_S, ls0 + CTX_NEAR_S
                near = any(h * 3600 < hi and h * 3600 + 3600 > lo for g in ind for h in g["hours"])
            rules = sorted(ind, key=lambda g: (-g["open"], -g["n"], g["rule"]))
            by_side: dict = {}
            for g in ind:
                for s, n in g["by_side"].items():
                    by_side[s] = by_side.get(s, 0) + n
            out_rules = []
            for g in rules[:CTX_RULES_PER_IP]:
                lab = g["lab"][2]
                out_rules.append({"rule": g["rule"], "title": g["title"], "n": g["n"],
                                  "prior": g["prior"], "in": g["in"], "after": g["after"],
                                  "open": g["open"] if status_known else None,
                                  "urgency": g["urgency"], "first": g["first"], "last": g["last"],
                                  "sides": sorted(g["sides"]), "status": lab["status"],
                                  "owner": lab["owner"], "disposition": lab["disposition"],
                                  "event_id": lab["event_id"], "event_time": lab["event_time"]})
            n_all = sum(g["n"] for g in ind)
            ent = {"n": n_all, "prior": sum(g["prior"] for g in ind),
                   "in": sum(g["in"] for g in ind), "after": sum(g["after"] for g in ind),
                   "open": sum(g["open"] for g in ind) if status_known else None,
                   "unknown": sum(g["unknown"] for g in ind) if status_known else None,
                   "urgency": max([g["urgency"] for g in ind], default=0),
                   "first": min([g["first"] for g in ind if g["first"] is not None], default=None),
                   "last": max([g["last"] for g in ind if g["last"] is not None], default=None),
                   "by_side": dict(sorted(by_side.items())), "near": near,
                   "benign_dispo": status_known and any(
                       g["lab"][2]["disposition"] and
                       _BENIGN_RE.search(fold(g["lab"][2]["disposition"])) for g in ind),
                   "rules": out_rules, "rules_more": max(0, len(rules) - CTX_RULES_PER_IP),
                   "rules_cut": sum(g["rmore"] for g in ind),
                   "tm": {"n": sum(g["n"] for g in tm),
                          "rules": sorted(g["rule"] for g in tm)[:4]}}
            slot(a)["notables"] = ent
            for g in ind:
                ru = rules_roll.setdefault(g["rule"], {"rule": g["rule"], "title": g["title"],
                                                       "ips": 0, "pairs": 0, "open": 0})
                ru["ips"] += 1
                ru["pairs"] += g["n"]
                ru["open"] += g["open"] if status_known else 0

    # ---- risk
    rk = _src(ctx_input, "risk")
    rfields = settings["risk_fields"]
    rk_failed = set(a for a in mv(rk.get("failed_ips")) if a in insc)
    rextra = (["failed"] if rk_failed else []) + \
        (["truncated"] if count(rk.get("truncated_ips")) else []) + \
        (["warnings"] if mv(rk.get("warnings")) else [])
    reff = tval(rk.get("effective_earliest"))
    if reff is not None and reff > req_earliest + 60:
        rextra.append("lookback_clamped")
    rst, rreason, rmsg, rpr = _status(rk, rextra)
    rk_ok = rst in ("ok", "partial")
    rk_out = {"status": rst, "reason": rreason, "message": rmsg, "partial": rpr,
              "effective_earliest": reff if rk_ok else None}
    if rk_ok:
        per, rej, bad = {}, 0, 0
        for row in rk.get("rows") or ():
            if not isinstance(row, Mapping):
                rej += 1
                continue
            a = row.get("wp_ip")
            a = a if isinstance(a, str) else None
            if a not in insc or a in rk_failed:
                continue
            n, npr = count(row.get("n")), count(row.get("n_prior"))
            sc_ = score(row.get("score"))
            if n is None or npr is None or n == 0:
                rej += 1
                continue
            if sc_ is None:
                bad += 1
                sc_ = 0.0
            fs = set()
            for x in row.get("fs").split(",") if isinstance(row.get("fs"), str) else []:
                if INT_RE.fullmatch(x) and int(x) < len(rfields):
                    fs.add(rfields[int(x)])
            sides = set(RISK_SIDE_OF.get(f, "other") for f in fs)
            side = "object" if "object" in sides else ("threat" if "threat" in sides else "other")
            rule = clean(row.get("wp_rule"), CTX_NAME) or "(unknown)"
            g = per.setdefault(a, {}).setdefault((rule, side), {
                "rule": rule, "side": side, "score": 0.0, "n": 0, "prior": 0, "first": None,
                "last": None})
            g["score"] += sc_ if side == "object" else 0.0
            g["n"] += n
            g["prior"] += npr
            f, l = tval(row.get("first")), tval(row.get("last"))
            if f is not None:
                g["first"] = f if g["first"] is None else min(g["first"], f)
            if l is not None:
                g["last"] = l if g["last"] is None else max(g["last"], l)
        rk_out.update(rejected_rows=rej, bad_scores=bad, failed=len(rk_failed))
        for a in sorted(per, key=ipkey):
            gs = sorted(per[a].values(), key=lambda g: (g["rule"], g["side"]))
            tot = 0.0
            for g in gs:
                tot += g["score"]
            top = sorted(gs, key=lambda g: (-g["score"], -g["n"], g["rule"], g["side"]))
            slot(a)["risk"] = {
                "score": _r2(tot),
                "events": {s: sum(g["n"] for g in gs if g["side"] == s)
                           for s in ("object", "threat", "other")},
                "prior": sum(g["prior"] for g in gs),
                "first": min([g["first"] for g in gs if g["first"] is not None], default=None),
                "last": max([g["last"] for g in gs if g["last"] is not None], default=None),
                "rules": [[g["rule"], g["side"], _r2(g["score"]), g["n"]]
                          for g in top[:CTX_RISK_RULES_PER_IP]],
                "rules_more": max(0, len(top) - CTX_RISK_RULES_PER_IP)}

    # ---- threat_activity
    ta = _src(ctx_input, "threat_activity")
    ast, areason, amsg, apr = _status(ta, ["failed"] if mv(ta.get("failed_ips")) else [])
    ta_out = {"status": ast, "reason": areason, "message": amsg, "partial": apr}
    if ast in ("ok", "partial"):
        per = {}
        for row in ta.get("rows") or ():
            if not isinstance(row, Mapping):
                continue
            a = row.get("wp_ip")
            a = a if isinstance(a, str) else None
            n = count(row.get("n"))
            if a not in insc or not n:
                continue
            c = clean(row.get("wp_c"), CTX_NAME) or "(unknown)"
            g = per.setdefault(a, {"n": 0, "c": set(), "first": None, "last": None})
            g["n"] += n
            g["c"].add(c)
            f, l = tval(row.get("first")), tval(row.get("last"))
            if f is not None:
                g["first"] = f if g["first"] is None else min(g["first"], f)
            if l is not None:
                g["last"] = l if g["last"] is None else max(g["last"], l)
        for a in sorted(per, key=ipkey):
            g = per[a]
            slot(a)["activity"] = {"n": g["n"], "collections": sorted(g["c"])[:4],
                                   "first": g["first"], "last": g["last"]}

    # ---- rows and totals
    T = {"ips_ti": 0, "ips_ti_fed": 0, "ips_notables": 0, "ips_open": 0 if status_known else None,
         "ips_prior": 0, "ips_in": 0, "ips_after": 0, "ips_tm": 0, "pairs": 0,
         "gap": 0 if nb_ok else None, "gap_ti_only": 0 if nb_ok else None,
         "closed_disagree": 0 if status_known else None, "ips_risk": 0, "risk_score": 0.0}
    row_ctx = {}
    for a in sc:
        e = ips.get(a, {})
        row = rows_by_ip.get(a, {})
        mal = row.get("verdict") == "likely_malicious"
        sevs = [(s, k) for s, k in sig.get(a, ()) if s >= 3]
        ti_only = bool(sevs) and all(k == "threat_intel_ip" for _, k in sevs)
        driver = None
        if sig.get(a):
            driver = sorted(sig[a], key=lambda x: (-x[0], x[1]))[0][1]
        c: dict = {}
        if ti_ok:
            t = e.get("ti")
            c["ti"] = {"hit": True, "w": t["w"], "fed": t["fed"]} if t else {"hit": False}
            if t:
                T["ips_ti"] += 1
                T["ips_ti_fed"] += 1 if t["fed"] else 0
        else:
            c["ti"] = None
        if nb_ok and a not in nb_failed:
            n = e.get("notables")
            nn = n["n"] if n else 0
            tmn = n["tm"]["n"] if n else 0
            c["nb"] = nn
            c["open"] = (n["open"] if n else 0) if status_known else None
            c["prior"] = n["prior"] if n else 0
            c["tm"] = tmn
            c["near"] = n["near"] if n else False
            gap = mal and nn == 0 and tmn == 0
            c["gap"] = gap
            c["ti_only"] = ti_only if mal else None
            c["driver"] = driver if mal else None
            cd = None
            if status_known:
                cd = bool(mal and n and nn > 0 and
                          ((n["open"] == 0 and n["unknown"] == 0) or n["benign_dispo"]))
            c["cd"] = cd
            if nn:
                T["ips_notables"] += 1
                T["pairs"] += nn
                if status_known and n["open"]:
                    T["ips_open"] += 1
                T["ips_prior"] += 1 if n["prior"] else 0
                T["ips_in"] += 1 if n["in"] else 0
                T["ips_after"] += 1 if n["after"] else 0
            if tmn:
                T["ips_tm"] += 1
            if gap:
                T["gap"] += 1
                if ti_only:
                    T["gap_ti_only"] += 1
            if cd:
                T["closed_disagree"] += 1
        else:
            c.update(nb=None, open=None, prior=None, tm=None, near=None, gap=None, ti_only=None,
                     driver=None, cd=None)
        if rk_ok and a not in rk_failed:
            r = e.get("risk")
            c["risk"] = r["score"] if r else 0.0
            if r:
                T["ips_risk"] += 1
                T["risk_score"] += r["score"]
        else:
            c["risk"] = None
        c["shared"] = (row.get("sessions") or 0) >= CTX_SHARED_SESSIONS
        row_ctx[a] = c
    T["risk_score"] = _r2(T["risk_score"])
    gw = None
    if nb_ok:
        gfrom = float(req_earliest) if eff is None else max(float(req_earliest), eff)
        gw = [gfrom, fetched]
    sc_st.update(basis="ips_rows", looked_up=len(sc) - len(nb_failed) if nb_ok else 0)
    rules = sorted(rules_roll.values(), key=lambda r: (-r["ips"], -r["pairs"], r["rule"]))
    es = ctx_input.get("es") if isinstance(ctx_input.get("es"), Mapping) else {}
    ctx = {"version": CTX_VERSION, "fetched_at": fetched,
           "targeted": ctx_input.get("target") is not None,
           "window": {"start": w0, "end": w1}, "lookback_days": lb, "gap_window": gw,
           "es": {"present": es.get("present") is True, "version": clean(es.get("version"), 32)},
           "scope": dict(sorted(sc_st.items())),
           "failed": sorted(nb_failed | rk_failed, key=ipkey),
           "sources": {"ti": ti_out, "notables": nb_out, "risk": rk_out, "threat_activity": ta_out},
           "totals": T, "rules": rules[:CTX_RULES_TOP],
           "ips": {a: ips[a] for a in sorted(ips, key=ipkey)}}
    return _jsonable(ctx), {a: _jsonable(v) for a, v in row_ctx.items()}


def _jsonable(o):
    if isinstance(o, dict):
        return {k: _jsonable(v) for k, v in o.items()}
    if isinstance(o, (list, tuple)):
        return [_jsonable(v) for v in o]
    if isinstance(o, set):
        return sorted(o)
    return o


def attach(report: dict, ctx_input: Mapping | None, cfg) -> dict:
    """Put report.context and the rows' ctx keys on `report` in place (an earlier context is
    replaced; without an input both are removed). Returns the report. A report with an IP
    allow-list applied is finalized again (DESIGN.md 29.6): its Splunk TI conflicts follow the
    new context."""
    res = build(report, ctx_input, cfg)
    report.pop("context", None)
    rows = (report.get("ips") or {}).get("rows") or []
    for r in rows:
        r.pop("ctx", None)
    if res is not None:
        ctx, row_ctx = res
        report["context"] = ctx
        for r in rows:
            if r.get("ip") in row_ctx:
                r["ctx"] = row_ctx[r["ip"]]
    if "allowlist" in report:
        from . import allowlist
        allowlist.finalize(report)
    return report


def apply(report: Mapping, ctx_input: Mapping | None, cfg) -> dict:
    """A deep copy of `report` with context and row ctx (attach)."""
    return attach(json.loads(json.dumps(report)), ctx_input, cfg)


# ------------------------------------------------------------------------------ owners (UX17)

def owner_of_input(v):
    """The owner class an input row may carry: an enum value as is, any other non-empty text
    -> "assigned" (a name never survives), empty -> None."""
    if v in OWNER_CLASSES:
        return v
    return "assigned" if isinstance(v, str) and v.strip(_WS) else None


def owner_class(owner, user) -> str:
    """The fetcher's mapping of an ES owner: empty or "unassigned" -> unassigned; the current
    Splunk user -> you; anything else -> assigned. The name itself is dropped here."""
    o = owner.strip(_WS) if isinstance(owner, str) else ""
    if not o or fold(o) == "unassigned":
        return "unassigned"
    if isinstance(user, str) and user and o == user:
        return "you"
    return "assigned"


# ------------------------------------------------------------------------------ input file (6.6)

def _row_list(src: Mapping, key: str, name: str) -> list:
    v = src.get(key)
    if v is None:
        return []
    if not isinstance(v, list):
        raise ValueError(f"context input: {name}.{key} is not a list")
    if len(v) > CTX_INPUT_MAX_ROWS:
        raise ValueError(f"context input: {name}.{key} has more than {CTX_INPUT_MAX_ROWS} rows")
    return v


# The ctx_input v1 shape (6.6): validate_input rebuilds the input from these keys only, so an
# unknown key of an imported file (where an owner name could hide) is never held or exported
# again (review CTX-SEC-2). The same tables are in engine/context.js.
INPUT_TOP_KEYS = ("format", "version", "fetched_at", "settings", "es", "window", "fetch_window",
                  "target", "scope_ips") + SOURCES
INPUT_ES_KEYS = ("present", "version")
INPUT_ENV_KEYS = ("status", "reason", "message", "partial", "mode", "plan", "term_check",
                  "chunks", "failed_ips", "truncated_ips", "effective_earliest", "warnings",
                  "status_unknown", "rows")
INPUT_TI_KEYS = ("status", "reason", "message", "partial", "mode", "variant", "lookup",
                 "window_total", "kv_bare_rows", "read_rows", "noncanonical_bare", "exact",
                 "ranges", "guard", "truncated")
INPUT_LOOKUP_KEYS = ("match_type", "time_field", "max_matches", "filter", "case_sensitive_match",
                     "fields", "acl_app", "acl_sharing")
INPUT_GUARD_KEYS = ("rows", "truncated")
INPUT_TRUNC_KEYS = ("exact", "xff", "read")
INPUT_ROW_KEYS = {
    "notables.rows": ("wp_ip", "wp_rule", "fs", "title", "status", "owner", "disposition",
                      "event_id", "event_time", "n", "n_prior", "n_in", "n_after", "n_open",
                      "n_unknown", "u_max", "first", "last", "hours", "rmore"),
    "risk.rows": ("wp_ip", "wp_rule", "fs", "score", "n", "n_prior", "first", "last", "rmore"),
    "threat_activity.rows": ("wp_ip", "wp_c", "n", "first", "last"),
    "ti.exact": ("wp_ip", "roles", "n", "wp_tk", "wp_lip", "wp_d", "wp_w", "wp_x", "wp_t",
                 "wp_r"),
    "ti.ranges": ("ip", "threat_key", "description", "weight", "disabled", "time"),
    "ti.guard.rows": ("wp_ip", "n"),
}
# true/false flags: a flag is a JSON boolean (or null), never a truthy list, object or text, so
# both engines read it alike (review F7)
INPUT_FLAGS = ("es.present", "ti.lookup.filter", "ti.lookup.case_sensitive_match",
               "ti.guard.truncated", "ti.truncated.exact", "ti.truncated.xff", "ti.truncated.read",
               "notables.status_unknown", "risk.status_unknown", "threat_activity.status_unknown")


def _num(v, path: str):
    """JSON numbers as JS sees them: an integral float is an int (90.0 and 90 are one value
    after JSON.parse), a non-finite one is refused (review F7)."""
    if isinstance(v, float):
        if not math.isfinite(v):
            raise ValueError(f"context input: {path} is not a finite number")
        if v.is_integer():
            return int(v)
    return v


def _scalar(v) -> bool:
    return v is None or isinstance(v, (str, int, float))   # bool is an int


def _plain(v, path: str):
    """A value an input field may hold: a scalar or a list of scalars (numbers normalised);
    anything else -> _DROP."""
    if _scalar(v):
        return _num(v, path)
    if isinstance(v, list) and all(_scalar(x) for x in v):
        return [_num(x, path) for x in v]
    return _DROP


_DROP = object()


def _obj(d, keys, path: str) -> dict:
    """The allowed keys of an object, plain values only (in the input's key order)."""
    out = {}
    for k, v in d.items():
        if k not in keys:
            continue
        p = f"{path}.{k}" if path else k
        if p in INPUT_FLAGS:
            if v is not None and not isinstance(v, bool):
                raise ValueError(f"context input: {p} is not true or false")
            out[k] = v
            continue
        v = _plain(v, p)
        if v is not _DROP:
            out[k] = v
    return out


def _sub(d, key: str, path: str):
    v = d.get(key)
    if v is not None and not isinstance(v, dict):
        raise ValueError(f"context input: {path}.{key} is not an object")
    return v


def _rows(src: Mapping, key: str, path: str) -> list:
    v = _row_list(src, key, path)
    keys = INPUT_ROW_KEYS[f"{path}.{key}"]
    out = []
    for r in v:
        if not isinstance(r, dict):
            raise ValueError(f"context input: {path}.{key} has a row that is not an object")
        out.append(_obj(r, keys, f"{path}.{key}[]"))
    return out


def validate_input(d) -> tuple[dict, list[str]]:
    """(the input to build from, warnings) of a decoded context input: the format and version
    checked, the settings validated (removed keys dropped with a warning), rebuilt from the
    keys of 6.6 only (unknown keys, non-object rows and non-boolean flags refused or dropped,
    integral floats read as ints, as JS reads them), row lists capped, and every notable owner
    reduced to its class (an imported name is never kept)."""
    if not isinstance(d, dict) or d.get("format") != CTX_INPUT_FORMAT or \
            d.get("version") != CTX_INPUT_VERSION:
        raise ValueError("not a context input (format webprint.ctx_input, version 1)")
    s = d.get("settings")
    s = {} if s is None else s
    if not isinstance(s, dict):
        raise ValueError("context input: settings is not an object")
    s = {k: _num(v, f"settings.{k}") if not isinstance(v, list)
         else [_num(x, f"settings.{k}") for x in v] for k, v in s.items()}
    _, errs, dropped = settings_from_dict(s)
    if errs:
        raise ValueError("context input: invalid settings: " + ", ".join(
            f"{k} ({v})" for k, v in sorted(errs.items())))
    warnings = settings_warnings(dropped)
    out = {}
    for k, v in d.items():
        if k not in INPUT_TOP_KEYS:
            continue
        if k == "settings":
            out[k] = {x: y for x, y in s.items() if x in DEFAULTS}
        elif k == "es":
            if v is not None and not isinstance(v, dict):
                raise ValueError("context input: es is not an object")
            out[k] = None if v is None else _obj(v, INPUT_ES_KEYS, "es")
        elif k in SOURCES:
            if v is None:
                continue
            if not isinstance(v, dict):
                raise ValueError(f"context input: {k} is not an object")
            out[k] = _source(k, v)
        else:
            x = _plain(v, k)
            if x is _DROP:
                raise ValueError(f"context input: {k} is not a value or a list of values")
            out[k] = x
    if "settings" not in out:
        out["settings"] = {}
    return out, warnings


def _source(name: str, src: Mapping) -> dict:
    if name != "ti":
        o = _obj({k: v for k, v in src.items() if k != "rows"}, INPUT_ENV_KEYS, name)
        if "rows" in src:
            o["rows"] = _rows(src, "rows", name)
        if name == "notables":
            for r in o.get("rows", ()):
                if "owner" in r:
                    ow = owner_of_input(r["owner"])
                    if ow is None:
                        r.pop("owner")
                    else:
                        r["owner"] = ow
        return {k: o[k] for k in src if k in o}
    nested = ("exact", "ranges", "lookup", "guard", "truncated")
    o = _obj({k: v for k, v in src.items() if k not in nested}, INPUT_TI_KEYS, "ti")
    for key in ("exact", "ranges"):
        if key in src:
            o[key] = _rows(src, key, "ti")
    lk = _sub(src, "lookup", "ti")
    if "lookup" in src:
        o["lookup"] = None if lk is None else _obj(lk, INPUT_LOOKUP_KEYS, "ti.lookup")
    g = _sub(src, "guard", "ti")
    if "guard" in src:
        if g is None:
            o["guard"] = None
        else:
            go = _obj({k: v for k, v in g.items() if k != "rows"}, INPUT_GUARD_KEYS, "ti.guard")
            if "rows" in g:
                go["rows"] = _rows(g, "rows", "ti.guard")
            o["guard"] = {k: go[k] for k in g if k in go}
    t = _sub(src, "truncated", "ti")
    if "truncated" in src:
        o["truncated"] = None if t is None else _obj(t, INPUT_TRUNC_KEYS, "ti.truncated")
    return {k: o[k] for k in src if k in o}


def load_input(path) -> tuple[dict, list[str]]:
    """Read and validate a context input file (<= 64 MB)."""
    p = Path(path)
    if p.stat().st_size > CTX_INPUT_MAX_BYTES:
        raise ValueError(f"context input {p} is larger than 64 MB")
    return validate_input(json.loads(p.read_text(encoding="utf-8"), parse_constant=_no_constant))


def _no_constant(name: str):
    """NaN and Infinity are not JSON (JSON.parse refuses them too)."""
    raise ValueError(f"context input: {name} is not JSON")


def cache_key(kind: str, ctx_input: Mapping, macro_digest: str = "") -> str:
    """sha256 of everything that changes a search's rows (C22): the kind, the fetch window,
    the target, the search settings, the ES version, the TI variant, the notable plan, the
    lookup attributes, the macro chain digest and the scope digest."""
    s, _, _ = settings_from_dict(ctx_input.get("settings") or {})
    ti = ctx_input.get("ti") or {}
    nb = ctx_input.get("notables") or {}
    doc = {"kind": kind, "fetch_window": ctx_input.get("fetch_window"),
           "target": ctx_input.get("target"),
           "settings": {k: s[k] for k in SEARCH_SETTINGS},
           "es": (ctx_input.get("es") or {}).get("version"),
           "variant": ti.get("variant"), "plan": nb.get("plan"),
           "lookup": ti.get("lookup"), "macro": macro_digest,
           "scope": scope_digest(ctx_input.get("scope_ips") or [])}
    text = json.dumps(doc, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def cacheable(fetch_window, now: float) -> bool:
    """A window ending within the last hour is never cached (C23)."""
    if not isinstance(fetch_window, (list, tuple)) or len(fetch_window) != 2:
        return False
    hi = tval(fetch_window[1])
    return hi is not None and hi <= now - CTX_RECENT_S


def summary_line(report: Mapping) -> str | None:
    """One line of counts for the CLI (UX14: counts only, never Splunk strings)."""
    c = report.get("context")
    if not isinstance(c, Mapping):
        return None
    t = c.get("totals") or {}
    src = c.get("sources") or {}

    def st(name):
        s = src.get(name) or {}
        if s.get("status") in ("ok", "partial"):
            return s["status"] + (" (" + ", ".join(s.get("partial") or ()) + ")"
                                  if s.get("partial") else "")
        return f"{s.get('status', 'off')} ({s.get('reason')})"

    def num(v, name):
        # a source that was not looked up (off, no access, not available) is "-", never 0
        if v is None or (src.get(name) or {}).get("status") not in ("ok", "partial"):
            return "-"
        return str(v)
    feed = (src.get("ti") or {}).get("feed") or {}
    return (f"Splunk context: notables {st('notables')}, risk {st('risk')}, ip_intel {st('ti')}"
            f"; {num(t.get('ips_notables'), 'notables')} IPs in notables "
            f"({num(t.get('pairs'), 'notables')} pairs, {num(t.get('ips_open'), 'notables')} "
            f"open), gap {num(t.get('gap'), 'notables')} "
            f"(TI-only {num(t.get('gap_ti_only'), 'notables')}), closed but malicious "
            f"{num(t.get('closed_disagree'), 'notables')}, {num(t.get('ips_risk'), 'risk')} IPs "
            f"with ES risk, {num(t.get('ips_ti'), 'ti')} on ip_intel "
            f"({num(t.get('ips_ti_fed'), 'ti')} fed"
            + (f"; {feed.get('exact', 0) + feed.get('xff', 0)} exact and {feed.get('ranges', 0)}"
               " ranges added to WEB-031" if feed else "") + ")")


# ------------------------------------------------------------------------------ CLI

def main(argv=None) -> int:
    import argparse
    ap = argparse.ArgumentParser(prog="python -m webprint.context",
                                 description="Splunk context (DESIGN.md section 28)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("build", help="report + context input -> report with context")
    p.add_argument("report")
    p.add_argument("ctx_input")
    p.add_argument("--config", help="the run's config JSON (AFD backend, proxies, threat_ips)")
    p.add_argument("--out", required=True)
    p = sub.add_parser("threat-list", help="the run's cfg.threat_ips of a context input")
    p.add_argument("ctx_input")
    p.add_argument("--config")
    p = sub.add_parser("check", help="validate a context input and print its counters")
    p.add_argument("ctx_input")
    p = sub.add_parser("spl", help="the context searches of a context input's settings and scope")
    p.add_argument("ctx_input")
    a = ap.parse_args(argv)
    from .config import Config
    from . import context_spl
    from .ir import canonical
    try:
        inp, warns = load_input(a.ctx_input)
    except (OSError, ValueError) as e:
        print(f"context input: {e}", file=sys.stderr)
        return 2
    for w in warns:
        print(f"warning: {w}", file=sys.stderr)
    cfg = Config()
    if getattr(a, "config", None):
        cfg = Config.from_dict(json.loads(Path(a.config).read_text(encoding="utf-8")))
    if a.cmd == "build":
        rep = json.loads(Path(a.report).read_text(encoding="utf-8"))
        try:
            attach(rep, inp, cfg.to_dict())
        except ValueError as e:
            print(str(e), file=sys.stderr)
            return 2
        Path(a.out).write_text(canonical(rep), encoding="utf-8")
        print(summary_line(rep))
        return 0
    if a.cmd == "threat-list":
        lst, st = threat_list(inp, cfg.threat_ips)
        sys.stdout.write("".join(x + "\n" for x in lst))
        print(json.dumps(st, sort_keys=True), file=sys.stderr)
        return 0
    if a.cmd == "check":
        counts = {k: len((inp.get(k) or {}).get("rows") or ()) for k in SOURCES if k != "ti"}
        ti = inp.get("ti") or {}
        counts["ti_exact"] = len(ti.get("exact") or ())
        counts["ti_ranges"] = len(ti.get("ranges") or ())
        counts["scope_ips"] = len(inp.get("scope_ips") or ())
        print(json.dumps(counts, sort_keys=True))
        return 0
    if a.cmd == "spl":
        s, _, _ = settings_from_dict(inp.get("settings") or {})
        for name, text in context_spl.plan_searches(inp, s):
            print(f"# {name}\n{text}\n")
        return 0
    return 2


if __name__ == "__main__":
    sys.exit(main())
