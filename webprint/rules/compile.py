"""Compile a CISA Sigma keyword rule into the deterministic indicator table (DESIGN.md 26.2).

``compile_rule(rule, provenance, overrides)`` -> table (format 1), the same data for every
engine: ``webprint/rules/compiled/<prefix>.py`` (Python), ``splunk/ui/src/engine/generated/
cisa_<prefix>.json`` (the browser) and, through ``webprint.ir``, the SPL macros. Canonical
JSON (sorted keys, ``ensure_ascii=False``) makes every output byte-identical across runs.

Per value (design 1.3-1.6): a category, a match mode, a confidence per source class (web /
host), the shared-egress flag of listed addresses (``egress.py``), whether the value is in the
gate (all lists but ``keywords_3``), and its spelling variants (raw, percent-encoded styles,
JSON-escaped, ``\\uXXXX``), all folded (ASCII A-Z -> a-z). Free-form values need a reviewed
``overrides.yaml`` entry. Ids are ``<prefix>:<n>``, n the 1-based position across lists in
file order; ``keep_ids`` (a previous table) keeps the id of every unchanged (list, value) and
gives new values max+1, so ids are append-only across revisions.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import unicodedata
from collections import Counter
from pathlib import Path
from urllib.parse import quote

from . import egress, sigma

FORMAT = 1
SEP = "\n"
MAX_IDS = 64
OPAQUE_MIN = 16
# The non-ASCII letters Splunk's caseless match() ("(?i)", Unicode case folding) folds onto an
# ASCII letter of a needle: U+212A KELVIN SIGN ~ k, U+017F LATIN SMALL LETTER LONG S ~ s
# (docker e2e 2026-12-18, Splunk 10.6: both fold; U+0130 / U+0131 do not fold to i). Every
# engine folds them too, so the SPL slot and Python / JS agree (design 1.6.2).
FOLD_EXTRA = {"\u212a": "k", "\u017f": "s"}
CACHE_MAX = 512
FREE_FORM = ("keywords_other", "keywords_1")
TYPED = {"keywords_sha256": ("hash", "hash", "high", "high"),
         "keywords_md5": ("hash", "hash", "high", "high"),
         "keywords_domains": ("domain", "domain", "medium", "medium"),
         # keywords_2: tool names whose confidence is the clause's (strong -> high, else medium)
         "keywords_2": ("tool", "token", "high", "high")}
CMDLINE_LISTS = ("keywords_3", "keywords_4", "keywords_5", "keywords_6", "keywords_7")
GATELESS = ("keywords_3",)                   # 'session': only after its anchor list hit
ANCHOR = {"keywords_3": "keywords_4"}        # gate-less list -> the discriminating list (--noform)
CATEGORIES = ("ip", "domain", "hash", "ua", "header", "query", "token", "banner", "tool",
              "cmdline", "file", "account", "repo", "ja4", "favicon", "commit", "string")
MODES = ("ipv4", "ipv6", "hash", "domain", "token", "substring")
CONFIDENCES = ("high", "medium", "low")

# The event per source (design 2.1 / 11.1). [path, class, role]: class T text, O opaque (only
# needles >= OPAQUE_MIN characters), I IP field matched by the engine (role a attributed,
# c claimed), S slot-only IP field (matched before projection, emits id@a). Paths: "x" the
# properties value, else the top-level one (case-insensitive, the parser's lookup); "r.x" top
# level only; "x.y.z" deeper keys exact; "@hdr" APIM request header names (all) + the values of
# HEADERS_TEXT (T) and HEADERS_OPAQUE (O); "@xff" X-Forwarded-For hops.
FIELDS = {
    "afd": [["requestUri", "T", ""], ["userAgent", "T", ""], ["hostName", "T", ""],
            ["referer", "T", ""], ["referrer", "T", ""], ["originUrl", "T", ""],
            ["backendHostname", "T", ""], ["sni", "T", ""], ["sslJa4", "T", ""],
            ["socketIp", "I", "a"], ["clientIp", "I", "c"]],
    "waf": [["requestUri", "T", ""], ["host", "T", ""], ["details", "T", ""],
            ["socketIP", "I", "a"], ["clientIP", "I", "c"]],
    "apim": [["url", "T", ""], ["backendUrl", "T", ""], ["userId", "T", ""],
             ["lastError", "T", ""], ["@hdr", "T", ""],
             ["callerIpAddress", "I", "a"], ["@xff", "I", "c"]],
    "app": [["csUriStem", "T", ""], ["csUriQuery", "T", ""], ["csHost", "T", ""],
            ["userAgent", "T", ""], ["referer", "T", ""], ["csUsername", "T", ""],
            ["cookie", "O", ""], ["cIp", "I", "a"]],
    # Application Gateway (design 0.1.7 section 3.6): clientIP is the TCP peer (attributed)
    "agw": [["requestUri", "T", ""], ["requestQuery", "T", ""],
            ["originalRequestUriWithArgs", "T", ""], ["userAgent", "T", ""], ["host", "T", ""],
            ["originalHost", "T", ""], ["JA4Fingerprint", "T", ""], ["clientIP", "I", "a"]],
    "agwf": [["requestUri", "T", ""], ["hostname", "T", ""], ["details", "T", ""],
             ["detailedData", "T", ""], ["clientIp", "I", "a"]],
    "aad_signin": [["userPrincipalName", "T", ""], ["userDisplayName", "T", ""],
                   ["userAgent", "T", ""], ["appDisplayName", "T", ""],
                   ["servicePrincipalName", "T", ""], ["resourceDisplayName", "T", ""],
                   ["deviceDetail", "T", ""], ["r.identity", "T", ""],
                   ["ipAddress", "I", "a"], ["r.callerIpAddress", "I", "c"]],
    "aad_audit": [["initiatedBy", "T", ""], ["targetResources", "T", ""],
                  ["additionalDetails", "T", ""],
                  ["initiatedBy.user.ipAddress", "I", "a"], ["initiatedBy.app.ipAddress", "I", "a"]],
    "kv": [["r.identity", "T", ""], ["clientInfo", "T", ""], ["requestUri", "T", ""],
           ["id", "T", ""], ["r.callerIpAddress", "I", "a"], ["r.identity.claim.ipaddr", "S", "a"]],
    "graph": [["requestUri", "T", ""], ["userAgent", "T", ""], ["ipAddress", "I", "a"]],
    "mde_proc": [[f, "T", ""] for f in (
        "ProcessCommandLine", "InitiatingProcessCommandLine", "FileName", "FolderPath",
        "InitiatingProcessFileName", "InitiatingProcessFolderPath",
        "InitiatingProcessParentFileName", "AccountName", "AccountUpn",
        "InitiatingProcessAccountName", "InitiatingProcessAccountUpn",
        "ProcessVersionInfoOriginalFileName", "ProcessVersionInfoProductName",
        "ProcessVersionInfoCompanyName", "ProcessVersionInfoFileDescription",
        "ProcessRemoteSessionDeviceName", "InitiatingProcessRemoteSessionDeviceName",
        "SHA256", "SHA1", "MD5", "InitiatingProcessSHA256", "InitiatingProcessSHA1",
        "InitiatingProcessMD5")] + [["ProcessRemoteSessionIP", "S", "a"],
                                    ["InitiatingProcessRemoteSessionIP", "S", "a"]],
}
HEADERS_TEXT = ["user-agent", "referer", "origin", "host", "x-forwarded-host", "x-forwarded-for"]
HEADERS_OPAQUE = ["authorization", "cookie"]
HOST_SOURCES = ["mde_proc"]

# design 2.2: category x source, what is matched where
COVERAGE = {
    "ip (field)": {"afd": "socketIp / clientIp", "waf": "socketIP / clientIP",
                   "apim": "trusted hop / caller / XFF", "app": "cIp", "aad_signin": "ipAddress",
                   "aad_audit": "initiator ip", "kv": "callerIpAddress, claim ipaddr",
                   "graph": "ipAddress", "mde_proc": "RemoteSessionIP"},
    "ip (mention)": {"afd": "URI, referer", "waf": "URI, details", "apim": "url, kept headers",
                     "app": "query, referer", "aad_audit": "details", "kv": "requestUri",
                     "graph": "requestUri", "mde_proc": "command lines"},
    "domain": {"afd": "URI, referer, origin, SNI", "waf": "URI, details",
               "apim": "url, Host/Referer/Origin", "app": "csHost, referer",
               "aad_audit": "details", "kv": "requestUri", "graph": "requestUri",
               "mde_proc": "command lines"},
    "hash": {"afd": "URI", "waf": "details", "apim": "url, opaque headers",
             "app": "query, cookie", "aad_audit": "details", "graph": "requestUri",
             "mde_proc": "image hashes, command lines"},
    "ua": {"afd": "userAgent", "waf": "details (UA header when inspected)", "apim": "User-Agent",
           "app": "userAgent", "aad_signin": "userAgent, deviceDetail", "kv": "clientInfo",
           "graph": "userAgent", "mde_proc": "command lines"},
    "header names": {"afd": "gap", "waf": "details (only if a rule inspected and matched it)",
                     "apim": "gap unless the header is in the APIM diagnostic headers list",
                     "app": "gap"},
    "query / token": {"afd": "URI", "waf": "details",
                      "apim": "url, Authorization, Cookie (>= 16 chars)",
                      "app": "query, cookie", "kv": "requestUri", "graph": "requestUri",
                      "mde_proc": "command lines"},
    "account": {"afd": "URI", "waf": "details", "apim": "url, userId",
                "app": "csUsername, query", "aad_signin": "UPN, display name",
                "aad_audit": "initiator, targets", "kv": "identity", "graph": "requestUri",
                "mde_proc": "account names"},
    "tool / banner / repo / file / cmdline / string": {
        s: "text fields" for s in ("afd", "waf", "apim", "app", "aad_signin", "aad_audit", "kv",
                                   "graph", "mde_proc")},
    "ja4": {"afd": "sslJa4 where logged", "agw": "JA4Fingerprint where logged"},
}
# Earlier digests of the same rule whose stored cells (sink archives, IR files) stay valid: a
# recompile that only adds sources keeps every id and needle (design 0.1.7 D8). 0.1.6:
COMPAT_DIGESTS = ["fceb8a6c854a1e1c45fce076c183b0a754717feb26e6d02cb4ed3347b822f70e"]
NOT_OBSERVABLE = [
    "mmh3 favicon hashes: computed over console responses; no request log carries them.",
    "git commit SHAs: matched only if they appear in a URL or command line.",
    "Console banners: response bodies are not logged; matched only if echoed.",
    "JA4: Front Door only, tier and setting dependent.",
    "File hashes: executed images only; files written but not executed need DeviceFileEvents, "
    "which is not ingested.",
    "Host artefacts: only through process events naming them; no file, registry or cron "
    "telemetry.",
    "Destination IPs and domains (C2, dnslog.cn): no DNS, proxy, NSG flow or "
    "DeviceNetworkEvents; matched only as mentions.",
    "Request bodies (registration emails, custom:isAdmin JSON, POST tokens): not logged.",
    "keywords_2 tool names and UNTRUSTED_OUTPUT: internal to the agent runtime; the clause is "
    "implemented for completeness.",
    "Header names (X-ARTX-KEY, ARTX-AGENT): a gap unless a log carries them (a log-only Front "
    "Door WAF custom rule, or the APIM diagnostic headers list); WAF log scrubbing may mask "
    "match values.",
    "Mixed partial percent-encodings; non-canonical IPv6 spellings in text and slot-only "
    "fields.",
    "Categories webprint does not project, and records the Splunk category prefilter drops.",
]

_HEXRE = re.compile(r"^[0-9a-fA-F]+$")
_NUMBER = re.compile(r"-?\d+(\.\d+)?")


def canon(o) -> str:
    return json.dumps(o, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def fold(s: str) -> str:
    """ASCII A-Z -> a-z only (design 1.6.2)."""
    return "".join(chr(ord(c) + 32) if "A" <= c <= "Z" else c for c in s)


def variants(v: str, mode: str) -> list[str]:
    """The folded spellings of a value (design 1.6.4)."""
    if mode == "ipv4":
        return [str(ipaddress.ip_address(v))]
    if mode == "ipv6":
        a = ipaddress.ip_address(v)
        return sorted({a.compressed, a.exploded})          # RFC 5952 + zero-padded full form
    if mode == "hash":
        return [fold(v)]
    out = {fold(v)}
    if mode == "domain":
        return sorted(out)
    strict = quote(v, safe="-._~")
    comp = quote(v, safe="-._~!*'()")
    form = re.sub(r"[^&=]+", lambda m: quote(m.group(0), safe="-._~").replace("%20", "+"), v)
    for e in (strict, comp, form, strict.replace("%20", "+")):
        out.add(fold(e))
    if "\\" in v or '"' in v:
        out.add(fold(json.dumps(v, ensure_ascii=False)[1:-1]))
    if not v.isascii():
        out.add(fold(json.dumps(v, ensure_ascii=True)[1:-1]))
    return sorted(out)


def check_value(lst: str, v: str, mode: str) -> None:
    """Per-value assertions (design 1.3); ValueError on the first that fails."""
    if not v:
        raise ValueError(f"{lst}: empty value")
    if unicodedata.normalize("NFC", v) != v:
        raise ValueError(f"{lst}: {v!r} is not NFC")
    if any(c != c.lower() and not ("A" <= c <= "Z") for c in v) or \
            any(c != c.upper() and not ("a" <= c <= "z") for c in v if not c.isascii()):
        raise ValueError(f"{lst}: {v!r} has a cased non-ASCII letter")
    if "\n" in v or "$" in v:
        raise ValueError(f"{lst}: {v!r} contains a newline or $")
    if any(unicodedata.category(c) in ("Cc", "Cf") for c in v):
        raise ValueError(f"{lst}: {v!r} has a control or format character")
    if _NUMBER.fullmatch(v):
        raise ValueError(f"{lst}: {v!r} is a bare JSON number")
    if mode == "substring" and len(v) < 8 and v.isalnum():
        raise ValueError(f"{lst}: {v!r} is a short alphanumeric substring needle (use token)")


def _overrides(entries) -> dict[tuple[str, str], dict]:
    out: dict[tuple[str, str], dict] = {}
    for e in entries or ():
        if not isinstance(e, dict) or "list" not in e or "value" not in e:
            raise ValueError(f"overrides: bad entry {e!r}")
        k = (str(e["list"]), str(e["value"]).strip())
        if k in out:
            raise ValueError(f"overrides: duplicate entry {k!r}")
        cat, mode = e.get("category"), e.get("mode")
        conf = e.get("confidence") or {}
        if cat not in CATEGORIES:
            raise ValueError(f"overrides: {k!r}: unknown category {cat!r}")
        if mode not in MODES:
            raise ValueError(f"overrides: {k!r}: unknown mode {mode!r}")
        if conf.get("web") not in CONFIDENCES or conf.get("host") not in CONFIDENCES:
            raise ValueError(f"overrides: {k!r}: confidence needs web and host "
                             f"(high|medium|low)")
        out[k] = {"category": cat, "mode": mode,
                  "confidence": {"web": conf["web"], "host": conf["host"]}}
    return out


def _classify(lst: str, v: str, ovr: dict) -> tuple[str, str, str, str]:
    if lst in TYPED:
        return TYPED[lst]
    if lst == "keywords_ips":
        return "ip", ("ipv6" if ":" in v else "ipv4"), "low", "low"
    if lst in CMDLINE_LISTS:
        return "cmdline", "token", "high", "high"
    e = ovr.get((lst, v))
    if e is None:
        raise ValueError(f"{lst}: unreviewed free-form value {v!r} (add it to overrides.yaml)")
    return e["category"], e["mode"], e["confidence"]["web"], e["confidence"]["host"]


def compile_rule(rule_bytes: bytes, provenance: dict, overrides: list | None,
                 keep_ids: dict | None = None) -> dict:
    """The table (format 1) of one vendored rule file."""
    sha = hashlib.sha256(rule_bytes).hexdigest()
    if provenance.get("sha256") != sha:
        raise ValueError(f"rule sha256 {sha} differs from provenance {provenance.get('sha256')}")
    doc = sigma.load_rule(rule_bytes.decode("utf-8"))
    lists, cond = sigma.keyword_lists(doc)
    names = list(lists)
    order = {n: i for i, n in enumerate(names)}
    clauses = sigma.dnf(sigma.parse_condition(cond, names), order)
    m = re.match(r"(\d+)", str(doc.get("incident", "")))
    if not m:
        raise ValueError("the rule has no numeric incident")
    prefix = "c" + m.group(1)
    ovr = _overrides(overrides)
    used: set = set()
    prev: dict[tuple[str, str], int] = {}
    retired: list[int] = []
    if keep_ids:
        for i in keep_ids.get("indicators", ()):
            prev[(i["list"], i["value"])] = int(i["id"].split(":")[1])
        retired = list(keep_ids.get("retired", ()))
    nxt = max(list(prev.values()) + retired + [0]) + 1
    inds = []
    n = 0
    for lst in names:
        for raw in lists[lst]:
            v = raw.strip()
            n += 1
            cat, mode, cw, ch = _classify(lst, v, ovr)
            if lst in FREE_FORM:
                used.add((lst, v))
            check_value(lst, v, mode)
            if keep_ids:
                num = prev.get((lst, v))
                if num is None:
                    num, nxt = nxt, nxt + 1
            else:
                num = n
            shared = cat == "ip" and egress.is_shared(v)
            inds.append({"id": f"{prefix}:{num}", "list": lst, "value": v, "category": cat,
                         "mode": mode, "confidence": {"web": cw, "host": ch},
                         "shared_egress": shared, "gate": lst not in GATELESS,
                         "needles": variants(v, mode)})
    unused = sorted(set(ovr) - used)
    if unused:
        raise ValueError(f"overrides name values the rule does not have: {unused[:5]}")
    if keep_ids:
        now = {int(i["id"].split(":")[1]) for i in inds}
        retired = sorted(set(retired) | (set(prev.values()) - now))
        inds.sort(key=lambda i: int(i["id"].split(":")[1]))
    ids = [i["id"] for i in inds]
    if len(set(ids)) != len(ids):
        raise ValueError("duplicate ids")
    for g in GATELESS:
        if g in lists and not any(g in c and len(c) > 1 for c in clauses):
            raise ValueError(f"gate-less list {g} must share a clause with a gated list")
    v4 = sorted((str(ipaddress.ip_address(i["value"])) for i in inds if i["mode"] == "ipv4"),
                key=lambda s: ipaddress.ip_address(s))
    v6 = sorted(ipaddress.ip_address(i["value"]).compressed for i in inds if i["mode"] == "ipv6")
    rule = {k: doc.get(k) for k in ("id", "title", "incident", "tlp", "author", "date",
                                    "modified", "level", "status", "tags", "falsepositives",
                                    "references", "logsource", "description")}
    t = {"format": FORMAT, "prefix": prefix, "provenance": dict(provenance),
         "rule": rule, "condition": cond, "lists": names, "clauses": [list(c) for c in clauses],
         "clause_strength": {"keywords_1+keywords_2": {"UNTRUSTED_OUTPUT": "strong",
                                                       "ARTEX": "medium"},
                             "+".join(CMDLINE_LISTS): "strong"},
         "anchor": dict(ANCHOR), "egress": list(egress.EGRESS),
         "fold_extra": dict(FOLD_EXTRA), "sep": SEP, "max_ids": MAX_IDS, "opaque_min_len": OPAQUE_MIN,
         "cache_max_len": CACHE_MAX, "indicators": inds, "ipset": {"v4": v4, "v6": v6},
         "retired": retired, "fields": FIELDS, "headers_text": HEADERS_TEXT,
         "headers_opaque": HEADERS_OPAQUE, "host_sources": HOST_SOURCES,
         "coverage": COVERAGE, "not_observable": NOT_OBSERVABLE,
         "compat_digests": list(COMPAT_DIGESTS)}
    t["digest"] = hashlib.sha256(canon(t).encode("utf-8")).hexdigest()
    return t


def stats(t: dict) -> dict:
    """Counts the tests and `rules list` show."""
    return {"indicators": len(t["indicators"]),
            "by_list": dict(Counter(i["list"] for i in t["indicators"])),
            "by_category": dict(sorted(Counter(i["category"] for i in t["indicators"]).items())),
            "by_mode": dict(sorted(Counter(i["mode"] for i in t["indicators"]).items())),
            "shared_egress": [i["id"] for i in t["indicators"] if i["shared_egress"]],
            "clauses": t["clauses"]}


# ------------------------------------------------------------------------------ emitters

# wp-r18-v1: the text encoding of the browser copy (splunk/APPINSPECT.md "AV / Defender
# hygiene"). Per string value (keys unchanged): ROT13 on A-Z and a-z, ROT5 on 0-9, '.' <-> '~',
# then reversed by code point. One code point to one and self-inverse. It keeps the indicator
# catalogue out of the packaged files in plaintext (antivirus heuristics read IOC lists as
# payloads); it is not a security control. The digest stays the sha256 of the plaintext table.
R18_ENCODING = "wp-r18-v1"
_UP, _LO, _DG = "ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz", "0123456789"
R18 = str.maketrans(_UP + _LO + _DG + ".~", _UP[13:] + _UP[:13] + _LO[13:] + _LO[:13]
                    + _DG[5:] + _DG[:5] + "~.")


def r18(s: str) -> str:
    """wp-r18 of one string (its own inverse)."""
    return s.translate(R18)[::-1]


def _walk(o, f):
    if isinstance(o, str):
        return f(o)
    if isinstance(o, list):
        return [_walk(x, f) for x in o]
    if isinstance(o, dict):
        return {k: _walk(v, f) for k, v in o.items()}
    return o


def encode_table(t: dict) -> dict:
    """The wp-r18-v1 wrapper of a compiled table: {encoding, prefix, digest, table}."""
    body = {k: v for k, v in t.items() if k not in ("prefix", "digest")}
    return {"encoding": R18_ENCODING, "prefix": t["prefix"], "digest": t["digest"],
            "table": _walk(body, r18)}


def decode_table(w: dict) -> dict:
    """The compiled table of a wp-r18-v1 wrapper (encode_table's inverse; keys sorted)."""
    if w.get("encoding") != R18_ENCODING:
        raise ValueError(f"unknown CISA table encoding {w.get('encoding')!r}")
    t = dict(_walk(w["table"], r18))
    t["prefix"], t["digest"] = w["prefix"], w["digest"]
    return {k: t[k] for k in sorted(t)}


def table_json(t: dict) -> str:
    """The browser copy: the wp-r18-v1 wrapper (ASCII JSON, one line per value for reviewable
    diffs). Decoded once per realm by splunk/ui/src/engine/cisa.js."""
    return json.dumps(encode_table(t), ensure_ascii=True, sort_keys=True, indent=1) + "\n"


def table_py(t: dict) -> str:
    """The Python module: the canonical JSON text, parsed once at import."""
    text = canon(t)
    chunks = [text[i:i + 96] for i in range(0, len(text), 96)]
    body = "\n".join("    " + repr(c) for c in chunks)
    return ('"""GENERATED by `python -m webprint.rules compile` from rules/sigma/cisa/'
            f'{t["prefix"][1:]}/ (CISA Sigma rule {t["rule"]["incident"]}, TLP:'
            f'{t["provenance"].get("tlp", "")}).\nDo not edit. Derived data; see NOTICE."""\n'
            "import json\n\n"
            f'DIGEST = "{t["digest"]}"\n'
            "TEXT = (\n" + body + "\n)\n"
            "TABLE = json.loads(TEXT)\n")


def rule_dir(root: Path, prefix: str = "c261455") -> Path:
    return root / "rules" / "sigma" / "cisa" / prefix[1:]


def compile_dir(d: Path, keep_ids: Path | None = None) -> dict:
    """Compile the vendored rule in directory d (one rule file + provenance.json +
    overrides.yaml)."""
    import yaml
    rules = sorted(p for p in d.iterdir() if p.name.startswith("CISA_SIGMA_"))
    if len(rules) != 1:
        raise ValueError(f"{d}: expected one CISA_SIGMA_* file, found {len(rules)}")
    prov = json.loads((d / "provenance.json").read_text(encoding="utf-8"))
    ovp = d / "overrides.yaml"
    ovr = yaml.safe_load(ovp.read_text(encoding="utf-8")) if ovp.exists() else []
    prev = json.loads(Path(keep_ids).read_text(encoding="utf-8")) if keep_ids else None
    return compile_rule(rules[0].read_bytes(), prov, ovr, prev)
