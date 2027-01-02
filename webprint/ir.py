"""The intermediate representation (IR) between Splunk and the engines (splunk/DESIGN.md 4-6).

The Splunk app does not sessionise in SPL. A search projects every Event Hub record into one
compact, positional CSV row, ``cat,f00..f28``: exactly the fields the parser reads, in the order
of ``parser._FIELDS`` (web categories) or of ``EXTRA_SLOTS`` (extra sources), and nothing else.
Both engines (this one, and the browser port in ``splunk/ui/src/engine``) read the same rows:

* ``project_record`` is the Python reference of the SPL projection (``spl()`` generates the
  SPL; the docker test compares the two row for row);
* ``row_to_record`` turns a row back into a flat diagnostic record that the unchanged parser
  reads, so ``webprint`` on ``records(project(raw))`` gives the report it gives on the raw files
  (the differences that cannot be avoided are listed in ``KNOWN_DIFFERENCES``);
* ``run`` is the browser's default flow (build the baseline, tune with apply, detect with
  detail, heuristic analyst) on IR files, the reference the browser must equal byte for byte
  after ``canonical``.

Cell rules: a cell holds the field's value as text, as Splunk's ``json_extract`` writes it
(strings verbatim, numbers as Splunk formats them, booleans ``True``/``False``, objects and arrays
as compact JSON). An empty cell means absent (``null`` and ``""`` are empty too). Typed slots are
decoded by ``row_to_record``: ``bool``, ``json`` and reduced forms that keep only what the
parser reads (``rid``: a web ``resourceId``, lower-cased; ``headers``: the four kept request headers as ``[name, value]`` pairs; ``matches``:
the WAF ``details.matches`` array; ``lasterror``: ``{"reason", "source"}``; ``targets``: the
first four Entra audit targets), so cookies, bodies, other headers and
error messages never leave Splunk.

Three row kinds besides data rows: ``~end`` (the sentinel the SPL appends last; a slice without
it is incomplete), ``~drop`` (an extra-source record the SPL rejected cheaply; ``f08`` is the
source, ``f09`` the parser's counter, and ``row_to_record`` returns a stub record the parser
rejects with the very same counter), and comment lines ``#wp {json}`` (file metadata).

CLI: ``python -m webprint.ir project|records|run|canonical|macros|schema|demo|fetch`` (see
``main``). Nothing in the engine imports this module.
"""
from __future__ import annotations

import argparse
import base64
import csv
import gzip
import hashlib
import io
import json
import math
import os
import re
import shutil
import ssl
import sys
import tempfile
import time
import urllib.parse
import urllib.request
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timezone
from decimal import Decimal
from pathlib import Path
from typing import Iterable, Iterator, Sequence

from . import __version__, cisa, jsonio, parser
from .config import (AFD_ONLY_CATS, APP_CRED_OPS, CATEGORY_ALIASES, EXTRA_CATEGORY_ALIASES, KV_READ_OPS,
                     PRIV_OPS, extra_category, web_category)

IR_VERSION = 4               # 4: Application Gateway categories agw / agwf (design 0.1.7 3.6);
                             # 3: slot f29 carries the CISA indicator cell (DESIGN.md 26.3);
                             # 2: the web resourceid slot carries the whole id (lower-cased);
                             #   version 1 carried its last segment and still reads the same
NSLOTS = 30                                    # f00..f29: the widest category (afd) has 29
IOC_SLOT = 29                # f29 = ioc for every category: "" or "<tag>|<ids>" (cisa.py); the
                             #   ~end row's f29 is the table tag, or "off" (DESIGN.md 26.3)
SLICE_CATEGORY = cisa.SLICE_CATEGORY   # read_ir(slices=True): one record per complete IR file,
                                    #   carrying its ~end tag (parse_record counts cisa_slices_*)
SLOT_NAMES = tuple(f"f{i:02d}" for i in range(NSLOTS))
HEADER = ("cat",) + SLOT_NAMES
SENTINEL = "~end"
DROP = "~drop"

WEB_CATS = ("afd", "waf", "apim", "app", "agw", "agwf")
EXTRA_SOURCES = ("mde_proc", "kv", "aad_audit", "aad_signin", "graph", "aks_audit", "dns")
# marks-only sources (design 0.1.7 7.4): SPL keeps only the rows whose named fields pass the
# marks gate (R14), and the Splunk app reads them only when they are on in Settings (R41)
MARKS_ONLY_SOURCES = ("aks_audit", "dns")

# == parser._FIELDS (tests/test_ir.py asserts it): a parser change that adds a field fails the
# test until the IR is versioned.
WEB_FIELDS: dict[str, tuple[str, ...]] = {
    "afd": ("time", "resourceid", "trackingreference", "httpmethod", "httpversion", "requesturi",
            "hostname", "requestbytes", "responsebytes", "useragent", "clientip", "socketip",
            "timetaken", "securityprotocol", "sslja4", "sni", "httpstatuscode",
            "httpstatusdetails", "pop", "cachestatus", "errorinfo", "result", "originurl",
            "originname", "backendhostname", "referer", "referrer", "isreceivedfromclient",
            "webprintquerydigest"),
    "waf": ("time", "resourceid", "trackingreference", "clientip", "socketip", "requesturi",
            "host", "policy", "policymode", "rulename", "action", "details"),
    "apim": ("time", "resourceid", "method", "url", "responsecode", "backendresponsecode",
             "requestsize", "responsesize", "durationms", "totaltime", "apiid", "operationid",
             "apimsubscriptionid", "productid", "userid", "backendurl", "cache",
             "clienttlsversion", "clientprotocol", "calleripaddress", "requestheaders",
             "lasterror", "lasterrorreason", "lasterrorsource", "correlationid",
             "webprintquerydigest"),
    "app": ("time", "resourceid", "cip", "cshost", "csmethod", "csuristem", "csuriquery",
            "scstatus", "scsubstatus", "timetaken", "csbytes", "scbytes", "useragent", "referer",
            "csusername", "result", "computername", "sport", "cookie", "webprintquerydigest"),
    "agw": ("time", "resourceid", "transactionid", "httpmethod", "httpversion", "requesturi",
            "requestquery", "originalrequesturiwithargs", "host", "originalhost", "useragent",
            "clientip", "httpstatus", "serverstatus", "receivedbytes", "sentbytes", "timetaken",
            "sslprotocol", "ja4fingerprint", "error_info", "errorinfo", "wafmode", "wafpolicyid",
            "serverrouted", "instanceid", "listenername", "webprintquerydigest"),
    "agwf": ("time", "resourceid", "transactionid", "clientip", "requesturi", "hostname",
             "policyid", "policyscope", "rulesettype", "rulesetversion", "ruleid", "rulegroup",
             "action", "details", "detaileddata", "details_data", "webprintquerydigest"),
}
WEB_TYPES: dict[str, dict[str, str]] = {
    "afd": {"resourceid": "rid", "isreceivedfromclient": "bool"},
    "waf": {"resourceid": "rid", "details": "matches"},
    "apim": {"resourceid": "rid", "requestheaders": "headers", "lasterror": "lasterror"},
    # present: "1" when the Cookie column has a value, never the cookie (design 0.1.7 4.3)
    "app": {"resourceid": "rid", "cookie": "present"},
    "agw": {"resourceid": "rid"},
    # agwdata: only details.data (the matched data, redacted by the parser) leaves Splunk; the
    # message, file and line do not (review R8)
    "agwf": {"resourceid": "rid", "details": "agwdata"},
}
# The record category written back by row_to_record (any spelling CATEGORY_ALIASES maps works).
CATEGORY_NAME = {"afd": "FrontDoorAccessLog", "waf": "FrontDoorWebApplicationFirewallLog",
                 "apim": "GatewayLogs", "app": "AppServiceHTTPLogs",
                 "agw": "ApplicationGatewayAccessLog", "agwf": "ApplicationGatewayFirewallLog",
                 "mde_proc": "AdvancedHunting-DeviceProcessEvents", "kv": "AuditEvent",
                 "aad_audit": "AuditLogs", "aad_signin": "SignInLogs",
                 "graph": "MicrosoftGraphActivityLogs", "aks_audit": "kube-audit-admin",
                 "dns": "DNSQueryLogs"}
# Log Analytics spellings the parser maps to a canonical field (parser._canon): exact names
# (TimeGenerated, _ResourceId) and the AzureDiagnostics type suffixes. A real key of the
# canonical name wins over these.
WEB_ALIASES = {"time": ("timegenerated", "timestamp"), "resourceid": ("_resourceid",)}
LA_SUFFIXES = ("_s", "_d", "_b", "_g")
KEEP_HEADERS = ("user-agent", "x-forwarded-for", "x-azure-ref", "referer")


@dataclass(frozen=True)
class Slot:
    """One extra-source slot: where extras.py reads the value and how.

    level "p" (properties) or "r" (the record's top level); lookup "exact" (d.get(name)),
    "get" (extras._get: exact spellings first, then case-insensitive), "or" (rec.get(a) or
    rec.get(b): an empty string falls through to the next spelling)."""
    name: str                       # the key row_to_record writes the value under
    level: str
    lookup: str
    spellings: tuple[str, ...]
    type: str = ""                  # "" | "json" | "targets"

    def to_json(self) -> dict:
        d = {"name": self.name, "level": self.level, "lookup": self.lookup,
             "spellings": list(self.spellings)}
        if self.type:
            d["type"] = self.type
        return d


def _p(name: str, *more: str, lookup: str = "get", type: str = "") -> Slot:
    return Slot(name, "p", lookup, (name,) + more, type)


def _r(name: str, *more: str, lookup: str = "or", type: str = "") -> Slot:
    return Slot(name, "r", lookup, (name,) + more, type)


# extras._time: the first of these that is a string and parses, properties first. Shared by
# every source, always slots f00..f07, so the window filter and the ~drop rows need no table.
TIME_SLOTS = (_p("Timestamp", lookup="exact"), _p("timeGenerated", lookup="exact"),
              _p("TimeGenerated", lookup="exact"), _p("createdDateTime", lookup="exact"),
              _p("activityDateTime", lookup="exact"), _r("time", lookup="exact"),
              _r("Time", lookup="exact"), _r("TimeGenerated", lookup="exact"))
N_TIME = len(TIME_SLOTS)
DROP_SOURCE_SLOT = N_TIME           # f08 of a ~drop row: the source
DROP_KEY_SLOT = N_TIME + 1          # f09: the parser counter it was rejected under

# Exactly the keys extras.parse_extra reads, per source (tests/test_ir.py checks the IR path
# against the raw path on every fixture and the synthetic estate).
EXTRA_SLOTS: dict[str, tuple[Slot, ...]] = {
    "mde_proc": TIME_SLOTS + (
        _p("InitiatingProcessFileName"), _p("InitiatingProcessParentFileName"), _p("FileName"),
        _p("DeviceName"), _p("ProcessCommandLine"), _p("ReportId"), _p("DeviceId"),
        _p("AccountName"), _p("FolderPath"), _p("InitiatingProcessCommandLine")),
    "kv": TIME_SLOTS + (
        _r("resourceId", "ResourceId"), _r("operationName", "OperationName"),
        _p("httpStatusCode"), _r("resultSignature", lookup="exact"),
        _r("callerIpAddress", "CallerIPAddress"), _r("identity", "Identity", type="json"),
        _p("id"), _r("correlationId", "CorrelationId")),
    "aad_audit": TIME_SLOTS + (
        _p("activityDisplayName"), _r("operationName", lookup="exact"),
        _p("initiatedBy", type="json"), _p("targetResources", type="targets"), _p("result"),
        _p("id"), _p("correlationId"), _p("additionalDetails", type="json")),
    "aad_signin": TIME_SLOTS + (
        _p("ipAddress"), _r("callerIpAddress", lookup="exact"), _p("status", type="json"),
        _r("resultType", lookup="exact"), _p("userPrincipalName"), _p("servicePrincipalId"),
        _p("appId"), _p("id"), _p("userAgent")),
    "graph": TIME_SLOTS + (
        _p("requestUri", "RequestUri"), _p("requestMethod", "RequestMethod"),
        _p("responseStatusCode", "ResponseStatusCode"), _p("ipAddress", "IPAddress"),
        _p("appId", "AppId"), _p("servicePrincipalId", "ServicePrincipalId"),
        _p("userId", "UserId"), _p("requestId", "RequestId")),
    # AKS control-plane audit (design 0.1.7 7.4): the diagnostic-setting shapes carry the event
    # as JSON text in properties.log / log_s, reduced to the keys extras._aks reads (never
    # requestObject / responseObject); the resource tables (AKSAudit, AKSAuditAdmin) as columns
    "aks_audit": TIME_SLOTS + (
        _p("log", type="akslog"), _r("log_s", lookup="exact", type="akslog"),
        _r("ObjectRef", lookup="get", type="aksref"), _r("Verb", lookup="get"),
        _r("User", lookup="get", type="aksuser"), _r("SourceIps", lookup="get", type="first"),
        _r("RequestUri", lookup="get", type="path"),
        _r("ResponseStatus", lookup="get", type="aksstatus"), _r("AuditId", lookup="get")),
    # DNS queries (DNSQueryLogs, AZFWDnsQuery, AzureFirewallDnsProxy msg_s)
    "dns": TIME_SLOTS + (
        _r("QueryName", lookup="get"), _r("QueryType", lookup="get"),
        _r("ResponseCode", lookup="get"), _r("SourceIpAddress", lookup="get"),
        _r("SourceIp", lookup="get"), _r("msg_s", lookup="exact"), _r("QueryId", lookup="get")),
}
EXTRA_FIELDS = {s: tuple(f"{x.level}.{x.name}" for x in v) for s, v in EXTRA_SLOTS.items()}

# The cheap rejects SPL applies (extras.py section 13.9): string tests only, so SPL can make them
# exactly. Each rejected record becomes a ~drop row, and DROP_STUBS[key] is a record the parser
# rejects with the same counter (or counts as skipped_category when the source is disabled).
_KV_READ_LOWER = tuple(sorted(x.lower() for x in KV_READ_OPS))
_AUDIT_LOWER = tuple(sorted({x.lower().replace("\u2013", "-") for x in APP_CRED_OPS}
                            | {x.lower() for x in PRIV_OPS}))
DROP_STUBS: dict[str, dict] = {
    "extras_rejected_kv_resource": {"category": "AuditEvent"},
    "extras_rejected_kv_op": {"category": "AuditEvent", "resourceId": "/VAULTS/"},
    "extras_rejected_audit_op": {"category": "AuditLogs"},
}

# What cannot be equal between `webprint` on the raw files and on their IR, and why (also in
# splunk/DESIGN.md section 4.6). Everything else is equal byte for byte (tests/test_ir.py).
KNOWN_DIFFERENCES = {
    "parse_stats.records": "records of categories outside the IR never reach the IR (the "
                           "raw-term prefilter and the category filter drop them in Splunk); "
                           "raw.records - ir.records == raw.skipped_category",
    "parse_stats.skipped_category": "the same records",
    "parse_stats.string_properties": "the IR has no properties object to count",
    "parse_stats.extras_rejected_aks": "AKS audit rows whose object and request fields fail "
                                       "the marks gate never leave Splunk (design 0.1.7 7.4, "
                                       "R14); raw.records - ir.records also counts them",
    "parse_stats.extras_rejected_dns": "the same for DNS query rows",
}


# ============================================================================== cells

def _num(f: float) -> str:
    """A JSON number as Splunk's json_extract writes it: integral values without a fraction
    ('2', '-0', '1000000000000000000000'), others in the shortest round-trip form without an
    exponent ('0.1', '0.0000001')."""
    if f != f or f in (math.inf, -math.inf):
        return ""
    if f == int(f) and abs(f) < 2 ** 53:
        if f == 0 and math.copysign(1.0, f) < 0:
            return "-0"
        return str(int(f))
    r = repr(f)
    if "e" in r or "E" in r:
        r = format(Decimal(r), "f")
    return r[:-2] if r.endswith(".0") else r


def _compact(v) -> str:
    return json.dumps(v, separators=(",", ":"), ensure_ascii=False)


def cell(v) -> str:
    """A field value as its IR cell (section 4.1)."""
    if v is None:
        return ""
    t = type(v)
    if t is str:
        return v
    if t is bool:
        return "True" if v else "False"
    if t is int:
        return str(v) if -(1 << 53) <= v <= (1 << 53) else _num(float(v))
    if t is float:
        return _num(v)
    if t is dict or t is list:
        return _compact(v)
    return str(v)


def _maybe_json(v):
    """A JSON value given as text is parsed (json_extract reads into a string that holds
    JSON); anything that does not parse stays as it is."""
    if isinstance(v, str):
        try:
            return jsonio.loads(v)
        except ValueError:
            return v
    return v


def _coalesce_get(d: dict, *names: str):
    """json_extract(d, n1), json_extract(d, n2) ...: the first value that is not null."""
    for n in names:
        v = d.get(n)
        if v is not None:
            return v
    return None


def _present(x) -> str:
    """"1" for a header value that is there, "" for none (parser._hval / _str: a missing
    placeholder or an empty list is none)."""
    return "1" if parser._hval(x) else ""


def _reduce_headers(v) -> str:
    """The request headers of an APIM header object (dict, JSON text, or a list of {name,
    value}) as [[name, value], ...] in their order: the four kept headers with their values,
    every other header with "1" (a value) or "" (none) - names and presence only (design
    0.1.7 section 4.3); '' when none."""
    h = _maybe_json(v)
    pairs = []
    if isinstance(h, dict):
        for k, x in h.items():
            if type(k) is str:
                pairs.append([k, x] if k.lower() in KEEP_HEADERS else [k, _present(x)])
    elif isinstance(h, list):
        for d in h:
            if not isinstance(d, dict):
                continue
            n = _coalesce_get(d, "name", "Name")
            if type(n) is str:
                x = _coalesce_get(d, "value", "Value")
                pairs.append([n, x] if n.lower() in KEEP_HEADERS else [n, _present(x)])
    return _compact(pairs) if pairs else ""


def _reduce_present(v) -> str:
    return "1" if parser._str(v) else ""


def _reduce_matches(v) -> str:
    d = _maybe_json(v)
    if not isinstance(d, dict):
        return ""
    return cell(_coalesce_get(d, "matches", "Matches"))


def _reduce_agwdata(v) -> str:
    """details.data of an Application Gateway firewall row (a string), '' when none."""
    d = _maybe_json(v)
    if not isinstance(d, dict):
        return ""
    return cell(_coalesce_get(d, "data", "Data"))


def _reduce_lasterror(v) -> str:
    if v is None:
        return ""
    d = _maybe_json(v)
    if not isinstance(d, dict):
        d = {}
    return _compact({"reason": _coalesce_get(d, "reason", "Reason"),
                     "source": _coalesce_get(d, "source", "Source")})


def _reduce_targets(v) -> str:
    """The first four Entra audit targets, as they are (extras._audit reads no more)."""
    t = _maybe_json(v)
    if not isinstance(t, list):
        return ""
    return _compact(t[:4])


def _reduce_rid(v) -> str:
    """A web resourceId, lower-cased (the parser lower-cases it too, takes its last segment
    for `resource` and caps the whole id at parser.RID_MAX). An IR version 1 file carries only
    the last segment: the parser reads it as a `resource` equal to today's and an id with no
    parts (DESIGN.md 25.5)."""
    return cell(v).lower()


_AKS_REF_KEYS = ("name", "namespace", "resource")
_MARK_GATE = ""          # set below from marks.SPL_GATE_SRC (the SPL match() regex)


def _ks(v):
    """A JSON scalar as json_extract leaves it (objects and arrays dropped)."""
    return v if isinstance(v, (str, int, float, bool)) or v is None else None


def _reduce_akslog(v) -> str:
    """An AKS audit event (JSON text) reduced to the keys extras._aks reads, every key present
    (null when absent), in a fixed order; the request path without its query; '' when the
    text is not a JSON object. requestObject and responseObject never leave Splunk."""
    d = _maybe_json(v)
    if not isinstance(d, dict):
        return ""
    ref = d.get("objectRef") if isinstance(d.get("objectRef"), dict) else {}
    u = d.get("user") if isinstance(d.get("user"), dict) else {}
    st = d.get("responseStatus") if isinstance(d.get("responseStatus"), dict) else {}
    ips = d.get("sourceIPs")
    uri = _ks(d.get("requestURI"))
    return _compact({
        "auditID": _ks(d.get("auditID")), "verb": _ks(d.get("verb")),
        "requestURI": uri.split("?", 1)[0] if isinstance(uri, str) else uri,
        "stageTimestamp": _ks(d.get("stageTimestamp")),
        "requestReceivedTimestamp": _ks(d.get("requestReceivedTimestamp")),
        "objectRef": {k: _ks(ref.get(k)) for k in _AKS_REF_KEYS},
        "user": {"username": _ks(u.get("username"))},
        "sourceIPs": [_ks(ips[0]) if isinstance(ips, list) and ips else None],
        "responseStatus": {"code": _ks(st.get("code"))}})


def _reduce_keys(keys):
    def red(v) -> str:
        d = _maybe_json(v)
        if not isinstance(d, dict):
            return ""
        return _compact({k: _ks(d.get(k)) for k in keys})
    return red


def _reduce_first(v) -> str:
    """The first source address of an AKS row (a JSON array, or text with commas)."""
    d = _maybe_json(v)
    if isinstance(d, list):
        return _compact([_ks(d[0]) if d else None])
    if isinstance(d, str) and d:
        return _compact([d.split(",", 1)[0].strip()])
    return ""


def _reduce_path(v) -> str:
    s_ = cell(v)
    return s_.split("?", 1)[0]


_REDUCERS = {"akslog": _reduce_akslog, "aksref": _reduce_keys(_AKS_REF_KEYS),
             "aksuser": _reduce_keys(("username",)), "aksstatus": _reduce_keys(("code",)),
             "first": _reduce_first, "path": _reduce_path,
             "rid": _reduce_rid, "headers": _reduce_headers, "matches": _reduce_matches,
             "present": _reduce_present,
             "agwdata": _reduce_agwdata,
             "lasterror": _reduce_lasterror, "targets": _reduce_targets}


def _spl_gate_regex() -> str:
    from .marks import SPL_GATE_SRC
    return SPL_GATE_SRC


_MARK_GATE = _spl_gate_regex()


# ========================================================================= projection

def _x_lookup(d: dict, slot: Slot):
    if not isinstance(d, dict):
        return None
    if slot.lookup == "exact":
        return d.get(slot.name)
    if slot.lookup == "or":
        for n in slot.spellings[:-1]:
            v = d.get(n)
            if v is not None and v != "":
                return v
        return d.get(slot.spellings[-1])
    v = _coalesce_get(d, *slot.spellings)               # "get": exact spellings first
    if v is not None:
        return v
    for n in slot.spellings:                            # then the first key equal ignoring case
        low = n.lower()
        for k in d:
            if type(k) is str and k.lower() == low:
                return d[k]
        # SPL's mvfind takes the first matching key only, and so does this
    return None


def _x_props(rec: dict):
    p = rec.get("properties")
    if p is None:
        p = rec.get("Properties")
    p = _maybe_json(p)
    return p if isinstance(p, dict) else {}


def _s(v) -> str:
    if v is None:
        return ""
    if type(v) is str:
        return v.strip()
    if type(v) in (int, float, bool):
        return cell(v)
    return ""


def mark_gate_values(src: str, vals: Sequence) -> list:
    """The projected values the SPL marks gate tests (design 0.1.7 6.2, R14): the Key Vault
    object id, the Entra audit targets, the AKS object and request fields, the DNS names."""
    sl = EXTRA_SLOTS[src]
    names = {"kv": ("id",), "aad_audit": ("targetResources",),
             "aks_audit": ("log", "log_s", "ObjectRef", "RequestUri"),
             "dns": ("QueryName", "msg_s")}.get(src, ())
    out = []
    for i, x in enumerate(sl):
        if x.name in names and vals[i] is not None:
            v = vals[i]
            out.append(v if isinstance(v, str) else _compact(v))
    return out


def mark_gate(src: str, vals: Sequence) -> bool:
    from .marks import spl_gate
    return any(spl_gate(v) for v in mark_gate_values(src, vals))


def extra_drop(src: str, vals: Sequence, ioc: str = "", ipset_hit: bool = False) -> str:
    """The counter SPL rejects an extra-source row under ('' to keep it): the string tests of
    extras._kv and extras._audit, on the projected values. A row with a CISA indicator cell or
    a listed address in an IP field is always kept (the extras keep rule, DESIGN.md 26.3), and
    so is a row whose named fields pass the marks gate (design 0.1.7 6.2: `wp_mark`)."""
    if ioc or ipset_hit:
        return ""
    sl = EXTRA_SLOTS[src]
    idx = {x.name: i for i, x in enumerate(sl)}
    if src in ("kv", "aad_audit") and mark_gate(src, vals):
        return ""
    if src == "kv":
        if "/VAULTS/" not in _s(vals[idx["resourceId"]]).upper():
            return "extras_rejected_kv_resource"
        if _s(vals[idx["operationName"]]).lower() not in _KV_READ_LOWER:
            return "extras_rejected_kv_op"
    elif src == "aad_audit":
        op = _s(vals[idx["activityDisplayName"]]) or _s(vals[idx["operationName"]])
        if op.lower().replace("\u2013", "-") not in _AUDIT_LOWER:
            return "extras_rejected_audit_op"
    return ""


_DEFAULT = object()


def _ioc_cell(m, rec: dict, src: str) -> str:
    """f29 of a record: its stored key when it has one (a redacted sink record; validated,
    tagged again), else the match of the raw record."""
    v = cisa.stored_key(rec)
    if v is not None:
        ids, st = m.validate(v)
        return m.tag + "|" + ids if ids and not st else ""
    return m.cell(rec, src)


def project_record(rec: dict, matcher=_DEFAULT) -> list[str] | None:
    """The Python reference of the SPL projection: [cat, f00, ..., f29] (strings), a ~drop row
    for an extra-source record SPL rejects, or None for a category the IR does not carry.
    Field lookup is the parser's own (case-insensitive, properties first, Log Analytics
    spellings), which the generated SPL reproduces with json_keys + mvfind. f29 is the CISA
    cell of the raw record (`matcher`: default the shipped table; None = the _nocisa macros,
    f29 empty)."""
    if type(rec) is not dict:
        return None
    m = cisa.default() if matcher is _DEFAULT else matcher
    raw = parser._category(rec)
    cat = web_category(raw)
    if cat:
        props = parser._properties(rec, None)
        if props is None:            # properties text that is not a JSON object
            props = rec              # SPL reads the top level then (the parser: bad_json)
        vals = parser._read(cat, rec, props)
        types = WEB_TYPES[cat]
        out = [cat]
        for f, v in zip(WEB_FIELDS[cat], vals):
            t = types.get(f)
            out.append(_REDUCERS[t](v) if t in _REDUCERS else cell(v))
        out.extend([""] * (NSLOTS + 1 - len(out)))
        if m is not None:
            out[IOC_SLOT + 1] = _ioc_cell(m, rec, cat)
        return out
    src = extra_category(raw) if raw else ""
    if not src:
        return None
    props = _x_props(rec)
    vals = []
    for slot in EXTRA_SLOTS[src]:
        v = _x_lookup(props if slot.level == "p" else rec, slot)
        vals.append(v)
    if src in MARKS_ONLY_SOURCES and not mark_gate(src, vals):
        return None          # SPL keeps only the marks-gate hits of these sources (R14)
    ioc = _ioc_cell(m, rec, src) if m is not None else ""
    drop = extra_drop(src, vals, ioc, m is not None and not ioc and m.ipset_hit(rec, src))
    if drop:
        out = [DROP] + [cell(v) for v in vals[:N_TIME]] + [src, drop]
    else:
        out = [src]
        for slot, v in zip(EXTRA_SLOTS[src], vals):
            out.append(_REDUCERS[slot.type](v) if slot.type in _REDUCERS else cell(v))
    out.extend([""] * (NSLOTS + 1 - len(out)))
    if not drop:
        out[IOC_SLOT + 1] = ioc
    return out


# ======================================================================= rows → records

_BOOLS = {"true": True, "false": False}


def _decode(t: str, s: str):
    if t == "rid" or t == "lastseg" or t == "present" or t == "path":
        return s
    if t == "bool":
        return _BOOLS.get(s.lower(), s)
    if t == "agwdata":
        return {"data": s}
    try:
        v = jsonio.loads(s)
    except ValueError:
        return s
    if t == "matches":
        return {"matches": v}
    if t == "headers":
        if not isinstance(v, list):
            return v
        h: dict = {}
        for pair in v:
            if isinstance(pair, list) and len(pair) == 2 and isinstance(pair[0], str):
                h.setdefault(pair[0], pair[1])
        return h
    return v                                            # json, lasterror, targets


def row_to_record(row: Sequence[str]) -> dict | None:
    """A flat diagnostic record the parser reads ({"category": name, field: value, ...} with
    typed slots decoded and empty cells left out), a stub for a ~drop row, or None for the
    sentinel and unknown codes. Web and extra records always carry webprintCisa (f29, '' when
    empty or absent in IR v1/v2): an IR record is never matched again (DESIGN.md 26.3)."""
    cat = row[0] if row else ""
    ioc = row[IOC_SLOT + 1] if len(row) > IOC_SLOT + 1 else ""
    if cat in WEB_TYPES:
        rec = {"category": CATEGORY_NAME[cat]}
        types = WEB_TYPES[cat]
        for i, f in enumerate(WEB_FIELDS[cat]):
            s = row[i + 1] if i + 1 < len(row) else ""
            if s:
                t = types.get(f)
                rec[f] = _decode(t, s) if t else s
        rec[cisa.KEY] = ioc
        return rec
    if cat in EXTRA_SLOTS:
        rec = {"category": CATEGORY_NAME[cat]}
        props: dict = {}
        for i, slot in enumerate(EXTRA_SLOTS[cat]):
            s = row[i + 1] if i + 1 < len(row) else ""
            if s:
                v = _decode(slot.type, s) if slot.type else s
                (props if slot.level == "p" else rec).setdefault(slot.name, v)
        rec["properties"] = props
        rec[cisa.KEY] = ioc
        return rec
    if cat == DROP:
        key = row[DROP_KEY_SLOT + 1] if len(row) > DROP_KEY_SLOT + 1 else ""
        stub = DROP_STUBS.get(key)
        return dict(stub) if stub is not None else None
    return None


def row_time(row: Sequence[str]) -> float | None:
    """The record time a window is applied to: f00 for a web row; for an extra-source or
    ~drop row the first time slot that parses (extras._time)."""
    cat = row[0] if row else ""
    if cat in WEB_TYPES:
        return parser.parse_time(row[1]) if len(row) > 1 and row[1] else None
    if cat in EXTRA_SLOTS or cat == DROP:
        for s in row[1:N_TIME + 1]:
            if s:
                t = parser.parse_time(s)
                if t is not None:
                    return t
    return None


def in_windows(t: float | None, windows: Sequence[tuple[float, float]] | None) -> bool:
    if not windows or t is None:
        return True
    return any(a <= t < b for a, b in windows)


# ============================================================================== files

def _open_text(path: Path, mode: str):
    """IR files are UTF-8 with lone surrogates kept (surrogatepass), gzip when named .gz."""
    p = str(path)
    if "r" in mode:
        if p.endswith(".gz"):
            return io.TextIOWrapper(gzip.open(p, "rb"), encoding="utf-8",
                                    errors="surrogatepass", newline="")
        return open(p, "r", encoding="utf-8", errors="surrogatepass", newline="")
    if p.endswith(".gz"):
        raw = open(p, "wb")
        gz = gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0, compresslevel=6)
        w = io.TextIOWrapper(gz, encoding="utf-8", errors="surrogatepass", newline="")
        w._wp_raw = raw  # type: ignore[attr-defined]
        return w
    return open(p, "w", encoding="utf-8", errors="surrogatepass", newline="")


def _close(fp) -> None:
    fp.close()
    raw = getattr(fp, "_wp_raw", None)
    if raw is not None:
        raw.close()


def _quote(s: str) -> str:
    if s and ("," in s or '"' in s or "\n" in s or "\r" in s):
        return '"' + s.replace('"', '""') + '"'
    return s


def format_row(row: Sequence[str]) -> str:
    """One CSV line (RFC 4180, '\\n' ends; cells quoted only when they must be)."""
    return ",".join(_quote(s) for s in row) + "\n"


def write_ir(rows: Iterable[Sequence[str]], path: str | Path, meta: dict | None = None,
             sentinel: bool = True, tag: str | None = _DEFAULT) -> int:  # type: ignore[assignment]
    """Write IR rows (meta line, header, rows, sentinel); returns the number of data rows. The
    sentinel's f29 is the CISA table tag (`tag`: default the shipped table's; None = "off"),
    as the SPL tail writes it; the meta line records it as {"cisa": {...}} (informational)."""
    if tag is _DEFAULT:
        tag = cisa.default().tag
    m = {"ir": IR_VERSION, "cisa": {"state": "on" if tag else "off",
                                    "tables": [tag] if tag else []}}
    m.update(meta or {})
    fp = _open_text(Path(path), "w")
    n = 0
    try:
        fp.write("#wp " + json.dumps(m, sort_keys=True, separators=(",", ":")) + "\n")
        fp.write(",".join(HEADER) + "\n")
        for r in rows:
            fp.write(format_row(r))
            n += 1
        if sentinel:
            fp.write(format_row([SENTINEL] + [""] * IOC_SLOT + [tag or "off"]))
    finally:
        _close(fp)
    return n


@dataclass
class IrFile:
    """What a reader learned about one IR file."""
    path: str
    meta: dict = field(default_factory=dict)
    rows: int = 0
    complete: bool = False          # the sentinel row was seen
    cisa: str = ""                  # the sentinel's f29: table tag, "off", "" (IR v1/v2)


def iter_rows(paths: Iterable[str | Path], files: list[IrFile] | None = None
              ) -> Iterator[list[str]]:
    """Rows of IR files as [cat, f00..f28] lists (any column order, comment lines skipped, a
    header-less file read positionally); the sentinel ends a file's rows."""
    for p in paths:
        info = IrFile(str(p))
        if files is not None:
            files.append(info)
        fp = _open_text(Path(p), "r")
        try:
            first = True
            cols: list[int] | None = None
            for row in csv.reader(_strip_comments(fp, info), strict=False):
                if not row or row == [""]:
                    continue
                if first:
                    first = False
                    if "cat" in row and "f00" in row:      # a header (any column order)
                        pos = {name: i for i, name in enumerate(row)}
                        cols = [pos.get(h, -1) for h in HEADER]
                        continue
                if cols is not None:
                    n = len(row)
                    row = [row[i] if 0 <= i < n else "" for i in cols]
                elif len(row) != NSLOTS + 1:
                    row = (row + [""] * (NSLOTS + 1 - len(row)))[:NSLOTS + 1]
                if row[0] == SENTINEL:
                    info.complete = True
                    info.cisa = row[IOC_SLOT + 1]
                    break
                info.rows += 1
                yield row
        finally:
            fp.close()


def _strip_comments(fp, info: IrFile) -> Iterator[str]:
    """Lines of a CSV text stream without '#wp ' comment lines (the first is the metadata).
    Only lines at a record start can be comments, so quoted newlines are tracked."""
    open_quote = False
    seen_meta = False
    for line in fp:
        if not open_quote and line.startswith("#wp "):
            if not seen_meta:
                seen_meta = True
                try:
                    info.meta = json.loads(line[4:])
                except ValueError:
                    info.meta = {}
            continue
        if line.count('"') % 2:
            open_quote = not open_quote
        yield line


def read_ir(paths: Iterable[str | Path], *,
            window: tuple[float, float] | Sequence[tuple[float, float]] | None = None,
            stats: Counter | None = None, files: list[IrFile] | None = None,
            slices: bool = False) -> Iterator[dict]:
    """IR files → flat records (section 4.3): window(s) [start, end) applied to the record time
    (rows whose time does not parse are kept), and so is the window a file's metadata names (a
    fetched slice: its _time range is padded, so neighbouring slices overlap). stats counts
    rows read, rows outside a window and unknown row codes. `slices`: after each complete file
    one {"category": "webprint:slice", "webprintCisa": <its ~end f29>} record, from which the
    engine derives report.cisa.status (parse_record counts cisa_slices_*)."""
    for rec, _t in read_ir_timed(paths, window=window, stats=stats, files=files, slices=slices,
                                 timed=False):
        yield rec


def read_ir_timed(paths: Iterable[str | Path], *,
                  window: tuple[float, float] | Sequence[tuple[float, float]] | None = None,
                  stats: Counter | None = None, files: list[IrFile] | None = None,
                  slices: bool = False, timed: bool = True) -> Iterator[tuple[dict, float | None]]:
    """read_ir's records with the record time its window check reads (row_time; None when it
    does not parse, and for a slice record): the sliced baseline build partitions by it
    (webprint/sliced.py partition_ir, 0.1.9). `timed=False` computes the time only where a
    window needs it (read_ir)."""
    wins = _windows(window)
    for p in paths:
        seen: list[IrFile] = []
        own = None
        for row in iter_rows([p], seen):
            if own is None:
                w = seen[0].meta.get("window") if seen else None
                own = _windows(w) if w else []
            if stats is not None:
                stats["ir_rows"] += 1
            t = None
            if wins or own:
                t = row_time(row)
                if not in_windows(t, wins) or not in_windows(t, own):
                    if stats is not None:
                        stats["ir_outside_window"] += 1
                    continue
            elif timed:
                t = row_time(row)
            rec = row_to_record(row)
            if rec is None:
                if stats is not None:
                    stats["ir_unknown_rows"] += 1
                continue
            yield rec, t
        if slices and seen and seen[0].complete:
            yield {"category": SLICE_CATEGORY, cisa.KEY: seen[0].cisa}, None
        if files is not None:
            files.extend(seen)


def _windows(window) -> list[tuple[float, float]]:
    if not window:
        return []
    if isinstance(window[0], (int, float)):
        return [(float(window[0]), float(window[1]))]
    return [(float(a), float(b)) for a, b in window]


def census_stats(paths: Iterable[str | Path]) -> Counter:
    """The 'dropped' counters of census files ({"ir": 1, "rows": {...}, "dropped": {...}})."""
    c: Counter = Counter()
    for p in paths:
        d = json.loads(Path(p).read_text(encoding="utf-8"))
        for k, v in (d.get("dropped") or {}).items():
            c[k] += int(v)
    return c


def project_files(logs: Sequence[str | Path], out: str | Path,
                  extras_out: str | Path | None = None, *,
                  window: tuple[float, float] | None = None, meta: dict | None = None
                  ) -> dict[str, int]:
    """Raw log files → IR file(s) (web rows to `out`, extra-source and ~drop rows to
    `extras_out`, or to `out` too when it is None). Returns rows per code."""
    counts: Counter = Counter()
    web: list[list[str]] = []
    extra: list[list[str]] = []
    wins = _windows(window)
    for rec in parser.iter_records([str(p) for p in logs]):
        row = project_record(rec)
        if row is None:
            counts["~skipped"] += 1
            continue
        if wins and not in_windows(row_time(row), wins):
            counts["~outside_window"] += 1
            continue
        counts[row[0]] += 1
        (web if row[0] in WEB_TYPES or extras_out is None else extra).append(row)
    m = dict(meta or {})
    if window:
        m["window"] = list(window)
    write_ir(web, out, dict(m, kind="web" if extras_out is not None else "mixed"))
    if extras_out is not None:
        write_ir(extra, extras_out, dict(m, kind="extras"))
    return dict(sorted(counts.items()))


def write_records(ir_paths: Sequence[str | Path], out: str | Path, *, window=None,
                  stats: Counter | None = None, slices: bool = True) -> int:
    """IR → JSONL of flat records (one per line, ASCII-escaped so lone surrogates survive),
    which every webprint command reads; with one slice record per complete file (read_ir)."""
    n = 0
    with open(out, "w", encoding="ascii") as fp:
        for rec in read_ir(ir_paths, window=window, stats=stats, slices=slices):
            fp.write(json.dumps(rec, ensure_ascii=True) + "\n")
            n += 1
    return n


# ============================================================================ SPL

def _re_alt(names: Sequence[str]) -> str:
    return names[0] if len(names) == 1 else "(" + "|".join(names) + ")"


def _spl_key(level_keys: str, level_lower: str, f: str) -> str:
    """mvfind index of field f in a level's keys, as parser._level_map resolves it: a key equal
    to f ignoring case first, else the first Log Analytics alias of f."""
    aliases = [f + "_[sdbg]"] + list(WEB_ALIASES.get(f, ()))
    return (f'mvindex({level_keys}, coalesce(mvfind({level_lower}, "^{f}$"), '
            f'mvfind({level_lower}, "^{_re_alt(aliases)}$")))')


def _spl_web_value(f: str) -> str:
    return (f"coalesce(json_extract(wp_p, {_spl_key('wp_pk', 'wp_pl', f)}), "
            f"json_extract(wp_rec, {_spl_key('wp_rk', 'wp_rl', f)}))")


def _spl_str(s: str) -> str:
    return '"' + s.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _spl_in(expr: str, values: Sequence[str]) -> str:
    return f"in({expr}, " + ", ".join(_spl_str(v) for v in values) + ")"


_SPL_HEADERS = _spl_in("lower(wp_hk)", KEEP_HEADERS)


def _spl_present(x: str, yes: str = '"1"', no: str = '""') -> str:
    """SPL: `yes` when the value x is there (not null, not empty, not a missing placeholder,
    not an empty JSON array: parser._hval / _str), else `no`. Names and presence only
    (design 0.1.7 section 4.3); the string form of a JSON value is compared."""
    v = f'("" . {x})'
    miss = ", ".join(_spl_str(m) for m in sorted(parser._MISSING) + ["[]"])
    return f"if(isnull({v}) OR in({v}, {miss}), {no}, {yes})"


def _spl_x_value(slot: Slot) -> str:
    d, keys, low = ("wp_xp", "wp_xk", "wp_xl") if slot.level == "p" else \
                   ("wp_rec", "wp_rk", "wp_rl")
    if slot.lookup == "exact":
        return f'json_extract({d}, {_spl_str(slot.name)})'
    if slot.lookup == "or":
        parts = [f'nullif(json_extract({d}, {_spl_str(n)}), "")' for n in slot.spellings[:-1]]
        parts.append(f'json_extract({d}, {_spl_str(slot.spellings[-1])})')
        return "coalesce(" + ", ".join(parts) + ")"
    parts = [f'json_extract({d}, {_spl_str(n)})' for n in slot.spellings]
    lows = []
    for n in slot.spellings:
        if n.lower() not in lows:
            lows.append(n.lower())
    parts += [f'json_extract({d}, mvindex({keys}, mvfind({low}, "^{n}$")))' for n in lows]
    return "coalesce(" + ", ".join(parts) + ")"


def _spl_case(branches: list[tuple[str, str]]) -> str:
    branches = [(c, e) for c, e in branches if e]
    if not branches:
        return "null()"
    return "case(" + ", ".join(f"{c}, {e}" for c, e in branches) + ")"


def _terms(aliases: dict[str, str], extra: Sequence[str] = ()) -> str:
    names = sorted(set(aliases) | set(extra))
    return "(" + " OR ".join(_spl_term(n) for n in names) + ")"


def _spl_term(n: str) -> str:
    return f'"{n}"' if "-" in n else n


def _cisa_web_value(src: str, path: str) -> tuple[list[str], list[str]]:
    """(T expressions, O expressions) of one CISA field of a web source, on the
    pre-projection fields of webprint_ir_web_pre (cisa_spl.web_block)."""
    from .cisa import KEY  # noqa: F401  (documentation: the same fields as Matcher.event)
    from . import cisa_spl
    if path == "@hdr":
        nm = 'coalesce(json_extract(wp_hl, "name"), json_extract(wp_hl, "Name"))'
        vl = 'coalesce(json_extract(wp_hl, "value"), json_extract(wp_hl, "Value"))'
        tbl = cisa.default().t
        # Splunk rejects an mvmap / mvappend whose expression yields json_extract's JSON type
        # ("The arguments to the 'mvmap' function are invalid"); `"" . x` makes it a string and
        # keeps a null (tostring(null()) is the text "Null") (docker e2e, RESULTS.md step 4c)
        def sstr(x: str) -> str:
            return cisa_spl.sval(x)
        out = []
        for names in (tbl["headers_text"], tbl["headers_opaque"]):
            out.append([f'mvmap(wp_hk, if({_spl_in("lower(wp_hk)", names)}, '
                        f'{sstr("json_extract(wp_t1, wp_hk)")}, null()))',
                        f'mvmap(wp_hl, if({_spl_in("lower(" + nm + ")", names)}, {sstr(vl)}, '
                        'null()))'])
        return ["wp_hk", f"mvmap(wp_hl, {sstr(nm)})"] + out[0], out[1]
    if src in ("waf", "agwf") and path == "details":
        return ["wp_t1"], []
    if src == "apim" and path == "lastError":
        return ["wp_t2"], []
    return [_spl_web_value(path.lower())], []


def _cisa_x_value(src: str, path: str) -> str:
    """One CISA field of an extra source (Matcher._path): properties first, then the top
    level, keys ignoring case (first in key order); deeper keys exact."""
    top = path.startswith("r.")
    parts = (path[2:] if top else path).split(".")
    f = parts[0].lower()
    r = f'json_extract(wp_rec, mvindex(wp_rk, mvfind(wp_rl, "^{f}$")))'
    v = r if top else f'coalesce(json_extract(wp_xp, mvindex(wp_xk, mvfind(wp_xl, "^{f}$"))), {r})'
    if len(parts) > 1:
        v = f'json_extract({v}, {_spl_str(".".join(parts[1:]))})'
    return v


def spl(table: dict | None = None) -> dict[str, str]:
    """Macro name → definition (section 6). Every definition is generated from the tables
    above and the CISA table (`table`: default the shipped one); splunk/app/webprint/default/
    macros.conf is its text (macros_conf)."""
    from . import cisa_spl
    cm = cisa.Matcher(table) if table is not None else cisa.default()
    m: dict[str, str] = {}
    m["webprint_index"] = "index=azure"
    m["webprint_sourcetype"] = 'sourcetype="mscs:azure:eventhub"'
    m["webprint_base"] = "`webprint_index` `webprint_sourcetype`"
    m["webprint_web_terms"] = _terms(CATEGORY_ALIASES)
    # the marks-only sources (AKS audit, DNS) are off by default in the app (design 0.1.7
    # R41): webprint_extra_terms leaves them out; webprint_extra_terms_marks adds them
    m["webprint_extra_terms"] = _terms({k: v for k, v in EXTRA_CATEGORY_ALIASES.items()
                                        if v not in MARKS_ONLY_SOURCES})
    m["webprint_extra_terms_marks"] = _terms(EXTRA_CATEGORY_ALIASES)
    m["webprint_records"] = (
        'eval wp_b=coalesce(json_extract(_raw, "body"), _raw) '
        '| eval wp_rec=case(isnotnull(json_extract(wp_b, "category")), wp_b, '
        'isnotnull(json_extract(wp_b, "records")), json_array_to_mv(json_extract(wp_b, "records")), '
        'isnotnull(json_extract(wp_b, "Records")), json_array_to_mv(json_extract(wp_b, "Records")), '
        'isnotnull(json_extract(wp_b, "value")), json_array_to_mv(json_extract(wp_b, "value")), '
        'substr(ltrim(wp_b), 1, 1)=="[", json_array_to_mv(wp_b), true(), wp_b) '
        '| fields - wp_b | mvexpand wp_rec '
        '| eval wp_c=lower(trim(coalesce(json_extract(wp_rec, "category"), '
        'json_extract(wp_rec, "Category"), json_extract(wp_rec, "Type"), '
        'json_extract(wp_rec, "type"))))')
    cats = {c: [k for k, v in CATEGORY_ALIASES.items() if v == c] for c in WEB_CATS}
    cat_case = "case(" + ", ".join(
        f'{_spl_in("wp_c", names) if len(names) > 1 else "wp_c==" + _spl_str(names[0])}, '
        f'{_spl_str(c)}' for c, names in cats.items()) + ")"
    pre = ("eval cat=" + cat_case + " | where isnotnull(cat) "
           '| eval wp_p=coalesce(json_extract(wp_rec, "properties"), '
           'json_extract(wp_rec, "Properties"), wp_rec) '
           "| eval wp_pk=json_array_to_mv(json_keys(wp_p)), "
           "wp_rk=json_array_to_mv(json_keys(wp_rec)) "
           "| eval wp_pl=mvmap(wp_pk, lower(wp_pk)), wp_rl=mvmap(wp_rk, lower(wp_rk))")
    # typed raw values first (wp_t1: WAF details / APIM request headers; wp_t2: APIM lastError)
    t1 = _spl_case([('cat=="waf" OR cat=="agwf"', _spl_web_value("details")),
                    ('cat=="apim"', _spl_web_value("requestheaders"))])
    t2 = _spl_case([('cat=="apim"', _spl_web_value("lasterror"))])
    typed = (f"eval wp_t1={t1}, wp_t2={t2} "
             '| eval wp_hk=if(cat=="apim", json_array_to_mv(json_keys(wp_t1)), null()), '
             'wp_hl=if(cat=="apim" AND substr(ltrim(wp_t1), 1, 1)=="[", json_array_to_mv(wp_t1), '
             'null()) '
             f'| eval wp_hp=mvappend(mvmap(wp_hk, if({_SPL_HEADERS}, '
             'json_array(wp_hk, json_extract(wp_t1, wp_hk)), '
             f'json_array(wp_hk, {_spl_present("json_extract(wp_t1, wp_hk)")}))), '
             'mvmap(wp_hl, if(' + _spl_in('lower(coalesce(json_extract(wp_hl, "name"), '
                                          'json_extract(wp_hl, "Name")))', KEEP_HEADERS) +
             ', json_array(coalesce(json_extract(wp_hl, "name"), json_extract(wp_hl, "Name")), '
             'coalesce(json_extract(wp_hl, "value"), json_extract(wp_hl, "Value"))), '
             'json_array(coalesce(json_extract(wp_hl, "name"), json_extract(wp_hl, "Name")), '
             + _spl_present('coalesce(json_extract(wp_hl, "value"), '
                            'json_extract(wp_hl, "Value"))') + '))))')

    def web_slot(cat: str, f: str) -> str:
        t = WEB_TYPES[cat].get(f)
        if t == "rid":
            return f'lower({_spl_web_value(f)})'
        if t == "matches":
            return 'coalesce(json_extract(wp_t1, "matches"), json_extract(wp_t1, "Matches"))'
        if t == "agwdata":
            return 'coalesce(json_extract(wp_t1, "data"), json_extract(wp_t1, "Data"))'
        if t == "headers":
            return 'if(isnull(wp_hp), null(), "[" . mvjoin(wp_hp, ",") . "]")'
        if t == "present":
            return _spl_present(_spl_web_value(f), '"1"', "null()")
        if t == "lasterror":
            return ('if(isnull(wp_t2), null(), json_object("reason", '
                    'coalesce(json_extract(wp_t2, "reason"), json_extract(wp_t2, "Reason")), '
                    '"source", coalesce(json_extract(wp_t2, "source"), '
                    'json_extract(wp_t2, "Source"))))')
        return _spl_web_value(f)

    slots = []
    for i in range(NSLOTS):
        if i == IOC_SLOT:
            slots.append(f"{SLOT_NAMES[i]}=wp_ioc")
            continue
        br = [(f'cat=="{c}"', web_slot(c, WEB_FIELDS[c][i]))
              for c in WEB_CATS if i < len(WEB_FIELDS[c])]
        slots.append(f"{SLOT_NAMES[i]}={_spl_case(br)}")
    table = "table " + " ".join(HEADER)
    ioc_end = SLOT_NAMES[IOC_SLOT]

    def tail(tag: str) -> str:
        return (f'| {table} | append [| makeresults | eval cat="{SENTINEL}", '
                f'{ioc_end}="{tag}" | table cat {ioc_end}]')
    # webprint_ir_web is split so a targeted search (section 22.3) can put its filter between
    # the projection and the tail, and so the CISA block (DESIGN.md 26.5) can be left out:
    # the _nocisa variants (app setting cisa = off) carry an empty f29 and the tail tag "off"
    m["webprint_ir_web_pre"] = f"`webprint_records` | {pre} | {typed}"
    m["webprint_cisa_core"] = cisa_spl.core_block(cm)
    m["webprint_cisa_web"] = cisa_spl.web_block(cm, _cisa_web_value)
    m["webprint_ir_web_project"] = "eval " + ", ".join(slots)
    m["webprint_ir_web_body"] = ("`webprint_ir_web_pre` | `webprint_cisa_web` "
                                 "| `webprint_ir_web_project`")
    m["webprint_ir_web_body_nocisa"] = "`webprint_ir_web_pre` | `webprint_ir_web_project`"
    m["webprint_ir_tail"] = tail(cm.tag)
    m["webprint_ir_tail_nocisa"] = tail("off")
    m["webprint_ir_web"] = ("`webprint_base` `webprint_web_terms` | `webprint_ir_web_body` "
                            "`webprint_ir_tail`")
    m["webprint_ir_web_nocisa"] = ("`webprint_base` `webprint_web_terms` "
                                   "| `webprint_ir_web_body_nocisa` `webprint_ir_tail_nocisa`")
    m["webprint_target_ips"] = _spl_target_ips()

    # extra sources
    xcats = {s: sorted(k for k, v in EXTRA_CATEGORY_ALIASES.items() if v == s)
             for s in EXTRA_SOURCES}
    xcase = "case(" + ", ".join(
        f'{_spl_in("wp_c", names) if len(names) > 1 else "wp_c==" + _spl_str(names[0])}, '
        f'{_spl_str(s)}' for s, names in xcats.items()) + ")"
    xpre = ("eval cat=" + xcase + " | where isnotnull(cat) "
            '| eval wp_xp=coalesce(json_extract(wp_rec, "properties"), '
            'json_extract(wp_rec, "Properties")) '
            "| eval wp_xk=json_array_to_mv(json_keys(wp_xp)), "
            "wp_rk=json_array_to_mv(json_keys(wp_rec)) "
            "| eval wp_xl=mvmap(wp_xk, lower(wp_xk)), wp_rl=mvmap(wp_rk, lower(wp_rk))")
    kv = {x.name: x for x in EXTRA_SLOTS["kv"]}
    au = {x.name: x for x in EXTRA_SLOTS["aad_audit"]}
    endash = 'urldecode("%E2%80%93")'
    # wp_mark (design 0.1.7 6.2, R14): a Key Vault or audit row whose named fields pass the
    # marks gate is never a ~drop row; AKS and DNS rows that fail it are not kept at all
    gre = _spl_str(_MARK_GATE)
    xslot = {s: {x.name: x for x in EXTRA_SLOTS[s]} for s in ("kv", "aad_audit", "aks_audit",
                                                               "dns")}

    def gate_of(src: str) -> str:
        from .marks import spl_gate  # noqa: F401  (the Python twin of this test)
        parts = []
        for f in {"kv": ("id",), "aad_audit": ("targetResources",),
                  "aks_audit": ("log", "log_s", "ObjectRef", "RequestUri"),
                  "dns": ("QueryName", "msg_s")}[src]:
            parts.append(f'match(coalesce({_spl_x_value(xslot[src][f])}, ""), {gre})')
        return " OR ".join(parts)

    mark = ('eval wp_mark=case(' + ", ".join(
        f'cat=="{s_}" AND ({gate_of(s_)}), 1' for s_ in ("kv", "aad_audit", "aks_audit", "dns"))
        + ', true(), null())')
    mfilter = ('where NOT (' + " OR ".join(f'cat=="{s_}"' for s_ in MARKS_ONLY_SOURCES)
               + ') OR isnotnull(wp_mark)')
    drop = ('eval wp_drop=if(isnull(wp_ioc) AND isnull(wp_xipset) AND isnull(wp_mark), case('
            f'cat=="kv" AND isnull(mvfind(upper(trim(coalesce({_spl_x_value(kv["resourceId"])}, ""))), '
            '"/VAULTS/")), "extras_rejected_kv_resource", '
            f'cat=="kv" AND NOT {_spl_in("lower(trim(coalesce(" + _spl_x_value(kv["operationName"]) + ", \"\")))", _KV_READ_LOWER)}, '
            '"extras_rejected_kv_op", '
            'cat=="aad_audit" AND NOT ' + _spl_in(
                f'replace(lower(coalesce(nullif(trim({_spl_x_value(au["activityDisplayName"])}), ""), '
                f'trim({_spl_x_value(au["operationName"])}), "")), {endash}, "-")', _AUDIT_LOWER) +
            ', "extras_rejected_audit_op"), null())')

    def x_slot(slot: Slot) -> str:
        v = _spl_x_value(slot)
        if slot.type == "targets":       # wp_tr: the first four targets (evaluated before)
            return 'if(isnull(wp_tr), null(), "[" . mvjoin(wp_tr, ",") . "]")'
        if slot.type == "akslog":        # [unverified SPL: the docker e2e checks it]
            def g(k):
                return f'json_extract({v}, "{k}")'
            ref = "json_object(" + ", ".join(f'"{k}", {g("objectRef." + k)}'
                                             for k in _AKS_REF_KEYS) + ")"
            return (f'if(isnull({v}), null(), json_object("auditID", {g("auditID")}, '
                    f'"verb", {g("verb")}, "requestURI", '
                    f'mvindex(split({g("requestURI")}, "?"), 0), '
                    f'"stageTimestamp", {g("stageTimestamp")}, '
                    f'"requestReceivedTimestamp", {g("requestReceivedTimestamp")}, '
                    f'"objectRef", {ref}, "user", json_object("username", '
                    f'{g("user.username")}), "sourceIPs", json_array({g("sourceIPs{0}")}), '
                    f'"responseStatus", json_object("code", {g("responseStatus.code")})))')
        if slot.type in ("aksref", "aksuser", "aksstatus"):
            keys = {"aksref": _AKS_REF_KEYS, "aksuser": ("username",),
                    "aksstatus": ("code",)}[slot.type]
            return (f'if(isnull({v}), null(), json_object(' + ", ".join(
                f'"{k}", json_extract({v}, "{k}")' for k in keys) + "))")
        if slot.type == "first":
            return (f'if(isnull({v}), null(), json_array(coalesce(json_extract({v}, "{{0}}"), '
                    f'trim(mvindex(split({v}, ","), 0)))))')
        if slot.type == "path":
            return f'mvindex(split({v}, "?"), 0)'
        return v

    tslot = next(x for x in EXTRA_SLOTS["aad_audit"] if x.type == "targets")
    xtr = (f'eval wp_tr=if(cat=="aad_audit" AND isnull(wp_drop), '
           f'mvindex(json_array_to_mv({_spl_x_value(tslot)}, true()), 0, 3), null())')
    xslots = []
    for i in range(NSLOTS):
        if i == IOC_SLOT:
            xslots.append(f"{SLOT_NAMES[i]}=if(isnull(wp_drop), wp_ioc, null())")
            continue
        if i < N_TIME:
            br = [("true()", _spl_x_value(TIME_SLOTS[i]))]
        else:
            br = []
            if i == DROP_SOURCE_SLOT:
                br.append(("isnotnull(wp_drop)", "cat"))
            elif i == DROP_KEY_SLOT:
                br.append(("isnotnull(wp_drop)", "wp_drop"))
            else:
                br.append(("isnotnull(wp_drop)", "null()"))
            for s in EXTRA_SOURCES:
                sl = EXTRA_SLOTS[s]
                if i < len(sl):
                    br.append((f'cat=="{s}"', x_slot(sl[i])))
        xslots.append(f"{SLOT_NAMES[i]}={_spl_case(br)}")
    m["webprint_ir_extras_pre"] = ("`webprint_base` `webprint_extra_terms` | `webprint_records` "
                                   f"| {xpre}")
    m["webprint_cisa_extras"] = cisa_spl.extras_block(
        cm, lambda src, path: ([_cisa_x_value(src, path)], []), _cisa_x_value)
    m["webprint_ir_extras_project"] = (f"{mark} | {mfilter} | {drop} | {xtr} | eval "
                                       + ", ".join(xslots) +
                                       f' | eval cat=if(isnull(wp_drop), cat, "{DROP}")')
    m["webprint_ir_extras"] = ("`webprint_ir_extras_pre` | `webprint_cisa_extras` "
                               "| `webprint_ir_extras_project` `webprint_ir_tail`")
    m["webprint_ir_extras_nocisa"] = ("`webprint_ir_extras_pre` | `webprint_ir_extras_project` "
                                      "`webprint_ir_tail_nocisa`")
    # the same extras IR with the marks-only sources (AKS audit, DNS) read too: the app's
    # Settings switch (design 0.1.7 R41, off by default), as the _nocisa pair is for cisa
    m["webprint_ir_extras_pre_marks"] = ("`webprint_base` `webprint_extra_terms_marks` "
                                         f"| `webprint_records` | {xpre}")
    m["webprint_ir_extras_marks"] = ("`webprint_ir_extras_pre_marks` | `webprint_cisa_extras` "
                                     "| `webprint_ir_extras_project` `webprint_ir_tail`")
    m["webprint_ir_extras_marks_nocisa"] = ("`webprint_ir_extras_pre_marks` "
                                            "| `webprint_ir_extras_project` "
                                            "`webprint_ir_tail_nocisa`")
    m["webprint_census"] = "tstats count where `webprint_base` by _time span=1h"   # run as "| `webprint_census`"
    # the extra-source events per hour (run as "| `webprint_extras_census`"): a targeted plan
    # fetches them all (splunk/DESIGN.md 22.3 T4), so its estimate counts them. tstats takes
    # bare terms but not a quoted phrase, so a hyphenated category is a TERM().
    m["webprint_extras_census"] = (
        "tstats count where `webprint_base` (" + " OR ".join(
            f"TERM({n})" if "-" in n else n for n in sorted(
                k for k, v in EXTRA_CATEGORY_ALIASES.items() if v not in MARKS_ONLY_SOURCES))
        + ") by _time span=1h")
    m["webprint_extras_census_marks"] = (
        "tstats count where `webprint_base` (" + " OR ".join(
            f"TERM({n})" if "-" in n else n for n in sorted(EXTRA_CATEGORY_ALIASES))
        + ") by _time span=1h")
    m["webprint_skew"] = (
        "`webprint_base` `webprint_web_terms` | `webprint_records` | head 5000 "
        '| eval wp_t=coalesce(json_extract(wp_rec, "time"), json_extract(wp_rec, "TimeGenerated"), '
        'json_extract(wp_rec, "timeStamp"), '
        'json_extract(json_extract(wp_rec, "properties"), "time")) '
        '| eval lag=_time - strptime(substr(wp_t, 1, 19), "%Y-%m-%dT%H:%M:%S") '
        "| stats count p1(lag) as p01 p99(lag) as p99 max(lag) as max min(lag) as min")
    # the Splunk context pre-pass address lists (DESIGN.md 28; webprint's own data only)
    m.update(_ctx_macros())
    return m


def _ctx_macros() -> dict[str, str]:
    from . import context_spl
    return context_spl.macros()


# ===================================================================== targeted runs

# The candidate client addresses of a projected web row (splunk/DESIGN.md 22.3): SPL keeps a
# web row when any of them is in a target CIDR (a superset; the engine then decides exactly).
TARGET_IP_FIELDS = {"afd": ("clientip", "socketip"), "waf": ("clientip", "socketip"),
                    "apim": ("calleripaddress",), "app": ("cip",), "agw": ("clientip",),
                    "agwf": ("clientip",)}
TARGET_XFF = ("apim", "requestheaders")
TARGET_CIDR_RE = re.compile(r"(?:[0-9.]+/\d{1,2}|[0-9a-f:]+/\d{1,3})", re.ASCII)
_XFF_RE = re.compile(r'\[[ \t\n\v\f\r]*"x-forwarded-for"[ \t\n\v\f\r]*,[ \t\n\v\f\r]*"([^"]*)"',
                     re.ASCII | re.IGNORECASE)
_BRACKET_RE = re.compile(r"\[([^\]]*)\].*", re.DOTALL)


def _slot_of(cat: str, f: str) -> str:
    return SLOT_NAMES[WEB_FIELDS[cat].index(f)]


def _spl_target_ips() -> str:
    xcat, xf = TARGET_XFF
    branches = []
    for c in WEB_CATS:
        vals = [_slot_of(c, f) for f in TARGET_IP_FIELDS[c]]
        if c == xcat:
            vals.append("wp_xff")
        branches.append((f'cat=="{c}"', vals[0] if len(vals) == 1
                         else "mvappend(" + ", ".join(vals) + ")"))
    return (f'rex field={_slot_of(xcat, xf)} max_match=0 '
            r'"(?i)\[\s*\"x-forwarded-for\"\s*,\s*\"(?<wp_xff>[^\"]*)\"" '
            '| eval wp_xff=if(isnull(wp_xff), null(), split(mvjoin(wp_xff, ","), ",")) '
            f"| eval wp_ips={_spl_case(branches)} "
            "| eval wp_ips=mvmap(wp_ips, trim(wp_ips)) "
            r'| eval wp_ips=mvmap(wp_ips, case(match(wp_ips, "^\["), '
            r'replace(wp_ips, "^\[([^\]]*)\].*$", "\1"), '
            'mvcount(split(wp_ips, ":"))==2, mvindex(split(wp_ips, ":"), 0), true(), wp_ips))')


def _check_cidrs(cidrs: Sequence[str]) -> list[str]:
    cidrs = list(cidrs)
    if not cidrs:
        raise ValueError("no target CIDRs")
    for c in cidrs:
        if not isinstance(c, str) or not TARGET_CIDR_RE.fullmatch(c):
            raise ValueError(f"not a normalised CIDR: {c!r}")
    return cidrs


def _target_term(cidr: str) -> str | None:
    import ipaddress
    net = ipaddress.ip_network(cidr)
    if net.version == 6:       # no term: logs may spell one address many ways (expanded, 0db8)
        return None
    a = str(net.network_address).split(".")
    if net.prefixlen == 32:
        return ".".join(a) + "*"
    if net.prefixlen >= 24:
        return ".".join(a[:3]) + ".*"
    if net.prefixlen >= 16:
        return ".".join(a[:2]) + ".*"
    return None


def target_terms(cidrs: Sequence[str]) -> str:
    """The raw-term prefilter of normalised CIDRs: "(TERM(t1) OR ...)", or "" when any CIDR
    has no term (any IPv6 target, or an IPv4 range broader than /16)."""
    terms: list[str] = []
    for c in _check_cidrs(cidrs):
        t = _target_term(c)
        if t is None:
            return ""
        if t not in terms:
            terms.append(t)
    return "(" + " OR ".join(f"TERM({t})" for t in terms) + ")"


def target_where(cidrs: Sequence[str]) -> str:
    """The exact SPL filter on wp_ips (webprint_target_ips)."""
    return ("where isnotnull(mvfilter(" + " OR ".join(
        f'cidrmatch("{c}", wp_ips)' for c in _check_cidrs(cidrs)) + "))")


def target_web_search(cidrs: Sequence[str], window: tuple[int, int] | None = None) -> str:
    """The targeted web IR search (macros not expanded); with `window` the record-time clause
    (window_where) before the tail."""
    parts = ["`webprint_base` `webprint_web_terms`", target_terms(cidrs),
             "| `webprint_ir_web_body` | `webprint_target_ips` |", target_where(cidrs),
             ("| " + window_where(*window)) if window is not None else "",
             "`webprint_ir_tail`"]
    return " ".join(p for p in parts if p)


# ------------------------------------------------------------------ the SPL window clause
# (0.1.8 design 4.5, D3; splunk/ui/src/ingest/spl.js windowWhere, byte-equal: vectors.json
# "window_spl"). A web row is kept unless its f00 is an exact UTC ISO time (Z or naive, the forms
# the readers parse exactly) whose whole second lies outside [a, b): a superset of what the
# readers keep (their time is in [S, S + 1) for whole second S, and for whole a, b: a <= t < b
# iff a <= S < b). Rows of other categories and rows without such a time are kept; the readers'
# window still decides. Built from two integers only, inline (no macro with arguments, so
# macros.conf is unchanged).
WINDOW_CATS = WEB_CATS
_WINDOW_TIME_RE = ("^[0-9]{4}-[0-9]{2}-[0-9]{2}[T ]([01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9]"
                   "([.][0-9]+)?Z?$")


def window_args(a, b) -> tuple[int, int] | None:
    """[floor(a), ceil(b)] as whole epoch seconds, or None (no clause). Numbers only (as
    spl.js windowArgs): a string or a bool is never a window."""
    if not all(isinstance(x, (int, float)) and not isinstance(x, bool) for x in (a, b)):
        return None
    try:
        lo, hi = math.floor(float(a)), math.ceil(float(b))
    except (TypeError, ValueError, OverflowError):
        return None
    if not (abs(lo) < 2 ** 53 and abs(hi) < 2 ** 53 and hi > lo):
        return None
    return lo, hi


def window_where(a, b) -> str:
    w = window_args(a, b)
    if w is None:
        raise ValueError("window_where: the window must be two numbers a < b")
    cats = ", ".join(f'"{c}"' for c in WINDOW_CATS)
    return (f'eval wp_w=if(match(f00, "{_WINDOW_TIME_RE}"), strptime(substr(f00, 1, 10) . " " . '
            'substr(f00, 12, 8) . " +0000", "%Y-%m-%d %H:%M:%S %z"), null()) '
            f"| where isnull(wp_w) OR (wp_w>={w[0]} AND wp_w<{w[1]}) OR NOT in(cat, {cats})")


def window_web_search(a, b, *, cisa: bool = True) -> str:
    """The web IR search with the record-time clause between the projection and the tail."""
    sfx = "" if cisa else "_nocisa"
    return (f"`webprint_base` `webprint_web_terms` | `webprint_ir_web_body{sfx}` | "
            f"{window_where(a, b)} `webprint_ir_tail{sfx}`")


def target_census_search(cidrs: Sequence[str]) -> str:
    """The targeted census (events per hour); today's census when there is no prefilter."""
    terms = target_terms(cidrs)
    if not terms:
        return "| `webprint_census` | eval t=_time | fields t count"
    return ("| tstats count where `webprint_base` " + terms +
            " by _time span=1h | eval t=_time | fields t count")


_ROW_NC: dict = {}


def _row_ips(row: Sequence[str]) -> list[str]:
    cat = row[0]
    vals = []
    for f in TARGET_IP_FIELDS[cat]:
        i = 1 + WEB_FIELDS[cat].index(f)
        if i < len(row) and row[i]:
            vals.append(row[i])
    xcat, xf = TARGET_XFF
    if cat == xcat:
        i = 1 + WEB_FIELDS[cat].index(xf)
        hops = _XFF_RE.findall(row[i]) if i < len(row) and row[i] else []
        if hops:
            vals.extend(",".join(hops).split(","))
    out = []
    for v in vals:
        v = v.strip(" \t")
        if v.startswith("["):
            m = _BRACKET_RE.fullmatch(v)
            v = m.group(1) if m else v
        elif v.count(":") == 1:
            v = v.split(":", 1)[0]
        out.append(v)
    return out


def target_row_keep(row: Sequence[str], cidrs: Sequence[str]) -> bool:
    """The Python reference of the targeted web search's filter on one IR row: a web row is
    kept when a candidate client address (webprint_target_ips) is in a CIDR; extra-source,
    ~drop and ~end rows are always kept."""
    if not row or row[0] not in WEB_CATS:
        return True
    from .config import NetClassifier
    key = tuple(_check_cidrs(cidrs))
    nc = _ROW_NC.get(key)
    if nc is None:
        if len(_ROW_NC) > 16:
            _ROW_NC.clear()
        nc = _ROW_NC[key] = NetClassifier(key)
    return any(v and nc.contains(v) for v in _row_ips(row))


def macros_conf(table: dict | None = None) -> str:
    """The text of splunk/app/webprint/default/macros.conf (generated; do not edit)."""
    lines = ["# Generated by `python -m webprint.ir macros` from webprint/ir.py; do not edit.",
             "# Repoint the app by editing webprint_index and webprint_sourcetype",
             "# (Settings > Advanced search > Search macros).", ""]
    for name, d in spl(table).items():
        lines.append(f"[{name}]")
        lines.append(f"definition = {d}")
        lines.append("iseval = 0")
        lines.append("")
    return "\n".join(lines)


def schema() -> dict:
    """The IR tables as JSON for the browser (splunk/ui/src/engine/ir_schema.json)."""
    return {
        "ir": IR_VERSION, "slots": NSLOTS, "header": list(HEADER), "sentinel": SENTINEL,
        "ioc_slot": IOC_SLOT, "ioc_key": cisa.KEY, "slice_category": SLICE_CATEGORY,
        "web_cats": list(WEB_CATS), "extra_sources": list(EXTRA_SOURCES),
        "drop": {"code": DROP, "source_slot": DROP_SOURCE_SLOT, "key_slot": DROP_KEY_SLOT,
                 "stubs": DROP_STUBS},
        "web": {c: {"category": CATEGORY_NAME[c], "fields": list(WEB_FIELDS[c]),
                    "types": WEB_TYPES[c]} for c in WEB_CATS},
        "extras": {s: {"category": CATEGORY_NAME[s],
                       "slots": [x.to_json() for x in EXTRA_SLOTS[s]]} for s in EXTRA_SOURCES},
        "time_slots": N_TIME,
        "keep_headers": list(KEEP_HEADERS),
        "bools": {"true": True, "false": False},
        "types": {
            "rid": "the resourceId, lower-cased (IR 2; IR 1 carried its last segment only, "
                   "read the same way); text",
            "bool": "'true'/'false' in any case become booleans; other text stays text",
            "json": "JSON text, parsed",
            "matches": "the WAF details.matches array; decoded as {\"matches\": value}",
            "headers": "[[name, value], ...] of the kept headers; decoded as an object, "
                       "first spelling of a name wins",
            "lasterror": "{\"reason\", \"source\"} of APIM lastError",
            "targets": "the first four Entra audit targets (JSON array), as they are",
            "akslog": "an AKS audit event reduced to auditID, verb, requestURI (no query), "
                      "stageTimestamp, requestReceivedTimestamp, objectRef {name, namespace, "
                      "resource}, user {username}, sourceIPs [first], responseStatus {code}; "
                      "every key present (null when absent); JSON, parsed",
            "aksref": "{name, namespace, resource} of an AKS ObjectRef column; JSON, parsed",
            "aksuser": "{username} of an AKS User column; JSON, parsed",
            "aksstatus": "{code} of an AKS ResponseStatus column; JSON, parsed",
            "first": "[the first address] of an AKS SourceIps column; JSON, parsed",
            "path": "a request URI without its query; text",
            "ioc": "slot f29 (IR 3) of every row: '' or '<table tag>|<id>[@a](;<id>[@a])*' "
                   "(CISA indicators, <= 64, sorted by id number); written back as the "
                   "record key webprintCisa ('' when empty or absent, so an IR record is "
                   "never matched again). The ~end row's f29 is the table tag, or 'off'"},
        "known_differences": KNOWN_DIFFERENCES,
    }


TIME_VECTORS = (
    "2026-12-14T00:00:07.0000000Z", "2026-12-14T00:00:07Z", "2026-12-14T00:00:07",
    "2026-12-14 00:00:07.5", "2026-12-14T00:00:07.123456789+05:30", "2026-12-14T00:00:07-08:00",
    "2026-02-29T00:00:00Z", "2024-02-29T23:59:59.9999999Z", "2026-12-14T24:00:00Z",
    "2026-12-14", "2026-12-14T10:20", "2026-12-14T10:20:30+0530", "  2026-12-14T10:20:30Z ",
    "1970-01-01T00:00:00Z", "0001-01-01T00:00:00Z", "not a time", "", "2026-12-14T00:00:07.Z",
    "2026-12-14T00:00:07+24:00", "2026-12-14T00:00:07.25+01:00")


def vectors() -> dict:
    """Test vectors for ir.js (tests/fixtures/ir/vectors.json): parse_time on edge strings,
    cells, and which rows of the odd fixture a window keeps."""
    rows = [r for r in (project_record(x) for x in json.loads(
        (Path(__file__).resolve().parent.parent / "tests" / "fixtures" / "ir" /
         "odd_records.json").read_text(encoding="utf-8"))) if r]
    win = (parser.parse_time("2026-12-15T10:00:05Z"), parser.parse_time("2026-12-15T10:00:13Z"))
    return {"times": [[x, parser.parse_time(x)] for x in TIME_VECTORS],
            "row_times": [row_time(r) for r in rows],
            "window": {"window": list(win),
                       "kept": [i for i, r in enumerate(rows) if in_windows(row_time(r), [win])]},
            "target": target_vectors(),
            "ipstats": ipstats_vectors(),
            "ipstats_timeline": ipstats_timeline_vectors(),
            "resource_ids": resource_id_vectors(),
            "cisa": cisa_vectors(),
            "assets": assets_vectors(),
            "context": context_vectors(),
            "allowlist": allowlist_vectors()}


def allowlist_vectors() -> dict:
    """IP allow-list vectors (DESIGN.md 29): engine/allowlist.js must equal webprint/allowlist.py
    on parsing, export bytes, merge diffs and apply/finalize of hand-built reports."""
    from . import allowlist
    return allowlist.vectors()


def context_vectors() -> dict:
    """Splunk context vectors (DESIGN.md 28): the SPL builders (byte-equal in
    ingest/context_spl.js), the notable macro plans, job message classes and result rows."""
    from . import context_spl
    return context_spl.spl_vectors()


def cisa_vectors() -> dict:
    """CISA indicator vectors (DESIGN.md 26.9): the frozen matcher cases
    (tests/fixtures/cisa/vectors.json) with the IR cell each raw record projects to, the
    stored-key validations, and the slice-end status counters."""
    m = cisa.default()
    doc = json.loads((Path(__file__).resolve().parent.parent / "tests" / "fixtures" / "cisa" /
                      "vectors.json").read_text(encoding="utf-8"))
    cases = []
    for c in doc["cases"]:
        row = project_record(c["record"])
        cases.append({"name": c["name"], "source": c["source"],
                      "cell": row[IOC_SLOT + 1] if row else None,
                      "drop": bool(row and row[0] == DROP), "expect": c["expect"]})
    t = m.tag
    stored = [t + "|c261455:315;c261455:320", "", t + "|c261455:320;c261455:99999",
              "c261455@000000000000|c261455:320", "garbage", t + "|c261455:87@a;c261455:2",
              t + "|c261455:87@c"]
    return {"table": t, "cases": cases,
            "validate": [[x, *m.validate(x)] for x in stored],
            "slices": [[x, k] for x, k in ((t, "on"), ("off", "off"), ("", "untagged"),
                                           ("c261455@000000000000", "stale"),
                                           ("junk", "untagged"))]}


# ======================================================================= asset engagement

def assets_join_records() -> tuple[list[dict], dict]:
    """Raw records of the synthetic estate (synth.Estate) and the Config overlay for the
    origin_rid2 JOIN vector (DESIGN.md 27.3): API calls through Front Door with an exact APIM
    join and a join-5 App Service backend (an ip: APIM row, a key: APIM row), one without a
    backend row, and a Front Door page with a join-3 App Service row."""
    import random

    from . import synth
    w = synth.Writer(random.Random(5))
    es = synth.Estate(w)
    es.api(_T0 + 100, "198.51.100.21", "orders", "list-orders", ua="curl/8.4.0")
    es.api(_T0 + 200, "198.51.100.22", "orders", "get-order", item=7, sub="partner-key",
           ua="curl/8.4.0")
    es.api(_T0 + 300, "198.51.100.23", "orders", "list-orders", backend_status=None,
           ua="curl/8.4.0")
    es.web(_T0 + 400, "198.51.100.24", synth.WWW, "/basket", ua="Mozilla/5.0")
    # an API call whose Front Door row ALSO takes a join-3 App Service row (one on the APIM
    # gateway host and path): that patch replaces its origin_rid, so it carries no
    # origin_rid2 in any plan (the streaming Correlator once kept a stale one)
    es.api(_T0 + 500, "198.51.100.25", "orders", "list-orders", ua="curl/8.4.0")
    import copy
    from collections import Counter

    from .config import Config
    from .parser import WebRequest, parse_record
    cfg = Config.from_dict(synth.config_overlay())
    st: Counter = Counter()
    fd = next(x for x in (parse_record(r, cfg, st) for r in w.records)
              if type(x) is WebRequest and x.category == "afd" and x.client_ip == "198.51.100.25")
    app = next(r for r in w.records if r["category"] == "AppServiceHTTPLogs")
    extra = copy.deepcopy(app)
    extra["properties"]["CsHost"] = fd.backend_host
    extra["properties"]["CsUriStem"] = fd.backend_path or fd.path
    extra["resourceId"] = extra["resourceId"].rsplit("/", 1)[0] + "/other-site"
    extra["time"] = synth._iso(fd.ts - 0.01)
    extra["properties"]["CIp"] = synth._afd_ip(random.Random(1))
    w.records.append(extra)
    return sorted(w.records, key=lambda r: r["time"]), synth.config_overlay()


def _assets_join_vector() -> dict:
    from .config import Config
    from .engine import requests_from_records
    recs, overlay = assets_join_records()
    cfg = Config.from_dict(overlay)
    rows = [project_record(r) for r in recs]
    out = [[r.id, r.category, r.corr, r.origin_rid, r.origin_rid2]
           for r in requests_from_records(recs, cfg)]
    return {"cfg": overlay, "records": recs, "rows": rows, "expected": out}


def _wr(i: int, cat: str, ts: float, ip: str, **kw):
    """A correlated WebRequest of the REDUCE vectors (the fields aggregate reads)."""
    from .parser import WebRequest
    d = {"host": "portal.contoso-shop.test", "method": "GET", "path": "/", "route": "/",
         "status": 200, "resource": "contoso-fd"}
    d.update(kw)
    if cat in AFD_ONLY_CATS:
        d.setdefault("socket_ip", ip)
        d.setdefault("client_ip", ip)
    else:
        d.setdefault("client_ip", ip)
    return WebRequest(f"{cat}|r{i:04d}", cat, ts, **d)


def _waf_v(rules, groups, blocked: bool):
    from .waf import WafVerdict
    return WafVerdict(tuple(sorted(rules)), tuple(sorted(groups)),
                      ("block",) if blocked else ("log",), "block" if blocked else "log",
                      "prevention" if blocked else "detection", blocked, True, "", "", (), ())


def _assets_reduce_cases() -> list[dict]:
    S1 = "11111111-2222-3333-4444-555555555555"
    FD = f"/subscriptions/{S1}/resourcegroups/rg-edge/providers/microsoft.cdn/profiles/contoso-fd"
    AM = f"/subscriptions/{S1}/resourcegroups/rg-api/providers/microsoft.apimanagement/service/contoso-apim"
    WEB = f"/subscriptions/{S1}/resourcegroups/rg-web/providers/microsoft.web/sites/orders-api"
    A, B, C = "198.51.100.10", "203.0.113.9", "192.0.2.77"
    t = _T0 + 3600
    sqli = _waf_v(["942100"], ["SQLI"], True)
    xss = _waf_v(["941100"], ["XSS"], False)
    cases = []
    # origin_status as the backend's status, ok after block, WAF detect, rules per rid, the
    # exact APIM row skipped (its backend arrives as origin_rid2), CISA ranks per record:
    # strong unblocked (R_IOCQ), strong but WAF-blocked (R_IOC only), weak, a listed address
    # (category "ip": no credit), the aio ids merged onto the Front Door row (credited to the
    # front, origin_rid and origin_rid2 keys)
    reqs = [
        _wr(1, "afd", t, A, route="/login", path="/login", status=403, waf=sqli,
            resource_id=FD, ioc="c261455:320"),
        _wr(2, "afd", t + 10, A, route="/api/orders", path="/api/orders", host="api.contoso-shop.test",
            resource_id=FD, origin_rid="apim|" + AM, origin_status=404, origin_rid2="app|" + WEB,
            tracking_ref="ref-2", ioc="c261455:87@a;c261455:320"),
        _wr(3, "apim", t + 10, A, host="contoso-apim.azure-api.net", route="/orders",
            path="/orders", resource="contoso-apim", resource_id=AM, corr="exact", ref="ref-2",
            origin_rid="app|" + WEB, origin_status=404, ioc="c261455:87@a;c261455:320"),
        _wr(4, "afd", t + 20, A, route="/search", path="/search", waf=xss, resource_id=FD,
            ioc="c261455:315"),
        _wr(5, "afd", t + 30, A, route="/search", path="/search", status=502, resource_id=FD,
            ioc="c261455:87"),
        _wr(6, "afd", t + 40, A, route="/basket", path="/basket", status=0, resource_id=FD,
            origin_rid="app|" + WEB, origin_status=302),
        _wr(7, "afd", t + 50, A, route="/login", path="/login", status=401, resource_id=FD),
        _wr(8, "afd", t + 60, A, route="/x", path="/x", status=418, resource_id=FD),
        _wr(9, "afd", t + 70, A, route="/missing", path="/missing", status=404, resource_id=FD),
    ]
    cases.append({"name": "rid_vector", "cfg": {"min_events_ip": 1}, "requests": reqs})
    # cisa_authorized: a strong hit of an authorized address counts in R_IOC only
    cases.append({"name": "cisa_authorized",
                  "cfg": {"min_events_ip": 1, "cisa_authorized": [{"cidr": "203.0.113.0/24"}]},
                  "requests": [_wr(20, "afd", t, B, resource_id=FD, ioc="c261455:320"),
                               _wr(21, "afd", t + 5, B, resource_id=FD, ioc="c261455:2",
                                   waf=sqli, status=403)]})
    # RID_SESSION_CAP keys (bit 31 of edge_rm, the rest under "(other)"), code point order
    # of astral against BMP characters, RID_RULES_CAP rule labels on one key
    reqs = []
    for i in range(RULES_VECTOR_N):
        reqs.append(_wr(200 + i, "afd", t - 600 + i, C, resource_id=FD,
                        waf=_waf_v([f"9{i:05d}"], ["SQLI"], i % 2 == 0),
                        status=403 if i % 2 == 0 else 200))
    for i in range(34):
        name = ("site-\U0001F600" if i == 0 else "site-\uFF21" if i == 1 else f"site-{i:02d}")
        reqs.append(_wr(100 + i, "app", t + i, C, host=f"h{i % 5}.azurewebsites.net",
                        route=f"/p{i % 7}", path=f"/p{i % 7}", resource=name,
                        resource_id=f"/subscriptions/{S1}/resourcegroups/rg/providers/"
                                    f"microsoft.web/sites/{name}"))
    cases.append({"name": "caps_and_order", "cfg": {"min_events_ip": 1}, "requests": reqs})
    return cases


RULES_VECTOR_N = 260


def _assets_reduce_vector(case: dict) -> dict:
    """REDUCE vector: correlated requests (parser.wire tuples) through views and SessionAcc;
    the ip: aggregates' asset fields."""
    from .aggregate import acc_factory
    from .config import Config
    from .parser import wire
    from .sessionize import sessionize
    cfg = Config.from_dict(case["cfg"])
    reqs = case["requests"]
    aggs = [s.finish(cfg) for s in sessionize(reqs, cfg, acc_factory(cfg))]
    exp = [{"entity": a.entity, "start": a.start, "resource_ids": a.resource_ids,
            "edge_rm": a.edge_rm, "rid_rules": a.rid_rules,
            "edges": [[e.host, e.method, e.route] for e in a.edges]}
           for a in aggs if a.kind == "ip"]
    return {"name": case["name"], "cfg": case["cfg"],
            "requests": [json.loads(json.dumps(wire(r))) for r in reqs], "expected": exp}


def assets_vectors() -> dict:
    """Asset engagement vectors (DESIGN.md 27.11) beyond the frozen build vectors
    (tests/fixtures/assets_vectors.json): "join", records whose correlated rows must carry the
    same [id, category, corr, origin_rid, origin_rid2] in every plan; "aggregate", correlated
    requests (wire tuples) whose ip: aggregates must carry the same 17-slot rid vectors,
    edge_rm and rid_rules."""
    return {"join": _assets_join_vector(),
            "aggregate": [_assets_reduce_vector(c) for c in _assets_reduce_cases()]}


# Azure resource ids (DESIGN.md 25.5): [raw resourceId, parser._resource_id (what the parser
# keeps, and what the IR slot carries for ids up to RID_MAX), parser._resource (the last
# segment, as before), parse_resource_id of the kept id].
RID_CASES = (
    "/SUBSCRIPTIONS/11111111-2222-3333-4444-555555555555/RESOURCEGROUPS/RG-SHOP-EDGE/PROVIDERS/"
    "MICROSOFT.CDN/PROFILES/contoso-fd",
    "/subscriptions/11111111-2222-3333-4444-555555555555/resourceGroups/rg-api/providers/"
    "Microsoft.ApiManagement/service/contoso-apim",
    "/subscriptions/aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee/resourceGroups/rg-web/providers/"
    "Microsoft.Web/sites/legacy-reports/slots/staging",
    "/subscriptions/s/resourceGroups/rg/providers/Microsoft.Web/sites/x/",
    "/subscriptions/s/resourceGroups/rg/providers/Microsoft.Web/sites",
    "/subscriptions/s/resourceGroups/rg",
    "/subscriptions/s/resourceGroups//providers/a/b/c",
    "/subscriptions//resourceGroups/rg/providers/a/b/c",
    "subscriptions/s/resourceGroups/rg/providers/a/b/c",
    "/tenants/t/providers/Microsoft.aadiam",
    "contoso-fd",
    "CONTOSO-FD",
    " /subscriptions/S/resourceGroups/RG/providers/A/B/C ",
    "",
    "/",
    "/subscriptions/s/resourceGroups/rg/providers/a/b/" + "n" * 600,
    "/subscriptions/s/resourceGroups/rg/providers/a/b/\u00e9t\u00c9<script>",
)


def resource_id_vectors() -> list:
    from .parser import _resource, _resource_id, parse_resource_id
    out = []
    for raw in RID_CASES:
        kept = _resource_id(raw)
        out.append([raw, kept, _resource(raw), _resource(kept), parse_resource_id(kept),
                    _reduce_rid(raw)])
    return out


# The target grammar, the targeted SPL and target_row_keep on edge cases (splunk/DESIGN.md
# 22.9): target.js and ingest/spl.js must give the same results.
TARGET_SPLIT_VECTORS = (
    "203.0.113.150", " 203.0.113.150 , 198.51.100.0/24\n2001:db8::1\t", ",,", "", "a,,b  c",
    "1.2.3.4;5.6.7.8", "1.2.3.4\u00a05.6.7.8")
TARGET_PARSE_VECTORS = (
    ["203.0.113.150"], ["203.0.113.150/32"], ["203.0.113.7/24"], ["203.0.113.150/20"],
    ["203.0.0.0/16"], ["203.0.0.0/15"], ["10.0.0.0/8"], ["0.0.0.0/0"], ["255.255.255.255"],
    ["2001:db8:5::96"], ["2001:DB8:0005:0000:0000:0000:0000:0096"], ["2001:db8:5::96/64"],
    ["2001:db8:5::/48"], ["2001:db8::/47"], ["::"], ["::1"], ["1::"], ["1:2:3:4:5:6:7:8"],
    ["1:2:3:4:5:6:7::"], ["::2:3:4:5:6:7:8"], ["1:2:3:4:5:6:7:8:9"], ["1::2::3"], [":::"],
    [":1:2:3:4:5:6:7"], ["1:2:3:4:5:6:7:"], ["12345::"], ["::ffff:1.2.3.4"], ["::ffff:0102:0304"],
    ["fe80::1%eth0"], ["[2001:db8::1]"], ["[2001:db8::1]:443"], ["203.0.113.150:443"],
    ["01.2.3.4"], ["1.2.3.04"], ["1.2.3.256"], ["1.2.3"], ["1.2.3.4.5"], ["1.2.3.4/"],
    ["1.2.3.4/33"], ["1.2.3.4/032"], ["1.2.3.4/0024"], ["1.2.3.4/2a"], ["1.2.3.4/24/24"],
    ["2001:db8::/129"], ["2001:db8::/128"], ["/24"], ["1.2.3.4 "], ["  "], [], ["", " "],
    ["x"], ["g::1"], ["1.2.3.4\u00e9"], ["1" * 50], ["1" * 49], ["1.2.3.4", "1.2.3.4"],
    ["1.2.3.4", "1.2.3.4/32", "1.2.3.0/24"], ["2001:db8::1", "1.2.3.4", "1.2.3.0/24", "9.9.9.9"],
    ["bad", "1.2.3.4", "1.2.3.4/8"], [f"10.{i}.0.0/16" for i in range(17)],
    [f"10.{i}.0.0/16" for i in range(16)] + ["10.0.0.0/16", "10.99.0.0/16", "10.98.0.0/16"],
    ["::ffff:102:304"], ["0:0:0:0:0:ffff:cb00:7196"], ["::FFFF:CB00:7196/120"], ["::ffff:0:0/96"],
    ["::ffff:0:0/95"], ["::ffff:203.0.113.150"], ["0:0:0:0:0:ffff:1.2.3.4"], ["::1.2.3.4"],
    ["::fffe:1.2.3.4"], ["::fffe:102:304"], ["1::ffff:102:304"])
TARGET_SPL_VECTORS = (
    ["203.0.113.150/32"], ["203.0.113.0/24"], ["203.0.113.128/25"], ["203.0.112.0/20"],
    ["203.0.0.0/16"], ["2001:db8:5::96/128"], ["2001:db8:5::/64"],
    ["198.51.100.23/32", "192.0.2.150/32"], ["203.0.113.0/24", "203.0.113.150/32"],
    ["203.0.113.150/32", "2001:db8:5::/64"], ["203.0.113.150/32", "2001:db8:5::96/128"])


def _row(cat: str, **slots: str) -> list[str]:
    r = [cat] + [""] * NSLOTS
    for f, v in slots.items():
        r[1 + WEB_FIELDS[cat].index(f)] = v
    return r


def _keep_row_vectors() -> list:
    tg = ["203.0.113.150/32"]
    tn = ["203.0.113.0/24", "2001:db8:5::/64"]
    xff = lambda v: _compact([["User-Agent", "x"], ["X-Forwarded-For", v]])
    rows = [
        (_row("afd", clientip="203.0.113.150", socketip="203.0.113.150"), tg),
        (_row("afd", clientip="203.0.113.150", socketip="198.51.100.7"), tg),
        (_row("afd", clientip="198.51.100.7", socketip="203.0.113.150"), tg),
        (_row("afd", clientip="198.51.100.7", socketip="198.51.100.8"), tg),
        (_row("afd", clientip="203.0.113.1500", socketip=""), tg),
        (_row("afd", clientip="203.0.113.150:51234"), tg),
        (_row("afd", clientip=" 203.0.113.150 "), tg),
        (_row("afd", socketip="[2001:db8:5::96]:443"), tn),
        (_row("afd", socketip="2001:db8:5:0:1::7"), tn),
        (_row("afd", socketip="2001:db8:6::7"), tn),
        (_row("afd", clientip="2001:db8:5:0:0:0:0:96"), ["2001:db8:5::96/128"]),
        (_row("afd", clientip="2001:0DB8:0005::0096"), ["2001:db8:5::96/128"]),
        (_row("waf", clientip="203.0.113.9", socketip="10.0.0.1"), tn),
        (_row("waf", clientip="10.0.0.1", socketip="10.0.0.2"), tn),
        (_row("apim", calleripaddress="203.0.113.150"), tg),
        (_row("apim", calleripaddress="147.243.10.20",
              requestheaders=xff("203.0.113.150, 147.243.10.21")), tg),
        (_row("apim", calleripaddress="198.51.100.7", requestheaders=xff("203.0.113.150")), tg),
        (_row("apim", calleripaddress="198.51.100.7",
              requestheaders=xff("198.51.100.9 ,203.0.113.150:80")), tg),
        (_row("apim", calleripaddress="198.51.100.7",
              requestheaders=_compact([["x-forwarded-for", "198.51.100.9"],
                                       ["X-FORWARDED-FOR", "203.0.113.150"]])), tg),
        (_row("apim", calleripaddress="198.51.100.7",
              requestheaders=_compact([["x-forwarded-host", "203.0.113.150"]])), tg),
        (_row("apim", calleripaddress="198.51.100.7", requestheaders=xff("198.51.100.9")), tg),
        (_row("apim", calleripaddress="198.51.100.7", requestheaders="not json"), tg),
        (_row("app", cip="203.0.113.150"), tg),
        (_row("app", cip="147.243.10.20"), tg),
        (_row("app", cip="203.0.113.77"), tn),
        (_row("app"), tg),
        (["kv"] + ["x"] * NSLOTS, tg),
        ([DROP] + [""] * NSLOTS, tg),
        (["mde_proc"] + [""] * NSLOTS, tg),
    ]
    return [[r, c, target_row_keep(r, c)] for r, c in rows]


def target_vectors() -> dict:
    from .target import SEARCH_MIN_PREFIX, parse_targets, split_items

    def res(items, mp=None):
        c, q, e = parse_targets(items) if mp is None else parse_targets(items, mp)
        return {"cidrs": c, "query": q, "errors": e}

    return {
        "split": [[t, split_items(t)] for t in TARGET_SPLIT_VECTORS],
        "parse": [[list(x), res(x)] for x in TARGET_PARSE_VECTORS],
        "parse_search": [[list(x), res(x, SEARCH_MIN_PREFIX)] for x in TARGET_PARSE_VECTORS],
        "spl": [[list(c), {"terms": target_terms(c), "where": target_where(c),
                           "web": target_web_search(c), "census": target_census_search(c)}]
                for c in TARGET_SPL_VECTORS],
        "keep_row": _keep_row_vectors(),
    }


# Threat IPs (splunk/DESIGN.md 23.12): hand-built aggregates through IpPart, build and finish;
# engine/ipstats.js must give the same partials and blocks.
_T0 = 1_797_206_400.0          # 2026-12-14T00:00:00Z


def _ipagg(entity: str, start: float, end: float, requests: int, edges=(), **kw) -> dict:
    from .aggregate import Edge, SessionAgg
    from .sessionize import session_id
    es = []
    for e in edges:
        e = dict(e)
        e.setdefault("method", "GET")
        e.setdefault("route", "/")
        e.setdefault("first", start)
        e.setdefault("last", end)
        es.append(Edge(**e))
    kind = entity.split(":", 1)[0]
    a = SessionAgg(session_id=session_id(entity, start), entity=entity, display=entity[3:],
                   kind=kind, start=start, end=end, requests=requests, truncated=0, edges=es,
                   **kw)
    return a.to_dict()


def _hour(t: float) -> int:
    return math.floor(t / 3600)


def _thin(ses, req, first, last, b_in, b_out, blk, fwd, act) -> list:
    """A thin tally of `ses` sessions that all lie in [first, last] (ipstats.thin_add): the
    requests on the start hour and day."""
    hs = [[h, req if h == _hour(first) else 0] for h in range(_hour(first), _hour(last) + 1)]
    d0, d1 = math.floor(first / 86400), math.floor(last / 86400)
    ds = [[d, req if d == d0 else 0] for d in range(d0, d1 + 1)]
    return [ses, req, first, last, b_in, b_out, blk, fwd, act, hs, ds]


def _thin_week(addr: str, t0: float) -> list:
    """One 2-request thin session an hour for 7 days through ipstats.thin_add: more hours than
    THIN_HOURS_CAP, so days and the per-day requests come from the day tally."""
    from types import SimpleNamespace as NS

    from .ipstats import thin_add, thin_records
    tally: dict = {}
    for h in range(7 * 24):
        s = t0 + h * 3600 + 60
        thin_add(tally, NS(addr=addr, entity="ip:" + addr, start=s, last=s + 5, n=2,
                           bytes_in=1, bytes_out=2, nblk=0, fwd=0))
    return thin_records(tally)[0][1]


def _ok_edge(host: str, n: int, cat: str = "afd", **kw) -> dict:
    d = {"host": host, "category": cat, "requests": n, "ok": n, "s2xx": n}
    d.update(kw)
    return d


def ipstats_cases() -> list[dict]:
    T0 = _T0
    A, B, C, D = "203.0.113.150", "198.51.100.7", "198.51.100.9", "2001:db8:5::96"
    portal, apim = "portal.contoso-shop.test", "contoso-apim.azure-api.net"
    s1, s2 = "11111111-2222-3333-4444-555555555555", "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
    fd = f"/subscriptions/{s1}/resourcegroups/rg-edge/providers/microsoft.cdn/profiles/contoso-fd"
    am = (f"/subscriptions/{s1}/resourcegroups/rg-api/providers/microsoft.apimanagement/service/"
          "contoso-apim")
    site = (f"/subscriptions/{s2}/resourcegroups/rg-legacy/providers/microsoft.web/sites/"
            "legacy-reports/slots/staging")
    pol = (f"/subscriptions/{s1}/resourcegroups/rg-edge/providers/"
           "microsoft.network/frontdoorwebapplicationfirewallpolicies/wafpolicy1")
    day = {
        "name": "day",
        "window": [T0 + 100, T0 + 80000],
        "aggs": [
            _ipagg("ip:" + A, T0 + 3600, T0 + 3900, 100, [
                {"host": portal, "category": "afd", "route": "/login", "requests": 60, "ok": 20,
                 "s2xx": 20, "s4xx": 38, "s5xx": 2, "waf_blocked": 10},
                {"host": apim, "category": "apim", "api": "orders", "route": "/orders",
                 "requests": 40, "ok": 30, "s2xx": 30, "s4xx": 10}],
                waf_actions={"block": 10, "log": 50}, first_block=T0 + 3700, ok_after_block=15,
                forwarded=40, stages={"recon": [T0 + 3600, 5], "probe": [T0 + 3650, 3]},
                ok_hosts=[apim, portal], hosts={apim: 40, portal: 60},
                origins=["portal-origin.contoso-shop.test"], distinct_routes=60,
                xff={"spoofed": 4, "client_ips": 1, "bogon": 0, "examples": ["10.0.0.1"]},
                bytes_in=1000, bytes_out=5000,
                resource_ids={"afd|" + fd: [58, 10], "afd|" + pol: [2, 0],
                              "apim|" + am: [40, 0]}),
            _ipagg("ip:" + B, T0 + 7200, T0 + 7260, 5, [_ok_edge("www.contoso-shop.test", 5)],
                   ok_hosts=["www.contoso-shop.test"], hosts={"www.contoso-shop.test": 5},
                   distinct_routes=2, bytes_in=50, bytes_out=500),
            _ipagg("ip:" + A, T0 + 43200, T0 + 43300, 10, [_ok_edge(portal, 10)],
                   ok_hosts=[portal], hosts={portal: 10}, distinct_routes=3, bytes_in=10,
                   bytes_out=100, resource_ids={"afd|" + fd: [10, 0], "(other)": [1, 0]}),
            _ipagg("ip:" + C, T0 + 50000, T0 + 50100, 20, [
                {"host": "www.contoso-shop.test", "category": "afd", "route": "/login",
                 "requests": 20, "s4xx": 20}],
                waf_actions={"block": 20}, hosts={"www.contoso-shop.test": 20},
                distinct_routes=1, resource_ids={"afd|contoso-fd": [20, 20]}),
            _ipagg("ip:" + D, T0 + 60000, T0 + 60010, 3, [
                _ok_edge("legacy-reports.azurewebsites.net", 3, "app")],
                direct={"legacy-reports": 3}, hosts={"legacy-reports.azurewebsites.net": 3},
                ok_hosts=["legacy-reports.azurewebsites.net"], distinct_routes=1,
                origins=["legacy-reports.azurewebsites.net"], bytes_out=3000000,
                resource_ids={"app|" + site: [3, 0]}),
        ],
        "pats": ["agentic_attack", None, None, "credential_stuffing", "origin_bypass"],
        "maxsev": [3, 0, 0, 2, 3],
        "types": [["PATTERN", "OUTLIER"], [], [], ["OUTLIER"], ["PATTERN"]],
        "profiles": ["ip:" + B, "ip:2001:db8:5::1", "key:contoso-apim/partner"],
        "thin": {A: _thin(1, 2, T0 + 70000, T0 + 70010, 100, 200, 1, 0, 10.0),
                 "192.0.2.77": _thin(2, 3, T0 + 20000, T0 + 20030, 0, 0, 0, 3, 5.0)},
        "signins": {A: [40, 0], "10.9.9.9": [3, 1]},
        "report": {
            "sources": {"aad_signin": 44, "mde_proc": 0},
            "anomalies": [
                {"kind": "ip", "entity": "ip:" + A, "stages": {"recon": [T0 + 3600, 5],
                                                             "probe": [T0 + 3650, 3]},
                 "analysis": {"verdict": "likely_malicious", "risk_score": 10}},
                {"kind": "ip", "entity": "ip:" + C, "stages": {},
                 "analysis": {"verdict": "suspicious", "risk_score": 5}},
                {"kind": "ip", "entity": "ip:" + D, "stages": {},
                 "analysis": {"verdict": "likely_malicious", "risk_score": 8}},
                {"kind": "net", "entity": "net:198.51.100.0/24", "stages": {},
                 "analysis": {"verdict": "likely_malicious", "risk_score": 9}}]},
        "stats": {"waf": 30},
    }
    midnight = {
        "name": "midnight",
        "window": [T0 - 600, T0 + 4000],
        "aggs": [_ipagg("ip:" + A, T0 - 300, T0 + 300, 6, [_ok_edge(portal, 6)],
                        ok_hosts=[portal], hosts={portal: 6}, distinct_routes=2),
                 _ipagg("ip:" + B, T0 + 3700, T0 + 3800, 4, [_ok_edge(portal, 4)],
                        hosts={portal: 4}, distinct_routes=1)],
        "thin": {"192.0.2.5": _thin(1, 1, T0 - 500, T0 - 500, 0, 0, 0, 0, 0.0)},
    }
    three = {
        "name": "three_days",
        "window": [T0, T0 + 2 * 86400 + 100],
        "aggs": [_ipagg("ip:" + A, T0, T0 + 50, 5, [_ok_edge(portal, 5)], hosts={portal: 5}),
                 _ipagg("ip:" + B, T0 + 86400, T0 + 86450, 7, [_ok_edge(portal, 7)],
                        hosts={portal: 7}),
                 _ipagg("ip:" + A, T0 + 2 * 86400, T0 + 2 * 86400 + 100, 9,
                        [_ok_edge(portal, 9)], hosts={portal: 9})],
        "types": [[], [], ["OUTLIER"]],
        "report": {"anomalies": [{"kind": "ip", "entity": "ip:" + A, "stages": {},
                                  "analysis": {"verdict": "likely_malicious",
                                               "risk_score": 7}}]},
    }
    cap_aggs, cap_types, cap_sev = [], [], []
    for i, (ip, n, sev, an) in enumerate((
            ("192.0.2.1", 10, 3, True), ("192.0.2.2", 30, 2, True), ("192.0.2.3", 20, 2, True),
            ("198.51.100.1", 50, 0, False), ("198.51.100.2", 40, 0, False),
            ("198.51.100.3", 40, 0, False))):
        cap_aggs.append(_ipagg("ip:" + ip, T0 + i, T0 + i + 10, n,
                               [{"host": portal, "category": "afd", "requests": n, "s4xx": n,
                                 "waf_blocked": 1}], hosts={portal: n}, first_block=T0 + i + 1))
        cap_types.append(["OUTLIER"] if an else [])
        cap_sev.append(sev)
    caps = {"name": "caps", "caps": [1, 1], "window": [T0, T0 + 20], "aggs": cap_aggs,
            "types": cap_types, "maxsev": cap_sev,
            "report": {"anomalies_truncated": 0,
                       "anomalies": [{"kind": "ip", "entity": "ip:192.0.2.1", "stages": {},
                                      "analysis": {"verdict": "likely_malicious",
                                                   "risk_score": 9}}]},
            "stats": {"waf": 6}}
    ipua = {
        "name": "ip_ua",
        "cfg": {"entity_mode": "ip+ua"},
        "window": [T0 + 100, T0 + 500],
        "aggs": [_ipagg("ip:203.0.113.5|Chrome", T0 + 100, T0 + 200, 8, [
                    {"host": portal, "category": "afd", "requests": 8, "ok": 5, "s2xx": 5,
                     "s4xx": 3, "waf_blocked": 3}], first_block=T0 + 150, ok_after_block=2,
                    hosts={portal: 8}),
                 _ipagg("ip:203.0.113.5|curl", T0 + 120, T0 + 300, 7, [_ok_edge(portal, 7)],
                        hosts={portal: 7}),
                 _ipagg("ip:203.0.113.5|Chrome", T0 + 400, T0 + 500, 4, [_ok_edge(portal, 4)],
                        hosts={portal: 4})],
        "types": [["OUTLIER"], [], []],
        "maxsev": [2, 0, 0],
        "profiles": ["ip:203.0.113.5|Firefox"],
    }
    spray = {
        "name": "spray",
        "window": [T0, T0 + 3600],
        "aggs": [_ipagg("ip:198.51.100.30", T0, T0 + 300, 200, [_ok_edge(portal, 200)],
                        distinct_routes=120, hosts={portal: 200},
                        resource_ids={f"app|/subscriptions/{(s1, s2)[i % 2]}/resourcegroups/"
                                      f"rg-{i % 3}/providers/microsoft.web/sites/site{i:02d}":
                                      [10 + i % 4, i % 2] for i in range(18)}),
                 _ipagg("ip:198.51.100.31", T0, T0 + 3000, 100, [_ok_edge(portal, 100)],
                        distinct_routes=60, hosts={portal: 50, apim: 25, "x.test": 25}),
                 _ipagg("ip:198.51.100.32", T0, T0 + 60, 100, [_ok_edge(portal, 100)],
                        distinct_routes=49, hosts={portal: 100})],
    }
    detection = {
        "name": "detection_mode_targeted",
        "targeted": True,
        "window": [T0, T0 + 100],
        "aggs": [_ipagg("ip:" + A, T0, T0 + 100, 12, [
                    {"host": portal, "category": "afd", "requests": 12, "s4xx": 12}],
                    waf_actions={"block": 12}, hosts={portal: 12},
                    stages={"exploit": [T0 + 40, 1]})],
        "types": [["OUTLIER"]],
        "signins": {A: [5, 0], "10.9.9.9": [1, 0]},
        "report": {"sources": {"aad_signin": 6}},
        "stats": {"waf": 12},
    }
    pre_change = {
        "name": "pre_change_aggregates",
        "window": [T0, T0 + 100],
        "aggs": [_ipagg("ip:" + A, T0, T0 + 100, 12, [
                    {"host": portal, "category": "afd", "requests": 12, "s4xx": 7, "ok": 5,
                     "s2xx": 5, "waf_blocked": 7}],
                    waf_actions={"block": 7, "allow": 5}, hosts={portal: 12})],
        "types": [["OUTLIER"]],
        "pats": ["vuln_scanner"],
    }
    empty = {"name": "thin_only", "window": None,
             "thin": {"192.0.2.1": _thin(1, 2, T0, T0 + 5, 10, 20, 0, 0, 5.0)}}
    week = {
        "name": "thin_week",
        "window": [T0, T0 + 7 * 86400 - 1],
        # a regular session too, so the low-and-slow address has a row (days_seen, buckets)
        "aggs": [_ipagg("ip:198.18.0.9", T0 + 30, T0 + 40, 3, [_ok_edge(portal, 3)],
                        hosts={portal: 3})],
        "thin": {"198.18.0.9": _thin_week("198.18.0.9", T0),
                 "198.18.0.10": _thin_week("198.18.0.10", T0)},
    }
    half = {
        "name": "half_day_morning",
        "window": [T0 + 9 * 3600 + 5, T0 + 10 * 3600 + 600],
        "aggs": [_ipagg("ip:" + A, T0 + 9 * 3600 + 5, T0 + 9 * 3600 + 500, 6,
                        [_ok_edge(portal, 6)], hosts={portal: 6}),
                 _ipagg("ip:" + B, T0 + 10 * 3600 + 5, T0 + 10 * 3600 + 600, 4,
                        [_ok_edge(portal, 4)], hosts={portal: 4})],
    }
    geo = {
        "name": "geo",
        "window": [T0, T0 + 100],
        "aggs": [_ipagg("ip:" + A, T0, T0 + 50, 5, [_ok_edge(portal, 5)],
                        asns={"AS64500": 5}, countries={"NL": 3, "DE": 3}),
                 _ipagg("ip:" + B, T0 + 10, T0 + 60, 4, [_ok_edge(portal, 4)],
                        asns={"AS64500": 4}, countries={"US": 4})],
        "types": [["OUTLIER"], []],
        "report": {"enrichment": "asn+geo",
                   "anomalies": [{"kind": "ip", "entity": "ip:" + A, "stages": {},
                                  "analysis": {"verdict": "likely_malicious",
                                               "risk_score": 6}}]},
    }
    return [day, midnight, three, caps, ipua, spray, detection, pre_change, empty, geo, week,
            half, _ipstats_cisa_case(portal), _ipstats_timeline_case(portal)]


def _ipstats_timeline_case(portal: str) -> dict:
    """rows[].timeline (IPS 4): a 20-day address (1 d step) with an out-of-order start, a
    450-day one (the 2-day fold), a 1-minute one with a session active over 31 buckets, a
    single-session one, a thin tally and the points cap set low (one row omitted in build
    order, a later smaller one still kept)."""
    T0 = _T0
    A, B, C, D = "203.0.113.160", "198.51.100.70", "198.51.100.71", "2001:db8:5::97"
    D1 = 86400

    def blk(n, ok=0, s5=0):
        return [{"host": portal, "category": "afd", "requests": n + ok + s5, "ok": ok,
                 "s2xx": ok, "s4xx": n, "s5xx": s5, "waf_blocked": n}]

    aggs = [
        _ipagg("ip:" + B, T0 - 450 * D1, T0 - 450 * D1 + 50, 4, [_ok_edge(portal, 4)],
               hosts={portal: 4}),
        _ipagg("ip:" + A, T0 + 100, T0 + 400, 12, blk(5, ok=7), waf_actions={"block": 6,
               "log": 2, "allow": 7}, hosts={portal: 12}, first_block=T0 + 150),
        _ipagg("ip:" + C, T0 + 200, T0 + 2000, 9, [_ok_edge(portal, 9)], hosts={portal: 9}),
        _ipagg("ip:" + C, T0 + 300, T0 + 330, 3, blk(0, ok=1, s5=2), hosts={portal: 3}),
        _ipagg("ip:" + D, T0 + 500, T0 + 560, 2, [_ok_edge(portal, 2)], hosts={portal: 2}),
        _ipagg("ip:" + A, T0 + 5 * D1, T0 + 5 * D1 + 90, 8, blk(0, s5=8), hosts={portal: 8}),
        _ipagg("ip:" + A, T0 + 2 * D1, T0 + 2 * D1 + 30, 4, [_ok_edge(portal, 4)],
               waf_actions={"jschallenge": 4}, hosts={portal: 4}),
        _ipagg("ip:" + B, T0 + 10, T0 + 20, 6, blk(6), waf_actions={"block": 6},
               hosts={portal: 6}),
        _ipagg("ip:" + A, T0 + 20 * D1, T0 + 20 * D1 + 3600, 30, [_ok_edge(portal, 30)],
               hosts={portal: 30}),
        _ipagg("ip:" + A, T0 + 5 * D1 + 600, T0 + 5 * D1 + 700, 1, [_ok_edge(portal, 1)],
               hosts={portal: 1}),
    ]
    return {"name": "timeline", "window": [T0 - 451 * D1, T0 + 21 * D1],
            "aggs": aggs, "maxsev": [0, 3, 1, 2, 0, 2, 0, 1, 0, 0],
            "types": [[], ["OUTLIER"], [], ["PATTERN"], [], ["OUTLIER"], [], ["OUTLIER"], [], []],
            "thin": {A: _thin(2, 5, T0 + 3 * D1, T0 + 3 * D1 + 20, 0, 0, 1, 0, 20.0),
                     "192.0.2.99": _thin(1, 1, T0 + 9, T0 + 9, 0, 0, 0, 0, 0.0)},
            "stats": {"waf": 20}, "tl_points": 12}


def ipstats_timeline_vectors() -> dict:
    """The IpAcc time lapse fold (vectors.json "ipstats_timeline"; IpAcc.to_json and the
    "ipstats" partials stay as they were): timeline_step on the step boundaries and folds,
    and each case's per-address fold after IpPart.add in the case's order."""
    from .aggregate import SessionAgg
    from .ipstats import IpPart, timeline_step
    T0 = _T0
    spans = [0, 59, 7200, 7201, 28800, 28801, 172800, 172801, 1209600, 1209601, 399 * 86400,
             401 * 86400, 800 * 86400, 1600 * 86400]
    steps = []
    for first in (T0, T0 + 0.5, T0 - 43199.25):
        for sp in spans:
            steps.append([first, first + sp, list(timeline_step(first, first + sp))])
    folds = {}
    for c in ipstats_cases():
        part = IpPart(tuple(c["window"]) if c.get("window") else None)
        prof = set(c.get("profiles", ()))
        for d in c.get("aggs", ()):
            a = SessionAgg.from_dict(d)
            if a.kind == "ip":
                part.add(a, None, a.entity in prof, 0)
        folds[c["name"]] = {k: part.accs[k].tl_json() for k in sorted(part.accs)}
    return {"steps": steps, "folds": folds}


def _cisa_summary(iocs, src: str, ts: float, authorized: bool = False) -> dict:
    from . import cisa
    acc = cisa.SummaryAcc(cisa.default())
    for i, x in enumerate(iocs):
        acc.add(x, src, ts + i, authorized)
    return acc.to_dict()


def _ipstats_cisa_case(portal: str) -> dict:
    """report.ips CISA fields (11.6): a strong address, an attributed weak one, a second
    attributed one cut by the CISA cap (caps [anomalous, top, cisa]), a shared-egress weak one
    (no keep), and a weak-only thin address counted in totals only."""
    from . import cisa
    T0 = _T0
    strong = _cisa_summary(["c261455:315;c261455:320"] * 3, "afd", T0 + 10)
    attr = _cisa_summary(["c261455:87@a"], "afd", T0 + 100)
    attr2 = _cisa_summary(["c261455:88@a"], "afd", T0 + 200)
    shared = _cisa_summary(["c261455:131@a"], "app", T0 + 300)
    thin_t = cisa.ip_add(cisa.ip_new(), _cisa_summary(["c261455:315"], "afd", T0 + 400))
    aggs = [_ipagg("ip:198.51.100.40", T0 + 10, T0 + 20, 3, [_ok_edge(portal, 3)],
                   hosts={portal: 3}, cisa=strong),
            _ipagg("ip:38.244.50.120", T0 + 100, T0 + 100, 1, [_ok_edge(portal, 1)],
                   hosts={portal: 1}, cisa=attr),
            _ipagg("ip:198.51.100.41", T0 + 200, T0 + 200, 1, [_ok_edge(portal, 1)],
                   hosts={portal: 1}, cisa=attr2),
            _ipagg("ip:104.28.225.223", T0 + 300, T0 + 300, 1, [_ok_edge(portal, 1, "app")],
                   hosts={portal: 1}, cisa=shared),
            _ipagg("ip:198.51.100.50", T0 + 30, T0 + 90, 40, [_ok_edge(portal, 40)],
                   hosts={portal: 40})]
    th = _thin(1, 1, T0 + 400, T0 + 400, 0, 0, 0, 0, 0.0) + [thin_t]
    return {"name": "cisa", "caps": [5, 1, 2], "window": [T0, T0 + 500], "aggs": aggs,
            "types": [["PATTERN"], [], [], [], []], "maxsev": [3, 1, 1, 1, 0],
            "thin": {"192.0.2.88": th}}


def ipstats_vectors() -> list:
    from .ipstats import run_case
    return [[c, run_case(c)] for c in ipstats_cases()]


def schema_json() -> str:
    return json.dumps(schema(), indent=1, sort_keys=True, ensure_ascii=False) + "\n"


# ========================================================================= canonical

def _canon_value(v):
    t = type(v)
    if t is bool or v is None or t is str:
        return v
    if t is int or t is float:
        f = float(v)
        if f == f and f not in (math.inf, -math.inf) and f.is_integer() and abs(f) < 2 ** 53:
            return int(f)
        return f
    if t is dict:
        return {k: _canon_value(x) for k, x in v.items()}
    if t is list or t is tuple:
        return [_canon_value(x) for x in v]
    return v


def canonical(obj) -> str:
    """The canonical form both engines compare (section 5.3): numbers as float64 (integral
    values below 2^53 as integers, others with Python's repr), keys sorted by code point,
    compact separators, no ASCII escaping. `obj` may be JSON text."""
    if isinstance(obj, (str, bytes, bytearray)):
        obj = json.loads(obj)
    return json.dumps(_canon_value(obj), sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, allow_nan=True)


# ============================================================================== run

def _load_cfg(cfg):
    from .config import Config
    if cfg is None:
        return Config()
    if isinstance(cfg, Config):
        return cfg
    if isinstance(cfg, (str, Path)):
        cfg = json.loads(Path(cfg).read_text(encoding="utf-8"))
    return Config.from_dict(dict(cfg))


def run(*, cfg, baseline: Sequence[str | Path], live: Sequence[str | Path],
        baseline_window: Sequence[tuple[float, float]] | None = None,
        live_window: tuple[float, float] | Sequence[tuple[float, float]] | None = None,
        tune_apply: bool = True,
        learn: bool = False, detail: bool = True, state_dir: str | Path | None = None,
        workers: int = 1, results_out: str | Path | None = None, prog=None,
        target=None, context_input: dict | None = None, use_baseline: bool = True,
        live_budget_rows: int | None = None, allowlist: Sequence[dict] | None = None,
        baseline_sampled: dict | None = None, baseline_days: bool = False,
        cell_s: int | None = None, partials: str | Path | None = None,
        partials_ttl_h: float | None = None, sliced_out: dict | None = None) -> dict:
    """The browser's default flow in Python, exactly as the CLI runs it: `webprint baseline`
    on the baseline IR, `webprint tune --apply` (or tune only), `webprint detect --detail`
    with the heuristic analyst on the live IR. Returns {"report", "tune", "ir": counters}.
    The state directory, when given, keeps the saved state.

    `target` (a string or list of addresses/CIDRs, or a target.Target): a targeted detect of the live
    input only (DESIGN.md section 24); the baseline is always built from the full baseline
    IR, the window recorded is `live_window`, and the state is never saved after detect.

    `use_baseline=False` (a targeted run without a baseline, splunk/DESIGN.md 22.12): needs a
    target and no baseline input; no baseline is built, tuned or saved, and the live input is
    analysed from the window alone on a fresh empty state with `cfg` as given ("tune": None).

    `context_input` (a validated ctx_input v1, DESIGN.md section 28): its guarded ip_intel
    entries are appended to the detect run's threat_ips (never the baseline's, never saved),
    and report.context and the rows' ctx are built from it after the analyst.

    `live_window` may be several blocks ([(a, b), (c, d)]: rows whose time is in any of them).
    `live_budget_rows` (a sampled live window, splunk/PERFORMANCE.md "Memory guard"): the blocks
    are those the browser's plan chose within that row budget; the report then carries
    report.sampling = {"live": {"blocks": [[a, b], ...], "budget_rows": N}}, as the browser's
    does. It needs live_window and no target.

    `allowlist` (IP allow-list entries, DESIGN.md section 29): applied after the analyst and the
    context attach, with the detect run's effective threat list (static plus the feed) as
    conflicts, as `webprint detect --allowlist` does. None or [] leaves the report unchanged.

    `baseline_sampled` (0.1.8, budget.parse_sampled's block): the baseline window was sampled by
    the browser's planner (its blocks are `baseline_window`). The state records it (state.json
    "sampling", format 3) and every detect on that state writes report.sampling.baseline.

    `baseline_days` (0.1.9, design 6 and 15): the baseline is built in 6 h cells (`cell_s`) as the
    browser builds a Splunk baseline, and merged (webprint/sliced.py): the state and the report
    are the one-shot's. `partials` (a directory, never defaulted: its files hold entity IPs)
    keeps the cells so a later run reuses those whose records and carry in are the same; without
    it the cells live in memory for this run. `sliced_out`, when given, receives the build's
    execution facts (numbers only)."""
    from .config import Config
    from .engine import State, aggs_from_paths, build_baseline, tune
    from .target import Target
    blocks = _windows(live_window)
    if live_budget_rows is not None:
        if not blocks:
            raise ValueError("a sampled live window (live_budget_rows) needs the live window's blocks")
        if target is not None:
            raise ValueError("a targeted run is never sampled")
        if isinstance(live_budget_rows, bool) or not isinstance(live_budget_rows, int) \
                or live_budget_rows <= 0:
            raise ValueError("live_budget_rows must be a positive whole number")
    if target is not None and len(blocks) > 1:
        raise ValueError("a targeted run takes one live window")
    if target is not None and not isinstance(target, Target):
        one = live_window if blocks and isinstance(live_window[0], (int, float)) else (
            blocks[0] if blocks else None)
        target = Target.parse(target if isinstance(target, str) else list(target), one)
    if target is not None and learn:
        raise ValueError("a targeted run never learns")
    if not use_baseline:
        if target is None:
            raise ValueError("a run without a baseline needs a target")
        if baseline:
            raise ValueError("a run without a baseline takes no baseline input")
    if context_input is not None and learn:
        # as the JS engine: the run-scoped feed would reach the learned profiles and vectors
        raise ValueError("a run with Splunk context never learns: its ip_intel feed is for "
                         "this run only")
    if baseline_sampled is not None:
        from . import budget
        if not use_baseline:
            raise ValueError("a run without a baseline has no baseline sample")
        baseline_sampled = budget.check_sampling(baseline_sampled)
        if [list(map(float, b)) for b in _windows(baseline_window)] != \
                [list(map(float, b)) for b in baseline_sampled["blocks"]]:
            raise ValueError("the sampled blocks must equal the baseline window")
    cfg = _load_cfg(cfg)
    tmp = Path(tempfile.mkdtemp(prefix="webprint-ir-"))
    try:
        sdir = Path(state_dir) if state_dir else tmp / "state"
        if sdir.exists() and any(sdir.iterdir()):
            shutil.rmtree(sdir)
        irstats: Counter = Counter()
        bfile, lfile = tmp / "baseline.jsonl", tmp / "live.jsonl"
        if use_baseline:
            write_records(baseline, bfile, window=baseline_window, stats=irstats)
        lstats: Counter = Counter()
        write_records(live, lfile, window=live_window, stats=lstats)
        if not use_baseline:
            # webprint detect --no-baseline --config C --target-ip T --detail
            st = State.cold(Config.from_dict(cfg.to_dict()))
            st.cfg.workers = workers
            st.store.block_cells = st.cfg.score_block_cells
            return _sampled(_run_detect(st, lfile, tmp, results_out, prog, target, context_input,
                                        False, True, None, irstats, lstats, None, baseline=False,
                                        allowlist=allowlist),
                            blocks, live_budget_rows)
        # webprint baseline --config C (execution flags only change speed)
        bcfg = Config.from_dict(cfg.to_dict())
        bcfg.workers = workers
        if baseline_days:
            r = _sliced_baseline(baseline, baseline_window, bcfg, tmp, cell_s, partials,
                                 partials_ttl_h, sliced_out)
        else:
            r = aggs_from_paths([bfile], bcfg, purpose="baseline", prog=prog)
        with r:
            if r.sessions == 0:
                raise RuntimeError("no sessions to build a baseline from")
            st = build_baseline(r, bcfg, prog)
        st.sampling = baseline_sampled
        State.save(st, sdir)
        # webprint tune [--apply]
        st = State.load(sdir)
        st.cfg.workers = workers
        st.store.block_cells = st.cfg.score_block_cells
        tres = tune(st, 0.5, 0.02)
        if tune_apply:
            st.cfg.outlier_threshold = tres["suggested_outlier_threshold"]
            st.save(sdir)
        # webprint detect --detail [--learn]
        st = State.load(sdir)
        st.cfg = Config.from_dict(st.cfg.to_dict())
        st.cfg.workers = workers
        st.store.block_cells = st.cfg.score_block_cells
        return _sampled(_run_detect(st, lfile, tmp, results_out, prog, target, context_input,
                                    learn, detail, tres, irstats, lstats, sdir,
                                    allowlist=allowlist),
                        blocks, live_budget_rows)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def _sliced_baseline(baseline, baseline_window, cfg, tmp: Path, cell_s, partials, ttl_h, out):
    """run(baseline_days=True): the baseline IR partitioned into the cells of the window (or of
    the data's range), built cell by cell and merged: the one-shot's AggRun."""
    from . import sliced
    cs = int(cell_s or sliced.CELL_S)
    wins = _windows(baseline_window)
    cells = sliced.cells_of(wins, cell_s=cs) if wins else None
    part = sliced.partition_ir(baseline, tmp / "cells", cells=cells, window=baseline_window,
                               cell_s=cs)
    # without --partials the cells go to this run's temporary directory (as the one-shot's
    # spills do), not to memory: at 1M records 0.65 GB peak against 1.4 GB
    store = sliced.PartialStore(partials if partials else tmp / "cells-store",
                                ttl_s=None if ttl_h is None else float(ttl_h) * 3600)
    cache = sliced.cache_inputs(cfg, part, ttl_s=store.ttl_s) if partials else None
    run, build, fallback, built = sliced.build_sliced(cfg, part, store=store, cache=cache)
    if out is not None:
        out.update({"cells": len(part.cells), "built": len(built), "fallback": fallback,
                    **{k: v for k, v in build.stats.items() if isinstance(v, (int, float))}})
    return run


def _sampled(res: dict, blocks, budget_rows: int | None) -> dict:
    """report.sampling of a sampled live window (additive; absent when not sampled). The
    baseline part (engine.detect, from the state) is kept: both parts merge (R4)."""
    if budget_rows is not None:
        res["report"].setdefault("sampling", {})["live"] = {
            "blocks": [[a, b] for a, b in blocks], "budget_rows": budget_rows}
    return res


def _run_detect(st, lfile, tmp, results_out, prog, target, context_input, learn, detail, tres,
                irstats, lstats, sdir, baseline: bool = True, allowlist=None) -> dict:
    """run(): the detect step and the analyst on the live records."""
    from .analyst import analyse_all
    from .engine import aggs_from_paths, detect
    static = list(st.cfg.threat_ips)
    if context_input is not None:
        from . import context
        st.cfg.threat_ips, _ = context.threat_list(context_input, static)
    dout = Path(results_out) if results_out else tmp / "report.results.jsonl"
    with aggs_from_paths([lfile], st.cfg, prog=prog, target=target) as r:
        report = detect(r, st, learn=learn, detail=detail, detail_out=dout, prog=prog,
                        baseline=baseline)
    analyse_all(report, "heuristic", None, campaign_min_keys=st.cfg.campaign_min_keys)
    effective = list(st.cfg.threat_ips)       # static plus the feed: allow-list conflicts
    st.cfg.threat_ips = static                # the feed is run-scoped: never saved
    if context_input is not None:
        context.attach(report, context_input, st.cfg.to_dict())
    if allowlist:
        from . import allowlist as AL
        AL.apply(report, allowlist, threat_ips=effective)
    if baseline and target is None and (learn or st.patterns_changed):
        st.save(sdir)
    results = None
    if report.get("results_file") and not results_out:
        results = [json.loads(x) for x in dout.read_text(encoding="utf-8").splitlines()
                   if x.strip()]
    return {"report": report, "tune": tres, "results": results,
            "ir": {"baseline": dict(sorted(irstats.items())),
                   "live": dict(sorted(lstats.items()))}}


# ============================================================================== demo

def demo(out: str | Path, seed: int = 7, days: int = 10, workers: int = 1) -> dict:
    """docs/demo/data (section 19): the synthetic estate's IR, its config, the Python report
    on that IR (canonical, gzip) and a manifest with the digests the demo page checks."""
    from . import synth
    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    tmp = Path(tempfile.mkdtemp(prefix="webprint-demo-"))
    try:
        paths = synth.generate(tmp, seed=seed, days=days)
        files = {}
        for name in ("baseline", "baseline_extras", "live", "live_extras"):
            dst = out / f"{name}.wpir.csv.gz"
            counts = project_files([paths[name]], dst,
                                   meta={"kind": "extras" if "extras" in name else "web",
                                         "source": f"synth seed {seed}", "purpose":
                                         name.split("_")[0]})
            files[dst.name] = {"rows": counts, "sha256": _sha256(dst)}
        cfg_text = Path(paths["config"]).read_text(encoding="utf-8")
        (out / "config.json").write_text(cfg_text, encoding="utf-8")
        res = run(cfg=json.loads(cfg_text),
                  baseline=[out / "baseline.wpir.csv.gz", out / "baseline_extras.wpir.csv.gz"],
                  live=[out / "live.wpir.csv.gz", out / "live_extras.wpir.csv.gz"],
                  workers=workers)
        canon = canonical(res["report"])
        rpath = out / "report.py.json.gz"
        _write_gz(rpath, canon)
        # the targeted run the demo page checks (splunk/DESIGN.md 22.8): the ARTEX attacker
        # over the live IR's whole days
        live = [out / "live.wpir.csv.gz", out / "live_extras.wpir.csv.gz"]
        ts = [t for t in (row_time(r) for r in iter_rows(live)) if t is not None]
        lw = (math.floor(min(ts) / 86400) * 86400.0, math.floor(max(ts) / 86400) * 86400.0 + 86400)
        tres = run(cfg=json.loads(cfg_text),
                   baseline=[out / "baseline.wpir.csv.gz", out / "baseline_extras.wpir.csv.gz"],
                   live=live, live_window=lw, target=list(DEMO_TARGET), workers=workers)
        tcanon = canonical(tres["report"])
        tpath = out / "report.target.py.json.gz"
        _write_gz(tpath, tcanon)
        # the same address without a baseline (splunk/DESIGN.md 22.12): the window alone
        cres = run(cfg=json.loads(cfg_text), baseline=[], live=live, live_window=lw,
                   target=list(DEMO_TARGET), workers=workers, use_baseline=False)
        ccanon = canonical(cres["report"])
        cpath = out / "report.target_cold.py.json.gz"
        _write_gz(cpath, ccanon)
        manifest = {
            "ir": IR_VERSION, "webprint": __version__, "seed": seed, "days": days,
            "config": "config.json",
            "baseline": ["baseline.wpir.csv.gz", "baseline_extras.wpir.csv.gz"],
            "live": ["live.wpir.csv.gz", "live_extras.wpir.csv.gz"],
            "flow": {"tune_apply": True, "detail": True, "learn": False},
            "files": files,
            "report": {"file": rpath.name,
                       "canonical_sha256": hashlib.sha256(canon.encode("utf-8")).hexdigest(),
                       "sessions": res["report"].get("sessions"),
                       "anomalies": len(res["report"].get("anomalies") or [])},
            "tune": canonical(res["tune"]),
            "target_report": {"query": list(DEMO_TARGET), "window": list(lw), "file": tpath.name,
                              "canonical_sha256": hashlib.sha256(tcanon.encode("utf-8")).hexdigest(),
                              "sessions": tres["report"].get("sessions"),
                              "anomalies": len(tres["report"].get("anomalies") or [])},
            "target_report_cold": {
                "query": list(DEMO_TARGET), "window": list(lw), "file": cpath.name,
                "canonical_sha256": hashlib.sha256(ccanon.encode("utf-8")).hexdigest(),
                "sessions": cres["report"].get("sessions"),
                "anomalies": len(cres["report"].get("anomalies") or [])},
        }
        (out / "manifest.json").write_text(json.dumps(manifest, indent=1, sort_keys=True) + "\n",
                                           encoding="utf-8")
        return manifest
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


DEMO_TARGET = ("203.0.113.150",)


def demo_agw(out: str | Path, workers: int = 1) -> dict:
    """docs/demo/data/agw (design 0.1.7 D6): the synthetic Application Gateway + ARTEX
    scenario (synth_agw, its fixed seed) as IR, with its config, the Python report and a
    manifest in the default demo's shape, for the Workers view and the AGW labels. A second
    report beside the default demo, so the default estate's ranks stay as they are."""
    from . import synth_agw
    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    tmp = Path(tempfile.mkdtemp(prefix="webprint-demo-agw-"))
    try:
        paths = synth_agw.generate(tmp)
        files = {}
        srcs = {"baseline": [paths["baseline"]], "baseline_extras": [],
                "live": [paths["live"]], "live_extras": [paths["extras"]]}
        for name, src in srcs.items():
            dst = out / f"{name}.wpir.csv.gz"
            counts = project_files(src, dst, meta={
                "kind": "extras" if "extras" in name else "web",
                "source": f"synth agw-artex seed {synth_agw.SEED}", "purpose": name.split("_")[0]})
            files[dst.name] = {"rows": counts, "sha256": _sha256(dst)}
        cfg_text = Path(paths["config"]).read_text(encoding="utf-8")
        (out / "config.json").write_text(cfg_text, encoding="utf-8")
        base = [out / "baseline.wpir.csv.gz", out / "baseline_extras.wpir.csv.gz"]
        live = [out / "live.wpir.csv.gz", out / "live_extras.wpir.csv.gz"]
        res = run(cfg=json.loads(cfg_text), baseline=base, live=live, workers=workers)
        canon = canonical(res["report"])
        rpath = out / "report.py.json.gz"
        _write_gz(rpath, canon)
        manifest = {
            "ir": IR_VERSION, "webprint": __version__, "scenario": "agw-artex",
            "seed": synth_agw.SEED, "config": "config.json",
            "baseline": [p.name for p in base], "live": [p.name for p in live],
            "flow": {"tune_apply": True, "detail": True, "learn": False},
            "files": files,
            "report": {"file": rpath.name,
                       "canonical_sha256": hashlib.sha256(canon.encode("utf-8")).hexdigest(),
                       "sessions": res["report"].get("sessions"),
                       "anomalies": len(res["report"].get("anomalies") or [])},
            "tune": canonical(res["tune"]),
        }
        (out / "manifest.json").write_text(json.dumps(manifest, indent=1, sort_keys=True) + "\n",
                                           encoding="utf-8")
        return manifest
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def _write_gz(path: Path, text: str) -> None:
    with open(path, "wb") as raw:
        with gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0) as gz:
            gz.write(text.encode("utf-8"))


def _sha256(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as fp:
        for b in iter(lambda: fp.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


# ============================================================================= fetch

class FetchError(RuntimeError):
    pass


def export_search(url: str, search: str, earliest, latest, *, auth: str,
                  verify: bool = True, timeout: float = 600.0) -> Iterator[bytes]:
    """POST search/v2/jobs/export (output_mode=csv) to splunkd; yields the body in chunks."""
    data = urllib.parse.urlencode({
        "search": search if search.lstrip().startswith("|") else "search " + search,
        "earliest_time": str(earliest), "latest_time": str(latest), "output_mode": "csv",
        "count": "0", "auto_cancel": "60"}).encode()
    req = urllib.request.Request(url.rstrip("/") + "/services/search/v2/jobs/export", data=data,
                                 method="POST", headers={"Authorization": auth})
    ctx = ssl.create_default_context()
    if not verify:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
        while True:
            b = resp.read(1 << 20)
            if not b:
                return
            yield b


def fetch(url: str, earliest: float, latest: float, out: str | Path, *, auth: str,
          verify: bool = True, slice_s: float = 3600.0, pad: float = 3600.0,
          extras: bool = True, tries: int = 3, macros: dict | None = None,
          target=None, edge_pad: bool = False, window_pushdown: bool = False,
          cells: bool = False) -> dict:
    """Pull the IR of [earliest, latest) through the REST export, one slice at a time (each
    padded by `pad` seconds of _time, the record-time window applied by the readers), with the
    sentinel checked and an incomplete slice retried. Writes <out>/web-<i>.wpir.csv(.gz) and
    extras-<i>.wpir.csv. The searches use the app's macros (run in the app's namespace), or,
    when `macros` is given, the generated definitions inlined.

    `target` (a string or list of addresses/CIDRs, or a target.Target): the web slices come from
    target_web_search (a superset of the target's rows); the extras stay unfiltered.

    `edge_pad` (the browser's job path, 0.1.8): the pad only at the window's edges. The web
    events of [earliest - pad, latest + pad) are fetched in consecutive, disjoint _time slices
    (no event twice), every file keeping the whole window [earliest, latest): the same record set
    as the browser's edge-padded plan (a superset of the per-slice pad whenever a record lies
    further than the pad from its event's _time). The extras keep their per-slice pad.

    `window_pushdown` (0.1.8, D3): every web search carries the record-time clause of its window
    (window_where), so pad rows are dropped in Splunk; the files hold a superset of the rows
    the readers keep and the same records after the readers' window.

    `cells` (0.1.9, design 6.2): the browser's sliced baseline plan. The window is cut at the
    UTC grid of 6 h (sliced.cells_of); each cell's web events of [p0 - pad, p1 + pad) are fetched
    in consecutive, disjoint _time slices with the cell's record-time clause (window_where, D2:
    only the cell's rows leave Splunk unless `target`), and its extras over the same padded
    range in slices of at most a day; every file of a cell keeps the cell's window [p0, p1). The
    files are c<cell>-web-<n>.wpir.csv and c<cell>-extras-<n>.wpir.csv, in plan order: the
    same records, cell by cell, as the browser's build (`ir run --baseline-days`)."""
    from .target import Target
    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    cidrs = None
    if target is not None:
        if not isinstance(target, Target):
            target = Target.parse(target if isinstance(target, str) else list(target))
        cidrs = list(target.cidrs)
    kinds = [("web", "webprint_ir_web")] + ([("extras", "webprint_ir_extras")] if extras else [])
    written = []
    if cells:
        from . import sliced
        for c in sliced.cells_of([(float(earliest), float(latest))]):
            for p0, p1 in c["pieces"]:
                web = (target_web_search(cidrs, window=window_args(p0, p1)) if cidrs is not None
                       else window_web_search(p0, p1))
                if macros is not None:
                    web = expand_macros(web, macros)
                xs = "`webprint_ir_extras`"
                if macros is not None:
                    xs = expand_macros(xs, macros)
                for kind, search, step in (("web", web, slice_s),
                                           ("extras", xs, 86400.0)):
                    if kind == "extras" and not extras:
                        continue
                    t, n = p0 - pad, 0
                    while t < p1 + pad:
                        hi = min(p1 + pad, t + step)
                        written.append(_fetch_one(
                            url, search, t, hi, (p0, p1), out / f"c{c['i']:05d}-{kind}-{n:05d}.wpir.csv",
                            kind=kind, macro=f"webprint_ir_{kind}", auth=auth, verify=verify,
                            tries=tries, cidrs=cidrs if kind == "web" else None))
                        t, n = hi, n + 1
        return {"files": written, "cells": True}
    if edge_pad:
        # the web slices first, over the padded window in disjoint _time ranges
        lo, hi_all = float(earliest) - pad, float(latest) + pad
        t, i = lo, 0
        win = (float(earliest), float(latest)) if window_pushdown else None
        web = (target_web_search(cidrs, window=window_args(*win) if win else None) if cidrs is not None
               else window_web_search(*win) if win else "`webprint_ir_web`")
        if macros is not None:
            web = expand_macros(web, macros)
        while t < hi_all:
            hi = min(hi_all, t + slice_s)
            written.append(_fetch_one(url, web, t, hi, (float(earliest), float(latest)), out / f"web-{i:05d}.wpir.csv",
                                      kind="web", macro="webprint_ir_web", auth=auth, verify=verify, tries=tries, cidrs=cidrs))
            t, i = hi, i + 1
        kinds = kinds[1:]
    t = float(earliest)
    i = 0
    while t < latest and kinds:
        hi = min(float(latest), t + slice_s)
        for kind, macro in kinds:
            win = (t, hi) if window_pushdown and kind == "web" else None
            search = (target_web_search(cidrs, window=window_args(*win) if win else None)
                      if cidrs is not None and kind == "web"
                      else window_web_search(*win) if win else f"`{macro}`")
            if macros is not None:
                search = expand_macros(search, macros)
            for attempt in range(tries):
                body = b"".join(export_search(url, search, t - pad, hi + pad, auth=auth,
                                              verify=verify))
                text = body.decode("utf-8", errors="surrogatepass")
                if _has_sentinel(text):
                    break
                time.sleep(min(30, 2 ** attempt))
            else:
                raise FetchError(f"{kind} slice {t}-{hi}: no sentinel after {tries} tries")
            p = out / f"{kind}-{i:05d}.wpir.csv"
            meta = {"ir": IR_VERSION, "kind": kind, "window": [t, hi], "search": macro,
                    "fetched": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}
            if cidrs is not None:
                meta["target"] = cidrs
            with open(p, "w", encoding="utf-8", errors="surrogatepass", newline="") as fp:
                fp.write("#wp " + json.dumps(meta, sort_keys=True, separators=(",", ":")) + "\n")
                fp.write(text)
            written.append(str(p))
        t = hi
        i += 1
    return {"files": written}


def _fetch_one(url, search, a, b, window, p: Path, *, kind, macro, auth, verify, tries, cidrs) -> str:
    """One edge-padded slice: _time [a, b), the file's window the whole block."""
    for attempt in range(tries):
        body = b"".join(export_search(url, search, a, b, auth=auth, verify=verify))
        text = body.decode("utf-8", errors="surrogatepass")
        if _has_sentinel(text):
            break
        time.sleep(min(30, 2 ** attempt))
    else:
        raise FetchError(f"{kind} slice {a}-{b}: no sentinel after {tries} tries")
    meta = {"ir": IR_VERSION, "kind": kind, "window": [window[0], window[1]], "search": macro,
            "fetched": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}
    if cidrs is not None:
        meta["target"] = cidrs
    with open(p, "w", encoding="utf-8", errors="surrogatepass", newline="") as fp:
        fp.write("#wp " + json.dumps(meta, sort_keys=True, separators=(",", ":")) + "\n")
        fp.write(text)
    return str(p)


def _has_sentinel(text: str) -> bool:
    tail = text.rstrip("\r\n").rsplit("\n", 1)[-1]
    return tail.split(",", 1)[0].strip('"') == SENTINEL


def expand_macros(search: str, macros: dict | None = None, depth: int = 8) -> str:
    """Inline `macro` references (no arguments) with the generated definitions."""
    defs = macros if macros is not None else spl()
    for _ in range(depth):
        changed = False
        for name, d in defs.items():
            tok = f"`{name}`"
            if tok in search:
                search = search.replace(tok, d)
                changed = True
        if not changed:
            break
    return search


# =============================================================================== CLI

def _pair(s: str) -> tuple[float, float]:
    a, b = s.split(",", 1)
    return (_ts(a), _ts(b))


def _ts(s: str) -> float:
    s = s.strip()
    try:
        return float(s)
    except ValueError:
        t = parser.parse_time(s)
        if t is None:
            raise argparse.ArgumentTypeError(f"not a time: {s}")
        return t


def _windows_arg(s: str | None):
    if not s:
        return None
    return [_pair(x) for x in s.split(";") if x.strip()]


def _target_arg(values, learn: bool = False, window=None):
    """The Target of --target-ip values, None without any, or False after printing the errors
    (the caller exits with 2)."""
    if not values:
        return None
    from .target import MESSAGES, Target, TargetError, split_items
    try:
        t = Target.parse([x for v in values for x in split_items(v)], window)
    except TargetError as e:
        for x in e.errors:
            print(f"--target-ip {x['item']!r}: {MESSAGES[x['code']]}", file=sys.stderr)
        return False
    if learn:
        print("--learn cannot be used with --target-ip: a targeted run never learns",
              file=sys.stderr)
        return False
    return t


def main(argv: Sequence[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m webprint.ir", description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("project", help="raw logs → IR (the SPL projection, in Python)")
    p.add_argument("logs", nargs="+")
    p.add_argument("--out", required=True)
    p.add_argument("--extras-out")
    p.add_argument("--window")
    p = sub.add_parser("records", help="IR → flat records (JSONL) for any webprint command")
    p.add_argument("ir", nargs="+")
    p.add_argument("--out", required=True)
    p.add_argument("--window")
    p = sub.add_parser("run", help="baseline → tune (apply) → detect → analyst on IR")
    p.add_argument("--config")
    p.add_argument("--baseline", nargs="+", help="the baseline IR (required unless --no-baseline)")
    p.add_argument("--live", nargs="+", required=True)
    p.add_argument("--baseline-window")
    p.add_argument("--baseline-sampled", metavar="FIELDS",
                   help="the baseline window was sampled by the browser's planner: "
                        "method=tiles;tile_s=..;budget_rows=..;est_rows=..;total_rows=..;"
                        "fraction_bp=..;min_bp=..;strata=C/P (the blocks are "
                        "--baseline-window); the state and report.sampling.baseline record it")
    p.add_argument("--baseline-days", action="store_true",
                   help="build the baseline in 6 h cells and merge them, as the browser builds a "
                        "Splunk baseline (0.1.9): the same state and report as the one-shot")
    p.add_argument("--cell-s", type=int, default=None, metavar="S",
                   help="with --baseline-days: the cell length in seconds (default 21600)")
    p.add_argument("--partials", metavar="DIR",
                   help="with --baseline-days: keep the built cells in DIR so a later run reuses "
                        "the unchanged ones (resume, the next day). The files hold entity IP "
                        "addresses: choose a private directory outside the repository")
    p.add_argument("--partials-ttl-h", type=float, default=None, metavar="H",
                   help="stored cells no run used for H hours are deleted (default 48)")
    p.add_argument("--live-window", help="a,b or several blocks a,b;c,d (epoch seconds or ISO "
                                         "times): live rows whose time is in any block")
    p.add_argument("--live-budget-rows", type=int, metavar="N",
                   help="the live window was sampled within N rows (the blocks of "
                        "--live-window are the browser plan's): report.sampling records it")
    p.add_argument("--no-tune", action="store_true", help="tune, but do not apply")
    p.add_argument("--no-detail", action="store_true",
                   help="detect without per-session detail (no results, 3 neighbours per "
                        "session): the browser's \"Analyse without detail\"")
    p.add_argument("--learn", action="store_true")
    p.add_argument("--report", required=True)
    p.add_argument("--results")
    p.add_argument("--tune-out")
    p.add_argument("--state")
    p.add_argument("--workers", type=int, default=1)
    p.add_argument("--canonical", action="store_true", help="write the canonical form")
    p.add_argument("--context-input", metavar="FILE",
                   help="a Splunk context input (ctx_input v1): feeds its guarded ip_intel "
                        "entries to WEB-031 and adds report.context")
    p.add_argument("--target-ip", action="append", metavar="IP|CIDR",
                   help="targeted detect of the live input (repeatable, commas allowed)")
    p.add_argument("--no-baseline", action="store_true",
                   help="analyse --target-ip from the live window alone: no baseline is built "
                        "or tuned (never with --baseline, --baseline-window, --no-tune, "
                        "--tune-out, --state or --learn)")
    p.add_argument("--progress", action="store_true",
                   help="WEBPRINT_PROGRESS lines on stderr (stdout and the report unchanged)")
    p.add_argument("--allowlist", action="append", default=[], metavar="FILE",
                   help="an IP allow-list (CSV, text or JSON; repeatable, merged in order): "
                        "applied after the analyst, as webprint detect --allowlist")
    p = sub.add_parser("canonical", help="a report (or any JSON) in canonical form")
    p.add_argument("file")
    sub.add_parser("macros", help="the text of default/macros.conf")
    sub.add_parser("schema", help="the text of ir_schema.json")
    p = sub.add_parser("demo", help="docs/demo/data")
    p.add_argument("--out", required=True)
    p.add_argument("--seed", type=int, default=7)
    p.add_argument("--days", type=int, default=10)
    p.add_argument("--workers", type=int, default=1)
    p.add_argument("--no-agw", action="store_true",
                   help="leave out the Application Gateway + ARTEX demo (<out>/agw)")
    p = sub.add_parser("fetch", help="pull IR slices through the Splunk REST export")
    p.add_argument("--url", required=True, help="splunkd, e.g. https://host:8089")
    p.add_argument("--earliest", required=True)
    p.add_argument("--latest", required=True)
    p.add_argument("--out", required=True)
    p.add_argument("--user", default=os.environ.get("SPLUNK_USER", "admin"))
    p.add_argument("--password-env", default="SPLUNK_PASSWORD")
    p.add_argument("--token-env", default="SPLUNK_TOKEN")
    p.add_argument("--insecure", action="store_true", help="do not verify the TLS certificate")
    p.add_argument("--slice", type=float, default=3600.0)
    p.add_argument("--pad", type=float, default=3600.0, help="seconds of _time around each slice (default 3600: one Event Hub body can span an hour)")
    p.add_argument("--no-extras", action="store_true")
    p.add_argument("--edge-pad", action="store_true",
                   help="pad only the window's edges: disjoint _time slices of [earliest - pad, latest + pad), "
                        "each keeping the whole window (the browser's job path, 0.1.8)")
    p.add_argument("--cells", action="store_true",
                   help="the browser's sliced baseline plan (0.1.9): the window in UTC 6 h cells, "
                        "each fetched with its own window clause; build with ir run --baseline-days")
    p.add_argument("--window-pushdown", action="store_true",
                   help="the web searches drop rows outside their window in Splunk (the SPL "
                        "window clause, 0.1.8): a superset of the rows kept, less transfer")
    p.add_argument("--inline-macros", action="store_true",
                   help="send the generated SPL instead of the app's macros")
    p.add_argument("--target-ip", action="append", metavar="IP|CIDR",
                   help="fetch only the web rows that may be this address or range's "
                        "(repeatable, commas allowed); extras are fetched in full")
    a = ap.parse_args(argv)

    if a.cmd == "project":
        w = _pair(a.window) if a.window else None
        counts = project_files(a.logs, a.out, a.extras_out, window=w)
        print(json.dumps(counts, sort_keys=True))
        return 0
    if a.cmd == "records":
        st: Counter = Counter()
        n = write_records(a.ir, a.out, window=_windows_arg(a.window), stats=st)
        print(json.dumps({"records": n, **st}, sort_keys=True))
        return 0
    if a.cmd == "run":
        lws = _windows_arg(a.live_window) or None
        if lws and len(lws) > 1 and a.target_ip:
            print("--target-ip takes one --live-window block", file=sys.stderr)
            return 2
        if a.live_budget_rows is not None and (not lws or a.target_ip or a.live_budget_rows <= 0):
            print("--live-budget-rows needs --live-window, a positive N and no --target-ip",
                  file=sys.stderr)
            return 2
        lw = lws[0] if lws and len(lws) == 1 else lws
        tgt = _target_arg(a.target_ip, a.learn, lw)
        if tgt is False:
            return 2
        if a.no_baseline:
            bad = [f for f, v in (("--baseline", a.baseline), ("--baseline-window",
                                                               a.baseline_window),
                                  ("--no-tune", a.no_tune), ("--tune-out", a.tune_out),
                                  ("--state", a.state), ("--learn", a.learn)) if v]
            if tgt is None or bad:
                print("--no-baseline needs --target-ip" if tgt is None else
                      f"--no-baseline cannot be used with {', '.join(bad)}", file=sys.stderr)
                return 2
        elif not a.baseline:
            print("--baseline is required unless --no-baseline", file=sys.stderr)
            return 2
        if (a.cell_s is not None or a.partials or a.partials_ttl_h is not None) \
                and not a.baseline_days:
            print("--cell-s, --partials and --partials-ttl-h need --baseline-days", file=sys.stderr)
            return 2
        if a.cell_s is not None and (a.cell_s < 900 or 21600 % a.cell_s or a.cell_s % 900):
            print("--cell-s must divide 21600 and be a multiple of 900", file=sys.stderr)
            return 2
        bsampled = None
        if a.baseline_sampled is not None:
            from . import budget
            try:
                if a.no_baseline or not a.baseline_window:
                    raise ValueError("needs --baseline and --baseline-window")
                bsampled = budget.parse_sampled(a.baseline_sampled, _windows_arg(a.baseline_window))
            except ValueError as e:
                print(f"--baseline-sampled: {e}", file=sys.stderr)
                return 2
        cfg = json.loads(Path(a.config).read_text(encoding="utf-8")) if a.config else {}
        allow = None
        if a.allowlist:
            from . import allowlist as AL
            try:
                allow, awarn = AL.load(a.allowlist)
            except AL.AllowlistError as e:
                print("\n".join(getattr(e, "lines", None) or [str(e)]), file=sys.stderr)
                return 2
            for w in awarn:
                print(f"warning: {w}", file=sys.stderr)
        ctx_in = None
        if a.context_input:
            from . import context
            try:
                ctx_in, warns = context.load_input(a.context_input)
            except (OSError, ValueError) as e:
                print(f"--context-input: {e}", file=sys.stderr)
                return 2
            for w in warns:
                print(f"warning: {w}", file=sys.stderr)
        prog = None
        if getattr(a, "progress", False):
            from .progress import stderr as _pstderr
            from .target import split_items, target_params
            # the validated CIDRs only, never the text as typed (an invalid target fails in run())
            prog = _pstderr("ir-run", {"source": "files", "files": len(a.live) + len(a.baseline or []),
                                       "target": target_params([x for v in a.target_ip for x in split_items(v)])
                                       if a.target_ip else None,
                                       "baseline": "none" if a.no_baseline else
                                       ("used" if a.target_ip else None)})
        try:
            res = run(cfg=cfg, baseline=a.baseline or [], live=a.live, context_input=ctx_in, prog=prog,
                      baseline_window=_windows_arg(a.baseline_window),
                      live_window=lw, live_budget_rows=a.live_budget_rows,
                      tune_apply=not a.no_tune, learn=a.learn, state_dir=a.state,
                      detail=not a.no_detail,
                      workers=a.workers, results_out=a.results, target=tgt,
                      use_baseline=not a.no_baseline, allowlist=allow,
                      baseline_sampled=bsampled, baseline_days=a.baseline_days,
                      cell_s=a.cell_s, partials=a.partials, partials_ttl_h=a.partials_ttl_h)
        except ValueError as e:
            if ctx_in is None:
                raise
            print(f"--context-input: {e}", file=sys.stderr)
            return 2
        rep = res["report"]
        if prog is not None:
            prog.finish(outcome={"sessions": rep.get("sessions"),
                                 "anomalies": len(rep.get("anomalies") or [])})
        if a.canonical:
            Path(a.report).write_text(canonical(rep), encoding="utf-8")
        else:
            jsonio.write_pretty(a.report, rep, ensure_ascii=False)
        if a.tune_out:
            Path(a.tune_out).write_text(json.dumps(res["tune"], indent=1, sort_keys=True) + "\n",
                                        encoding="utf-8")
        print(f"{rep.get('sessions', 0)} sessions, {len(rep.get('anomalies') or [])} anomalies; "
              f"report {a.report}")
        from . import budget as _budget
        line = _budget.sampled_line((rep.get("sampling") or {}).get("baseline"))
        if line:
            print(line)
        if ctx_in is not None:
            from . import context
            print(context.summary_line(rep))
        return 0
    if a.cmd == "canonical":
        sys.stdout.write(canonical(Path(a.file).read_text(encoding="utf-8")) + "\n")
        return 0
    if a.cmd == "macros":
        sys.stdout.write(macros_conf())
        return 0
    if a.cmd == "schema":
        sys.stdout.write(schema_json())
        return 0
    if a.cmd == "demo":
        m = demo(a.out, seed=a.seed, days=a.days, workers=a.workers)
        print(json.dumps(m["report"], sort_keys=True))
        if not a.no_agw:
            ma = demo_agw(Path(a.out) / "agw", workers=a.workers)
            print(json.dumps(ma["report"], sort_keys=True))
        return 0
    if a.cmd == "fetch":
        tgt = _target_arg(a.target_ip)
        if tgt is False:
            return 2
        tok = os.environ.get(a.token_env)
        if tok:
            auth = "Bearer " + tok
        else:
            pw = os.environ.get(a.password_env)
            if not pw:
                print(f"set {a.token_env} or {a.password_env}", file=sys.stderr)
                return 2
            auth = "Basic " + base64.b64encode(f"{a.user}:{pw}".encode()).decode()
        res = fetch(a.url, _ts(a.earliest), _ts(a.latest), a.out, auth=auth,
                    verify=not a.insecure, slice_s=a.slice, pad=a.pad, extras=not a.no_extras,
                    macros=spl() if a.inline_macros else None, target=tgt, edge_pad=a.edge_pad,
                    cells=a.cells,
                    window_pushdown=a.window_pushdown)
        print(json.dumps(res, sort_keys=True))
        return 0
    return 2


if __name__ == "__main__":
    sys.exit(main())
