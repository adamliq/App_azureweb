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
parser reads (``lastseg``: the last segment of a web ``resourceId``; ``headers``: the four kept request headers as ``[name, value]`` pairs; ``matches``:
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

from . import __version__, jsonio, parser
from .config import (APP_CRED_OPS, CATEGORY_ALIASES, EXTRA_CATEGORY_ALIASES, KV_READ_OPS,
                     PRIV_OPS, extra_category, web_category)

IR_VERSION = 1
NSLOTS = 29                                    # f00..f28: the widest category (afd) has 29
SLOT_NAMES = tuple(f"f{i:02d}" for i in range(NSLOTS))
HEADER = ("cat",) + SLOT_NAMES
SENTINEL = "~end"
DROP = "~drop"

WEB_CATS = ("afd", "waf", "apim", "app")
EXTRA_SOURCES = ("mde_proc", "kv", "aad_audit", "aad_signin", "graph")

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
            "csusername", "result", "computername", "sport", "webprintquerydigest"),
}
WEB_TYPES: dict[str, dict[str, str]] = {
    "afd": {"resourceid": "lastseg", "isreceivedfromclient": "bool"},
    "waf": {"resourceid": "lastseg", "details": "matches"},
    "apim": {"resourceid": "lastseg", "requestheaders": "headers", "lasterror": "lasterror"},
    "app": {"resourceid": "lastseg"},
}
# The record category written back by row_to_record (any spelling CATEGORY_ALIASES maps works).
CATEGORY_NAME = {"afd": "FrontDoorAccessLog", "waf": "FrontDoorWebApplicationFirewallLog",
                 "apim": "GatewayLogs", "app": "AppServiceHTTPLogs",
                 "mde_proc": "AdvancedHunting-DeviceProcessEvents", "kv": "AuditEvent",
                 "aad_audit": "AuditLogs", "aad_signin": "SignInLogs",
                 "graph": "MicrosoftGraphActivityLogs"}
# Log Analytics spellings the parser maps to a canonical field (parser._canon): exact names
# (TimeGenerated, _ResourceId) and the AzureDiagnostics type suffixes. A real key of the
# canonical name wins over these.
WEB_ALIASES = {"time": ("timegenerated",), "resourceid": ("_resourceid",)}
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
        _p("AccountName")),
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


def _reduce_headers(v) -> str:
    """The four kept request headers of an APIM header object (dict, JSON text, or a list of
    {name, value}) as [[name, value], ...] in their order; '' when none."""
    h = _maybe_json(v)
    pairs = []
    if isinstance(h, dict):
        for k, x in h.items():
            if type(k) is str and k.lower() in KEEP_HEADERS:
                pairs.append([k, x])
    elif isinstance(h, list):
        for d in h:
            if not isinstance(d, dict):
                continue
            n = _coalesce_get(d, "name", "Name")
            if type(n) is str and n.lower() in KEEP_HEADERS:
                pairs.append([n, _coalesce_get(d, "value", "Value")])
    return _compact(pairs) if pairs else ""


def _reduce_matches(v) -> str:
    d = _maybe_json(v)
    if not isinstance(d, dict):
        return ""
    return cell(_coalesce_get(d, "matches", "Matches"))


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


def _reduce_lastseg(v) -> str:
    """The last segment of a web resourceId (the parser keeps only that, lower-cased)."""
    c = cell(v)
    return c.rstrip("/").rsplit("/", 1)[-1] if c else ""


_REDUCERS = {"lastseg": _reduce_lastseg, "headers": _reduce_headers, "matches": _reduce_matches,
             "lasterror": _reduce_lasterror, "targets": _reduce_targets}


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


def extra_drop(src: str, vals: Sequence) -> str:
    """The counter SPL rejects an extra-source row under ('' to keep it): the string tests of
    extras._kv and extras._audit, on the projected values."""
    sl = EXTRA_SLOTS[src]
    idx = {x.name: i for i, x in enumerate(sl)}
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


def project_record(rec: dict) -> list[str] | None:
    """The Python reference of the SPL projection: [cat, f00, ..., f28] (strings), a ~drop row
    for an extra-source record SPL rejects, or None for a category the IR does not carry.
    Field lookup is the parser's own (case-insensitive, properties first, Log Analytics
    spellings), which the generated SPL reproduces with json_keys + mvfind."""
    if type(rec) is not dict:
        return None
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
        return out
    src = extra_category(raw) if raw else ""
    if not src:
        return None
    props = _x_props(rec)
    vals = []
    for slot in EXTRA_SLOTS[src]:
        v = _x_lookup(props if slot.level == "p" else rec, slot)
        vals.append(v)
    drop = extra_drop(src, vals)
    if drop:
        out = [DROP] + [cell(v) for v in vals[:N_TIME]] + [src, drop]
    else:
        out = [src]
        for slot, v in zip(EXTRA_SLOTS[src], vals):
            out.append(_REDUCERS[slot.type](v) if slot.type in _REDUCERS else cell(v))
    out.extend([""] * (NSLOTS + 1 - len(out)))
    return out


# ======================================================================= rows → records

_BOOLS = {"true": True, "false": False}


def _decode(t: str, s: str):
    if t == "lastseg":
        return s
    if t == "bool":
        return _BOOLS.get(s.lower(), s)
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
    sentinel and unknown codes."""
    cat = row[0] if row else ""
    if cat in WEB_TYPES:
        rec = {"category": CATEGORY_NAME[cat]}
        types = WEB_TYPES[cat]
        for i, f in enumerate(WEB_FIELDS[cat]):
            s = row[i + 1] if i + 1 < len(row) else ""
            if s:
                t = types.get(f)
                rec[f] = _decode(t, s) if t else s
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
             sentinel: bool = True) -> int:
    """Write IR rows (meta line, header, rows, sentinel); returns the number of data rows."""
    m = {"ir": IR_VERSION}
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
            fp.write(SENTINEL + "\n")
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
            stats: Counter | None = None, files: list[IrFile] | None = None
            ) -> Iterator[dict]:
    """IR files → flat records (section 4.3): window(s) [start, end) applied to the record time
    (rows whose time does not parse are kept), and so is the window a file's metadata names (a
    fetched slice: its _time range is padded, so neighbouring slices overlap). stats counts
    rows read, rows outside a window and unknown row codes."""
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
            if wins or own:
                t = row_time(row)
                if not in_windows(t, wins) or not in_windows(t, own):
                    if stats is not None:
                        stats["ir_outside_window"] += 1
                    continue
            rec = row_to_record(row)
            if rec is None:
                if stats is not None:
                    stats["ir_unknown_rows"] += 1
                continue
            yield rec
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
                  stats: Counter | None = None) -> int:
    """IR → JSONL of flat records (one per line, ASCII-escaped so lone surrogates survive),
    which every webprint command reads."""
    n = 0
    with open(out, "w", encoding="ascii") as fp:
        for rec in read_ir(ir_paths, window=window, stats=stats):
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


def spl() -> dict[str, str]:
    """Macro name → definition (section 6). Every definition is generated from the tables
    above; splunk/app/webprint/default/macros.conf is its text (macros_conf)."""
    m: dict[str, str] = {}
    m["webprint_index"] = "index=azure"
    m["webprint_sourcetype"] = 'sourcetype="mscs:azure:eventhub"'
    m["webprint_base"] = "`webprint_index` `webprint_sourcetype`"
    m["webprint_web_terms"] = _terms(CATEGORY_ALIASES)
    m["webprint_extra_terms"] = _terms(EXTRA_CATEGORY_ALIASES)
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
    t1 = _spl_case([('cat=="waf"', _spl_web_value("details")),
                    ('cat=="apim"', _spl_web_value("requestheaders"))])
    t2 = _spl_case([('cat=="apim"', _spl_web_value("lasterror"))])
    typed = (f"eval wp_t1={t1}, wp_t2={t2} "
             '| eval wp_hk=if(cat=="apim", json_array_to_mv(json_keys(wp_t1)), null()), '
             'wp_hl=if(cat=="apim" AND substr(ltrim(wp_t1), 1, 1)=="[", json_array_to_mv(wp_t1), '
             'null()) '
             f'| eval wp_hp=mvappend(mvmap(wp_hk, if({_SPL_HEADERS}, '
             'json_array(wp_hk, json_extract(wp_t1, wp_hk)), null())), '
             'mvmap(wp_hl, if(' + _spl_in('lower(coalesce(json_extract(wp_hl, "name"), '
                                          'json_extract(wp_hl, "Name")))', KEEP_HEADERS) +
             ', json_array(coalesce(json_extract(wp_hl, "name"), json_extract(wp_hl, "Name")), '
             'coalesce(json_extract(wp_hl, "value"), json_extract(wp_hl, "Value"))), null())))')

    def web_slot(cat: str, f: str) -> str:
        t = WEB_TYPES[cat].get(f)
        if t == "lastseg":
            return f'mvindex(split(rtrim({_spl_web_value(f)}, "/"), "/"), -1)'
        if t == "matches":
            return 'coalesce(json_extract(wp_t1, "matches"), json_extract(wp_t1, "Matches"))'
        if t == "headers":
            return 'if(isnull(wp_hp), null(), "[" . mvjoin(wp_hp, ",") . "]")'
        if t == "lasterror":
            return ('if(isnull(wp_t2), null(), json_object("reason", '
                    'coalesce(json_extract(wp_t2, "reason"), json_extract(wp_t2, "Reason")), '
                    '"source", coalesce(json_extract(wp_t2, "source"), '
                    'json_extract(wp_t2, "Source"))))')
        return _spl_web_value(f)

    slots = []
    for i in range(NSLOTS):
        br = [(f'cat=="{c}"', web_slot(c, WEB_FIELDS[c][i]))
              for c in WEB_CATS if i < len(WEB_FIELDS[c])]
        slots.append(f"{SLOT_NAMES[i]}={_spl_case(br)}")
    table = "table " + " ".join(HEADER)
    tail = (f'| {table} | append [| makeresults | eval cat="{SENTINEL}" | table cat]')
    m["webprint_ir_web"] = ("`webprint_base` `webprint_web_terms` | `webprint_records` "
                            f"| {pre} | {typed} | eval " + ", ".join(slots) + f" {tail}")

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
    drop = ('eval wp_drop=case('
            f'cat=="kv" AND isnull(mvfind(upper(trim(coalesce({_spl_x_value(kv["resourceId"])}, ""))), '
            '"/VAULTS/")), "extras_rejected_kv_resource", '
            f'cat=="kv" AND NOT {_spl_in("lower(trim(coalesce(" + _spl_x_value(kv["operationName"]) + ", \"\")))", _KV_READ_LOWER)}, '
            '"extras_rejected_kv_op", '
            'cat=="aad_audit" AND NOT ' + _spl_in(
                f'replace(lower(coalesce(nullif(trim({_spl_x_value(au["activityDisplayName"])}), ""), '
                f'trim({_spl_x_value(au["operationName"])}), "")), {endash}, "-")', _AUDIT_LOWER) +
            ', "extras_rejected_audit_op")')

    def x_slot(slot: Slot) -> str:
        v = _spl_x_value(slot)
        if slot.type == "targets":       # wp_tr: the first four targets (evaluated before)
            return 'if(isnull(wp_tr), null(), "[" . mvjoin(wp_tr, ",") . "]")'
        return v

    tslot = next(x for x in EXTRA_SLOTS["aad_audit"] if x.type == "targets")
    xtr = (f'eval wp_tr=if(cat=="aad_audit" AND isnull(wp_drop), '
           f'mvindex(json_array_to_mv({_spl_x_value(tslot)}, true()), 0, 3), null())')
    xslots = []
    for i in range(NSLOTS):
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
    m["webprint_ir_extras"] = (
        "`webprint_base` `webprint_extra_terms` | `webprint_records` "
        f"| {xpre} | {drop} | {xtr} | eval " + ", ".join(xslots) +
        f' | eval cat=if(isnull(wp_drop), cat, "{DROP}") {tail}')
    m["webprint_census"] = "tstats count where `webprint_base` by _time span=1h"   # run as "| `webprint_census`"
    m["webprint_skew"] = (
        "`webprint_base` `webprint_web_terms` | `webprint_records` | head 5000 "
        '| eval wp_t=coalesce(json_extract(wp_rec, "time"), json_extract(wp_rec, "TimeGenerated"), '
        'json_extract(json_extract(wp_rec, "properties"), "time")) '
        '| eval lag=_time - strptime(substr(wp_t, 1, 19), "%Y-%m-%dT%H:%M:%S") '
        "| stats count p1(lag) as p01 p99(lag) as p99 max(lag) as max min(lag) as min")
    return m


def macros_conf() -> str:
    """The text of splunk/app/webprint/default/macros.conf (generated; do not edit)."""
    lines = ["# Generated by `python -m webprint.ir macros` from webprint/ir.py; do not edit.",
             "# Repoint the app by editing webprint_index and webprint_sourcetype",
             "# (Settings > Advanced search > Search macros).", ""]
    for name, d in spl().items():
        lines.append(f"[{name}]")
        lines.append(f"definition = {d}")
        lines.append("iseval = 0")
        lines.append("")
    return "\n".join(lines)


def schema() -> dict:
    """The IR tables as JSON for the browser (splunk/ui/src/engine/ir_schema.json)."""
    return {
        "ir": IR_VERSION, "slots": NSLOTS, "header": list(HEADER), "sentinel": SENTINEL,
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
            "lastseg": "the last segment of the resourceId (the parser keeps no more); text",
            "bool": "'true'/'false' in any case become booleans; other text stays text",
            "json": "JSON text, parsed",
            "matches": "the WAF details.matches array; decoded as {\"matches\": value}",
            "headers": "[[name, value], ...] of the kept headers; decoded as an object, "
                       "first spelling of a name wins",
            "lasterror": "{\"reason\", \"source\"} of APIM lastError",
            "targets": "the first four Entra audit targets (JSON array), as they are"},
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
                       "kept": [i for i, r in enumerate(rows) if in_windows(row_time(r), [win])]}}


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
        live_window: tuple[float, float] | None = None, tune_apply: bool = True,
        learn: bool = False, detail: bool = True, state_dir: str | Path | None = None,
        workers: int = 1, results_out: str | Path | None = None, prog=None) -> dict:
    """The browser's default flow in Python, exactly as the CLI runs it: `webprint baseline`
    on the baseline IR, `webprint tune --apply` (or tune only), `webprint detect --detail`
    with the heuristic analyst on the live IR. Returns {"report", "tune", "ir": counters}.
    The state directory, when given, keeps the saved state."""
    from .analyst import analyse_all
    from .config import Config
    from .engine import State, aggs_from_paths, build_baseline, detect, tune
    cfg = _load_cfg(cfg)
    tmp = Path(tempfile.mkdtemp(prefix="webprint-ir-"))
    try:
        sdir = Path(state_dir) if state_dir else tmp / "state"
        if sdir.exists() and any(sdir.iterdir()):
            shutil.rmtree(sdir)
        irstats: Counter = Counter()
        bfile, lfile = tmp / "baseline.jsonl", tmp / "live.jsonl"
        write_records(baseline, bfile, window=baseline_window, stats=irstats)
        lstats: Counter = Counter()
        write_records(live, lfile, window=live_window, stats=lstats)
        # webprint baseline --config C (execution flags only change speed)
        bcfg = Config.from_dict(cfg.to_dict())
        bcfg.workers = workers
        with aggs_from_paths([bfile], bcfg, purpose="baseline", prog=prog) as r:
            if r.sessions == 0:
                raise RuntimeError("no sessions to build a baseline from")
            st = build_baseline(r, bcfg, prog)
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
        dout = Path(results_out) if results_out else tmp / "report.results.jsonl"
        with aggs_from_paths([lfile], st.cfg, prog=prog) as r:
            report = detect(r, st, learn=learn, detail=detail, detail_out=dout, prog=prog)
        analyse_all(report, "heuristic", None, campaign_min_keys=st.cfg.campaign_min_keys)
        if learn or st.patterns_changed:
            st.save(sdir)
        results = None
        if report.get("results_file") and not results_out:
            results = [json.loads(x) for x in dout.read_text(encoding="utf-8").splitlines()
                       if x.strip()]
        return {"report": report, "tune": tres, "results": results,
                "ir": {"baseline": dict(sorted(irstats.items())),
                       "live": dict(sorted(lstats.items()))}}
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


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
        with open(rpath, "wb") as raw:
            with gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0) as gz:
                gz.write(canon.encode("utf-8"))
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
        }
        (out / "manifest.json").write_text(json.dumps(manifest, indent=1, sort_keys=True) + "\n",
                                           encoding="utf-8")
        return manifest
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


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
          extras: bool = True, tries: int = 3, macros: dict | None = None) -> dict:
    """Pull the IR of [earliest, latest) through the REST export, one slice at a time (each
    padded by `pad` seconds of _time, the record-time window applied by the readers), with the
    sentinel checked and an incomplete slice retried. Writes <out>/web-<i>.wpir.csv(.gz) and
    extras-<i>.wpir.csv. The searches use the app's macros (run in the app's namespace), or,
    when `macros` is given, the generated definitions inlined."""
    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    kinds = [("web", "webprint_ir_web")] + ([("extras", "webprint_ir_extras")] if extras else [])
    written = []
    t = float(earliest)
    i = 0
    while t < latest:
        hi = min(float(latest), t + slice_s)
        for kind, macro in kinds:
            search = expand_macros(f"`{macro}`", macros) if macros is not None else f"`{macro}`"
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
            with open(p, "w", encoding="utf-8", errors="surrogatepass", newline="") as fp:
                fp.write("#wp " + json.dumps(meta, sort_keys=True, separators=(",", ":")) + "\n")
                fp.write(text)
            written.append(str(p))
        t = hi
        i += 1
    return {"files": written}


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
    p.add_argument("--baseline", nargs="+", required=True)
    p.add_argument("--live", nargs="+", required=True)
    p.add_argument("--baseline-window")
    p.add_argument("--live-window")
    p.add_argument("--no-tune", action="store_true", help="tune, but do not apply")
    p.add_argument("--learn", action="store_true")
    p.add_argument("--report", required=True)
    p.add_argument("--results")
    p.add_argument("--tune-out")
    p.add_argument("--state")
    p.add_argument("--workers", type=int, default=1)
    p.add_argument("--canonical", action="store_true", help="write the canonical form")
    p = sub.add_parser("canonical", help="a report (or any JSON) in canonical form")
    p.add_argument("file")
    sub.add_parser("macros", help="the text of default/macros.conf")
    sub.add_parser("schema", help="the text of ir_schema.json")
    p = sub.add_parser("demo", help="docs/demo/data")
    p.add_argument("--out", required=True)
    p.add_argument("--seed", type=int, default=7)
    p.add_argument("--days", type=int, default=10)
    p.add_argument("--workers", type=int, default=1)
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
    p.add_argument("--inline-macros", action="store_true",
                   help="send the generated SPL instead of the app's macros")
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
        cfg = json.loads(Path(a.config).read_text(encoding="utf-8")) if a.config else {}
        res = run(cfg=cfg, baseline=a.baseline, live=a.live,
                  baseline_window=_windows_arg(a.baseline_window),
                  live_window=(_pair(a.live_window) if a.live_window else None),
                  tune_apply=not a.no_tune, learn=a.learn, state_dir=a.state,
                  workers=a.workers, results_out=a.results)
        rep = res["report"]
        if a.canonical:
            Path(a.report).write_text(canonical(rep), encoding="utf-8")
        else:
            jsonio.write_pretty(a.report, rep, ensure_ascii=False)
        if a.tune_out:
            Path(a.tune_out).write_text(json.dumps(res["tune"], indent=1, sort_keys=True) + "\n",
                                        encoding="utf-8")
        print(f"{rep.get('sessions', 0)} sessions, {len(rep.get('anomalies') or [])} anomalies; "
              f"report {a.report}")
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
        return 0
    if a.cmd == "fetch":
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
                    macros=spl() if a.inline_macros else None)
        print(json.dumps(res, sort_keys=True))
        return 0
    return 2


if __name__ == "__main__":
    sys.exit(main())
