"""Azure web diagnostic records -> WebRequest / WafHit (and, for extra sources, ExtraEvent).

Diagnostic settings deliver the web categories (Front Door access and WAF, API Management,
App Service, and since 0.1.7 Application Gateway access and firewall logs) to Event Hub in
several shapes, and the parser accepts all of them:

* bodies: ``{"records": [...]}`` (what Event Hub carries), ``{"value": [...]}``, a bare JSON
  array (the user's sample), a single record, or NDJSON;
* files: ``.json`` (a top-level array streamed element by element; NDJSON, as Azure Monitor's
  storage archive writes PT1H.json, streamed and split by line like ``.jsonl``; only a single
  multi-line object is loaded whole), ``.jsonl`` / ``.ndjson`` / anything else (one body or record per line), and ``.gz``
  of either;
* records: ``properties`` as a dict, as a JSON *string* (some shippers), or missing (a flat
  record, as Log Analytics exports write it); keys in any case (``clientIp`` / ``clientIP`` /
  ``ClientIp``), properties winning over the top level, which is how both API Management shapes
  (the native camelCase one with top-level ``callerIpAddress``/``correlationId``/``durationMs``
  and the PascalCase Log Analytics one) read through one mapping.

The record is read once, through a key-shape map (``_plan``): records of one category from one
diagnostic setting have the same keys, so the case-insensitive lookup is resolved once per
shape and a record costs a list of ``dict.get`` calls, never a lower-cased copy.

Secrets and personal data never enter a WebRequest: bodies, cookies, subscription keys, query
values, every header but four, and APIM's LastErrorMessage are simply not read; WAF match values
are masked; path segments that look like an email or a base64 blob are replaced by their
placeholder. ``redact_record`` applies the same rules to a raw record for the Event Hub sink.

Hot path rules (DESIGN.md section 2.4): cheap rejects first, cached pure helpers, interned
strings, NamedTuples built once per record.
"""
from __future__ import annotations

import hashlib
import ipaddress
import re
import sys
from collections import Counter
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path
from typing import TYPE_CHECKING, Iterable, Iterator, NamedTuple, Union

from . import cisa, jsonio
from .config import (AGW_CATS, NetClassifier, extra_category, strip_ip_port, ua_family,
                     ua_family_not_probe, w3c_ua, web_category)
from .sketch import hash32
from .route import (FLAG_BIT, FLAGS, PAYLOAD_KINDS, api_route, classify, normalise_path,  # noqa: F401
                    payload_shape3, payload_shape4, query_keys, query_pollution, redact_query, redact_raw_path, redact_url, redacted_path,
                    split_url, strip_port, template, payload_kinds)
from .marks import gate, web_marks
from .waf import (MAX_MATCH_VARS, WafHit, WafVerdict, agw_action, agw_rule, normalise_action,
                  normalise_mode, parse_rule_name, redact_match_value)

if TYPE_CHECKING:  # pragma: no cover
    from .config import Config
    from .extras import ExtraEvent

_intern = sys.intern

TIME_CACHE = 8192        # 'YYYY-mm-ddTHH:MM:SS' prefixes -> epoch seconds
SHAPE_CACHE = 1024       # key shapes (one per category per diagnostic setting, in practice)
SMALL_CACHE = 4096       # resource ids, versions, TLS strings
MAX_UA = 512
MAX_MATCH_NAME = 100
MAX_XFF = 512

B_STATIC = FLAG_BIT["static"]
B_HOSTILE = FLAG_BIT["hostile"]
B_ALLOW = FLAG_BIT["allow"]
B_SNI = FLAG_BIT["sni_mismatch"]
B_SHIELD = FLAG_BIT["edge_shield"]
B_PROBE = FLAG_BIT["health_probe"]
B_XFF = FLAG_BIT["xff_spoof"]

# Placeholders meaning "no value" in Azure logs.
_MISSING = frozenset({"", "-", "N/A", "n/a", "null", "None"})


# ------------------------------------------------------------------------------ WebRequest

class WebRequest(NamedTuple):
    """One normalised request (DESIGN.md section 5.3). A NamedTuple: as small as a tuple,
    attribute access in C, and a plain tuple for marshal through wire()."""
    id: str
    category: str
    ts: float
    resource: str = ""
    host: str = ""
    method: str = ""
    path: str = ""
    route: str = ""
    query_keys: tuple = ()
    ids: tuple = ()
    status: int = 0
    sub_status: str = ""
    error: str = ""
    error_source: str = ""
    backend_status: Union[int, None] = None
    bytes_in: int = 0
    bytes_out: int = 0
    latency_ms: float = 0.0
    ua: str = ""
    ua_family: str = "none"
    client_ip: str = ""
    socket_ip: str = ""
    xff: str = ""
    tracking_ref: str = ""      # AFD/WAF trackingReference; APIM: the X-Azure-Ref header
    ref: str = ""
    corr: str = ""
    origin_forwarded: bool = False
    origin_status: Union[int, None] = None
    cache: str = ""
    http_version: str = ""
    tls: str = ""
    ja4: str = ""
    sni: str = ""
    result: str = ""
    pop: str = ""
    referer_host: str = ""
    api: str = ""
    operation: str = ""
    subscription: str = ""
    product: str = ""
    user: str = ""
    backend_host: str = ""
    backend_path: str = ""
    computer: str = ""
    waf: Union[WafVerdict, None] = None
    flags: int = 0
    sensitive: str = ""
    asn: int = 0
    country: str = ""
    threat: str = ""
    resource_id: str = ""       # the whole resourceId, lower-cased (<= RID_MAX, else the last
                                #   segment); `resource` is its last segment (DESIGN.md 25.5)
    origin_rid: str = ""        # "<apim|app>|<resourceId>" of the backend request a join tied
                                #   to this front request (correlate joins 2, 3 and 5; 25.5)
    ioc: str = ""               # CISA rule indicator ids: "<id>[@a|@c];..." sorted by id
                                #   number (the record's slot merged with the engine's IP
                                #   roles, cisa.merge; DESIGN.md 26.3)
    origin_rid2: str = ""       # the App Service an exactly joined APIM row reached, on its
                                #   Front Door row (correlate, DESIGN.md 27.3)
    pshape: int = 0             # payload shape hashes of the query's class strings, computed
    penc: int = 0               #   before redaction (route.payload_shape; DESIGN.md 30); 0 = none
    waf_mode: str = ""          # Application Gateway access rows: the logged WAFMode
                                #   ("detection" | "prevention" | ""), read by the join (correlate)
    # traffic and payload features computed before redaction (design 0.1.7 sections 4, 5):
    # integers only, never a value
    qpol: int = 0               # repeated query parameter names (route.query_pollution)
    hset: int = 0               # hash of the sorted request-header names (APIM), 0 = none
    hpres: int = 0              # expected headers present (HPRES_BITS) + source bits 13-15
    pstat: int = 0              # payload entropy / repetitiveness (route.payload_shape4)
    marks: str = ""             # ARTEX-style worker IDs / name tokens taken before redaction
                                #   (marks.web_marks; design 0.1.7 sections 6, 7): tokens only

    @property
    def status_class(self) -> str:
        s = self.status
        if not s:
            return "0"
        c = s // 100
        return _STATUS_CLASS[c] if 0 < c < 6 else _intern(f"{c}xx")

    @property
    def ok(self) -> bool:
        return 200 <= self.status < 400 and not (self.waf is not None and self.waf.blocked)

    @property
    def static(self) -> bool:
        return bool(self.flags & B_STATIC)

    @property
    def hostile(self) -> bool:
        return bool(self.flags & B_HOSTILE)

    @property
    def best_ip(self) -> str:
        """Front Door's socket IP, else a trusted forwarded address (never one flagged
        xff_spoof), else the logged client IP."""
        return self.socket_ip or (self.xff if not self.flags & B_XFF else "") or self.client_ip

    def has(self, flag: str) -> bool:
        return bool(self.flags & FLAG_BIT[flag])

    def flag_names(self) -> tuple[str, ...]:
        names = [n for n in FLAGS if self.flags & FLAG_BIT[n]]
        if self.sensitive:
            names.append(f"sensitive:{self.sensitive}")
        return tuple(sorted(names))


_STATUS_CLASS = ("0", "1xx", "2xx", "3xx", "4xx", "5xx")
_WAF_INDEX = WebRequest._fields.index("waf")
_N_FIELDS = len(WebRequest._fields)

Item = Union[WebRequest, WafHit, "ExtraEvent"]


# ------------------------------------------------------------------------------------- time

_EPOCH: dict[str, int] = {}
_DIM = (0, 31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31)


def _days_from_civil(y: int, m: int, d: int) -> int:
    """Days since 1970-01-01 of a proleptic Gregorian date (Howard Hinnant's algorithm)."""
    y -= m <= 2
    era = (y if y >= 0 else y - 399) // 400
    yoe = y - era * 400
    doy = (153 * (m + (-3 if m > 2 else 9)) + 2) // 5 + d - 1
    doe = yoe * 365 + yoe // 4 - yoe // 100 + doy
    return era * 146097 + doe - 719468


def _slow_time(s: str) -> float | None:
    """The reference semantics (entraprint's parse_time): fractions cut to 6 digits, Z or an
    offset, naive = UTC; anything fromisoformat rejects is None."""
    i = s.find(".", 19)
    if i >= 0:
        j = i + 1
        while j < len(s) and s[j].isdigit():
            j += 1
        if j - i - 1 > 6:
            s = s[:i + 7] + s[j:]
    s = s.replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(s)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.timestamp()


def parse_time(s: str | None) -> float | None:
    """ISO-8601 with up to 7 fractional digits, Z or +hh:mm, naive = UTC -> epoch seconds.

    No datetime work per record: the 'YYYY-mm-ddTHH:MM:SS' prefix is looked up in a dict of
    epoch seconds (TIME_CACHE entries, cleared when full), a miss is computed with a
    days-from-civil formula, and the fraction and offset are applied in integer microseconds,
    which is bit-identical to datetime.timestamp() on the same string (it also divides integer
    microseconds by 10**6). Anything else goes to the datetime path."""
    if not s or type(s) is not str:
        return None
    if len(s) < 19 or s[4] != "-" or s[7] != "-" or s[10] not in "T " or s[13] != ":" \
            or s[16] != ":":
        return _slow_time(s.strip())
    head = s[:19]
    epoch = _EPOCH.get(head)
    if epoch is None:
        digits = head[0:4] + head[5:7] + head[8:10] + head[11:13] + head[14:16] + head[17:19]
        if not (digits.isdigit() and digits.isascii()):
            return _slow_time(s.strip())
        y, mo, d = int(head[0:4]), int(head[5:7]), int(head[8:10])
        hh, mi, ss = int(head[11:13]), int(head[14:16]), int(head[17:19])
        leap = mo == 2 and (y % 4 == 0 and (y % 100 != 0 or y % 400 == 0))
        if not (1 <= mo <= 12 and 1 <= d <= _DIM[mo] + leap and hh < 24 and mi < 60 and ss < 60
                and y >= 1):
            return _slow_time(s.strip())
        epoch = _days_from_civil(y, mo, d) * 86400 + hh * 3600 + mi * 60 + ss
        if len(_EPOCH) >= TIME_CACHE:
            _EPOCH.clear()
        _EPOCH[head] = epoch
    n = len(s)
    if n == 19:
        return float(epoch)
    i = 19
    micros = 0
    if s[19] == ".":
        j = 20
        while j < n and "0" <= s[j] <= "9":
            j += 1
        if j == 20:
            return _slow_time(s.strip())
        frac = s[20:min(j, 26)]
        micros = int(frac) * _POW10[6 - len(frac)]
        i = j
    if i == n:
        offset = 0
    elif s[i] == "Z" and i + 1 == n:
        offset = 0
    elif i + 6 == n and s[i] in "+-" and s[i + 3] == ":" and s[i + 1:i + 3].isdigit() \
            and s[i + 4:i + 6].isdigit() and s[i + 1:i + 6].isascii():
        offset = int(s[i + 1:i + 3]) * 3600 + int(s[i + 4:i + 6]) * 60
        if offset >= 86400:
            return None
        if s[i] == "-":
            offset = -offset
    else:
        return _slow_time(s.strip())
    return ((epoch - offset) * 1_000_000 + micros) / 1_000_000


_POW10 = (1, 10, 100, 1000, 10_000, 100_000, 1_000_000)


# ---------------------------------------------------------------------------- value coercion

def _int(v, default: int = 0) -> int:
    """'403' -> 403; '-', '', 'N/A', None -> default (num() of section 5.6)."""
    t = type(v)
    if t is int:
        return v
    if t is str:
        if v in _MISSING:
            return default
        try:
            return int(v)
        except ValueError:
            try:
                return int(float(v))
            except (ValueError, OverflowError):
                return default
    if t is float:
        return int(v) if v == v and abs(v) < 1e18 else default
    return default


def _float(v, default: float = 0.0) -> float:
    t = type(v)
    if t is float:
        return v if v == v else default
    if t is int:
        return float(v)
    if t is str:
        if v in _MISSING:
            return default
        try:
            f = float(v)
            return f if f == f else default
        except ValueError:
            return default
    return default


def _str(v) -> str:
    """A field as a string; placeholders and non-scalars -> ''."""
    if v is None:
        return ""
    t = type(v)
    if t is str:
        return "" if v in _MISSING else v
    if t is int or t is float:
        return str(v)
    return ""


@lru_cache(maxsize=SMALL_CACHE)
def _resource(rid: str) -> str:
    """Lower-case last segment of a resourceId (profile, APIM service or site)."""
    return _intern(rid.rstrip("/").rsplit("/", 1)[-1].lower()) if rid else ""


RID_MAX = 512        # a longer resourceId keeps only its last segment (untrusted text)


@lru_cache(maxsize=SMALL_CACHE)
def _resource_id(rid: str) -> str:
    """The whole resourceId lower-cased (DESIGN.md 25.5); its last segment when longer than
    RID_MAX, so `_resource(_resource_id(x)) == _resource(x)` always holds. The IR carries this
    lower-cased id; an IR file of version 1 carries only the last segment, which reads back as
    an id with no parts."""
    if not rid:
        return ""
    low = rid.lower()
    return _intern(low) if len(low) <= RID_MAX else _resource(rid)


_RID_PARTS = ("subscription", "resource_group", "provider", "name")


@lru_cache(maxsize=SMALL_CACHE)
def _parse_rid(rid: str) -> tuple:
    s = rid.strip() if type(rid) is str else ""
    sub = rg = prov = name = None
    if s.startswith("/") and len(s) <= RID_MAX:
        p = s[1:].rstrip("/").split("/")
        if len(p) >= 2 and p[0].lower() == "subscriptions" and p[1]:
            sub = p[1].lower()
            if len(p) >= 4 and p[2].lower() == "resourcegroups" and p[3]:
                rg = p[3].lower()
                if (len(p) >= 8 and p[4].lower() == "providers" and p[5] and p[6]
                        and p[7]):
                    prov, name = f"{p[5]}/{p[6]}".lower(), p[7].lower()
    return sub, rg, prov, name


def parse_resource_id(rid: str) -> dict:
    """{subscription, resource_group, provider, name} of an Azure resourceId, lower-cased
    (DESIGN.md 25.5): "/subscriptions/<s>/resourceGroups/<g>/providers/<ns>/<type>/<name>[/..]"
    gives provider "<ns>/<type>" and the top-level resource's name (segments after it, such as
    an App Service slot, are ignored). Each part is None when the id does not reach it
    well-formed (missing, a bare last segment, an empty segment, longer than RID_MAX); never
    raises."""
    return dict(zip(_RID_PARTS, _parse_rid(rid if type(rid) is str else "")))


@lru_cache(maxsize=SMALL_CACHE)
def _upper(s: str) -> str:
    return _intern(s.strip().upper())


@lru_cache(maxsize=SMALL_CACHE)
def _lower(s: str) -> str:
    return _intern(s.strip().lower())


@lru_cache(maxsize=SMALL_CACHE)
def _istr(s: str) -> str:
    return _intern(s.strip())


@lru_cache(maxsize=SMALL_CACHE)
def http_version(v: str) -> str:
    """'HTTP/1.1' -> '1.1', '2' / 'HTTP/2.0' -> '2.0', '3.0' -> '3'."""
    s = v.strip().upper()
    if s.startswith("HTTP/"):
        s = s[5:]
    if s in ("2", "2.0"):
        return "2.0"
    if s in ("3", "3.0"):
        return "3"
    if s in ("1", "1.0"):
        return "1.0"
    return _intern(s)


@lru_cache(maxsize=SMALL_CACHE)
def tls_version(v: str) -> str:
    """'TLS 1.2' / 'TLSv1.2' / '1.2' / 'Tls12' -> '1.2'; '' when no version is present."""
    ds = [c for c in v if c.isdigit()]
    if len(ds) >= 2:
        return _intern(f"{ds[0]}.{ds[1]}")
    if len(ds) == 1:
        return _intern(f"{ds[0]}.0")
    return ""


def _sha(*fields) -> str:
    """sha1 of the fields joined by \\x1f, hex, first 20 characters (fallback dedup keys)."""
    return hashlib.sha1("\x1f".join(str(v) for v in fields).encode("utf-8", "replace")
                        ).hexdigest()[:20]


def _xff_chain(xff) -> str:
    """An X-Forwarded-For header as logged (bounded): correlate.premark decides which hop, if
    any, can be trusted, which needs the whole chain and the configured proxies."""
    return xff.strip()[:MAX_XFF] if type(xff) is str and xff else ""


def _first_hop(xff: str) -> str:
    return strip_ip_port(xff.split(",", 1)[0]) if xff else ""


# ------------------------------------------------------------------------------ key shapes

# Canonical (lower-case) fields read per category, in the order the normalisers unpack them.
# The query digest redact_record stores for a record whose id has to be computed from its
# content (no trackingReference / correlationId): the query values that make two requests
# distinct are removed by redaction, their digest is not, so the id survives the sink.
QDIGEST = "webprintquerydigest"
QDIGEST_KEY = "webprintQueryDigest"

_FIELDS: dict[str, tuple[str, ...]] = {
    "afd": ("time", "resourceid", "trackingreference", "httpmethod", "httpversion", "requesturi",
            "hostname", "requestbytes", "responsebytes", "useragent", "clientip", "socketip",
            "timetaken", "securityprotocol", "sslja4", "sni", "httpstatuscode",
            "httpstatusdetails", "pop", "cachestatus", "errorinfo", "result", "originurl",
            "originname", "backendhostname", "referer", "referrer", "isreceivedfromclient"),
    "waf": ("time", "resourceid", "trackingreference", "clientip", "socketip", "requesturi",
            "host", "policy", "policymode", "rulename", "action", "details"),
    "apim": ("time", "resourceid", "method", "url", "responsecode", "backendresponsecode",
             "requestsize", "responsesize", "durationms", "totaltime", "apiid", "operationid",
             "apimsubscriptionid", "productid", "userid", "backendurl", "cache",
             "clienttlsversion", "clientprotocol", "calleripaddress", "requestheaders",
             "lasterror", "lasterrorreason", "lasterrorsource", "correlationid"),
    "app": ("time", "resourceid", "cip", "cshost", "csmethod", "csuristem", "csuriquery",
            "scstatus", "scsubstatus", "timetaken", "csbytes", "scbytes", "useragent", "referer",
            "csusername", "result", "computername", "sport", "cookie", QDIGEST),
    # Application Gateway access log (design 0.1.7 section 3.2): Event Hub / AzureDiagnostics
    # ApplicationGatewayAccessLog and the Log Analytics table AGWAccessLogs
    "agw": ("time", "resourceid", "transactionid", "httpmethod", "httpversion", "requesturi",
            "requestquery", "originalrequesturiwithargs", "host", "originalhost", "useragent",
            "clientip", "httpstatus", "serverstatus", "receivedbytes", "sentbytes", "timetaken",
            "sslprotocol", "ja4fingerprint", "error_info", "errorinfo", "wafmode", "wafpolicyid",
            "serverrouted", "instanceid", "listenername", QDIGEST),
    # Application Gateway firewall log (3.3): ApplicationGatewayFirewallLog / AGWFirewallLogs.
    # message is never read (it quotes the matched value, review R8); the matched data is
    # read only to be redacted here
    "agwf": ("time", "resourceid", "transactionid", "clientip", "requesturi", "hostname",
             "policyid", "policyscope", "rulesettype", "rulesetversion", "ruleid", "rulegroup",
             "action", "details", "detaileddata", "details_data", QDIGEST),
}
_FIELDS["afd"] += (QDIGEST,)
_FIELDS["apim"] += (QDIGEST,)

# Log Analytics spellings of the same fields: resource-specific tables write TimeGenerated and
# _ResourceId; AzureDiagnostics adds a type suffix to every column (clientIp_s, timeTaken_d).
_LA_ALIASES = {"timegenerated": "time", "_resourceid": "resourceid",
               "timestamp": "time"}     # Application Gateway's Event Hub shape (timeStamp)
_LA_SUFFIXES = ("_s", "_d", "_b", "_g")


def _canon(kl: str) -> str:
    """A lower-cased key -> the canonical field it can stand for ('' when only itself)."""
    a = _LA_ALIASES.get(kl)
    if a is not None:
        return a
    if len(kl) > 3 and kl[-2:] in _LA_SUFFIXES:
        return kl[:-2]
    return ""


def _level_map(keys: tuple) -> dict[str, str]:
    """lower-case -> actual key; the first spelling wins when a level has two (errorInfo and
    ErrorInfo in one record)."""
    m: dict[str, str] = {}
    alias: dict[str, str] = {}
    for k in keys:
        if type(k) is str:
            kl = k.lower()
            m.setdefault(kl, k)
            c = _canon(kl)
            if c:
                alias.setdefault(c, k)
    for c, k in alias.items():       # a real key of that name wins over an alias
        m.setdefault(c, k)
    return m


@lru_cache(maxsize=SHAPE_CACHE)
def _shape(top: tuple, props: tuple) -> dict[str, tuple[str | None, str | None]]:
    """{canonical field: (key in properties or None, key at the top level or None)}. Reads try
    properties first and fall back to the top level when the property is missing or null."""
    tm, pm = _level_map(top), _level_map(props)
    return {k: (pm.get(k), tm.get(k)) for k in tm.keys() | pm.keys()}


@lru_cache(maxsize=SHAPE_CACHE)
def _plan(cat: str, top: tuple, props: tuple) -> tuple[tuple[str | None, str | None], ...]:
    """The shape map laid out in the order of _FIELDS[cat]."""
    shp = _shape(top, props)
    return tuple(shp.get(f, (None, None)) for f in _FIELDS[cat])


_ABSENT = "\x00absent"          # a key no record has: props.get(_ABSENT) is None


@lru_cache(maxsize=SHAPE_CACHE)
def _fast_plan(cat: str, top: tuple, props: tuple) -> tuple[tuple[str, ...], tuple]:
    """_plan as (property key of every field, _ABSENT when none; (field index, top-level key)
    of the fields that have a top-level key to fall back to)."""
    plan = _plan(cat, top, props)
    return (tuple(pk if pk is not None else _ABSENT for pk, _ in plan),
            tuple((i, tk) for i, (_, tk) in enumerate(plan) if tk is not None))


def _read(cat: str, rec: dict, props: dict) -> list:
    """The values of _FIELDS[cat], case-insensitively, properties first (one C-level map over
    the property keys, then the few top-level fallbacks)."""
    if props is rec:
        pkeys, fall = _fast_plan(cat, (), tuple(props))
        return list(map(props.get, pkeys))
    pkeys, fall = _fast_plan(cat, tuple(rec), tuple(props))
    vals = list(map(props.get, pkeys))
    for i, tk in fall:
        if vals[i] is None:
            vals[i] = rec.get(tk)
    return vals


def _category(rec: dict) -> str:
    """The record's category; for a Log Analytics export without one, its table name ('Type':
    ApiManagementGatewayLogs, AppServiceHTTPLogs), which CATEGORY_ALIASES maps too."""
    raw = rec.get("category")
    if raw is None:
        raw = rec.get("Category")
        if raw is None:
            for k, v in rec.items():
                if type(k) is str and k.lower() == "category":
                    raw = v
                    break
            if raw is None:
                raw = rec.get("Type")
                if raw is None:
                    raw = rec.get("type")
    return raw if type(raw) is str else ""


def _qdigest(stored, rawq: str) -> str:
    """The digest of a request's raw query string (redact_record stores it before removing the
    values); '' for no query."""
    if stored:
        return _str(stored)
    return _sha(rawq) if rawq and rawq != "-" else ""


def _properties(rec: dict, stats: Counter | None) -> dict | None:
    """The record's properties: a dict, a JSON string (parsed), or missing (the record itself,
    a flat record). None for a string that is not a JSON object."""
    p = rec.get("properties")
    if p is None:
        p = rec.get("Properties")
    if p is None:
        return rec
    if type(p) is dict:
        return p
    if isinstance(p, (str, bytes)):
        if stats is not None:
            stats["string_properties"] += 1
        try:
            p = jsonio.loads(p)
        except ValueError:
            return None
        return p if isinstance(p, dict) else None
    return rec if not p else None


def _headers(h) -> dict[str, str]:
    """User-Agent, X-Forwarded-For, X-Azure-Ref, Referer of an APIM header object, by lower-case
    name. Nothing else is read (5.2). Header objects may be a dict, a JSON string, or a list of
    {name, value}."""
    out: dict[str, str] = {}
    if not h:
        return out
    if isinstance(h, str):
        try:
            h = jsonio.loads(h)
        except ValueError:
            return out
    if isinstance(h, dict):
        items = h.items()
    elif isinstance(h, list):
        items = ((d.get("name") or d.get("Name"), d.get("value") or d.get("Value"))
                 for d in h if isinstance(d, dict))
    else:
        return out
    for k, v in items:
        if type(k) is str:
            kl = k.lower()
            if kl in _KEEP_HEADERS and kl not in out:
                if isinstance(v, list):
                    v = ",".join(str(x) for x in v)
                out[kl] = _str(v)
    return out


_KEEP_HEADERS = frozenset({"user-agent", "x-forwarded-for", "x-azure-ref", "referer"})

# Header names and presence (design 0.1.7 section 4.3, review R18): the expected headers, one
# bit each in WebRequest.hpres, and the source bits. Names only; no value but the four kept
# headers' is read into anything that outlives the call.
EXPECTED_HEADERS = ("accept", "accept-language", "accept-encoding", "cookie", "referer",
                    "sec-fetch-site", "sec-fetch-mode", "sec-ch-ua", "origin",
                    "x-requested-with")
HP_BIT = {h: 1 << i for i, h in enumerate(EXPECTED_HEADERS)}
HP_COOKIE, HP_REFERER = HP_BIT["cookie"], HP_BIT["referer"]
HP_AFD = 1 << 13            # Front Door: only the referer is logged
HP_APP = 1 << 14            # App Service columns: cookie and referer presence
HP_LOGGED = 1 << 15         # APIM: request headers were logged for this request
HP_EXPECTED_MASK = (1 << len(EXPECTED_HEADERS)) - 1
HSET_MAX_NAMES = 48
HSET_MAX_NAME_LEN = 64
_TOKEN_NAME = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+", re.ASCII)


def _hval(v) -> str:
    if isinstance(v, list):
        v = ",".join(str(x) for x in v)
    return _str(v)


def _headers_and_set(h) -> tuple[dict, int, int, int]:
    """(kept headers as _headers gives them, hset, hpres, names skipped) of an APIM header
    object. hset hashes the sorted lower-case names (at most HSET_MAX_NAMES, RFC 7230 tokens
    of at most HSET_MAX_NAME_LEN characters; others are skipped and counted); hpres has a bit
    per EXPECTED_HEADERS name with a non-empty value, and HP_LOGGED when any name was read.
    An IR record carries the value "1" (or "") for every header but the four kept ones."""
    out: dict[str, str] = {}
    if not h:
        return out, 0, 0, 0
    if isinstance(h, str):
        try:
            h = jsonio.loads(h)
        except ValueError:
            return out, 0, 0, 0
    if isinstance(h, dict):
        items = h.items()
    elif isinstance(h, list):
        items = ((d.get("name") or d.get("Name"), d.get("value") or d.get("Value"))
                 for d in h if isinstance(d, dict))
    else:
        return out, 0, 0, 0
    names: set = set()
    pres = 0
    bad = 0
    for k, v in items:
        if type(k) is not str:
            continue
        kl = k.lower()
        if kl in _KEEP_HEADERS and kl not in out:
            out[kl] = _hval(v)
        if len(k) > HSET_MAX_NAME_LEN or not _TOKEN_NAME.fullmatch(k):    # ASCII names only
            bad += 1
            continue
        if kl not in names:
            if len(names) >= HSET_MAX_NAMES:
                continue
            names.add(kl)
        b = HP_BIT.get(kl)
        if b and not pres & b and _hval(v):
            pres |= b
    if not names:
        return out, 0, 0, bad
    hs = hash32(",".join(sorted(names)), 11) or 1
    return out, hs, pres | HP_LOGGED, bad


# -------------------------------------------------------------------------- configuration

@lru_cache(maxsize=16)
def _classifier(cidrs: tuple[str, ...]) -> NetClassifier:
    """Shared per CIDR list, so the per-IP cache survives across calls and configs."""
    return NetClassifier(cidrs)


class _Ctx:
    """What the parser needs from a Config, resolved once (sets, the allow classifier)."""
    __slots__ = ("key", "cfg", "cats", "extras", "allow", "probe_src", "cisa", "suppress")

    def __init__(self, cfg: "Config", key: tuple) -> None:
        self.key = key
        self.cfg = cfg
        self.cats = frozenset(cfg.categories)
        self.extras = frozenset(cfg.extra_categories or ())
        self.allow = _classifier(tuple(cfg.allow_cidrs)) if cfg.allow_cidrs else None
        self.probe_src = _classifier(tuple(cfg.afd_backend or ()) + tuple(cfg.trusted_proxies or ()))
        self.cisa = cisa.for_cfg(cfg)
        self.suppress = cisa.suppress_map(cfg.cisa_suppress)


_CTX: dict[int, _Ctx] = {}
_CTX_FIELDS = ("categories", "extra_categories", "allow_cidrs", "afd_backend",
               "trusted_proxies", "cisa_rules", "cisa_suppress")


def _ctx(cfg: "Config") -> _Ctx:
    """The context of `cfg`, rebuilt when one of its lists was replaced or changed length (the
    check is identity and length, so it costs a few operations per record)."""
    c = _CTX.get(id(cfg))
    if c is not None and c.cfg is cfg:
        k = c.key
        if (k[0] is cfg.categories and k[1] == len(cfg.categories)
                and k[2] is cfg.extra_categories and k[3] == len(cfg.extra_categories or ())
                and k[4] is cfg.allow_cidrs and k[5] == len(cfg.allow_cidrs)
                and k[6] is cfg.afd_backend and k[7] == len(cfg.afd_backend or ())
                and k[8] is cfg.trusted_proxies and k[9] == len(cfg.trusted_proxies or ())
                and k[10] is cfg.cisa_rules and k[11] == len(cfg.cisa_rules or ())
                and k[12] is cfg.cisa_suppress and k[13] == len(cfg.cisa_suppress or ())):
            return c
    key = (cfg.categories, len(cfg.categories), cfg.extra_categories,
           len(cfg.extra_categories or ()), cfg.allow_cidrs, len(cfg.allow_cidrs),
           cfg.afd_backend, len(cfg.afd_backend or ()), cfg.trusted_proxies,
           len(cfg.trusted_proxies or ()), cfg.cisa_rules, len(cfg.cisa_rules or ()),
           cfg.cisa_suppress, len(cfg.cisa_suppress or ()))
    if len(_CTX) > 64:
        _CTX.clear()
    c = _CTX[id(cfg)] = _Ctx(cfg, key)
    return c


# ------------------------------------------------------------------------------- normalisers

# Where an App Service's own probes (AlwaysOn, health check, ReadyForRequest) come from:
# RFC 1918, loopback, link-local, unspecified, unique-local. Not ipaddress.is_private, which
# also counts the documentation and benchmark ranges (192.0.2/24, 198.18/15, 203.0.113/24).
_INTERNAL_NETS = tuple(ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16",
    "0.0.0.0/32", "::1/128", "::/128", "fe80::/10", "fc00::/7"))


@lru_cache(maxsize=SMALL_CACHE)
def _internal_ip(ip: str) -> bool:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(a in n for n in _INTERNAL_NETS if n.version == a.version)


def _probe_source(ctx: _Ctx, ip: str) -> bool:
    """True when a request with a health-probe UA really can be one: Azure's probes reach an
    origin from Front Door's backend range (afd_backend), a configured trusted proxy, or an
    internal address (App Service AlwaysOn / health check). A probe UA from anywhere else is an
    ordinary client wearing a probe's name, and its request is kept (stats
    'health_probe_untrusted')."""
    if not ip:
        return False
    return _internal_ip(ip) or (bool(ctx.probe_src) and ctx.probe_src.contains(ip))


def _probe_check(fam: str, ua: str, ctx: _Ctx, ip: str, stats) -> tuple[str, bool]:
    """(family, is a trusted probe) for a request whose family is 'healthprobe'."""
    if _probe_source(ctx, ip):
        stats["health_probe"] += 1
        return fam, True
    stats["health_probe_untrusted"] += 1
    return ua_family_not_probe(ua), False


def _url_parts(uri: str, host_hint: str):
    """(host, decoded path, raw query, double_encoded) of a request URI."""
    uh, rawp, rawq = split_url(uri) if uri else ("", "", "")
    host = strip_port(host_hint) if host_hint else uh
    path, double = normalise_path(rawp)
    return host, path, rawq, double


def _pshape(path: str, rawq: str, qd, stats) -> tuple[int, int, int, int]:
    """(pshape, penc, pstat, qpol) of a request before redaction; zeros and the
    f_q_preredacted counter for a record redacted upstream (the query digest marker, or values
    that are already a fixed point of redact_query: review R2). pstat and qpol (design 0.1.7
    sections 4.2 and 5.1) are integers only; a truncated query counts hpp_truncated."""
    if qd:
        stats["f_q_preredacted"] += 1
        return 0, 0, 0, 0
    ps, pe, pre, pst = payload_shape4(path, rawq)
    if pre:
        stats["f_q_preredacted"] += 1
        return ps, pe, 0, 0
    qp, trunc = query_pollution(rawq)
    if trunc:
        stats["hpp_truncated"] += 1
    return ps, pe, pst, qp


_B_SQLI = FLAG_BIT["payload:sqli"]


@lru_cache(maxsize=16)
def _mexcl(extra: tuple) -> frozenset:
    return frozenset(extra)


def _marks(path: str, rawq: str, qd, bits: int, cfg, stats) -> str:
    """The marks of a request before redaction (design 0.1.7 6.2, 7.1): tokens of the decoded
    path and query values only (marks.web_marks); '' with marks off. A query redacted upstream
    (the digest marker) is not read."""
    if not cfg.marks_enabled:
        return ""
    m = web_marks(path, rawq, bool(qd), bool(bits & _B_SQLI), stats,
                  _mexcl(tuple(cfg.worker_excl_extra)) if cfg.worker_excl_extra else frozenset())
    if m:
        stats["marks_requests"] += 1
    return m


def _web(method: str, path: str, rawq: str, cfg, operation: str = ""):
    """Shared route work: (route, ids, query keys, flag bits, sensitive family, stored path)."""
    route, ids = template(path)
    qk = query_keys(rawq)
    bits, family = classify(method, path, rawq, cfg, operation=operation, qkeys=qk)
    if bits & B_STATIC:
        ids = ()                                    # BOLA ignores static assets
    return route, ids, qk, bits, family, redacted_path(path)


def _afd(rec, props, ctx: _Ctx, stats, keep: bool):
    (time_s, rid, tracking, method, httpver, uri, hostname, reqb, respb, ua, cip, sip, taken,
     secproto, ja4, sni, status_raw, details, pop, cache, errinfo, result, ourl, oname, bhost,
     referer, referrer, recvd, qd) = _read("afd", rec, props)
    flags = 0
    if recvd is False or (type(recvd) is str and recvd.strip().lower() == "false"):
        stats["edge_shield"] += 1
        if not keep:
            return None
        flags |= B_SHIELD
    ua = ua if type(ua) is str else ""
    fam = ua_family(ua)
    cip, sip = strip_ip_port(_str(cip)), strip_ip_port(_str(sip))
    if fam == "healthprobe":
        fam, probe = _probe_check(fam, ua, ctx, sip or cip, stats)
        if probe:
            if not keep:
                return None
            flags |= B_PROBE
    if ctx.allow is not None and ctx.allow.contains(sip or cip):
        stats["allow_rejected"] += 1
        return None
    ts = parse_time(time_s)
    if ts is None:
        stats["bad_time"] += 1
        return None
    uri = _str(uri)
    host, path, rawq, _ = _url_parts(uri, _str(hostname))
    if not host and not uri:
        stats["bad_record"] += 1
        return None
    method = _upper(method) if type(method) is str and method else ""
    route, ids, qk, bits, family, spath = _web(method, path, rawq, ctx.cfg)
    status = _int(status_raw)
    det = _str(details)
    sub = _istr(det) if det and det != _str(status_raw) else ""
    err = _str(errinfo)
    err = _istr(err) if err and err != "NoError" else ""
    result = _istr(_str(result)) if result else ""
    ourl_s, oname_s, bhost_s = _str(ourl), _str(oname), _str(bhost)
    forwarded = bool(ourl_s or oname_s or bhost_s)
    bh, bp = "", ""
    if forwarded:
        bh = strip_port(oname_s or bhost_s) if (oname_s or bhost_s) else ""
        if ourl_s:
            ouh, orawp, _ = split_url(ourl_s)
            bh = bh or ouh
            bp = redacted_path(normalise_path(orawp)[0])
    sni_s = _lower(_str(sni)) if sni else ""
    if (sni_s and host and sni_s != host) or result == "SSLMismatchedSNI":
        flags |= B_SNI
    ref = _str(referer) or _str(referrer)
    tracking = _str(tracking)
    ps, pe, pst, qp = _pshape(path, rawq, qd, stats)
    if tracking:
        rid_ = "afd|" + tracking
    else:   # the URL in a fallback key is its redacted form, so redact_record keeps the id
        rid_ = "afd|" + _sha(time_s, cip, sip, host, method, spath, _qdigest(qd, rawq),
                             status_raw, ua, _str(reqb), _str(respb), _str(taken))
    return WebRequest(
        rid_, "afd", ts, _resource(_str(rid)), host, method, spath, route, qk, ids, status, sub,
        err, "", None, _int(reqb), _int(respb), _float(taken) * 1000.0, w3c_ua(ua)[:MAX_UA], fam,
        cip, sip, "", tracking, "", "", forwarded, None,
        _upper(_str(cache)) if cache else "", http_version(_str(httpver)) if httpver else "",
        tls_version(_str(secproto)) if secproto else "", _istr(_str(ja4)) if ja4 else "", sni_s,
        result,
        _istr(_str(pop)) if pop else "", split_url(ref)[0] if ref else "", "", "", "", "", "",
        bh, bp, "", None, flags | bits, family, resource_id=_resource_id(_str(rid)),
        pshape=ps, penc=pe, qpol=qp, hpres=(HP_AFD | HP_REFERER) if ref else HP_AFD, pstat=pst,
        marks=_marks(path, rawq, qd, bits, ctx.cfg, stats))


def _waf(rec, props, ctx: _Ctx, stats, keep: bool):
    (time_s, rid, tracking, cip, sip, uri, host_hint, policy, mode, rule, action,
     details) = _read("waf", rec, props)
    cip, sip = strip_ip_port(_str(cip)), strip_ip_port(_str(sip))
    if ctx.allow is not None and ctx.allow.contains(sip or cip):
        stats["allow_rejected"] += 1
        return None
    ts = parse_time(time_s)
    if ts is None:
        stats["bad_time"] += 1
        return None
    uri = _str(uri)
    host, path, rawq, _ = _url_parts(uri, _str(host_hint))
    if not host and not uri:
        stats["bad_record"] += 1
        return None
    rule = _str(rule)
    ruleset, version, group, rule_id = parse_rule_name(rule)
    act = normalise_action(_str(action))
    names: list[str] = []
    values: list[str] = []
    if isinstance(details, str) and details:
        try:
            details = jsonio.loads(details)
        except ValueError:
            details = None
    matches = details.get("matches") or details.get("Matches") if isinstance(details, dict) \
        else None
    if isinstance(matches, list):
        for m in matches:
            if not isinstance(m, dict) or len(names) >= MAX_MATCH_VARS:
                continue
            var = _str(m.get("matchVariableName", m.get("MatchVariableName")))[:MAX_MATCH_NAME]
            names.append(_intern(var))
            values.append(redact_match_value(var, m.get("matchVariableValue",
                                                         m.get("MatchVariableValue"))))
    tracking = _str(tracking)
    ps, pe, pst, qp = _pshape(path, rawq, None, _SINK)    # counted on the access rows only
    hid = (f"waf|{tracking}|{rule}|{act}" if tracking
           else "waf|" + _sha(time_s, cip, host, redacted_path(path), rule, act))
    return WafHit(hid, ts, tracking, _resource(_str(rid)), _istr(_str(policy)),
                  normalise_mode(_str(mode)), _intern(rule), ruleset, version, group, rule_id,
                  act, host, redacted_path(path), query_keys(rawq), cip, sip, tuple(names),
                  tuple(values), _resource_id(_str(rid)), pshape=ps, penc=pe, qpol=qp,
                  pstat=pst, marks=_marks(path, rawq, None, _waf_bits(path, rawq), ctx.cfg, _SINK))


def _apim(rec, props, ctx: _Ctx, stats, keep: bool):
    (time_s, rid, method, url, status_raw, bstatus, reqsize, respsize, duration, total, api, op,
     sub, product, user, burl, cache, tlsv, proto, caller, headers, lasterr, lreason, lsource,
     corr, qd) = _read("apim", rec, props)
    hdr, hset, hpres, bad = _headers_and_set(headers)
    if bad:
        stats["hset_bad_name"] += bad
    ua = hdr.get("user-agent", "")
    fam = ua_family(ua)
    flags = 0
    if fam == "healthprobe":
        fam, probe = _probe_check(fam, ua, ctx, strip_ip_port(_str(caller)), stats)
        if probe:
            if not keep:
                return None
            flags |= B_PROBE
    ts = parse_time(time_s)
    if ts is None:
        stats["bad_time"] += 1
        return None
    url = _str(url)
    host, path, rawq, _ = _url_parts(url, "")
    if not host and not url:
        stats["bad_record"] += 1
        return None
    cip = strip_ip_port(_str(caller))
    if not cip:
        stats["apim_no_ip"] += 1
    elif ctx.allow is not None and ctx.allow.contains(cip):
        flags |= B_ALLOW
    method = _upper(method) if type(method) is str and method else ""
    api, op = _istr(_str(api)) if api else "", _istr(_str(op)) if op else ""
    route, ids, qk, bits, family, spath = _web(method, path, rawq, ctx.cfg, op)
    if api:
        route = api_route(api, op)
    reason, source = "", ""
    if isinstance(lasterr, dict):
        reason = _str(lasterr.get("reason", lasterr.get("Reason")))
        source = _str(lasterr.get("source", lasterr.get("Source")))
    reason = reason or _str(lreason)
    source = source or _str(lsource)
    bh, bp = "", ""
    burl = _str(burl)
    if burl:
        bh, braw, _ = split_url(burl)
        bp = redacted_path(normalise_path(braw)[0])
    corr = _str(corr)
    sub_s = _istr(_str(sub)) if sub else ""
    if corr:
        rid_ = "apim|" + corr
    else:
        rid_ = "apim|" + _sha(time_s, host, spath, _qdigest(qd, rawq), method, sub_s,
                              _str(status_raw), _str(total if total is not None else duration),
                              cip, ua, _str(reqsize), _str(respsize))
    lat = duration if duration is not None else total
    ref = hdr.get("referer", "")
    ps, pe, pst, qp = _pshape(path, rawq, qd, stats)
    return WebRequest(
        rid_, "apim", ts, _resource(_str(rid)), host, method, spath, route, qk, ids,
        _int(status_raw), "", _istr(reason) if reason else "", _istr(source) if source else "",
        None if bstatus is None or _str(bstatus) == "" else _int(bstatus), _int(reqsize),
        _int(respsize), _float(lat), w3c_ua(ua)[:MAX_UA], fam, cip, "",
        _xff_chain(hdr.get("x-forwarded-for", "")),
        _istr(hdr.get("x-azure-ref", "").split(",", 1)[0]) if hdr.get("x-azure-ref") else "",
        "", "", False, None, _lower(_str(cache)) if cache else "",
        http_version(_str(proto)) if proto else "", tls_version(_str(tlsv)) if tlsv else "",
        "", "", "", "", split_url(ref)[0] if ref else "", api, op, sub_s,
        _istr(_str(product)) if product else "", _str(user), bh, bp, "", None, flags | bits,
        family, resource_id=_resource_id(_str(rid)), pshape=ps, penc=pe, qpol=qp, hset=hset,
        hpres=hpres, pstat=pst, marks=_marks(path, rawq, qd, bits, ctx.cfg, stats))


_SUCCESS_RESULTS = frozenset({"", "success", "succeeded", "ok"})


def _app(rec, props, ctx: _Ctx, stats, keep: bool):
    (time_s, rid, cip, cshost, method, stem, query, status_raw, substatus, taken, csbytes,
     scbytes, ua, referer, username, result, computer, sport, cookie, qd) = _read("app", rec, props)
    ua = w3c_ua(ua) if type(ua) is str else ""
    fam = ua_family(ua)
    flags = 0
    if fam == "healthprobe":
        fam, probe = _probe_check(fam, ua, ctx, strip_ip_port(_str(cip)), stats)
        if probe:
            if not keep:
                return None
            flags |= B_PROBE
    ts = parse_time(time_s)
    if ts is None:
        stats["bad_time"] += 1
        return None
    host = strip_port(_str(cshost)) if cshost else ""
    stem = _str(stem)
    if not host and not stem:
        stats["bad_record"] += 1
        return None
    cip = strip_ip_port(_str(cip))
    if cip and ctx.allow is not None and ctx.allow.contains(cip):
        flags |= B_ALLOW
    path, _ = normalise_path(stem)
    rawq = _str(query)
    method = _upper(method) if type(method) is str and method else ""
    route, ids, qk, bits, family, spath = _web(method, path, rawq, ctx.cfg)
    sub = _str(substatus)
    res = _str(result)
    comp = _istr(_str(computer)) if computer else ""
    user = _str(username)
    rid_ = "app|" + _sha(time_s, cip, spath, _qdigest(qd, rawq), method, _str(status_raw), comp,
                         _str(taken), ua, _str(csbytes), _str(scbytes), _str(sport))
    ref = _str(referer)
    ps, pe, pst, qp = _pshape(path, rawq, qd, stats)
    # presence only: the cookie value is never kept (design 0.1.7 section 4.3)
    hp = HP_APP | (HP_COOKIE if _str(cookie) else 0) | (HP_REFERER if ref else 0)
    return WebRequest(
        rid_, "app", ts, _resource(_str(rid)), host, method, spath, route, qk, ids,
        _int(status_raw), _istr(sub) if sub and sub != "0" else "",
        _istr(res) if res.lower() not in _SUCCESS_RESULTS else "", "", None, _int(csbytes),
        _int(scbytes), _float(taken), ua[:MAX_UA], fam, cip, "", "", "", "", "", False, None,
        "", "", "", "", "", "", "", split_url(ref)[0] if ref else "", "", "", "", "", user,
        "", "", comp, None, flags | bits, family, resource_id=_resource_id(_str(rid)),
        pshape=ps, penc=pe, qpol=qp, hpres=hp, pstat=pst,
        marks=_marks(path, rawq, qd, bits, ctx.cfg, stats))


_AGW_NO_ERROR = frozenset({"", "ERRORINFO_NO_ERROR", "NoError"})
_AGW_LOOPBACK = frozenset({"127.0.0.1", "::1"})


def _agw_query(uri: str, rquery: str, orig: str) -> str:
    """The raw query of an Application Gateway access row: requestQuery when logged, else the
    part after '?' of originalRequestUriWithArgs, else of requestUri (AzureDiagnostics v1)."""
    if rquery:
        return rquery[1:] if rquery[0] == "?" else rquery
    if orig:
        q = split_url(orig)[2]
        if q:
            return q
    return split_url(uri)[2] if uri else ""


def _agw(rec, props, ctx: _Ctx, stats, keep: bool):
    (time_s, rid, txid, method, httpver, uri, rquery, orig, host_s, ohost, ua, cip, status_raw,
     sstatus, recvb, sentb, taken, sslproto, ja4, err1, err2, wmode, wpol, routed, _inst,
     _listener, qd) = _read("agw", rec, props)
    uri, orig = _str(uri), _str(orig)
    method = _upper(method) if type(method) is str and method else ""
    if not method and not uri and not orig:
        stats["agw_l4"] += 1                     # a layer-4 (TCP / TLS proxy) row
        return None
    cip = strip_ip_port(_str(cip))
    flags = 0
    if cip in _AGW_LOOPBACK:
        stats["agw_internal"] += 1               # the gateway's own security process
        if not keep:
            return None
        flags |= B_PROBE
    ua = ua if type(ua) is str else ""
    fam = ua_family(ua)
    if fam == "healthprobe":
        fam, probe = _probe_check(fam, ua, ctx, cip, stats)
        if probe:
            if not keep:
                return None
            flags |= B_PROBE
    ts = parse_time(time_s)
    if ts is None:
        stats["bad_time"] += 1
        return None
    host_hint = _str(ohost) or _str(host_s)
    _, rawp, _ = split_url(uri or orig)
    host = strip_port(host_hint) if host_hint else split_url(orig or uri)[0]
    path, _ = normalise_path(rawp)
    rawq = _agw_query(uri, _str(rquery), orig)
    if not host and not uri and not orig:
        stats["bad_record"] += 1
        return None
    if cip and ctx.allow is not None and ctx.allow.contains(cip):
        flags |= B_ALLOW
    route, ids, qk, bits, family, spath = _web(method, path, rawq, ctx.cfg)
    status = _int(status_raw)
    ss = _str(sstatus)
    ostatus = _int(ss, -1) if ss else -1
    err = _str(err1) or _str(err2)
    err = "" if err in _AGW_NO_ERROR else _istr(err)
    routed_s = _str(routed)
    bh = strip_ip_port(routed_s.split(",", 1)[0].strip()) if routed_s else ""
    mode = normalise_mode(_str(wmode))
    if mode == "detection":
        stats["waf_mode_detection"] += 1
    txid = _lower(_str(txid)) if txid else ""
    ps, pe, pst, qp = _pshape(path, rawq, qd, stats)
    if txid:
        rid_ = "agw|" + txid
    else:
        rid_ = "agw|" + _sha(time_s, cip, host, method, spath, _qdigest(qd, rawq),
                             _str(status_raw), ua, _str(recvb), _str(sentb), _str(taken))
    return WebRequest(
        rid_, "agw", ts, _resource(_str(rid)), host, method, spath, route, qk, ids, status, "",
        err, "", None, _int(recvb), _int(sentb), _float(taken) * 1000.0, w3c_ua(ua)[:MAX_UA],
        fam, cip, "", "", txid, "", "", bool(routed_s), ostatus if ostatus >= 0 else None, "",
        http_version(_str(httpver)) if httpver else "",
        tls_version(_str(sslproto)) if sslproto else "", _istr(_str(ja4)) if ja4 else "", "",
        "", "", "", "", "", "", "", "", bh, "", "", None, flags | bits, family,
        resource_id=_resource_id(_str(rid)), pshape=ps, penc=pe, waf_mode=mode, qpol=qp,
        pstat=pst, marks=_marks(path, rawq, qd, bits, ctx.cfg, stats))


# "<data> found within [VAR:name:value]" (Log Analytics DetailedData) and "Matched Data: <x>
# found within VAR:name: <y>" (older text): the variable and its name; the value is never kept
_AGW_WITHIN = re.compile(r"found within \[?([A-Z_]{2,40})(?::([A-Za-z0-9_.-]{1,64})(?=[:\]\s]|$))?",
                         re.ASCII)
# collections whose second part is a name (a parameter, header or cookie); for any other
# collection the text after the colon is the matched value itself and is never kept
_AGW_NAMED = frozenset({"ARGS", "ARGS_GET", "ARGS_POST", "ARGS_JSON", "REQUEST_HEADERS",
                        "REQUEST_COOKIES", "FILES", "XML", "TX"})
_AGW_MATCHED = "matched data:"


def _agw_match(data) -> tuple[str, str] | None:
    """(match variable, redacted matched value) of an Application Gateway matched-data text;
    None when there is none. The value is redacted here (redact_match_value): a password-like
    variable gives '***', an attack value its fixed exemplar or shape."""
    s = data if type(data) is str else ""
    if not s:
        return None
    m = _AGW_WITHIN.search(s)
    if m is None:
        var, head = "", s
    else:
        var = m.group(1) + (":" + m.group(2) if m.group(2) and m.group(1) in _AGW_NAMED
                            else "")
        head = s[:m.start()]
    head = head.strip()
    if head[:len(_AGW_MATCHED)].lower() == _AGW_MATCHED:
        head = head[len(_AGW_MATCHED):].strip()
    var = var[:MAX_MATCH_NAME]
    return _intern(var), redact_match_value(_agw_var(var), head)


# ModSecurity collections -> the Front Door match-variable names redact_match_value knows
# (ARGS is the *value* of a parameter, never a query string)
_AGW_VARS = {"ARGS": "QueryParamValue", "ARGS_GET": "QueryParamValue",
             "ARGS_POST": "PostParamValue", "ARGS_JSON": "PostParamValue",
             "REQUEST_HEADERS": "RequestHeader", "REQUEST_COOKIES": "CookieValue",
             "REQUEST_COOKIES_NAMES": "CookieValue", "REQUEST_BODY": "RequestBody",
             "XML": "RequestBody", "JSON": "RequestBody", "FILES": "RequestBody",
             "FILES_NAMES": "RequestBody", "REQUEST_FILENAME": "RequestUri",
             "REQUEST_BASENAME": "RequestUri",
             # the matched part of a whole URI or request line may come from the query: its
             # exemplar or shape only, never kept as a path
             "REQUEST_URI": "UriText", "REQUEST_URI_RAW": "UriText", "REQUEST_LINE": "UriText",
             "QUERY_STRING": "UriText"}


def _agw_var(var: str) -> str:
    """The redaction name of an Application Gateway match variable ('ARGS:password' ->
    'QueryParamValue:password', so a password-like name gives '***')."""
    if not var:
        return "data"
    col, sep, name = var.partition(":")
    fd = _AGW_VARS.get(col.upper())
    if fd is None:
        return var
    return fd + sep + name


def redact_agw_data(data) -> str:
    """The sink form of an Application Gateway matched-data text: the variable kept, the value
    replaced by its redacted form (design 0.1.7 section 3.3)."""
    m = _agw_match(data)
    if m is None:
        return ""
    var, val = m
    return f"{val} found within [{var}]" if var else val


def _agwf(rec, props, ctx: _Ctx, stats, keep: bool):
    (time_s, rid, txid, cip, uri, host_hint, policy, _scope, rstype, rsver, ruleid, rgroup,
     action, details, ddata, ddata2, _qd) = _read("agwf", rec, props)
    cip = strip_ip_port(_str(cip))
    if ctx.allow is not None and ctx.allow.contains(cip):
        stats["allow_rejected"] += 1
        return None
    ts = parse_time(time_s)
    if ts is None:
        stats["bad_time"] += 1
        return None
    uri = _str(uri)
    host, path, rawq, _ = _url_parts(uri, _str(host_hint))
    if not host and not uri:
        stats["bad_record"] += 1
        return None
    ruleset, version, group, rule_id, rule, known = agw_rule(
        _str(rstype), _str(rsver), _str(ruleid), _str(rgroup))
    if not known:
        stats["agwf_unknown_rule"] += 1
    act, mode = agw_action(_str(action))
    if isinstance(details, str) and details:
        try:
            details = jsonio.loads(details)
        except ValueError:
            details = None
    data = None
    if isinstance(details, dict):
        data = details.get("data", details.get("Data"))
    if not data:
        data = ddata if ddata else ddata2
    m = _agw_match(data)
    names: tuple = ()
    values: tuple = ()
    if m is not None:
        names, values = (m[0],), (m[1],)
    txid = _lower(_str(txid)) if txid else ""
    ps, pe, pst, qp = _pshape(path, rawq, None, _SINK)    # counted on the access rows only
    hid = (f"agwf|{txid}|{rule_id}|{act}" if txid
           else "agwf|" + _sha(time_s, cip, host, redacted_path(path), rule, act))
    return WafHit(hid, ts, txid, _resource(_str(rid)), _istr(_str(policy)), mode, rule,
                  ruleset, version, group, rule_id, act, host, redacted_path(path),
                  query_keys(rawq), cip, "", names, values, _resource_id(_str(rid)), pshape=ps,
                  penc=pe, src="agwf", qpol=qp, pstat=pst,
                  marks=_marks(path, rawq, None, _waf_bits(path, rawq), ctx.cfg, _SINK))


def _waf_bits(path: str, rawq: str) -> int:
    """The SQL injection bit of a WAF row's requestUri (its marks read SQL identifiers only
    then); the full classification runs on the access row."""
    if not rawq or not gate(rawq):
        return 0
    return _B_SQLI if "sqli" in payload_kinds(path, rawq) else 0


_NORMALISERS = {"afd": _afd, "waf": _waf, "apim": _apim, "app": _app, "agw": _agw,
                "agwf": _agwf}
_SINK: Counter = Counter()     # counts nobody asked for (a fixed set of keys, so bounded)


def parse_record(rec: dict, cfg: "Config", stats: Counter | None = None, *,
                 keep: bool = False) -> Item | None:
    """One diagnostic record -> WebRequest (afd, apim, app), WafHit (waf) or, for an enabled
    extra source, ExtraEvent; None (counted in `stats`) for, cheapest first: other categories,
    classic AFD shield copies, health-probe UAs, AFD/WAF rows from allow_cidrs clients (tested
    on socketIp, which a client cannot forge, else clientIp), unparsable time, and records with
    neither host nor URL. `keep=True` (tests) returns shield copies and probes with
    their flag bit instead of dropping them; they are still counted."""
    if stats is None:
        stats = _SINK
    stats["records"] += 1
    if type(rec) is not dict:
        stats["bad_record"] += 1
        return None
    raw = _category(rec)
    cat = web_category(raw)
    c = _ctx(cfg)
    if not cat or cat not in c.cats:
        src = extra_category(raw) if not cat else ""
        if src and src in c.extras:
            from .extras import parse_extra   # extras imports this module: import on use
            ev = parse_extra(rec, src, cfg, stats)
            if ev is not None:
                stats[src] += 1
            return ev
        if raw == cisa.SLICE_CATEGORY:          # an IR slice end (ir.read_ir(slices=True))
            stats["records"] -= 1
            cisa.count_slice(c.cisa, rec, stats)
            return None
        stats["skipped_category"] += 1
        return None
    props = _properties(rec, stats)
    if props is None:
        stats["bad_json"] += 1
        return None
    item = _NORMALISERS[cat](rec, props, c, stats, keep)
    if item is not None:
        stats[cat] += 1
        if c.cisa is not None:
            ioc = cisa.record_slot(c.cisa, rec, cat, stats, c.suppress)
            if ioc:
                item = item._replace(ioc=ioc)
            cisa.count_hits(stats, cat, ioc, cisa.item_ip_ids(c.cisa, item, c.suppress))
    return item


# ------------------------------------------------------------------------------- redaction

# Envelope keys a redacted record keeps (lower-case). Anything else at the top level of an
# enveloped record is dropped.
_ENVELOPE = frozenset({"time", "resourceid", "category", "operationname", "calleripaddress",
                       "correlationid", "durationms", "isrequestsuccess", "level", "location",
                       "deploymentversion", "region", "resulttype", "tenantid", "properties",
                       "timegenerated", "_resourceid", "type", QDIGEST, cisa.KEY_LOWER})
_KEEP: dict[str, frozenset[str]] = {
    "afd": frozenset(set(_FIELDS["afd"]) | {
        "clientport", "endpoint", "routingrulename", "routename", "rulesenginematchnames",
        "originip", "senttooriginshield", "timetofirstbyte", "requestprotocol", "securitycipher",
        "securitycurves", "domain", "clientcountry"}),
    "waf": frozenset(set(_FIELDS["waf"]) | {"clientport"}),
    "apim": frozenset(set(_FIELDS["apim"]) | {
        "responseheaders", "backendrequestheaders", "backendresponseheaders", "lasterrorscope",
        "lasterrorsection", "lasterrorelapsed", "apirevision", "backendid", "backendmethod",
        "backendprotocol", "backendtime", "clienttime", "cachetime", "isrequestsuccess",
        "operationname", "region", "workspaceid", "errors", "deploymentversion"}),
    "app": frozenset(set(_FIELDS["app"]) | {"scwin32status", "sport", "category"}),
    "agw": frozenset(set(_FIELDS["agw"]) | {
        "clientport", "sslenabled", "sslcipher", "serverresponselatency", "clientresponsetime",
        "wafevaluationtime", "backendsettingname", "rulename", "operationname", "category"}),
    "agwf": frozenset(set(_FIELDS["agwf"]) | {
        "instanceid", "policyscopename", "engine", "site", "operationname", "category"}),
}
_KEEP_FLAT = {c: k | _ENVELOPE for c, k in _KEEP.items()}   # a flat record: one level
_ACT_URL, _ACT_HOST, _ACT_QUERY, _ACT_STEM, _ACT_HEADERS, _ACT_LASTERR, _ACT_ERRORS, \
    _ACT_DETAILS, _ACT_KEEP, _ACT_AGWDATA, _ACT_AGWDETAILS, _ACT_PRESENT = range(12)
_ACTIONS = {"requesturi": _ACT_URL, "originurl": _ACT_URL, "url": _ACT_URL,
            "backendurl": _ACT_URL, "referer": _ACT_HOST, "referrer": _ACT_HOST,
            "csuriquery": _ACT_QUERY, "csuristem": _ACT_STEM, "requestheaders": _ACT_HEADERS,
            "responseheaders": _ACT_HEADERS, "backendrequestheaders": _ACT_HEADERS,
            "backendresponseheaders": _ACT_HEADERS, "lasterror": _ACT_LASTERR,
            "errors": _ACT_ERRORS, "details": _ACT_DETAILS,
            # Application Gateway (design 0.1.7 section 3.3, review R9)
            "requestquery": _ACT_QUERY, "originalrequesturiwithargs": _ACT_URL,
            "detaileddata": _ACT_AGWDATA, "details_data": _ACT_AGWDATA,
            # App Service Cookie (design 0.1.7 section 4.3, R9): presence only
            "cookie": _ACT_PRESENT}
# Per-category overrides: the Application Gateway firewall details object is {message, data,
# file, line}: the message is dropped and the matched data redacted.
_CAT_ACTIONS = {"agwf": {**_ACTIONS, "details": _ACT_AGWDETAILS}}


@lru_cache(maxsize=SHAPE_CACHE)
def _redact_plan(keep_set: frozenset, keys: tuple, cat: str = "") -> tuple[tuple[str, int], ...]:
    """(actual key, action) for every key of one level that survives redaction."""
    actions = _CAT_ACTIONS.get(cat, _ACTIONS)
    out = []
    for k in keys:
        if type(k) is not str:
            continue
        kl = k.lower()
        if kl not in keep_set:
            kl = _canon(kl)          # a Log Analytics spelling (clientIp_s, TimeGenerated)
            if not kl or kl not in keep_set:
                continue
        out.append((k, actions.get(kl, _ACT_KEEP)))
    return tuple(out)


_QUERY_FIELD = {"afd": "requesturi", "apim": "url", "app": "csuriquery", "agw": "requestquery"}
_ID_FIELD = {"afd": "trackingreference", "apim": "correlationid", "agw": "transactionid"}


@lru_cache(maxsize=SHAPE_CACHE)
def _qd_plan(cat: str, top: tuple, props: tuple) -> tuple:
    """(digest, id, query) of _plan, each as (property key, top-level key), _ABSENT for none:
    the only fields _store_qdigest reads."""
    plan, fields = _plan(cat, top, props), _FIELDS[cat]
    idf = _ID_FIELD.get(cat)
    out = []
    for w in (plan[fields.index(QDIGEST)],
              plan[fields.index(idf)] if idf is not None else (None, None),
              plan[fields.index(_QUERY_FIELD[cat])]):
        out.append(w[0] if w[0] is not None else _ABSENT)
        out.append(w[1] if w[1] is not None else _ABSENT)
    return tuple(out)


def _store_qdigest(cat: str, rec: dict, props: dict, out_level: dict,
                   top: tuple = (), pkeys: tuple | None = None) -> None:
    """For a record whose id is computed from its content, keep the digest of its raw query
    (which redaction removes) so the parser gives the redacted record the same id."""
    if cat not in _QUERY_FIELD:
        return
    dp, dt, ip, it, qp, qt = _qd_plan(cat, top, tuple(props) if pkeys is None else pkeys)
    if props.get(dp) or rec.get(dt):
        return                                   # redacted before: keep the original digest
    v = props.get(ip)
    if v is None:
        v = rec.get(it)
    if v is not None and _str(v):
        return                                   # the id does not depend on the query
    q = props.get(qp)
    if q is None:
        q = rec.get(qt)
    if q is None and cat != "agw":
        return
    q = _str(q)
    if cat == "agw":                 # requestQuery, else the URL fields (parser._agw_query)
        vals = _read("agw", rec, props)
        fi = _FIELDS["agw"]
        rawq = _agw_query(_str(vals[fi.index("requesturi")]), q,
                          _str(vals[fi.index("originalrequesturiwithargs")]))
    else:
        rawq = q if cat == "app" else (split_url(q)[2] if q else "")
    d = _qdigest(None, rawq)
    if d:
        out_level[QDIGEST_KEY] = d


def _redact_headers(h):
    if isinstance(h, str):
        try:
            h = jsonio.loads(h)
        except ValueError:
            return {}
    if isinstance(h, dict):
        out = {}
        for k, v in h.items():
            if type(k) is str and k.lower() in _KEEP_HEADERS:
                out[k] = redact_url(v, host_only=True) if k.lower() == "referer" and \
                    isinstance(v, str) else v
        return out
    if isinstance(h, list):
        return [d for d in h if isinstance(d, dict)
                and str(d.get("name") or d.get("Name") or "").lower() in _KEEP_HEADERS
                and str(d.get("name") or d.get("Name") or "").lower() != "referer"]
    return {}


def _no_message(d):
    if isinstance(d, dict):
        return {k: v for k, v in d.items() if not (type(k) is str and k.lower() == "message")}
    return d


def _redact_details(d):
    if isinstance(d, str):
        try:
            d = jsonio.loads(d)
        except ValueError:
            return {}
    if not isinstance(d, dict):
        return {}
    out = {}
    for k, v in d.items():
        kl = k.lower() if type(k) is str else ""
        if kl == "matches" and isinstance(v, list):
            ms = []
            for m in v:
                if not isinstance(m, dict):
                    continue
                var = _str(m.get("matchVariableName", m.get("MatchVariableName")))
                mm = {}
                for mk, mv in m.items():
                    mkl = mk.lower() if type(mk) is str else ""
                    if mkl == "matchvariablename":
                        mm[mk] = mv
                    elif mkl == "matchvariablevalue":
                        mm[mk] = redact_match_value(var, mv)
                ms.append(mm)
            out[k] = ms
        elif kl == "msg" and isinstance(v, str):
            out[k] = v[:200]
        # "data" (matched data, it can echo the input) and anything else is dropped
    return out


def _redact_agw_details(d):
    """{message, data, file, line} of an Application Gateway firewall row -> {data} redacted
    (redact_agw_data); the message, which quotes the matched value, and the rule file and line
    are dropped."""
    if isinstance(d, str):
        try:
            d = jsonio.loads(d)
        except ValueError:
            return {}
    if not isinstance(d, dict):
        return {}
    out = {}
    for k, v in d.items():
        if type(k) is str and k.lower() == "data" and isinstance(v, str):
            out[k] = redact_agw_data(v)
    return out


def _apply(action: int, v):
    if action == _ACT_KEEP or v is None:
        return v
    if action == _ACT_URL:
        return redact_url(v) if isinstance(v, str) else v
    if action == _ACT_HOST:
        return redact_url(v, host_only=True) if isinstance(v, str) else v
    if action == _ACT_QUERY:
        return redact_query(v) if isinstance(v, str) else v
    if action == _ACT_STEM:
        return redact_raw_path(v) if isinstance(v, str) else v
    if action == _ACT_HEADERS:
        return _redact_headers(v)
    if action == _ACT_LASTERR:
        return _no_message(v)
    if action == _ACT_ERRORS:
        return [_no_message(e) for e in v] if isinstance(v, list) else None
    if action == _ACT_DETAILS:
        return _redact_details(v)
    if action == _ACT_AGWDATA:
        return redact_agw_data(v) if isinstance(v, str) else None
    if action == _ACT_AGWDETAILS:
        return _redact_agw_details(v)
    if action == _ACT_PRESENT:
        return "1" if _str(v) else ""
    return v


def _redact_level(d: dict, keep_set: frozenset, keys: tuple | None = None,
                  cat: str = "") -> dict:
    return {k: _apply(a, d[k]) for k, a in _redact_plan(keep_set,
                                                        tuple(d) if keys is None else keys,
                                                        cat)}


def redact_record(rec: dict, cfg: "Config | None" = None) -> dict:
    """A copy of a raw diagnostic record with secrets and personal data removed or masked, in
    the same shape, so the parser still reads it (DESIGN.md section 5.2). Built from a
    per-category allow-list of keys resolved once per key shape, not by deep-copying and
    deleting. A record of an unknown category is returned as a shallow copy (the sink never
    writes those). Pure; never raises.

    CISA indicators (DESIGN.md 26.3) are matched on the raw record first and stored as the
    top-level key webprintCisa ("" when nothing hit; the rules of `cfg`, default the shipped
    table; none with cisa_rules []): the redacted text is never matched again. A record that
    already carries the key (a redacted record redacted again) keeps it."""
    try:
        if not isinstance(rec, dict):
            return {}
        cat = web_category(_category(rec))
        if not cat:
            return dict(rec)
        out = _redact_web(rec, cat)
        m = cisa.for_cfg(cfg) if cfg is not None else cisa.default()
        if m is not None and cisa.KEY not in out and cisa.KEY_LOWER not in out:
            out[cisa.KEY] = m.cell(rec, cat)
        return out
    except Exception:  # noqa: BLE001 - redaction must never stop the sink; drop the record body
        return {"category": rec.get("category") if isinstance(rec, dict) else None}


def _redact_web(rec: dict, cat: str) -> dict:
    if True:
        keep = _KEEP[cat]
        p = rec.get("properties", rec.get("Properties"))
        if isinstance(p, (str, bytes)):
            try:
                p = jsonio.loads(p)
            except ValueError:
                p = None
        if isinstance(p, dict):
            # envelope keys (callerIpAddress, correlationId, ... of APIM's native shape) are
            # kept as they are; the properties object is filtered by the category's allow-list
            top, pk = tuple(rec), tuple(p)
            out = _redact_level(rec, _ENVELOPE, top)
            pr = out["properties" if "properties" in rec else "Properties"] = \
                _redact_level(p, keep, pk, cat)
            _store_qdigest(cat, rec, p, pr, top, pk)
            return out
        pk = tuple(rec)
        out = _redact_level(rec, _KEEP_FLAT[cat], pk, cat)   # flat record
        _store_qdigest(cat, rec, rec, out, (), pk)
        return out


# ------------------------------------------------------------------------------ wire format

def wire(item: Item) -> tuple:
    """A plain, marshal-able tuple: the nested WafVerdict becomes a tuple; an ExtraEvent gets a
    leading "x" tag."""
    if type(item) is WebRequest:
        w = item.waf
        if w is None:
            return tuple(item)
        t = list(item)
        t[_WAF_INDEX] = tuple(w)
        return tuple(t)
    if type(item) is WafHit:
        return tuple(item)
    return ("x", *item)


def unwire(t: tuple) -> Item:
    """The inverse of wire(): the second field is a str (category) for a WebRequest and a float
    (ts) for a WafHit; a leading "x" marks an ExtraEvent."""
    if t[0] == "x":
        from .extras import ExtraEvent
        return ExtraEvent(*t[1:])
    if type(t[1]) is str:
        w = t[_WAF_INDEX]
        if w is not None:
            t = t[:_WAF_INDEX] + (WafVerdict(*w),) + t[_WAF_INDEX + 1:]
        return WebRequest._make(t)
    return WafHit._make(t)


# ---------------------------------------------------------------------------- de-duplication

class TimeBucketDeduper:
    """Streaming de-duplication (DESIGN.md section 2.6). A redelivered record carries its
    original `time`, so duplicates fall in the same time bucket: buckets of `bucket` seconds of
    record time hold 8-byte blake2b digests of item ids; advance(watermark) drops buckets older
    than watermark - horizon. A full bucket stops remembering (the record is kept and
    stats['dedup_overflow'] counts it), so the deduper can let a duplicate through but never
    drops a new record. A record older than the horizon is not remembered either."""

    __slots__ = ("horizon", "bucket", "cap", "buckets", "floor", "stats")

    def __init__(self, horizon: float, bucket: float, bucket_cap: int,
                 stats: Counter | None = None) -> None:
        self.horizon = float(horizon)
        self.bucket = float(bucket) if bucket > 0 else 60.0
        self.cap = int(bucket_cap)
        self.buckets: dict[int, set[bytes]] = {}
        self.floor = -(1 << 62)
        self.stats = stats if stats is not None else Counter()

    def seen(self, ts: float, key: str) -> bool:
        b = int(ts // self.bucket)
        if b < self.floor:
            return False
        s = self.buckets.get(b)
        if s is None:
            s = self.buckets[b] = set()
        d = hashlib.blake2b(key.encode("utf-8", "replace"), digest_size=8).digest()
        if d in s:
            return True
        if len(s) >= self.cap:
            self.stats["dedup_overflow"] += 1
            return False
        s.add(d)
        return False

    def advance(self, watermark: float) -> None:
        floor = int((watermark - self.horizon) // self.bucket)
        if floor <= self.floor:
            return
        self.floor = floor
        for b in [b for b in self.buckets if b < floor]:
            del self.buckets[b]

    def __len__(self) -> int:
        return sum(len(s) for s in self.buckets.values())


def items_from_records(records: Iterable[dict], cfg: "Config",
                       stats: Counter | None = None) -> Iterator[Item]:
    """parse_record + streaming de-duplication (TimeBucketDeduper advanced to the newest record
    time seen). For the streaming path and small inputs; batch runs de-duplicate exactly after
    the sort (section 2.3.3)."""
    if stats is None:
        stats = Counter()
    dd = TimeBucketDeduper(cfg.dedup_horizon, cfg.dedup_bucket, cfg.dedup_bucket_cap, stats)
    wm = float("-inf")
    wm_bucket = None
    for rec in records:
        item = parse_record(rec, cfg, stats)
        if item is None:
            continue
        ts = item.ts
        if ts > wm:
            wm = ts
            b = int(wm // dd.bucket)
            if b != wm_bucket:
                wm_bucket = b
                dd.advance(wm)
        if dd.seen(ts, item.id):
            stats["duplicates"] += 1
            continue
        yield item


# ---------------------------------------------------------------------------- bodies, files

def _records_of(obj) -> list[dict]:
    if type(obj) is dict and "category" in obj:     # the common case: one plain record
        return [obj]
    if isinstance(obj, dict):
        for k in ("records", "Records", "value"):
            recs = obj.get(k)
            if isinstance(recs, list) and "category" not in obj:
                return [r for r in recs if isinstance(r, dict)]
        return [obj]
    if isinstance(obj, list):
        out: list[dict] = []
        for x in obj:
            if isinstance(x, dict):
                inner = x.get("records")
                if isinstance(inner, list) and "category" not in x:
                    out.extend(r for r in inner if isinstance(r, dict))
                else:
                    out.append(x)
        return out
    return []


def records_from_body(body, stats: Counter | None = None) -> list[dict]:
    """One Event Hub message body -> its records. Accepts {"records": [...]}, {"value": [...]},
    a bare JSON array, a single record object, and NDJSON (one JSON value per line, tried when
    the body does not load as one value). Non-dict items are dropped; NDJSON lines that do not
    parse are counted in stats['bad_json']. Raises ValueError when nothing in the body parses.
    A body is at most 1 MB (the Event Hub message limit), so one body is one list."""
    if isinstance(body, (dict, list)):
        return _records_of(body)
    if isinstance(body, memoryview):
        body = bytes(body)
    try:
        return _records_of(jsonio.loads(body))
    except ValueError:
        sep = b"\n" if isinstance(body, (bytes, bytearray)) else "\n"
        if sep not in body:
            raise
    out: list[dict] = []
    bad = good = 0
    for line in body.split(sep):
        if not line.strip():
            continue
        try:
            out.extend(_records_of(jsonio.loads(line)))
            good += 1
        except ValueError:
            bad += 1
    if not good:
        raise ValueError("body is neither JSON nor NDJSON")
    if bad and stats is not None:
        stats["bad_json"] += bad
    return out


def _is_json_file(name: str) -> bool:
    n = name.lower()
    return n.endswith(".json") or n.endswith(".json.gz")


def expand_paths(paths: Iterable[str | Path]) -> list[Path]:
    """Files as given; directories expanded to their *.json*, *.jsonl*, *.ndjson* files, sorted
    by name."""
    out: list[Path] = []
    for p in paths:
        p = Path(p)
        if p.is_dir():
            out.extend(sorted(f for f in p.iterdir() if f.is_file() and (
                ".json" in f.name.lower() or ".ndjson" in f.name.lower())))
        else:
            out.append(p)
    return out


def _iter_json_file(path: Path, stats: Counter | None) -> Iterator[tuple[int, list[dict]]]:
    """(element or line no, records) of a .json file (jsonio.json_kind): a top-level array
    streamed element by element, NDJSON (Azure's PT1H.json archive) streamed line by line, and
    only a single multi-line value loaded as one body."""
    kind = jsonio.json_kind(path)
    if kind == "array":
        with jsonio.open_any(path) as fp:
            for i, raw in enumerate(jsonio.iter_array(fp)):
                try:
                    yield i, _records_of(jsonio.loads(raw))
                except ValueError:
                    if stats is not None:
                        stats["bad_json"] += 1
        return
    if kind == "lines":
        with jsonio.open_any(path) as fp:
            yield from _iter_line_bodies(fp, stats)
        return
    with jsonio.open_any(path) as fp:
        data = fp.read()
    try:
        yield 0, records_from_body(data, stats)
    except ValueError:
        if stats is not None:
            stats["bad_json"] += 1


_WS = (b"", b" ", b"\t", b"\r", b"\n", b"\x0b", b"\x0c")     # what bytes.strip() strips


def _iter_line_bodies(lines: Iterable[bytes], stats: Counter | None
                      ) -> Iterator[tuple[int, list[dict]]]:
    for i, line in enumerate(lines):
        if (line[:1] in _WS or type(line) is str) and not line.strip():   # strip() copies
            continue
        try:
            yield i, _records_of(jsonio.loads(line))
        except ValueError:
            if stats is not None:
                stats["bad_json"] += 1


def iter_records(paths: Iterable[str | Path], stats: Counter | None = None) -> Iterator[dict]:
    """Records of files and directories, streamed: .json (optionally .gz) is a top-level array
    read element by element, NDJSON read line by line, or else one body; .jsonl / .ndjson /
    anything else is one body or record per line. The single-process convenience over iter_chunk."""
    for path in expand_paths(paths):
        if _is_json_file(path.name):
            for _, recs in _iter_json_file(path, stats):
                yield from recs
        else:
            with jsonio.open_any(path) as fp:
                for _, recs in _iter_line_bodies(fp, stats):
                    yield from recs


def iter_chunk(chunk, stats: Counter | None = None) -> Iterator[tuple[int, int, dict]]:
    """(line_no, item_no, record) for one MAP chunk (section 2.3.1). For a whole-file .json
    chunk of an array, line_no is the array element number; a byte range of a .json file only
    exists for NDJSON (jsonio.split_ranges) and is read like a .jsonl range."""
    if _is_json_file(chunk.path) and chunk.start == 0 and chunk.end == -1:
        it = _iter_json_file(Path(chunk.path), stats)
    else:
        it = _iter_line_bodies(jsonio.iter_lines(chunk), stats)
    for line_no, recs in it:
        for item_no, rec in enumerate(recs):
            yield line_no, item_no, rec


def read_items(paths: Iterable[str | Path], cfg: "Config",
               stats: Counter | None = None) -> Iterator[Item]:
    """Parsed, de-duplicated items of files and directories (small inputs, `show`, tests)."""
    if stats is None:
        stats = Counter()
    return items_from_records(iter_records(paths, stats), cfg, stats)
