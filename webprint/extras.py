"""Optional extra sources for the kill chain (DESIGN.md section 13.9).

The four web categories cannot see a web server spawning a shell, a burst of Key Vault reads or
a new credential on an app registration. Those come from other diagnostic streams that may be
routed into the same (or another) Event Hub:

=============  ===============================================  =================================
 source         category                                         kept (everything else dropped)
=============  ===============================================  =================================
 ``mde_proc``   Defender XDR ``AdvancedHunting-DeviceProcess     device, web-server ancestor,
                Events``                                         child, account, verbs of the
                                                                 command line (never the line)
 ``kv``         Key Vault ``AuditEvent``                         vault, operation, caller IP,
                                                                 identity, object name
 ``aad_audit``  Entra ``AuditLogs``                              operation, initiator, targets
 ``aad_signin`` the four Entra sign-in categories                IP, user/SP, app, result
 ``graph``      ``MicrosoftGraphActivityLogs``                   IP, app/SP, method + route
=============  ===============================================  =================================

They are **never** sessionized, fingerprinted or embedded: they are parsed into compact
``ExtraEvent`` tuples (with cheap rejects first: a process whose parent is not a web server, a
Key Vault write, an unrelated directory change are counted and dropped), reduced per key into
**episodes** (a velocity window, distinct targets, verbs) and only qualifying episodes reach the
parent, where ``campaigns.kill_chain`` joins them to web campaigns by IP, /24, device and
identity. Every field is optional; shapes not seen in the user's sample are [unverified].

Identities are written ``oid:<guid>``, ``app:<appid>``, ``sp:<id>``, ``upn:<upn>``; an event
that carries several (a Key Vault caller with an object id and an app id) lists them
comma-separated in ``actor``, and a join matches any of them.
"""
from __future__ import annotations

import hashlib
import re
import sys
from collections import Counter, deque
from functools import lru_cache
from typing import Iterable, Iterator, NamedTuple

from . import cisa
from . import marks as M
from .config import (APP_CRED_OPS, BENIGN_CHILDREN, KV_READ_OPS, PRIV_OPS, SHELL_PROCS, Config,
                     strip_ip_port, subnet_of, ua_family)

_intern = sys.intern

SOURCES = ("mde_proc", "kv", "aad_audit", "aad_signin", "graph")
MARKS_ONLY = ("aks_audit", "dns")         # marks-only sources (design 0.1.7 section 7.4)
MARK_KINDS = frozenset({"mark", "mark_id"})
STAGE_OF = {"mde_proc": "foothold", "kv": "credential_access", "aad_audit": "privilege",
            "aad_signin": "credential_attack", "graph": "cloud_recon"}
TARGETS_CAP = 64
EXAMPLES = 5
PROFILE_NETS = 16
PROFILE_CHILDREN = 32
PROFILE_KEYS = 1_000_000
_APP_CRED_LOWER = frozenset(x.lower().replace("\u2013", "-") for x in APP_CRED_OPS)
_PRIV_LOWER = frozenset(x.lower() for x in PRIV_OPS)
_KV_READ_LOWER = frozenset(x.lower() for x in KV_READ_OPS)
_GUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I)
_GRAPH_VERSION = re.compile(r"^/(v1\.0|beta)(?=/|$)", re.I)


class ExtraEvent(NamedTuple):
    id: str          # de-duplication key (ReportId / correlationId+operation / id), stable
    source: str      # "mde_proc" | "kv" | "aad_audit" | "aad_signin" | "graph"
    kind: str        # "proc_spawn" | "secret_read" | "secret_list" | "app_credential_added" |
                     # "privilege_change" | "signin_failed" | "signin_ok" | "graph_call"
    ts: float
    ip: str = ""     # caller / initiator IP; "" for process events
    actor: str = ""  # "oid:<guid>", "app:<appid>", "upn:<upn>", "sp:<id>" (comma-separated)
    device: str = ""
    target: str = ""  # child process, object name, target ids, Graph route, sign-in app
    parent: str = ""  # the web-server ancestor of a process event
    detail: str = ""  # verbs csv, operation name, error code
    ok: bool = True
    ioc: str = ""     # CISA rule indicator ids (slot + IP-field roles; DESIGN.md 26.3)
    marks: str = ""   # worker IDs / name tokens / odd prefixes of the named fields (marks.py;
                      #   design 0.1.7 6.2, 7.2): tokens only, never the field


# ----------------------------------------------------------------------- field access

def _lower_map(d: dict) -> dict:
    return {k.lower(): v for k, v in d.items() if type(k) is str}


def _get(d: dict, low: list, *names: str):
    """The first present field among `names` (exact spelling first, then case-insensitive
    through a lower-cased copy built at most once per record, held in `low`)."""
    for n in names:
        v = d.get(n)
        if v is not None:
            return v
    if not low:
        low.append(_lower_map(d))
    m = low[0]
    for n in names:
        v = m.get(n.lower())
        if v is not None:
            return v
    return None


def _s(v) -> str:
    if v is None:
        return ""
    if type(v) is str:
        return v.strip()
    if type(v) in (int, float, bool):
        return str(v)
    return ""


def _props(rec: dict) -> dict:
    """The record's properties: a dict, a JSON string (parsed), or, for a flat record (the
    columns at the top level, as Log Analytics exports write it), the record itself."""
    p = rec.get("properties")
    if p is None:
        p = rec.get("Properties")
        if p is None:
            return rec
    if isinstance(p, str):
        try:
            from . import jsonio
            p = jsonio.loads(p)
        except ValueError:
            return {}
    return p if isinstance(p, dict) else {}


def _unquote(v) -> str:
    """'"abc"' / '["abc"]' (audit modifiedProperties values are JSON text) -> 'abc'."""
    s = _s(v).strip()
    for _ in range(2):
        if len(s) >= 2 and s[0] in "[\"" and s[-1] in "]\"":
            s = s[1:-1].strip()
    return s


def _detail_app_id(details) -> str:
    """additionalDetails [{key: 'AppId', value: ...}] -> the application (client) id, or ''."""
    for d in details or ():
        if isinstance(d, dict) and _s(d.get("key")).lower() == "appid":
            return _unquote(d.get("value"))
    return ""


def _target_app_id(t: dict) -> str:
    """The application (client) id of an Application target: its own appId field (which
    redact_extra keeps), else the AppId entry of its modifiedProperties."""
    for k in ("appId", "AppId", "appid"):
        if _s(t.get(k)):
            return _s(t[k])
    for mp in t.get("modifiedProperties") or ():
        if isinstance(mp, dict) and _s(mp.get("displayName")).lower() == "appid":
            v = _unquote(mp.get("newValue")) or _unquote(mp.get("oldValue"))
            if v:
                return v
    return ""


def _time(rec: dict, props: dict) -> float | None:
    from .parser import parse_time
    for d, names in ((props, ("Timestamp", "timeGenerated", "TimeGenerated", "createdDateTime",
                              "activityDateTime")), (rec, ("time", "Time", "TimeGenerated"))):
        for n in names:
            v = d.get(n)
            if isinstance(v, str):
                t = parse_time(v)
                if t is not None:
                    return t
    return None


@lru_cache(maxsize=4096)
def _proc(name: str) -> str:
    """Lower-case file name of a process ('C:\\Windows\\System32\\cmd.exe' -> 'cmd.exe')."""
    n = name.replace("\\", "/").rsplit("/", 1)[-1].strip().lower()
    return _intern(n)


@lru_cache(maxsize=64)
def _web_procs(procs: tuple[str, ...]) -> tuple[frozenset, tuple[str, ...]]:
    exact = frozenset(p.lower() for p in procs if not p.endswith("*"))
    prefixes = tuple(p[:-1].lower() for p in procs if p.endswith("*"))
    return exact, prefixes


def _is_web(name: str, procs: tuple[str, ...]) -> bool:
    if not name:
        return False
    exact, prefixes = _web_procs(procs)
    return name in exact or (bool(prefixes) and name.startswith(prefixes))


@lru_cache(maxsize=16_384)
def _device(name: str) -> str:
    """Short lower-case device name ('WEB-IIS01.corp.contoso.test' -> 'web-iis01')."""
    return _intern(name.strip().lower().split(".", 1)[0]) if name else ""


# ------------------------------------------------------------------------------- verbs

# One combined alternation behind a cheap gate (section 2.4); group names are the verbs.
_VERB_RE = re.compile(
    r"(?P<download>(?:\bcurl(?:\.exe)?|\bwget(?:\.exe)?|\binvoke-webrequest|\biwr|\bbitsadmin(?:\.exe)?)"
    r"\b[^\n]*?https?://|\bcertutil(?:\.exe)?\b[^\n]*-urlcache)"
    r"|(?P<imds>169\.254\.169\.254|/metadata/identity)"
    r"|(?P<encoded>\s-(?:e|en|enc|enco|encodedcommand)\s+[A-Za-z0-9+/=]{16,}|[A-Za-z0-9+/]{120,}={0,2})"
    r"|(?P<persistence>\bschtasks(?:\.exe)?\b[^\n]*/create|\breg(?:\.exe)?\s+add\b|\bsc(?:\.exe)?\s+create\b)"
    r"|(?P<recon>\b(?:whoami|nltest|ipconfig|systeminfo|tasklist|quser|hostname|net1?)(?:\.exe)?\b)",
    re.I)
_RECON_CHILDREN = frozenset({"whoami.exe", "net.exe", "net1.exe", "nltest.exe", "ipconfig.exe",
                             "systeminfo.exe", "tasklist.exe", "quser.exe", "hostname.exe",
                             "whoami", "hostname", "id", "uname"})
_DOWNLOAD_CHILDREN = frozenset({"certutil.exe", "bitsadmin.exe"})


@lru_cache(maxsize=65_536)
def verbs_of(child: str, cmd: str) -> tuple[str, ...]:
    """Sorted verbs of a process event; the command line is only read here, never kept.
    Cached per (child, command line): agents repeat the same commands."""
    out = set()
    if child in SHELL_PROCS:
        out.add("shell")
    if child in _RECON_CHILDREN:
        out.add("recon")
    if cmd:
        for m in _VERB_RE.finditer(cmd[:8192]):
            out.add(m.lastgroup)
    if child in _DOWNLOAD_CHILDREN and "download" not in out and cmd and "http" in cmd.lower():
        out.add("download")
    return tuple(sorted(out))


QUALIFYING_VERBS = frozenset({"shell", "download", "encoded", "imds", "persistence"})


# ------------------------------------------------------------------------------ parsing

def _name_hash(name: str) -> str:
    return "h:" + hashlib.blake2b(name.encode("utf-8"), digest_size=6).hexdigest()


def _identity(claim: dict) -> str:
    """Identity claims of a Key Vault caller, in a fixed order."""
    if not isinstance(claim, dict):
        return ""
    low = {k.lower(): v for k, v in claim.items() if type(k) is str}
    parts = []
    oid = _s(low.get("oid") or low.get("http://schemas.microsoft.com/identity/claims/objectidentifier"))
    if oid:
        parts.append("oid:" + oid.lower())
    app = _s(low.get("appid") or low.get("azp"))
    if app:
        parts.append("app:" + app.lower())
    upn = _s(low.get("upn") or low.get("http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn"))
    if upn:
        parts.append("upn:" + upn.lower())
    return ",".join(parts)


def _kv_object(oid: str, cfg: Config) -> str:
    """'https://v.vault.azure.net/secrets/name/version' -> 'secrets/name' (version dropped)."""
    if not oid:
        return ""
    p = oid.split("://", 1)[-1].split("?", 1)[0].split("/")
    if len(p) >= 3:
        kind, name = p[1].lower(), p[2]
        if cfg.extras_hash_names:
            name = _name_hash(name)
        return f"{kind}/{name}"
    return ""


def _mde(rec, props, cfg, stats, force: bool = False) -> ExtraEvent | None:
    low: list = []
    parent = _proc(_s(_get(props, low, "InitiatingProcessFileName")))
    gparent = _proc(_s(_get(props, low, "InitiatingProcessParentFileName")))
    procs = tuple(cfg.web_server_procs)
    if _is_web(parent, procs):
        web = parent
    elif _is_web(gparent, procs):
        web = gparent
    elif force:
        web = parent
    else:
        stats["extras_rejected_parent"] += 1
        return None
    child = _proc(_s(_get(props, low, "FileName")))
    if (not child or child in BENIGN_CHILDREN) and not force:
        stats["extras_rejected_child"] += 1
        return None
    ts = _time(rec, props)
    if ts is None:
        stats["extras_bad_time"] += 1
        return None
    device = _device(_s(_get(props, low, "DeviceName")))
    verbs = verbs_of(child, _s(_get(props, low, "ProcessCommandLine")))
    rid = _s(_get(props, low, "ReportId"))
    eid = (f"mde|{_s(_get(props, low, 'DeviceId'))}|{rid}" if rid else
           f"mde|{device}|{ts}|{child}|{parent}")
    acct = _s(_get(props, low, "AccountName")).lower()
    via = parent if parent != web else ""
    return ExtraEvent(eid, "mde_proc", "ioc_event" if force else "proc_spawn", ts, "", acct,
                      device, child, web, ",".join(verbs) + (f";via={via}" if via else ""), True)


def _kv(rec, props, cfg, stats, force: bool = False) -> ExtraEvent | None:
    rid = _s(rec.get("resourceId") or rec.get("ResourceId"))
    if "/VAULTS/" not in rid.upper() and not force:
        stats["extras_rejected_kv_resource"] += 1
        return None
    op = _s(rec.get("operationName") or rec.get("OperationName"))
    lo = op.lower()
    if lo not in _KV_READ_LOWER and not force:
        stats["extras_rejected_kv_op"] += 1
        return None
    ts = _time(rec, props)
    if ts is None:
        stats["extras_bad_time"] += 1
        return None
    low: list = []
    code = _s(_get(props, low, "httpStatusCode")) or _s(rec.get("resultSignature"))
    ok = code in ("", "OK", "200", "Success") or code.startswith("2")
    vault = rid.rstrip("/").rsplit("/", 1)[-1].lower()
    ip = strip_ip_port(_s(rec.get("callerIpAddress") or rec.get("CallerIPAddress")))
    ident = rec.get("identity") or rec.get("Identity") or {}
    actor = _identity(ident.get("claim") if isinstance(ident, dict) else {})
    obj = _kv_object(_s(_get(props, low, "id")), cfg)
    corr = _s(rec.get("correlationId") or rec.get("CorrelationId"))
    kind = "ioc_event" if force else "secret_list" if "list" in lo else "secret_read"
    eid = f"kv|{corr}|{op}|{obj}" if corr else f"kv|{vault}|{ts}|{op}|{obj}|{actor}"
    return ExtraEvent(eid, "kv", kind, ts, ip, actor, vault, obj, "", op, ok)


def _audit(rec, props, cfg, stats, force: bool = False) -> ExtraEvent | None:
    low: list = []
    op = _s(_get(props, low, "activityDisplayName")) or _s(rec.get("operationName"))
    lo = op.lower().replace("\u2013", "-")
    if force:
        kind = "ioc_event"
    elif lo in _APP_CRED_LOWER:
        kind = "app_credential_added"
    elif lo in _PRIV_LOWER:
        kind = "privilege_change"
    else:
        stats["extras_rejected_audit_op"] += 1
        return None
    ts = _time(rec, props)
    if ts is None:
        stats["extras_bad_time"] += 1
        return None
    by = _get(props, low, "initiatedBy") or {}
    actor, ip = [], ""
    if isinstance(by, dict):
        u = by.get("user") if isinstance(by.get("user"), dict) else None
        a = by.get("app") if isinstance(by.get("app"), dict) else None
        if u:
            if _s(u.get("id")):
                actor.append("oid:" + _s(u["id"]).lower())
            if _s(u.get("userPrincipalName")):
                actor.append("upn:" + _s(u["userPrincipalName"]).lower())
            ip = _s(u.get("ipAddress"))
        if a:
            if _s(a.get("servicePrincipalId")):
                actor.append("sp:" + _s(a["servicePrincipalId"]).lower())
                actor.append("oid:" + _s(a["servicePrincipalId"]).lower())
            if _s(a.get("appId")):
                actor.append("app:" + _s(a["appId"]).lower())
            ip = ip or _s(a.get("ipAddress"))
    targets = []
    trs = [t for t in (_get(props, low, "targetResources") or ())[:4] if isinstance(t, dict)]
    rec_app = _detail_app_id(_get(props, low, "additionalDetails"))
    n_apps = sum(1 for t in trs if _s(t.get("type")).lower() == "application")
    for t in trs:
        tid = _s(t.get("id")).lower()
        ttype = _s(t.get("type")).lower()
        if not tid:
            continue
        if ttype == "application":
            # targetResources[].id of an Application is its *object* id; every other app:
            # identity (Key Vault appid, Graph appId, initiatedBy.app.appId) is the client id
            targets.append("appobj:" + tid)
            app_id = _target_app_id(t) or (rec_app if n_apps == 1 else "")
            if app_id:
                targets.append("app:" + app_id.lower())
        else:
            targets.append("sp:" + tid)
            targets.append("oid:" + tid)
    res = _s(_get(props, low, "result")).lower()
    pid = _s(_get(props, low, "id")) or _s(_get(props, low, "correlationId"))
    eid = f"audit|{pid}|{op}" if pid else f"audit|{ts}|{op}|{','.join(targets)}"
    return ExtraEvent(eid, "aad_audit", kind, ts, strip_ip_port(ip), ",".join(actor), "",
                      ",".join(targets), "", op, res in ("", "success"))


def _signin(rec, props, cfg, stats) -> ExtraEvent | None:
    ts = _time(rec, props)
    if ts is None:
        stats["extras_bad_time"] += 1
        return None
    low: list = []
    ip = strip_ip_port(_s(_get(props, low, "ipAddress")) or _s(rec.get("callerIpAddress")))
    status = _get(props, low, "status")
    code = 0
    if isinstance(status, dict):
        try:
            code = int(status.get("errorCode") or 0)
        except (TypeError, ValueError):
            code = 0
    else:
        try:
            code = int(_s(rec.get("resultType")) or 0)
        except ValueError:
            code = 0
    upn = _s(_get(props, low, "userPrincipalName")).lower()
    sp = _s(_get(props, low, "servicePrincipalId")).lower()
    actor = ",".join(x for x in (("upn:" + upn) if upn else "", ("sp:" + sp) if sp else "") if x)
    app = _s(_get(props, low, "appId")).lower()
    pid = _s(_get(props, low, "id"))
    eid = f"signin|{pid}" if pid else f"signin|{ts}|{ip}|{actor}"
    fam = ua_family(_s(_get(props, low, "userAgent")))
    return ExtraEvent(eid, "aad_signin", "signin_failed" if code else "signin_ok", ts, ip, actor,
                      "", app, "", f"{code};{fam}", code == 0)


def _graph(rec, props, cfg, stats) -> ExtraEvent | None:
    ts = _time(rec, props)
    if ts is None:
        stats["extras_bad_time"] += 1
        return None
    low: list = []
    from .route import split_url, template
    uri = _s(_get(props, low, "requestUri", "RequestUri"))
    path = split_url(uri)[1] if uri else ""
    path = _GRAPH_VERSION.sub("", path) or "/"
    method = _s(_get(props, low, "requestMethod", "RequestMethod")).upper() or "GET"
    route = template(path)[0]
    try:
        status = int(_s(_get(props, low, "responseStatusCode", "ResponseStatusCode")) or 0)
    except ValueError:
        status = 0
    ip = strip_ip_port(_s(_get(props, low, "ipAddress", "IPAddress")))
    app = _s(_get(props, low, "appId", "AppId")).lower()
    sp = _s(_get(props, low, "servicePrincipalId", "ServicePrincipalId")).lower()
    uid = _s(_get(props, low, "userId", "UserId")).lower()
    actor = ",".join(x for x in (("app:" + app) if app else "", ("sp:" + sp) if sp else "",
                                 ("oid:" + uid) if uid else "") if x)
    rid = _s(_get(props, low, "requestId", "RequestId"))
    eid = f"graph|{rid}" if rid else f"graph|{ts}|{ip}|{method} {route}"
    # parent: a short digest of the concrete resource (template plus its ids), so the velocity
    # rule counts distinct resources read, not only distinct templates
    res = hashlib.blake2b(path.lower().encode("utf-8"), digest_size=6).hexdigest()
    return ExtraEvent(eid, "graph", "graph_call", ts, ip, actor, "", f"{method} {route}", res,
                      str(status), 200 <= status < 400 or status == 0)



# ----------------------------------------------------------------- marks (design 0.1.7)

_KEY_DISPLAY = re.compile(r"(?:^|[\[,])DisplayName=([^,\]]{0,200})", re.ASCII)
_AUDIT_NAME_PROPS = frozenset({"displayname", "keydisplayname"})
NEWVALUE_MAX = 8192                  # review R4: larger modifiedProperties values are skipped
_DNS_PROXY = re.compile(r"DNS Request: [^ ]+ - [0-9]+ ([A-Z0-9]+) IN ([^ ]+) ", re.ASCII)


def _excl(cfg: Config) -> frozenset:
    x = cfg.worker_excl_extra
    return frozenset(x) if x else frozenset()


def _json_value(v, stats: Counter):
    """modifiedProperties[].newValue: JSON text parsed (bounded, review R4), else as it is."""
    if isinstance(v, str):
        if len(v) > NEWVALUE_MAX:
            stats["marks_newvalue_skipped"] += 1
            return None
        t = v.strip()
        if t[:1] in ('"', "[", "{"):
            try:
                from . import jsonio
                return jsonio.loads(t)
            except ValueError:
                return v
    return v


def _audit_names(props: dict, stats: Counter) -> list[str]:
    """App and secret display names of an Entra audit record (6.2 with R4): targets'
    displayName, and of modifiedProperties only the plain value of DisplayName /
    KeyDisplayName and the displayName members of KeyDescription entries; key ids, hints and
    types are never read."""
    out: list[str] = []
    low: list = []
    trs = _get(props, low, "targetResources") or ()
    if not isinstance(trs, list):
        return out
    for t in trs[:4]:
        if not isinstance(t, dict):
            continue
        dn = t.get("displayName")
        if isinstance(dn, str) and dn:
            out.append(dn)
        for mp in (t.get("modifiedProperties") or ())[:16]:
            if not isinstance(mp, dict):
                continue
            nm = _s(mp.get("displayName")).lower()
            if nm in _AUDIT_NAME_PROPS:
                v = _json_value(mp.get("newValue"), stats)
                if isinstance(v, list):
                    v = v[0] if v else None
                if isinstance(v, str) and v:
                    out.append(v)
            elif nm == "keydescription":
                v = _json_value(mp.get("newValue"), stats)
                for e in (v if isinstance(v, list) else ())[:16]:
                    if isinstance(e, str):
                        # the "[KeyIdentifier=...,KeyType=...,DisplayName=...]" text form:
                        # only the DisplayName member is read
                        dm = _KEY_DISPLAY.search(e)
                        if dm is not None:
                            if dm.group(1):
                                out.append(dm.group(1))
                            continue
                        e = _json_value(e, stats)
                    if isinstance(e, dict):
                        d = e.get("DisplayName", e.get("displayName"))
                        if isinstance(d, str) and d:
                            out.append(d)
    return out


def _kv_name(props: dict, rec: dict) -> str:
    """The raw object name of a Key Vault record (before extras_hash_names)."""
    low: list = []
    oid = _s(_get(props, low, "id"))
    if not oid:
        oid = _s(_get(props, low, "requestUri"))
    if not oid:
        return ""
    p = oid.split("://", 1)[-1].split("?", 1)[0].split("/")
    return p[2] if len(p) >= 3 else ""


def record_marks(rec: dict, props: dict, cat: str, cfg: Config, stats: Counter) -> str:
    """The marks of an extras record's named fields (design 0.1.7 6.2, 7.2): Defender command
    lines, folder path and file name; Entra audit target names (R4); the Key Vault object name;
    AKS object name, namespace and request path; the DNS query name. Prefixes (p:) of object
    names for the generic pass (7.6). Hashed names keep the class (R3)."""
    if not cfg.marks_enabled:
        return ""
    low: list = []
    ex = _excl(cfg)
    if cat == "mde_proc":
        texts = [_s(_get(props, low, k)) for k in ("ProcessCommandLine", "FolderPath",
                                                     "InitiatingProcessCommandLine", "FileName")]
        return M.text_marks(texts, excl=ex, stats=stats)
    if cat == "kv":
        name = _kv_name(props, rec)
        m = M.text_marks([name], excl=ex, stats=stats)
        if cfg.extras_hash_names:
            return M.hash_names(m, _name_hash)
        return M.with_prefixes(m, [name])
    if cat == "aad_audit":
        names = _audit_names(props, stats)
        m = M.text_marks(names, excl=ex, stats=stats)
        if cfg.extras_hash_names:
            return M.hash_names(m, _name_hash)
        return M.with_prefixes(m, names)
    if cat == "aks_audit":
        a = _aks_fields(rec, props)
        if a is None:
            return ""
        texts = [a["name"], a["namespace"], a["path"]]
        m = M.text_marks(texts, excl=ex, stats=stats)
        return M.with_prefixes(m, [a["namespace"], a["name"]]) if m else ""
    if cat == "dns":
        qn = _dns_fields(rec, props)[0]
        m = M.text_marks([qn], excl=ex, stats=stats)
        return M.with_prefixes(m, [qn.split(".", 1)[0]]) if m else ""
    return ""


def _aks_event(rec: dict, props: dict) -> dict | None:
    """The audit event of an AKS record: the JSON of properties.log / log_s (diagnostic
    setting shapes), or the resource-table row itself (AKSAudit, AKSAuditAdmin)."""
    log = props.get("log") if isinstance(props, dict) else None
    if log is None:
        log = rec.get("log_s", rec.get("log"))
    if isinstance(log, str) and log:
        try:
            from . import jsonio
            ev = jsonio.loads(log)
        except ValueError:
            return None
        return ev if isinstance(ev, dict) else None
    if isinstance(log, dict):
        return log
    return None


_DNS_KEEP = frozenset({"time", "timegenerated", "timestamp", "category", "type", "queryname",
                       "querytype", "responsecode", "sourceipaddress", "sourceip", "queryid",
                       "msg_s", "_resourceid", "resourceid", "tenantid", "operationname",
                       "properties", cisa.KEY.lower()})
_AKS_KEEP = ("auditID", "verb", "requestURI", "stageTimestamp", "requestReceivedTimestamp")


def _aks_reduced(ev: dict) -> dict:
    """An AKS audit event with only the keys extras._aks reads (sink redaction)."""
    out = {k: ev[k] for k in _AKS_KEEP if k in ev}
    if "requestURI" in out:
        out["requestURI"] = _s(out["requestURI"]).split("?", 1)[0]
    ref = ev.get("objectRef")
    if isinstance(ref, dict):
        out["objectRef"] = {k: ref[k] for k in ("name", "namespace", "resource") if k in ref}
    u = ev.get("user")
    if isinstance(u, dict) and "username" in u:
        out["user"] = {"username": u["username"]}
    ips = ev.get("sourceIPs")
    if isinstance(ips, list):
        out["sourceIPs"] = ips[:1]
    st = ev.get("responseStatus")
    if isinstance(st, dict) and "code" in st:
        out["responseStatus"] = {"code": st["code"]}
    return out


def jsonio_dumps(v) -> str:
    from . import jsonio
    return jsonio.dumps_compact(v)


def _aks_fields(rec: dict, props: dict) -> dict | None:
    """{name, namespace, resource, verb, user, ip, status, path, id, ts_text} of an AKS
    audit record; requestObject and responseObject are never read."""
    ev = _aks_event(rec, props)
    if ev is not None:
        ref = ev.get("objectRef") if isinstance(ev.get("objectRef"), dict) else {}
        user = ev.get("user") if isinstance(ev.get("user"), dict) else {}
        ips = ev.get("sourceIPs")
        st = ev.get("responseStatus") if isinstance(ev.get("responseStatus"), dict) else {}
        uri, aid = _s(ev.get("requestURI")), _s(ev.get("auditID"))
        verb, tt = _s(ev.get("verb")), _s(ev.get("stageTimestamp") or
                                          ev.get("requestReceivedTimestamp"))
    else:
        low: list = []
        src = rec
        ref = _unjson(_get(src, low, "ObjectRef"))
        user = _unjson(_get(src, low, "User"))
        ips = _unjson(_get(src, low, "SourceIps"))
        st = _unjson(_get(src, low, "ResponseStatus"))
        uri, aid = _s(_get(src, low, "RequestUri")), _s(_get(src, low, "AuditId"))
        verb, tt = _s(_get(src, low, "Verb")), ""
        if not ref and not uri and not verb:
            return None
        ref = ref if isinstance(ref, dict) else {}
        user = user if isinstance(user, dict) else {}
        st = st if isinstance(st, dict) else {}
    ip = ""
    if isinstance(ips, list) and ips:
        ip = _s(ips[0])
    elif isinstance(ips, str):
        ip = ips.split(",", 1)[0].strip()
    code = st.get("code")
    return {"name": _s(ref.get("name")), "namespace": _s(ref.get("namespace")),
            "resource": _s(ref.get("resource")), "verb": verb, "user": _s(user.get("username")),
            "ip": strip_ip_port(ip), "status": code if isinstance(code, int) else 0,
            "path": uri.split("?", 1)[0], "id": aid, "ts_text": tt}


def _unjson(v):
    if isinstance(v, str) and v[:1] in ("{", "["):
        try:
            from . import jsonio
            return jsonio.loads(v)
        except ValueError:
            return v
    return v


def _dns_fields(rec: dict, props: dict) -> tuple[str, str, str, str]:
    """(query name, response code, query type, source IP) of a DNS record: DNSQueryLogs (DNS
    security policy), AZFWDnsQuery (Azure Firewall structured) or the legacy
    AzureFirewallDnsProxy msg_s text (a fixed regex for the name and type only)."""
    low: list = []
    src = props if props else rec
    qn = _s(_get(src, low, "QueryName"))
    if qn:
        rc = _get(src, low, "ResponseCode")
        if isinstance(rc, (int, float)) or (isinstance(rc, str) and rc.isdigit()):
            rcode = "NXDOMAIN" if int(rc) == 3 else str(int(rc))
        else:
            rcode = _s(rc).upper()
        ip = _s(_get(src, low, "SourceIpAddress") or _get(src, low, "SourceIp"))
        return qn.rstrip("."), rcode, _s(_get(src, low, "QueryType")).upper(), strip_ip_port(ip)
    msg = _s(rec.get("msg_s") or props.get("msg") if isinstance(props, dict) else rec.get("msg_s"))
    m = _DNS_PROXY.search(msg) if msg else None
    if m is None:
        return "", "", "", ""
    rcode = "NXDOMAIN" if " NXDOMAIN " in msg else ""
    head = msg.split(" - ", 1)[0]
    ip = strip_ip_port(head.rsplit(" ", 1)[-1]) if head else ""
    return m.group(2).rstrip("."), rcode, m.group(1), ip


def _aks(rec, props, cfg, stats, force: bool = False) -> ExtraEvent | None:
    """An AKS audit record with a mark (7.4); others are dropped (extras_rejected_aks)."""
    a = _aks_fields(rec, props)
    if a is None:
        stats["extras_bad_record"] += 1
        return None
    m = record_marks(rec, props, "aks_audit", cfg, stats)
    if not m:
        stats["extras_rejected_aks"] += 1
        return None
    ts = _time(rec, props)
    if ts is None and a["ts_text"]:
        from .parser import parse_time
        ts = parse_time(a["ts_text"])
    if ts is None:
        stats["extras_bad_time"] += 1
        return None
    u = a["user"]
    actor = ("sa:" + u[len("system:serviceaccount:"):]) if u.startswith("system:serviceaccount:") \
        else (("upn:" + u.lower()) if u else "")
    eid = "aks|" + (a["id"] or f"{ts}|{a['verb']}|{a['resource']}")
    return ExtraEvent(eid, "aks_audit", "mark", ts, a["ip"], actor, "", a["resource"], "",
                      f"{a['verb']};{a['status']}", a["status"] < 400, "", m)


def _dns(rec, props, cfg, stats, force: bool = False) -> ExtraEvent | None:
    """A DNS query with a name mark (7.4); others are dropped (extras_rejected_dns)."""
    qn, rcode, qtype, ip = _dns_fields(rec, props)
    if not qn:
        stats["extras_bad_record"] += 1
        return None
    m = record_marks(rec, props, "dns", cfg, stats)
    if not m:
        stats["extras_rejected_dns"] += 1
        return None
    ts = _time(rec, props)
    if ts is None:
        stats["extras_bad_time"] += 1
        return None
    low: list = []
    qid = _s(_get(props if props else rec, low, "QueryId") or "")
    eid = f"dns|{ts}|{ip}|{qid}|{M.parse(m)['n'][:1]}"
    return ExtraEvent(eid, "dns", "mark", ts, ip, "", "", qtype, "", rcode,
                      rcode != "NXDOMAIN", "", m)


_PARSERS = {"mde_proc": _mde, "kv": _kv, "aad_audit": _audit, "aad_signin": _signin,
            "graph": _graph, "aks_audit": _aks, "dns": _dns}
_MARKED = frozenset({"mde_proc", "kv", "aad_audit"})


# The cheap rejects a CISA indicator overrides (DESIGN.md 26.3, the extras keep rule): a record
# with a text hit or a listed address in an IP field is kept as an "ioc_event" of its source.
KEEPABLE = frozenset({"extras_rejected_parent", "extras_rejected_child",
                      "extras_rejected_kv_resource", "extras_rejected_kv_op",
                      "extras_rejected_audit_op"})
_FORCE = frozenset({"mde_proc", "kv", "aad_audit"})


def parse_extra(rec: dict, cat: str, cfg: Config, stats: Counter) -> ExtraEvent | None:
    """One extra-source record -> ExtraEvent, or None (the reason counted in `stats`). With
    CISA rules on, the event's `ioc` is the record's slot merged with the roles of its IP
    fields, and a record a cheap reject would drop is kept as kind "ioc_event" when its slot
    or the IP-set test hits (counted extras_kept_ioc). Marks (design 0.1.7 6.2, R24): the
    event carries the tokens of its named fields; a record a cheap reject would drop is kept
    as kind "mark" (counted extras_kept_mark) when it has a task path, loot name, keyword or
    name token, or as kind "mark_id" (folded into the run's bounded ID map, never an episode)
    when it has bare worker IDs only. AKS and DNS records exist only as marks."""
    fn = _PARSERS.get(cat)
    if fn is None:
        stats["extras_unknown_source"] += 1
        return None
    props = _props(rec) if cat != "kv" else (_props(rec) or {})
    if cat in MARKS_ONLY:
        try:
            return fn(rec, props, cfg, stats)
        except (TypeError, AttributeError, KeyError):
            stats["extras_bad_record"] += 1
            return None
    m = cisa.for_cfg(cfg)
    tmp: Counter = Counter()
    try:
        mk = record_marks(rec, props, cat, cfg, tmp) if cat in _MARKED else ""
        ev = fn(rec, props, cfg, tmp)
        cs: Counter = Counter()
        sup = cisa.suppress_map(cfg.cisa_suppress) if m is not None and cfg.cisa_suppress \
            else None
        slot = cisa.record_slot(m, rec, cat, cs, sup) if m is not None else ""
        if ev is None and cat in _FORCE and KEEPABLE.intersection(tmp):
            if m is not None and (slot or m.ipset_hit(rec, cat)):
                ev = fn(rec, props, cfg, Counter(), force=True)
                if ev is not None:
                    tmp = Counter({"extras_kept_ioc": 1})
            elif mk:
                kc = M.keep_class(mk)
                if kc:
                    ev = fn(rec, props, cfg, Counter(), force=True)
                    if ev is not None:
                        ev = ev._replace(kind=kc)
                        tmp = Counter({"extras_kept_mark" if kc == "mark"
                                       else "extras_kept_mark_id": 1})
        if ev is not None and mk:
            ev = ev._replace(marks=mk)
        if ev is not None and m is not None:
            roles = m.roles(rec, cat)
            if roles and sup:
                roles = [x for x in cisa.apply_suppress(";".join(roles), cat, sup, cs).split(";")
                         if x]
            ioc = cisa.merge(slot, roles)
            if ioc:
                ev = ev._replace(ioc=ioc)
                cs["cisa_extras_events"] += 1
            cisa.count_hits(cs, cat, ioc)
        stats.update(cs)
        stats.update(tmp)
        return ev
    except (TypeError, AttributeError, KeyError):
        stats.update(tmp)
        stats["extras_bad_record"] += 1
        return None


# ----------------------------------------------------------------------------- redaction

def redact_extra(rec: dict, cat: str, cfg: Config) -> dict:
    """redact_extra_body (below) plus the CISA key: the raw record is matched first and its
    slot stored as webprintCisa ('' when nothing hit; DESIGN.md 26.3), so the redacted text
    is never matched again. A record that already carries the key keeps it."""
    out = _redact_extra(rec, cat, cfg)
    m = cisa.for_cfg(cfg)
    if m is not None and isinstance(out, dict) and cisa.stored_key(rec) is None:
        out[cisa.KEY] = m.cell(rec, cat)
    elif m is not None and isinstance(out, dict):
        out[cisa.KEY] = cisa.stored_key(rec)
    return out


def _redact_extra(rec: dict, cat: str, cfg: Config) -> dict:
    """A copy of an extra-source record safe to write to disk (eventhub.JsonlSink): command
    lines replaced by their verbs, Key Vault object versions and request queries removed
    (names hashed with extras_hash_names), audit modifiedProperties dropped (they can hold key
    ids), Graph and sign-in query strings removed. The shape is kept, so parse_extra reads the
    redacted record the same way."""
    out = dict(rec)
    props = _props(rec)
    flat = props is rec
    p = dict(props)
    if cat == "mde_proc":
        child = _proc(_s(_get(p, [], "FileName")))
        # every command-line column, in any spelling (the parser reads them case-insensitively)
        for k in [k for k in p if type(k) is str and "commandline" in k.lower()]:
            v = verbs_of(child if k.lower() == "processcommandline" else "", _s(p[k]))
            p[k] = "[redacted; verbs: " + ",".join(v) + "]"
    elif cat == "kv":
        if isinstance(p.get("id"), str):
            obj = _kv_object(p["id"], cfg)
            base = p["id"].split("://", 1)
            host = base[1].split("/", 1)[0] if len(base) == 2 else ""
            p["id"] = f"https://{host}/{obj}" if obj else ""
        if "requestUri" in p:
            p["requestUri"] = _s(p["requestUri"]).split("?", 1)[0]
            if cfg.extras_hash_names and p.get("id"):
                p["requestUri"] = p["id"]
        p.pop("clientInfo", None)
    elif cat == "aad_audit":
        trs = []
        raw_trs = p.get("targetResources") or ()
        rec_app = _detail_app_id(p.get("additionalDetails"))
        n_apps = sum(1 for t in raw_trs if isinstance(t, dict)
                     and _s(t.get("type")).lower() == "application")
        for t in raw_trs:
            if isinstance(t, dict):
                app_id = (_target_app_id(t) or (rec_app if n_apps == 1 else "")) \
                    if _s(t.get("type")).lower() == "application" else ""
                t = {k: v for k, v in t.items() if k != "modifiedProperties"}
                if app_id:
                    t["appId"] = app_id          # the client id the join needs, nothing else
            trs.append(t)
        if "targetResources" in p:
            p["targetResources"] = trs
        p.pop("additionalDetails", None)
    elif cat == "graph":
        for k in ("requestUri", "RequestUri"):
            if k in p:
                p[k] = _s(p[k]).split("?", 1)[0]
    elif cat == "dns":
        # only what extras._dns reads (never answers or other resolver detail)
        for k in [k for k in p if not (type(k) is str and k.lower() in _DNS_KEEP)]:
            del p[k]
    elif cat == "aks_audit":
        # only what extras._aks reads: never requestObject / responseObject / annotations
        for k in [k for k in p if type(k) is str and k.lower() in ("log", "log_s")]:
            ev = _aks_event({}, {"log": p[k]})
            p[k] = jsonio_dumps(_aks_reduced(ev)) if ev is not None else ""
        for k in [k for k in p if type(k) is str and k.lower() in (
                "requestobject", "responseobject", "annotations")]:
            del p[k]
        if not flat:
            for k in [k for k in out if type(k) is str and k.lower() in ("log", "log_s")]:
                ev = _aks_event({}, {"log": out[k]})
                out[k] = jsonio_dumps(_aks_reduced(ev)) if ev is not None else ""
    if flat:
        return p                       # a flat record: the redacted columns are the record
    if "properties" in out or "Properties" in out:
        out["properties" if "properties" in out else "Properties"] = p
    return out


# ------------------------------------------------------------------------------ episodes

def episode_key(ev: ExtraEvent) -> str:
    """The reduce key of an extra event (section 13.9): mde_proc by (device, web parent), kv by
    (vault, actor, ip), aad_signin by ip, graph by (actor, ip); audit events are their own."""
    s = ev.source
    if s == "mde_proc":
        return f"x:mde_proc|{ev.device}|{ev.parent}"
    if s == "kv":
        return f"x:kv|{ev.device}|{ev.actor}|{ev.ip}"
    if s == "aad_signin":
        return f"x:aad_signin|{ev.ip}"
    if s == "graph":
        return f"x:graph|{ev.actor}|{ev.ip}"
    return f"x:aad_audit|{ev.id}"


class EpisodeAcc:
    """One episode of one key: first/last, counts, a sliding-window maximum, distinct targets
    (<= 64), verbs and identities. Closed after cfg.idle_gap without events."""
    __slots__ = ("source", "key", "first", "last", "n", "ok", "fail", "win", "peak", "fwin",
                 "fpeak", "after_burst_ok", "targets", "verbs", "ips", "actors", "device",
                 "parent", "ops", "rwin", "rcnt", "rpeak", "window", "ids", "cx")

    def __init__(self, source: str, key: str, window: float) -> None:
        self.source, self.key, self.window = source, key, window
        self.first = self.last = None
        self.n = self.ok = self.fail = self.peak = self.fpeak = self.rpeak = 0
        self.after_burst_ok = 0
        self.win: deque = deque()
        self.fwin: deque = deque()
        self.rwin: deque = deque()
        self.rcnt: dict = {}
        self.targets: dict = {}
        self.verbs: set = set()
        self.ips: dict = {}
        self.actors: dict = {}
        self.device = self.parent = ""
        self.ops: Counter = Counter()
        self.ids: list = []
        self.cx = None                  # cisa.SummaryAcc of the events with indicator hits

    def add(self, ev: ExtraEvent, cfg: Config) -> None:
        ts = ev.ts
        if self.first is None:
            self.first = ts
            self.device = ev.device
            self.parent = ev.parent if ev.source == "mde_proc" else ""
        self.last = ts if self.last is None or ts > self.last else self.last
        self.n += 1
        if len(self.ids) < 3:
            self.ids.append(ev.id)
        w = self.window
        dq = self.win
        dq.append(ts)
        while ts - dq[0] > w:
            dq.popleft()
        if len(dq) > self.peak:
            self.peak = len(dq)
        if ev.ok:
            self.ok += 1
            if self.source == "aad_signin" and self.fpeak >= cfg.signin_fail_burst:
                self.after_burst_ok += 1
        else:
            self.fail += 1
            fq = self.fwin
            fq.append(ts)
            while ts - fq[0] > w:
                fq.popleft()
            if len(fq) > self.fpeak:
                self.fpeak = len(fq)
        t = ev.target
        if t:
            if t in self.targets:
                self.targets[t] += 1
            elif len(self.targets) < TARGETS_CAP:
                self.targets[t] = 1
            if self.source == "graph":
                self._routes(ts, ev.parent or t, cfg.agentic_window)
        if ev.source == "mde_proc" and ev.detail:
            for v in ev.detail.split(";", 1)[0].split(","):
                if v:
                    self.verbs.add(v)
        if ev.ip and len(self.ips) < 8:
            self.ips[ev.ip] = self.ips.get(ev.ip, 0) + 1
        if ev.actor and len(self.actors) < 8:
            self.actors[ev.actor] = self.actors.get(ev.actor, 0) + 1
        if ev.source in ("kv", "aad_audit") and ev.detail and len(self.ops) < 16:
            self.ops[ev.detail] += 1
        if ev.ioc:
            m = cisa.for_cfg(cfg)
            if m is not None:
                if self.cx is None:
                    self.cx = cisa.SummaryAcc(m, EPISODE_CISA_IDS)
                au = cisa.authorizer(cfg)
                self.cx.add(ev.ioc, ev.source, ts, bool(au) and au(ev.ip, ev.actor, "", ts))

    def _routes(self, ts: float, route: str, window: float) -> None:
        dq, c = self.rwin, self.rcnt
        dq.append((ts, route))
        c[route] = c.get(route, 0) + 1
        while ts - dq[0][0] > window:
            _, k = dq.popleft()
            n = c[k] - 1
            if n:
                c[k] = n
            else:
                del c[k]
        if len(c) > self.rpeak:
            self.rpeak = len(c)

    def qualifies(self, cfg: Config) -> tuple[bool, bool]:
        """(qualifies on its own, worth a novelty check against the extras profile). An episode
        with medium or strong CISA indicators, or an attributed non-shared listed address,
        qualifies whatever its source (DESIGN.md 26.5)."""
        q, nov = self._qualifies(cfg)
        if not q and self.cx is not None and cisa.qualifies(self.cx.to_dict()):
            q = True
        return q, nov

    def _qualifies(self, cfg: Config) -> tuple[bool, bool]:
        s = self.source
        if s == "mde_proc":
            return (bool(self.verbs & QUALIFYING_VERBS) or self.peak >= cfg.proc_velocity,
                    bool(self.targets))
        if s == "kv":
            return (self.peak >= cfg.kv_burst or len(self.targets) >= cfg.kv_distinct,
                    self.n >= 3)
        if s == "aad_audit":
            return True, False
        if s == "aad_signin":
            return self.fpeak >= cfg.signin_fail_burst, False
        if s == "graph":
            return self.rpeak >= cfg.graph_burst_ops, False
        return False, False

    def to_dict(self) -> dict:
        tg = sorted(self.targets.items(), key=lambda kv: (-kv[1], kv[0]))
        return {"source": self.source, "key": self.key, "stage": STAGE_OF[self.source],
                "first": self.first, "last": self.last, "n": self.n, "peak": self.peak,
                "fail_peak": self.fpeak, "route_peak": self.rpeak, "ok": self.ok,
                "fail": self.fail, "success_after_burst": self.after_burst_ok,
                "targets": len(self.targets), "examples": [t for t, _ in tg[:EXAMPLES]],
                "children": sorted(self.targets)[:PROFILE_CHILDREN] if self.source == "mde_proc" else [],
                "verbs": sorted(self.verbs),
                "ips": sorted(self.ips, key=lambda k: (-self.ips[k], k)),
                "actors": sorted(self.actors, key=lambda k: (-self.actors[k], k)),
                "device": self.device, "parent": self.parent,
                "ops": dict(sorted(self.ops.items())), "ids": list(self.ids),
                **({"cisa": cisa.episode_cisa(self.cx.to_dict())} if self.cx is not None
                   else {})}


EPISODE_CISA_IDS = 16


def _window(source: str, cfg: Config) -> float:
    return {"mde_proc": cfg.proc_window, "kv": cfg.kv_window,
            "aad_signin": cfg.signin_window}.get(source, cfg.agentic_window)


def episodes(events: Iterable[ExtraEvent], cfg: Config, stats: Counter | None = None
             ) -> Iterator[dict]:
    """Episodes of events sorted by (key, ts, id): an episode of a key closes after idle_gap
    without events. Yields every episode as a dict with "qualified" and "novelty" marks;
    adjacent duplicates (the same id redelivered) are dropped and counted."""
    if stats is None:
        stats = Counter()
    acc: EpisodeAcc | None = None
    key = None
    prev_id = None
    gap = cfg.idle_gap
    for ev in events:
        k = episode_key(ev)
        if ev.id == prev_id and k == key:
            stats["extras_duplicates"] += 1
            continue
        prev_id = ev.id
        if acc is not None and (k != key or ev.ts - acc.last > gap):
            yield _close(acc, cfg)
            acc = None
        if acc is None:
            acc = EpisodeAcc(ev.source, k, _window(ev.source, cfg))
            key = k
        acc.add(ev, cfg)
    if acc is not None:
        yield _close(acc, cfg)


def _close(acc: EpisodeAcc, cfg: Config) -> dict:
    d = acc.to_dict()
    q, nov = acc.qualifies(cfg)
    d["qualified"], d["novelty"] = q, nov
    return d


_SIGNIN_KEY = "x:aad_signin|"


def reduce_events(events: Iterable[ExtraEvent], cfg: Config, stats: Counter, *,
                  presorted: bool = False, signins: dict | None = None,
                  marks=None) -> list[dict]:
    """The reduce step of one partition: sort, build episodes, keep the qualifying ones and the
    novelty candidates (the parent checks those against the extras profile), earliest first,
    at most extras_max_events. `presorted`: `events` already come in (key, ts, id) order (the
    X-REDUCE merge), so they are streamed instead of collected and sorted. `signins` (Threat
    IPs, DESIGN.md section 25): the fail and ok counts of every closed aad_signin episode,
    qualifying or not, are added to signins[ip] = [fail, ok] (an empty IP is skipped)."""
    if not presorted:
        events = sorted(events, key=lambda e: (episode_key(e), e.ts, e.id))
    # marks (design 0.1.7 6.4): folded into `marks` (artex.XMarks); "mark" / "mark_id"
    # events never become episodes
    from .artex import tap
    events = tap(events, marks)
    out = []
    for d in episodes(events, cfg, stats):
        stats[f"episodes_{d['source']}"] += 1
        if signins is not None and d["source"] == "aad_signin":
            ip = d["key"][len(_SIGNIN_KEY):]
            if ip:
                c = signins.get(ip)
                if c is None:
                    signins[ip] = [d["fail"], d["ok"]]
                else:
                    c[0] += d["fail"]
                    c[1] += d["ok"]
        if d["qualified"] or d["novelty"]:
            out.append(d)
    out.sort(key=lambda d: (d["first"], d["key"]))
    if len(out) > cfg.extras_max_events:
        stats["extras_truncated"] += len(out) - cfg.extras_max_events
        out = out[:cfg.extras_max_events]
    return out


# --------------------------------------------------------------------------- the profile

def _kv_actor(d: dict) -> str:
    return f"{d['device']}|{d['actors'][0] if d['actors'] else ''}"


def learn_profile(profile: dict, eps: Iterable[dict], cfg: Config) -> dict:
    """The extras profile (section 13.9): KV (vault, actor) -> known /24s (<= 16), (device,
    parent) -> known children (<= 32), Graph actor -> known /24s (<= 16). At most
    PROFILE_KEYS keys per table; insertion order is kept and the oldest dropped."""
    kvt = profile.setdefault("kv", {})
    mde = profile.setdefault("mde", {})
    gr = profile.setdefault("graph", {})
    for d in eps:
        s = d["source"]
        if s == "kv":
            nets = kvt.setdefault(_kv_actor(d), [])
            for ip in d["ips"]:
                n = subnet_of(ip) if ip else ""
                if n and n not in nets and len(nets) < PROFILE_NETS:
                    nets.append(n)
        elif s == "mde_proc":
            ch = mde.setdefault(f"{d['device']}|{d['parent']}", [])
            for c in d["children"]:
                if c not in ch and len(ch) < PROFILE_CHILDREN:
                    ch.append(c)
        elif s == "graph":
            nets = gr.setdefault(d["actors"][0] if d["actors"] else "", [])
            for ip in d["ips"]:
                n = subnet_of(ip) if ip else ""
                if n and n not in nets and len(nets) < PROFILE_NETS:
                    nets.append(n)
    for t in (kvt, mde, gr):
        while len(t) > PROFILE_KEYS:
            del t[next(iter(t))]
    return profile


def is_novel(d: dict, profile: dict) -> bool:
    """A novelty candidate that the profile has not seen: a new child of a (device, parent), or
    a KV (vault, actor) read from a /24 it never used. An empty profile never makes novelty
    (nothing was learned, so nothing is 'new')."""
    if not profile:
        return False
    if d["source"] == "mde_proc":
        known = profile.get("mde", {}).get(f"{d['device']}|{d['parent']}")
        if known is None:
            return bool(profile.get("mde"))
        return any(c not in known for c in d["children"])
    if d["source"] == "kv":
        known = profile.get("kv", {}).get(_kv_actor(d))
        if known is None:
            return bool(profile.get("kv")) and d["n"] >= 3
        return d["n"] >= 3 and any(subnet_of(ip) not in known for ip in d["ips"] if ip)
    return False


def qualifying(eps: Iterable[dict], profile: dict) -> list[dict]:
    """Episodes that qualify on their own or by novelty against the profile."""
    out = []
    for d in eps:
        if d["qualified"]:
            out.append(d)
        elif d["novelty"] and is_novel(d, profile):
            d = dict(d)
            d["qualified"] = True
            d["why"] = "novel"
            out.append(d)
    return out
