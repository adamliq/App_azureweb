"""KQL hunting queries from a webprint report (design 0.1.7 section 8, review R10, R12, R13).

``export(report, opts) -> str`` turns a finished report into a text file of Microsoft Sentinel /
Log Analytics hunting queries: one section per (what x table), each query self-contained.
The file is a download (CLI ``webprint kql``, ``detect --kql``, the app's export menus in
0.1.7 stage F). The queries read data and change nothing; the analysis stays in Splunk.

What is exported:

* ``hifi``: the High-fidelity Threat IPs (``hifi.evaluate``), with the block-list exclusions of
  the ``txt`` export (no allow-listed, shared, proxy, multi-client or non-global rows);
* ``threats``: Threat IPs with an attack tier of medium or above (at most ``max_ips``), each
  with its fired detections as catalogue ids in a comment line;
* ``workers``: the shown ARTEX-style worker IDs (``report.artex.workers``) and a generic
  worker-pattern hunt that works without known IDs;
* ``names``: the self-naming token literals and classes of ``report.artex.names`` and the
  generic name hunt.

Worker IDs and name tokens follow Renzon Cruz, "ARTEX workers leave their ID on your machines"
(24 Dec 2026) and "ARTEX leaves its name in your logs" (25 Dec 2026), and Wiz, "Inside Agentic
Offensive Frameworks: Intent IDs" (25 Nov 2026). The patterns and queries are webprint's own.

Injection safety (design 8.3, R10, R12): the query text is made of constants (``TEMPLATES``).
The only report values that reach it are re-validated at emit time with full-string ASCII
matching against a closed grammar (a canonical single IP address, ``i`` + 2-7 digits, the name
token grammar, a catalogue id, an integer time inside 2000-2100, a fixed tier word) and written
through ``kql_str`` (printable ASCII only; ``\\`` and ``"`` escaped). Comments carry fixed text
and validated values only, so no data can start a new line. Regexes are KQL verbatim strings
of constants, never built from data. Addresses that are CISA-authorised, allow-listed (any
level) or an authorised tester never enter an IP list.

This module is pure: the same report and options give the same bytes (the JS twin
``splunk/ui/src/engine/kql.js``, stage E, must give identical text: ``kql_vectors.json``).
"""
from __future__ import annotations

import math
import re
from typing import Iterable, Mapping, Sequence

from . import allowlist as AL
from .target import _parse_one

KQL_VERSION = "v1"
WHATS = ("hifi", "threats", "workers", "names")
GROUPS = ("agw", "afd", "apim", "app", "host", "identity", "kv", "aks", "dns", "smb")
GROUP_ALIASES = {"web": ("agw", "afd", "apim", "app"), "all": GROUPS}
LOOKBACKS = ("run", "7d", "14d", "30d")
MAX_IPS = 500
LIST_CHUNK = 500                 # items per dynamic([...]) literal
DETECTIONS_MAX = 20              # catalogue ids per threat comment line
DAY = 86400
T_MIN = 946684800                # 2000-01-01T00:00:00Z
T_MAX = 4102444800               # 2100-01-01T00:00:00Z
TIERS = ("high", "medium")

# --- validators (review R10: full-string, ASCII only) ----------------------------------------

IP_SRC = r"[0-9a-f:.]{2,39}"
CIDR_SRC = r"[0-9a-f:.]{2,39}/[0-9]{1,3}"
WORKER_ID_SRC = r"i[0-9]{2,7}"
TOKEN_SRC = r"[a-z0-9][a-z0-9_\-]{2,39}"
CATALOGUE_SRC = r"[A-Z]{2,5}-[0-9]{3}"
RUN_SRC = r"[A-Za-z0-9_.:\-]{1,64}"
ISO_SRC = r"([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})Z"

_RE_IP = re.compile(IP_SRC, re.ASCII)
_RE_CIDR = re.compile(CIDR_SRC, re.ASCII)
_RE_WORKER_ID = re.compile(WORKER_ID_SRC, re.ASCII)
_RE_TOKEN = re.compile(TOKEN_SRC, re.ASCII)
_RE_CATALOGUE = re.compile(CATALOGUE_SRC, re.ASCII)
_RE_RUN = re.compile(RUN_SRC, re.ASCII)
_RE_ISO = re.compile(ISO_SRC, re.ASCII)
_ZERO = {4: 0, 6: 0}

BARE = ("artex", "artx", "pentest")
EXCLUDED_IDS = ("i16", "i32", "i64", "i128", "i386", "i486", "i586", "i686", "i915")


def _full(rx: re.Pattern, s) -> bool:
    return isinstance(s, str) and rx.fullmatch(s) is not None


def kql_ip(x) -> str:
    """The canonical text of one IPv4 or IPv6 address (no prefix, no scope id, no
    IPv4-mapped form, no leading zeros), re-validated; ValueError otherwise."""
    if not isinstance(x, str) or "/" in x:
        raise ValueError("not a single address")
    net, code = _parse_one(x, _ZERO)
    if code is not None or net is None or net.prefixlen != net.max_prefixlen:
        raise ValueError("not a single address")
    s = str(net.network_address)
    if not _full(_RE_IP, s):
        raise ValueError("not a single address")
    return s


def kql_cidr(x) -> str:
    """The canonical text of one CIDR without host bits, re-validated; ValueError otherwise."""
    if not isinstance(x, str) or x.count("/") != 1:
        raise ValueError("not a CIDR")
    net, code = _parse_one(x, _ZERO)
    if code is not None or net is None:
        raise ValueError("not a CIDR")
    host, hcode = _parse_one(x.split("/", 1)[0], _ZERO)
    if hcode is not None or int(host.network_address) != int(net.network_address):
        raise ValueError("not a CIDR")
    s = str(net)
    if not _full(_RE_CIDR, s):
        raise ValueError("not a CIDR")
    return s


def kql_worker(x) -> str:
    if not _full(_RE_WORKER_ID, x) or x in EXCLUDED_IDS:
        raise ValueError("not a worker id")
    return x


def kql_token(x) -> str:
    if not _full(_RE_TOKEN, x):
        raise ValueError("not a name token")
    return x


def kql_catalogue(x) -> str:
    if not _full(_RE_CATALOGUE, x):
        raise ValueError("not a catalogue id")
    return x


def _civil_from_days(z: int) -> tuple[int, int, int]:
    z += 719468
    era = z // 146097
    doe = z - era * 146097
    yoe = (doe - doe // 1460 + doe // 36524 - doe // 146096) // 365
    y = yoe + era * 400
    doy = doe - (365 * yoe + yoe // 4 - yoe // 100)
    mp = (5 * doy + 2) // 153
    d = doy - (153 * mp + 2) // 5 + 1
    m = mp + 3 if mp < 10 else mp - 9
    return (y + 1 if m <= 2 else y), m, d


def iso(t) -> str:
    """YYYY-MM-DDTHH:MM:SSZ of epoch seconds (floored), integer arithmetic only."""
    if isinstance(t, bool) or not isinstance(t, (int, float)):
        raise ValueError("not a time")
    if isinstance(t, float) and not math.isfinite(t):
        raise ValueError("not a time")
    s = int(math.floor(t))
    if s < T_MIN or s >= T_MAX:
        raise ValueError("time outside 2000..2100")
    days, rem = divmod(s, DAY)
    y, m, d = _civil_from_days(days)
    return f"{y:04d}-{m:02d}-{d:02d}T{rem // 3600:02d}:{rem % 3600 // 60:02d}:{rem % 60:02d}Z"


def kql_time(t) -> str:
    return f"datetime({iso(t)})"


def parse_iso(s) -> int:
    """Epoch seconds of a YYYY-MM-DDTHH:MM:SSZ text inside 2000..2100; ValueError otherwise."""
    m = _RE_ISO.fullmatch(s) if isinstance(s, str) else None
    if m is None:
        raise ValueError("not an ISO time")
    y, mo, d, hh, mi, ss = (int(g) for g in m.groups())
    if not (1 <= mo <= 12 and 1 <= d <= 31 and hh <= 23 and mi <= 59 and ss <= 59):
        raise ValueError("not an ISO time")
    t = AL._days_from_civil(y, mo, d) * DAY + hh * 3600 + mi * 60 + ss
    if iso(t) != s:                       # 31 February and the like
        raise ValueError("not an ISO time")
    return t


def kql_str(s) -> str:
    """A KQL string literal of a value that already passed its validator: printable ASCII only
    (anything else raises ValueError), ``\\`` -> ``\\\\`` and ``"`` -> ``\\"``."""
    if not isinstance(s, str) or any(not (" " <= c <= "~") for c in s):
        raise ValueError("refused string")
    return '"' + s.replace("\\", "\\\\").replace('"', '\\"') + '"'


def kql_list(items: Sequence[str]) -> str:
    """dynamic([...]) of kql_str items; longer lists are array_concat of 500-item chunks."""
    chunks = [items[i:i + LIST_CHUNK] for i in range(0, len(items), LIST_CHUNK)] or [[]]
    lits = ["dynamic([" + ", ".join(kql_str(x) for x in c) + "])" for c in chunks]
    return lits[0] if len(lits) == 1 else "array_concat(" + ", ".join(lits) + ")"


def verbatim(s: str) -> str:
    """A KQL verbatim string of a constant ("" for each "); constants only."""
    if any(not (" " <= c <= "~") for c in s):
        raise ValueError("refused constant")
    return '@"' + s.replace('"', '""') + '"'


# --- constant templates (design 8.4, review R12) ---------------------------------------------

# worker-ID boundary set (marks.B_CLASS): / \ _ - space ' " = .
_B = r"""[/\\_\- '"=.]"""
REGEX = {
    "wp_worker_re": r"(?:^|" + _B + r")(i[0-9]{2,7})(?:$|" + _B + r")",
    "wp_bnd_re": r"(" + _B + r")",
    "wp_task_re": r"(?:^|[/\\])tasks[/\\][0-9]{1,6}[/\\](i[0-9]{2,7})(?:$|" + _B + r")",
    "wp_loot_re": r"""(?:^|[/\\ '"=])(i[0-9]{2,7})_[a-z0-9][a-z0-9.\-]{0,62}__""",
    "wp_name_re": r"(?:^|[^a-z0-9])(artex|artx|pentest)",
    "wp_tok_re": r"(?:^|[^a-z0-9])((?:artex|artx|pentest)(?:[_\-][a-z0-9]{1,16}){0,3})"
                 r"(?:$|[^a-z0-9])",
}
# name class -> regex (review R12): a class not in this table is skipped and counted; class
# text is never written into a query
CLASS_RE = (
    ("artx_<hex8>", r"artx_[0-9a-f]{8}"),
    ("artex_<hex8>", r"artex_[0-9a-f]{8}"),
    ("artx-<hex8>", r"artx-[0-9a-f]{8}"),
    ("artex-<hex8>", r"artex-[0-9a-f]{8}"),
    ("artex_N", r"artex_[0-9]{1,16}"),
    ("artx_N", r"artx_[0-9]{1,16}"),
    ("artex-N", r"artex-[0-9]{1,16}"),
    ("artx-N", r"artx-[0-9]{1,16}"),
    ("pentest_N", r"pentest_[0-9]{1,16}"),
    ("pentest-N", r"pentest-[0-9]{1,16}"),
)
_CLASS = dict(CLASS_RE)


def _dz(col: str, default: str = '""') -> str:
    """An AzureDiagnostics column that may not exist in a workspace."""
    return f'column_ifexists("{col}", {default})'


def _dec(expr: str) -> str:
    """Lower-cased, URL-decoded text (the raw text when it does not decode)."""
    return f"tolower(coalesce(url_decode({expr}), {expr}))"


_T = "first = min(TimeGenerated), last = max(TimeGenerated)"

# One entry per table. ``ip``: client-address expressions tried in order (None: no IP hunt);
# ``ip_sum``: the aggregates of the IP hunt; ``ip_by``: its extra group-by columns; ``txt``:
# the text the worker and name hunts read (None: no text hunt); ``by``: their group-by
# columns; ``extra``: more aggregates of the text hunts; ``generic``: "path" (task paths and
# loot names) or "bare" (every worker-ID-like token outside the exclusions; host tables);
# ``verified``: the column names were checked against Microsoft Learn; ``ext``: a step after
# the time filter of every query; ``pre``: a step after it in the text hunts only.
TABLES = (
    {"key": "agw_access", "group": "agw", "title": "Application Gateway access log (AGWAccessLogs)",
     "src": "AGWAccessLogs", "ip": ("ClientIp",), "n": "requests",
     "ip_sum": "statuses = make_set(HttpStatus, 10), waf_modes = make_set(WafMode, 2)",
     "ip_by": "Host",
     "txt": _dec("OriginalRequestUriWithArgs"), "by": "wp_ip = ClientIp, Host", "extra": "",
     "generic": "path", "verified": True},
    {"key": "agw_firewall", "group": "agw", "title": "Application Gateway firewall log (AGWFirewallLogs)",
     "src": "AGWFirewallLogs", "ip": ("ClientIp",), "n": "matches",
     "ip_sum": "transactions = dcount(TransactionId)", "ip_by": "RuleSetType, RuleId, Action",
     "txt": _dec("RequestUri"), "by": "wp_ip = ClientIp, Action", "extra": "",
     "generic": "path", "verified": True},
    {"key": "agw_azdiag", "group": "agw",
     "title": "Application Gateway in AzureDiagnostics (ApplicationGatewayAccessLog / FirewallLog)",
     "src": 'AzureDiagnostics\n| where Category in ("ApplicationGatewayAccessLog", '
            '"ApplicationGatewayFirewallLog")',
     "ip": (_dz("clientIP_s"), _dz("clientIp_s")), "n": "events",
     "ip_sum": "categories = make_set(Category, 2)", "ip_by": "",
     "txt": _dec(f'strcat({_dz("requestUri_s")}, "?", {_dz("requestQuery_s")})'),
     "by": "Category", "extra": "", "generic": "path", "verified": False},
    {"key": "afd_access", "group": "afd", "title": "Front Door access log (AzureDiagnostics FrontDoorAccessLog)",
     "src": 'AzureDiagnostics\n| where Category == "FrontDoorAccessLog"',
     "ip": (_dz("clientIp_s"), _dz("socketIp_s")), "n": "requests",
     "ip_sum": f'statuses = make_set({_dz("httpStatusCode_s")}, 10)',
     "ip_by": f'host = {_dz("hostName_s")}',
     "txt": _dec(_dz("requestUri_s")), "by": f'wp_ip = {_dz("clientIp_s")}', "extra": "",
     "generic": "path", "verified": False},
    {"key": "afd_waf", "group": "afd",
     "title": "Front Door WAF log (AzureDiagnostics FrontDoorWebApplicationFirewallLog)",
     "src": 'AzureDiagnostics\n| where Category == "FrontDoorWebApplicationFirewallLog"',
     "ip": (_dz("clientIP_s"), _dz("socketIP_s")), "n": "matches",
     "ip_sum": "", "ip_by": f'rule = {_dz("ruleName_s")}, action = {_dz("action_s")}',
     "txt": _dec(_dz("requestUri_s")), "by": f'wp_ip = {_dz("clientIP_s")}', "extra": "",
     "generic": "path", "verified": False},
    {"key": "apim", "group": "apim", "title": "API Management gateway log (ApiManagementGatewayLogs)",
     "src": "ApiManagementGatewayLogs", "ip": ("CallerIpAddress",), "n": "requests",
     "ip_sum": "statuses = make_set(ResponseCode, 10)", "ip_by": "ApiId",
     "txt": _dec("Url"), "by": "wp_ip = CallerIpAddress, ApiId", "extra": "",
     "generic": "path", "verified": False},
    {"key": "app", "group": "app", "title": "App Service HTTP log (AppServiceHTTPLogs)",
     "src": "AppServiceHTTPLogs", "ip": ("CIp",), "n": "requests",
     "ip_sum": "statuses = make_set(ScStatus, 10)", "ip_by": "CsHost",
     "txt": _dec('strcat(CsUriStem, "?", CsUriQuery)'), "by": "wp_ip = CIp, CsHost",
     "extra": "", "generic": "path", "verified": False},
    {"key": "mde_proc", "group": "host", "title": "Defender process events (DeviceProcessEvents)",
     "src": "DeviceProcessEvents", "ip": None, "n": "events", "ip_sum": "", "ip_by": "",
     "txt": 'tolower(strcat(ProcessCommandLine, " ", FolderPath, " ", '
            'InitiatingProcessCommandLine))',
     "by": "DeviceName", "extra": "", "generic": "bare", "verified": False},
    {"key": "mde_file", "group": "host", "title": "Defender file events (DeviceFileEvents)",
     "src": "DeviceFileEvents", "ip": None, "n": "events", "ip_sum": "", "ip_by": "",
     "txt": 'tolower(strcat(FolderPath, " ", FileName))', "by": "DeviceName", "extra": "",
     "generic": "bare", "verified": False},
    {"key": "aad_audit", "group": "identity", "title": "Entra ID audit log (AuditLogs)",
     "src": "AuditLogs", "ip": ("tostring(InitiatedBy.user.ipAddress)",), "n": "events",
     "ip_sum": "operations = make_set(OperationName, 10)", "ip_by": "",
     "txt": 'tolower(strcat(tostring(wp_r.displayName), " ", tostring(wp_r.modifiedProperties)))',
     "pre": "| mv-expand wp_r = TargetResources",
     "by": "OperationName", "extra": "", "generic": "path", "verified": False},
    {"key": "kv_azdiag", "group": "kv", "title": "Key Vault in AzureDiagnostics",
     "src": 'AzureDiagnostics\n| where ResourceProvider == "MICROSOFT.KEYVAULT"',
     "ip": (_dz("CallerIPAddress"),), "n": "events",
     "ip_sum": "operations = make_set(OperationName, 10)", "ip_by": "Resource",
     "txt": f'tolower({_dz("id_s")})', "by": "Resource, OperationName", "extra": "",
     "generic": "path", "verified": False},
    {"key": "kv_audit", "group": "kv", "title": "Key Vault audit log (AZKVAuditLogs)",
     "src": "AZKVAuditLogs", "ip": ("CallerIpAddress",), "n": "events",
     "ip_sum": "operations = make_set(OperationName, 10)", "ip_by": "_ResourceId",
     "txt": "tolower(Id)", "by": "_ResourceId, OperationName", "extra": "",
     "generic": "path", "verified": False},
    {"key": "aks_audit", "group": "aks", "title": "AKS audit log (AKSAudit)",
     "src": "AKSAudit", "ip": ("tostring(SourceIps[0])",), "n": "events",
     "ip_sum": "verbs = make_set(Verb, 10)", "ip_by": "",
     "txt": 'tolower(strcat(tostring(ObjectRef.name), " ", tostring(ObjectRef.namespace), '
            '" ", RequestUri))',
     "by": "wp_ip = tostring(SourceIps[0]), Verb", "extra": "", "generic": "path",
     "verified": True},
    {"key": "aks_audit_admin", "group": "aks", "title": "AKS admin audit log (AKSAuditAdmin)",
     "src": "AKSAuditAdmin", "ip": ("tostring(SourceIps[0])",), "n": "events",
     "ip_sum": "verbs = make_set(Verb, 10)", "ip_by": "",
     "txt": 'tolower(strcat(tostring(ObjectRef.name), " ", tostring(ObjectRef.namespace), '
            '" ", RequestUri))',
     "by": "wp_ip = tostring(SourceIps[0]), Verb", "extra": "", "generic": "path",
     "verified": True},
    {"key": "aks_azdiag", "group": "aks", "title": "AKS kube-audit in AzureDiagnostics",
     "src": 'AzureDiagnostics\n| where Category in ("kube-audit", "kube-audit-admin")',
     "ext": f'| extend wp_l = parse_json({_dz("log_s")})',
     "ip": ("tostring(wp_l.sourceIPs[0])",), "n": "events",
     "ip_sum": "verbs = make_set(tostring(wp_l.verb), 10)", "ip_by": "",
     "txt": 'tolower(strcat(tostring(wp_l.objectRef.name), " ", '
            'tostring(wp_l.objectRef.namespace), " ", tostring(wp_l.requestURI)))',
     "by": "wp_ip = tostring(wp_l.sourceIPs[0]), Category", "extra": "", "generic": "path",
     "verified": False},
    {"key": "dns_query", "group": "dns", "title": "DNS security policy query log (DNSQueryLogs)",
     "src": "DNSQueryLogs", "ip": ("SourceIpAddress",), "n": "queries",
     "ip_sum": "names = dcount(QueryName)", "ip_by": "",
     "txt": "tolower(QueryName)", "by": "wp_ip = SourceIpAddress",
     "extra": 'nxdomain = countif(tostring(ResponseCode) in ("3", "NXDOMAIN"))',
     "generic": "path", "verified": True},
    {"key": "azfw_dns", "group": "dns", "title": "Azure Firewall DNS proxy log (AZFWDnsQuery)",
     "src": "AZFWDnsQuery", "ip": ("SourceIp",), "n": "queries",
     "ip_sum": "names = dcount(QueryName)", "ip_by": "",
     "txt": "tolower(QueryName)", "by": "wp_ip = SourceIp",
     "extra": 'nxdomain = countif(tostring(ResponseCode) in ("3", "NXDOMAIN"))',
     "generic": "path", "verified": True},
    {"key": "smb_5140", "group": "smb",
     "title": "Windows share access (SecurityEvent 5140; not read by webprint)",
     "src": "SecurityEvent\n| where EventID == 5140", "ip": None, "n": "events",
     "ip_sum": "", "ip_by": "", "txt": "tolower(ShareName)", "by": "Computer", "extra": "",
     "generic": "path", "verified": False},
    {"key": "smb_mde", "group": "smb",
     "title": "Defender device events, share names (DeviceEvents; not read by webprint)",
     "src": "DeviceEvents", "ip": None, "n": "events", "ip_sum": "", "ip_by": "",
     "txt": "tolower(tostring(AdditionalFields))", "by": "DeviceName, ActionType",
     "extra": "", "generic": "path", "verified": False},
)
_TABLE_KEYS = tuple(t["key"] for t in TABLES)

HEADER = (
    "// webprint KQL hunting queries " + KQL_VERSION,
    "// Hunting queries generated by webprint for Microsoft Sentinel / Log Analytics. They read "
    "data, change nothing. Analysis stays in Splunk.",
    "// Run one query at a time (place the cursor in it). Tables that are not in your "
    "workspace fail on their own; the others still run.",
)
NOTES = (
    "// Worker IDs and name tokens are client- or operator-written text: leads, not "
    "attribution. Absence is not evidence.",
    "// Sources: Renzon Cruz, \"ARTEX workers leave their ID on your machines\" (24 Dec 2026) "
    "and \"ARTEX leaves its name in your logs\" (25 Dec 2026); Wiz, \"Inside Agentic Offensive "
    "Frameworks: Intent IDs\" (25 Nov 2026). The patterns are webprint's own.",
    "// Tables marked [unverified] have column names not yet checked against Microsoft Learn: "
    "adjust them if a column is missing.",
)
WHAT_TITLE = {"hifi": "High-fidelity IPs", "threats": "Threat IPs (attack tier medium or above)",
              "workers": "Worker IDs", "workers_generic": "Worker-ID patterns (no known IDs)",
              "names": "Self-naming tokens"}
EMPTY = {"hifi": "// High-fidelity IPs: none to hunt in this run.",
         "threats": "// Threat IPs (attack tier medium or above): none to hunt in this run.",
         "workers": "// Worker IDs: none shown in this run; the worker-pattern hunts below "
                    "need no known IDs."}

TEMPLATES = {"version": KQL_VERSION, "tables": TABLES, "regex": REGEX, "classes": CLASS_RE,
             "excluded_ids": EXCLUDED_IDS}


def constants() -> dict:
    """The templates and validator sources for the JS twin (generated/tables.json "kql")."""
    return {"version": KQL_VERSION, "tables": [dict(t) for t in TABLES], "regex": dict(REGEX),
            "classes": [list(c) for c in CLASS_RE], "excluded_ids": list(EXCLUDED_IDS),
            "bare": list(BARE),
            "header": list(HEADER), "notes": list(NOTES), "what_title": dict(WHAT_TITLE),
            "empty": dict(EMPTY), "whats": list(WHATS), "groups": list(GROUPS),
            "group_aliases": {k: list(v) for k, v in GROUP_ALIASES.items()},
            "lookbacks": list(LOOKBACKS), "max_ips": MAX_IPS, "list_chunk": LIST_CHUNK,
            "detections_max": DETECTIONS_MAX, "t_min": T_MIN, "t_max": T_MAX,
            "validators": {"ip": IP_SRC, "cidr": CIDR_SRC, "worker": WORKER_ID_SRC,
                           "token": TOKEN_SRC, "catalogue": CATALOGUE_SRC, "run": RUN_SRC,
                           "iso": ISO_SRC}}


# --- options ---------------------------------------------------------------------------------

def parse_what(text) -> tuple:
    """The ordered `what` set of a comma list (hifi, threats, workers, names, all)."""
    items = [x.strip() for x in ("all" if text is None else str(text)).split(",") if x.strip()]
    out = set()
    for x in items:
        if x == "all":
            out.update(WHATS)
        elif x in WHATS:
            out.add(x)
        else:
            raise ValueError(f"--what: unknown {x!r} (hifi, threats, workers, names, all)")
    if not out:
        raise ValueError("--what: empty")
    return tuple(w for w in WHATS if w in out)


def parse_tables(text) -> tuple:
    """The ordered table groups of a comma list (web, agw, afd, apim, app, host, identity, kv,
    aks, dns, smb, all)."""
    items = [x.strip() for x in ("all" if text is None else str(text)).split(",") if x.strip()]
    out = set()
    for x in items:
        if x in GROUP_ALIASES:
            out.update(GROUP_ALIASES[x])
        elif x in GROUPS:
            out.add(x)
        else:
            raise ValueError(f"--tables: unknown {x!r} (web, {', '.join(GROUPS)}, all)")
    if not out:
        raise ValueError("--tables: empty")
    return tuple(g for g in GROUPS if g in out)


def _opts(opts: Mapping | None) -> dict:
    o = dict(opts or {})
    what = o.get("what", WHATS)
    what = parse_what(",".join(what)) if isinstance(what, (list, tuple)) else parse_what(what)
    tables = o.get("tables", GROUPS)
    tables = (parse_tables(",".join(tables)) if isinstance(tables, (list, tuple))
              else parse_tables(tables))
    lb = o.get("lookback", "run")
    if lb not in LOOKBACKS:
        raise ValueError(f"--lookback: one of {', '.join(LOOKBACKS)}")
    mx = o.get("max_ips", MAX_IPS)
    if isinstance(mx, bool) or not isinstance(mx, int) or mx < 1:
        raise ValueError("--max-ips must be 1 or more")
    run = o.get("run") or ""
    # worker_ids: the Workers view's filtered list ("KQL for these workers"); None = all shown
    wi = o.get("worker_ids")
    wi = (None if not isinstance(wi, (list, tuple, set, frozenset))
          else frozenset(x for x in wi if isinstance(x, str)))
    return {"what": what, "tables": tables, "lookback": lb, "max_ips": mx,
            "run": run if _full(_RE_RUN, run) else "-", "threat_ips": o.get("threat_ips"),
            "worker_ids": wi}


# --- selection -------------------------------------------------------------------------------

def _rows(report: Mapping) -> list:
    ips = report.get("ips") if isinstance(report.get("ips"), dict) else {}
    rows = ips.get("rows") if isinstance(ips.get("rows"), list) else []
    return [r for r in rows if isinstance(r, dict)]


def _authorized_ips(report: Mapping) -> set:
    """Addresses of authorised testers in report.artex (workers, names, generic prefixes)."""
    out: set = set()
    a = report.get("artex") if isinstance(report.get("artex"), dict) else {}
    names = a.get("names") if isinstance(a.get("names"), dict) else {}
    lists = [a.get("workers_authorized"), names.get("authorized"), a.get("workers"),
             names.get("tokens"), a.get("generic")]
    for lst in lists:
        for e in lst if isinstance(lst, list) else ():
            if isinstance(e, dict) and (e.get("authorized") or e.get("allowlisted")):
                for ip in e.get("ips") or ():
                    if isinstance(ip, str):
                        out.add(ip)
    return out


def _excluded(row: Mapping, auth: set) -> bool:
    """Review R12: CISA-authorised, allow-listed (any level) or an authorised tester."""
    cx = row.get("cisa")
    return (isinstance(row.get("allowlist"), dict)
            or (isinstance(cx, dict) and bool(cx.get("authorized")))
            or (isinstance(row.get("ip"), str) and row.get("ip") in auth))


def _tier(row: Mapping):
    cl = row.get("classify") if isinstance(row.get("classify"), dict) else {}
    t = cl.get("attack_tier_max")
    return t if t in TIERS else None


def _num(v):
    return v if isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(v) \
        else None


def _threat_key(row: Mapping, ip: str):
    mr = _num(row.get("max_risk"))
    rq = _num(row.get("requests")) or 0
    return (TIERS.index(_tier(row)), (0, -mr) if mr is not None else (1, 0), -rq,
            AL._key(ip) or (9, 0, 0))


def _detections(anoms: Iterable[Mapping], stats: dict) -> list:
    ids: set = set()
    for a in anoms:
        for sg in a.get("signals") or ():
            if not isinstance(sg, dict):
                continue
            for c in sg.get("catalogue") or ():
                try:
                    ids.add(kql_catalogue(c))
                except ValueError:
                    stats["refused"] += 1
    return sorted(ids)


def _by_ip(report: Mapping) -> dict:
    out: dict = {}
    for a in report.get("anomalies") or ():
        if not isinstance(a, dict):
            continue
        e = a.get("entity")
        if a.get("kind") == "ip" and isinstance(e, str) and e.startswith("ip:"):
            out.setdefault(e[3:].split("|", 1)[0], []).append(a)
    return out


def _canon(ip, stats: dict):
    try:
        return kql_ip(ip)
    except ValueError:
        stats["refused"] += 1
        return None


def select(report: Mapping, opts: Mapping | None = None) -> dict:
    """The validated values of an export: {hifi: [ip], threats: [(ip, tier, risk, [ids])],
    workers: [id], names: [literal], classes: [class], stats}."""
    o = _opts(opts)
    stats = {"refused": 0, "hifi_over": 0, "threats_over": 0, "classes_skipped": 0,
             "literals_skipped": 0}
    auth = _authorized_ips(report)
    rows = _rows(report)
    by_row = {r.get("ip"): r for r in rows if isinstance(r.get("ip"), str)}
    out: dict = {"hifi": [], "threats": [], "workers": [], "names": [], "classes": [],
                 "stats": stats}
    if "hifi" in o["what"]:
        from . import hifi
        h = hifi.evaluate(report, o["threat_ips"], hifi.report_cfg(report))
        seen: set = set()
        for r in h["rows"]:
            row = by_row.get(r.get("ip"), r) if isinstance(r.get("ip"), str) else r
            if r.get("blocklist") != "yes" or _excluded(row, auth):
                continue
            ip = _canon(r.get("ip"), stats)
            if ip is None or ip in seen:
                continue
            if len(out["hifi"]) >= o["max_ips"]:
                stats["hifi_over"] += 1
                continue
            seen.add(ip)
            out["hifi"].append(ip)
    if "threats" in o["what"]:
        cand = []
        for r in rows:
            if _tier(r) is None or _excluded(r, auth):
                continue
            ip = _canon(r.get("ip"), stats)
            if ip is None:
                continue
            cand.append((_threat_key(r, ip), ip, r))
        cand.sort(key=lambda x: x[0])
        by_ip = _by_ip(report)
        seen = set()
        for _, ip, r in cand:
            if ip in seen:
                continue
            if len(out["threats"]) >= o["max_ips"]:
                stats["threats_over"] += 1
                continue
            seen.add(ip)
            mr = _num(r.get("max_risk"))
            out["threats"].append((ip, _tier(r), int(mr) if mr is not None else None,
                                   _detections(by_ip.get(r.get("ip"), ()), stats)))
    a = report.get("artex") if isinstance(report.get("artex"), dict) else {}
    if "workers" in o["what"]:
        ws: set = set()
        for w in a.get("workers") or ():
            if not isinstance(w, dict) or w.get("authorized") or w.get("allowlisted"):
                continue
            if o["worker_ids"] is not None and w.get("id") not in o["worker_ids"]:
                continue
            try:
                ws.add(kql_worker(w.get("id")))
            except ValueError:
                stats["refused"] += 1
        out["workers"] = sorted(ws, key=lambda x: (len(x), x))
    if "names" in o["what"]:
        names = a.get("names") if isinstance(a.get("names"), dict) else {}
        lits: set = set()
        classes: set = set()
        for t in names.get("tokens") or ():
            if not isinstance(t, dict) or t.get("authorized") or t.get("allowlisted"):
                continue
            for x in t.get("literals") or ():
                if x in BARE:              # review R26: a bare keyword is the generic hunt
                    continue
                try:
                    lits.add(kql_token(x))
                except ValueError:
                    stats["literals_skipped"] += 1
            c = t.get("class")
            if isinstance(c, str) and c in _CLASS:
                classes.add(c)
            else:
                stats["classes_skipped"] += 1
        out["names"] = sorted(lits)
        out["classes"] = [c for c, _ in CLASS_RE if c in classes]
    return out


# --- window ----------------------------------------------------------------------------------

def window(report: Mapping, lookback: str) -> tuple:
    """(T0 text, T1 text, start ISO or None, end ISO or None): the run window plus/minus a day
    ("run") or the N days before its end; without a valid window, ago(N) .. now()."""
    w = report.get("window") if isinstance(report.get("window"), dict) else {}
    try:
        s, e = parse_iso(w.get("start")), parse_iso(w.get("end"))
        if e < s:
            raise ValueError("window")
    except ValueError:
        n = {"run": "30d"}.get(lookback, lookback)
        return f"ago({n})", "now()", None, None
    days = {"7d": 7, "14d": 14, "30d": 30}.get(lookback)
    t0 = s - DAY if days is None else e - days * DAY
    t1 = e + DAY
    try:
        return kql_time(t0), kql_time(t1), iso(s), iso(e)
    except ValueError:
        n = {"run": "30d"}.get(lookback, lookback)
        return f"ago({n})", "now()", None, None


# --- query building --------------------------------------------------------------------------

def _src(t: Mapping, t0: str, t1: str, text: bool = True) -> list:
    out = [t["src"], f"| where TimeGenerated between ({t0} .. {t1})"]
    if t.get("ext"):
        out.append(t["ext"])
    if text and t.get("pre"):
        out.append(t["pre"])
    return out


def _ip_cond(var: str, has4: bool, has6: bool) -> str:
    parts = []
    if has4:
        parts.append(f"{var} in (wp_ip4)")
    if has6:
        parts.append(f"ipv6_is_in_any_range({var}, wp_ip6)")
    return " or ".join(parts)


def _tostr(x: str) -> str:
    return x if x.startswith("tostring(") else f"tostring({x})"


def _ip_query(t: Mapping, ips: Sequence[str], t0: str, t1: str) -> list:
    v4 = [x for x in ips if ":" not in x]
    v6 = [x for x in ips if ":" in x]
    lines = []
    if v4:
        lines.append(f"let wp_ip4 = {kql_list(v4)};")
    if v6:
        lines.append(f"let wp_ip6 = {kql_list(v6)};")
    lines += _src(t, t0, t1, text=False)
    cond = _ip_cond("wp_ip", bool(v4), bool(v6))
    ips_x = t["ip"]
    lines.append(f"| extend wp_ip = {_tostr(ips_x[0])}")
    for x in ips_x[1:]:
        lines.append(f"| extend wp_ip = iff({cond}, wp_ip, {_tostr(x)})")
    lines.append(f"| where {cond}")
    aggs = [f"{t['n']} = count()", _T] + ([t["ip_sum"]] if t["ip_sum"] else [])
    by = ", ".join(["wp_ip"] + ([t["ip_by"]] if t["ip_by"] else []))
    lines.append(f"| summarize {', '.join(aggs)} by {by}")
    lines.append(f"| order by {t['n']} desc")
    return lines


def _regex_lets(names: Sequence[str]) -> list:
    return [f"let {n} = {verbatim(REGEX[n])};" for n in names]


def _worker_query(t: Mapping, workers: Sequence[str], t0: str, t1: str) -> list:
    lines = [f"let wp_workers = {kql_list(list(workers))};"]
    lines += _regex_lets(("wp_worker_re", "wp_bnd_re", "wp_task_re"))
    lines += _src(t, t0, t1)
    lines += [f"| extend wp_t = {t['txt']}",
              "| where wp_t matches regex wp_worker_re",
              "| extend wp_id = extract_all(wp_worker_re, replace_regex(wp_t, wp_bnd_re, "
              + verbatim(r"\1\1") + "))",
              "| mv-expand wp_id to typeof(string)",
              "| where wp_id in (wp_workers)"]
    aggs = [f"{t['n']} = count()", _T, "task_path = countif(wp_t matches regex wp_task_re)"]
    if t["extra"]:
        aggs.append(t["extra"])
    lines.append(f"| summarize {', '.join(aggs)} by wp_id, {t['by']}")
    lines.append("| order by wp_id asc, first asc")
    return lines


def _generic_worker_query(t: Mapping, t0: str, t1: str) -> list:
    lines = [f"let wp_excl = {kql_list(list(EXCLUDED_IDS))};"]
    if t["generic"] == "bare":
        lines += _regex_lets(("wp_worker_re", "wp_bnd_re", "wp_task_re", "wp_loot_re"))
        lines += _src(t, t0, t1)
        lines += [f"| extend wp_t = {t['txt']}",
                  "| where wp_t matches regex wp_worker_re",
                  "| extend wp_id = extract_all(wp_worker_re, replace_regex(wp_t, wp_bnd_re, "
                  + verbatim(r"\1\1") + "))",
                  "| mv-expand wp_id to typeof(string)",
                  "| where wp_id !in (wp_excl)"]
        aggs = [f"{t['n']} = count()", _T,
                "task_path = countif(wp_t matches regex wp_task_re)",
                "loot_name = countif(wp_t matches regex wp_loot_re)"]
        lines.append(f"| summarize {', '.join(aggs)} by wp_id, {t['by']}")
        lines.append(f"| order by task_path desc, loot_name desc, {t['n']} desc")
        return lines
    lines += _regex_lets(("wp_task_re", "wp_loot_re"))
    lines += _src(t, t0, t1)
    lines += [f"| extend wp_t = {t['txt']}",
              "| where wp_t matches regex wp_task_re or wp_t matches regex wp_loot_re",
              "| extend wp_id = coalesce(extract(wp_task_re, 1, wp_t), "
              "extract(wp_loot_re, 1, wp_t))",
              "| where isnotempty(wp_id) and wp_id !in (wp_excl)"]
    aggs = [f"{t['n']} = count()", _T,
            "task_path = countif(wp_t matches regex wp_task_re)",
            "loot_name = countif(wp_t matches regex wp_loot_re)"]
    if t["extra"]:
        aggs.append(t["extra"])
    lines.append(f"| summarize {', '.join(aggs)} by wp_id, {t['by']}")
    lines.append(f"| order by {t['n']} desc")
    return lines


def _name_query(t: Mapping, names: Sequence[str], classes: Sequence[str], t0: str,
                t1: str) -> list:
    lines = [f"let wp_names = {kql_list(list(names))};"]
    lines += _regex_lets(("wp_name_re", "wp_tok_re"))
    if classes:
        lines.append("let wp_class_re = "
                     + verbatim("^(?:" + "|".join(_CLASS[c] for c in classes) + ")$") + ";")
    lines += _src(t, t0, t1)
    lines += [f"| extend wp_t = {t['txt']}",
              "| where wp_t matches regex wp_name_re",
              "| extend wp_tok = extract_all(wp_tok_re, wp_t)",
              "| mv-expand wp_tok to typeof(string)",
              "| where isnotempty(wp_tok)",
              "| extend wp_known = wp_tok in (wp_names)"
              + (" or wp_tok matches regex wp_class_re" if classes else "")]
    aggs = [f"{t['n']} = count()", _T, "known = countif(wp_known)"]
    if t["extra"]:
        aggs.append(t["extra"])
    lines.append(f"| summarize {', '.join(aggs)} by wp_tok, {t['by']}")
    lines.append(f"| order by known desc, {t['n']} desc")
    return lines


def _title(what: str, t: Mapping) -> str:
    return (f"// ---- {WHAT_TITLE[what]}: {t['title']}"
            + ("" if t["verified"] else " [unverified]") + " ----")


def build(report: Mapping, opts: Mapping | None = None) -> tuple[str, dict]:
    """(text, counts) of the KQL file."""
    o = _opts(opts)
    sel = select(report, o)
    st = sel["stats"]
    t0, t1, ws, we = window(report, o["lookback"])
    tables = [t for t in TABLES if t["group"] in o["tables"]]
    blocks: list = []
    nq = 0

    def add(title: str, lines: list) -> None:
        nonlocal nq
        nq += 1
        blocks.append("\n".join([title] + lines))

    ip_tables = [t for t in tables if t["ip"]]
    txt_tables = [t for t in tables if t["txt"]]
    for what in o["what"]:
        if what in ("hifi", "threats"):
            ips = sel["hifi"] if what == "hifi" else [x[0] for x in sel["threats"]]
            head = [f"// ==== {WHAT_TITLE[what]}: {len(ips)} address"
                    f"{'' if len(ips) == 1 else 'es'} ===="]
            if what == "threats":
                for ip, tier, risk, dets in sel["threats"]:
                    shown = ", ".join(dets[:DETECTIONS_MAX])
                    more = len(dets) - DETECTIONS_MAX
                    head.append(f"// {ip}: attack tier {tier}"
                                + (f", max risk {risk}" if risk is not None else "")
                                + (f"; detections {shown}" if dets else "; detections none")
                                + (f" (+{more} more)" if more > 0 else ""))
            if not ips:
                blocks.append(EMPTY[what])
                continue
            blocks.append("\n".join(head))
            for t in ip_tables:
                add(_title(what, t), _ip_query(t, ips, t0, t1))
        elif what == "workers":
            blocks.append(f"// ==== {WHAT_TITLE['workers']}: {len(sel['workers'])} shown ====")
            if sel["workers"]:
                for t in txt_tables:
                    add(_title("workers", t), _worker_query(t, sel["workers"], t0, t1))
            else:
                blocks.append(EMPTY["workers"])
            for t in txt_tables:
                add(_title("workers_generic", t), _generic_worker_query(t, t0, t1))
        elif what == "names":
            blocks.append(f"// ==== {WHAT_TITLE['names']}: {len(sel['names'])} literal"
                          f"{'' if len(sel['names']) == 1 else 's'}, {len(sel['classes'])} "
                          f"class{'' if len(sel['classes']) == 1 else 'es'} with a fixed "
                          "pattern ====")
            for t in txt_tables:
                add(_title("names", t), _name_query(t, sel["names"], sel["classes"], t0, t1))
    counts = {"queries": nq, "hifi": len(sel["hifi"]), "threats": len(sel["threats"]),
              "workers": len(sel["workers"]), "names": len(sel["names"]),
              "classes": len(sel["classes"]), **st}
    head = list(HEADER)
    head.append(f"// run: {o['run']}; window: "
                + (f"{ws} .. {we}" if ws else "unknown") + f"; lookback: {o['lookback']}; "
                f"tables: {', '.join(o['tables'])}")
    from .budget import kql_line
    bl = kql_line((report.get("sampling") or {}).get("baseline")
                  if isinstance(report.get("sampling"), Mapping) else None)
    if bl:
        head.append(bl)
    head.append(f"// queries: {nq}; High-fidelity IPs: {counts['hifi']}"
                + (f" (+{st['hifi_over']} over --max-ips)" if st["hifi_over"] else "")
                + f"; threat IPs: {counts['threats']}"
                + (f" (+{st['threats_over']} over --max-ips)" if st["threats_over"] else "")
                + f"; worker IDs: {counts['workers']}; name literals: {counts['names']}; "
                f"name classes without a fixed pattern: {st['classes_skipped']}; values "
                f"refused by the validators: {st['refused'] + st['literals_skipped']}")
    head += list(NOTES)
    text = "\n".join(head) + "\n\n" + "\n\n".join(blocks) + "\n"
    return text, counts


def export(report: Mapping, opts: Mapping | None = None) -> str:
    """The KQL file of a report (a pure function of the report and the options)."""
    return build(report, opts)[0]


def file_name(run: str = "") -> str:
    stem = run if _full(_RE_RUN, run) else "webprint"
    return f"{stem}.webprint.kql"


# --- vectors for the JS twin (generated/kql_vectors.json) ------------------------------------

_IP_CASES = (
    "203.0.113.7", "198.51.100.23", "192.0.2.1", "2001:db8::1", "2001:DB8::1",
    "2001:0db8:0000:0000:0000:0000:0000:0001", "2001:db8:0:0:1:0:0:1", "::ffff:192.0.2.1",
    "::ffff:c000:201", "203.0.113.07", "203.0.113.7/32", "203.0.113.0/24", "fe80::1%eth0",
    "203.0.113.7\n", "203.0.113.7\r\n", "203.0.113.7\u2028", "203.0.113.7\u0085",
    "\uff12\uff10\uff13.0.113.7", " 203.0.113.7", "203.0.113.256", "", "::", "::1",
    "2001:db8::", "203.0.113.7\"); drop", "1.2.3.4 // x",
)
_CIDR_CASES = ("203.0.113.0/24", "203.0.113.7/24", "2001:db8::/32", "2001:DB8::/48",
               "203.0.113.7", "203.0.113.0/24\n", "203.0.113.0/33")
_WORKER_CASES = ("i314", "i32", "i12345678", "i1", "I314", "i314\n", "i314\r\n", "i314\u2028",
                 "i\uff13\uff11\uff14", "i3\u0661\u0664", "x314", "i0042", "i386", "i915")
_TOKEN_CASES = ("artx_1a2b3c4d", "artex_drop_3", "artex-relay", "Artex_drop", "artex\n",
                "\u017fartex", "artex\u212a", "ar", "a" * 40, "a" * 41, "-artex", "artex drop",
                "artex\"x", "h:0a1b2c3d", "pentest-canary-run", "art\u0131x")
_STR_CASES = ("abc", 'a"b', "a\\b", "a\nb", "a\u2028b", "\u00e9", "a\tb", "")
_TIME_CASES = (0, 946684799, 946684800, 1794687707.9, 4102444799, 4102444800, -1.5,
               1700000000)


def _try(fn, x):
    try:
        return fn(x)
    except ValueError:
        return None


def _vector_report(hostile: bool = False) -> dict:
    """A small synthetic report (documentation addresses, fictional IDs and tokens)."""
    def h(s):
        return s + '"\n// x\u2028|let ;' if hostile else s

    rows = [
        {"ip": "203.0.113.77", "max_risk": 10, "requests": 300, "verdict": "likely_malicious",
         "classify": {"attack_tier_max": "high"}},
        {"ip": h("203.0.113.78"), "max_risk": 9, "requests": 30,
         "classify": {"attack_tier_max": "high"}},
        {"ip": "2001:db8::77", "max_risk": None, "requests": 12,
         "classify": {"attack_tier_max": "medium"}},
        {"ip": "198.51.100.200", "max_risk": 6, "requests": 5,
         "classify": {"attack_tier_max": "high"}, "cisa": {"authorized": True}},
        {"ip": "198.51.100.201", "max_risk": 6, "requests": 5,
         "classify": {"attack_tier_max": "high"}, "allowlist": {"net": "198.51.100.201/32"}},
        {"ip": "192.0.2.9", "max_risk": 1, "requests": 5, "classify": {"attack_tier_max": "low"}},
    ]
    anoms = [{"kind": "ip", "entity": "ip:203.0.113.77", "signals": [
        {"kind": "waf_attack", "severity": 3, "catalogue": ["WAF-001", h("WEB-010")]},
        {"kind": "rare_route", "severity": 1, "catalogue": ["WEB-010"]}]}]
    tokens = [{"class": "artx_<hex8>", "literals": ["artx_1a2b3c4d", h("artx_0f0f0f0f")],
               "ips": ["203.0.113.77"], "authorized": None},
              {"class": h("artex_drop_N"), "literals": ["artex_drop_3", "artex"],
               "ips": ["203.0.113.77"], "authorized": None},
              {"class": "pentest-N", "literals": ["pentest-2026"], "ips": ["198.51.100.202"],
               "authorized": "cisa"}]
    return {"window": {"start": "2026-11-14T20:10:00Z", "end": h("2026-11-15T02:01:01Z")},
            "anomalies": anoms, "ips": {"rows": rows},
            "artex": {"workers": [{"id": "i314", "ips": ["203.0.113.77"], "authorized": None},
                                  {"id": h("i322"), "ips": ["203.0.113.77"], "authorized": None},
                                  {"id": "i329", "ips": ["203.0.113.77"], "authorized": None,
                                   "allowlisted": True}],
                      "workers_authorized": [{"id": "i400", "ips": ["198.51.100.203"],
                                              "authorized": "cisa"}],
                      "names": {"tokens": tokens, "authorized": [], "benign": []}}}


def vectors() -> dict:
    cases = []
    for name, rep, opts in (
            ("all", _vector_report(), {"run": "vec"}),
            ("hostile", _vector_report(True), {"run": "vec\n// x"}),
            ("threats_web_7d", _vector_report(), {"run": "vec", "what": "threats",
                                                  "tables": "web", "lookback": "7d",
                                                  "max_ips": 1}),
            ("names_host", _vector_report(), {"what": "names,workers", "tables": "host,dns"}),
            ("no_window", {"anomalies": [], "ips": {"rows": []}}, {"what": "hifi,workers"}),
            ("workers_filtered", _vector_report(), {"what": "workers", "worker_ids": ["i314"]}),
            ("workers_filter_none", _vector_report(), {"what": "workers", "worker_ids": []})):
        text, counts = build(rep, opts)
        cases.append({"name": name, "report": rep, "opts": opts, "text": text,
                      "counts": counts})
    return {
        "ip": [[x, _try(kql_ip, x)] for x in _IP_CASES],
        "cidr": [[x, _try(kql_cidr, x)] for x in _CIDR_CASES],
        "worker": [[x, _try(kql_worker, x)] for x in _WORKER_CASES],
        "token": [[x, _try(kql_token, x)] for x in _TOKEN_CASES],
        "str": [[x, _try(kql_str, x)] for x in _STR_CASES],
        "time": [[x, _try(kql_time, x)] for x in _TIME_CASES],
        "iso": [[x, _try(parse_iso, x)] for x in ("2026-11-15T02:01:01Z", "2026-02-31T00:00:00Z",
                                                  "2026-11-15T02:01:01Z\n", "1999-12-31T23:59:59Z",
                                                  "2026-11-15 02:01:01Z")],
        "exports": cases,
    }
