"""Tunable settings and Azure web reference data. Everything in Config can be set from the CLI.

The reference tables (sensitive routes, login routes, user-agent families, WAF and APIM error
groups) are plain strings here; the modules that use them compile them once, into combined
alternations behind cheap gates (DESIGN.md section 2.4), and cache the result. The helpers
below sit on the hot path of every request, so each one is a pure function behind a bounded
``lru_cache`` and returns interned strings.

This module imports nothing from the package (entraprint's config imported its catalogue,
which forced an import order).
"""
from __future__ import annotations

import ipaddress
import os
import re
import sys
from dataclasses import asdict, dataclass, field
from functools import lru_cache
from typing import Iterable

# ------------------------------------------------------------------------------ cache sizes
NET_CACHE = 262_144     # client IPs repeat within sessions
UA_CACHE = 65_536       # a few thousand distinct user agents a day
CATEGORY_CACHE = 256    # distinct raw "category" spellings

# ---------------------------------------------------------------------------- reference data

CATEGORY_ALIASES: dict[str, str] = {          # lower-cased record "category" -> short category
    "frontdooraccesslog": "afd",              # Std/Premium and classic ("FrontdoorAccessLog")
    "frontdoorwebapplicationfirewalllog": "waf",
    "gatewaylogs": "apim",
    "apimanagementgatewaylogs": "apim",       # Log Analytics table name (the 'Type' column)
    "appservicehttplogs": "app",
    "httplogs": "app",                        # legacy alias [unverified]
    # Azure Application Gateway (0.1.7): the Event Hub / AzureDiagnostics categories and the
    # resource-specific Log Analytics tables (the 'Type' column)
    "applicationgatewayaccesslog": "agw",
    "agwaccesslogs": "agw",
    "applicationgatewayfirewalllog": "agwf",
    "agwfirewalllogs": "agwf",
}
WEB_CATEGORIES: tuple[str, ...] = ("afd", "waf", "apim", "app", "agw", "agwf")
# Front-tier semantics (WAF verdict, Bot Manager, waf_* signals, WAF catalogue rows): Front
# Door and Application Gateway. AFD-only facts (socket IP, edge shield, POP, SNI, XFF
# spoofing, the AFD-APIM join, cache busting) use AFD_ONLY_CATS (design 0.1.7 R40).
_WEB_CATEGORIES_016 = ("afd", "waf", "apim", "app")     # the default before 0.1.7
FRONT_CATS: tuple[str, ...] = ("afd", "waf", "agw", "agwf")
AFD_ONLY_CATS: tuple[str, ...] = ("afd", "waf")
AGW_CATS: tuple[str, ...] = ("agw", "agwf")

STATIC_EXT = frozenset({".js", ".mjs", ".css", ".map", ".png", ".jpg", ".jpeg", ".gif", ".svg",
                        ".webp", ".ico", ".woff", ".woff2", ".ttf", ".eot", ".otf", ".mp4",
                        ".webm", ".avif"})
WRITE_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})
UNUSUAL_METHODS = frozenset({"TRACE", "TRACK", "PROPFIND", "PROPPATCH", "MKCOL", "CONNECT",
                             "DEBUG", "SEARCH", "COPY", "MOVE", "LOCK", "UNLOCK"})

# Sensitive route families: family name -> regex on the decoded, lower-cased path.
SENSITIVE_ROUTES: dict[str, str] = {
    "env": r"/\.env(\.[\w-]+)?$",
    "git": r"/\.git(/|$)",
    "svn": r"/\.(svn|hg|bzr)(/|$)",
    "aws": r"/\.aws(/|$)",
    "ds_store": r"/\.ds_store$",
    "wordpress": r"/(wp-(admin|login\.php|content|includes|json)|xmlrpc\.php)",
    "phpmyadmin": r"/(phpmyadmin|pma|myadmin|mysqladmin)(/|$)",
    "actuator": r"/actuator(/|$)",
    "server_status": r"/server-(status|info)(/|$)",
    "api_docs": r"/(swagger(-ui)?(/|\.json|$)|api-docs(/|$)|openapi\.(json|ya?ml)$)",
    "admin": r"/(admin|administrator|manager/html|console|_admin)(/|$)",
    "config": r"/(web\.config|appsettings(\.\w+)?\.json|config\.(php|json|ya?ml)|\.htaccess|\.htpasswd)$",
    "cgi": r"/cgi-bin/",
    "phpinfo": r"/(phpinfo|info|test)\.php$",
    "backup": r"\.(bak|old|orig|sql|sql\.gz|zip|tar|tar\.gz|tgz|7z|rar)$",
    "shell": r"/(shell|cmd|c99|r57|wso|webshell)\.(php|aspx?|jsp)$",
    "aspnet_diag": r"/(trace|elmah|glimpse)\.axd$",          # request traces and error logs
    "aspnet_internal": r"/(bin/[^/]+\.dll|app_data(/|$)|app_code(/|$)|app_globalresources(/|$))",
}
SENSITIVE_EXCLUDE = (r"^/\.well-known/",)     # security.txt, acme-challenge: not probing
# Literal stems of the families whose patterns contain no dot. A lower-cased path with neither
# a dot nor one of these cannot match any family, so the combined regex is skipped (route.py).
SENSITIVE_STEMS = ("wp-", "pma", "myadmin", "actuator", "server-", "swagger", "api-docs",
                   "admin", "manager/html", "console", "cgi-bin", "app_data", "app_code",
                   "app_globalresources")
# Families whose mere *success* is a finding (a 2xx means a secret or internals were served).
SECRET_FAMILIES = frozenset({"env", "git", "svn", "aws", "config", "backup", "phpinfo",
                             "server_status", "shell", "aspnet_diag", "aspnet_internal"})
# Login / token routes: regex on the lower-cased path; APIM operations on operation id.
LOGIN_ROUTES = (r"/(log-?in|sign-?in|logon|auth(enticate)?|session|wp-login\.php)(/|$|\.)",
                r"/(oauth2?/)?token(/|$)", r"/connect/token$", r"/account/(log-?in|sign-?in)")
LOGIN_OPERATIONS = r"(log-?in|sign-?in|token|auth)"
SCRIPT_EXT = frozenset({".aspx", ".ashx", ".asmx", ".asp", ".php", ".jsp", ".jspx", ".cgi", ".pl"})

# APIM LastErrorReason values, grouped.
APIM_KEY_ERRORS = frozenset({"SubscriptionKeyNotFound", "SubscriptionKeyInvalid"})
APIM_TOKEN_ERRORS = frozenset({"TokenNotPresent", "TokenSignatureInvalid", "TokenExpired",
                               "TokenInvalid", "TokenAudienceNotAllowed", "TokenIssuerNotAllowed",
                               "ClientCertificateMissing"})
APIM_QUOTA_ERRORS = frozenset({"RateLimitExceeded", "QuotaExceeded"})
HOSTILE_APIM_ERRORS = APIM_KEY_ERRORS | APIM_TOKEN_ERRORS | APIM_QUOTA_ERRORS | {
    "OperationNotFound", "IpAddressBlocked"}
HOSTILE_AFD_ERRORS = frozenset({"InvalidRequest", "RestrictedIP", "ClientGeoBlocked"})
# Application Gateway error_info values a well-formed client does not cause
HOSTILE_AGW_ERRORS = frozenset({"ERRORINFO_INVALID_METHOD", "ERRORINFO_INVALID_REQUEST_URI",
                                "ERRORINFO_REQUEST_URI_INVALID", "ERRORINFO_REQUEST_URI_TOO_LARGE",
                                "ERRORINFO_INVALID_HEADER"})
ORIGIN_AFD_ERRORS_PREFIX = "Origin"          # OriginTimeout, OriginConnectionRefused, ...

# User agents. SCRIPTED_UA is entraprint's pattern verbatim (HTTP libraries and SDKs (including
# LLM SDK user agents, which are client claims), attack tooling, headless browsers), matched
# as a token anywhere in the user agent.
SCRIPTED_UA = re.compile(
    r"(?:^|[\s(;,])("
    r"python-requests|python-httpx|python-urllib|httpx|aiohttp|requests|urllib3|"
    r"axios|node-fetch|undici|got|okhttp|go-http-client|reqwest|curl|wget|libwww-perl|"
    r"java-http-client|apache-httpclient|powershell|windowspowershell|"
    r"openai|anthropic|langchain|llamaindex|"
    r"roadtools|roadrecon|aadinternals|graphrunner|tokentactics|msal-python|bav2ropc|"
    r"node|headlesschrome|playwright|puppeteer|teamfiltration|artex(?:-[\w-]+)?|norma"
    r")(?=[/\s;)]|$)", re.I)
# Web scanners and attack-surface crawlers. The name is the family ("nuclei").
SCANNER_UA = re.compile(
    r"(sqlmap|nikto|nuclei|zgrab|masscan|wpscan|gobuster|ffuf|dirbuster|feroxbuster|"
    r"nmap scripting engine|acunetix|nessus|openvas|wfuzz|whatweb|jaeles|censysinspect|"
    r"expanse|xray)", re.I)
GOOD_BOTS = re.compile(r"(googlebot|bingbot|duckduckbot|applebot|yandexbot|baiduspider)", re.I)
# Azure's own probe user agents, matched on the whole (trimmed) UA: a client that merely adds
# one of these words to its UA is not a probe. The parser also requires the request to come
# from a probe source (a private / loopback address, afd_backend or trusted_proxies), else the
# request is kept as an ordinary one (parser._probe_source).
HEALTH_PROBE_UA = re.compile(r"(?:edge health probe|alwayson|healthcheck/[\d.]+|"
                             r"readyforrequest/[\d.]+(?: \([^()]*\))?|"
                             r"azure traffic manager endpoint monitor)", re.I)

DEFAULT_AFD_BACKEND = ("147.243.0.0/16",)    # part of the AzureFrontDoor.Backend service tag;
                                              # load the full, current tag with --afd-backend-file
# Published crawler ranges (Googlebot's googlebot.json, Bingbot's bingbot.json; a subset): a
# session counts as a verified good bot only when the WAF Bot Manager said GoodBots, or its
# user agent is a good bot's AND every client IP is in these ranges. The UA alone is a claim.
DEFAULT_GOOD_BOT_CIDRS = ("66.249.64.0/19", "157.55.39.0/24", "207.46.13.0/24",
                          "40.77.167.0/24", "2001:4860:4801::/48")
SHARED_SUBSCRIPTIONS = ("unlimited", "master")  # APIM built-in all-access subscriptions

# --- pattern identification (section 13) -------------------------------------------------
# Generic ASP.NET / IIS exploitation indicators (no product- or CVE-specific rule), checked on
# the decoded, lower-cased path and the query keys; each sets an aspnet:<kind> flag (route.py).
ASPNET_KINDS = ("tilde", "axd", "diag", "wsdl", "bin", "viewstate")
ASPNET_INDICATORS: dict[str, str] = {
    "tilde": r"~\d",                                        # IIS 8.3 short-name enumeration
    "axd": r"\.axd$",                                       # WebResource/ScriptResource/Telerik handlers
    "diag": r"/(trace|elmah|glimpse)\.axd$",
    "wsdl": r"\.(asmx|svc)(/js|/jsdebug)?$",
    "bin": r"/(bin|app_data|app_code|app_globalresources|aspnet_client)(/|$)",
}
# "viewstate": one of these query keys, or (set in correlate) a WAF match variable naming one.
VIEWSTATE_KEYS = frozenset({"__viewstate", "__eventvalidation", "__viewstategenerator"})
WSDL_KEYS = frozenset({"wsdl", "disco", "singlewsdl", "xsd"})       # "wsdl" needs one of these
STEP_SYMBOLS: tuple[str, ...] = ("X", "U", "C", "B", "M", "P", "A", "S", "l", "L", "K", "Q", "E",
                                 "N", "D", "W", "I", "R", "F")     # section 13.2, precedence order
STAGES = ("recon", "probe", "exploit", "post")
KILL_CHAIN = ("recon", "probe", "credential_attack", "exploit", "foothold", "privilege",
              "credential_access", "cloud_recon")
HEALTH_ROUTES = r"/(health|healthz|healthcheck|ready|readyz|live|livez|status|ping)(/|$)"
MONITOR_UA = re.compile(r"(uptimerobot|pingdom|statuscake|site24x7|newrelicpinger|"
                        r"datadog synthetics|azure traffic manager|gomezagent|checkly)", re.I)
DEFAULT_AGENT_UAS = ("artex", "norma/", "antifox")   # user threat intel; antifox's UA string is
                                                     #   a guess from the fork's name [unverified]
MOTIF_SHARDS = 16                                    # a format constant, not an execution setting
PERIOD_BASE, PERIOD_RATIO = 0.01, 1.08               # edge interval histogram buckets (13.2)

# --- optional extra sources (section 13.9) -----------------------------------------------
EXTRA_CATEGORY_ALIASES: dict[str, str] = {
    "advancedhunting-deviceprocessevents": "mde_proc",
    "auditevent": "kv",                              # only with /VAULTS/ in resourceId
    "auditlogs": "aad_audit",
    "signinlogs": "aad_signin", "noninteractiveusersigninlogs": "aad_signin",
    "serviceprincipalsigninlogs": "aad_signin", "managedidentitysigninlogs": "aad_signin",
    "microsoftgraphactivitylogs": "graph",
    # marks-only sources (design 0.1.7 section 7.4): AKS control-plane audit and DNS queries
    "kube-audit": "aks_audit", "kube-audit-admin": "aks_audit", "aksaudit": "aks_audit",
    "aksauditadmin": "aks_audit",
    "dnsquerylogs": "dns", "azfwdnsquery": "dns", "azurefirewalldnsproxy": "dns",
}
EXTRA_CATEGORIES = ("mde_proc", "kv", "aad_audit", "aad_signin", "graph", "aks_audit", "dns")
_EXTRA_CATEGORIES_016 = ("mde_proc", "kv", "aad_audit", "aad_signin", "graph")
MARKS_ONLY_SOURCES = ("aks_audit", "dns")
WEB_SERVER_PROCS = ("w3wp.exe", "node", "node.exe", "java", "java.exe", "python", "python.exe",
                    "python3", "dotnet", "dotnet.exe", "php-cgi.exe", "httpd", "tomcat*")
SHELL_PROCS = frozenset({"cmd.exe", "powershell.exe", "pwsh.exe", "pwsh", "bash", "sh", "dash"})
BENIGN_CHILDREN = frozenset({"csc.exe", "vbc.exe", "conhost.exe", "werfault.exe"})
KV_READ_OPS = frozenset({"SecretGet", "SecretList", "SecretListVersions", "KeyGet", "KeyList",
                         "KeyDecrypt", "KeyUnwrap", "CertificateGet", "CertificateList"})
APP_CRED_OPS = frozenset({"Add service principal credentials",
                          "Update application \u2013 Certificates and secrets management",
                          "Add owner to application", "Add owner to service principal",
                          "Add service principal"})
PRIV_OPS = frozenset({"Add member to role", "Add eligible member to role",
                      "Add app role assignment to service principal",
                      "Add delegated permission grant", "Consent to application"})

BROWSERS = frozenset({"Edge", "Chrome", "Firefox", "Safari", "Opera", "Mozilla"})
# Mozilla/... user agents: the first marker present names the browser (order matters: Edge and
# Opera also say Chrome and Safari; Chrome also says Safari).
_BROWSER_MARKERS = (("Edg/", "Edge"), ("EdgA/", "Edge"), ("EdgiOS/", "Edge"), ("OPR/", "Opera"),
                    ("Firefox/", "Firefox"), ("FxiOS/", "Firefox"), ("Chrome/", "Chrome"),
                    ("CriOS/", "Chrome"), ("Safari/", "Safari"))
_FIRST_TOKEN = re.compile(r"[/\s(;]")

# ---------------------------------------------------------------------------------- helpers


def _dotted_quad(ip: str) -> bool:
    """Cheap test for an IPv4 address in dotted-quad form (no ipaddress object)."""
    parts = ip.split(".")
    if len(parts) != 4:
        return False
    for p in parts:
        if not p.isdigit() or len(p) > 3 or int(p) > 255:
            return False
    return True


@lru_cache(maxsize=NET_CACHE)
def subnet_of(ip: str, v4: int = 24, v6: int = 64) -> str:
    """'198.51.100.23' -> '198.51.100.0/24'; IPv6 -> /64; unparsable -> the input unchanged."""
    if v4 == 24 and _dotted_quad(ip):
        return sys.intern(ip[:ip.rfind(".")] + ".0/24")
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return ip
    prefix = v4 if a.version == 4 else v6
    return sys.intern(str(ipaddress.ip_network(f"{a}/{prefix}", strict=False)))


def strip_ip_port(ip: str | None) -> str:
    """'1.2.3.4:443' -> '1.2.3.4'; '[2001:db8::1]:443' -> '2001:db8::1'; 'N/A', '-', '' -> ''."""
    if not ip or not isinstance(ip, str):
        return ""
    ip = ip.strip()
    if ip in ("-", "N/A", "n/a", "unknown"):
        return ""
    if ip[0] == "[":                      # [v6]:port or [v6]
        end = ip.find("]")
        return ip[1:end] if end > 0 else ip[1:]
    if ip.count(":") == 1:                # v4:port (an IPv6 address has at least two colons)
        return ip[:ip.find(":")]
    return ip


# Ranges that cannot be a public client. Documentation and other reserved ranges are NOT here:
# the synthetic estate uses them as public addresses.
_BOGON_V4 = tuple((int(n.network_address), int(n.netmask)) for n in map(ipaddress.ip_network, (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16",
    "100.64.0.0/10", "0.0.0.0/8", "240.0.0.0/4")))
_BOGON_V6 = tuple(map(ipaddress.ip_network, ("::1/128", "fc00::/7", "fe80::/10")))


def _v4_int(ip: str) -> int:
    a, b, c, d = ip.split(".")
    return (int(a) << 24) | (int(b) << 16) | (int(c) << 8) | int(d)


@lru_cache(maxsize=NET_CACHE)
def is_bogon(ip: str) -> bool:
    """RFC1918, loopback, link-local, 100.64/10, 0/8, 240/4, ::1, fc00::/7, fe80::/10."""
    if _dotted_quad(ip):
        n = _v4_int(ip)
        return any(n & mask == net for net, mask in _BOGON_V4)
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if a.version == 4:
        return is_bogon(str(a))
    return any(a in net for net in _BOGON_V6)


class NetClassifier:
    """CIDR membership with a per-IP cache (fortiprint's NetClassifier, renamed methods).

    Networks are grouped by (IP version, prefix length): a lookup masks the address once per
    distinct prefix length and does one dict probe, so a miss costs a few integer operations
    however many CIDRs there are. ``match`` returns the first CIDR *in the given order* that
    contains the address (several may)."""

    def __init__(self, cidrs: Iterable[str]) -> None:
        self.cidrs: list[str] = []
        # version -> [(prefix_len, mask, {network int: index of the first CIDR given})]
        tables: dict[int, dict[int, dict[int, int]]] = {4: {}, 6: {}}
        for entry in cidrs:
            text = str(entry).strip()
            if not text or text.startswith("#"):
                continue
            try:
                net = ipaddress.ip_network(text, strict=False)
            except ValueError as e:
                raise ValueError(f"not an IP address or CIDR: {entry!r}") from e
            idx = len(self.cidrs)
            self.cidrs.append(text)
            tables[net.version].setdefault(net.prefixlen, {}).setdefault(int(net.network_address), idx)
        bits = {4: 32, 6: 128}
        self._tables = {v: [(p, ((1 << bits[v]) - 1) ^ ((1 << (bits[v] - p)) - 1), nets)
                            for p, nets in sorted(t.items())] for v, t in tables.items()}
        # Bound per instance: the cache dies with the classifier.
        self._match_idx = lru_cache(maxsize=NET_CACHE)(self._lookup)

    def __bool__(self) -> bool:
        return bool(self.cidrs)

    def __len__(self) -> int:
        return len(self.cidrs)

    def _lookup(self, ip: str) -> int:
        """Index of the first matching CIDR, or -1."""
        if _dotted_quad(ip):
            version, n = 4, _v4_int(ip)
        else:
            try:
                a = ipaddress.ip_address(strip_ip_port(ip))
            except ValueError:
                return -1
            version, n = a.version, int(a)
        best = -1
        for _, mask, nets in self._tables[version]:
            i = nets.get(n & mask)
            if i is not None and (best < 0 or i < best):
                best = i
        return best

    def contains(self, ip: str) -> bool:
        if not self.cidrs or not ip:
            return False
        return self._match_idx(ip) >= 0

    def match(self, ip: str) -> str | None:
        if not self.cidrs or not ip:
            return None
        i = self._match_idx(ip)
        return self.cidrs[i] if i >= 0 else None


def w3c_ua(ua: str) -> str:
    """Undo W3C '+'-for-space encoding (App Service logs). Only when the user agent has no
    space at all: a real space means '+' is literal ('Foo+Bar/1.0 (x)')."""
    if "+" in ua and " " not in ua:
        return ua.replace("+", " ")
    return ua


@lru_cache(maxsize=UA_CACHE)
def ua_family(ua: str) -> str:
    """Version-free client family: 'healthprobe', 'nuclei', 'Googlebot', 'python-requests',
    'Edge', 'Chrome', ..., 'Mozilla', 'none', or the first token ('ContosoShop')."""
    ua = w3c_ua((ua or "").strip())
    if not ua or ua == "-":
        return "none"
    if HEALTH_PROBE_UA.fullmatch(ua):
        return "healthprobe"
    return _client_family(ua)


@lru_cache(maxsize=UA_CACHE)
def ua_family_not_probe(ua: str) -> str:
    """ua_family for a request that claims a probe UA from a source that cannot be a probe."""
    ua = w3c_ua((ua or "").strip())
    return _client_family(ua) if ua and ua != "-" else "none"


def _client_family(ua: str) -> str:
    m = SCANNER_UA.search(ua)
    if m:
        return sys.intern(m.group(1).lower())
    # scripted clients before good bots: 'curl/8 googlebot' is curl, not Googlebot (a crawler's
    # UA never carries a scripting library token)
    m = SCRIPTED_UA.search(ua)
    if m:
        return sys.intern(m.group(1).lower())
    m = GOOD_BOTS.search(ua)
    if m:
        return sys.intern(m.group(1).capitalize())
    if ua.startswith("Mozilla/"):
        for marker, name in _BROWSER_MARKERS:
            if marker in ua:
                return name
        return "Mozilla"
    return sys.intern(_FIRST_TOKEN.split(ua, maxsplit=1)[0][:64] or "other")


def is_scripted(family: str) -> bool:
    return bool(SCRIPTED_UA.search(family))


def is_scanner(family: str) -> bool:
    return bool(SCANNER_UA.search(family))


def is_browser(family: str) -> bool:
    return family in BROWSERS


def is_health_probe(ua: str) -> bool:
    return bool(ua) and HEALTH_PROBE_UA.fullmatch(w3c_ua(ua.strip())) is not None


@lru_cache(maxsize=UA_CACHE)
def is_agent_ua(ua: str, agent_uas: tuple[str, ...]) -> bool:
    """True when the raw user agent contains one of `agent_uas` (case-insensitive substring):
    the agent-framework UA strings of the threat intel (client claims: 'artex', 'norma/'). Cached per UA."""
    if not ua or not agent_uas:
        return False
    low = ua.lower()
    return any(a and a.lower() in low for a in agent_uas)


# UA classes (section 13.4.2): a bit per class. `agent` is not a property of the family (it is
# a match on the raw UA, is_agent_ua), so ua_classes never sets it; patterns OR it in.
UA_CLASSES = ("browser", "scripted", "scanner", "goodbot", "agent", "headless", "app", "monitor",
              "healthprobe", "none")
UA_CLASS_BIT: dict[str, int] = {name: 1 << i for i, name in enumerate(UA_CLASSES)}
HEADLESS_FAMILIES = frozenset({"headlesschrome", "playwright", "puppeteer"})


@lru_cache(maxsize=UA_CACHE)
def ua_classes(family: str) -> int:
    """Bit set over UA_CLASSES for one family ('python-requests' -> scripted; 'headlesschrome'
    -> scripted | headless; 'ContosoShop' -> app)."""
    if family == "none" or not family:
        return UA_CLASS_BIT["none"]
    if family == "healthprobe":
        return UA_CLASS_BIT["healthprobe"]
    bits = 0
    if family in BROWSERS:
        bits |= UA_CLASS_BIT["browser"]
    if SCANNER_UA.fullmatch(family):
        bits |= UA_CLASS_BIT["scanner"]
    if GOOD_BOTS.fullmatch(family):
        bits |= UA_CLASS_BIT["goodbot"]
    if is_scripted(family):
        bits |= UA_CLASS_BIT["scripted"]
    if family.lower() in HEADLESS_FAMILIES:
        bits |= UA_CLASS_BIT["headless"]
    if MONITOR_UA.search(family):
        bits |= UA_CLASS_BIT["monitor"]
    if not bits:
        bits = UA_CLASS_BIT["app"]
    return bits


@lru_cache(maxsize=CATEGORY_CACHE)
def web_category(raw: str) -> str:
    """Raw record 'category' -> 'afd' | 'waf' | 'apim' | 'app', or '' (case-insensitive)."""
    return CATEGORY_ALIASES.get(str(raw).strip().lower(), "") if raw else ""


@lru_cache(maxsize=CATEGORY_CACHE)
def extra_category(raw: str) -> str:
    """Raw record 'category' -> an EXTRA_CATEGORIES source, or ''."""
    return EXTRA_CATEGORY_ALIASES.get(str(raw).strip().lower(), "") if raw else ""


# ----------------------------------------------------------------------------------- Config

# Execution settings: they change speed and memory, never a result, so they are not saved.
REACTION_MODES = ("raise", "strict", "off")


_WORKER_ID = re.compile(r"i[0-9]{2,7}", re.ASCII)


def check_react(c) -> None:
    """The reaction and High-fidelity settings (DESIGN.md 30): raises ValueError."""
    if not 0 < c.react_script_s < c.react_llm_max_s:
        raise ValueError("react_script_s must be > 0 and below react_llm_max_s")
    if not 0 <= c.react_cv_min < c.react_cv_max:
        raise ValueError("react_cv_min must be >= 0 and below react_cv_max")
    if not 0 < c.react_backoff_lo < c.react_backoff_hi:
        raise ValueError("react_backoff_lo must be > 0 and below react_backoff_hi")
    for k in ("react_llm_share", "react_ok_fast_share", "react_fast_gap", "react_slow_share",
              "react_rephrase_share", "react_follow_share"):
        v = getattr(c, k)
        if not 0 <= v <= 1:
            raise ValueError(f"{k} must be in [0, 1]")
    if not -1 <= c.react_slow_delta <= 1:
        raise ValueError("react_slow_delta must be in [-1, 1] (-1: off)")
    if c.ai_reaction_mode not in REACTION_MODES:
        raise ValueError(f"ai_reaction_mode must be one of {', '.join(REACTION_MODES)}")
    if not 1 <= int(c.hifi_min_families) <= 3:
        raise ValueError("hifi_min_families must be in 1..3")
    for k in ("react_min_n", "react_ok_min", "react_rephrase_min", "react_follow_min",
              "react_follow_new_max", "react_mining_min", "hifi_web_min_signals"):
        if int(getattr(c, k)) < 1:
            raise ValueError(f"{k} must be at least 1")
    for k in ("pv_template_top", "pv_distinct_lo", "pv_distinct_min", "pv_struct_share",
              "pv_random_share", "pv_focus_share", "pv_sweep_share", "ua_rot_switch_share",
              "hset_rare_share"):
        v = getattr(c, k)
        if not 0 <= v <= 1:
            raise ValueError(f"{k} must be in [0, 1]")
    if not 0 <= c.pv_h_lo < c.pv_h_hi <= 8:
        raise ValueError("pv_h_lo must be >= 0 and below pv_h_hi (<= 8)")
    for k in ("pv_min_n", "pv_react_min", "ua_rot_min_req", "ua_rot_min_distinct",
              "ua_rot_min_window", "ua_kmv_k", "ua_spike_hist", "ua_spike_min_hist"):
        if int(getattr(c, k)) < 1:
            raise ValueError(f"{k} must be at least 1")
    if int(c.ua_kmv_k) < 2:
        raise ValueError("ua_kmv_k must be at least 2")
    for k in ("worker_show_min", "worker_strong_min", "worker_ns_max_ids", "worker_ns_min_ips",
              "marks_ids_max", "marks_report_max", "marks_extra_max"):
        if int(getattr(c, k)) < 1:
            raise ValueError(f"{k} must be at least 1")
    for k in ("worker_near", "worker_first_within_s", "worker_lifetime_s", "worker_multi_host_s"):
        if getattr(c, k) < 0:
            raise ValueError(f"{k} must be >= 0")
    for x in c.worker_excl_extra or ():
        if not isinstance(x, str) or _WORKER_ID.fullmatch(x) is None:
            raise ValueError(f"worker_excl_extra: not a worker id (i and 2-7 digits): {x!r}")


EXEC_FIELDS = frozenset({"workers", "partitions", "join_shards", "chunk_bytes", "spill_records",
                         "merge_fanin", "spill_dir", "spill_compress", "score_block_cells"})
KINDS = ("ip", "key", "user", "net", "origin")


@lru_cache(maxsize=64)
def _kinds_set(kinds: str) -> frozenset[str] | None:
    """'all' -> None (everything); 'ip, key' -> frozenset({'ip', 'key'}). Called per view."""
    k = kinds.strip().lower()
    if k == "all":
        return None
    return frozenset(p.strip() for p in k.split(",") if p.strip())


def check_cisa(authorized, suppress) -> None:
    """ValueError for a cisa_authorized entry without a cidr or identity (a user agent is the
    attacker's to choose, so it can only narrow an entry) or a malformed cisa_suppress entry."""
    for e in authorized or ():
        if not isinstance(e, dict):
            raise ValueError(f"cisa_authorized: not an object: {e!r}")
        unknown = set(e) - {"cidr", "identity", "ua", "until"}
        if unknown:
            raise ValueError(f"cisa_authorized: unknown keys {sorted(unknown)}")
        if not e.get("cidr") and not e.get("identity"):
            raise ValueError("cisa_authorized: an entry needs a cidr or an identity "
                             f"(ua and until only narrow one): {e!r}")
        if e.get("cidr"):
            ipaddress.ip_network(str(e["cidr"]), strict=False)
    for e in suppress or ():
        if not isinstance(e, dict) or not isinstance(e.get("id"), str) or ":" not in e["id"]:
            raise ValueError(f"cisa_suppress: an entry needs an id like c261455:432: {e!r}")
        unknown = set(e) - {"id", "sources"}
        if unknown:
            raise ValueError(f"cisa_suppress: unknown keys {sorted(unknown)} (suppression is "
                             "per id and source; IR rows do not record which field matched)")


@dataclass
class Config:
    # --- sessionization ------------------------------------------------------------------
    idle_gap: float = 1800.0          # seconds without requests that end an entity's session
    max_session: float = 14400.0      # a session older than this is closed and a new one starts
    window: float = 0.0               # analyse only the first N seconds of a session (0 = whole)
    min_events_ip: int = 3            # ip: sessions with fewer requests are dropped (noise)
    min_events: int = 1               # key:, user:, net:, origin: sessions
    entity_mode: str = "ip"           # "ip" | "ip+ua": ip:<addr>|<ua_family> (NAT / CGNAT estates)
    kinds: str = "all"                # "all" or a comma list of ip,key,user,net,origin
    net_view: bool = True             # copy hostile requests into net: sessions
    net_prefix_v4: int = 24           # net: key and cluster key when there is no ASN
    net_prefix_v6: int = 64
    lateness: float = 600.0           # streaming: watermark = newest event time - lateness
    join_ttl: float = 900.0           # how long an AFD request waits for its WAF rows (and vice versa)
    dedup_horizon: float = 1800.0     # streaming de-duplication memory, in event time (section 2.6);
    dedup_bucket: float = 60.0        #   batch de-duplication is exact and needs neither
    dedup_bucket_cap: int = 2_000_000  # digests per bucket; overflow keeps the record and counts it
    join_buffer_max: int = 1_000_000  # streaming Correlator entries before early release
    max_open_sessions: int = 2_000_000  # streaming sessions before the longest-idle close early
    edge_cap: int = 2048              # edges per session; later new edges merge into "(other)"

    # --- allow-lists and attribution -----------------------------------------------------
    trusted_proxies: list[str] = field(default_factory=list)  # socketIp in these -> trust clientIp
    afd_backend: list[str] = field(default_factory=lambda: list(DEFAULT_AFD_BACKEND))
    apim_vips: list[str] = field(default_factory=list)        # APIM public VIPs (App Service CIp)
    allow_cidrs: list[str] = field(default_factory=list)      # monitors, probes: never an ip:/net: entity
    known_scanners: list[str] = field(default_factory=list)   # pentest / ASM ranges: findings suppressed
    good_bot_cidrs: list[str] = field(default_factory=lambda: list(DEFAULT_GOOD_BOT_CIDRS))
    threat_ips: list[str] = field(default_factory=list)       # threat-intel IPs or CIDRs
    fronted_sites: list[str] = field(default_factory=list)    # App Service sites that must only be
                                                              #   reached through Front Door / APIM
    apim_behind_afd: bool = False     # APIM callers outside afd_backend are origin-direct
    agw_subnets: list[str] = field(default_factory=list)  # App Service callers in these are the
                                      #   Application Gateway (origin view, never an attacker IP)
    shared_subscriptions: list[str] = field(default_factory=lambda: list(SHARED_SUBSCRIPTIONS))
    sensitive_routes: list[str] = field(default_factory=list)  # extra regexes (family "custom")
    login_routes: list[str] = field(default_factory=list)      # extra regexes
    categories: list[str] = field(default_factory=lambda: list(WEB_CATEGORIES))
    mmdb_asn: str = ""                # GeoLite2-ASN.mmdb path ([geo] extra)
    mmdb_city: str = ""               # GeoLite2-City.mmdb or -Country.mmdb path

    # --- novelty -------------------------------------------------------------------------
    min_history: int = 3              # sessions before novelty is judged for an entity
    warmup_days: float = 2.0          # store-wide rarity is judged only after this much history
    rare_max_entities: int = 1        # a route/UA/JA4 used by <= N *other* entities is rare
    rare_route_min_requests: int = 3  # ...and requested at least this often in the session
    stable_max_networks: int = 8      # novel_network / ip_churn_key only for entities using <= N
    profile_set_cap: int = 512        # per-entity set size; a full set stops novelty for it
    popularity_cap: int = 64          # entities remembered per route/UA/JA4 (saturates = popular)
    profile_ttl_days: float = 30.0    # entities idle this long are evicted from the profiles
    profile_max_entities: int = 5_000_000  # and at most this many, oldest last_seen evicted first
    popularity_keys: int = 1_000_000  # routes/UAs/JA4s tracked exactly; the rest in a count-min sketch
    popular_route_entities: int = 5   # a route used by >= N other entities is popular (beacon rule)

    # --- pace ----------------------------------------------------------------------------
    burst_window: float = 10.0        # seconds
    crawl_routes: int = 20            # distinct non-static routes within burst_window
    crawl_window_routes: int = 100    # ... or within agentic_window (a sustained crawl)
    flood_requests: int = 200         # requests within burst_window
    flood_429_ratio: float = 0.30     # or this share of 429s...
    flood_min_requests: int = 50      #   ...with at least this many requests
    beacon_min: int = 6               # requests on one edge
    beacon_min_iv: float = 5.0        # mean interval at least this (faster is a burst, not a beacon)
    beacon_cv: float = 0.10           # coefficient of variation of intervals at most this
    failure_window: float = 60.0
    failure_burst: int = 10           # 401/403 within failure_window
    volume_factor: float = 5.0        # requests >= factor x the entity's largest baseline session
    volume_min: int = 200             #   ...and at least this many

    # --- structure -----------------------------------------------------------------------
    enum_404_routes: int = 15         # distinct non-static 404 routes
    enum_404_ratio: float = 0.5       # or 404 share with...
    enum_min_requests: int = 20       #   ...at least this many requests
    sensitive_probe_routes: int = 3   # distinct sensitive routes
    host_sweep_hosts: int = 5         # one route on this many hosts
    waf_family_rules: int = 5         # distinct rule ids in one WAF group
    stuffing_min: int = 10            # login attempts
    stuffing_fail_ratio: float = 0.7
    stuffing_small_body: int = 2048   # a 200 to a login POST smaller than this counts as a failure
    key_guess_min: int = 5            # APIM key errors (also token and quota errors)
    key_ip_churn: int = 6             # distinct client /24s for one key:/user: in a session
    id_enum_ids: int = 25             # distinct {id} values on one route template
    large_response_bytes: int = 50_000_000
    large_response_factor: float = 10.0   # or this many times the entity's largest baseline session
    large_upload_bytes: int = 20_000_000
    upload_ratio: float = 10.0        # bytes in >= ratio x bytes out
    backend_error_ratio: float = 0.3  # 5xx / status 0 / origin errors
    backend_error_min: int = 3
    cache_bust_ratio: float = 0.9     # AFD MISS share
    cache_bust_min: int = 50
    cache_bust_qkey_ratio: float = 0.5  # distinct query-key sets / requests
    xff_rotate: int = 3               # distinct spoofed clientIps behind one socketIp
    distributed_networks: int = 6     # thin hostile networks on one target within the window
    distributed_max_targets: int = 3  # a thin net: session touches at most this many targets
    distributed_window: float = 86400.0
    waf_success_window: float = 3600.0  # blocked, then the same route succeeds elsewhere (COR-003)
    fronted_share: float = 0.95       # a site is fronted when this share of its baseline traffic
    fronted_min_requests: int = 50    #   (at least this many requests) came via Front Door / APIM

    # --- detection -----------------------------------------------------------------------
    outlier_threshold: float = 0.90   # NN cosine below this -> OUTLIER (re-run `tune`)
    cluster_threshold: float = 0.97   # live-live similarity at or above this links two sessions
    cluster_min_entities: int = 3     # distinct cluster keys (/24, /64, key, user) in a cluster
    cluster_require_signals: bool = True  # every member carries a severity >= 2 signal
    cluster_max_nn: float = 0.98      # ...and has no near-exact baseline match
    stop_df: float = 0.5              # tokens in more than this share of baseline sessions are
    stop_min_sessions: int = 200      #   stopped (learned once, at build, with >= this many sessions)
    tune_max_queries: int = 5000      # sampled leave-one-out queries in `tune`
    seed: int = 7                     # tune sampling seed
    cluster_max_candidates: int = 200_000  # eligible sessions searched for clusters (section 2.5)
    report_max_anomalies: int = 20_000     # anomalies kept in a report, highest heuristic risk first
    segment_rows: int = 262_144       # rows per store segment
    max_segments: int = 16            # compact when there are more segments than this

    # --- pattern identification (section 13) --------------------------------------------
    patterns: str = "library,motifs,archetypes,campaigns,extras"   # layers to run ("" = none)
    pattern_file: str = ""            # JSON list of PatternDef dicts that add to or override LIBRARY
    pattern_top_k: int = 3            # matches kept per session
    pattern_min_score: float = 0.5
    pattern_flag_score: float = 0.8   # attack match at/above this with high confidence -> PATTERN
    flag_campaigns: bool = True       # sessions of multi-day / multi-network campaigns -> CAMPAIGN
    proto_min_members: int = 20       # baseline matches (rule >= 0.8) needed to learn a prototype
    motif_n: int = 3                  # class-motif length
    route_motif_n: int = 2
    motif_session_cap: int = 32       # Space-Saving counters per session and motif kind
    motif_top_k: int = 8
    motif_capacity: int = 65_536      # Space-Saving counters for a run, over MOTIF_SHARDS
    motif_shared_entities: int = 5    # cluster keys sharing a motif before it is "shared"
    motif_rare_max: int = 2           # baseline count at most this -> rare
    motif_common_share: float = 0.01  # baseline share above this -> common-motif stop set
    period_min_share: float = 0.6     # timing shape "periodic"
    period_max_jitter: float = 0.15   #   jitter / period at most this
    stage_slack: float = 60.0
    stage_window: float = 3600.0
    agentic_window: float = 300.0     # routes_window
    agentic_routes: int = 100
    agentic_think_s: float = 1.0
    agentic_static_max: float = 0.05
    agent_uas: list[str] = field(default_factory=lambda: list(DEFAULT_AGENT_UAS))
    mutation_variants: int = 4
    mutation_retries: int = 3
    mutation_min_routes: int = 2
    aspnet_min_routes: int = 3
    tilde_min: int = 5
    # execution metrics (DESIGN.md 13.14; never change a score in this version)
    pause_s: float = 30.0             # a gap at least this is a pause (and caps active time)
    idle_s: float = 300.0             # a gap at least this is an idle period
    burst_gap: float = 1.0            # a burst: >= burst_min consecutive gaps below burst_gap
    burst_min: int = 5
    rate_deque_cap: int = 4096        # requests kept per sliding rate window (then saturated)
    conc_cap: int = 64                # in-flight requests tracked per session (then saturated)
    cv_min_gaps: int = 10             # gaps needed for the session gap CV
    rca_min: int = 5                  # reactions per trigger class (and after 2xx/3xx) needed
    rca_dep_min: float = 0.3          # reaction dependence counted as response-conditioned
    recover_k: int = 5                # a 2xx/3xx on the family within this many requests
    pop_min_entities: int = 3         # baseline entities that make a route "known"
    # execution labels (DESIGN.md 13.14 D; floors until baselines tune them)
    exec_min_req: int = 10            # active requests needed to assess execution
    cv_machine: float = 0.3           # gap CV at most this (>= 20 gaps): machine-regular timing
    cv_human: float = 1.0             # gap CV at least this: irregular, human-like timing
    thr_r60: int = 120                # requests in one minute: a scripted rate
    thr_conc: int = 4                 # requests in flight at once: scripted concurrency
    thr_disc: int = 20                # new routes in one minute: scripted discovery
    # reaction to failures (DESIGN.md 30; floors, not tuned on the baseline)
    react_min_n: int = 6              # reactions to failures needed for the think-time signal
    react_script_s: float = 1.0       # below: a script's reaction
    react_llm_max_s: float = 10.0     # above: a person's pause (1-10 s: the LLM-like pause band)
    react_llm_share: float = 0.6      # share of reactions in the 1-10 s band
    react_cv_min: float = 0.15        # CV below: a fixed sleep
    react_cv_max: float = 0.9         # CV above (with a human-band share): irregular, a person
    react_ok_min: int = 5             # reactions to 2xx/3xx needed for the contrast
    react_ok_fast_share: float = 0.5  # share of sub-second reactions to 2xx/3xx: the contrast
    react_fast_gap: float = 0.3       # and: that share minus the failures' sub-second share
    react_contrast: float = 2.0       # or: failure median >= this x the success median bin edge
    react_slow_share: float = 0.2     # when this share of success reactions take >= 1 s:
    react_slow_delta: float = 0.5     # the failures slower than those too (rank contrast in
                                      # [-1, 1]; -1: off)
    react_lat_ambig_s: float = 0.5    # a reaction whose latencies exceed this is ambiguous
    react_backoff_lo: float = 1.6     # consecutive failure gap ratios in [lo, hi]: backoff
    react_backoff_hi: float = 2.4
    react_rephrase_window_s: float = 120.0
    react_rephrase_min: int = 4
    react_rephrase_share: float = 0.4
    react_follow_window_s: float = 120.0
    react_follow_new_max: int = 3
    react_follow_min: int = 2
    react_follow_share: float = 0.3
    react_mining_min: int = 10
    react_apim_validation: list[str] = field(default_factory=lambda: [
        "validate-parameters", "validate-content", "validate-headers"])
    # payload structure, S (design 0.1.7 section 5.3 with review R21; floors from first
    # principles and the synthetic cases, never tuned to a customer's or a dataset's data)
    pv_min_n: int = 8                 # attack requests with a shaped payload needed
    pv_template_top: float = 0.6      # the most used shape on this share: one template (contra)
    pv_distinct_lo: float = 0.2       # distinct shapes / requests below: one template (contra)
    pv_distinct_min: float = 0.5      # distinct shapes / requests at least: varied
    pv_struct_share: float = 0.6      # share of values in [pv_h_lo, pv_h_hi) bits per character
    pv_h_lo: float = 2.0
    pv_h_hi: float = 5.0
    pv_random_bits: int = 5           # values at or above this many bits per character ...
    pv_random_share: float = 0.7      # ... on this share, with a CV of q below pv_random_cv:
    pv_random_cv: float = 0.15        #   random fuzz strings (contra)
    pv_focus_share: float = 0.6       # share of the counted requests on at most 2 route families
    pv_sweep_share: float = 0.5       # shapes also seen on another family, of distinct (contra)
    pv_react_min: int = 4             # new shapes right after a non-404 4xx / 5xx on the family
    # traffic features (design 0.1.7 section 4; descriptive only: no score, label or verdict)
    ua_window_s: float = 300.0        # window of the most distinct user agents
    ua_rot_min_req: int = 10          # requests needed to assess rotation
    ua_rot_min_distinct: int = 5      # distinct user agents
    ua_rot_min_window: int = 4        # distinct user agents within ua_window_s
    ua_rot_switch_share: float = 0.3  # consecutive user-agent changes / (requests - 1)
    ua_rot_med_max: int = 3           # median requests per user agent at most (each used a few
                                      #   times; more: several clients behind one address)
    ua_kmv_k: int = 128               # site-wide distinct-UA sketch per time bucket
    ua_spike_min: int = 50            # distinct user agents in a bucket for a spike
    ua_spike_ratio: float = 4.0       # x the lower median of the previous buckets
    ua_spike_hist: int = 24           # previous non-empty buckets compared
    ua_spike_min_hist: int = 6        # earlier buckets needed
    hset_rare_max_entities: int = 2   # a header set used by at most this many entities ...
    hset_rare_share: float = 0.01     # ... and by less than this share of the API entities ...
    hset_rare_min_pop: int = 20       # ... with at least this many API entities in the run
    # ARTEX worker IDs and self-naming tokens (design 0.1.7 sections 6, 7; descriptive only:
    # no score, label, verdict, tier or campaign; never tuned to a dataset)
    marks_enabled: bool = True        # False: no marks are read (the 12.3 property test knob)
    worker_show_min: int = 2          # score a worker-ID-like token needs to be shown
    worker_strong_min: int = 2        # strong: this many of multi_host, concurrent, task, keyword
    worker_near: int = 50             # another ID within +/- this (numerically) ...
    worker_first_within_s: float = 86400.0   # ... first seen within this of this one
    worker_lifetime_s: float = 86400.0       # a lifetime under this (only on runs of 3x it)
    worker_multi_host_s: float = 600.0       # the same ID on two hosts / sources within this
    worker_ns_max_ids: int = 200      # more distinct IDs of one family on a host: a namespace
    worker_ns_min_ips: int = 5        # one ID used by this many client addresses: a namespace
    worker_excl_extra: list[str] = field(default_factory=list)   # more excluded IDs ("i123")
    marks_ids_max: int = 64           # worker IDs kept per session (then counted)
    marks_report_max: int = 500       # worker IDs in report.artex
    marks_extra_max: int = 20000      # extras mark events kept per run (then sampled, counted)
    ai_reaction_mode: str = "raise"   # "raise": the reaction family alone gives ai_suspected
                                      #   at low (behaviour only) and raises a corroborated low
                                      #   to medium; "strict": only the raise; "off": no effect
    # High-fidelity Threat IPs (DESIGN.md 30)
    hifi_min_families: int = 2
    hifi_web_min_signals: int = 2
    hifi_in_report: bool = False      # report.hifi (detect --hifi)
    # cross-session rollups (DESIGN.md 13.14 C.4, C.11, F.5)
    rotate_s: float = 300.0           # a limit event, then another member's start within this
    resume_gap: float = 86400.0       # a session resuming an earlier one within this of its end
    archetype_k: int = 48
    archetype_sample: int = 200_000
    archetype_init: int = 20_000
    archetype_iters: int = 100        # mini-batches
    archetype_batch: int = 4096
    archetype_min_sim: float = 0.5    # below -> unassigned
    archetype_merge_sim: float = 0.95
    emerging_link: float = 0.9
    emerging_min_entities: int = 5    # distinct cluster keys
    emerging_max_base_days: int = 1
    emerging_weak_sim: float = 0.6    # live rows assigned below this similarity are also
                                      #   candidates for new-behaviour groups (13.5)
    emerging_residual_max: int = 200_000
    drift_z: float = 4.0
    drift_min_sessions: int = 20
    vanished_min_days: int = 5
    vanished_min_sessions: int = 20
    campaign_min_score: float = 0.6
    campaign_min_keys: int = 2        # cluster keys for a new campaign (or 2 days, or one high match)
    campaign_max: int = 50_000
    campaign_ttl_days: float = 90.0
    campaign_ips: int = 256
    campaign_day_detail: int = 14
    campaign_max_sessions: int = 1_000_000

    # --- extra sources and kill chain (section 13.9) ------------------------------------
    extra_categories: list[str] = field(default_factory=lambda: list(EXTRA_CATEGORIES))
    killchain_window: float = 10800.0  # the intel's "under three hours"
    killchain_lead: float = 600.0
    killchain_slack: float = 600.0
    killchain_min_stages: int = 4
    device_map: dict[str, str] = field(default_factory=dict)        # Defender DeviceName -> site/host
    site_identities: dict[str, list[str]] = field(default_factory=dict)  # site/host -> MI / app ids
    web_server_procs: list[str] = field(default_factory=lambda: list(WEB_SERVER_PROCS))
    proc_window: float = 300.0
    proc_velocity: int = 10
    kv_window: float = 300.0
    kv_burst: int = 20
    kv_distinct: int = 10
    signin_window: float = 300.0
    signin_fail_burst: int = 20
    graph_burst_ops: int = 50
    extras_max_events: int = 100_000
    extras_hash_names: bool = False   # hash Key Vault object names before they are kept

    # --- CISA rule indicators (DESIGN.md section 26) -------------------------------------
    cisa_rules: list[str] = field(default_factory=lambda: ["c261455"])   # [] -> off (--no-cisa)
    # authorized ARTEX testing: [{cidr, identity, ua, until}]; a hit is authorized when the
    # attributed address is in `cidr` or the identity (UPN / app id) equals `identity`; `ua`
    # (a substring) and `until` (ISO time or epoch) only narrow an entry with a cidr or identity
    cisa_authorized: list[dict] = field(default_factory=list)
    # known-benign ids in this estate: [{id, sources?}] (e.g. zammad for a Zammad customer);
    # suppressed hits are counted (parse_stats.cisa_suppressed), never silently dropped
    cisa_suppress: list[dict] = field(default_factory=list)

    # --- asset engagement (DESIGN.md section 27) -----------------------------------------
    assets_enabled: bool = True       # report.assets (the Assets tab); False -> null, no cells kept

    # --- execution (EXEC_FIELDS: never saved, never change a result) -------------------
    workers: int = 0                  # 0 -> os.cpu_count(); 1 -> in-process, no pool
    partitions: int = 64              # entity partitions (section 2.3.2)
    join_shards: int = 64             # join shards
    chunk_bytes: int = 64 << 20       # input byte range per MAP task, cut at line boundaries
    spill_records: int = 200_000      # wire tuples buffered per task (per destination and in all)
    merge_fanin: int = 256            # runs merged at once; more runs -> an intermediate merge
    spill_dir: str = ""               # "" -> a fresh private temp directory, removed afterwards
    spill_compress: bool = False      # zlib level 1 on spill frames (less disk, more CPU)
    score_block_cells: int = 1 << 23  # query block x segment rows per bincount (section 2.5)

    def to_dict(self) -> dict:
        """Every setting that can change a result (EXEC_FIELDS are left out)."""
        return {k: v for k, v in asdict(self).items() if k not in EXEC_FIELDS}

    @classmethod
    def from_dict(cls, d: dict) -> "Config":
        """Unknown keys are ignored, so state files written by other versions still load."""
        known = {k: v for k, v in (d or {}).items() if k in cls.__dataclass_fields__}
        cats = known.get("categories")
        if isinstance(cats, list) and list(cats) == list(_WEB_CATEGORIES_016):
            # a state or config written before 0.1.7 with the then default web categories:
            # Application Gateway rows are read too (an explicit narrower list is kept)
            known["categories"] = list(WEB_CATEGORIES)
        xc = known.get("extra_categories")
        if isinstance(xc, list) and list(xc) == list(_EXTRA_CATEGORIES_016):
            # the same for the 0.1.6 default extra sources: the marks-only sources are read
            # when such records are given (design 0.1.7 R41)
            known["extra_categories"] = list(EXTRA_CATEGORIES)
        return cls(**known)

    def __post_init__(self) -> None:
        check_cisa(self.cisa_authorized, self.cisa_suppress)
        check_react(self)

    def wants(self, kind: str) -> bool:
        """The kinds filter: 'all', or kind in the comma list."""
        wanted = _kinds_set(self.kinds or "all")
        return wanted is None or kind in wanted

    def layer(self, name: str) -> bool:
        """A pattern layer ('library', 'motifs', 'archetypes', 'campaigns', 'extras') is on."""
        wanted = _kinds_set(self.patterns or "")
        return wanted is None or name in wanted

    def n_workers(self) -> int:
        return self.workers if self.workers and self.workers > 0 else (os.cpu_count() or 1)
