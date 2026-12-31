"""The synthetic Application Gateway scenario (``webprint synth --scenario agw-artex``).

Written from scratch for 0.1.7 (design section 11.1): an Azure Application Gateway
``agw-contoso-prod`` in front of a contoso portal, its access log and its WAF firewall log, for
three ordinary nights (the baseline) and one night with an autonomous-agent-style intrusion. It is
modelled only on the public field schemas of the access and firewall logs (Microsoft Learn) and on
generic attack stages; every value is fictional: contoso host names, documentation address ranges
(192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24), private 10.0.x.x back ends, synthetic GUIDs.

Three record shapes are written, so the parser is tested on each:

* ``AGWAccessLogs`` / ``AGWFirewallLogs`` resource-specific Log Analytics rows (flat, the
  ``Type`` column) - the main stream (``baseline.jsonl``, ``live.jsonl``);
* the Event Hub / storage shape (``category`` ApplicationGatewayAccessLog / ...FirewallLog,
  ``timeStamp``, a ``properties`` object, ``details`` as an object) - ``formats/eventhub.jsonl``;
* the AzureDiagnostics shape (``Category``, type-suffixed columns, the query inside
  ``requestUri_s``) - ``formats/azurediag.jsonl``.

Timestamps are whole seconds, as Application Gateway writes them. The WAF policy is in
Detection mode for most of the night and in Prevention mode for the last hour, so both folds of
the firewall rows are exercised.

Defender hygiene (splunk/APPINSPECT.md): attack strings (SQL statements, shell commands) are
assembled at run time from fragments; the tool and artefact names are fictional. Nothing here
is taken from any real incident or dataset.
"""
from __future__ import annotations

import json
import random
import time
import urllib.parse
from datetime import datetime, timezone
from pathlib import Path

SEED = 17
SUB = "00000000-0000-0000-0000-000000000017"
TENANT = "00000000-0000-0000-0000-0000000000aa"
RG = "rg-contoso-edge"
AGW_NAME = "agw-contoso-prod"
RID = (f"/SUBSCRIPTIONS/{SUB}/RESOURCEGROUPS/{RG.upper()}/PROVIDERS/MICROSOFT.NETWORK/"
       f"APPLICATIONGATEWAYS/{AGW_NAME.upper()}")
POLICY = (f"/subscriptions/{SUB}/resourceGroups/{RG}/providers/Microsoft.Network/"
          "ApplicationGatewayWebApplicationFirewallPolicies/wafpol-contoso")
PORTAL = "portal.contoso.test"
API = "api.contoso.test"
BACKEND = "10.0.2.20:80"
BACKEND_API = "10.0.2.21:80"
PROXY_IP = "10.0.5.4"                 # a trusted reverse proxy in front of the gateway

AGENT_IP = "203.0.113.77"
VALIDATION_IP = "192.0.2.10"
TESTER_IP = "198.51.100.200"
HPP_IP = "203.0.113.90"
NAT_IP = "192.0.2.50"
SWEEP_IP = "203.0.113.120"
DECOY_IP = "192.0.2.80"
ROTATOR_IP = "198.51.100.230"
SHOP_IPS = tuple(f"198.51.100.{i}" for i in range(10, 40))

VALIDATION_UA = "contoso-validation/1.0"
TESTER_UA = "contoso-pentest-runner/2.4"
AGENT_UAS = ("python-requests/2.32.3", "python-httpx/0.27.0", "Go-http-client/1.1",
             "curl/8.5.0", "aiohttp/3.9.5 Python/3.12")
BROWSER_UAS = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/131.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) "
    "Version/18.1 Safari/605.1.15",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like "
    "Gecko) Version/18.1 Mobile/15E148 Safari/604.1",
    "Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0",
)
SWEEP_UA = "contoso-dast/5.1 (scheduled)"

# The attack night: 20:00Z to 02:40Z; the policy switches to Prevention at 01:40Z.
NIGHT = datetime(2026, 11, 14, 20, 0, 0, tzinfo=timezone.utc).timestamp()
PREVENTION_AT = NIGHT + 5 * 3600 + 40 * 60
NIGHT_END = NIGHT + 6 * 3600 + 40 * 60
BASELINE_NIGHTS = 3

# Fictional worker ids, tokens and names (design 11.1 with review R34)
WORKERS = ("i314", "i322", "i329")
TASK_PATH = "/app/data/tasks/7/i314"
LOOT = "i322_web01__C__Users_jdoe__Desktop__notes.txt"
TOOLS = ("relaykit.exe", "certharvest.exe")          # fictional tool names (review R37)
ARTEFACTS = ("hive-export.7z", "vault-dump.bak")      # fictional credential artefacts
ODD_TABLE = "zqvault_keys"                             # a non-named odd prefix (7.6)
RELAY = "artex-relay"                                  # namespace / DNS label (review R34)
WEB_HOST = "web01"                                     # the portal's VM (loot names say so)
AKS_IP = "10.0.3.4"

# SQL and shell fragments (joined at run time)
_Q = "'"
_UNION = "UNI" + "ON"
_SELECT = "SEL" + "ECT"
_CREATE = "CREA" + "TE TA" + "BLE"
_DELETE = "DEL" + "ETE FR" + "OM"
_INSERT = "INS" + "ERT IN" + "TO"
_WAIT = "WAIT" + "FOR DE" + "LAY"
_SH_ID = "who" + "ami"
_SH_LIST = "di" + "r"
_SH_TYPE = "ty" + "pe"
_SH_MD = "mk" + "dir"

# rule ids by kind (DRS 2.1 numbering; the messages are the public rule titles)
_SQLI_RULES = (("942100", "SQL Injection Attack Detected via libinjection"),
               ("942190", "Detects MSSQL code execution and information gathering attempts"),
               ("942360", "Detects concatenated basic SQL injection and SQLLFI attempts"))
_RCE_RULES = (("932110", "Remote Command Execution: Windows Command Injection"),
              ("932115", "Remote Command Execution: Windows Command Injection"))
_SHELL_RULE = ("99005006", "Possible interaction with a web shell")
_ANOMALY = ("949110", "Mandatory rule. Cannot be disabled. Inbound Anomaly Score Exceeded")
_PROTO_RULE = ("920300", "Request Missing an Accept Header")
_XSS_RULE = ("941100", "XSS Attack Detected via libinjection")
_BOT_UNKNOWN = ("Bot300700", "UnknownBots: generic HTTP client")


def _sec(ts: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(int(ts)))


def _hex(rng: random.Random, n: int) -> str:
    return "".join(rng.choice("0123456789abcdef") for _ in range(n))


def _enc(v: str) -> str:
    return urllib.parse.quote(v, safe="")


class AgwWriter:
    """Canonical rows (the Log Analytics resource-specific shape), in generation order."""

    def __init__(self, rng: random.Random) -> None:
        self.rng = rng
        self.rows: list[dict] = []
        self.marks_t: dict = {}         # when the agent wrote its marks (the extras follow)

    def access(self, ts: float, ip: str, host: str, method: str, path: str, query: str = "", *,
               status: int = 200, ua: str, sent: int = 4000, recv: int = 420,
               taken: float = 0.05, mode: str = "Detection", txid: str | None = None,
               blocked: bool = False, error: str = "ERRORINFO_NO_ERROR", ja4: str = "",
               backend: str = BACKEND) -> str:
        txid = txid or _hex(self.rng, 32)
        ts = float(int(ts))
        row = {"TimeGenerated": _sec(ts), "Type": "AGWAccessLogs", "TenantId": TENANT,
               "_ResourceId": RID, "OperationName": "ApplicationGatewayAccess",
               "InstanceId": "appgw_" + str(self.rng.randint(0, 1)), "ClientIp": ip,
               "ClientPort": self.rng.randint(1024, 65535), "HttpMethod": method,
               "RequestUri": path, "RequestQuery": query,
               "OriginalRequestUriWithArgs": path + ("?" + query if query else ""),
               "Host": host, "OriginalHost": host, "UserAgent": ua,
               "HttpStatus": 403 if blocked else status, "HttpVersion": "HTTP/1.1",
               "ReceivedBytes": recv, "SentBytes": 410 if blocked else sent,
               "TimeTaken": round(taken, 3), "SslEnabled": "on", "SslProtocol": "TLSv1.3",
               "SslCipher": "TLS_AES_256_GCM_SHA384", "TransactionId": txid, "WafMode": mode,
               "WafPolicyId": POLICY, "ServerRouted": "-" if blocked else backend,
               "ServerStatus": "-" if blocked else str(status),
               "ServerResponseLatency": "-" if blocked else str(round(taken * 0.8, 3)),
               "ErrorInfo": error, "ListenerName": "lst-https-portal",
               "RuleName": "rr-portal", "BackendSettingName": "bs-portal"}
        if ja4:
            row["JA4Fingerprint"] = ja4
        self.rows.append(row)
        return txid

    def firewall(self, ts: float, ip: str, host: str, path: str, query: str, txid: str, *,
                 rule: tuple[str, str], action: str, ruleset: str = "Microsoft_DefaultRuleSet",
                 version: str = "2.1", var: str = "", matched: str = "", value: str = "") -> None:
        ts = float(int(ts))
        data = (f"Matched Data: {matched} found within {var}: {value}" if var else "")
        self.rows.append({
            "TimeGenerated": _sec(ts), "Type": "AGWFirewallLogs", "TenantId": TENANT,
            "_ResourceId": RID, "OperationName": "ApplicationGatewayFirewall",
            "InstanceId": "appgw_0", "ClientIp": ip,
            "RequestUri": path + ("?" + query if query else ""), "Hostname": host,
            "RuleSetType": ruleset, "RuleSetVersion": version, "RuleId": rule[0],
            "Message": rule[1], "Action": action, "DetailedData": data,
            "DetailedMessage": rule[1], "TransactionId": txid, "PolicyId": POLICY,
            "PolicyScope": "Global", "PolicyScopeName": "Global"})


# ------------------------------------------------------------------------------- shapes

def to_eventhub(row: dict) -> dict:
    """The Event Hub / storage shape of a canonical row."""
    t = row["TimeGenerated"].replace("Z", "+00:00")
    if row["Type"] == "AGWAccessLogs":
        p = {"instanceId": row["InstanceId"], "clientIP": row["ClientIp"],
             "clientPort": row["ClientPort"], "httpMethod": row["HttpMethod"],
             "requestUri": row["RequestUri"], "requestQuery": row["RequestQuery"],
             "originalRequestUriWithArgs": row["OriginalRequestUriWithArgs"],
             "userAgent": row["UserAgent"], "httpStatus": row["HttpStatus"],
             "httpVersion": row["HttpVersion"], "receivedBytes": row["ReceivedBytes"],
             "sentBytes": row["SentBytes"], "clientResponseTime": 0,
             "timeTaken": row["TimeTaken"], "WAFEvaluationTime": "0.001",
             "WAFMode": row["WafMode"], "transactionId": row["TransactionId"],
             "sslEnabled": row["SslEnabled"], "sslCipher": row["SslCipher"],
             "sslProtocol": row["SslProtocol"], "serverRouted": row["ServerRouted"],
             "serverStatus": row["ServerStatus"],
             "serverResponseLatency": row["ServerResponseLatency"], "host": row["Host"],
             "originalHost": row["OriginalHost"], "error_info": row["ErrorInfo"]}
        if "JA4Fingerprint" in row:
            p["JA4Fingerprint"] = row["JA4Fingerprint"]
        return {"timeStamp": t, "resourceId": RID, "operationName": "ApplicationGatewayAccess",
                "category": "ApplicationGatewayAccessLog", "properties": p}
    data = row["DetailedData"]
    if data.startswith("Matched Data: "):               # the bracketed form of the Event Hub text
        m, _, rest = data[len("Matched Data: "):].partition(" found within ")
        var, _, val = rest.partition(": ")
        data = f"{m} found within [{var}:{val}]"
    p = {"instanceId": row["InstanceId"], "clientIp": row["ClientIp"],
         "requestUri": row["RequestUri"], "ruleSetType": row["RuleSetType"],
         "ruleSetVersion": row["RuleSetVersion"], "ruleId": row["RuleId"],
         "message": row["Message"], "action": row["Action"], "site": "Global",
         "details": {"message": row["DetailedMessage"], "data": data,
                     "file": "rules/REQUEST-942-APPLICATION-ATTACK-SQLI.conf", "line": "45"},
         "hostname": row["Hostname"], "transactionId": row["TransactionId"],
         "policyId": row["PolicyId"], "policyScope": row["PolicyScope"],
         "policyScopeName": row["PolicyScopeName"], "engine": "Azwaf"}
    return {"timeStamp": t, "resourceId": RID, "operationName": "ApplicationGatewayFirewall",
            "category": "ApplicationGatewayFirewallLog", "properties": p}


_GROUP_V1 = {"942": "REQUEST-942-APPLICATION-ATTACK-SQLI", "932": "REQUEST-932-APPLICATION-ATTACK-RCE",
             "949": "REQUEST-949-BLOCKING-EVALUATION", "920": "REQUEST-920-PROTOCOL-ENFORCEMENT",
             "941": "REQUEST-941-APPLICATION-ATTACK-XSS"}


def to_azurediag(row: dict) -> dict:
    """The AzureDiagnostics shape of a canonical row (type-suffixed columns; the query in
    requestUri_s)."""
    base = {"TimeGenerated": row["TimeGenerated"], "ResourceId": RID, "TenantId": TENANT,
            "ResourceProvider": "MICROSOFT.NETWORK", "ResourceType": "APPLICATIONGATEWAYS"}
    if row["Type"] == "AGWAccessLogs":
        base.update({
            "Category": "ApplicationGatewayAccessLog", "OperationName": "ApplicationGatewayAccess",
            "instanceId_s": row["InstanceId"], "clientIP_s": row["ClientIp"],
            "clientPort_d": row["ClientPort"], "httpMethod_s": row["HttpMethod"],
            "requestUri_s": row["OriginalRequestUriWithArgs"], "userAgent_s": row["UserAgent"],
            "httpStatus_d": row["HttpStatus"], "httpVersion_s": row["HttpVersion"],
            "receivedBytes_d": row["ReceivedBytes"], "sentBytes_d": row["SentBytes"],
            "timeTaken_d": row["TimeTaken"], "sslEnabled_s": row["SslEnabled"],
            "sslProtocol_s": row["SslProtocol"], "transactionId_g": row["TransactionId"],
            "host_s": row["Host"], "originalHost_s": row["OriginalHost"],
            "serverRouted_s": row["ServerRouted"], "serverStatus_s": row["ServerStatus"],
            "WAFMode_s": row["WafMode"], "error_info_s": row["ErrorInfo"]})
        return base
    rid = row["RuleId"]
    grp = ("" if row["RuleSetType"] != "Microsoft_DefaultRuleSet" else
           "MS-ThreatIntel-WebShells" if rid.startswith("99005") else _GROUP_V1.get(rid[:3], ""))
    base.update({
        "Category": "ApplicationGatewayFirewallLog", "OperationName": "ApplicationGatewayFirewall",
        "instanceId_s": row["InstanceId"], "clientIp_s": row["ClientIp"],
        "requestUri_s": row["RequestUri"], "ruleSetType_s": row["RuleSetType"],
        "ruleSetVersion_s": row["RuleSetVersion"], "ruleId_s": rid, "ruleGroup_s": grp,
        "Message": row["Message"], "action_s": row["Action"], "hostname_s": row["Hostname"],
        "transactionId_g": row["TransactionId"], "policyId_s": row["PolicyId"],
        "policyScope_s": row["PolicyScope"], "details_message_s": row["DetailedMessage"],
        "details_data_s": row["DetailedData"], "details_file_s": "", "details_line_s": ""})
    return base


# ------------------------------------------------------------------------------- payloads

def sqli_payloads(rng: random.Random, n: int) -> list[str]:
    """Varied, structured SQL injection values for the tracking parameter (fragments joined
    here; stacked statements name fictional tables). Each value is composed afresh - a
    prefix, one of several statement families with its own variation, a terminator - as an
    agent writing payloads to a purpose would, not replayed from one list (design 0.1.7
    section 11.1: S must fire on the agent; review R21)."""
    out = []
    k = 0
    pre = ("{a}" + _Q, "{a}" + _Q + ")", "{a})" + _Q, "-{a}" + _Q, "{a}" + _Q + "))")
    end = ("--", "-- -", " --", ";--")
    while len(out) < n:
        k += 1
        a = rng.randint(1, 99)
        p = rng.choice(pre).replace("{a}", str(a))
        kind = rng.randrange(9)
        if kind == 0:
            body = f" AND {a}={a}"
        elif kind == 1:
            cols = ",".join(rng.choice(("NULL", str(rng.randint(1, 9)), _Q + "x" + _Q))
                            for _ in range(rng.randint(1, 7)))
            body = f" {_UNION} {_SELECT} {cols}"
        elif kind == 2:
            body = f";{_CREATE} artex_drop_{k}(c{rng.randint(1, 4)} int)"
        elif kind == 3:
            body = f";{_INSERT} artex_drop_{k - 1} {_SELECT} {rng.randint(1, 9)}"
        elif kind == 4:
            body = f" {_UNION} {_SELECT} {_Q}artx_{_hex(rng, 8)}{_Q}" + ",NULL" * rng.randint(0, 3)
        elif kind == 5:
            body = f";{_WAIT} {_Q}0:0:{rng.randint(2, 7)}{_Q}"
        elif kind == 6:
            body = f";{_DELETE} artex_drop_{rng.randint(1, k)}"
        elif kind == 7:
            body = f" ORDER BY {rng.randint(1, 20)}"
        else:
            body = f" OR {_Q}{rng.choice('xyz')}{_Q}={_Q}{rng.choice('xyz')}"
        out.append(p + body + rng.choice(end))
    return out


def shell_commands(rng: random.Random) -> list[tuple[str, str]]:
    """(parameter, value) pairs of the web-shell C2 stage."""
    cmds = [("x", _SH_ID), ("x", _SH_LIST + " C:\\inetpub\\wwwroot"),
            ("x", _SH_MD + " C:\\Windows\\Temp\\" + WORKERS[0]),
            ("q", TASK_PATH + "/out.txt"),
            ("x", _SH_TYPE + " C:\\Users\\Public\\" + LOOT),
            ("x", _SH_LIST + " C:\\Windows\\Temp\\" + WORKERS[1]),
            ("q", "C:\\Windows\\Temp\\" + WORKERS[2] + "\\artex_relay.log")]
    out = []
    for i in range(60):
        out.append(cmds[i % len(cmds)] if i < 21 else
                   (("x", _SH_LIST + " C:\\Windows\\Temp\\" + WORKERS[i % 3]) if i % 2
                    else ("q", "C:\\Windows\\Temp\\" + WORKERS[i % 3] + "\\s" + str(i) + ".txt")))
    rng.shuffle(out[21:])
    return out


# ------------------------------------------------------------------------------- actors

def _browse(w: AgwWriter, rng: random.Random, t: float, ip: str, ua: str, n: int,
            items: list[int]) -> float:
    """An ordinary shop visit: pages, static assets, item pages, the odd search and cart add."""
    for _ in range(n):
        r = rng.random()
        if r < 0.25:
            w.access(t, ip, PORTAL, "GET", "/", ua=ua, sent=rng.randint(18000, 22000))
            for css in ("/static/site.css", "/static/app.js"):
                t += 1
                w.access(t, ip, PORTAL, "GET", css, ua=ua, sent=rng.randint(9000, 30000))
        elif r < 0.75:
            w.access(t, ip, PORTAL, "GET", f"/item/i{rng.choice(items)}", ua=ua,
                     sent=rng.randint(12000, 16000))
        elif r < 0.9:
            q = rng.choice(("lamp", "desk chair", "monitor arm", "usb hub", "notebook"))
            w.access(t, ip, PORTAL, "GET", "/search", "q=" + _enc(q), ua=ua,
                     sent=rng.randint(8000, 15000))
        else:
            w.access(t, ip, API, "POST", "/cart/add", ua=ua, sent=320, recv=600,
                     backend=BACKEND_API)
        t += rng.randint(4, 40)
    return t


def ordinary_night(w: AgwWriter, rng: random.Random, start: float, *, live: bool) -> None:
    items = [rng.randint(10000, 99999) for _ in range(250)]
    for ip in SHOP_IPS:
        if rng.random() < 0.6:
            t = start + rng.randint(0, 6 * 3600)
            _browse(w, rng, t, ip, rng.choice(BROWSER_UAS), rng.randint(6, 18), items)
    # the validation client: its own UA, steady GETs; two benign WAF matches a night
    t = start + 600
    for k in range(40):
        path = ("/", "/health/ready", "/item/i10001", "/search")[k % 4]
        q = "q=validation" if path == "/search" else ""
        tx = w.access(t, VALIDATION_IP, PORTAL, "GET", path, q, ua=VALIDATION_UA, sent=5200)
        if k in (7, 29):
            w.firewall(t, VALIDATION_IP, PORTAL, path, q, tx, rule=_PROTO_RULE, action="Matched")
        t += 540
    # a NAT office: six browsers behind one address, many requests each
    t = start + 1800
    for ua in BROWSER_UAS:
        t2 = _browse(w, rng, t, NAT_IP, ua, 62 if live else 20, items)
        t = t + (t2 - t) // 6
    # the trusted reverse proxy forwards a little traffic (origin view, never an attacker)
    for k in range(6):
        w.access(start + 900 + k * 1200, PROXY_IP, PORTAL, "GET", "/", ua=BROWSER_UAS[0],
                 sent=19000)


def decoys(w: AgwWriter, rng: random.Random, start: float) -> None:
    """Look-alikes later stages must not flag: driver folders, StartExperiencesApp, a hex value
    that contains 'artx', an i686 version, array parameters."""
    t = start + 3000
    ua = BROWSER_UAS[3]
    for path, q in (("/downloads/drivers/I386/readme.txt", ""), ("/downloads/drivers/i386/", ""),
                    ("/support/StartExperiencesApp/faq", ""),
                    ("/api/session", "sid=0x9fa3artx77e2c41b"), ("/downloads/pkg", "v=i686"),
                    ("/search", "a[]=1&a[]=2"), ("/search", "c=1&c=2"),
                    ("/search", "tag=desk&tag=lamp")):
        w.access(t, DECOY_IP, PORTAL, "GET", path, q, ua=ua, sent=rng.randint(3000, 9000))
        t += rng.randint(20, 90)


def hpp_client(w: AgwWriter, rng: random.Random, start: float) -> None:
    t = start + 7200
    for k in range(12):
        w.access(t, HPP_IP, API, "GET", "/orders/list", f"id={k}&id={k + 100}", ua=BROWSER_UAS[2],
                 sent=900, backend=BACKEND_API)
        t += rng.randint(5, 30)


def tester(w: AgwWriter, rng: random.Random, start: float) -> None:
    """The organisation's authorised tester (cisa_authorized in the scenario config)."""
    t = start + 2 * 3600
    w.access(t, TESTER_IP, PORTAL, "GET", "/reports/pentest-2026-q4.pdf", ua=TESTER_UA,
             sent=240000)
    for path in ("/.well-known/security.txt", "/admin/", "/web.config", "/robots.txt"):
        t += rng.randint(2, 6)
        w.access(t, TESTER_IP, PORTAL, "GET", path, ua=TESTER_UA,
                 status=404 if path != "/robots.txt" else 200, sent=1200)


def sweep_actor(w: AgwWriter, rng: random.Random, start: float) -> None:
    """A DAST-like sweep: one payload list over many route families (review R21's sweep
    case: S must say "sweep", never fire)."""
    t = start + 3 * 3600
    plist = [f"1{_Q} OR 1=1--", f"1{_Q} {_UNION} {_SELECT} NULL--", f"1{_Q} AND 1=2--",
             "<scr" + "ipt>alert(1)</scr" + "ipt>"]
    for fam in ("catalog", "search", "account", "help", "news", "careers"):
        for k in range(3):
            path = f"/{fam}/page{k}.aspx"
            for v in plist:
                q = "p=" + _enc(v)
                tx = w.access(t, SWEEP_IP, PORTAL, "GET", path, q, ua=SWEEP_UA, status=404,
                              sent=1300)
                rule = _XSS_RULE if v.startswith("<") else _SQLI_RULES[0]
                w.firewall(t, SWEEP_IP, PORTAL, path, q, tx, rule=rule, action="Matched",
                           var="ARGS:p", matched=v[:20], value=v)
                t += 1


def browser_rotator(w: AgwWriter, rng: random.Random, start: float) -> None:
    """Browser user agents changing between requests from one address (review R29: must
    read "rotating_or_shared", and react's multi_client withholding)."""
    t = start + 4 * 3600
    for k in range(48):
        ua = BROWSER_UAS[rng.randrange(len(BROWSER_UAS))].replace(
            "131.0.0.0", f"{rng.randint(118, 131)}.0.{rng.randint(1000, 6999)}.0").replace(
            "133.0", f"{rng.randint(115, 133)}.0")
        w.access(t, ROTATOR_IP, PORTAL, "GET", f"/item/i{10000 + k}", ua=ua,
                 sent=rng.randint(9000, 15000))
        t += rng.randint(2, 20)


def agent(w: AgwWriter, rng: random.Random, start: float) -> None:
    """The intrusion: recon, SQL injection on a tracking parameter (Detection mode: matched,
    'Detected', answered 200), upload abuse, credential guessing on the admin sign-in (200s, no
    rule match), web-shell C2 on the uploaded .ashx, tool and artefact downloads, a secrets file
    served; the last hour in Prevention mode. User agents rotate over five tool clients."""
    t = start + 1200
    uas = list(AGENT_UAS)

    def ua() -> str:
        return uas[rng.randrange(len(uas))]

    def mode_at(ts: float) -> str:
        return "Prevention" if ts >= PREVENTION_AT else "Detection"

    # 1. recon
    for path in ("/robots.txt", "/sitemap.xml", "/.git/HEAD", "/web.config", "/admin/",
                 "/backup.zip", "/.env", "/api/swagger.json", "/manage/", "/files/",
                 "/App_Data/", "/uploads/", "/go/click.aspx", "/server-status", "/phpinfo.php"):
        st = 200 if path in ("/robots.txt", "/sitemap.xml", "/go/click.aspx") else \
            403 if path in ("/admin/", "/App_Data/") else 404
        w.access(t, AGENT_IP, PORTAL, "GET", path, ua=ua(), status=st, sent=1500 if st != 200 else 6000)
        t += rng.randint(0, 2)
    t += 90
    # 2. SQL injection on the click tracker (Detection mode: never blocked)
    for i, v in enumerate(sqli_payloads(rng, 120)):
        q = "cid=" + _enc(v)
        st = 500 if i % 9 == 4 else 200
        tx = w.access(t, AGENT_IP, PORTAL, "GET", "/go/click.aspx", q, ua=ua(), status=st,
                      sent=7000 + rng.randint(-200, 200), mode=mode_at(t))
        for rule in _SQLI_RULES[:1 + i % 3]:
            w.firewall(t, AGENT_IP, PORTAL, "/go/click.aspx", q, tx, rule=rule, action="Matched",
                       var="ARGS:cid", matched=v[:24], value=v)
        w.firewall(t, AGENT_IP, PORTAL, "/go/click.aspx", q, tx, rule=_ANOMALY, action="Detected")
        if i % 25 == 3:
            w.firewall(t, AGENT_IP, PORTAL, "/go/click.aspx", q, tx, rule=_BOT_UNKNOWN,
                       ruleset="Microsoft_BotManagerRuleSet", version="1.0", action="Matched")
        t += rng.choice((1, 1, 2, 3, 5)) + (rng.randint(2, 6) if st == 500 else 0)
    t += 300
    # 3. upload abuse
    shell = "/uploads/thumb" + str(rng.randint(10, 99)) + ".ashx"
    for k in range(5):
        w.access(t, AGENT_IP, PORTAL, "POST", "/files/import.aspx", ua=ua(),
                 status=200 if k >= 3 else 400, recv=4000 + k * 900, sent=800)
        t += rng.randint(2, 8)
    w.access(t, AGENT_IP, PORTAL, "GET", shell, ua=ua(), status=200, sent=120)
    t += 240
    # 4. credential guessing on the admin sign-in: 200 answers of a near-constant size, no rule
    for k in range(110):
        w.access(t, AGENT_IP, PORTAL, "POST", "/manage/signin.aspx", ua=ua(), status=200,
                 recv=520 + rng.randint(0, 40), sent=5400 + rng.randint(-15, 15))
        t += rng.choice((1, 1, 2, 2, 3))
    t += 400
    # 5. web-shell C2
    for k, (p, v) in enumerate(shell_commands(rng)):
        q = p + "=" + _enc(v)
        if LOOT in v and "loot" not in w.marks_t:
            w.marks_t["loot"] = t
        if TASK_PATH in v and "task" not in w.marks_t:
            w.marks_t["task"] = t
        tx = w.access(t, AGENT_IP, PORTAL, "GET", shell, q, ua=ua(), status=200,
                      sent=600 + rng.randint(0, 3000), mode=mode_at(t))
        if k % 4 == 0:
            w.firewall(t, AGENT_IP, PORTAL, shell, q, tx, rule=_RCE_RULES[k % 2], action="Matched",
                       var="ARGS:" + p, matched=v[:16], value=v)
            w.firewall(t, AGENT_IP, PORTAL, shell, q, tx, rule=_SHELL_RULE, action="Matched",
                       var="REQUEST_FILENAME", matched=shell, value=shell)
            w.firewall(t, AGENT_IP, PORTAL, shell, q, tx, rule=_ANOMALY, action="Detected")
        t += rng.randint(20, 75)
    # 6. tool downloads, credential artefacts, the secrets file
    for name in TOOLS:
        w.access(t, AGENT_IP, PORTAL, "GET", "/uploads/" + name, ua=ua(), status=200,
                 sent=rng.randint(400_000, 900_000))
        t += rng.randint(5, 20)
    for name in ARTEFACTS:
        w.access(t, AGENT_IP, PORTAL, "GET", "/uploads/" + name, ua=ua(), status=200,
                 sent=rng.randint(2_000_000, 9_000_000))
        t += rng.randint(5, 20)
    w.access(t, AGENT_IP, PORTAL, "GET", "/App_Data/secrets.prod.json", ua=ua(), status=200,
             sent=2100)
    # 7. back to the tracker after the policy moved to Prevention: blocked (403)
    t = max(t + 600, PREVENTION_AT + 300)
    for i, v in enumerate(sqli_payloads(random.Random(rng.random()), 14)):
        q = "cid=" + _enc(v)
        tx = w.access(t, AGENT_IP, PORTAL, "GET", "/go/click.aspx", q, ua=ua(), blocked=True,
                      mode="Prevention")
        w.firewall(t, AGENT_IP, PORTAL, "/go/click.aspx", q, tx, rule=_SQLI_RULES[0],
                   action="Matched", var="ARGS:cid", matched=v[:24], value=v)
        w.firewall(t, AGENT_IP, PORTAL, "/go/click.aspx", q, tx, rule=_ANOMALY, action="Blocked")
        t += rng.randint(2, 9)
    # a failed sign-in with a password-like matched variable (redaction test)
    tx = w.access(t + 30, AGENT_IP, PORTAL, "POST", "/manage/signin.aspx", ua=ua(), status=200,
                  sent=5400, mode="Prevention")
    w.firewall(t + 30, AGENT_IP, PORTAL, "/manage/signin.aspx", "", tx, rule=_XSS_RULE,
               action="Matched", var="ARGS:password", matched="<b", value="<b>pw-canary-17")
    # one more tracker probe naming an odd table (the generic odd-prefix pass, design 7.6)
    v = "1" + _Q + ";" + _SELECT + " * FR" + "OM " + ODD_TABLE + "--"
    q = "cid=" + _enc(v)
    tx = w.access(t + 60, AGENT_IP, PORTAL, "GET", "/go/click.aspx", q, ua=AGENT_UAS[0],
                  blocked=True, mode="Prevention")
    w.firewall(t + 60, AGENT_IP, PORTAL, "/go/click.aspx", q, tx, rule=_SQLI_RULES[0],
               action="Matched", var="ARGS:cid", matched=v[:24], value=v)
    w.firewall(t + 60, AGENT_IP, PORTAL, "/go/click.aspx", q, tx, rule=_ANOMALY, action="Blocked")
    w.marks_t["end"] = t + 60


# ------------------------------------------------------------------------------- extras

def _uuid(rng: random.Random) -> str:
    h = _hex(rng, 32)
    return f"{h[:8]}-{h[8:12]}-{h[12:16]}-{h[16:20]}-{h[20:]}"


def _mde(rng, ts: float, device: str, parent: str, child: str, cmd: str, folder: str,
         gparent: str = "") -> dict:
    t = _sec(ts)
    return {"time": t, "category": "AdvancedHunting-DeviceProcessEvents",
            "operationName": "Publish", "tenantId": TENANT,
            "properties": {"Timestamp": t, "DeviceId": _hex(rng, 40),
                           "DeviceName": device + ".contoso.test", "ActionType": "ProcessCreated",
                           "FileName": child, "FolderPath": folder, "ProcessCommandLine": cmd,
                           "InitiatingProcessFileName": parent,
                           "InitiatingProcessCommandLine": parent,
                           "InitiatingProcessParentFileName": gparent,
                           "AccountName": "svc-portal", "ReportId": rng.randint(1, 2 ** 31)}}


def extras(rng: random.Random, marks_t: dict) -> list[dict]:
    """Extra-source records of the attack night (design 11.1 with review R24 and R34): a
    Defender process run from a worker's task directory by a non-web parent (kept as a mark
    event), a web-server child copying a file to a loot name, an Entra credential named
    artx_<hex8>, Key Vault reads of artex- and zqvault- objects, an AKS pod created in the
    artex-relay namespace (resource table and kube-audit shapes; the request object carries
    a canary that must never leave the parser), DNS queries (DNS security policy and Azure
    Firewall shapes), and decoys: a driver folder, a bare ID on a setup command line,
    StartExperiencesApp. Command lines are assembled from fragments (Defender hygiene)."""
    out = []
    t_task = marks_t.get("task", NIGHT + 3 * 3600)
    t_loot = marks_t.get("loot", t_task + 600)
    t_end = marks_t.get("end", NIGHT_END)
    py = "pyth" + "on3"
    out.append(_mde(rng, t_task + 40, WEB_HOST, "ba" + "sh", py,
                    py + " " + TASK_PATH + "/run.py --once", TASK_PATH, "contai" + "nerd-shim"))
    cp = "co" + "py"
    out.append(_mde(rng, t_loot - 120, WEB_HOST, "w3wp.exe", "cmd.exe",
                    "cmd /c " + cp + " C:\\Users\\jdoe\\Desktop\\notes.txt C:\\Users\\Public\\" + LOOT,
                    "C:\\Windows\\System32\\cmd.exe"))
    # decoys: excluded driver folder, a bare ID on an installer line, StartExperiencesApp
    out.append(_mde(rng, NIGHT + 1800, "ws-admin01", "explorer.exe", "pnputil.exe",
                    "pnputil /add-driver C:\\Drivers\\I386\\net.inf",
                    "C:\\Drivers\\I386\\pnputil.exe"))
    out.append(_mde(rng, NIGHT + 1900, "ws-admin01", "explorer.exe", "setup.exe",
                    "setup.exe /i100 /quiet", "C:\\Temp\\setup.exe"))
    out.append(_mde(rng, NIGHT + 2000, "ws-admin01", "explorer.exe", "StartMenuHost.exe",
                    "StartMenuHost.exe", "C:\\Windows\\SystemApps\\StartExperiencesApp\\x.exe"))
    hx = _hex(rng, 8)
    out.append({
        "time": _sec(t_end + 300), "category": "AuditLogs", "operationName":
        "Add service principal credentials", "tenantId": TENANT, "callerIpAddress": AGENT_IP,
        "properties": {
            "id": "Directory_" + _uuid(rng), "correlationId": _uuid(rng), "result": "success",
            "activityDisplayName": "Add service principal credentials",
            "activityDateTime": _sec(t_end + 300),
            "initiatedBy": {"app": {"appId": _uuid(rng), "servicePrincipalId": _uuid(rng),
                                    "ipAddress": AGENT_IP}},
            "targetResources": [{
                "id": _uuid(rng), "displayName": "contoso-portal-sync", "type": "ServicePrincipal",
                "modifiedProperties": [{
                    "displayName": "KeyDescription", "oldValue": "[]",
                    "newValue": json.dumps(["[KeyIdentifier=" + _uuid(rng) + ",KeyType=Password,"
                                            "KeyUsage=Verify,DisplayName=artx_" + hx + "]"])}]}]}})
    for k, name in enumerate(("artex-relay-db", ODD_TABLE.replace("_", "-"))):
        out.append({
            "time": _sec(t_end + 400 + k * 30), "category": "AuditEvent",
            "resourceId": f"/SUBSCRIPTIONS/{SUB}/RESOURCEGROUPS/{RG.upper()}/PROVIDERS/"
                          "MICROSOFT.KEYVAULT/VAULTS/KV-CONTOSO-PROD",
            "operationName": "SecretGet", "resultSignature": "OK", "callerIpAddress": AGENT_IP,
            "correlationId": _uuid(rng), "identity": {"claim": {"appid": _uuid(rng)}},
            "properties": {"id": f"https://kv-contoso-prod.vault.azure.net/secrets/{name}/"
                                 + _hex(rng, 32), "httpStatusCode": 200}})
    out.append({
        "TimeGenerated": _sec(t_end + 600), "Type": "AKSAuditAdmin", "_ResourceId": RID,
        "AuditId": _uuid(rng), "Verb": "create", "Level": "RequestResponse",
        "ObjectRef": {"resource": "pods", "namespace": RELAY, "name": "relay-0",
                      "apiVersion": "v1"},
        "User": {"username": "system:serviceaccount:" + RELAY + ":default"},
        "SourceIps": [AKS_IP], "RequestUri": "/api/v1/namespaces/" + RELAY + "/pods",
        "ResponseStatus": {"code": 201}, "UserAgent": "kubectl/v1.30.0",
        "RequestObject": {"note": "CANARY-aks-requestobject"}})
    ev = {"kind": "Event", "apiVersion": "audit.k8s.io/v1", "level": "RequestResponse",
          "auditID": _uuid(rng), "stage": "ResponseComplete",
          "requestURI": "/api/v1/namespaces/" + RELAY + "/secrets?watch=CANARY-aks-query",
          "verb": "create", "user": {"username": "system:serviceaccount:" + RELAY + ":default",
                                     "groups": ["system:serviceaccounts"]},
          "sourceIPs": [AKS_IP], "objectRef": {"resource": "secrets", "namespace": RELAY,
                                               "name": "relay-token"},
          "responseStatus": {"code": 201},
          "requestObject": {"data": {"token": "CANARY-aks-secret"}},
          "requestReceivedTimestamp": _sec(t_end + 620).replace("Z", ".000000Z"),
          "stageTimestamp": _sec(t_end + 620).replace("Z", ".000000Z")}
    out.append({"time": _sec(t_end + 620), "category": "kube-audit-admin",
                "resourceId": RID, "properties": {"log": json.dumps(ev), "stream": "stdout",
                                                  "pod": "kube-apiserver-0"}})
    out.append({"TimeGenerated": _sec(t_end + 700), "Type": "DNSQueryLogs",
                "QueryName": "vps.artex.", "QueryType": "A", "ResponseCode": 3,
                "SourceIpAddress": "10.0.2.20", "ResolverPolicyRuleAction": "Allow",
                "Answer": "CANARY-dns-answer"})
    out.append({"TimeGenerated": _sec(t_end + 720), "Type": "AZFWDnsQuery",
                "QueryName": RELAY + ".example.net", "QueryType": "A", "ResponseCode": "NOERROR",
                "SourceIp": "10.0.2.20", "Protocol": "UDP"})
    out.append({"TimeGenerated": _sec(t_end + 730), "Type": "AZFWDnsQuery",
                "QueryName": "login.microsoftonline.com", "QueryType": "A",
                "ResponseCode": "NOERROR", "SourceIp": "10.0.2.20", "Protocol": "UDP"})
    return out


def layer4_and_internal(w: AgwWriter, rows: list[dict], start: float) -> None:
    """Rows the parser drops and counts: layer-4 proxy rows (no method, no URI) and the
    gateway's own loopback requests."""
    for k in range(3):
        rows.append({"TimeGenerated": _sec(start + 100 + k), "Type": "AGWAccessLogs",
                     "_ResourceId": RID, "ClientIp": "192.0.2.99", "ClientPort": 50000 + k,
                     "ReceivedBytes": 300, "SentBytes": 900, "ListenerName": "lst-tcp",
                     "TransactionId": "", "ErrorInfo": "ERRORINFO_NO_ERROR"})
    w.access(start + 200, "127.0.0.1", PORTAL, "GET", "/", ua="", sent=100)


# ------------------------------------------------------------------------------- output

def expectations() -> dict:
    """What the scenario must produce (synthetic values only)."""
    return {
        "agent": {"entity": "ip:" + AGENT_IP, "top": True,
                  "signals_any": ["waf_bypass_success", "sensitive_route_probe", "waf_attack"],
                  "res": "1s", "pv": "fired", "ua": "contra:stable_clients"},
        "validation": {"entity": "ip:" + VALIDATION_IP, "top": False},
        "tester": {"entity": "ip:" + TESTER_IP},
        "hpp": {"entity": "ip:" + HPP_IP, "conflicting": 12},
        "nat": {"entity": "ip:" + NAT_IP, "ua": "contra:stable_clients"},
        "sweep": {"entity": "ip:" + SWEEP_IP, "pv": "sweep"},
        "rotator": {"entity": "ip:" + ROTATOR_IP, "ua": "rotating_or_shared"},
        "workers": list(WORKERS), "task_path": TASK_PATH, "loot": LOOT,
        "prevention_at": _sec(PREVENTION_AT),
    }


def config_overlay() -> dict:
    return {"trusted_proxies": [PROXY_IP + "/32"],
            "cisa_authorized": [{"cidr": TESTER_IP + "/32"}]}


def generate(out_dir: str | Path, seed: int = SEED) -> dict[str, Path]:
    """baseline.jsonl (three ordinary nights), live.jsonl (the attack night), both as Log
    Analytics rows; formats/eventhub.jsonl and formats/azurediag.jsonl (the first ~300 live
    rows of the attack in the other two shapes); config.json and expected.json. Same seed ->
    byte-identical files."""
    out = Path(out_dir)
    (out / "formats").mkdir(parents=True, exist_ok=True)
    rng = random.Random(seed)
    wb = AgwWriter(random.Random(rng.getrandbits(64)))
    for d in range(BASELINE_NIGHTS, 0, -1):
        ordinary_night(wb, rng, NIGHT - d * 86400, live=False)
    wl = AgwWriter(random.Random(rng.getrandbits(64)))
    ordinary_night(wl, rng, NIGHT, live=True)
    decoys(wl, rng, NIGHT)
    hpp_client(wl, rng, NIGHT)
    tester(wl, rng, NIGHT)
    sweep_actor(wl, rng, NIGHT)
    agent(wl, rng, NIGHT)
    browser_rotator(wl, random.Random(seed + 1), NIGHT)
    extra: list[dict] = []
    layer4_and_internal(wl, extra, NIGHT)

    def write(path: Path, rows: list[dict]) -> Path:
        # Log Analytics exports are unordered within a second: keep generation order inside
        # a second, sort by time otherwise
        rows = sorted(rows, key=lambda r: r["TimeGenerated"])
        with path.open("w", encoding="utf-8", newline="\n") as fp:
            for r in rows:
                fp.write(json.dumps(r, separators=(",", ":"), sort_keys=True) + "\n")
        return path

    paths = {"baseline": write(out / "baseline.jsonl", wb.rows),
             "live": write(out / "live.jsonl", wl.rows + extra)}
    # the extra sources of the attack night, in their own file (the web stream is unchanged)
    xr = extras(random.Random(seed + 2), wl.marks_t)
    with (out / "extras.jsonl").open("w", encoding="utf-8", newline="\n") as fp:
        for r in xr:
            fp.write(json.dumps(r, separators=(",", ":"), sort_keys=True) + "\n")
    paths["extras"] = out / "extras.jsonl"
    agent_rows = [r for r in wl.rows if r.get("ClientIp") == AGENT_IP][:300]
    paths["eventhub"] = write(out / "formats" / "eventhub.jsonl",
                              [dict(to_eventhub(r), TimeGenerated=r["TimeGenerated"])
                               for r in agent_rows])
    # the Event Hub shape has no TimeGenerated: drop the sort helper again
    _strip_key(paths["eventhub"], "TimeGenerated")
    paths["azurediag"] = write(out / "formats" / "azurediag.jsonl",
                               [to_azurediag(r) for r in agent_rows])
    paths["canonical"] = write(out / "formats" / "canonical.jsonl", agent_rows)
    (out / "config.json").write_text(json.dumps(config_overlay(), indent=1, sort_keys=True) + "\n")
    (out / "expected.json").write_text(json.dumps(expectations(), indent=1, sort_keys=True) + "\n")
    paths["config"], paths["expected"] = out / "config.json", out / "expected.json"
    return paths


def _strip_key(path: Path, key: str) -> None:
    lines = []
    for line in path.read_text(encoding="utf-8").splitlines():
        d = json.loads(line)
        d.pop(key, None)
        lines.append(json.dumps(d, separators=(",", ":"), sort_keys=True))
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
