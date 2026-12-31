"""The webprint detection catalogue: rule ids, which signals implement them, and how well.

Every signal in a report carries catalogue ids (`catalogue` on each signal, on each matched
pattern and in the analysis), so a finding can be matched with a detection written elsewhere
(a Splunk search, a Sentinel rule) and coverage can be stated honestly.

Prefixes: `FD-` Front Door access log, `WAF-` the Front Door / Application Gateway WAF log,
`AGW-` Application Gateway, `APIM-` API Management
gateway log, `APP-` App Service HTTP log, `COR-` correlation across sources, `WEB-` behaviour
over any web category, and for the optional extra sources `MDE-` Defender XDR, `KV-` Key
Vault, `AAD-` Entra ID, `GRAPH-` Microsoft Graph activity, and `CISA-` the vendored CISA rule
indicators (DESIGN.md section 26).

Three things live here:

* RULES: every id with its title, the log sources it needs, its coverage ("covered",
  "partial", "gap") and the signal kinds that implement it. Gaps are listed on purpose:
  what the logs cannot show (bodies, cookies, per-connection timing) is said out loud.
* SIGNAL_IDS: signal kind -> rule ids (DESIGN.md section 16).
* STAGE_IDS: kill-chain stage -> rule ids, for campaigns and their kill chain.

This module imports nothing from the package (DESIGN.md section 3), so anything may import it.
`coverage_markdown()` is the one exception at call time: it reads the pattern library lazily,
if it is installed, to list it in the generated document.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Sequence

WEB_SOURCES = ("afd", "waf", "apim", "app", "agw", "agwf")
EXTRA_SOURCES = ("mde_proc", "kv", "aad_audit", "aad_signin", "graph")
PREFIXES = ("FD", "WAF", "AGW", "APIM", "APP", "COR", "WEB", "MDE", "KV", "AAD", "GRAPH", "CISA")
COVERAGE_STATES = ("covered", "partial", "gap")


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    sources: tuple[str, ...]      # subset of WEB_SOURCES + EXTRA_SOURCES
    coverage: str                 # "covered" | "partial" | "gap"
    signals: tuple[str, ...]      # signal kinds that implement it (() for gaps and kill-chain rules)
    note: str = ""                # why partial / gap, or what implements it when not a signal


_ALL = WEB_SOURCES
_FRONT = ("afd", "waf", "agw", "agwf")


def _r(id_: str, title: str, sources: tuple[str, ...], signals: tuple[str, ...] = (),
       coverage: str = "covered", note: str = "") -> Rule:
    return Rule(id_, title, sources, coverage, signals, note)


_RULE_LIST: tuple[Rule, ...] = (
    # --- behaviour over any web category ---------------------------------------------------
    _r("WEB-001", "New client, key or user (too little history to judge novelty)", _ALL, ("new_client",)),
    _r("WEB-002", "Route never used by this entity", _ALL, ("novel_route",)),
    _r("WEB-003", "Host never used by this entity", _ALL, ("novel_host",)),
    _r("WEB-004", "HTTP method never used by this entity", _ALL, ("novel_method",)),
    _r("WEB-005", "User-agent family never used by this entity", _ALL, ("novel_ua_family",)),
    _r("WEB-006", "TLS fingerprint (JA4) never used by this entity", ("afd",), ("novel_ja4",)),
    _r("WEB-007", "Network never used by this key or user", _ALL, ("novel_network",), "partial",
       "networks are /24 (/64) prefixes without the [geo] extra; with it, ASNs"),
    _r("WEB-008", "Country never used by this key or user", _ALL, ("novel_country",), "partial",
       "needs the [geo] extra (MaxMind database)"),
    _r("WEB-009", "Activity at an unusual hour for this key or user", _ALL, ("unusual_hour",)),
    _r("WEB-010", "Route almost nobody else uses", _ALL, ("rare_route",)),
    _r("WEB-011", "User-agent family almost nobody else uses", _ALL, ("rare_ua",)),
    _r("WEB-012", "TLS fingerprint (JA4) almost nobody else uses", ("afd",), ("rare_ja4",), "partial",
       "JA4 is not logged by every Front Door tier"),
    _r("WEB-013", "Machine-speed crawl (many distinct routes in seconds)", _ALL, ("machine_speed_crawl",)),
    _r("WEB-014", "Request flood or rate-limit exhaustion", _ALL, ("request_flood",)),
    _r("WEB-015", "Metronomic polling of an unknown route (beacon)", _ALL, ("periodic_beacon",)),
    _r("WEB-016", "Burst of authentication failures (401/403)", _ALL, ("failure_burst",)),
    _r("WEB-017", "Volume far above this entity's own maximum", _ALL, ("volume_spike",)),
    _r("WEB-018", "Path enumeration / forced browsing (404 sweep)", _ALL, ("path_enumeration",)),
    _r("WEB-019", "Sensitive file or admin path probing (.git, .env, web.config ...)", _ALL,
       ("sensitive_route_probe",)),
    _r("WEB-020", "One route swept across many hosts", _ALL, ("host_sweep",)),
    _r("WEB-021", "Credential stuffing against a login route", ("afd", "waf", "app", "agw", "agwf"), ("credential_stuffing",)),
    _r("WEB-022", "Object-id enumeration (BOLA / IDOR)", _ALL, ("id_enumeration",)),
    _r("WEB-023", "Unusually large responses (bulk collection)", _ALL, ("large_response",)),
    _r("WEB-024", "Unusually large uploads", _ALL, ("large_upload",)),
    _r("WEB-025", "Origin / backend errors (possible exploitation)", _ALL, ("backend_errors",)),
    _r("WEB-026", "Vulnerability scanner user agent", _ALL, ("scanner_ua",)),
    _r("WEB-027", "Scripted HTTP client new for this entity", _ALL, ("scripted_client",)),
    _r("WEB-028", "Browser and scripted client in one session", _ALL, ("client_switch",)),
    _r("WEB-029", "Unusual HTTP methods (TRACE, PROPFIND, DEBUG ...)", _ALL, ("unusual_method",)),
    _r("WEB-030", "Injection payload markers without a WAF verdict", _ALL, ("payload_pattern",)),
    _r("WEB-031", "Client on a threat-intelligence list", _ALL, ("threat_intel_ip",)),
    _r("WEB-040", "Slow-request attacks (Slowloris, slow POST)", _ALL, coverage="gap",
       note="no per-connection timing in any of the four logs"),
    _r("WEB-041", "GraphQL introspection and batching abuse", _ALL, coverage="gap",
       note="one route; the query is in the body, which is never kept"),
    _r("WEB-042", "Machine-speed tempo: hundreds of routes in minutes, sub-second think time", _ALL,
       ("agentic_tempo",)),
    _r("WEB-043", "Adaptive mutation: retries with variations, then moves on", _ALL, ("adaptive_mutation",)),
    _r("WEB-044", "Fast stage progression: recon, probe, exploit in order", _ALL, ("stage_progression",)),
    _r("WEB-045", "Agent-framework user agent claim (artex, norma/, antifox)", _ALL, ("agent_ua",)),
    _r("WEB-046", "Generic ASP.NET / IIS exploitation indicators", _ALL, ("aspnet_probe",)),
    _r("WEB-047", "Vulnerability-specific ASP.NET / IIS exploits (e.g. NemesIIS)", _ALL, coverage="gap",
       note="only generic indicators and their effects are detected; no exploit signature is shipped"),
    # --- Front Door access log -------------------------------------------------------------
    _r("FD-001", "X-Forwarded-For spoofing (bogon or rotating client IPs)", ("afd",), ("xff_mismatch",)),
    _r("FD-002", "SNI and Host header disagree (domain fronting)", ("afd",), ("sni_mismatch",)),
    _r("FD-003", "Old TLS or HTTP/1.0 from a browser user agent", ("afd",), ("tls_downgrade",)),
    _r("FD-004", "Cache busting (random query keys, cache misses)", ("afd",), ("cache_bust",)),
    _r("FD-010", "Session hijacking by cookie replay", ("afd",), coverage="gap",
       note="cookies are never kept (redacted at parse time)"),
    # --- WAF ----------------------------------------------------------------------------------
    _r("WAF-001", "WAF attack rule matched (SQLi, XSS, LFI, RCE ...)", ("waf", "agwf"), ("waf_attack",)),
    _r("WAF-002", "WAF match that was not blocked and reached the origin", ("waf", "agwf"), ("waf_bypass_success",)),
    _r("WAF-003", "Many rules of one WAF rule group (payload tuning)", ("waf", "agwf"), ("waf_rule_family_spread",)),
    _r("WAF-004", "Bot Manager: bad bot, failed JS challenge or unknown bot", ("waf", "agwf"), ("bot_manager",)),
    # --- Application Gateway (0.1.7) --------------------------------------------------------
    _r("AGW-001", "Application Gateway WAF in Detection mode: attack matches not blocked",
       ("agw", "agwf"),
       note="implemented by waf_bypass_success (WAF-002) on Application Gateway rows: a "
            "Detected row is the anomaly decision that would have blocked; Detection mode never "
            "blocks, so the origin's answer decides (status-inferred)"),
    # --- API Management ---------------------------------------------------------------------
    _r("APIM-001", "API operation never used by this entity", ("apim",), ("novel_api_operation",)),
    _r("APIM-002", "Subscription key guessing (invalid / missing key errors)", ("apim",), ("api_key_guessing",)),
    _r("APIM-003", "Token abuse (invalid, expired or wrong-audience JWTs)", ("apim",), ("token_abuse",)),
    _r("APIM-004", "Quota or rate-limit exhaustion", ("apim",), ("quota_exhaustion",)),
    _r("APIM-005", "One key used from many networks (leaked key)", ("apim",), ("ip_churn_key",)),
    _r("APIM-010", "Injection in request bodies", ("apim",), coverage="gap",
       note="request bodies are never kept"),
    # --- App Service ------------------------------------------------------------------------
    _r("APP-001", "Origin reached directly, skipping Front Door and its WAF", ("app",), ("origin_bypass",)),
    _r("APP-010", "Web shell upload that looks like an ordinary request", ("app",), coverage="gap",
       note="only its later use (periodic POSTs to a rare script route) is visible"),
    _r("APP-011", "ASP.NET / IIS probing at the origin (handlers, tilde, ViewState)", ("app",),
       ("aspnet_probe",)),
    # --- correlation --------------------------------------------------------------------------
    _r("COR-001", "Distributed scan: many networks, one target, thin sessions", _ALL, ("distributed_scan",)),
    _r("COR-002", "Distributed credential stuffing across many networks", _ALL, ("distributed_stuffing",)),
    _r("COR-003", "Blocked by the WAF, then succeeded on another host or the origin", _ALL,
       ("waf_then_success",)),
    _r("COR-004", "Origin reached without the front tier (join-based)", ("afd", "app"), ("origin_bypass",)),
    _r("COR-005", "WAF match that reached the origin (join-based)", ("waf", "afd", "app"),
       ("waf_bypass_success",)),
    _r("COR-006", "Web exploitation followed by a web-server process spawning shells or tools",
       ("afd", "waf", "app", "mde_proc"), note="kill-chain join (campaigns.py); needs the mde_proc source"),
    _r("COR-007", "Web campaign IP or identity reading Key Vault secrets", ("afd", "apim", "kv"),
       note="kill-chain join; needs the kv source"),
    _r("COR-008", "App credential or privilege change followed by rapid secret reads",
       ("aad_audit", "kv"), note="kill-chain join; needs the aad_audit and kv sources"),
    _r("COR-009", "Web failure burst with an Entra sign-in failure burst from the same source",
       ("afd", "app", "aad_signin"), note="kill-chain join; needs the aad_signin source"),
    _r("COR-010", "Campaign returning over several days or networks", _ALL,
       note="campaign linking (campaigns.py)"),
    _r("COR-011", "Emerging behaviour archetype", _ALL, note="archetype populations (archetypes.py)"),
    _r("COR-012", "Full kill chain within the window (machine speed)", _ALL + EXTRA_SOURCES,
       note="kill chain full_chain / machine_speed (campaigns.py)"),
    # --- optional extra sources ---------------------------------------------------------------
    _r("MDE-001", "Web-server process spawning a shell, downloader or recon tool", ("mde_proc",),
       note="mde_proc episodes (extras.py)"),
    _r("MDE-002", "Process velocity under a web-server process", ("mde_proc",), note="mde_proc episodes"),
    _r("MDE-003", "IMDS token request from a web-server process tree", ("mde_proc",),
       note="mde_proc episodes (imds verb)"),
    _r("KV-001", "Burst of Key Vault secret reads", ("kv",), note="kv episodes"),
    _r("KV-002", "New caller identity or network for a vault", ("kv",), note="kv episodes and extras profile"),
    _r("AAD-001", "App credential added", ("aad_audit",), note="aad_audit episodes"),
    _r("AAD-002", "Privileged role or app role assignment", ("aad_audit",), note="aad_audit episodes"),
    _r("AAD-003", "Sign-in failure burst from one IP", ("aad_signin",), note="aad_signin episodes"),
    _r("GRAPH-001", "Burst of distinct Microsoft Graph operations", ("graph",), note="graph episodes"),
    # --- CISA ARTEX rule indicators (Sigma 261455, DESIGN.md section 26) ------------------------
    _r("CISA-001", "Client address on CISA ARTEX list (attributed)", _ALL + EXTRA_SOURCES,
       ("cisa_ioc",)),
    _r("CISA-002", "Listed address claimed in a spoofable field, shared egress, or mentioned in "
       "text", _ALL + EXTRA_SOURCES, ("cisa_ioc",), "partial",
       "never an anomaly alone: claimed and shared-egress addresses are weak"),
    _r("CISA-003", "ARTEX tool user agent / client identifier",
       ("afd", "waf", "apim", "app", "aad_signin", "kv", "graph"), ("cisa_ioc",)),
    _r("CISA-004", "ARTEX header names", ("apim", "waf"), ("cisa_ioc",), "partial",
       "APIM logs header names only when the diagnostic setting logs headers; Front Door does "
       "not log them"),
    _r("CISA-005", "ARTEX request artefacts (query fragments, tokens)",
       _ALL + ("graph", "kv"), ("cisa_ioc",), "partial", "no request bodies in the logs"),
    _r("CISA-006", "ARTEX probe accounts / emails",
       ("app", "aad_signin", "aad_audit", "kv", "graph") + _ALL, ("cisa_ioc",), "partial",
       "only where a log field carries the account or email"),
    _r("CISA-007", "ARTEX infrastructure domains", _ALL + EXTRA_SOURCES, ("cisa_ioc",),
       "partial", "no DNS or egress logs; domains seen in logged URLs, referers and text"),
    _r("CISA-008", "ARTEX file hashes", ("mde_proc",), ("cisa_ioc",), "partial",
       "executed images only"),
    _r("CISA-009", "ARTEX host and runtime artefacts", ("mde_proc",) + _ALL, ("cisa_ioc",),
       "partial", "process command lines and logged text only"),
    _r("CISA-010", "Agent tool names with ARTEX / UNTRUSTED_OUTPUT (keywords_1 and keywords_2)",
       _ALL + EXTRA_SOURCES, ("cisa_ioc",), "partial", "logged text fields only"),
    _r("CISA-011", "ZQAgent masquerade flags (keywords_3..7, --noform)", ("mde_proc",),
       ("cisa_ioc",), note="with the extras keep rule for non-web parents"),
    _r("CISA-012", "ARTEX JA4 fingerprints", ("afd",), ("cisa_ioc",), "partial",
       "Front Door logs JA4 only on some SKUs"),
    _r("CISA-013", "Favicon mmh3, git SHAs, console banners", _ALL, (), "gap",
       "not observable in these logs (favicon hashes, repositories, commits, console output)"),
)

RULES: dict[str, Rule] = {r.id: r for r in _RULE_LIST}

# Signal kind -> rule ids, in the order of the signal table (DESIGN.md sections 10.3 and 16).
SIGNAL_IDS: dict[str, tuple[str, ...]] = {
    "new_client": ("WEB-001",),
    "novel_route": ("WEB-002",),
    "novel_host": ("WEB-003",),
    "novel_api_operation": ("APIM-001",),
    "novel_method": ("WEB-004",),
    "novel_ua_family": ("WEB-005",),
    "novel_ja4": ("WEB-006",),
    "novel_network": ("WEB-007",),
    "novel_country": ("WEB-008",),
    "unusual_hour": ("WEB-009",),
    "rare_route": ("WEB-010",),
    "rare_ua": ("WEB-011",),
    "rare_ja4": ("WEB-012",),
    "machine_speed_crawl": ("WEB-013",),
    "request_flood": ("WEB-014",),
    "periodic_beacon": ("WEB-015",),
    "failure_burst": ("WEB-016",),
    "volume_spike": ("WEB-017",),
    "path_enumeration": ("WEB-018",),
    "sensitive_route_probe": ("WEB-019",),
    "host_sweep": ("WEB-020",),
    "waf_attack": ("WAF-001",),
    "waf_bypass_success": ("WAF-002", "COR-005"),
    "waf_rule_family_spread": ("WAF-003",),
    "bot_manager": ("WAF-004",),
    "credential_stuffing": ("WEB-021",),
    "api_key_guessing": ("APIM-002",),
    "token_abuse": ("APIM-003",),
    "quota_exhaustion": ("APIM-004",),
    "ip_churn_key": ("APIM-005",),
    "id_enumeration": ("WEB-022",),
    "large_response": ("WEB-023",),
    "large_upload": ("WEB-024",),
    "backend_errors": ("WEB-025",),
    "scanner_ua": ("WEB-026",),
    "scripted_client": ("WEB-027",),
    "client_switch": ("WEB-028",),
    "xff_mismatch": ("FD-001",),
    "sni_mismatch": ("FD-002",),
    "origin_bypass": ("APP-001", "COR-004"),
    "unusual_method": ("WEB-029",),
    "tls_downgrade": ("FD-003",),
    "cache_bust": ("FD-004",),
    "payload_pattern": ("WEB-030",),
    "distributed_scan": ("COR-001",),
    "distributed_stuffing": ("COR-002",),
    "waf_then_success": ("COR-003",),
    "threat_intel_ip": ("WEB-031",),
    "agentic_tempo": ("WEB-042",),
    "adaptive_mutation": ("WEB-043",),
    "stage_progression": ("WEB-044",),
    "aspnet_probe": ("WEB-046", "APP-011"),
    "agent_ua": ("WEB-045",),
    "cisa_ioc": tuple(f"CISA-{i:03d}" for i in range(1, 13)),
}

# CISA indicator category -> the catalogue id a hit in it evidences (ip: by role; clauses add
# CISA-010 / CISA-011; fingerprint adds these as signal refs, cisa.catalogue_refs).
CISA_CATEGORY_IDS: dict[str, str] = {
    "ua": "CISA-003", "tool": "CISA-003", "header": "CISA-004", "query": "CISA-005",
    "token": "CISA-005", "account": "CISA-006", "domain": "CISA-007", "hash": "CISA-008",
    "file": "CISA-009", "cmdline": "CISA-009", "banner": "CISA-009", "string": "CISA-010",
    "ja4": "CISA-012", "repo": "CISA-009", "commit": "CISA-009", "favicon": "CISA-009",
}

# Kill-chain stage (canonical order, DESIGN.md section 13.9) -> rule ids that evidence it.
STAGE_IDS: dict[str, tuple[str, ...]] = {
    "recon": ("WEB-013", "WEB-018", "WEB-019", "WEB-026", "WEB-042"),
    "probe": ("WAF-001", "WAF-003", "WEB-030", "WEB-043", "WEB-046"),
    "credential_attack": ("WEB-016", "WEB-021", "COR-002", "COR-009", "AAD-003"),
    "exploit": ("WAF-002", "COR-003", "COR-005", "WEB-025", "WEB-044"),
    "foothold": ("MDE-001", "MDE-002", "COR-006", "WEB-015"),
    "privilege": ("AAD-001", "AAD-002", "COR-008"),
    "credential_access": ("KV-001", "KV-002", "MDE-003", "COR-007", "COR-008"),
    "cloud_recon": ("GRAPH-001",),
}

# Signal kinds -> catalogue ids is asked for once per signal per reported anomaly; the answer
# only depends on (kind, refs), so cache the common no-refs case in a plain dict lookup.
_SORTED_IDS: dict[str, tuple[str, ...]] = {k: tuple(sorted(set(v))) for k, v in SIGNAL_IDS.items()}


def signal_ids(kind: str, refs: Sequence[str] = ()) -> tuple[str, ...]:
    """SIGNAL_IDS[kind] plus extra refs, sorted and unique. Unknown kinds give just the refs."""
    if not refs:
        return _SORTED_IDS.get(kind, ())
    return tuple(sorted(set(SIGNAL_IDS.get(kind, ())) | set(refs)))


def coverage_counts() -> dict[str, int]:
    out = {s: 0 for s in COVERAGE_STATES}
    for r in _RULE_LIST:
        out[r.coverage] += 1
    return out


_HEAD = {"WEB": "Behaviour over any web category", "FD": "Front Door access log",
         "WAF": "Front Door and Application Gateway WAF log",
         "AGW": "Application Gateway access and firewall logs",
         "APIM": "API Management gateway log",
         "APP": "App Service HTTP log", "COR": "Correlation across sources",
         "MDE": "Defender XDR process events (optional)", "KV": "Key Vault audit events (optional)",
         "AAD": "Entra ID audit and sign-in logs (optional)",
         "GRAPH": "Microsoft Graph activity logs (optional)",
         "CISA": "CISA ARTEX rule indicators (Sigma 261455, vendored)"}
_MARK = {"covered": "yes", "partial": "partly", "gap": "no"}


def _cell(text: str) -> str:
    """Markdown table cells cannot hold a raw pipe or a line break."""
    return text.replace("|", "\\|").replace("\n", " ")


def _load_library():
    # Lazy: catalogue imports nothing from the package at import time (section 3). The pattern
    # library is optional here; without it the document simply leaves that section out.
    try:
        from . import patterns  # noqa: PLC0415
        return tuple(patterns.LIBRARY)
    except Exception:  # module missing or broken: the coverage table still renders
        return None


def coverage_markdown(library: Sequence | None = None) -> str:
    """The text of docs/CATALOGUE.md: the coverage table, the signal and stage maps, then the
    pattern library (id, family, MITRE, catalogue ids). `library` defaults to patterns.LIBRARY."""
    if library is None:
        library = _load_library()
    c = coverage_counts()
    out = ["# Detection catalogue", "",
           "How webprint covers web attacks seen in Azure Front Door, its WAF, API Management and "
           "App Service logs, and (optionally) the cloud control plane behind them. Generated by "
           "`webprint catalogue`; the mapping is in `webprint/catalogue.py`.", "",
           f"**{c['covered']} covered, {c['partial']} partly covered, {c['gap']} not covered.**", "",
           "Every finding in a report lists the catalogue ids of its signals (`catalogue` on each "
           "signal, on each matched pattern and in the analysis), so a webprint finding can be "
           "matched with a detection written elsewhere. The gaps are listed on purpose: webprint "
           "never keeps bodies, cookies or query values, and the logs carry no per-connection "
           "timing.", "",
           "WEB-031 (`threat_intel_ip`) matches the run's `threat_ips` list: the configured "
           "`cfg.threat_ips` and, when Splunk context is on in feed mode, the Enterprise Security "
           "ip_intel entries that pass its blast-radius guard, for that run only (DESIGN.md 28). "
           "ES notables, risk and threat matches are shown beside the findings but never scored.",
           "",
           "The catalogue lists attack detections (the attack-confidence axis). How a session was run "
           "(interactive, scripted, adaptive automation; DESIGN.md 13.14) is a separate, descriptive "
           "execution label with no catalogue id: it changes no score or verdict. WEB-042 (machine-speed "
           "tempo) and WEB-045 (agent-framework user agent, a client claim) describe behaviour and "
           "claims, not AI involvement; AI tooling is recorded only from host telemetry.",
           ""]
    last = None
    for r in sorted(_RULE_LIST, key=lambda r: (PREFIXES.index(r.id.split("-")[0]), r.id)):
        prefix = r.id.split("-")[0]
        if prefix != last:
            last = prefix
            out += ["", f"## {_HEAD[prefix]}", "",
                    "| ID | Detection | Sources | Covered | How |", "|---|---|---|---|---|"]
        how = ", ".join(f"`{s}`" for s in r.signals)
        if r.note:
            how = f"{how}; {r.note}" if how else r.note
        out.append(f"| {r.id} | {_cell(r.title)} | {', '.join(r.sources)} | {_MARK[r.coverage]} "
                   f"| {_cell(how) or '-'} |")
    out += ["", "## Signals", "", "| Signal | Catalogue ids |", "|---|---|"]
    out += [f"| `{k}` | {', '.join(v)} |" for k, v in SIGNAL_IDS.items()]
    out += ["", "## Kill-chain stages", "",
            "Campaigns join web sessions with the optional extra sources into a kill chain. Each "
            "stage is evidenced by these rules:", "", "| Stage | Catalogue ids |", "|---|---|"]
    out += [f"| `{k}` | {', '.join(v)} |" for k, v in STAGE_IDS.items()]
    if library:
        out += ["", "## Pattern library", "",
                "Known patterns every session is matched against (attack, abuse and benign), "
                "with their MITRE ATT&CK techniques and catalogue ids.", "",
                "| Pattern | Name | Family | MITRE ATT&CK | Catalogue ids |", "|---|---|---|---|---|"]
        for p in library:
            mitre = "; ".join(p.mitre) or "-"
            cat = ", ".join(p.catalogue) or "-"
            out.append(f"| `{p.id}` | {_cell(p.name)} | {p.family} | {_cell(mitre)} | {cat} |")
    return "\n".join(out) + "\n"
