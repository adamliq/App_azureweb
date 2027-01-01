"""Tests for the triage modules: catalogue.py, analyst.py and graph.py.

Fingerprint, Signal, Edge and SessionAgg are hand-built here from the DESIGN.md interfaces
(sections 8 and 10) with small local stand-ins, so these tests do not depend on the modules
that produce them. Micro-benchmarks run only with WEBPRINT_BENCH=1 (pytest -s -k bench).
"""
from __future__ import annotations

import json
import os
import re
import time
from dataclasses import dataclass, field
from types import SimpleNamespace

import pytest

from webprint import analyst, catalogue, graph
from webprint.catalogue import RULES, SIGNAL_IDS, STAGE_IDS, coverage_counts, coverage_markdown, signal_ids

BENCH = os.environ.get("WEBPRINT_BENCH") == "1"

# The signal table of DESIGN.md section 10.3, in table order.
SPEC_SIGNALS = (
    "new_client", "novel_route", "novel_host", "novel_api_operation", "novel_method", "novel_ua_family",
    "novel_ja4", "novel_network", "novel_country", "unusual_hour", "rare_route", "rare_ua", "rare_ja4",
    "machine_speed_crawl", "request_flood", "periodic_beacon", "failure_burst", "volume_spike",
    "path_enumeration", "sensitive_route_probe", "host_sweep", "waf_attack", "waf_bypass_success",
    "waf_rule_family_spread", "bot_manager", "credential_stuffing", "api_key_guessing", "token_abuse",
    "quota_exhaustion", "ip_churn_key", "id_enumeration", "large_response", "large_upload",
    "backend_errors", "scanner_ua", "scripted_client", "client_switch", "xff_mismatch", "sni_mismatch",
    "origin_bypass", "unusual_method", "tls_downgrade", "cache_bust", "payload_pattern",
    "distributed_scan", "distributed_stuffing", "waf_then_success", "threat_intel_ip", "agentic_tempo",
    "adaptive_mutation", "stage_progression", "aspnet_probe", "agent_ua", "cisa_ioc",
)
SEVERITY_WEIGHT = {1: 2.0, 2: 4.0, 3: 6.0}


# --- stand-ins for fingerprint.Signal / Fingerprint and aggregate.Edge / SessionAgg ----------

@dataclass
class Signal:
    pillar: str
    kind: str
    severity: int
    text: str
    details: list = field(default_factory=list)
    tags: list = field(default_factory=list)
    refs: list = field(default_factory=list)

    def to_report(self) -> dict:   # the report's signal shape (section 14)
        return {"pillar": self.pillar, "kind": self.kind, "severity": self.severity, "text": self.text,
                "tags": list(self.tags), "catalogue": list(signal_ids(self.kind, self.refs))}


@dataclass
class Fingerprint:
    session_id: str
    entity: str
    display: str
    kind: str
    start: float
    end: float
    features: dict
    signals: list
    text: str = ""
    tokens: dict = field(default_factory=dict)


@dataclass
class Edge:
    host: str
    method: str
    route: str
    category: str = "afd"
    api: str = ""
    operation: str = ""
    static: bool = False
    sensitive: str = ""
    secret: bool = False
    login: bool = False
    script: bool = False
    requests: int = 1
    ok: int = 0
    s2xx: int = 0
    s3xx: int = 0
    s4xx: int = 0
    s5xx: int = 0
    s0: int = 0
    s401_403: int = 0
    s404: int = 0
    s429: int = 0
    waf_matched: int = 0
    waf_blocked: int = 0
    waf_through: int = 0
    bytes_in: int = 0
    bytes_out: int = 0
    max_bytes_out: int = 0
    lat_sum: float = 0.0
    lat_max: float = 0.0
    first: float = 0.0
    last: float = 0.0
    iv_mean: float = 0.0
    iv_cv: float | None = None
    distinct_ids: int = 0
    ids_sample: list = field(default_factory=list)
    ids_monotonic: bool = False
    qkey_sets: int = 0
    query_keys: list = field(default_factory=list)
    login_failed: int = 0
    login_ok: int = 0
    errors: dict = field(default_factory=dict)


@dataclass
class SessionAgg:
    session_id: str
    entity: str
    display: str
    kind: str
    start: float
    end: float
    requests: int
    truncated: int = 0
    edges: list = field(default_factory=list)
    waf_rules: dict = field(default_factory=dict)


S = Signal  # short alias for the tables below


def fp(signals, kind="ip", display="198.51.100.23", features=None, **kw) -> Fingerprint:
    return Fingerprint(session_id=f"{kind}:{display}@20261214T021500Z", entity=f"{kind}:{display}",
                       display=display, kind=kind, start=1765678500.0, end=1765679100.0,
                       features=features or {"requests": 400}, signals=signals, **kw)


def anomaly(f: Fingerprint, types=("OUTLIER",), nn_score=0.7, **extra) -> dict:
    """What engine.detect puts in report["anomalies"] for a fingerprint (section 14)."""
    sigs = sorted(f.signals, key=lambda s: -s.severity)
    a = {"session_id": f.session_id, "entity": f.entity, "display": f.display, "kind": f.kind,
         "start": f.start, "end": f.end, "requests": f.features.get("requests", 0), "types": list(types),
         "nn_score": nn_score, "nn_session": None, "own_history_score": None, "cluster": None,
         "cluster_score": None, "suppressed": None, "related": [],
         "signals": [s.to_report() for s in sigs], "fingerprint": "Key Signals: ...",
         "features": f.features, "edges": [], "matched_patterns": []}
    a.update(extra)
    return a


def factor_sum(res: dict) -> int:
    return sum(f["score_modifier"] for f in res["risk_factors"])


# --- catalogue -------------------------------------------------------------------------------

def test_signal_ids_cover_the_signal_table():
    assert tuple(SIGNAL_IDS) == SPEC_SIGNALS
    try:
        from webprint.fingerprint import SIGNAL_KINDS
    except ImportError:
        return
    assert set(SIGNAL_KINDS) == set(SIGNAL_IDS)


def test_every_id_is_a_rule_with_a_valid_prefix():
    pat = re.compile(r"^(%s)-\d{3}$" % "|".join(catalogue.PREFIXES))
    for rid, r in RULES.items():
        assert rid == r.id and pat.match(rid), rid
        assert r.coverage in catalogue.COVERAGE_STATES
        assert r.sources and set(r.sources) <= set(catalogue.WEB_SOURCES + catalogue.EXTRA_SOURCES), rid
        assert set(r.signals) <= set(SIGNAL_IDS), rid
        if r.coverage != "covered":
            assert r.note, rid
        if r.coverage == "gap":
            assert not r.signals, rid
    for kind, ids in SIGNAL_IDS.items():
        assert ids and all(i in RULES for i in ids), kind
        for i in ids:   # the rule names the signal back, except shared join rules
            assert kind in RULES[i].signals, (kind, i)
    for stage, ids in STAGE_IDS.items():
        assert all(i in RULES for i in ids), stage
    assert tuple(STAGE_IDS) == ("recon", "probe", "credential_attack", "exploit", "foothold", "privilege",
                                "credential_access", "cloud_recon")


def test_spec_rules_present_and_counts_add_up():
    for rid in ("WEB-040", "APIM-010", "FD-010", "APP-010", "WEB-041", "WEB-047"):
        assert RULES[rid].coverage == "gap"
    for rid in ("WEB-007", "WEB-008", "WEB-012"):
        assert RULES[rid].coverage == "partial"
    for rid in ["COR-%03d" % i for i in range(1, 13)] + ["MDE-001", "MDE-002", "MDE-003", "KV-001", "KV-002",
                                                        "AAD-001", "AAD-002", "AAD-003", "GRAPH-001"]:
        assert rid in RULES
    c = coverage_counts()
    assert sum(c.values()) == len(RULES) and set(c) == {"covered", "partial", "gap"}


def test_signal_ids_with_refs_sorted_unique():
    assert signal_ids("waf_bypass_success") == ("COR-005", "WAF-002")
    assert signal_ids("waf_attack", ["COR-003", "WAF-001"]) == ("COR-003", "WAF-001")
    assert signal_ids("nope", ["X-1"]) == ("X-1",)
    assert signal_ids("nope") == ()


def test_markdown_renders_with_and_without_library():
    lib = [SimpleNamespace(id="vuln_scanner", name="Vulnerability | scanner", family="attack",
                           mitre=("T1595.002 Active Scanning: Vulnerability Scanning",),
                           catalogue=("WEB-026", "WEB-018"))]
    md = coverage_markdown(lib)
    for rid in RULES:
        assert f"| {rid} |" in md
    assert "## Pattern library" in md and "`vuln_scanner`" in md and "Vulnerability \\| scanner" in md
    assert "## Kill-chain stages" in md
    c = coverage_counts()
    assert f"**{c['covered']} covered, {c['partial']} partly covered, {c['gap']} not covered.**" in md
    # every table row has the same number of cells as its header
    for line in md.splitlines():
        if line.startswith("| WEB-") or line.startswith("| COR-"):
            assert len(re.split(r"(?<!\\)\|", line)) == 7, line


def test_pattern_catalogue_ids_exist():
    try:
        from webprint.patterns import LIBRARY
    except ImportError:
        pytest.skip("patterns.py not written yet")
    for p in LIBRARY:
        assert all(i in RULES for i in p.catalogue), p.id


def test_analyst_maps_only_known_signals():
    assert set(analyst._TECHNIQUES) <= set(SIGNAL_IDS)
    assert analyst._CHURN <= set(SIGNAL_IDS)
    for ids in analyst._TECHNIQUES.values():
        assert all(i in analyst.MITRE for i in ids)


# --- heuristic analyst -----------------------------------------------------------------------

SCANNER = [S("structure", "scanner_ua", 3, "Scanner user agent nuclei", tags=["nuclei"]),
           S("structure", "path_enumeration", 3, "404 on 312 distinct paths (85% of 400 requests)"),
           S("structure", "sensitive_route_probe", 3, "Sensitive paths probed: git, env; /.git/config answered 200",
             tags=["git", "env", "success"]),
           S("novelty", "new_client", 1, "New client")]


def test_scanner_is_likely_malicious_and_sums():
    a = anomaly(fp(SCANNER), nn_score=0.31)
    res = analyst.heuristic_analysis(a, "OUTLIER")
    assert res["risk_score"] == min(10, factor_sum(res)) == 10
    assert res["verdict"] == "likely_malicious"
    assert "T1595.002 Active Scanning: Vulnerability Scanning" in res["attack_techniques"]
    assert "T1595.003 Active Scanning: Wordlist Scanning" in res["attack_techniques"]
    assert "T1552.001 Unsecured Credentials: Credentials In Files" in res["attack_techniques"]
    assert res["catalogue"] == ["WEB-001", "WEB-018", "WEB-019", "WEB-026"]
    assert not any(f["explanation"] == "New client" for f in res["risk_factors"])   # new_client not scored
    acts = " ".join(res["recommended_actions"])
    assert "WAF custom rule" in acts and "198.51.100.0/24" in acts and "rotate every secret" in acts


@pytest.mark.parametrize("signals,types,extra,cap,verdict", [
    # churn cap 6: only novelty / everyday-change signals (7 + 1 for nn < 0.5 = 8)
    ([S("novelty", "novel_route", 2, "r"), S("novelty", "novel_host", 2, "h"),
      S("novelty", "novel_ua_family", 2, "u"), S("structure", "scripted_client", 1, "s")],
     ("OUTLIER",), {"nn_score": 0.3}, 6, "suspicious"),
    # good-bot cap 3: crawl at severity 1 means the only bot class is good
    ([S("pace", "machine_speed_crawl", 1, "c"), S("novelty", "rare_route", 2, "r"),
      S("novelty", "novel_route", 2, "n")], ("OUTLIER",), {}, 3, "suspicious"),
    # suppressed cap 2: a known scanner stays in the report as benign
    (SCANNER, ("OUTLIER",), {"suppressed": "known scanner"}, 2, "benign"),
    # benign-pattern cap 4: partner cron with a new network and no severity-3 signal
    ([S("novelty", "novel_network", 2, "n"), S("structure", "ip_churn_key", 2, "c"),
      S("pace", "volume_spike", 2, "v")], ("OUTLIER",),
     {"matched_patterns": [{"id": "partner_cron", "name": "Partner cron", "family": "benign",
                            "score": 0.9, "confidence": "high", "mitre": [], "catalogue": []}]}, 4, "suspicious"),
])
def test_caps_keep_the_sum(signals, types, extra, cap, verdict):
    a = anomaly(fp(signals, kind="key" if extra.get("matched_patterns") else "ip"), types=types, **extra)
    res = analyst.heuristic_analysis(a, analyst.primary_type(a))
    assert res["risk_score"] == cap == factor_sum(res)
    assert res["verdict"] == verdict
    assert res["risk_factors"][-1]["score_modifier"] < 0
    assert analyst.heuristic_risk(a) == cap


def test_caps_do_not_apply_when_not_earned():
    # churn cap does not apply to a cluster; good-bot cap not with path enumeration
    churn = [S("novelty", "novel_route", 2, "r"), S("novelty", "novel_host", 2, "h"),
             S("novelty", "novel_ua_family", 2, "u"), S("structure", "scripted_client", 1, "s")]
    a = anomaly(fp(churn), types=["CLUSTER"], cluster={"id": "C1", "size": 5, "entities": ["ip:a", "ip:b"],
                                                       "cluster_keys": 4, "min_similarity": 0.98,
                                                       "max_similarity": 1.0})
    res = analyst.heuristic_analysis(a, "CLUSTER")
    assert res["risk_score"] == 9 == factor_sum(res)
    assert any("4 networks" in f["explanation"] for f in res["risk_factors"])
    bot = [S("pace", "machine_speed_crawl", 1, "c"), S("structure", "path_enumeration", 3, "p"),
           S("novelty", "rare_route", 2, "r")]
    assert analyst.heuristic_risk(anomaly(fp(bot))) == 6


def test_cap_applies_to_the_raw_sum_not_the_clamped_one():
    # 12 raw under the churn cap must come out at exactly 6, with the factors summing to 6
    churn = [S("novelty", k, 2, k) for k in ("novel_route", "novel_host", "novel_ua_family", "novel_ja4",
                                             "novel_method", "rare_ua")]
    res = analyst.heuristic_analysis(anomaly(fp(churn)), "OUTLIER")
    assert res["risk_score"] == 6 == factor_sum(res)


@pytest.mark.parametrize("score,verdict", [(0, "benign"), (2, "benign"), (3, "suspicious"),
                                           (6, "suspicious"), (7, "likely_malicious"), (10, "likely_malicious")])
def test_verdict_bands(score, verdict):
    assert analyst._verdict(score) == verdict


def test_pattern_and_campaign_factors_and_kill_chain():
    sigs = [S("pace", "agentic_tempo", 3, "412 routes in 5 min"), S("structure", "agent_ua", 3, "artex", tags=["artex"])]
    camp = {"id": "K0007", "days": 3, "entities": 3, "networks": 3, "new": False, "full_chain": False,
            "success": {"waf_through_ok": 2},
            "kill_chain": {"stages": {"recon": 1.0, "exploit": 2.0, "foothold": 3.0},
                           "events": [{"ts": 3.0, "stage": "foothold", "source": "mde_proc", "join": "device",
                                       "confidence": "strong", "what": "w3wp.exe -> cmd.exe (shell, imds)"}],
                           "missing_sources": ["kv"], "mitre": ["T1190"]}}
    pat = {"id": "agentic_attack", "name": "Adaptive automated attack", "family": "attack", "score": 0.9,
           "confidence": "high", "mitre": ["T1059 Command and Scripting Interpreter", "T1190"],
           "catalogue": ["WEB-042"]}
    a = anomaly(fp(sigs), types=["OUTLIER", "PATTERN", "CAMPAIGN"], campaign=camp, matched_patterns=[pat])
    assert analyst.primary_type(a) == "CAMPAIGN"
    res = analyst.heuristic_analysis(a, "CAMPAIGN")
    mods = [f["score_modifier"] for f in res["risk_factors"]]
    assert mods == [3, 3, 1, 1, 1, 2]           # signals, pattern, campaign, success, non-web stage
    assert res["risk_score"] == 10
    tech = res["attack_techniques"]
    assert "T1059 Command and Scripting Interpreter" in tech and "T1552.005 Unsecured Credentials: Cloud Instance Metadata API" in tech
    assert len([t for t in tech if t.startswith("T1190")]) == 1      # de-duplicated by id
    assert tech == sorted(tech)
    assert set(STAGE_IDS["foothold"]) <= set(res["catalogue"]) and "WEB-042" in res["catalogue"]
    acts = " ".join(res["recommended_actions"])
    assert "under three hours" in acts and "Key Vault audit log" in acts and "K0007" in acts
    # full chain gives +3 instead of +2
    a["campaign"] = dict(camp, kill_chain=dict(camp["kill_chain"], full_chain=True))
    assert [f["score_modifier"] for f in analyst.heuristic_analysis(a, "CAMPAIGN")["risk_factors"]][-1] == 3


def test_technique_conditions():
    key = anomaly(fp([S("novelty", "novel_network", 2, "n")], kind="key", display="contoso-apim/partner"))
    ip = anomaly(fp([S("novelty", "novel_network", 2, "n")]))
    assert "T1078 Valid Accounts" in analyst.heuristic_analysis(key, "OUTLIER")["attack_techniques"]
    assert "T1552 Unsecured Credentials" in analyst.heuristic_analysis(key, "OUTLIER")["attack_techniques"]
    assert analyst.heuristic_analysis(ip, "OUTLIER")["attack_techniques"] == []
    shell = anomaly(fp([S("pace", "periodic_beacon", 3, "b"), S("novelty", "rare_route", 2, "r")]))
    t = analyst.heuristic_analysis(shell, "OUTLIER")["attack_techniques"]
    assert "T1505.003 Server Software Component: Web Shell" in t and "T1071.001 Application Layer Protocol: Web Protocols" in t
    beacon_only = anomaly(fp([S("pace", "periodic_beacon", 3, "b")]))
    assert analyst.heuristic_analysis(beacon_only, "OUTLIER")["attack_techniques"] == []
    flood = anomaly(fp([S("pace", "request_flood", 3, "f")]), types=["CLUSTER"],
                    cluster={"id": "C1", "cluster_keys": 5, "entities": [], "min_similarity": 0.99,
                             "max_similarity": 1.0})
    t = analyst.heuristic_analysis(flood, "CLUSTER")["attack_techniques"]
    assert "T1498 Network Denial of Service" in t and "T1499.002 Endpoint Denial of Service: Service Exhaustion Flood" in t
    stuff = anomaly(fp([S("pace", "distributed_stuffing", 3, "d")], kind="net", display="203.0.113.0/24"))
    res = analyst.heuristic_analysis(stuff, "OUTLIER")
    assert res["attack_techniques"] == ["T1110.003 Brute Force: Password Spraying"]
    assert "blocking networks will not help" in " ".join(res["recommended_actions"])
    up = anomaly(fp([S("structure", "aspnet_probe", 3, "a"), S("structure", "large_upload", 2, "u")]))
    t = analyst.heuristic_analysis(up, "OUTLIER")["attack_techniques"]
    assert "T1505.003 Server Software Component: Web Shell" in t and "T1190 Exploit Public-Facing Application" in t


def test_azure_actions():
    a = anomaly(fp([S("structure", "origin_bypass", 3, "o")]))
    acts = " ".join(analyst.heuristic_analysis(a, "OUTLIER")["recommended_actions"])
    assert "AzureFrontDoor.Backend" in acts and "X-Azure-FDID" in acts
    a = anomaly(fp([S("structure", "waf_attack", 2, "w", tags=["sqli", "detection"])]))
    a["edges"] = [{"host": "www.contoso-shop.test", "method": "GET", "route": "/search", "requests": 9,
                   "waf_through": 9, "ok": 9}]
    acts = " ".join(analyst.heuristic_analysis(a, "OUTLIER")["recommended_actions"])
    assert "Prevention mode" in acts and "GET /search" in acts
    a = anomaly(fp([S("structure", "ip_churn_key", 3, "c"), S("novelty", "novel_ua_family", 2, "u")],
                   kind="key", display="contoso-apim/partner-umbrella"))
    acts = " ".join(analyst.heuristic_analysis(a, "OUTLIER")["recommended_actions"])
    assert "regenerate the API Management subscription key" in acts and "rate-limit-by-key" in acts
    a = anomaly(fp([S("structure", "aspnet_probe", 2, "a", tags=["tilde"])]))
    acts = " ".join(analyst.heuristic_analysis(a, "OUTLIER")["recommended_actions"])
    assert "machineKey" in acts and "trace.axd" in acts
    a = anomaly(fp([S("structure", "credential_stuffing", 3, "s")]))
    a["edges"] = [{"host": "www.contoso-shop.test", "method": "POST", "route": "/account/login", "requests": 300}]
    acts = " ".join(analyst.heuristic_analysis(a, "OUTLIER")["recommended_actions"])
    assert "rate-limit custom rule on POST /account/login" in acts and "password reset" in acts
    assert analyst.heuristic_analysis(anomaly(fp([])), "OUTLIER")["recommended_actions"]


# --- prompt ---------------------------------------------------------------------------------

def test_prompt_sends_only_evidence_and_never_redacted_fields():
    a = anomaly(fp(SCANNER, features={"requests": 400, "cookie": "ASP.NET_SessionId=abc",
                                      "top_routes": ["GET /search?q=secretvalue&page=2 x3"],
                                      "Ocp-Apim-Subscription-Key": "k123", "query_keys": ["q"]}))
    a["raw_record"] = {"body": "password=hunter2"}
    a["edges"] = [{"host": "h", "route": "/a?token=abc", "requests": 1, "errors": {}}]
    a["campaign"] = {"id": "K1", "days": 2, "networks": 2, "kill_chain": {"stages": {}, "internal": "x"}}
    p = analyst.build_prompt(a, "OUTLIER")
    assert p.startswith(analyst.CONTEXT["OUTLIER"])
    for bad in ("ASP.NET_SessionId", "k123", "hunter2", "raw_record", "secretvalue", "token=abc", "internal"):
        assert bad not in p
    assert "/search?q=&page= x3" in p and "query_keys" in p and '"K1"' in p
    a["types"] = ["OUTLIER", "PATTERN"]
    assert "also flagged as: PATTERN" in analyst.build_prompt(a, "OUTLIER")


def test_campaign_context_comes_from_the_report():
    a = anomaly(fp([S("pace", "agentic_tempo", 3, "t")]), types=["CAMPAIGN"],
                campaign={"id": "K0003", "days": 2, "entities": 4, "networks": 3, "new": False, "full_chain": False})
    report = {"anomalies": [a], "campaigns": [{"id": "K0003", "days": ["2026-12-11", "2026-12-14"],
                                               "sample_networks": ["203.0.113.0/24"], "success": {"login_ok": 3},
                                               "signature": {"U": "python-requests", "J": "-", "M": "R>l+>L"},
                                               "hosts": {"www.contoso-shop.test": 52}}]}
    analyst.analyse_all(report)
    res = a["analysis"]
    assert res["backend"] == "heuristic"
    assert any("succeeded somewhere: login_ok" in f["explanation"] for f in res["risk_factors"])
    acts = " ".join(res["recommended_actions"])
    assert "first seen 2026-12-11" in acts and "UA python-requests" in acts and "route sequence R>l+>L" in acts
    assert a["campaign"] == {"id": "K0003", "days": 2, "entities": 4, "networks": 3, "new": False,
                             "full_chain": False}          # the report's summary is not changed


# --- analyse_all and the Claude backend -------------------------------------------------------

def _report():
    low = anomaly(fp([S("novelty", "novel_route", 2, "r")], display="192.0.2.9"), nn_score=0.8)
    high = anomaly(fp(SCANNER, display="198.51.100.23"), nn_score=0.2)
    mid = anomaly(fp([S("structure", "waf_attack", 3, "w")], display="192.0.2.1"), nn_score=0.8)
    return {"anomalies": [low, high, mid], "campaigns": []}


def test_analyse_all_sorts_and_is_deterministic():
    r1, r2 = _report(), _report()
    analyst.analyse_all(r1)
    analyst.analyse_all(r2)
    assert json.dumps(r1, sort_keys=True) == json.dumps(r2, sort_keys=True)
    scores = [(a["analysis"]["risk_score"], a["display"]) for a in r1["anomalies"]]
    assert scores == [(10, "198.51.100.23"), (3, "192.0.2.1"), (2, "192.0.2.9")]


class _Block:
    def __init__(self, text, type_="text"):
        self.text, self.type = text, type_


class _Msgs:
    def __init__(self, answers, log):
        self.answers, self.log = answers, log

    def create(self, **kw):
        self.log.append(kw)
        ans = self.answers.pop(0) if len(self.answers) > 1 else self.answers[0]
        if isinstance(ans, Exception):
            raise ans
        stop, text = ans
        return SimpleNamespace(stop_reason=stop, stop_details={"category": "cyber"} if stop == "refusal" else None,
                               content=[_Block("", "thinking"), _Block(text)])


class _BetaMsgs(_Msgs):
    def create(self, *, betas=None, fallbacks=None, **kw):   # an SDK that knows `fallbacks`
        return super().create(betas=betas, fallbacks=fallbacks, **kw)


GOOD = {"summary": "Scanner", "verdict": "likely_malicious",
        "risk_factors": [{"score_modifier": 3, "explanation": "scanner"}, {"score_modifier": 4, "explanation": "x"}],
        "risk_score": 9, "attack_techniques": ["T1595.002", "T1595.002 Active Scanning: Vulnerability Scanning"],
        "recommended_actions": ["block it"]}


def _client(answers, beta=False):
    log: list = []
    msgs = _Msgs(answers, log)
    c = SimpleNamespace(messages=msgs, beta=SimpleNamespace(messages=_BetaMsgs(answers, log) if beta else msgs))
    return c, log


def test_claude_wrong_score_is_corrected_and_plain_create_is_used():
    client, log = _client([("end_turn", json.dumps(GOOD))])
    ca = analyst.ClaudeAnalyst(client=client)
    assert ca.model == "claude-opus-5-5" and not ca._beta
    rep = _report()
    analyst.analyse_all(rep, backend="claude", analyst=ca)
    for a in rep["anomalies"]:
        res = a["analysis"]
        assert res["backend"] == "claude" and res["risk_score"] == 7 and res["corrected"] is True
        assert res["attack_techniques"] == ["T1595.002 Active Scanning: Vulnerability Scanning"]
        assert "catalogue" in res and "analysis_error" not in a
    kw = log[0]
    assert kw["model"] == "claude-opus-5-5" and kw["max_tokens"] == 16000
    assert kw["output_config"]["format"]["schema"] is analyst.RESPONSE_SCHEMA
    assert kw["output_config"]["effort"] == "medium" and "betas" not in kw and "thinking" not in kw
    assert kw["system"] == analyst.SYSTEM_PROMPT and len(kw["messages"]) == 1


def test_claude_prompt_carries_the_sampled_baseline_line():
    """review F1 (0.1.8): the LLM prompt of a sampled baseline says so, as the JS copy prompt
    and promptexport.vectors do; an exact baseline's prompt is unchanged."""
    from webprint import promptexport
    from webprint.budget import sampled_line
    samp = {"blocks": [[0, 900]], "budget_rows": 1, "est_rows": 1, "fraction_bp": 208, "method": "tiles",
            "min_bp": 200, "strata": [14, 14], "tile_s": 900, "total_rows": 1, "v": 1}
    for sampling in (samp, None):
        client, log = _client([("end_turn", json.dumps(GOOD))] * 3)
        rep = _report()
        if sampling:
            rep["sampling"] = {"baseline": sampling}
        vec = {(v["session_id"], v["type"]): v["prompt"] for v in promptexport.vectors(json.loads(json.dumps(rep)))}
        analyst.analyse_all(rep, backend="claude", analyst=analyst.ClaudeAnalyst(client=client), concurrency=1)
        sent = [kw["messages"][0]["content"] for kw in log]
        assert len(sent) == len(rep["anomalies"])
        assert all((sampled_line(samp) in t) == bool(sampling) for t in sent)
        assert sorted(sent) == sorted(vec.values())


def test_claude_uses_server_side_fallback_when_the_sdk_supports_it():
    client, log = _client([("end_turn", json.dumps(GOOD))], beta=True)
    ca = analyst.ClaudeAnalyst(model="claude-opus-5-5", effort="high", client=client)
    assert ca._beta
    ca.analyse(_report()["anomalies"][0], "OUTLIER")
    assert log[0]["betas"] == [analyst.FALLBACK_BETA] and log[0]["fallbacks"] == "default"
    assert log[0]["output_config"]["effort"] == "high"


@pytest.mark.parametrize("answer", [("refusal", ""), ("end_turn", "not json"), ("max_tokens", "{"),
                                    ("end_turn", json.dumps({**GOOD, "verdict": "evil"})),
                                    ("end_turn", json.dumps({k: v for k, v in GOOD.items() if k != "summary"})),
                                    ("end_turn", json.dumps({**GOOD, "risk_factors": [{"score_modifier": "3",
                                                                                       "explanation": "x"}]})),
                                    RuntimeError("overloaded")])
def test_claude_failure_falls_back_per_anomaly(answer):
    client, _ = _client([answer])
    rep = _report()
    analyst.analyse_all(rep, backend="claude", analyst=analyst.ClaudeAnalyst(client=client))
    for a in rep["anomalies"]:
        assert a["analysis"]["backend"] == "heuristic" and a["analysis_error"]
        assert a["analysis"]["risk_score"] == factor_sum(a["analysis"]) or a["analysis"]["risk_score"] == 10
    assert "analyst_error" not in rep


def test_claude_mixed_results_keep_their_anomaly():
    bad = ("end_turn", "nope")
    client, _ = _client([("end_turn", json.dumps(GOOD)), bad, bad])
    rep = _report()
    analyst.analyse_all(rep, backend="claude", analyst=analyst.ClaudeAnalyst(client=client), concurrency=1)
    backends = {a["display"]: a["analysis"]["backend"] for a in rep["anomalies"]}
    assert backends == {"192.0.2.9": "claude", "198.51.100.23": "heuristic", "192.0.2.1": "heuristic"}


def test_credentials_error_falls_back_for_all():
    class AuthenticationError(Exception):
        pass
    client, log = _client([AuthenticationError("invalid x-api-key")])
    rep = _report()
    analyst.analyse_all(rep, backend="claude", analyst=analyst.ClaudeAnalyst(client=client))
    assert "analyst_error" in rep and len(log) == 1          # one try, not one per anomaly
    assert all(a["analysis"]["backend"] == "heuristic" and "analysis_error" not in a for a in rep["anomalies"])


def test_missing_sdk_and_model_override(monkeypatch):
    seen = {}

    class Boom(analyst.ClaudeAnalyst):
        def __init__(self, model, effort):
            seen.update(model=model, effort=effort)
            raise ImportError("No module named 'anthropic'")

    monkeypatch.setattr(analyst, "ClaudeAnalyst", Boom)
    monkeypatch.setenv(analyst.MODEL_ENV, "claude-sonnet-5-5")
    monkeypatch.setenv(analyst.EFFORT_ENV, "low")
    rep = _report()
    analyst.analyse_all(rep, backend="claude")
    assert seen == {"model": "claude-sonnet-5-5", "effort": "low"}
    assert "analyst_error" in rep and all(a["analysis"]["backend"] == "heuristic" for a in rep["anomalies"])
    analyst.analyse_all(_report(), backend="claude", model="claude-opus-5-5")
    assert seen["model"] == "claude-opus-5-5"                  # the flag beats the environment


def test_response_schema_shape():
    s = analyst.RESPONSE_SCHEMA
    assert s["additionalProperties"] is False
    assert set(s["required"]) == set(s["properties"])
    assert s["properties"]["verdict"]["enum"] == list(analyst.VERDICTS)
    assert set(analyst.CONTEXT) == set(analyst.TYPE_ORDER)


# --- graph ----------------------------------------------------------------------------------

def _agg():
    edges = [
        Edge("www.contoso.test", "GET", "/", requests=50, ok=50, bytes_out=900_000, first=1.0),
        Edge("www.contoso.test", "GET", "/.git/config", sensitive="git", requests=1, ok=1, bytes_out=300, first=5.0),
        Edge("www.contoso.test", "POST", "/login", requests=30, s401_403=30, s4xx=30, first=3.0),
        Edge("api.contoso.test", "GET", "/orders/{id}", requests=9, s5xx=2, first=4.0, lat_sum=90.0,
             errors={"OriginTimeout": 2}),
        Edge("www.contoso.test", "GET", "/search", requests=4, waf_matched=4, waf_through=4, ok=4, first=6.0),
        Edge("www.contoso.test", "GET", "/item", requests=3, waf_matched=3, waf_blocked=3, s4xx=3, first=7.0),
    ]
    return SessionAgg("ip:198.51.100.23@20261214T021500Z", "ip:198.51.100.23", "198.51.100.23", "ip",
                      0.0, 600.0, 97, edges=edges, waf_rules={"SQLI/942100": 3, "XSS/941100": 4})


def test_edge_table_order_and_rows():
    rows = graph.edge_table(_agg())
    assert [r["route"] for r in rows] == ["/item", "/search", "/orders/{id}", "/login", "/.git/config", "/"]
    r = rows[2]
    assert r["latency_ms_avg"] == 10.0 and r["offset_s"] == 4.0 and r["errors"] == {"OriginTimeout": 2}
    assert set(r) == {"host", "method", "route", "api", "operation", "requests", "ok", "s4xx", "s404",
                      "s401_403", "s429", "s5xx", "waf_matched", "waf_blocked", "waf_through", "bytes_in",
                      "bytes_out", "latency_ms_avg", "distinct_ids", "ids_sample", "query_keys", "errors",
                      "offset_s"}
    cut = graph.edge_table(_agg(), limit=2)
    assert [r.get("route") for r in cut[:2]] == ["/item", "/search"]
    assert cut[-1] == {"note": "4 more edges omitted"}


def test_edge_table_partial_sort_equals_full_sort():
    import random
    rng = random.Random(7)
    edges = [Edge("h%d" % rng.randrange(3), rng.choice(["GET", "POST"]), "/r%d" % i,
                  waf_blocked=rng.random() < 0.05, waf_matched=rng.random() < 0.1, s5xx=rng.random() < 0.1,
                  s401_403=rng.random() < 0.1, bytes_out=rng.randrange(5) * 100, first=float(rng.randrange(50)))
             for i in range(2000)]
    agg = SessionAgg("s", "ip:x", "x", "ip", 0.0, 1.0, 2000, edges=edges)
    full = sorted(edges, key=graph._edge_key)[:40]
    assert [r["route"] for r in graph.edge_table(agg)[:40]] == [e.route for e in full]


def test_cypher_escaping_and_injection():
    agg = _agg()
    agg.edges.append(Edge('evil"host', "GET", "/a'b\\c\n} DETACH DELETE n //", requests=1))
    extra = {agg.session_id: {"risk": 9, "verdict": 'x" }) DETACH DELETE n //', "nan": float("nan"),
                              "bad key) DETACH DELETE (n": 1, "types": ["OUTLIER"], "cluster": {"id": "C1"}}}
    out = graph.to_cypher([agg], extra)
    lines = out.strip().split("\n")
    assert lines[:len(graph.CONSTRAINTS)] == list(graph.CONSTRAINTS)
    assert all(l.endswith(";") for l in lines)
    assert "bad key" not in out and "s.risk = 9" in out and "s.nan = null" in out
    assert 's.types = ["OUTLIER"]' in out and 's.cluster = "{\\"id\\": \\"C1\\"}"' in out
    assert '"evil\\"host"' in out and '"/a\'b\\\\c\\n} DETACH DELETE n //"' in out
    # outside string literals no injected keyword survives
    for line in lines:
        stripped = re.sub(r'"(?:[^"\\]|\\.)*"', '""', line)
        assert "DETACH" not in stripped and "DELETE" not in stripped, line
    assert 'MERGE (w:WafRule {id: "SQLI/942100"}) SET w.group = "SQLI"' in out
    assert graph.lit("é") == '"\\u00e9"' and graph.lit(float("inf")) == "null"


def test_cypher_report_nodes():
    agg = _agg()
    report = {"anomalies": [{"session_id": agg.session_id, "campaign": {"id": "K0007"},
                             "archetype": {"id": "A31", "sim": 0.7},
                             "matched_patterns": [{"id": "vuln_scanner", "family": "attack", "score": 0.91,
                                                   "confidence": "high"}]}],
              "campaigns": [{"id": "K0007", "first_seen": 1765440000.0,
                             "kill_chain": {"events": [{"ts": 1765704300.0, "stage": "foothold",
                                                        "source": "mde_proc", "join": "device",
                                                        "confidence": "strong", "what": "w3wp.exe → cmd.exe"}]}}]}
    out = graph.to_cypher([agg], report=report)
    assert 'MERGE (p:Pattern {id: "vuln_scanner"}) SET p.family = "attack"' in out
    assert 'MERGE (a:Archetype {id: "A31"})' in out and 'MERGE (k:Campaign {id: "K0007"})' in out
    assert "[g:STAGE]" in out and '"w3wp.exe \\u2192 cmd.exe"' in out
    assert out.count("MERGE (s)-[:PART_OF]->(k)") == 1
    assert list(graph.iter_cypher([agg]))[:1] == [graph.CONSTRAINTS[0]]


# --- micro-benchmarks (WEBPRINT_BENCH=1) -------------------------------------------------------

@pytest.mark.skipif(not BENCH, reason="set WEBPRINT_BENCH=1")
def test_bench_heuristic():
    a = anomaly(fp(SCANNER + [S("pace", "machine_speed_crawl", 3, "c")]), nn_score=0.3)
    a["edges"] = graph.edge_table(_agg())
    n = 50_000
    t = time.perf_counter()
    for _ in range(n):
        analyst.heuristic_risk(a, "OUTLIER")
    risk = n / (time.perf_counter() - t)
    n2 = 10_000
    t = time.perf_counter()
    for _ in range(n2):
        analyst.heuristic_analysis(a, "OUTLIER")
    full = n2 / (time.perf_counter() - t)
    agg = _agg()
    agg.edges = agg.edges * 500
    t = time.perf_counter()
    for _ in range(100):
        graph.edge_table(agg)
    et = 100 / (time.perf_counter() - t)
    print(f"\nheuristic_risk {risk:,.0f}/s; heuristic_analysis {full:,.0f}/s; "
          f"edge_table (3000 edges) {et:,.0f}/s")
