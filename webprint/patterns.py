"""The known-pattern library and its matcher (DESIGN.md section 13.4), the per-session pattern
summary the engine carries, the pattern state (13.10) and the ``webprint patterns`` commands.

PLoB says a session is *different*; the library says *what it is*: a vulnerability scanner, a
partner's cron job, an adaptive automated attack. Every pattern is **data** (``PatternDef`` of plain
strings and numbers), so the library round-trips through JSON, an operator can add or override
patterns with ``--patterns FILE``, and the browser app evaluates the very same definitions.

Matching is built for every session of a large run (>= 50 000 sessions/s per core):

* ``Matcher.view`` builds one flat ``PatternView`` per session (an ``array('d')`` of
  ``PATTERN_FEATURES``, a signal bit set with per-kind severities, a set of ``kind:tag``
  strings, a UA-class bit set, the class motifs, the timing shape and the stage counts), one
  pass over the aggregate's counters and edges;
* ``compile_library`` turns predicates into tuples of small integers and gives each pattern a
  **gate** (bits a session must have for its required predicates to possibly hold), so a
  browsing session rejects every attack pattern with a couple of integer ``&``;
* prototype similarities (section 13.4.3) come in as one score block per query block, computed
  by the caller with the store's blocked bincount.

The score of a match is ``0.75 * rule + 0.25 * proto``; the confidence (coverage of observable
inputs, margin over other families) is separate from the score. Pattern ids are never tokens,
so editing the library never invalidates a vector store.
"""
from __future__ import annotations

import gzip
import hashlib
import json
import re
import sys
from array import array
from dataclasses import asdict, dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import TYPE_CHECKING, Sequence

from .config import (APIM_KEY_ERRORS, APIM_TOKEN_ERRORS, HEALTH_ROUTES, STAGES, UA_CLASS_BIT,
                     UA_CLASSES, WRITE_METHODS, Config, subnet_of, ua_classes)
from .fingerprint import SIGNAL_KINDS
from .motifs import timing_shape, timing_token
from .vectors import GZ_LEVEL

if TYPE_CHECKING:  # pragma: no cover
    from .aggregate import SessionAgg
    from .fingerprint import Fingerprint

try:  # pragma: no cover
    import numpy as np
except ImportError:  # pragma: no cover
    np = None

_intern = sys.intern

FAMILIES = ("attack", "abuse", "benign")
FAMILY_ORDER = {f: i for i, f in enumerate(FAMILIES)}
CONFIDENCES = ("low", "medium", "high")
PRED_KINDS = ("sig", "f", "ua", "kind", "cat", "motif", "timing", "stage")
TIMINGS = ("any", "periodic", "machine", "burst", "sparse", "interactive", "steady")
OPS = (">=", "<=", "==")
_ID = re.compile(r"^[a-z0-9_]+$")
OTHER = "(other)"

PATTERN_FEATURES: tuple[str, ...] = (
    "requests", "duration_s", "requests_per_min", "distinct_routes", "distinct_hosts",
    "ok_ratio", "r404", "r4xx", "r401_403", "r429", "r5xx", "static_share", "write_share",
    "api_share", "health_share", "waf_matched", "waf_blocked", "waf_rules", "bot_good",
    "burst_routes", "tempo", "routes_window", "think_p50", "subsecond_share", "periodic_share",
    "period_s", "jitter_ratio", "login_attempts", "login_fail_ratio", "login_ok", "key_errors",
    "token_errors", "ids_max", "ids_monotonic", "bytes_in", "bytes_out", "nets", "ips",
    "ua_families", "mutation_routes", "mutation_max", "moved_on", "mutation_through", "stages",
    "stage_order_ok", "recon_to_exploit_s", "aspnet_routes", "viewstate_500",
    "sensitive_routes", "sensitive_ok", "xff_spoofed", "direct", "history")
FIDX = {n: i for i, n in enumerate(PATTERN_FEATURES)}
SIG_BIT = {k: 1 << i for i, k in enumerate(SIGNAL_KINDS)}
SIG_IDX = {k: i for i, k in enumerate(SIGNAL_KINDS)}
KIND_BIT = {k: 1 << i for i, k in enumerate(("ip", "key", "user", "net", "origin"))}

# Observable inputs (coverage, section 13.4.3): which evidence a feature or signal needs.
OBS_WAF, OBS_LOGIN, OBS_APIM, OBS_JA4 = 1, 2, 4, 8
_WAF_FEATURES = frozenset({"waf_matched", "waf_blocked", "waf_rules", "bot_good"})
_WAF_SIGNALS = frozenset({"waf_attack", "waf_bypass_success", "waf_rule_family_spread",
                          "bot_manager", "waf_then_success"})
_LOGIN_FEATURES = frozenset({"login_attempts", "login_fail_ratio", "login_ok"})
_LOGIN_SIGNALS = frozenset({"credential_stuffing"})
_APIM_FEATURES = frozenset({"key_errors", "token_errors", "api_share"})
_APIM_SIGNALS = frozenset({"api_key_guessing", "token_abuse", "quota_exhaustion",
                           "novel_api_operation", "ip_churn_key"})


def _needs(what: str, arg: str) -> int:
    if what == "f":
        if arg in _WAF_FEATURES:
            return OBS_WAF
        if arg in _LOGIN_FEATURES:
            return OBS_LOGIN
        if arg in _APIM_FEATURES:
            return OBS_APIM
    elif what == "sig":
        k = arg.split(":", 1)[0]
        if k in _WAF_SIGNALS:
            return OBS_WAF
        if k in _LOGIN_SIGNALS:
            return OBS_LOGIN
        if k in _APIM_SIGNALS:
            return OBS_APIM
        if k in ("novel_ja4", "rare_ja4"):
            return OBS_JA4
    return 0


# ============================================================================ definitions

def _jnum(x) -> float | int:
    x = float(x)
    return int(x) if x == int(x) else x


@dataclass(frozen=True)
class Pred:
    what: str              # "sig" | "f" | "ua" | "kind" | "cat" | "motif" | "timing" | "stage"
    arg: str               # sig: kind or "kind:tag"; f: a PATTERN_FEATURES name; ua: a UA class;
                           # kind: "ip,key"; cat: "apim"; motif: regex over class motifs;
                           # timing: a shape (13.2); stage: a STAGES name
    op: str = ">="         # f only: ">=" | "<=" | "=="
    value: float = 1.0     # f: threshold; sig: minimum severity; stage: minimum count
    weight: float = 1.0    # support / against only
    text: str = ""         # explanation, "{v}" is replaced by the observed value

    def to_dict(self) -> dict:
        d = {"what": self.what, "arg": self.arg}
        if self.op != ">=":
            d["op"] = self.op
        if self.value != 1.0:
            d["value"] = _jnum(self.value)     # 2 and 2.0 serialise alike (the version)
        if self.weight != 1.0:
            d["weight"] = _jnum(self.weight)
        if self.text:
            d["text"] = self.text
        return d

    @classmethod
    def from_dict(cls, d: dict) -> "Pred":
        if not isinstance(d, dict):
            raise ValueError(f"predicate must be an object, got {d!r}")
        unknown = set(d) - {"what", "arg", "op", "value", "weight", "text"}
        if unknown:
            raise ValueError(f"predicate: unknown keys {sorted(unknown)}")
        p = cls(str(d.get("what", "")), str(d.get("arg", "")), str(d.get("op", ">=")),
                float(d.get("value", 1.0)), float(d.get("weight", 1.0)), str(d.get("text", "")))
        p.validate()
        return p

    def validate(self) -> None:
        if self.what not in PRED_KINDS:
            raise ValueError(f"predicate kind {self.what!r} is not one of {PRED_KINDS}")
        if self.op not in OPS:
            raise ValueError(f"predicate op {self.op!r} is not one of {OPS}")
        if self.what == "f" and self.arg not in FIDX:
            raise ValueError(f"unknown pattern feature {self.arg!r}")
        if self.what == "sig" and self.arg.split(":", 1)[0] not in SIG_BIT:
            raise ValueError(f"unknown signal kind {self.arg!r}")
        if self.what == "ua" and self.arg not in UA_CLASS_BIT:
            raise ValueError(f"unknown UA class {self.arg!r}")
        if self.what == "timing" and self.arg not in TIMINGS:
            raise ValueError(f"unknown timing shape {self.arg!r}")
        if self.what == "stage" and self.arg not in STAGES:
            raise ValueError(f"unknown stage {self.arg!r}")
        if self.what == "motif":
            re.compile(self.arg)
        if self.what == "kind" and not set(self.arg.split(",")) <= set(KIND_BIT):
            raise ValueError(f"unknown entity kinds {self.arg!r}")


@dataclass(frozen=True)
class PatternDef:
    id: str
    name: str
    family: str
    kinds: tuple[str, ...]
    require: tuple[Pred, ...] = ()
    any_of: tuple[Pred, ...] = ()
    support: tuple[Pred, ...] = ()
    against: tuple[Pred, ...] = ()
    motifs: tuple[str, ...] = ()
    timing: str = "any"
    prototype: tuple[tuple[str, float], ...] = ()
    mitre: tuple[str, ...] = ()
    catalogue: tuple[str, ...] = ()
    max_confidence: str = "high"
    note: str = ""

    def to_dict(self) -> dict:
        return {"id": self.id, "name": self.name, "family": self.family,
                "kinds": list(self.kinds),
                "require": [p.to_dict() for p in self.require],
                "any_of": [p.to_dict() for p in self.any_of],
                "support": [p.to_dict() for p in self.support],
                "against": [p.to_dict() for p in self.against],
                "motifs": list(self.motifs), "timing": self.timing,
                "prototype": [[t, w] for t, w in self.prototype],
                "mitre": list(self.mitre), "catalogue": list(self.catalogue),
                "max_confidence": self.max_confidence, "note": self.note}

    @classmethod
    def from_dict(cls, d: dict) -> "PatternDef":
        """Validates every field; unknown keys are rejected."""
        if not isinstance(d, dict):
            raise ValueError("a pattern must be a JSON object")
        unknown = set(d) - set(cls.__dataclass_fields__)
        if unknown:
            raise ValueError(f"pattern {d.get('id')!r}: unknown keys {sorted(unknown)}")
        for k in ("id", "name", "family", "kinds"):
            if k not in d:
                raise ValueError(f"pattern {d.get('id')!r}: missing {k!r}")
        p = cls(id=str(d["id"]), name=str(d["name"]), family=str(d["family"]),
                kinds=tuple(str(k) for k in d["kinds"]),
                require=tuple(Pred.from_dict(x) for x in d.get("require", ())),
                any_of=tuple(Pred.from_dict(x) for x in d.get("any_of", ())),
                support=tuple(Pred.from_dict(x) for x in d.get("support", ())),
                against=tuple(Pred.from_dict(x) for x in d.get("against", ())),
                motifs=tuple(str(m) for m in d.get("motifs", ())),
                timing=str(d.get("timing", "any")),
                prototype=tuple((str(t), float(w)) for t, w in d.get("prototype", ())),
                mitre=tuple(str(m) for m in d.get("mitre", ())),
                catalogue=tuple(str(c) for c in d.get("catalogue", ())),
                max_confidence=str(d.get("max_confidence", "high")), note=str(d.get("note", "")))
        p.validate()
        return p

    def validate(self) -> None:
        if not _ID.match(self.id):
            raise ValueError(f"pattern id {self.id!r}: lower-case [a-z0-9_]+ only")
        if self.family not in FAMILIES:
            raise ValueError(f"pattern {self.id}: family {self.family!r} not in {FAMILIES}")
        if not self.kinds or not set(self.kinds) <= set(KIND_BIT):
            raise ValueError(f"pattern {self.id}: kinds {self.kinds!r}")
        if self.timing not in TIMINGS:
            raise ValueError(f"pattern {self.id}: timing {self.timing!r}")
        if self.max_confidence not in CONFIDENCES:
            raise ValueError(f"pattern {self.id}: max_confidence {self.max_confidence!r}")
        for m in self.motifs:
            re.compile(m)
        for p in self.require + self.any_of + self.support + self.against:
            p.validate()


# --- library helpers (data only: each returns a Pred) -------------------------------------

def _sig(kind: str, w: float = 1.0, sev: float = 1.0, text: str = "") -> Pred:
    return Pred("sig", kind, ">=", sev, w, text)


def _f(name: str, op: str, value: float, w: float = 1.0, text: str = "") -> Pred:
    return Pred("f", name, op, value, w, text)


def _ua(cls: str, w: float = 1.0, text: str = "") -> Pred:
    return Pred("ua", cls, ">=", 1.0, w, text)


def _tm(shape: str, w: float = 1.0) -> Pred:
    return Pred("timing", shape, ">=", 1.0, w, f"{shape} timing")


def _mo(rx: str, w: float = 1.0, text: str = "") -> Pred:
    return Pred("motif", rx, ">=", 1.0, w, text)


_AA = ("T1595.002 Active Scanning: Vulnerability Scanning",
       "T1595.003 Active Scanning: Wordlist Scanning")
T1190 = "T1190 Exploit Public-Facing Application"

LIBRARY: tuple[PatternDef, ...] = (
    PatternDef(
        "vuln_scanner", "Vulnerability scanner", "attack", ("ip", "net"),
        require=(_f("distinct_routes", ">=", 15, text="{v:.0f} distinct paths"),),
        any_of=(_sig("scanner_ua", text="scanner user agent"),
                _sig("sensitive_route_probe", text="sensitive paths probed")),
        support=(_sig("path_enumeration", 2, text="forced browsing (404 sweep)"),
                 _f("r404", ">=", 0.5, text="404 on {v:.0%} of requests"),
                 _sig("machine_speed_crawl", text="machine-speed crawl"),
                 _sig("host_sweep", text="same path on many hosts"),
                 _sig("waf_attack", text="WAF attack rules matched"),
                 _sig("sensitive_route_probe:success", 2, text="a sensitive path answered 2xx"),
                 _ua("scripted", text="scripted client"),
                 _sig("bot_manager", text="the WAF bot manager flagged it")),
        against=(_ua("goodbot", 2, text="a known search crawler"),
                 _sig("agentic_tempo", 3, text="machine-speed tempo (the adaptive-automation pattern describes it)")),
        motifs=(r"N\+>S>N\+", r"S>N\+?>S", r"(^|>)M\+(>|$)"), mitre=_AA, catalogue=("WEB-018", "WEB-019", "WEB-026"),
        prototype=(("b:404:hi", 2.0), ("b:routes:hi", 2.0)),
        note="Many paths, mostly 404, including well-known sensitive files: an automated scanner."),
    PatternDef(
        "forced_browsing", "Forced browsing (wordlist)", "attack", ("ip", "net"),
        require=(_sig("path_enumeration", text="404 sweep over many paths"),),
        support=(_f("r404", ">=", 0.7, text="404 on {v:.0%} of requests"),
                 _sig("machine_speed_crawl", text="machine-speed crawl"),
                 _ua("scripted", text="scripted client"),
                 _f("distinct_routes", ">=", 100, text="{v:.0f} distinct paths")),
        against=(_sig("scanner_ua", text="a named scanner (the scanner pattern describes it)"),
                 _sig("agentic_tempo", 3, text="machine-speed tempo (the adaptive-automation pattern describes it)")),
        motifs=(r"N\+>R>N\+",), timing="burst", mitre=(_AA[1],), catalogue=("WEB-018",),
        note="Guessing paths from a wordlist; most answers are 404."),
    PatternDef(
        "secret_harvest", "Secret / config file harvested", "attack", ("ip",),
        require=(_sig("sensitive_route_probe:success", text="a sensitive file was served (2xx)"),),
        support=(_sig("scanner_ua", text="scanner user agent"),
                 _sig("path_enumeration", text="404 sweep"),
                 _sig("large_response", text="large download")),
        motifs=(r"S>X", r"N\+>X"),
        mitre=("T1552.001 Unsecured Credentials: Credentials In Files", _AA[1]),
        catalogue=("WEB-019",),
        note="A .env, .git, web.config or backup file was answered 2xx: treat its contents as leaked."),
    PatternDef(
        "injection_probing", "Injection probing (SQLi / XSS / LFI / RCE)", "attack",
        ("ip", "key", "user"),
        any_of=(_sig("waf_attack:sqli", text="WAF SQL injection rules"),
                _sig("waf_attack:xss", text="WAF XSS rules"),
                _sig("waf_attack:lfi", text="WAF local file inclusion rules"),
                _sig("waf_attack:rce", text="WAF remote command execution rules"),
                _sig("payload_pattern", text="injection payload markers")),
        support=(_sig("waf_rule_family_spread", 2, text="many rules of one family: payload variations"),
                 _sig("waf_bypass_success", 2, text="payloads reached the origin (detection mode or log-only rules)"),
                 _sig("backend_errors", text="origin errors"),
                 _ua("scripted", text="scripted client"),
                 _f("waf_blocked", ">=", 10, text="{v:.0f} requests blocked")),
        against=(_sig("agentic_tempo", 3, text="machine-speed tempo (the adaptive-automation pattern describes it)"),),
        # blocked runs, unjudged payloads then errors, or a run the WAF only matched (M+:
        # detection mode lets every payload through)
        motifs=(r"B\+>R>B\+", r"P\+>E", r"M\+"), mitre=(T1190,), catalogue=("WAF-001", "WEB-030"),
        note="Injection payloads in parameters, judged by the WAF or seen in the query."),
    PatternDef(
        "waf_evasion_tuning", "WAF evasion tuning", "attack", ("ip",),
        require=(_sig("waf_attack", text="WAF attack rules matched"),),
        any_of=(_sig("adaptive_mutation", text="retries with variations"),
                _sig("waf_rule_family_spread", text="many rules of one family")),
        support=(_sig("waf_bypass_success", 3, text="an attack request reached the origin"),
                 _f("mutation_through", ">=", 1, 2, text="a mutated request got through ({v:.0f} paths)"),
                 _sig("adaptive_mutation:encoding", text="double-encoded variants"),
                 _f("waf_blocked", ">=", 10, text="{v:.0f} requests blocked")),
        against=(_sig("agentic_tempo", 3, text="machine-speed tempo (the adaptive-automation pattern describes it)"),),
        motifs=(r"B\+>M>B\+", r"B\+>M>R", r"B\+>E"), mitre=(T1190,), catalogue=("WAF-002", "WAF-003", "WEB-043"),
        note="Blocked payloads retried with encodings and methods until one passes."),
    PatternDef(
        "credential_stuffing", "Credential stuffing", "attack", ("ip", "net"),
        require=(_sig("credential_stuffing", text="many failed logins"),),
        support=(_f("login_ok", ">=", 1, 2, text="{v:.0f} logins succeeded"),
                 _sig("periodic_beacon", text="metronomic pacing"),
                 _sig("failure_burst", text="burst of 401/403"),
                 _ua("scripted", text="scripted client"), _ua("headless", text="headless browser"),
                 _sig("bot_manager", text="the WAF bot manager flagged it")),
        against=(_ua("browser", text="an ordinary browser"),
                 _f("static_share", ">=", 0.2, text="loads page assets like a person")),
        motifs=(r"R>l\+>L", r"l\+>L>l\+"), timing="burst",
        mitre=("T1110.004 Brute Force: Credential Stuffing",), catalogue=("WEB-021",),
        note="Leaked username/password pairs tried at a login form."),
    PatternDef(
        "password_spray", "Password spray (slow)", "attack", ("ip", "key", "user"),
        require=(_f("login_attempts", ">=", 3, text="{v:.0f} login attempts"),
                 _f("login_attempts", "<=", 30, text="only {v:.0f} attempts (slow)"),
                 _f("login_fail_ratio", ">=", 0.8, text="{v:.0%} of logins failed")),
        support=(_sig("failure_burst", text="burst of 401/403"),
                 _sig("new_client", text="a client never seen before"),
                 _f("nets", ">=", 2, text="from {v:.0f} networks")),
        against=(_f("login_ok", ">=", 1, text="a login then succeeded (a typo?)"),),
        motifs=(r"^l\+$", r"l\+"), timing="sparse",
        mitre=("T1110.003 Brute Force: Password Spraying",), catalogue=("WEB-016",),
        note="A few logins per source, slowly, mostly failing."),
    PatternDef(
        "distributed_spray", "Distributed spray (one network of many)", "attack", ("net",),
        require=(_sig("distributed_stuffing", text="one of many networks logging in at once"),),
        support=(_f("requests", "<=", 5, text="only {v:.0f} requests from this network"),
                 _tm("sparse")),
        motifs=(r"l\+",), timing="sparse",
        mitre=("T1110.003 Brute Force: Password Spraying", "T1090.002 Proxy: External Proxy"),
        catalogue=("COR-002",), note="Logins spread thinly over many networks (residential proxies)."),
    PatternDef(
        "distributed_scan", "Distributed scan", "attack", ("net",),
        require=(_sig("distributed_scan", text="one of many networks scanning one target"),),
        support=(_f("r404", ">=", 0.8, text="404 on {v:.0%} of requests"),),
        mitre=(_AA[1], "T1090.002 Proxy: External Proxy"), catalogue=("COR-001",),
        note="Scanning spread over many networks so no one source looks busy."),
    PatternDef(
        "bola_enumeration", "Object-id enumeration (BOLA)", "attack", ("ip", "key", "user"),
        require=(_sig("id_enumeration", text="many object ids on one route"),),
        support=(_f("ids_monotonic", ">=", 1, 2, text="ids walked in order"),
                 _sig("large_response", 2, text="large download"),
                 _f("r4xx", ">=", 0.2, text="{v:.0%} client errors")),
        against=(_f("bot_good", ">=", 1, 3, text="a verified search crawler reading public pages"),),
        motifs=(r"I\+>D>I\+", r"I\+>N\+>I\+"),
        mitre=("T1119 Automated Collection", "T1213 Data from Information Repositories"),
        catalogue=("WEB-022",), note="Walking object ids to read other users' records."),
    PatternDef(
        "api_key_leak", "Leaked API key in use", "attack", ("key", "user"),
        any_of=(_sig("ip_churn_key", text="the key used from many networks"),
                _sig("novel_ua_family", text="new client software for this key"),
                _sig("novel_network", text="a network this key never used")),
        support=(_sig("scripted_client", 2, text="scripted client"),
                 _sig("novel_api_operation", 2, text="operations this key never called"),
                 _f("nets", ">=", 3, text="{v:.0f} networks"),
                 _sig("rare_ua", text="rare user agent")),
        against=(_sig("new_client", 2, text="a brand-new key (a new partner?)"),),
        mitre=("T1078.004 Valid Accounts: Cloud Accounts", "T1552 Unsecured Credentials"),
        catalogue=("APIM-005",), note="A subscription key used from new places by new software."),
    PatternDef(
        "api_key_guessing", "API key guessing", "attack", ("ip", "origin", "net"),
        require=(_sig("api_key_guessing", text="many invalid or missing subscription keys"),),
        support=(_f("key_errors", ">=", 50, text="{v:.0f} key errors"),),
        motifs=(r"K\+",), mitre=("T1110 Brute Force",), catalogue=("APIM-002",),
        note="Trying subscription keys until one works."),
    PatternDef(
        "token_replay", "Token replay", "attack", ("key", "user"),
        any_of=(_sig("novel_network", text="a network this identity never used"),
                _sig("ip_churn_key", text="many networks in one session")),
        support=(_sig("token_abuse", 2, text="token errors"),
                 _sig("client_switch", 2, text="browser and script in one session"),
                 _sig("novel_ua_family", 2, text="new client software"),
                 _f("nets", ">=", 2, text="{v:.0f} networks"),
                 _f("token_errors", ">=", 1, text="{v:.0f} token errors")),
        against=(_sig("new_client", text="a brand-new identity"),),
        max_confidence="medium", mitre=("T1550.001 Use Alternate Authentication Material: Application Access Token",),
        catalogue=("APIM-003",), note="Tokens are never logged, so a replay can only be suspected."),
    PatternDef(
        "scraping", "Scraping", "abuse", ("ip", "key"),
        require=(_f("ok_ratio", ">=", 0.8, text="{v:.0%} answered OK"),),
        any_of=(_sig("machine_speed_crawl", text="machine-speed crawl"),
                _f("ids_max", ">=", 100, text="{v:.0f} object ids on one route"),
                _f("distinct_routes", ">=", 300, text="{v:.0f} distinct paths")),
        support=(_ua("scripted", 2, text="scripted client"), _ua("headless", 2, text="headless browser"),
                 _f("static_share", "<=", 0.05, text="no page assets"),
                 _sig("large_response", text="large download")),
        against=(_f("bot_good", ">=", 1, 3, text="a verified search crawler"),),
        motifs=(r"I\+>R>I\+",), timing="machine",
        mitre=("T1119 Automated Collection",), catalogue=("WEB-013", "WEB-023"),
        note="Bulk reading of pages or records by a program."),
    PatternDef(
        "l7_flood", "Layer-7 flood", "attack", ("ip", "net"),
        any_of=(_sig("request_flood", text="request flood"), _sig("cache_bust", text="cache busting")),
        support=(_f("r429", ">=", 0.3, text="{v:.0%} throttled (429)"),
                 _f("tempo", ">=", 500, text="{v:.0f} requests in the burst window"),
                 _sig("cache_bust", text="cache busting"),
                 _f("requests_per_min", ">=", 30, text="{v:.0f} requests a minute")),
        # throttled runs: by APIM/App Service (Q) or by a WAF rate-limit rule (B); a flood is
        # metronomic or bursty, so timing is not scored
        motifs=(r"Q\+>R>Q\+", r"R>B\+>R>B\+"),
        mitre=("T1499.002 Endpoint Denial of Service: Service Exhaustion Flood",),
        catalogue=("WEB-014",), note="Requests at a rate meant to exhaust the service."),
    PatternDef(
        "web_shell_c2", "Web shell command and control", "attack", ("ip",),
        require=(_sig("periodic_beacon", text="metronomic polling of one path"),),
        any_of=(_sig("rare_route", text="a path no one else uses"),
                _sig("waf_attack:ms-threatintel-webshells", text="WAF web-shell rules"),
                _mo(r"C", text="calls to an uploaded script")),
        support=(_sig("rare_route", 2, text="a path no one else uses"),
                 _f("write_share", ">=", 0.5, text="{v:.0%} writes"),
                 _sig("waf_bypass_success", text="attack requests reached the origin")),
        motifs=(r"C\+", r"U>C\+"), timing="periodic",
        mitre=("T1505.003 Server Software Component: Web Shell",
               "T1071.001 Application Layer Protocol: Web Protocols"),
        catalogue=("WEB-015", "APP-010"), note="A script on the server polled on a timer: a web shell."),
    PatternDef(
        "origin_bypass", "Origin reached around Front Door", "attack", ("ip",),
        require=(_sig("origin_bypass", text="the origin was reached directly"),),
        support=(_sig("scripted_client", text="scripted client"), _sig("rare_route", text="rare path")),
        mitre=(T1190 + " (front-tier controls skipped)",), catalogue=("APP-001", "COR-004"),
        note="The App Service was called directly, skipping the WAF."),
    PatternDef(
        "xff_spoofing", "X-Forwarded-For spoofing", "attack", ("ip",),
        require=(_sig("xff_mismatch", text="forwarded client address spoofed"),),
        support=(_sig("xff_mismatch:rotating", 2, text="rotating spoofed addresses"),
                 _sig("xff_mismatch:bogon", text="private addresses claimed")),
        mitre=("T1090 Proxy",), catalogue=("FD-001",),
        note="Fake client addresses in X-Forwarded-For, to dodge IP rules."),
    PatternDef(
        "domain_fronting", "Domain fronting", "attack", ("ip",),
        require=(_sig("sni_mismatch", text="TLS SNI and Host differ"),),
        support=(_ua("scripted", text="scripted client"),),
        mitre=("T1090.004 Proxy: Domain Fronting",), catalogue=("FD-002",),
        note="One name in TLS, another in the Host header."),
    PatternDef(
        "aspnet_iis_exploitation", "ASP.NET / IIS exploitation", "attack", ("ip", "net"),
        require=(_sig("aspnet_probe", text="ASP.NET / IIS probing"),),
        support=(_f("viewstate_500", ">=", 1, 3, text="{v:.0f} ViewState posts answered 500"),
                 _sig("backend_errors", 2, text="origin errors"),
                 _sig("adaptive_mutation", 2, text="retries with variations"),
                 _sig("waf_attack:rce", text="WAF command execution rules"),
                 _sig("sensitive_route_probe:success", text="an internal file was served"),
                 _mo(r"U", text="a script was uploaded")),
        # automation working at machine tempo uses ASP.NET exploitation as one stage of a wider
        # run: the adaptive-automation pattern describes the session (as for vuln_scanner)
        against=(_sig("agentic_tempo", 1, text="machine-speed tempo (the adaptive-automation pattern describes it)"),),
        motifs=(r"A\+>B\+>E", r"A>N\+>A", r"M>E>R"),
        mitre=(T1190, "T1505.003 Server Software Component: Web Shell"),
        catalogue=("WEB-046", "APP-011", "WEB-047"),
        note="Generic ASP.NET/IIS exploitation indicators: ViewState, short names, handlers."),
    PatternDef(
        "agentic_attack", "Adaptive automated attack (ARTEX-like behaviour; AI involvement unconfirmed)", "attack", ("ip", "key", "user"),
        require=(_f("distinct_routes", ">=", 20, text="{v:.0f} distinct paths or operations"),),
        any_of=(_sig("agentic_tempo", text="hundreds of paths in minutes"),
                _sig("adaptive_mutation", text="retries with variations, then moves on"),
                _sig("stage_progression", text="recon, probe, exploit in order")),
        # the three defining behaviours count again as support: two or three of them together
        # are much stronger evidence than one
        support=(_sig("agent_ua", 3, text="agent-framework user agent (client claim)"),
                 _sig("agentic_tempo", 2, text="machine tempo"),
                 _sig("adaptive_mutation", 2, text="adaptive retries"),
                 _sig("stage_progression", 2, text="stage progression"),
                 _ua("scripted", text="scripted client"), _ua("headless", text="headless browser"),
                 _f("subsecond_share", ">=", 0.5, text="{v:.0%} of gaps under a second"),
                 _f("static_share", "<=", 0.02, text="no page assets"),
                 _f("r4xx", ">=", 0.5, text="{v:.0%} client errors"),
                 _f("distinct_routes", ">=", 50, text="{v:.0f} distinct paths"),
                 _sig("aspnet_probe", 2, text="ASP.NET / IIS probing"),
                 _sig("failure_burst", text="burst of failed logins"),
                 _sig("credential_stuffing", text="many failed logins"),
                 _sig("waf_rule_family_spread", text="payload variations"),
                 _sig("path_enumeration", text="404 sweep"),
                 _sig("sensitive_route_probe", text="sensitive paths probed"),
                 _sig("waf_bypass_success", 2, text="attack requests reached the origin"),
                 _f("stages", ">=", 3, 2, text="{v:.0f} attack stages"),
                 _sig("client_switch", text="several client programs"),
                 _sig("periodic_beacon", text="a post-exploitation beacon")),
        against=(_ua("goodbot", 3, text="a known search crawler"),
                 _f("bot_good", ">=", 1, 2, text="verified good bot")),
        motifs=(r"[NSA]\+?>[BMPl]\+?>[XUEC]", r"B\+>M>B\+"), timing="machine",
        mitre=_AA + (T1190, "T1110 Brute Force", "T1505.003 Server Software Component: Web Shell",
                     "T1059 Command and Scripting Interpreter"),
        catalogue=("WEB-042", "WEB-043", "WEB-044", "WEB-045"),
        prototype=(("timing:machine", 2.0), ("b:routes:hi", 1.0)),
        note="Machine-speed recon, response-dependent retries and fast stage progression. ARTEX-like "
             "frameworks behave like this, and so do conventional scanners; web logs do not show which."),
    PatternDef(
        "cisa_artex_ioc", "CISA ARTEX indicator match (rule 261455)", "attack",
        ("ip", "key", "user"),
        # medium or strong indicators, or a listed address the session is attributed to (not
        # shared egress, not authorized: those carry no cisa:ip_attributed tag); weak-only
        # sessions stay counters (DESIGN.md 26.5). The support weights are small on purpose:
        # the indicator match is the evidence, behaviour only orders the matches.
        any_of=(_sig("cisa_ioc", sev=2, text="CISA ARTEX indicator (medium or strong)"),
                _sig("cisa_ioc:cisa:ip_attributed", text="client address on the CISA ARTEX list")),
        support=(_sig("cisa_ioc", 0.06, sev=3, text="strong CISA indicator"),
                 _sig("agent_ua", 0.03, text="agent-framework user agent (client claim)"),
                 _sig("agentic_tempo", 0.03, text="machine tempo"),
                 _sig("adaptive_mutation", 0.02, text="adaptive retries"),
                 _sig("stage_progression", 0.02, text="stage progression"),
                 _sig("waf_attack", 0.01, text="WAF attack rules"),
                 _sig("sensitive_route_probe", 0.01, text="sensitive paths probed"),
                 _sig("credential_stuffing", 0.01, text="many failed logins"),
                 _sig("path_enumeration", 0.01, text="404 sweep")),
        mitre=("T1543.002 Create or Modify System Process: Systemd Service",
               "T1053.003 Scheduled Task/Job: Cron",
               "T1036.005 Masquerading: Match Legitimate Name or Location",
               "T1027 Obfuscated Files or Information", "T1095 Non-Application Layer Protocol"),
        catalogue=tuple(f"CISA-{i:03d}" for i in range(1, 13)),
        note="CISA Sigma 261455 r1v1 (TLP:CLEAR): indicator ids only, never values."),
    PatternDef(
        "browser_user", "Person in a browser", "benign", ("ip",),
        require=(_ua("browser", text="ordinary browser"),
                 _f("static_share", ">=", 0.1, text="loads page assets ({v:.0%})")),
        support=(_tm("interactive", 2), _f("ok_ratio", ">=", 0.9, text="{v:.0%} answered OK"),
                 _f("r404", "<=", 0.1, text="few 404s"),
                 _f("requests", "<=", 500, text="{v:.0f} requests")),
        against=(_sig("path_enumeration", 3, text="404 sweep"),
                 _sig("waf_attack", 2, text="WAF attack rules matched"),
                 _ua("scripted", 2, text="scripted client")),
        motifs=(r"R>W>R",), timing="interactive",
        prototype=(("static", 2.0), ("timing:interactive", 2.0), ("ua:Chrome", 1.0),
                   ("ua:Edge", 1.0), ("ua:Safari", 1.0), ("ua:Firefox", 1.0)),
        note="Pages with their assets at human speed."),
    PatternDef(
        "spa_polling", "Single-page app polling", "benign", ("ip", "user"),
        require=(_ua("browser", text="ordinary browser"), _tm("periodic")),
        support=(_f("distinct_routes", "<=", 5, text="{v:.0f} paths"),
                 _f("ok_ratio", ">=", 0.95, text="{v:.0%} answered OK"),
                 _f("static_share", "<=", 0.2, text="few assets")),
        against=(_sig("rare_route", 2, text="a path no one else uses"),
                 _f("write_share", ">=", 0.5, 2, text="{v:.0%} writes")),
        motifs=(r"^R\+$", r"R\+"), timing="periodic",
        prototype=(("timing:periodic", 2.0), ("ua:Chrome", 1.0), ("ua:Edge", 1.0)),
        note="A browser tab refreshing data on a timer."),
    PatternDef(
        "mobile_app_sync", "Mobile app sync", "benign", ("key", "user", "ip"),
        require=(_ua("app", text="product client"),),
        support=(_f("ok_ratio", ">=", 0.9, text="{v:.0%} answered OK"),
                 _f("distinct_routes", "<=", 20, text="{v:.0f} paths"),
                 _f("api_share", ">=", 0.5, text="{v:.0%} via API Management"),
                 _f("history", ">=", 3, text="{v:.0f} earlier sessions")),
        against=(_sig("id_enumeration", 3, text="object id enumeration"),
                 _sig("ip_churn_key", 2, text="many networks")),
        motifs=(r"R>I\+>R",), timing="steady",
        prototype=(("cat:apim", 1.0), ("timing:steady", 1.0)),
        note="The product's own app syncing data."),
    PatternDef(
        "partner_cron", "Partner scheduled job", "benign", ("key", "ip"),
        require=(_tm("periodic"),),
        any_of=(_ua("app", text="product client"), _ua("scripted", text="scripted client")),
        support=(_f("history", ">=", 3, 2, text="{v:.0f} earlier sessions"),
                 _f("nets", "<=", 1, text="one network"),
                 _f("ok_ratio", ">=", 0.95, text="{v:.0%} answered OK"),
                 _f("distinct_routes", "<=", 5, text="{v:.0f} paths")),
        against=(_sig("novel_ua_family", 2, text="new client software"),
                 _sig("novel_network", 2, text="a network never used before"),
                 _sig("ip_churn_key", 3, text="many networks")),
        motifs=(r"^R\+$", r"R\+"), timing="periodic",
        prototype=(("timing:periodic", 2.0), ("cat:apim", 1.0), ("sig:periodic_beacon", 2.0)),
        note="A partner's job calling the same operations on a timer from the same place."),
    PatternDef(
        "search_crawler", "Search engine crawler", "benign", ("ip",),
        require=(_ua("goodbot", text="search crawler user agent"),),
        support=(_f("bot_good", ">=", 1, 2, text="verified by the WAF bot manager"),
                 _f("ok_ratio", ">=", 0.8, text="{v:.0%} answered OK"),
                 _f("static_share", "<=", 0.3, text="few assets")),
        against=(_sig("path_enumeration", 3, text="404 sweep"),
                 _sig("bot_manager:bad", 3, text="the bot manager says bad bot")),
        motifs=(r"R\+>I\+",), timing="burst",
        prototype=(("ua:Googlebot", 2.0), ("ua:Bingbot", 2.0), ("bot:good", 2.0)),
        note="Googlebot, Bingbot and friends."),
    PatternDef(
        "uptime_monitor", "Uptime monitor", "benign", ("ip",),
        any_of=(_ua("monitor", text="monitoring service user agent"),
                _f("health_share", ">=", 0.5, text="{v:.0%} health-check requests")),
        support=(_f("ok_ratio", ">=", 0.99, text="{v:.0%} answered OK"),
                 _f("distinct_routes", "<=", 2, text="{v:.0f} paths")),
        against=(_f("distinct_routes", ">=", 10, 2, text="{v:.0f} paths"),),
        motifs=(r"^R\+$",), timing="periodic",
        prototype=(("timing:periodic", 2.0),),
        note="An external monitor; add its addresses to allow_cidrs."),
    PatternDef(
        "health_probe", "Health probe", "benign", ("ip", "origin"),
        require=(_f("health_share", ">=", 0.9, text="{v:.0%} health-check requests"),
                 _f("distinct_routes", "<=", 3, text="{v:.0f} paths")),
        support=(_ua("healthprobe", 2, text="health probe user agent"), _tm("periodic")),
        motifs=(r"^R\+$",), timing="periodic",
        prototype=(("timing:periodic", 2.0),),
        note="A load balancer or platform health check."),
)


def canonical_json(defs: Sequence[PatternDef]) -> str:
    return json.dumps([d.to_dict() for d in defs], sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False)


def library_version(defs: Sequence[PatternDef]) -> str:
    return hashlib.sha1(canonical_json(defs).encode("utf-8")).hexdigest()[:12]


LIBRARY_VERSION = library_version(LIBRARY)
CISA_PATTERN = "cisa_artex_ioc"   # ranks behind the best behavioural attack (Matcher.match)


def sig_attack(matches):
    """The attack / abuse match a campaign signature's P names: the best one that is not the
    CISA indicator pattern (an indicator match alone never links campaigns, DESIGN.md 26.5)."""
    return next((m for m in matches if m.family in ("attack", "abuse") and m.id != CISA_PATTERN),
                None)


def load_library(cfg: Config) -> tuple[PatternDef, ...]:
    """LIBRARY plus cfg.pattern_file: a JSON list of PatternDef objects; an id already in the
    library replaces it in place, a new id is appended."""
    defs = list(LIBRARY)
    if cfg.pattern_file:
        raw = json.loads(Path(cfg.pattern_file).read_text(encoding="utf-8"))
        if isinstance(raw, dict):
            raw = raw.get("patterns", [])
        if not isinstance(raw, list):
            raise ValueError(f"{cfg.pattern_file}: expected a JSON list of patterns")
        pos = {d.id: i for i, d in enumerate(defs)}
        for x in raw:
            p = PatternDef.from_dict(x)
            if p.id in pos:
                defs[pos[p.id]] = p
            else:
                pos[p.id] = len(defs)
                defs.append(p)
    return tuple(defs)


# =================================================================================== view

class PatternView:
    """What a pattern is evaluated against (section 13.4.2): flat and cheap to test."""
    __slots__ = ("feats", "sigbits", "sev", "tags", "uabits", "motifs", "timing", "stages",
                 "kind", "obs")

    def __init__(self, feats, sigbits, sev, tags, uabits, motifs, timing, stages, kind, obs):
        self.feats, self.sigbits, self.sev, self.tags = feats, sigbits, sev, tags
        self.uabits, self.motifs, self.timing, self.stages = uabits, motifs, timing, stages
        self.kind, self.obs = kind, obs

    def to_tuple(self) -> tuple:
        """A marshal-able tuple (for spills between FPRINT and EMBED)."""
        return (self.feats.tobytes(), self.sigbits, bytes(self.sev), tuple(sorted(self.tags)),
                self.uabits, tuple(self.motifs), self.timing, tuple(self.stages), self.kind,
                self.obs)

    @classmethod
    def from_tuple(cls, t: tuple) -> "PatternView":
        feats = array("d")
        feats.frombytes(t[0])
        return cls(feats, t[1], t[2], frozenset(t[3]), t[4], t[5], t[6], tuple(t[7]), t[8], t[9])

    def features(self) -> dict:
        """{feature: value} for the browser parity tests (results[].pattern_view)."""
        d = {n: _num(self.feats[i]) for i, n in enumerate(PATTERN_FEATURES)}
        # what `patterns explain` needs to rebuild the view from a report row alone
        d["_obs"], d["_ua"] = self.obs, self.uabits
        return d


def _num(x: float):
    return int(x) if x == int(x) and abs(x) < 1e15 else round(x, 6)


_HEALTH = re.compile(HEALTH_ROUTES)


@lru_cache(maxsize=65_536)
def _is_health(route: str) -> bool:
    return _HEALTH.search(route) is not None


def build_view(agg: "SessionAgg", fp: "Fingerprint", cfg: Config) -> PatternView:
    """One pass over the aggregate's counters and one over its edges."""
    a = agg
    n = max(a.requests, 1)
    s404 = s4xx = s4013 = s429 = s5xx = ok = wm = wb = writes = health = 0
    ids_max = 0
    mono = 0
    lfail = lok = 0
    for e in a.edges:
        s404 += e.s404
        s4xx += e.s4xx
        s4013 += e.s401_403
        s429 += e.s429
        s5xx += e.s5xx
        ok += e.ok
        wm += e.waf_matched
        wb += e.waf_blocked
        lfail += e.login_failed
        lok += e.login_ok
        if e.method in WRITE_METHODS:
            writes += e.requests
        if e.host != OTHER and _is_health(e.route):
            health += e.requests
        if e.distinct_ids > ids_max:
            ids_max = e.distinct_ids
        if e.ids_monotonic:
            mono = 1
    dur = max(a.end - a.start, 0.0)
    gaps = sum(a.gap_hist) if a.gap_hist else 0
    st = a.stages or {}
    r2e = -1.0
    if "exploit" in st:
        t0 = float(st["recon"][0]) if "recon" in st else a.start
        r2e = max(0.0, float(st["exploit"][0]) - t0)
    key_err = sum(v for k, v in a.errors.items() if k in APIM_KEY_ERRORS)
    tok_err = sum(v for k, v in a.errors.items() if k in APIM_TOKEN_ERRORS)
    attempts = lfail + lok
    feats = array("d", (
        a.requests, dur, a.requests / max(dur / 60.0, 1.0), a.distinct_routes,
        sum(1 for h in a.hosts if h != OTHER), ok / n, s404 / n, s4xx / n, s4013 / n, s429 / n,
        s5xx / n, a.static_requests / n, writes / n, a.categories.get("apim", 0) / n, health / n,
        wm, wb, len(a.waf_rules), a.bots.get("good", 0), a.burst_routes, a.tempo,
        a.routes_window, a.think_p50, (a.subsecond / gaps) if gaps else 0.0, a.periodic_share,
        a.period_s, (a.jitter_s / a.period_s) if a.period_s else 0.0, attempts,
        (lfail / attempts) if attempts else 0.0, lok, key_err, tok_err, ids_max, mono,
        a.bytes_in, a.bytes_out, len(a.nets), len(a.ips), len(a.ua_families),
        a.mutation_routes, a.mutation_max, a.moved_on, a.mutation_through, len(st),
        1.0 if a.stage_order_ok else 0.0, r2e, a.aspnet_routes, a.viewstate_500,
        sum(len(v) for v in a.sensitive.values()), len(a.sensitive_ok),
        (a.xff or {}).get("spoofed", 0), sum(a.direct.values()),
        (fp.features or {}).get("history_sessions", 0)))
    sigbits = 0
    sev = bytearray(len(SIGNAL_KINDS))
    tags = set()
    for s in fp.signals:
        i = SIG_IDX.get(s.kind)
        if i is None:
            continue
        sigbits |= 1 << i
        if s.severity > sev[i]:
            sev[i] = s.severity
        for t in s.tags:
            tags.add(f"{s.kind}:{t}")
    uab = 0
    for fam in a.ua_families:
        if fam != OTHER:
            uab |= ua_classes(fam)
    if a.agent_ua:
        uab |= UA_CLASS_BIT["agent"]
    obs = 0
    if a.waf_groups or a.waf_modes or a.bots or a.categories.get("waf") \
            or a.categories.get("agwf"):
        obs |= OBS_WAF
    if a.categories.get("afd") or a.categories.get("app") or a.categories.get("agw"):
        obs |= OBS_LOGIN
    if a.categories.get("apim"):
        obs |= OBS_APIM
    if a.ja4s:
        obs |= OBS_JA4
    timing = (fp.features or {}).get("timing") or timing_shape(a, cfg)
    return PatternView(feats, sigbits, sev, frozenset(tags), uab,
                       tuple(m[0] for m in a.motifs), timing,
                       tuple(int(st[s][1]) if s in st else 0 for s in STAGES), a.kind, obs)


# =============================================================================== matching

@dataclass
class PatternMatch:
    id: str
    name: str
    family: str
    score: float
    rule: float
    proto: float
    confidence: str
    coverage: float
    margin: float
    because: list[str]
    against: list[str]
    missing: list[str]
    mitre: list[str]
    catalogue: list[str]

    def to_dict(self) -> dict:
        return asdict(self)


# opcodes
_SIG, _F, _UA, _KIND, _CAT, _MOTIF, _TIMING, _STAGE = range(8)
_OPC = {"sig": _SIG, "f": _F, "ua": _UA, "kind": _KIND, "cat": _CAT, "motif": _MOTIF,
        "timing": _TIMING, "stage": _STAGE}
_CAT_FEATURE = {"apim": "api_share"}


class _Compiled:
    __slots__ = ("d", "kinds", "req", "anyof", "sup", "against", "motifs", "timing", "gate_all",
                 "gate_ua_all", "gate_any", "gate_ua_any", "T", "weights_total", "idx", "fam")


def _cpred(p: Pred) -> tuple:
    """(opcode, index/arg, op, value, weight, text, needs, label)"""
    op = _OPC[p.what]
    if op == _SIG:
        k, _, tag = p.arg.partition(":")
        arg = (SIG_IDX[k], f"{k}:{tag}" if tag else "")
    elif op == _F:
        arg = FIDX[p.arg]
    elif op == _UA:
        arg = UA_CLASS_BIT[p.arg]
    elif op == _KIND:
        arg = frozenset(p.arg.split(","))
    elif op == _CAT:
        arg = FIDX.get(_CAT_FEATURE.get(p.arg, ""), -1)
    elif op == _MOTIF:
        arg = re.compile(p.arg)
    elif op == _STAGE:
        arg = STAGES.index(p.arg)
    else:
        arg = p.arg
    return (op, arg, p.op, p.value, p.weight, p.text, _needs(p.what, p.arg), p.arg)


def compile_library(defs: Sequence[PatternDef], cfg: Config) -> list[_Compiled]:
    out = []
    for i, d in enumerate(defs):
        c = _Compiled()
        c.d, c.idx, c.fam = d, i, FAMILY_ORDER[d.family]
        c.kinds = frozenset(d.kinds)
        c.req = tuple(_cpred(p) for p in d.require)
        c.anyof = tuple(_cpred(p) for p in d.any_of)
        c.sup = tuple(sorted((_cpred(p) for p in d.support), key=lambda t: -t[4]))
        c.against = tuple(_cpred(p) for p in d.against)
        c.motifs = tuple(re.compile(m) for m in d.motifs)
        c.timing = d.timing
        # gates: necessary bits (a required signal or UA class must be present)
        c.gate_all = c.gate_ua_all = 0
        for p in c.req:
            if p[0] == _SIG:
                c.gate_all |= 1 << p[1][0]
            elif p[0] == _UA:
                c.gate_ua_all |= p[1]
        c.gate_any = c.gate_ua_any = 0
        if c.anyof and all(p[0] in (_SIG, _UA) for p in c.anyof):
            for p in c.anyof:
                if p[0] == _SIG:
                    c.gate_any |= 1 << p[1][0]
                else:
                    c.gate_ua_any |= p[1]
        c.T = (1.0 + sum(p[4] for p in c.sup) + (1.0 if c.motifs else 0.0)
               + (1.0 if c.timing != "any" else 0.0))
        c.weights_total = sum(p[4] for p in c.req + c.anyof + c.sup)
        out.append(c)
    return out


def _test(p: tuple, v: PatternView) -> tuple[bool, float]:
    """(holds, observed value) of one compiled predicate."""
    op = p[0]
    if op == _F:
        x = v.feats[p[1]]
        o, t = p[2], p[3]
        return (x >= t if o == ">=" else x <= t if o == "<=" else x == t), x
    if op == _SIG:
        i, tag = p[1]
        if not (v.sigbits >> i) & 1:
            return False, 0.0
        s = v.sev[i]
        if s < p[3]:
            return False, float(s)
        return (tag in v.tags) if tag else True, float(s)
    if op == _UA:
        return bool(v.uabits & p[1]), 0.0
    if op == _KIND:
        return v.kind in p[1], 0.0
    if op == _CAT:
        return p[1] >= 0 and v.feats[p[1]] > 0, 0.0
    if op == _MOTIF:
        return any(p[1].search(m) for m in v.motifs), 0.0
    if op == _TIMING:
        return v.timing == p[1], 0.0
    if op == _STAGE:
        x = v.stages[p[1]]
        return x >= p[3], float(x)
    return False, 0.0


def _text(p: tuple, x: float) -> str:
    t = p[5]
    if not t:
        if p[0] == _F:
            return f"{p[7]} {p[2]} {_num(p[3])} (observed {_num(x)})"
        return f"{('signal ' if p[0] == _SIG else '')}{p[7]}"
    if "{v" in t:
        try:
            return t.format(v=x)
        except (ValueError, IndexError, KeyError):
            return t
    return t


class Matcher:
    """Compiled library + prototypes. match() is pure and deterministic."""

    def __init__(self, defs: Sequence[PatternDef], cfg: Config, protos=None) -> None:
        self.defs = tuple(defs)
        self.cfg = cfg
        self.comp = compile_library(self.defs, cfg)
        self.protos = protos
        self.ids = [d.id for d in self.defs]

    def view(self, agg: "SessionAgg", fp: "Fingerprint") -> PatternView:
        return build_view(agg, fp, self.cfg)

    def _eval(self, c: _Compiled, v: PatternView, proto: float | None, gated: bool = True):
        """(rule, score, coverage, because, against, missing) or None when the pattern does not
        apply (kind, gate, require, any_of)."""
        if v.kind not in c.kinds:
            return None
        if gated:
            if (v.sigbits & c.gate_all) != c.gate_all or (v.uabits & c.gate_ua_all) != c.gate_ua_all:
                return None
            if (c.gate_any or c.gate_ua_any) and not (v.sigbits & c.gate_any or v.uabits & c.gate_ua_any):
                return None
        because = []
        for p in c.req:
            ok, x = _test(p, v)
            if not ok:
                return None
            because.append((p[4] + 100.0, _text(p, x)))
        if c.anyof:
            hit = None
            for p in c.anyof:
                ok, x = _test(p, v)
                if ok:
                    hit = (p, x)
                    break
            if hit is None:
                return None
            because.append((99.0, _text(hit[0], hit[1])))
        obs = v.obs
        S = 1.0
        cov_w = cov_ok = 0.0
        for p in c.req + c.anyof:
            cov_w += p[4]
            if not p[6] or obs & p[6]:
                cov_ok += p[4]
        missing = []
        for p in c.sup:
            ok, x = _test(p, v)
            cov_w += p[4]
            observable = not p[6] or bool(obs & p[6])
            if observable:
                cov_ok += p[4]
            if ok:
                S += p[4]
                because.append((p[4], _text(p, x)))
            elif observable and len(missing) < 3:
                missing.append("no " + _text(p, x) if p[0] != _F else "not " + _text(p, x))
        if c.motifs and any(rx.search(m) for rx in c.motifs for m in v.motifs):
            S += 1.0
            because.append((0.5, "sequence " + next(m for m in v.motifs
                                                    if any(rx.search(m) for rx in c.motifs))))
        if c.timing != "any" and v.timing == c.timing:
            S += 1.0
            because.append((0.5, f"{v.timing} timing"))
        A = 0.0
        against = []
        for p in c.against:
            ok, x = _test(p, v)
            if ok:
                A += p[4]
                against.append(_text(p, x))
        rule = max(0.0, S - A) / c.T
        pr = 0.0 if proto is None else min(1.0, max(0.0, float(proto)))
        score = round(0.75 * rule + 0.25 * pr, 3) if proto is not None else round(rule, 3)
        cov = cov_ok / cov_w if cov_w else 1.0
        because.sort(key=lambda t: -t[0])
        return (round(rule, 3), score, round(pr, 3), round(cov, 3), [b for _, b in because[:6]],
                against, missing)

    def match(self, view: PatternView, proto_scores: Sequence[float] | None = None,
              *, gated: bool = True, keep_all: bool = False) -> list[PatternMatch]:
        """The top pattern_top_k matches with score >= pattern_min_score, sorted by
        (-score, family order, id). keep_all: every applicable pattern (explain)."""
        cfg = self.cfg
        res = []
        for c in self.comp:
            pr = proto_scores[c.idx] if proto_scores is not None else None
            r = self._eval(c, view, pr, gated)
            if r is None:
                continue
            if not keep_all and r[1] < cfg.pattern_min_score:
                continue
            res.append((c, r))
        if not res:
            return []
        best_by_fam = {}
        for c, r in res:
            if r[1] > best_by_fam.get(c.fam, -1.0):
                best_by_fam[c.fam] = r[1]
        # the CISA indicator pattern ranks behind the best other attack/abuse match: an
        # indicator hit adds to the verdict without replacing the behavioural attribution
        # (top pattern, the session's attack, campaign keys; DESIGN.md 26.5)
        beh = max((r[1] for c, r in res if c.d.family in ("attack", "abuse")
                   and c.d.id != CISA_PATTERN), default=None)

        def key(t):
            s = t[1][1]
            if t[0].d.id == CISA_PATTERN and beh is not None:
                return (-min(s, beh), 1, t[0].fam, t[0].d.id)
            return (-s, 0, t[0].fam, t[0].d.id)
        res.sort(key=key)
        out = []
        for c, r in res if keep_all else res[:cfg.pattern_top_k]:
            rule, score, pr, cov, because, against, missing = r
            other = max((s for f, s in best_by_fam.items() if f != c.fam), default=0.0)
            margin = round(score - other, 3)
            if score >= 0.75 and cov >= 0.8 and margin >= 0.1:
                conf = "high"
            elif score >= 0.6 and cov >= 0.5:
                conf = "medium"
            else:
                conf = "low"
            cap = c.d.max_confidence
            if CONFIDENCES.index(conf) > CONFIDENCES.index(cap):
                conf = cap
            d = c.d
            out.append(PatternMatch(d.id, d.name, d.family, score, rule, pr, conf, cov, margin,
                                    because, against, missing, list(d.mitre), list(d.catalogue)))
        return out

    def match_block(self, views: Sequence[PatternView], proto_block=None) -> list[list[PatternMatch]]:
        return [self.match(v, None if proto_block is None else proto_block[j])
                for j, v in enumerate(views)]

    def rules_of(self, view: PatternView) -> list[tuple[str, float]]:
        """(pattern id, rule) of every applicable pattern (prototype learning)."""
        out = []
        for c in self.comp:
            r = self._eval(c, view, None)
            if r is not None:
                out.append((c.d.id, r[0]))
        return out


# ============================================================================ prototypes

def declared_tokens(d: PatternDef) -> dict[str, float]:
    """The declared prototype's token bag (section 13.4.3)."""
    t: dict[str, float] = {}
    for p in d.require + d.any_of:
        if p.what == "sig":
            t["sig:" + p.arg.split(":", 1)[0]] = t.get("sig:" + p.arg.split(":", 1)[0], 0.0) + 6.0
    for p in d.support:
        if p.what == "sig":
            k = "sig:" + p.arg.split(":", 1)[0]
            t[k] = t.get(k, 0.0) + 4.0 * p.weight
    for p in d.require + d.any_of + d.support:
        if p.what == "ua" and p.arg not in UA_CLASSES:
            t["ua:" + p.arg] = t.get("ua:" + p.arg, 0.0) + 1.0
    if d.timing != "any":
        t["timing:" + d.timing] = t.get("timing:" + d.timing, 0.0) + 1.0
    for tok, w in d.prototype:
        t[tok] = t.get(tok, 0.0) + w
    return t


PROTO_FULL = 0.5          # cosine at which the prototype similarity counts fully


class ProtoSet:
    """Pattern prototypes as a tiny CSR segment (rows = patterns), scored with the store's
    blocked bincount: one block of queries costs one score_block call, not a loop."""

    def __init__(self, ids: Sequence[str], rows: Sequence[dict], learned: Sequence[bool], dim: int):
        self.ids = list(ids)
        self.learned = list(learned)
        self.dim = dim
        self.rows = [dict(r) for r in rows]
        self._seg = None

    @classmethod
    def declared(cls, defs: Sequence[PatternDef], embedder) -> "ProtoSet":
        rows = [embedder.embed_one(declared_tokens(d)) for d in defs]
        return cls([d.id for d in defs], rows, [False] * len(defs), embedder.dim)

    def segment(self):
        if self._seg is None:
            from .store import Segment
            ptr, ind, dat = array("q", [0]), array("i"), array("f")
            for r in self.rows:
                for c in sorted(r):
                    ind.append(int(c))
                    dat.append(float(r[c]))
                ptr.append(len(ind))
            self._seg = Segment.build(ptr, ind, dat, self.dim)
        return self._seg

    def cosine(self, Q) -> "np.ndarray":
        """B x P float32 cosine of query rows (CSR tuple) against every prototype."""
        seg = self.segment()
        S = seg.score_block(*Q)
        return S[:, np.asarray(seg.row_uniq, dtype=np.int64)] if S.shape[1] else \
            np.zeros((len(Q[0]) - 1, len(self.ids)), dtype=np.float32)

    def score(self, Q) -> "np.ndarray":
        """B x P prototype similarity in [0, 1]: min(1, cosine / PROTO_FULL). A session vector
        carries hundreds of route, status and host tokens besides the handful a prototype
        names, so even a perfect member rarely has a cosine above ~0.5 with it; the scale
        makes a typical member's similarity count fully (a documented deviation, 13.4.3)."""
        S = self.cosine(Q)
        return np.minimum(S / np.float32(PROTO_FULL), np.float32(1.0))

    def to_array(self) -> "np.ndarray":
        m = np.zeros((len(self.rows), self.dim), dtype=np.float32)
        for i, r in enumerate(self.rows):
            for c, v in r.items():
                m[i, int(c)] = v
        return m

    @classmethod
    def from_array(cls, ids, m, learned) -> "ProtoSet":
        rows = []
        for i in range(m.shape[0]):
            nz = np.nonzero(m[i])[0]
            rows.append({int(c): float(m[i, c]) for c in nz})
        return cls(ids, rows, learned, m.shape[1])


def learn_prototypes(ps: ProtoSet, sums: dict[str, "np.ndarray"], counts: dict[str, int],
                     cfg: Config) -> ProtoSet:
    """Learned prototypes (13.4.3): for patterns with >= proto_min_members baseline matches at
    rule >= 0.8, the normalised mean of their rows (fixed-point sums, so exact for any split)."""
    from .vectors import normalise
    rows, learned = [], []
    for pid, row, was in zip(ps.ids, ps.rows, ps.learned):
        n = counts.get(pid, 0)
        if n >= cfg.proto_min_members and pid in sums:
            v = sums[pid].astype(np.float64) / float(1 << 24)
            nz = np.nonzero(v)[0]
            rows.append(normalise({int(c): float(v[c]) for c in nz}))
            learned.append(True)
        else:
            rows.append(row)
            learned.append(was)
    return ProtoSet(ps.ids, rows, learned, ps.dim)


# ======================================================================= session summary

SUCCESS_KINDS = ("sensitive_ok", "waf_through_ok", "login_ok", "s5xx_after_attack",
                 "large_response", "upload_ok", "shell_calls", "id_enum_ok", "mutation_through")


def success_flags(agg: "SessionAgg", fp: "Fingerprint") -> tuple[str, ...]:
    kinds = {s.kind for s in fp.signals}
    lok = sum(e.login_ok for e in agg.edges if e.login)
    out = []
    for k, ok in (("sensitive_ok", bool(agg.sensitive_ok)),
                  ("waf_through_ok", agg.waf_through_ok > 0),
                  ("login_ok", lok > 0 and ("credential_stuffing" in kinds or "failure_burst" in kinds)),
                  ("s5xx_after_attack", agg.s5xx_after_attack > 0),
                  ("large_response", "large_response" in kinds),
                  ("upload_ok", bool(agg.uploads)),
                  ("shell_calls", agg.shell_calls > 0),
                  ("id_enum_ok", "id_enumeration" in kinds and any(
                      e.distinct_ids >= 25 and e.ok for e in agg.edges)),
                  ("mutation_through", agg.mutation_through > 0)):
        if ok:
            out.append(k)
    return tuple(out)


def web_stages(agg: "SessionAgg", fp: "Fingerprint") -> dict[str, float]:
    """Kill-chain web stages of a session (first time of each): recon/probe/exploit from the
    MotifAcc stages (post counts as exploit), credential_attack from a failure burst or
    stuffing (the session start stands in for its time)."""
    out: dict[str, float] = {}
    st = agg.stages or {}
    for s in ("recon", "probe", "exploit"):
        if s in st:
            out[s] = float(st[s][0])
    if "post" in st and ("exploit" not in out or float(st["post"][0]) < out["exploit"]):
        out["exploit"] = min(out.get("exploit", float(st["post"][0])), float(st["post"][0]))
    kinds = {s.kind for s in fp.signals}
    if kinds & {"failure_burst", "credential_stuffing", "password_spray"}:
        first = st.get("probe", [agg.start])[0]
        out["credential_attack"] = float(first)
    return out


def summary(agg: "SessionAgg", fp: "Fingerprint", matches: Sequence[PatternMatch],
            cfg: Config, common: frozenset = frozenset()) -> dict:
    """Everything the parent needs about one session for campaigns and the report, compact:
    built for candidates (an attack/abuse match or a severity >= 2 signal) only."""
    top = matches[0] if matches else None
    top_attack = next((m for m in matches if m.family in ("attack", "abuse")), None)
    sigs = sorted(fp.signals, key=lambda s: (-s.severity, s.kind))
    # the campaign signature's P never comes from a CISA indicator match: indicator ids never
    # link campaigns on their own (DESIGN.md 26.5), so the cisa_ioc signal and the
    # cisa_artex_ioc pattern are skipped here (sig_attack)
    strongest = next((s.kind for s in sigs if s.severity >= 2 and s.kind != "cisa_ioc"), "")
    sig_att = sig_attack(matches)
    shape = (fp.features or {}).get("timing") or timing_shape(agg, cfg)
    motif = next((m[0] for m in agg.motifs if m[0] not in common), "-")
    uas = sorted(((n, f) for f, n in agg.ua_families.items() if f != OTHER), key=lambda t: (-t[0], t[1]))
    ua = uas[0][1] if uas else "-"
    from .config import is_browser
    ua = "browser" if is_browser(ua) else ua
    ja4 = min(((-n, j) for j, n in agg.ja4s.items() if j != OTHER), default=(0, "-"))[1]
    hosts = sorted(((n, h) for h, n in agg.hosts.items() if h != OTHER), key=lambda t: (-t[0], t[1]))
    host = hosts[0][1] if hosts else "-"
    if agg.kind == "net" and agg.targets:
        host = min(agg.targets.items(), key=lambda kv: (-kv[1], kv[0]))[0]
    sig = {"P": sig_att.id if sig_att and sig_att.score >= cfg.campaign_min_score
           else (f"anom:{strongest}" if strongest else "-"),
           "M": motif, "U": ua, "J": ja4, "T": timing_token(agg, shape), "H": host}
    ips = sorted(agg.ips, key=lambda k: (-agg.ips[k], k))
    return {"top": (top.id, top.family, top.score, top.confidence) if top else None,
            "attack": (top_attack.id, top_attack.score, top_attack.confidence)
            if top_attack else None,
            "sig": sig, "maxsev": max((s.severity for s in fp.signals), default=0),
            "strongest": strongest,
            "success": success_flags(agg, fp), "hosts": [h for _n, h in hosts[:5]],
            "categories": dict(sorted(agg.categories.items())),
            "ips": [i for i in ips if i != OTHER][:8],
            "nets": sorted(n for n in agg.nets if n != OTHER)[:8],
            "stages": web_stages(agg, fp), "requests": agg.requests,
            "origins": list(getattr(agg, "origins", ()) or ()),
            "kinds": sorted({s.kind for s in fp.signals}),
            **({"cisa": agg.cisa} if getattr(agg, "cisa", None) else {})}


def day_of(ts: float) -> str:
    from datetime import datetime, timezone
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%d")


def anomaly_fields(agg_d: dict, matches: Sequence[PatternMatch], cfg: Config) -> dict:
    """Per-anomaly pattern fields from a fingerprint spill dict (section 14)."""
    feats = agg_d.get("features", {})
    return {"matched_patterns": [m.to_dict() if hasattr(m, "to_dict") else m for m in matches],
            "timing": {"shape": feats.get("timing", ""), "think_p50": feats.get("think_p50", 0.0),
                       "period_s": feats.get("period_s", 0.0), "jitter_s": feats.get("jitter_s", 0.0)},
            "stages": feats.get("stages", {})}


# ============================================================================ pattern state

@dataclass
class PatternState:
    library_version: str = LIBRARY_VERSION
    prototypes: "np.ndarray | None" = None
    proto_ids: list[str] = field(default_factory=list)
    proto_learned: list[bool] = field(default_factory=list)
    archetypes: list = field(default_factory=list)
    centres: "np.ndarray | None" = None
    days: list[str] = field(default_factory=list)
    arch_hll: "np.ndarray | None" = None
    arch_keys_hll: "np.ndarray | None" = None
    motif_cms: object | None = None
    motif_common: frozenset = frozenset()
    campaigns: dict = field(default_factory=dict)
    campaign_keys: dict = field(default_factory=dict)
    campaign_hll: dict = field(default_factory=dict)
    extras_profile: dict = field(default_factory=dict)
    library: tuple = ()

    def protoset(self, defs: Sequence[PatternDef], embedder) -> ProtoSet:
        """Stored prototypes for the library's ids; declared ones for ids not stored."""
        decl = ProtoSet.declared(defs, embedder)
        if self.prototypes is None or not self.proto_ids:
            return decl
        stored = ProtoSet.from_array(self.proto_ids, self.prototypes, self.proto_learned)
        pos = {pid: i for i, pid in enumerate(stored.ids)}
        rows, learned = [], []
        for pid, row in zip(decl.ids, decl.rows):
            if pid in pos and stored.learned[pos[pid]]:
                rows.append(stored.rows[pos[pid]])
                learned.append(True)
            else:
                rows.append(row)
                learned.append(False)
        return ProtoSet(decl.ids, rows, learned, decl.dim)

    def save(self, d: Path) -> None:
        d = Path(d)
        d.mkdir(parents=True, exist_ok=True)
        lib = self.library or LIBRARY
        _write_json(d / "library.json", {"version": library_version(lib),
                                         "patterns": [p.to_dict() for p in lib]}, gz=False)
        if self.prototypes is not None:
            np.save(d / "prototypes.npy", np.asarray(self.prototypes, dtype=np.float32))
            _write_json(d / "prototypes.json", {"ids": self.proto_ids,
                                                "learned": self.proto_learned}, gz=False)
        if self.centres is not None:
            np.save(d / "centroids.npy", np.asarray(self.centres, dtype=np.float32))
        _write_json(d / "archetypes.json.gz", [asdict(a) for a in self.archetypes])
        _write_json(d / "arch_days.json.gz", self.days)
        if self.arch_hll is not None:
            np.save(d / "arch_hll.npy", self.arch_hll)
            np.save(d / "arch_keys_hll.npy", self.arch_keys_hll)
        if self.motif_cms is not None:
            np.save(d / "motif_cms.npy", self.motif_cms.table)
        _write_json(d / "motif_common.json.gz", sorted(self.motif_common))
        from .campaigns import campaign_to_dict
        lines = "".join(json.dumps(campaign_to_dict(self.campaigns[k]), sort_keys=True,
                                   separators=(",", ":"), ensure_ascii=False) + "\n"
                        for k in sorted(self.campaigns))
        with gzip.GzipFile(d / "campaigns.jsonl.gz", "wb", compresslevel=GZ_LEVEL,
                           mtime=0) as fp:
            fp.write(lines.encode("utf-8"))
        _write_json(d / "campaign_keys.json.gz", dict(sorted(self.campaign_keys.items())))
        hk = sorted(self.campaign_hll)
        if hk:
            np.save(d / "campaign_hll.npy", np.stack([np.frombuffer(bytes(self.campaign_hll[k]),
                                                                    dtype=np.uint8) for k in hk]))
        _write_json(d / "campaign_hll_keys.json.gz", hk)
        _write_json(d / "extras_profile.json.gz", self.extras_profile)

    @classmethod
    def load(cls, d: Path, cfg: Config | None = None) -> "PatternState":
        """A state without patterns/ (or with missing files) loads with empty layers."""
        d = Path(d)
        st = cls()
        if not d.exists():
            return st
        lib = _read_json(d / "library.json")
        if lib:
            st.library_version = lib.get("version", LIBRARY_VERSION)
        if (d / "prototypes.npy").exists():
            st.prototypes = np.load(d / "prototypes.npy")
            pj = _read_json(d / "prototypes.json") or {}
            st.proto_ids = list(pj.get("ids", ()))
            st.proto_learned = [bool(x) for x in pj.get("learned", ())]
        if (d / "centroids.npy").exists():
            st.centres = np.load(d / "centroids.npy")
        from .archetypes import Archetype
        st.archetypes = [Archetype(**a) for a in (_read_json(d / "archetypes.json.gz") or ())]
        st.days = list(_read_json(d / "arch_days.json.gz") or ())
        if (d / "arch_hll.npy").exists():
            st.arch_hll = np.load(d / "arch_hll.npy")
            st.arch_keys_hll = np.load(d / "arch_keys_hll.npy")
        if (d / "motif_cms.npy").exists():
            from .sketch import CountMin
            t = np.load(d / "motif_cms.npy")
            cm = CountMin(t.shape[1], t.shape[0], str(t.dtype))
            cm.table = t
            st.motif_cms = cm
        st.motif_common = frozenset(_read_json(d / "motif_common.json.gz") or ())
        from .campaigns import campaign_from_dict
        p = d / "campaigns.jsonl.gz"
        if p.exists():
            with gzip.open(p, "rt", encoding="utf-8") as fp:
                for line in fp:
                    if line.strip():
                        c = campaign_from_dict(json.loads(line))
                        st.campaigns[c.id] = c
        st.campaign_keys = dict(_read_json(d / "campaign_keys.json.gz") or {})
        hk = _read_json(d / "campaign_hll_keys.json.gz") or []
        if hk and (d / "campaign_hll.npy").exists():
            m = np.load(d / "campaign_hll.npy")
            st.campaign_hll = {k: bytearray(m[i].tobytes()) for i, k in enumerate(hk)}
        st.extras_profile = dict(_read_json(d / "extras_profile.json.gz") or {})
        return st


def _write_json(p: Path, obj, gz: bool = True) -> None:
    b = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    if str(p).endswith(".gz") and gz:
        with gzip.GzipFile(p, "wb", compresslevel=GZ_LEVEL, mtime=0) as fp:
            fp.write(b)
    else:
        p.write_bytes(b)


def _read_json(p: Path):
    if not p.exists():
        return None
    if str(p).endswith(".gz"):
        with gzip.open(p, "rt", encoding="utf-8") as fp:
            return json.load(fp)
    return json.loads(p.read_text(encoding="utf-8"))


# ======================================================================== CLI (section 19)

def _cfg_of(args) -> Config:
    cfg = Config()
    if getattr(args, "pattern_file", None):
        cfg.pattern_file = args.pattern_file
    return cfg


def cli_list(args) -> int:
    defs = load_library(_cfg_of(args))
    if args.json:
        print(json.dumps({"version": library_version(defs), "patterns": [d.to_dict() for d in defs]},
                         indent=1, sort_keys=True))
        return 0
    print(f"pattern library {library_version(defs)} ({len(defs)} patterns)")
    for d in defs:
        print(f"  {d.id:<26} {d.family:<7} {','.join(d.kinds):<16} {d.name}")
        if d.mitre:
            print(f"  {'':<26} MITRE {'; '.join(m.split(' ', 1)[0] for m in d.mitre)}"
                  + (f"  catalogue {', '.join(d.catalogue)}" if d.catalogue else ""))
    return 0


def _load_report(path: str) -> dict:
    with open(path, encoding="utf-8") as fp:
        return json.load(fp)


def cli_show(args) -> int:
    if args.report:
        rep = _load_report(args.report)
        out = {k: rep.get(k) for k in ("patterns", "archetypes", "emerging", "vanished", "drift",
                                       "motifs", "campaigns", "extras_unlinked") if k in rep}
    elif args.state:
        from .engine import State
        st = State.load(Path(args.state))
        ps = st.patterns or PatternState()
        from .campaigns import campaign_to_dict
        out = {"archetypes": [asdict(a) for a in ps.archetypes],
               "campaigns": [campaign_to_dict(ps.campaigns[k]) for k in sorted(ps.campaigns)],
               "motifs": {"common": sorted(ps.motif_common)}, "days": ps.days}
    else:
        raise ValueError("patterns show needs --state DIR or --report FILE")
    wanted = [k for k in ("archetypes", "emerging", "campaigns", "motifs") if getattr(args, k, False)]
    if wanted:
        out = {k: v for k, v in out.items() if k in wanted or (k == "vanished" and "emerging" in wanted)}
    if args.campaign:
        out = {"campaigns": [c for c in out.get("campaigns") or () if c.get("id") == args.campaign]}
    if args.json:
        print(json.dumps(out, indent=1, sort_keys=True))
        return 0
    for c in out.get("campaigns") or ():
        print(f"Campaign {c['id']} [{c.get('status')}] patterns={c.get('patterns')} "
              f"days={len(c.get('days') or ())} sessions={c.get('sessions')} "
              f"networks={c.get('networks')} adaptive={c.get('agentic', False)}")
        kc = c.get("kill_chain")
        if kc:
            t0 = min(kc["stages"].values()) if kc.get("stages") else 0
            for s, t in sorted(kc.get("stages", {}).items(), key=lambda kv: kv[1]):
                print(f"    {s:<18} +{t - t0:>7.0f}s")
            print(f"    full_chain={kc.get('full_chain')} observed={kc.get('full_chain_observed')} "
                  f"inferred={kc.get('full_chain_inferred')} machine_speed={kc.get('machine_speed')} "
                  f"missing_sources={kc.get('missing_sources')}")
    for a in out.get("archetypes") or ():
        print(f"Archetype {a['id']} size={a.get('size')} pattern={a.get('pattern')} "
              f"status={a.get('status', '')} label={', '.join(a.get('label') or ())}")
    for e in out.get("emerging") or ():
        print(f"Emerging {e['id']} sessions={e.get('sessions')} label={', '.join(e.get('label') or ())}")
    for v in out.get("vanished") or ():
        print(f"Vanished {v['id']} expected={v.get('expected')} observed={v.get('observed')}")
    m = out.get("motifs") or {}
    for x in m.get("shared") or ():
        print(f"Shared motif {x['motif']} cluster_keys={x.get('cluster_keys')} sessions={x.get('sessions')}")
    return 0


def cli_explain(args) -> int:
    if not args.report or not args.session:
        raise ValueError("patterns explain needs --report FILE and --session ID")
    rep = _load_report(args.report)
    rows = list(rep.get("results") or ()) + list(rep.get("anomalies") or ())
    row = next((r for r in rows if r.get("session_id") == args.session), None)
    if row is None:
        raise ValueError(f"{args.session}: not in the report (use detect --detail for every session)")
    pv = row.get("pattern_view")
    cfg = _cfg_of(args)
    defs = load_library(cfg)
    if pv:
        v = view_from_features(pv, row)
        m = Matcher(defs, cfg)
        res = m.match(v, None, gated=False, keep_all=True)
        names = {x.id for x in res}
        if args.json:
            print(json.dumps([x.to_dict() for x in res], indent=1))
            return 0
        for x in res:
            print(f"{x.id:<26} rule={x.rule:.3f} confidence={x.confidence}")
            for b in x.because:
                print(f"    + {b}")
            for b in x.against:
                print(f"    - {b}")
            for b in x.missing:
                print(f"    ? {b}")
        for d in defs:
            if d.id not in names:
                print(f"{d.id:<26} does not apply (kind, required or any-of predicates fail)")
        return 0
    for x in row.get("matched_patterns") or ():
        print(f"{x['id']:<26} score={x['score']} confidence={x['confidence']}")
        for b in x.get("because", ()):
            print(f"    + {b}")
    for d in defs:
        print(f"{d.id:<26} (no pattern_view in the report: run detect --detail to score every pattern)")
    return 0


def view_from_features(pv: dict, row: dict) -> PatternView:
    """A PatternView rebuilt from a report row (results[].pattern_view + signals)."""
    feats = array("d", (float(pv.get(n, 0.0)) for n in PATTERN_FEATURES))
    sigbits, sev, tags = 0, bytearray(len(SIGNAL_KINDS)), set()
    for s in row.get("signals") or ():
        i = SIG_IDX.get(s.get("kind"))
        if i is None:
            continue
        sigbits |= 1 << i
        sev[i] = max(sev[i], int(s.get("severity", 1)))
        for t in s.get("tags") or ():
            tags.add(f"{s['kind']}:{t}")
    uab = int(pv.get("_ua", 0))
    for fam in (row.get("features") or {}).get("ua_families", {}) or ():
        uab |= ua_classes(fam)
    if any(s.get("kind") == "agent_ua" for s in row.get("signals") or ()):
        uab |= UA_CLASS_BIT["agent"]
    timing = (row.get("timing") or {}).get("shape", "") or (row.get("features") or {}).get("timing", "")
    st = row.get("stages") or {}
    motifs = tuple(m.get("motif") for m in row.get("motifs") or () if m.get("kind") == "class")
    return PatternView(feats, sigbits, sev, frozenset(tags), uab, motifs, timing,
                       tuple(1 if s in st else 0 for s in STAGES), row.get("kind", "ip"),
                       int(pv.get("_obs", OBS_WAF | OBS_LOGIN | OBS_APIM)))


def cli_refit(args) -> int:
    if not args.state:
        raise ValueError("patterns refit needs --state DIR")
    from .engine import State, refit_archetypes
    st = State.load(Path(args.state))
    if args.k:
        st.cfg.archetype_k = int(args.k)
    n = refit_archetypes(st)
    v = st.save(Path(args.state))
    print(f"refitted {n} archetypes; state v{v:04d}")
    return 0


def cli_export(args) -> int:
    if not args.state or not args.out:
        raise ValueError("patterns export needs --state DIR and --out DIR")
    from .engine import State
    st = State.load(Path(args.state))
    ps = st.patterns or PatternState()
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    defs = load_library(st.cfg)
    _write_json(out / "library.json", {"version": library_version(defs),
                                       "patterns": [d.to_dict() for d in defs]}, gz=False)
    prot = ps.protoset(defs, st.embedder)
    np.save(out / "prototypes.npy", prot.to_array())
    _write_json(out / "prototypes.json", {"ids": prot.ids, "learned": prot.learned}, gz=False)
    if ps.centres is not None:
        np.save(out / "centroids.npy", np.asarray(ps.centres, dtype=np.float32))
    _write_json(out / "archetypes.json", [asdict(a) for a in ps.archetypes], gz=False)
    print(f"exported the library, {len(prot.ids)} prototypes and {len(ps.archetypes)} archetypes "
          f"to {out}")
    return 0


def cluster_net(entity: str, cfg: Config) -> str:
    """The /24 of an ip: entity (campaign networks), the entity otherwise."""
    if entity.startswith("ip:"):
        return subnet_of(entity[3:].split("|", 1)[0], cfg.net_prefix_v4, cfg.net_prefix_v6)
    if entity.startswith("net:"):
        return entity[4:]
    return entity
