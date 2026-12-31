"""The execution-label rule table (DESIGN.md 13.14, classification section D) as **data**.

``webprint.classify`` and its twin ``splunk/ui/src/engine/classify.js`` interpret this table;
``python -m webprint.jsexport`` writes it to ``generated/classify_rules.json`` (checked by
``test_generated_files_current``), so both engines read the very same items, weights,
thresholds and templates.

An *item* is one piece of evidence for (or, ``contra``, against) one label, in one group. A
label takes the **max** weight of its positive items per group (no double counting) and the
max of its contra items per group; ``S = P - C`` and ``g`` is the number of positive groups.

A test is a small expression over the session's input view ``F`` (its features plus a few
derived keys, built by ``classify.inputs``):

* ``{"f": key, "op": op, "v": value}`` or ``{"f": key, "op": op, "cfg": name}`` (the value
  from the Config); op is one of ``>= <= > < == in``. A missing or null value makes the test
  null ("not measured"), never false;
* ``{"sig": kind}`` / ``{"sig": kind, "tag": tag}``: the session has the signal (with the tag);
* ``{"sigs": [kinds]}``: any of the signals;
* ``{"all": [tests]}`` / ``{"any": [tests]}``: false wins over null in ``all``, true wins over
  null in ``any``.

An item whose test is null goes to the label's ``missing`` with the reason of its first null
field (``MISSING_REASON``), unless the item says ``"null": "false"`` (the value is null because
the event never happened, e.g. no rate limit was met, which is not missing telemetry).

Claims (``src: "claim"``: the user agent, the referer) carry weight 1 at most and never assert
a label alone; nothing written by the client is ever AI evidence (``CLAIM_NOTE``).
"""
from __future__ import annotations

RULES_VERSION = 4          # 4: a_payload_var, a_x_template, the P-or-S slot (design 0.1.7)

LABELS = ("interactive", "scripted", "adaptive", "ai_suspected", "ai_confirmed")
BEHAVIOUR = ("adaptive", "scripted", "interactive")       # the execution phrase, in this order
PRIMARY_ORDER = ("ai_confirmed", "ai_suspected", "adaptive", "scripted", "interactive")
PRIMARIES = ("interactive", "scripted", "adaptive", "ai_suspected", "ai_confirmed", "mixed",
             "unknown")
CONFIDENCE = ("low", "medium", "high")
TIERS = ("high", "medium", "low", "none")                 # attack tiers (matrix rows)
MATRIX_COLS = ("adaptive", "scripted", "interactive", "mixed", "unknown", "ai_suspected",
               "ai_confirmed")
OUTCOMES = ("attempted", "indicated", "confirmed")
AI_STATES = ("unconfirmed", "suspected", "confirmed")
UNKNOWN_REASONS = ("insufficient_requests", "status_unknown", "insufficient_telemetry",
                   "conflicting", "older_aggregate", "no_label")
GROUPS = ("timing", "volume", "discovery", "concurrency", "sequence", "schedule", "navigation",
          "client", "adaptation", "recovery", "progression", "challenge")
# groups that alone never assert scripted (client-written claims)
CLAIM_GROUPS = ("client", "navigation")
# groups whose weight is at most 2 with 1 s timestamps (C.13)
COARSE_GROUPS = ("timing", "concurrency")
COARSE_MAX_W = 2

# Why an input is null (the first null field of an item names it)
MISSING_REASON = {
    "gap_cv": "few_gaps", "gap_n": "few_gaps", "zero_gap_share": "few_gaps",
    "conc_max": "no_latency", "conc_share": "no_latency",
    "ref_self_share": "no_referer", "ref_none_share": "no_referer",
    "static_share": "not_measured", "timing": "not_measured", "idle_n": "not_measured",
    "r60_max": "older_aggregate", "burst_share": "older_aggregate",
    "disc_rate": "older_aggregate", "routes_window": "not_measured",
    "new_routes_60_max": "older_aggregate", "ua_browser": "older_aggregate",
    "browser_inconsistent": "older_aggregate",
}
MISSING_DEFAULT = "not_measured"

# The signals of the attack axis (E.1 tier with basis "signals"). Novelty, tempo, bot
# classification and the client's own user-agent family are not attack indicators by themselves.
ATTACK_SIGNALS = (
    "adaptive_mutation", "agent_ua", "api_key_guessing", "aspnet_probe", "backend_errors",
    "cache_bust", "cisa_ioc", "credential_stuffing", "distributed_scan", "distributed_stuffing",
    "failure_burst", "host_sweep", "id_enumeration", "ip_churn_key", "large_upload",
    "origin_bypass", "path_enumeration", "payload_pattern", "quota_exhaustion", "request_flood",
    "scanner_ua", "sensitive_route_probe", "sni_mismatch", "stage_progression", "threat_intel_ip",
    "tls_downgrade", "token_abuse", "unusual_method", "waf_attack", "waf_bypass_success",
    "waf_rule_family_spread", "waf_then_success", "xff_mismatch",
)
# Client-written user-agent claims: attack indicators, but alone they give at most a low tier
# (severity counted as 1); they are never the evidence for a high or medium attack tier.
CLAIM_ATTACK_SIGNALS = ("agent_ua", "scanner_ua")
ATTACK_FAMILIES = ("attack", "abuse")
VERDICT_TIER = {"likely_malicious": "high", "suspicious": "medium", "benign": "low"}

_T = {"f": "timing", "op": "in", "v": ["periodic", "machine"]}
_CV_LOW = {"all": [{"f": "gap_cv", "op": "<=", "cfg": "cv_machine"},
                   {"f": "gap_n", "op": ">=", "v": 20},
                   {"any": [{"f": "res", "op": "==", "v": "ms"},
                            {"f": "zero_gap_share", "op": "<=", "v": 0.5}]}]}
_S_SHAPE = {"any": [_T, {"sig": "periodic_beacon"}]}
_CV_HIGH = {"f": "gap_cv", "op": ">=", "cfg": "cv_human"}
_I_SHAPE = {"all": [{"f": "timing", "op": "==", "v": "interactive"},
                    {"f": "idle_n", "op": ">=", "v": 1}]}


def _i(id_, label, group, w, test, text, src="observed", contra=False, null="missing"):
    return {"id": id_, "label": label, "group": group, "w": w, "test": test, "text": text,
            "src": src, "contra": contra, "null": null}


ITEMS = (
    # --- timing
    _i("i_cv_high", "interactive", "timing", 3, _CV_HIGH,
       "irregular timing: gap CV {gap_cv} (at least {=cv_human})"),
    _i("i_shape", "interactive", "timing", 2, _I_SHAPE,
       "interactive timing shape with {idle_n} idle period(s)"),
    _i("s_cv_low", "scripted", "timing", 3, _CV_LOW,
       "machine-regular timing: gap CV {gap_cv} (at most {=cv_machine}) over {gap_n} gaps"),
    _i("s_shape", "scripted", "timing", 3, _S_SHAPE,
       "periodic or machine timing shape ({timing})"),
    _i("i_x_timing", "interactive", "timing", 2, {"any": [_CV_LOW, _S_SHAPE]},
       "scripted timing also seen ({timing}, gap CV {gap_cv})", contra=True, null="false"),
    _i("s_x_timing", "scripted", "timing", 2, {"any": [_CV_HIGH, _I_SHAPE]},
       "human-like timing also seen ({timing}, gap CV {gap_cv})", contra=True, null="false"),
    # --- volume
    _i("i_low_rate", "interactive", "volume", 1, {"f": "r60_max", "op": "<=", "v": 30},
       "low request rate: at most {r60_max} requests in any minute"),
    _i("s_rate", "scripted", "volume", 2, {"f": "r60_max", "op": ">=", "cfg": "thr_r60"},
       "high request rate: {r60_max} requests in one minute (at least {=thr_r60})"),
    _i("s_bursts", "scripted", "volume", 2, {"f": "burst_share", "op": ">=", "v": 0.5},
       "share of requests in sub-second bursts: {burst_share}"),
    # --- discovery
    _i("i_slow_disc", "interactive", "discovery", 2,
       {"all": [{"f": "disc_rate", "op": "<=", "v": 6},
                {"f": "routes_window", "op": "<", "v": 30}]},
       "slow route discovery: {disc_rate} new routes per active minute"),
    _i("s_new_routes", "scripted", "discovery", 3,
       {"f": "new_routes_60_max", "op": ">=", "cfg": "thr_disc"},
       "{new_routes_60_max} new routes in one minute (at least {=thr_disc})"),
    _i("s_ids", "scripted", "discovery", 3, {"sig": "id_enumeration", "tag": "monotonic"},
       "object ids enumerated in increasing order"),
    _i("s_enum", "scripted", "discovery", 2,
       {"sigs": ["path_enumeration", "host_sweep", "machine_speed_crawl", "distributed_scan"]},
       "path or host enumeration at machine speed"),
    # --- concurrency
    _i("i_serial", "interactive", "concurrency", 1, {"f": "conc_max", "op": "<=", "v": 2},
       "at most {conc_max} requests in flight at once"),
    _i("s_parallel", "scripted", "concurrency", 3,
       {"all": [{"f": "conc_max", "op": ">=", "cfg": "thr_conc"},
                {"f": "conc_share", "op": ">=", "v": 0.3}]},
       "{conc_max} requests in flight at once; share overlapping another: {conc_share}"),
    # --- sequence (cross-session)
    _i("s_cluster", "scripted", "sequence", 2, {"f": "cluster_nets", "op": ">=", "v": 2},
       "near-identical sessions from {cluster_nets} networks", null="false"),
    # --- navigation (client claims)
    _i("i_ref_self", "interactive", "navigation", 1,
       {"f": "ref_self_share", "op": ">=", "v": 0.5},
       "share of requests with a same-site referer: {ref_self_share} (client claim)",
       src="claim"),
    _i("i_static", "interactive", "navigation", 1, {"f": "static_share", "op": ">=", "v": 0.05},
       "share of static-asset requests: {static_share}"),
    _i("s_no_ref", "scripted", "navigation", 1, {"f": "ref_none_share", "op": ">=", "v": 0.9},
       "share of requests with no referer: {ref_none_share} (client claim)", src="claim"),
    _i("s_no_static", "scripted", "navigation", 1, {"f": "static_share", "op": "==", "v": 0},
       "no static assets loaded"),
    # --- client
    _i("i_browser", "interactive", "client", 1,
       {"all": [{"f": "ua_browser", "op": "==", "v": True},
                {"f": "browser_inconsistent", "op": "==", "v": False}]},
       "browser user agent, consistent with browser behaviour (client claim)", src="claim"),
    _i("s_ua", "scripted", "client", 1, {"sigs": ["scripted_client", "scanner_ua", "agent_ua"]},
       "scripted, scanner or agent-framework user agent (client claim)", src="claim"),
    _i("s_fake_browser", "scripted", "client", 2,
       {"f": "browser_inconsistent", "op": "==", "v": True},
       "browser user agent without browser behaviour (no assets, no referer, HTTP/1.0 or old TLS)"),
    # --- adaptation (response-conditioned behaviour)
    _i("a_rca1", "adaptive", "adaptation", 2, {"f": "rca_classes", "op": ">=", "v": 1},
       "the next request depends on the response class ({rca_classes} class(es), dependence "
       "{rca_dep_max})", null="false"),
    _i("a_rca2", "adaptive", "adaptation", 3, {"f": "rca_classes", "op": ">=", "v": 2},
       "different reactions to {rca_classes} response classes", null="false"),
    _i("a_branch", "adaptive", "adaptation", 2, {"f": "rca_branching", "op": ">=", "v": 2},
       "{rca_branching} distinct dominant reactions (response-specific branching)", null="false"),
    _i("a_mutation", "adaptive", "adaptation", 2, {"sig": "adaptive_mutation"},
       "blocked requests retried with mutations"),
    _i("a_x_fixed", "adaptive", "adaptation", 1, {"f": "rca_fixed_all", "op": "==", "v": True},
       "every failure class gets one fixed reaction (a fixed retry rule)", contra=True,
       null="false"),
    # payload structure, S (design 0.1.7 section 5.3 with R21): the conditioned "fired" only
    _i("a_payload_var", "adaptive", "adaptation", 2,
       {"f": "pv_state", "op": "==", "v": "fired"},
       "varied payload structure over {pv_n} attack requests ({pv_distinct} shapes); "
       "observed, not proof", null="false"),
    _i("a_x_template", "adaptive", "adaptation", 1,
       {"f": "pv_state", "op": "==", "v": "contra:template"},
       "attack payloads follow one template ({pv_n} requests, {pv_distinct} shapes)",
       contra=True, null="false"),
    # --- recovery
    _i("a_rec1", "adaptive", "recovery", 2, {"f": "recover_classes", "op": ">=", "v": 1},
       "recovered from {recover_classes} failure class(es) on the same route family",
       null="false"),
    _i("a_rec2", "adaptive", "recovery", 3, {"f": "recover_classes", "op": ">=", "v": 2},
       "recovered from {recover_classes} different failure classes", null="false"),
    _i("a_through", "adaptive", "recovery", 2,
       {"all": [{"sig": "waf_then_success"}, {"sig": "adaptive_mutation", "tag": "through"}]},
       "blocked, then a mutated request got through (status-inferred)"),
    # --- progression
    _i("s_fast", "scripted", "progression", 2, {"sig": "stage_progression", "tag": "fast"},
       "attack stages progressed at machine speed"),
    _i("a_stages", "adaptive", "progression", 2, {"sig": "stage_progression"},
       "recon, probe and exploit stages in order"),
    # --- challenge and limit response
    _i("i_backoff", "interactive", "challenge", 1,
       {"f": "post_limit", "op": "in", "v": ["pause", "abandon"]},
       "paused or stopped after a {limit_kind} ({post_limit})", null="false"),
    _i("s_persist", "scripted", "challenge", 2, {"f": "post_limit", "op": "==", "v": "persist"},
       "kept retrying after a {limit_kind}", null="false"),
    _i("a_slow", "adaptive", "challenge", 2, {"f": "post_limit", "op": "==", "v": "slow"},
       "slowed down after a {limit_kind}", null="false"),
)

# Label requirements and confidence thresholds: [confidence, min S, min g]
LEVELS = {
    "interactive": [["low", 3, 2], ["medium", 5, 3]],
    "scripted": [["low", 3, 1], ["medium", 4, 2], ["high", 6, 3]],
    "adaptive": [["low", 0, 0], ["medium", 5, 0], ["high", 7, 0]],
}
# adaptive high also needs these (with m the active requests)
ADAPTIVE_HIGH = {"rca_classes": 2, "recover_classes": 2, "active_requests": 50}
ADAPTIVE_GROUPS = ("recovery", "progression", "challenge")   # one of them, besides adaptation
MAX_CONFIDENCE = {"interactive": "medium", "ai_suspected": "medium"}

CAVEAT = {
    "interactive": "automation can imitate human pacing; no browser telemetry",
    "scripted": "may have been written or run with AI help; web logs cannot tell",
    "adaptive": "conventional scanners can also adapt; not evidence of AI",
    "ai_suspected": "behaviour alone supports only low confidence; corroboration is indirect; "
                    "reaction timing and rephrasing are consistent with a model in the loop but "
                    "also with a careful human or a well-built tool",
    "ai_confirmed": "shows the tool was present; does not prove the whole activity was "
                    "autonomous",
}
NAME = {
    "interactive": "Likely interactive human activity",
    "scripted": "Likely scripted automation",
    "adaptive": "Adaptive automation",
    "ai_suspected": "Suspected AI-assisted activity",
    "ai_confirmed": "Confirmed AI tooling involvement",
    "mixed": "Mixed execution indicators",
    "unknown": "Undetermined execution",
}
UNKNOWN_TEXT = {
    "insufficient_requests": "too few requests",
    "status_unknown": "most responses have no status",
    "insufficient_telemetry": "telemetry too incomplete",
    "conflicting": "conflicting indicators",
    "older_aggregate": "aggregate from an older engine",
    "no_label": "no label reached low confidence",
}
# AI corroborators (never client-written): id -> text
CORROBORATOR = {
    "intel": "CISA-listed address on the direct peer",
    "ja4": "CISA-listed TLS fingerprint (JA4), not common in the run",
    "campaign": "AI tooling recorded on the campaign by host telemetry",
    "analyst": "analyst label",
}
# The reaction-to-failures family (DESIGN.md 30): never a corroborator (not counted in k). In
# mode "raise" (the default) a fired family alone gives ai_suspected at low (behaviour only,
# never above REACT_ALONE_MAX) and raises a corroborated low to medium; "strict" only raises
# (no label from the family alone); "off" does nothing. It is listed under `because` with
# REACT_TEXT (with corroborators) or REACT_ALONE_TEXT (alone)
REACTION_MODES = ("raise", "strict", "off")
REACT_ALONE_MAX = "low"
REACT_TEXT = ("failure-conditioned reaction pattern: {signals}; observed behaviour, "
              "not proof")
REACT_ALONE_TEXT = ("failure-conditioned reaction pattern: {signals}; behaviour only, "
                    "observed, not proof")
REACT_NAMES = {"think": "pause after failures", "rephrase": "rephrased after blocks",
               "follow": "new parameter after errors",
               "payload": "varied payload structure after errors"}
# host evidence of AI tooling: CISA categories that name the tool on a host, and their weight
TOOLING_HIGH = ("hash", "cmdline")
TOOLING_MEDIUM = ("file",)
# the sources whose CISA hits are host telemetry (cisa host_sources): the only campaign tooling
TOOLING_SOURCES = ("mde_proc",)
CLAIM_NOTE = "client-written; not attribution evidence"
CLAIMS_MAX = 8
EVIDENCE_MAX = 12
BECAUSE_MAX = 12
# CISA categories whose hits are client-written (cisa.CLAIM_CATEGORIES)
CISA_CLAIM_CATEGORIES = ("string", "tool", "ua")

TEMPLATES = {
    "attack": {"high": "High-confidence attack", "medium": "Possible attack",
               "low": "Low-confidence attack indicators", "none": "No attack indicators"},
    "exec": {"adaptive": "by automation with adaptive behaviour",
             "scripted": "by scripted automation",
             "interactive": "with human-like (interactive) pacing",
             "mixed": "with mixed execution indicators",
             "unknown": "with undetermined execution ({reason})"},
    # the spec's own sentence for this cell (DESIGN.md 13.14, K.1)
    "special": {"high|adaptive": "High-confidence automated attack with adaptive behaviour"},
    "ai": {"ai_confirmed": "AI tooling recorded by {source} ({ids}); autonomy of the whole "
                           "activity unconfirmed",
           "ai_suspected": "AI assistance suspected ({confidence}: {corroborators})",
           "none": "AI involvement unconfirmed"},
    "sentence": "{attack} {exec}; {ai}.",
}

# The packed per-session form (_Live.cls, a 32-bit int; K.5): bit offsets and widths.
# confidence of each label (2 bits each, 0 = absent), primary, attack tier, basis, outcome,
# AI state, unknown reason (0 = none), tc (0-100, 127 = null).
PACK = {"conf": 0, "primary": 10, "tier": 13, "basis": 15, "outcome": 16, "ai": 18,
        "reason": 20, "tc": 23}
TC_NULL = 127

# The wording lint of H.5 (tests/test_wording.py reads it from here). Written with [ ] and
# (?:) so this source line does not match itself.
WORDING_LINT = (r"AI-agent(?:ic|[ ](?:tempo|user agent|attack|kill chain))|autonomous[ ]AI attack|"
                r"behaviour of an[ ]AI attack agent|look[ ]agentic|"
                r"[Aa]gentic[ ](?:tempo|attacks?|operations|\(machine)")
# The phrases a model summary may not use to attribute AI when the classification has no AI
# tier (D.5): the wording lint plus common attribution phrasing, matched case-insensitively
# with ASCII-only word boundaries and case folding (re.ASCII in Python; no u flag in JS), so
# both engines give the same answer on any text. The summary is never rewritten.
_AI = r"(?:AI|LLMs?|GPT|ChatGPT|(?:large )?language models?)"
LLM_ATTRIBUTION = (WORDING_LINT + "|"
                   r"\b(?:AI|LLM)[- ](?:agent|agents|agentic|driven|powered|generated|operated|"
                   r"orchestrated|assisted|controlled|attack|attacks|attacker|attackers|bot|bots)\b|"
                   r"\bautonomous (?:AI|LLM|agent|agents)\b|\bagentic\b|"
                   r"\b(?:use|uses|used|using) (?:an |a |the )?" + _AI + r"\b|"
                   r"\b(?:generated|written|driven|operated|orchestrated|run|controlled|crafted|"
                   r"produced|performed|conducted) (?:by|with|using) (?:an |a |the )?" + _AI + r"\b")
LLM_NOTE = "model summary attributes AI; not supported by evidence"


def table() -> dict:
    """The table as JSON (generated/classify_rules.json)."""
    return {"version": RULES_VERSION, "labels": list(LABELS), "behaviour": list(BEHAVIOUR),
            "primary_order": list(PRIMARY_ORDER), "primaries": list(PRIMARIES),
            "confidence": list(CONFIDENCE), "tiers": list(TIERS),
            "matrix_cols": list(MATRIX_COLS), "outcomes": list(OUTCOMES),
            "ai_states": list(AI_STATES), "unknown_reasons": list(UNKNOWN_REASONS),
            "groups": list(GROUPS), "claim_groups": list(CLAIM_GROUPS),
            "coarse_groups": list(COARSE_GROUPS), "coarse_max_w": COARSE_MAX_W,
            "missing_reason": dict(MISSING_REASON), "missing_default": MISSING_DEFAULT,
            "attack_signals": list(ATTACK_SIGNALS),
            "claim_attack_signals": list(CLAIM_ATTACK_SIGNALS), "attack_families": list(ATTACK_FAMILIES),
            "verdict_tier": dict(VERDICT_TIER), "items": [dict(x) for x in ITEMS],
            "levels": {k: [list(x) for x in v] for k, v in LEVELS.items()},
            "adaptive_high": dict(ADAPTIVE_HIGH), "adaptive_groups": list(ADAPTIVE_GROUPS),
            "max_confidence": dict(MAX_CONFIDENCE), "caveat": dict(CAVEAT), "name": dict(NAME),
            "unknown_text": dict(UNKNOWN_TEXT), "corroborator": dict(CORROBORATOR),
            "tooling_high": list(TOOLING_HIGH), "tooling_medium": list(TOOLING_MEDIUM),
            "tooling_sources": list(TOOLING_SOURCES),
            "claim_note": CLAIM_NOTE, "claims_max": CLAIMS_MAX, "evidence_max": EVIDENCE_MAX,
            "because_max": BECAUSE_MAX, "cisa_claim_categories": list(CISA_CLAIM_CATEGORIES),
            "templates": TEMPLATES, "pack": dict(PACK), "tc_null": TC_NULL,
            "llm_attribution": LLM_ATTRIBUTION, "llm_note": LLM_NOTE,
            "reaction_modes": list(REACTION_MODES), "react_text": REACT_TEXT,
            "react_alone_text": REACT_ALONE_TEXT, "react_alone_max": REACT_ALONE_MAX,
            "react_names": dict(REACT_NAMES)}
