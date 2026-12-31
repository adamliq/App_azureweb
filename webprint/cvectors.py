"""Rule vectors of the execution classifier (DESIGN.md 13.14 H.1 item 2): feature dicts with
their inputs and the classification ``webprint.classify`` gives, written by
``python -m webprint.jsexport`` into ``generated/classify_vectors.json`` (``rules``) and checked
against ``splunk/ui/src/engine/classify.js`` by ``splunk/ui/test/classify.test.mjs``.

Hand-built cases cover every label at every confidence it can reach, every unknown reason, the
telemetry and timestamp caps, claims alone, each AI corroborator and the statement of every
primary; seeded random cases cover the rest of the table.
"""
from __future__ import annotations

import json
import random

from . import classify as C
from .config import Config

TIERS = ("high", "medium", "low", "none")


def base(*parts: dict, **over) -> dict:
    """A neutral, fully measured session (no item of any label fires), then `parts` and
    `over` in order."""
    f = {"res": "ms", "active_requests": 100, "status_unknown_share": 0.0, "gap_cv": 0.6,
         "gap_n": 99, "zero_gap_share": 0.0, "timing": "steady", "idle_n": 0, "r60_max": 50,
         "burst_share": 0.1, "disc_rate": 10.0, "routes_window": 40, "new_routes_60_max": 5,
         "conc_max": 3, "conc_share": 0.1, "ref_self_share": 0.2, "ref_none_share": 0.5,
         "static_share": 0.01, "ua_browser": False, "browser_inconsistent": False,
         "rca_classes": 0, "rca_branching": 0, "rca_dep_max": None, "rca_fixed": {},
         "recover_classes": 0, "post_limit": None, "limit_kind": None}
    for p in parts:
        f.update(p)
    f.update(over)
    return f


def sig(kind: str, *tags: str, severity: int = 2) -> dict:
    return {"kind": kind, "severity": severity, "tags": list(tags)}


COMP = {"tc": 0.83, "res": "ms", "missing": [], "cap": None}
HUMAN = dict(gap_cv=1.4, timing="interactive", idle_n=2, r60_max=12)
HUMAN_MORE = dict(HUMAN, disc_rate=3.0, routes_window=12, conc_max=1, static_share=0.3,
                  ua_browser=True, ref_self_share=0.8, ref_none_share=0.05)
SCRIPT_LOW = dict(new_routes_60_max=40)                                   # S 3, g 1
SCRIPT_MED = dict(new_routes_60_max=40, r60_max=200)                      # S 5, g 2
SCRIPT_HIGH = dict(new_routes_60_max=40, r60_max=200, gap_cv=0.1, timing="machine",
                   conc_max=8, conc_share=0.6)                            # S 11, g 4
ADAPT = dict(rca_classes=2, rca_branching=2, rca_dep_max=0.7, recover_classes=2,
             rca_fixed={"B": 0.5, "N": 0.6})
ADAPT_SIGS = [sig("adaptive_mutation", "methods", "through"), sig("waf_then_success"),
              sig("stage_progression", "recon", "probe", "exploit", "fast", severity=3)]
CX_INTEL = {"categories": {"ip": 4}, "strength": "medium", "ip": "attributed", "clause": "",
            "authorized": False}
CX_JA4 = {"categories": {"ip": 4, "ja4": 4}, "strength": "strong", "ip": "attributed",
          "clause": "", "authorized": False, "ja4_confidence": "medium"}
# a low-confidence JA4 hit whose session strength is strong only through a client UA hit
CX_JA4_LOW_UA = {"categories": {"ip": 4, "ja4": 4, "ua": 1}, "strength": "strong",
                 "ip": "attributed", "clause": "", "authorized": False, "ja4_confidence": "low"}


def _case(name, features, signals=(), *, tier="high", basis="analyst", outcome=None,
          completeness=COMP, cx=None, referer_logged=True, cluster_nets=0, tooling=None,
          campaign_ai=None, analyst=None, ja4_common=None, cfg=None) -> dict:
    return {"name": name, "features": features, "signals": list(signals),
            "kw": {"tier": tier, "basis": basis, "outcome": outcome,
                   "completeness": completeness, "cx": cx, "referer_logged": referer_logged,
                   "cluster_nets": cluster_nets, "tooling": tooling, "campaign_ai": campaign_ai,
                   "analyst": analyst, "ja4_common": ja4_common},
            "cfg": cfg or {}}


def hand_cases() -> list:
    c = []
    add = c.append
    # interactive
    add(_case("interactive low", base(HUMAN), tier="none"))
    add(_case("interactive medium", base(HUMAN_MORE), tier="none"))
    add(_case("interactive never high", base(HUMAN_MORE, post_limit="pause", limit_kind="rate"),
              tier="none"))
    add(_case("interactive blocked by scripted timing", base(HUMAN, gap_cv=0.1, timing="machine")))
    add(_case("interactive timing alone, no low", base(gap_cv=1.4), tier="none"))
    # scripted
    add(_case("scripted low", base(SCRIPT_LOW)))
    add(_case("scripted medium", base(SCRIPT_MED)))
    add(_case("scripted high", base(SCRIPT_HIGH)))
    add(_case("scripted ids monotonic", base(), [sig("id_enumeration", "get_/a/{id}",
              "monotonic")]))
    add(_case("scripted enumeration signals", base(r60_max=150),
              [sig("path_enumeration"), sig("machine_speed_crawl")]))
    add(_case("scripted burst share", base(burst_share=0.7, new_routes_60_max=25)))
    add(_case("scripted periodic beacon", base(SCRIPT_LOW), [sig("periodic_beacon", "iv:20")]))
    add(_case("claims alone never scripted", base(ref_none_share=1.0, static_share=0.0),
              [sig("scripted_client", "python-requests"), sig("agent_ua", "artex", severity=3)],
              tier="medium"))
    add(_case("browser inconsistent", base(SCRIPT_LOW, ua_browser=True, browser_inconsistent=True)))
    add(_case("scripted persist after limit", base(SCRIPT_LOW, post_limit="persist",
              limit_kind="block")))
    add(_case("scripted cluster networks", base(SCRIPT_LOW), cluster_nets=3))
    # adaptive
    add(_case("adaptive low", base(SCRIPT_MED, rca_classes=1, rca_dep_max=0.4, recover_classes=1),
              [sig("waf_then_success")]))
    add(_case("adaptive low via progression", base(SCRIPT_MED, rca_classes=1, rca_dep_max=0.4),
              [ADAPT_SIGS[2]]))
    add(_case("adaptive medium", base(SCRIPT_MED, rca_classes=2, rca_dep_max=0.5,
              recover_classes=1)))
    add(_case("adaptive high", base(SCRIPT_HIGH, ADAPT), ADAPT_SIGS))
    add(_case("adaptive high needs 50 requests", base(SCRIPT_HIGH, ADAPT, active_requests=40),
              ADAPT_SIGS))
    add(_case("adaptive needs scripted medium", base(SCRIPT_LOW, ADAPT), ADAPT_SIGS[:2]))
    add(_case("adaptive needs a second group", base(SCRIPT_HIGH, rca_classes=2, rca_branching=2)))
    add(_case("adaptive fixed-rule contra", base(SCRIPT_HIGH, rca_classes=1, recover_classes=1,
              rca_fixed={"B": 0.95, "N": 0.92})))
    add(_case("adaptive slow after limit", base(SCRIPT_MED, rca_classes=2, post_limit="slow",
              limit_kind="rate")))
    # AI tiers
    adapt_high = base(SCRIPT_HIGH, ADAPT)
    add(_case("ai suspected low (intel)", adapt_high, ADAPT_SIGS, cx=CX_INTEL))
    add(_case("ai suspected medium (intel + ja4)", adapt_high, ADAPT_SIGS, cx=CX_JA4,
              ja4_common=False))
    add(_case("ja4 low with a client UA hit: low only", adapt_high, ADAPT_SIGS,
              cx=CX_JA4_LOW_UA, ja4_common=False))
    add(_case("ja4 common: low only", adapt_high, ADAPT_SIGS, cx=CX_JA4, ja4_common=True))
    add(_case("ja4 unknown commonness: low only", adapt_high, ADAPT_SIGS, cx=CX_JA4))
    add(_case("ja4 alone never suspected", adapt_high, ADAPT_SIGS,
              cx=dict(CX_JA4, ip="", categories={"ja4": 3}), ja4_common=False))
    add(_case("shared egress is not intel", adapt_high, ADAPT_SIGS, cx=dict(CX_INTEL, ip="shared")))
    add(_case("claimed address is not intel", adapt_high, ADAPT_SIGS, cx=dict(CX_INTEL,
              ip="claimed")))
    add(_case("authorized test is not intel", adapt_high, ADAPT_SIGS,
              cx=dict(CX_INTEL, authorized=True)))
    add(_case("intel without adaptive medium", base(SCRIPT_HIGH), cx=CX_INTEL))
    add(_case("campaign tooling corroborates", adapt_high, ADAPT_SIGS, campaign_ai="confirmed"))
    add(_case("campaign + intel medium", adapt_high, ADAPT_SIGS, campaign_ai="confirmed",
              cx=CX_INTEL))
    add(_case("analyst label corroborates", adapt_high, ADAPT_SIGS, analyst="ai_tooling_suspected"))
    host_direct = [{"ids": ["c261455:1"], "cats": ["hash"], "source": "mde_proc", "join": "high",
                    "direct": True}]
    host_camp_hash = [{"ids": ["c261455:2", "c261455:3"], "cats": ["hash"], "source": "mde_proc",
                       "join": "high", "direct": False}]
    host_file = [{"ids": ["c261455:341"], "cats": ["file"], "source": "mde_proc", "join": "high",
                  "direct": False}]
    host_weak = [{"ids": ["c261455:1"], "cats": ["hash"], "source": "mde_proc", "join": "medium",
                  "direct": True}]
    add(_case("ai confirmed direct", adapt_high, ADAPT_SIGS, tooling=host_direct))
    add(_case("ai confirmed hash via campaign", base(SCRIPT_MED), tooling=host_camp_hash))
    add(_case("ai confirmed path only medium", base(HUMAN), tooling=host_file, tier="low"))
    add(_case("weak join is not confirmation", adapt_high, ADAPT_SIGS, tooling=host_weak))
    add(_case("ai confirmed with few requests", base(active_requests=3), tooling=host_direct))
    add(_case("campaign tooling with a direct join", adapt_high, ADAPT_SIGS, tooling=host_direct,
              campaign_ai="confirmed", cx=CX_INTEL))
    # unknown reasons
    add(_case("insufficient requests", base(SCRIPT_HIGH, active_requests=3), tier="medium"))
    add(_case("status unknown", base(SCRIPT_HIGH, status_unknown_share=0.8), tier="medium"))
    add(_case("insufficient telemetry", base(), tier="low",
              completeness={"tc": 0.3, "res": "1s", "missing": ["ms_ts", "latency"], "cap": "low"}))
    add(_case("conflicting gives mixed", base(HUMAN_MORE, new_routes_60_max=40, r60_max=200,
              conc_max=8, conc_share=0.5, gap_cv=1.4)))
    add(_case("older aggregate", {"requests": 40, "timing": "machine"}, tier="medium",
              completeness={"tc": None, "res": None, "missing": ["older_aggregate"], "cap": None}))
    add(_case("no label", base(), tier="none"))
    # caps
    add(_case("tc caps at medium", base(SCRIPT_HIGH),
              completeness={"tc": 0.6, "res": "ms", "missing": ["waf"], "cap": "medium"}))
    add(_case("tc caps at low", base(SCRIPT_HIGH),
              completeness={"tc": 0.35, "res": "ms", "missing": ["waf", "ms_ts"], "cap": "low"}))
    add(_case("tc cap blocks adaptive", adapt_high, ADAPT_SIGS,
              completeness={"tc": 0.35, "res": "ms", "missing": ["waf"], "cap": "low"}))
    add(_case("coarse timestamps cap timing weight", base(res="1s", gap_cv=0.1, timing="machine",
              conc_max=8, conc_share=0.6)))
    add(_case("coarse zero gaps: no CV evidence", base(SCRIPT_LOW, res="1s", gap_cv=0.1,
              zero_gap_share=0.8)))
    # missing inputs
    add(_case("no referer logged", base(SCRIPT_LOW), referer_logged=False))
    add(_case("no latency", base(SCRIPT_LOW, conc_max=None, conc_share=None)))
    add(_case("few gaps", base(SCRIPT_LOW, gap_cv=None, gap_n=5)))
    # claims only (never AI)
    add(_case("claim: agent ua", base(SCRIPT_MED), [sig("agent_ua", "artex", severity=3)]))
    add(_case("claim: cisa ua strong", adapt_high, ADAPT_SIGS,
              cx={"categories": {"ua": 6, "string": 2}, "strength": "strong", "ip": "",
                  "clause": "", "authorized": False}))
    add(_case("claim: untrusted output clause", base(SCRIPT_MED),
              cx={"categories": {"tool": 1}, "strength": "strong", "ip": "",
                  "clause": "UNTRUSTED_OUTPUT", "authorized": False}))
    add(_case("claim: prompt-injection payload text", base(SCRIPT_MED),
              [sig("payload_pattern", "prompt_injection", "sqli")]))
    # statements for every tier
    for t in TIERS:
        add(_case(f"statement adaptive {t}", adapt_high, ADAPT_SIGS, tier=t))
        add(_case(f"statement scripted {t}", base(SCRIPT_HIGH), tier=t, basis="signals"))
    add(_case("outcome carried", base(SCRIPT_MED),
              outcome={"level": "indicated", "because": ["a sensitive path answered 2xx"],
                       "missing": ["inferred from status codes"]}))
    add(_case("config thresholds move", base(r60_max=80, new_routes_60_max=12),
              cfg={"thr_r60": 60, "thr_disc": 10}))
    return c


def random_cases(rnd: random.Random, n: int) -> list:
    sig_pool = ["adaptive_mutation", "waf_then_success", "stage_progression", "path_enumeration",
                "machine_speed_crawl", "id_enumeration", "periodic_beacon", "scripted_client",
                "agent_ua", "payload_pattern", "waf_attack", "sensitive_route_probe"]
    out = []
    for i in range(n):
        f = base(
            res=rnd.choice(("ms", "ms", "1s")),
            active_requests=rnd.choice((5, 12, 40, 80, 300)),
            status_unknown_share=rnd.choice((0.0, 0.0, 0.2, 0.7)),
            gap_cv=rnd.choice((None, 0.05, 0.25, 0.6, 1.1, 2.5)),
            gap_n=rnd.choice((8, 15, 40, 299)),
            zero_gap_share=rnd.choice((0.0, 0.3, 0.9)),
            timing=rnd.choice(("steady", "interactive", "periodic", "machine", "burst")),
            idle_n=rnd.choice((0, 0, 1, 3)),
            r60_max=rnd.choice((5, 25, 60, 130, 900)),
            burst_share=rnd.choice((0.0, 0.2, 0.6)),
            disc_rate=rnd.choice((1.0, 5.5, 20.0)),
            routes_window=rnd.choice((5, 29, 200)),
            new_routes_60_max=rnd.choice((0, 10, 20, 90)),
            conc_max=rnd.choice((None, 1, 2, 4, 12)),
            conc_share=rnd.choice((None, 0.0, 0.3, 0.8)),
            ref_self_share=rnd.choice((None, 0.0, 0.5, 0.9)),
            ref_none_share=rnd.choice((None, 0.1, 0.9, 1.0)),
            static_share=rnd.choice((0.0, 0.03, 0.2)),
            ua_browser=rnd.random() < 0.4,
            browser_inconsistent=rnd.random() < 0.2,
            rca_classes=rnd.choice((0, 0, 1, 2, 3)),
            rca_branching=rnd.choice((0, 1, 2)),
            rca_dep_max=rnd.choice((None, 0.2, 0.8)),
            rca_fixed=rnd.choice(({}, {"B": 0.95}, {"B": 0.5, "D": 0.99})),
            recover_classes=rnd.choice((0, 0, 1, 2)),
            post_limit=rnd.choice((None, None, "abandon", "pause", "slow", "persist", "continue")),
            limit_kind=rnd.choice(("rate", "block", "challenge")))
        sigs = []
        for k in sorted(rnd.sample(sig_pool, rnd.randint(0, 4))):
            coin = rnd.random() < 0.5
            tags = {"stage_progression": ["recon", "probe", "exploit"] + (["fast"] if coin else []),
                    "id_enumeration": ["get_/x/{id}"] + (["monotonic"] if coin else []),
                    "adaptive_mutation": ["methods"] + (["through"] if coin else []),
                    "agent_ua": ["artex"], "scripted_client": ["curl"],
                    "payload_pattern": ["sqli"]}.get(k, [])
            sigs.append(sig(k, *tags, severity=rnd.choice((1, 2, 3))))
        tc = rnd.choice((None, 0.2, 0.5, 0.8, 1.0))
        comp = {"tc": tc, "res": f["res"], "missing": [],
                "cap": None if tc is None or tc >= 0.7 else "medium" if tc >= 0.4 else "low"}
        cx = rnd.choice((None, None, CX_INTEL, CX_JA4, dict(CX_INTEL, ip="shared"),
                         {"categories": {"ua": 2}, "strength": "strong", "ip": "", "clause": "",
                          "authorized": False}))
        tooling = rnd.choice((None, None, None, [{"ids": ["c261455:1"], "cats": ["hash"],
                                                  "source": "mde_proc", "join": "high",
                                                  "direct": rnd.random() < 0.5}]))
        out.append(_case(f"random {i}", f, sigs, tier=rnd.choice(TIERS),
                         basis=rnd.choice(("analyst", "signals")),
                         outcome=rnd.choice((None, {"level": "attempted", "because": ["x"],
                                                    "missing": []})),
                         completeness=comp, cx=cx, referer_logged=rnd.random() < 0.8,
                         cluster_nets=rnd.choice((0, 0, 1, 3)), tooling=tooling,
                         campaign_ai=rnd.choice((None, None, "confirmed")),
                         ja4_common=rnd.choice((None, True, False))))
    return out


def expected(case: dict) -> dict:
    cfg = Config()
    for k, v in case["cfg"].items():
        setattr(cfg, k, v)
    kw = case["kw"]
    out = C.classify(case["features"], case["signals"], cfg, **kw)
    tc = (kw["completeness"] or {}).get("tc")
    packed = C.pack(out, tc)
    return {**case, "out": out, "packed": packed, "cell": C.unpack(packed)}


def rule_vectors(seed: int = 29, n_random: int = 40) -> dict:
    cases = hand_cases() + random_cases(random.Random(seed), n_random)
    # as a report gives them (keys sorted), so both twins read the same dict order
    cases = [json.loads(json.dumps(c, sort_keys=True)) for c in cases]
    rows = [expected(c) for c in cases]
    t = C.tally_new()
    for r in rows:
        C.tally_add(t, r["packed"])
    tiers = []
    for sigs, att, verdict in (
            ([], None, "benign"), ([sig("new_client", severity=1)], None, "benign"),
            ([sig("waf_attack", severity=1)], None, "benign"),
            ([sig("waf_attack", severity=2)], None, "suspicious"),
            ([sig("credential_stuffing", severity=3)], None, "likely_malicious"),
            ([sig("agentic_tempo", severity=3)], None, "suspicious"),
            ([], ["vuln_scanner", 0.8, "high"], "likely_malicious"),
            ([], ["vuln_scanner", 0.6, "medium"], None),
            ([sig("scripted_client", "curl", severity=2)], None, None),
            # client-written UA claims alone: low at most
            ([sig("agent_ua", "claude-code", severity=3), sig("new_client", severity=1)], None,
             None),
            ([sig("scanner_ua", "nikto", severity=3)], None, "benign"),
            ([sig("agent_ua", "artex", severity=3), sig("waf_attack", severity=2)], None,
             "suspicious")):
        tiers.append({"signals": sigs, "att": att, "verdict": verdict,
                      "tier_signals": C.tier_signals(sigs, att),
                      "tier_verdict": C.tier_verdict(verdict, sigs)})
    llm = []
    for ai, summary in (("unconfirmed", "An AI-driven agent probed the site."),
                        ("unconfirmed", "Autonomous agent activity; agentic recon."),
                        ("unconfirmed", "Scripted scanner; AI involvement unconfirmed."),
                        ("confirmed", "AI-operated tooling recorded on the host."),
                        ("unconfirmed", ""),
                        # the H.5 lint phrases, lower case (the clamp folds case)
                        ("unconfirmed", "This is the behaviour of an ai attack agent."),
                        ("unconfirmed", "An ai attack hit the login."),
                        ("unconfirmed", "The attacker used an LLM to write the payloads."),
                        ("unconfirmed", "Payloads generated by a language model."),
                        ("unconfirmed", "ai-agentic recon; agentic behaviour"),
                        ("unconfirmed", "AI involvement unconfirmed; no LLM evidence."),
                        # non-ASCII: ASCII word boundaries and case folding in both engines
                        ("unconfirmed", "Bu sald\u0131r\u0131 agentic\u00e9 bir ara\u00e7"),
                        ("unconfirmed", "\u00e9agentic tool"),
                        ("unconfirmed", "a\u0131 agent did it"),
                        ("unconfirmed", "A\u0131-driven attack"),
                        ("unconfirmed", "\u017fcripted; \u212a AI-driven")):
        c = {"execution": {"ai": ai}}
        C.llm_clamp(c, summary)
        llm.append({"ai": ai, "summary": summary, "note": c.get("llm_note")})
    # the behaviour-only low (reaction signals alone) supports no attribution; a corroborated
    # suspicion keeps the summary without a note (execution.react.effect, `effect` here)
    for ai, summary, eff in (("suspected", "An AI-driven agent probed the site.",
                              "behaviour_only"),
                             ("suspected", "AI involvement suspected (low); no proof.",
                              "behaviour_only"),
                             ("suspected", "An AI-driven agent probed the site.", "raised"),
                             ("suspected", "An AI-driven agent probed the site.", "none")):
        c = {"execution": {"ai": ai, "react": {"effect": eff}}}
        C.llm_clamp(c, summary)
        llm.append({"ai": ai, "effect": eff, "summary": summary, "note": c.get("llm_note")})
    # values in texts ({=cfg} placeholders): large, integral and fractional
    nums = [[x, C.num(x)] for x in (0, 7, -3, 3.5, -0.0, 1e15, 999999999999999.0, 1e16,
                                    123456789012345678.0, 1e21, 1e22, 2.5e-7, 300.0)]
    return {"cases": rows, "counts": C.counts(t), "tiers": tiers, "llm": llm, "num": nums}



# --- stage 5: cross-session rollups (webprint.rollup; H.1 item 3) -----------------------------

def cls_of(primary: str = "unknown", labels=(), tier: str = "none", basis: str = "signals",
           outcome=None, ai: str = "unconfirmed", reason=None, tc=0.8) -> int:
    """A packed session classification (classify.pack) from its parts."""
    c = {"execution": {"primary": primary, "ai": ai, "unknown_reason": reason,
                       "labels": [{"label": lab, "confidence": cf} for lab, cf in labels]},
         "attack": {"tier": tier, "basis": basis, "outcome": outcome}}
    return C.pack(c, tc)


ADA_M = cls_of("adaptive", [("scripted", "high"), ("adaptive", "medium")], "high", "analyst",
               "indicated")
ADA_H = cls_of("adaptive", [("scripted", "high"), ("adaptive", "high")], "high", "analyst",
               "attempted")
SCR_H = cls_of("scripted", [("scripted", "high")], "high", outcome="attempted")
SCR_L = cls_of("scripted", [("scripted", "low")], "medium")
INT_L = cls_of("interactive", [("interactive", "low")], "none")
INT_M = cls_of("interactive", [("interactive", "medium")], "low")
UNK = cls_of(reason="insufficient_requests", tc=None)
SUS = cls_of("ai_suspected", [("scripted", "high"), ("adaptive", "medium"),
                              ("ai_suspected", "low")], "high", "analyst", ai="suspected")


def mem(cls: int, start: float, end: float, entity: str, net: str | None = None,
        requests: int = 10, seq=None, lim=None, host="www.example.com", sigs=(),
        rx: int = 0) -> dict:
    out = {"cls": cls, "start": start, "end": end, "entity": entity,
           "net": net if net is not None else entity, "requests": requests, "seq": seq,
           "lim": lim, "host": host, "sigs": list(sigs)}
    if rx:
        # the packed reaction result: one int (Python lives) and two uint32 words (JS lives)
        out.update(rx=rx, rxl=rx & 0xFFFFFFFF, rxh=rx >> 32)
    return out


def _rx_behaviour_only() -> int:
    from . import react as RX
    return RX.pack({"family": "fired", "effect": "behaviour_only",
                    "think": {"state": "fired", "median_s": 4.2, "n": 12}})


T0 = 1_797_206_400.0
TL_HASH = {"ids": ["c261455:CISA-008"], "cats": ["hash"], "source": "mde_proc",
           "host": "web01", "ts": T0 + 900.0, "join": "high"}
TL_FILE = {"ids": ["c261455:CISA-009"], "cats": ["file"], "source": "mde_proc",
           "host": "web01", "ts": T0 + 950.0, "join": "high"}
TL_WEAK = dict(TL_HASH, join="low", ts=T0 + 990.0)


def campaign_cases() -> list:
    """19 campaigns (member cls, starts, sequences, limit events, tooling)."""
    t = T0
    c = []

    def add(name, ms, **kw):
        c.append({"name": name, "members": ms, "tooling": kw.get("tooling", []),
                  "kill_chain": kw.get("kill_chain"), "cisa": kw.get("cisa")})
    add("empty", [])
    add("one adaptive session", [mem(ADA_M, t, t + 600, "ip:203.0.113.150", seq="aa", lim=t + 60)])
    add("two adaptive medium", [mem(ADA_M, t, t + 60, "ip:198.51.100.1", seq="zz"),
                                mem(ADA_M, t + 30, t + 90, "ip:198.51.100.2", seq="yy"),
                                mem(SCR_L, t + 40, t + 50, "ip:198.51.100.3")])
    add("three adaptive high", [mem(ADA_H, t + i, t + i + 5, f"ip:192.0.2.{i}", seq="bb")
                                for i in range(3)])
    add("adaptive by rotation", [mem(ADA_M, t, t + 100, "ip:198.51.100.7", lim=t + 50),
                                 mem(SCR_H, t + 300, t + 400, "ip:198.51.100.8"),
                                 mem(SCR_H, t + 351, t + 400, "ip:198.51.100.9")])
    add("rotation on another host", [mem(ADA_M, t, t + 100, "ip:198.51.100.7", lim=t + 50),
                                     mem(SCR_H, t + 60, t + 100, "ip:198.51.100.8",
                                         host="api.example.com")])
    add("rotation window edge", [mem(SCR_H, t, t + 10, "ip:a", lim=t + 5),
                                 mem(SCR_H, t + 305, t + 310, "ip:b"),
                                 mem(SCR_H, t + 1000, t + 1010, "ip:c", lim=t + 1000),
                                 mem(SCR_H, t + 1300, t + 1305, "ip:c"),
                                 mem(SCR_H, t + 1301, t + 1310, "ip:d")])
    add("scripted by requests", [mem(SCR_L, t, t + 5, "ip:e", requests=600),
                                 mem(UNK, t + 10, t + 12, "ip:f", requests=3),
                                 mem(UNK, t + 20, t + 22, "ip:g", requests=2)])
    add("scripted by sequence", [mem(UNK, t, t + 5, "ip:h", net="198.51.100.0/24", seq="cc"),
                                 mem(UNK, t + 10, t + 15, "ip:i", net="203.0.113.0/24",
                                     seq="cc"),
                                 mem(UNK, t + 20, t + 25, "ip:j", net="203.0.113.0/24",
                                     seq="cc"),
                                 mem(UNK, t + 30, t + 35, "ip:k", net="192.0.2.0/24", seq="dd"),
                                 mem(UNK, t + 40, t + 45, "ip:l", net="192.0.2.0/24")])
    add("scripted by overlap", [mem(UNK, t + i, t + 10, f"ip:m{i}") for i in range(4)]
        + [mem(UNK, t + 10, t + 20, "ip:m9")])
    add("interactive", [mem(INT_L, t, t + 900, "ip:n1"), mem(INT_M, t + 1000, t + 1900, "ip:n2"),
                        mem(UNK, t + 3000, t + 3002, "ip:n3")])
    add("interactive vetoed by scripted high", [mem(INT_M, t, t + 900, "ip:o1"),
                                                mem(INT_M, t + 1000, t + 1900, "ip:o2"),
                                                mem(SCR_H, t + 3000, t + 3010, "ip:o3",
                                                    requests=5)])
    add("conflicting", [mem(INT_M, t + i * 1000, t + i * 1000 + 900, f"ip:p{i}", requests=50)
                        for i in range(8)]
        + [mem(SCR_L, t + 9000 + i, t + 9010 + i, f"ip:q{i}", requests=400) for i in range(2)])
    add("tooling on the host", [mem(ADA_M, t, t + 600, "ip:203.0.113.150"),
                                mem(SCR_H, t + 700, t + 800, "ip:203.0.113.151")],
        tooling=[TL_HASH, TL_WEAK],
        kill_chain={"confirmed_by": {"ts": t + 900, "stage": "foothold", "source": "mde_proc",
                                     "join": "ip", "what": "w3wp -> cmd"}})
    add("artefact path only", [mem(SCR_H, t, t + 100, "ip:r1")], tooling=[TL_FILE, TL_WEAK])
    add("suspected members and claims", [
        mem(SUS, t, t + 100, "ip:s1", sigs=["agent_ua", "waf_attack"]),
        mem(SUS, t + 200, t + 300, "ip:s2", sigs=["agent_ua", "scanner_ua"]),
        mem(cls_of("scripted", [("scripted", "medium")], "low", outcome="confirmed"), t + 400,
            t + 410, "ip:s3", sigs=["scripted_client"])],
        cisa={"categories": {"ua": 40, "string": 3, "ip": 2}, "ids": ["c261455:CISA-004"]})
    # behaviour-only members (reaction signals alone) never make a medium campaign label
    bo = _rx_behaviour_only()
    add("behaviour-only members stay low", [
        mem(SUS, t, t + 100, "ip:203.0.113.150", rx=bo),
        mem(SUS, t + 200, t + 300, "ip:203.0.113.150", rx=bo)])
    add("one corroborated and one behaviour-only member", [
        mem(SUS, t, t + 100, "ip:u1"),
        mem(SUS, t + 200, t + 300, "ip:u2", rx=bo)])
    add("two corroborated and one behaviour-only member", [
        mem(SUS, t, t + 100, "ip:v1"), mem(SUS, t + 50, t + 150, "ip:v2"),
        mem(SUS, t + 200, t + 300, "ip:v3", rx=bo)])
    return c


def address_cases() -> list:
    """Threat IPs rows: accounts, the 24 h peak, resumption, a schedule, the post-limit mode."""
    t = T0

    def s(cls, start, end, requests=10, seq=None, post=None, camp=None, peers=(),
          entity="ip:203.0.113.9"):
        return {"cls": cls, "start": start, "end": end, "requests": requests, "entity": entity,
                "seq": seq, "post": post, "camp": camp, "peers": list(peers)}
    out = [[],
           [s(SCR_H, t, t + 50, 100, post="persist", peers=["key:k1", "user:u1", "ip:x"])],
           [s(SCR_H, t + 3600 * i, t + 3600 * i + 60, 100 + i, seq="aa", post="persist")
            for i in range(6)],
           [s(UNK, t, t + 10, 5), s(INT_L, t + 50000, t + 50010, 7),
            s(SCR_L, t + 86400, t + 86410, 9, post="slow"),
            s(SCR_L, t + 86401, t + 86411, 9, post="pause"),
            s(ADA_M, t + 200000, t + 200100, 50, camp="K0001"),
            s(ADA_M, t + 200100, t + 200200, 50, camp="K0001", post="pause")],
           [s(UNK, t + 3600 * i + (7 if i % 2 else 0), t + 3600 * i + 30, 3) for i in range(5)],
           [s(cls_of("mixed", [("interactive", "medium"), ("scripted", "medium")], "medium",
                     reason="conflicting"), t, t + 900, 40,
              peers=[f"user:u{i:03d}" for i in range(70)])],
           [s(SUS, t, t + 60, 20, post="abandon"), s(SCR_H, t + 100, t + 160, 20, post="pass"),
            s(SCR_H, t + 200, t + 260, 20, post="pass"), s(SCR_H, t + 300, t + 360, 20,
                                                          post="abandon")]]
    return out


def rollup_vectors() -> dict:
    from . import rollup as RU
    cfg = Config()
    camps = []
    for case in campaign_cases():
        case = json.loads(json.dumps(case, sort_keys=True))
        camps.append({**case, "out": RU.campaign(case["members"], cfg, tooling=case["tooling"],
                                                 kill_chain=case["kill_chain"],
                                                 cisa=case["cisa"])})
    addrs = []
    for ss in address_cases():
        ss = json.loads(json.dumps(ss, sort_keys=True))
        addrs.append({"sessions": ss, "out": RU.address(ss, cfg)})
    # the series of every campaign member and address session, then one tier change
    window = (T0 - 20 * 86400.0, T0 + 250000.0)
    S = RU.series_new(window)
    items = [(m["start"], m["requests"], m["cls"]) for c in camps for m in c["members"]]
    items += [(x["start"], x["requests"], x["cls"]) for a in addrs for x in a["sessions"]]
    for st, rq, v in items:
        RU.series_add(S, st, rq, v)
    series = RU.series_out(S)
    moved = cls_of("adaptive", [("scripted", "high"), ("adaptive", "medium")], "medium",
                   "analyst", "indicated")
    S2 = RU.series_of(json.loads(json.dumps(series)))
    RU.series_add(S2, T0, 10, ADA_M, -1)
    RU.series_add(S2, T0, 10, moved, 1)
    tool = RU.tooling_union([TL_WEAK, TL_HASH], [TL_FILE, dict(TL_HASH), dict(TL_FILE, ts=T0)])
    ev = {"ts": T0, "source": "mde_proc", "confidence": "strong", "device": "web01"}
    tev = [RU.tooling_of_event(ev, {"categories": {"hash": 2, "ua": 1},
                                    "ids": ["c261455:CISA-008", "c261455:CISA-004",
                                            "c261455:CISA-001", "c261455:CISA-002"]}),
           RU.tooling_of_event(dict(ev, confidence="weak"), {"categories": {"file": 1},
                                                              "ids": ["c261455:CISA-009"]}),
           RU.tooling_of_event(ev, {"categories": {"ua": 1}, "ids": ["c261455:CISA-004"]}),
           RU.tooling_of_event(dict(ev, source="afd"), {"categories": {"hash": 1}, "ids": []})]
    return {"campaigns": camps, "addresses": addrs,
            "series": {"window": list(window), "items": [list(x) for x in items], "out": series,
                       "moved": {"start": T0, "requests": 10, "old": ADA_M, "new": moved,
                                 "out": RU.series_out(S2)}},
            "tooling_union": tool, "tooling_events": tev}
