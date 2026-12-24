"""Outcome basis on the attack axis (DESIGN.md 13.14; classification stage 2).

Kill-chain stage basis (attempt / inferred / corroborated), full_chain_observed and
full_chain_inferred next to the deprecated full_chain, confirmed_by, the per-anomaly attack
outcome (attempted / indicated / confirmed), ipstats succeeded_basis / corroborated, and the axis
tag of every heuristic risk factor, which never changes a score. The JS twins are checked
against generated/classify_vectors.json by splunk/ui/test/classify.test.mjs.
"""
from __future__ import annotations

import json
import random

from webprint import analyst, jsexport
from webprint import campaigns as CP
from webprint.config import Config

T0 = 1_797_206_400.0


def ev(stage, ts, conf="strong", join="ip"):
    return jsexport._event(stage, ts, conf, join)


def test_stage_basis_web_only_is_attempt_and_inferred():
    kc = CP.kill_chain({"recon": T0, "probe": T0 + 60, "exploit": T0 + 300}, [], {}, Config(), [])
    assert kc["stage_basis"] == {"recon": "attempt", "probe": "attempt", "exploit": "inferred"}
    assert not kc["full_chain"] and not kc["full_chain_observed"] and not kc["full_chain_inferred"]
    assert kc["confirmed_by"] is None


def test_full_chain_observed_needs_a_host_foothold():
    cfg = Config()
    web = {"probe": T0, "exploit": T0 + 300}
    obs = CP.kill_chain(web, [ev("foothold", T0 + 500, join="device"),
                              ev("privilege", T0 + 900, join="identity")], {}, cfg, [])
    assert obs["full_chain"] and obs["full_chain_observed"] and not obs["full_chain_inferred"]
    assert obs["stage_basis"]["foothold"] == "corroborated"
    assert obs["stage_basis"]["exploit"] == "inferred"
    assert obs["confirmed_by"]["stage"] == "foothold" and obs["confirmed_by"]["source"] == "mde_proc"
    # no foothold: the web-to-host step rests on a status-inferred web success
    inf = CP.kill_chain(dict(web, recon=T0 - 60), [ev("credential_access", T0 + 600)],
                        {"sensitive_ok": 1}, cfg, [])
    assert inf["full_chain"] and inf["full_chain_inferred"] and not inf["full_chain_observed"]
    assert inf["confirmed_by"]["source"] == "kv"
    # weak joins corroborate a stage but confirm nothing
    weak = CP.kill_chain(web, [ev("foothold", T0 + 500, "weak", "device"),
                               ev("privilege", T0 + 900, "weak", "/24")], {}, cfg, [])
    assert weak["full_chain_observed"] and weak["confirmed_by"] is None
    # an Entra sign-in burst corroborates the credential attack, but is no post-exploit outcome
    sg = CP.kill_chain({"probe": T0}, [ev("credential_attack", T0 - 60)], {}, cfg, [])
    assert sg["stage_basis"]["credential_attack"] == "corroborated" and sg["confirmed_by"] is None


def test_full_chain_keeps_its_value_and_splits_exactly():
    rnd = random.Random(5)
    cfg = Config()
    for web, evs, succ, miss in jsexport._kill_chain_cases(rnd):
        kc = CP.kill_chain(web, evs, succ, cfg, miss)
        if not kc:
            continue
        # full_chain is computed exactly as before the split; observed xor inferred when full
        assert kc["full_chain"] == (kc["full_chain_observed"] or kc["full_chain_inferred"])
        assert not (kc["full_chain_observed"] and kc["full_chain_inferred"])
        assert kc["full_chain_observed"] <= ("foothold" in {e["stage"] for e in evs})
        assert set(kc["stage_basis"]) == set(kc["stages"])
        for s, b in kc["stage_basis"].items():
            assert (b == "corroborated") == (s in {e["stage"] for e in evs} or s not in CP.WEB_BASIS)
        strong_post = [e for e in evs if e["stage"] in CP.POST_STAGES and e["confidence"] == "strong"]
        assert (kc["confirmed_by"] is not None) == bool(strong_post)


def _anom(signals=(), waf_matched=0, stages=None, chain=None):
    a = {"session_id": "s", "entity": "ip:198.51.100.7", "kind": "ip", "types": ["PATTERN"],
         "signals": [jsexport._sig(k, sev, tags) for k, sev, tags in signals],
         "features": {"waf_matched": waf_matched, "stages": stages or {}}, "nn_score": 0.9}
    if chain is not None:
        a["campaign"] = {"id": "K0001", "days": 1, "networks": 1, "kill_chain": chain}
    return a


def test_outcome_levels():
    assert analyst.attack_outcome(_anom())["level"] is None
    att = analyst.attack_outcome(_anom([("payload_pattern", 2, ())], waf_matched=4))
    assert att["level"] == "attempted"
    assert att["because"][0] == "4 requests matched a WAF rule"
    # a WAF match, 403 or 500 alone is never more than an attempt
    assert analyst.attack_outcome(_anom([("waf_attack", 3, ("sqli",)), ("backend_errors", 2, ())],
                                        waf_matched=9))["level"] == "attempted"
    ind = analyst.attack_outcome(_anom([("sensitive_route_probe", 3, ("env", "success"))]))
    assert ind["level"] == "indicated"
    assert ind["missing"][0] == analyst.OUTCOME_NOTE
    assert "not proof of exploitation" in ind["missing"][0]
    assert analyst.attack_outcome(_anom(stages={"probe": 1.0, "exploit": 9.0}))["level"] == "indicated"
    chain = CP.kill_chain({"probe": T0, "exploit": T0 + 60}, [ev("foothold", T0 + 120)], {},
                          Config(), [])
    conf = analyst.attack_outcome(_anom([("payload_pattern", 2, ())], chain=chain))
    assert conf["level"] == "confirmed" and conf["missing"] == []
    assert conf["because"][0].startswith("Defender process foothold joined to campaign K0001 by ip")
    # a member of the confirmed campaign that made no attack request is not confirmed
    recon = analyst.attack_outcome(_anom([("new_client", 1, ())], chain=chain))
    assert recon["level"] is None and recon["because"] == []
    assert analyst.attack_outcome(_anom(stages={"recon": 1.0}, chain=chain))["level"] is None
    weak = CP.kill_chain({"probe": T0}, [ev("foothold", T0 + 120, "weak", "device")], {}, Config(), [])
    assert analyst.attack_outcome(_anom([("payload_pattern", 2, ())], chain=weak))["level"] == "attempted"


def test_outcome_property_loop():
    """Seeded: claims never raise the outcome; removing every host episode never confirms."""
    rnd = random.Random(11)
    cases = jsexport._anomaly_cases(rnd)
    rank = {None: 0, "attempted": 1, "indicated": 2, "confirmed": 3}
    for a in cases:
        a = json.loads(json.dumps(a, sort_keys=True))
        base = analyst.attack_outcome(a)
        claimed = json.loads(json.dumps(a))
        claimed["signals"].append(jsexport._sig("agent_ua", 3))
        claimed["signals"].append(jsexport._sig("cisa_ioc", 3, ("ua",)))
        assert analyst.attack_outcome(claimed)["level"] == base["level"]
        if isinstance(a.get("campaign"), dict):
            kc = a["campaign"]["kill_chain"]
            stripped = dict(kc, confirmed_by=None)
            b = dict(a, campaign=dict(a["campaign"], kill_chain=stripped))
            assert analyst.attack_outcome(b)["level"] != "confirmed"
            assert rank[analyst.attack_outcome(b)["level"]] <= rank[base["level"]]
        if base["level"] == "indicated":
            assert base["missing"][0] == analyst.OUTCOME_NOTE


def test_risk_factor_axes_change_no_score():
    rnd = random.Random(3)
    for a in jsexport._anomaly_cases(rnd):
        a = json.loads(json.dumps(a, sort_keys=True))
        h = analyst.heuristic_analysis(a, "PATTERN")
        assert all(f["axis"] in ("attack", "execution") for f in h["risk_factors"])
        assert h["risk_score"] == analyst.heuristic_risk(a, "PATTERN")
        assert h["risk_score"] == max(0, min(10, sum(f["score_modifier"] for f in h["risk_factors"])))
    a = _anom([("agentic_tempo", 2, ()), ("adaptive_mutation", 2, ()), ("agent_ua", 3, ()),
               ("machine_speed_crawl", 3, ())])
    axes = {f["explanation"].split(" ")[0]: f["axis"]
            for f in analyst.heuristic_analysis(a, "PATTERN")["risk_factors"]}
    assert axes == {"agentic_tempo": "execution", "adaptive_mutation": "execution",
                    "agent_ua": "attack", "machine_speed_crawl": "execution"}
    a = _anom([("machine_speed_crawl", 3, ()), ("path_enumeration", 3, ())])
    assert {f["axis"] for f in analyst.heuristic_analysis(a, "PATTERN")["risk_factors"]} == {"attack"}


def test_full_chain_factor_says_inferred():
    chain = CP.kill_chain({"recon": T0 - 60, "probe": T0, "exploit": T0 + 60},
                          [ev("credential_access", T0 + 600)], {"sensitive_ok": 1}, Config(), [])
    assert chain["full_chain_inferred"]
    a = _anom([("payload_pattern", 2, ())], chain=chain)
    a["campaign"]["full_chain"] = True
    txt = [f["explanation"] for f in analyst.heuristic_analysis(a, "PATTERN")["risk_factors"]]
    assert ("Full kill chain from web exploitation to cloud access within the window "
            "(web stages status-inferred)") in txt
    # a report from before the basis: the text is unchanged
    old = {k: v for k, v in chain.items() if k not in ("full_chain_observed", "full_chain_inferred")}
    b = _anom([("payload_pattern", 2, ())], chain=old)
    txt = [f["explanation"] for f in analyst.heuristic_analysis(b, "PATTERN")["risk_factors"]]
    assert "Full kill chain from web exploitation to cloud access within the window" in txt
