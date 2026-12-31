"""High-fidelity and AI-fidelity test vectors (DESIGN.md section 30).

Small hand-built and seeded reports exercising every High-fidelity family rule, the block-list
exclusions, the sort order (None last), the allow-list handling and cell safety, with the
expected ``hifi.evaluate`` output, the three exports and the ``aifid.reasons`` of each address.
``python -m webprint.jsexport`` writes them to ``generated/hifi_vectors.json`` for the JS twins
(``engine/hifi.js``, ``engine/aifid.js``). No attack payload: signals are kinds, CISA hits are
ids.
"""
from __future__ import annotations

import json
import random

from . import aifid, hifi
from . import react as RX

CISA_IP, CISA_IP_SHARED, CISA_JA4, CISA_UA, CISA_STRING = (
    "c261455:87", "c261455:131", "c261455:405", "c261455:316", "c261455:315")
SIG_SEV = {"adaptive_mutation": 3, "aspnet_probe": 2, "backend_errors": 2, "failure_burst": 2,
           "path_enumeration": 2, "waf_attack": 3, "waf_bypass_success": 3,
           "credential_stuffing": 3, "agent_ua": 3, "scanner_ua": 2, "cisa_ioc": 3,
           "threat_intel_ip": 3, "stage_progression": 3, "id_enumeration": 2}
T0 = 1797238800.0


def _sig(kind: str) -> dict:
    return {"kind": kind, "pillar": "behaviour", "severity": SIG_SEV.get(kind, 2), "text": kind}


def _react(family="fired", think="fired", rephrase="fired", follow="fired", reason=None,
           effect="none", n=12) -> dict:
    def sub(st):
        return {"state": st, "reason": None if st != "contra" else "script", "missing": [],
                "n": n, "median_s": 3.1 if n <= 32 else 0.68, "median_lo_s": 2.0,
                "median_hi_s": 4.0, "llm_share": 0.8, "fail_fast_share": 0.1, "cv": 0.4,
                "ok_n": 9, "ok_fast_share": 0.7, "pool": "block", "after_block": 8, "rephrased": 5,
                "routes": 3, "reencoded": 2, "replayed": 0, "rule_shift": 0, "basis": "shape",
                "follows": 2, "revisited": 3, "shape_errors": 4}
    return {"v": RX.REACT_VERSION, "family": family, "reason": reason, "think": sub(think),
            "rephrase": sub(rephrase), "follow": sub(follow), "effect": effect, "note": RX.NOTE}


def _anom(ip, signals=(), verdict="likely_malicious", outcome=None, react=None, ai="unconfirmed",
          adaptive="high", suspected=None, cors=(), tooling=None, campaign=None, start=0.0):
    labels = []
    if adaptive:
        labels.append({"label": "adaptive", "confidence": adaptive, "evidence": []})
    if suspected:
        labels.append({"label": "ai_suspected", "confidence": suspected,
                       "evidence": [{"k": "corroborator", "v": c} for c in cors]})
    ex = {"primary": "adaptive" if adaptive else "unknown", "ai": ai, "labels": labels}
    if react is not None:
        ex["react"] = react
    a = {"entity": f"ip:{ip}", "kind": "ip", "start": T0 + start, "end": T0 + start + 600,
         "signals": [_sig(k) for k in signals], "analysis": {"verdict": verdict},
         "classification": {"execution": ex}, "outcome": {"level": outcome or "none"}}
    if tooling:
        a["tooling"] = tooling
    if campaign:
        a["campaign"] = campaign
    return a


def _row(ip, *, verdict="likely_malicious", max_risk=9, requests=100, cisa=None, ctx=None,
         allowlist=None, full_chain_observed=False, react=None, ai="unconfirmed", campaigns=(),
         first=0.0, anomalies=1, multi_client=False):
    rr = {"sessions": 1, "family": 1 if react == "fired" else 0, "partial": 0,
          "fired": {"think": 1, "rephrase": 1, "follow": 1} if react == "fired" else
          {"think": 0, "rephrase": 0, "follow": 0}, "missing": ["multi_client"] if multi_client
          else [], "contra": {c: 0 for c in RX.CONTRAS}, "best": None, "not_assessed": 0,
          "raised": 0}
    r = {"ip": ip, "verdict": verdict, "max_risk": max_risk, "requests": requests,
         "first_seen": T0 + first, "last_seen": T0 + first + 3600.75, "campaigns": list(campaigns),
         "anomalies": anomalies, "full_chain": full_chain_observed,
         "full_chain_observed": full_chain_observed,
         "classify": {"ai": ai, "attack_tier_max": "high" if verdict == "likely_malicious"
                      else "medium", "react": rr}}
    if cisa is not None:
        r["cisa"] = cisa
    if ctx is not None:
        r["ctx"] = ctx
    if allowlist is not None:
        r["allowlist"] = allowlist
    return r


def _cisa(ids, attributed=True, shared=False, authorized=False, cats=None):
    return {"ids": list(ids), "attributed": attributed, "shared_egress": shared,
            "authorized": authorized, "claimed": False, "categories": cats or {}}


def _report(rows, anoms, *, kept=None, total=None, ctx_ips=None, window_end="2026-12-14T23:59:56Z"):
    rep = {"ips": {"rows": rows, "rows_kept": kept if kept is not None else len(rows),
                   "rows_total": total if total is not None else len(rows), "totals": {}},
           "anomalies": anoms, "window": {"start": "2026-12-14T00:00:06Z", "end": window_end},
           "sources": {"mde_proc": 1}, "parse_stats": {"waf": 10}}
    if ctx_ips is not None:
        rep["context"] = {"ips": ctx_ips}
    return rep


WEB = ("adaptive_mutation", "waf_attack", "aspnet_probe")
TEL = {"id": "K0001", "kill_chain": {"events": [{"source": "mde_proc"}]}}


def _hand() -> list[dict]:
    c = []

    def case(name, rows, anoms, threat_ips=None, cfg=None, **kw):
        c.append({"name": name, "report": _report(rows, anoms, **kw), "threat_ips": threat_ips,
                  "cfg": cfg or {}})

    ip = "203.0.113.150"
    case("telemetry_web", [_row(ip, campaigns=["K0020"])],
         [_anom(ip, WEB, outcome="confirmed", react=_react(), campaign={"id": "K0020", **TEL})])
    case("web_only", [_row(ip)], [_anom(ip, WEB)])
    case("web_one_signal", [_row(ip)], [_anom(ip, ("waf_attack",), outcome="confirmed")])
    case("web_claims_only", [_row(ip)],
         [_anom(ip, ("agent_ua", "scanner_ua", "cisa_ioc", "threat_intel_ip",
                     "stage_progression"), outcome="confirmed")])
    case("web_not_lm", [_row(ip, verdict="suspicious")], [_anom(ip, WEB, outcome="confirmed",
                                                                  verdict="suspicious")])
    case("intel_static_web", [_row(ip)], [_anom(ip, WEB)], threat_ips=["203.0.113.0/24"])
    case("intel_web031_telemetry", [_row(ip)],
         [_anom(ip, ("threat_intel_ip", "waf_attack"), outcome="confirmed")])
    case("intel_splunk_ti", [_row(ip, ctx={"ti": {"hit": True}})], [_anom(ip, WEB)])
    case("intel_es_activity", [_row(ip, ctx={"tm": 2})], [_anom(ip, WEB)])
    case("intel_context_ips", [_row(ip)], [_anom(ip, WEB)], ctx_ips={ip: {"ti": 1}})
    # review F2: the evidence of another family never also supplies the web verdict
    case("web_verdict_from_intel_only", [_row(ip)],
         [_anom(ip, ("threat_intel_ip", "payload_pattern", "waf_attack"))])
    case("web_verdict_from_kill_chain_only", [_row(ip, campaigns=["K0021"])],
         [_anom(ip, ("payload_pattern", "waf_attack"), outcome="confirmed",
                campaign={"id": "K0021", "kill_chain": {"full_chain": True, "events": [
                    {"source": "mde_proc"}]}, "success": {"login_ok": 1}})])
    case("web_verdict_own", [_row(ip)],
         [_anom(ip, ("threat_intel_ip", "payload_pattern", "waf_attack", "aspnet_probe"))])
    case("cisa_ip_weak", [_row(ip, cisa=_cisa([CISA_IP], cats={"ip": 3}))], [_anom(ip, WEB)])
    case("cisa_ip_ja4_medium", [_row(ip, cisa=_cisa([CISA_IP, CISA_JA4],
                                                     cats={"ip": 3, "ja4": 3}))],
         [_anom(ip, WEB)])
    case("cisa_claim_only", [_row(ip, cisa=_cisa([CISA_UA, CISA_STRING],
                                                  cats={"ua": 5, "string": 5}))],
         [_anom(ip, WEB, outcome="confirmed")])
    case("cisa_shared", [_row(ip, cisa=_cisa([CISA_IP_SHARED], shared=True))],
         [_anom(ip, WEB)], threat_ips=[ip])
    case("full_chain_context_only", [_row(ip, full_chain_observed=True)], [_anom(ip, WEB)])
    case("three_families", [_row(ip)], [_anom(ip, WEB, outcome="confirmed")],
         threat_ips=[ip])
    case("min_families_3", [_row(ip)], [_anom(ip, WEB, outcome="confirmed")],
         cfg={"hifi_min_families": 3})
    case("web_min_signals_3", [_row(ip)], [_anom(ip, WEB[:2], outcome="confirmed")],
         cfg={"hifi_web_min_signals": 3})
    al_hidden = {"net": ip + "/32", "conflict": []}
    al_conf = {"net": ip + "/32", "conflict": ["threat_intel"]}
    case("allowlisted_hidden", [_row(ip, allowlist=al_hidden)],
         [_anom(ip, WEB, outcome="confirmed")])
    case("allowlisted_conflict", [_row(ip, allowlist=al_conf)],
         [_anom(ip, WEB, outcome="confirmed")], threat_ips=[ip])
    case("prev_threat_intel", [_row(ip, allowlist=al_conf)], [_anom(ip, WEB)])
    # block-list exclusions
    rows, anoms = [], []
    for k, (addr, kw) in enumerate((("10.1.2.3", {}), ("100.64.1.1", {}), ("127.0.0.1", {}),
                                    ("fe80::1", {}), ("198.51.100.9", {"multi_client": True}),
                                    ("2001:db8::7", {}), ("198.51.100.10", {}),
                                    ("192.0.2.1", {}))):
        rows.append(_row(addr, first=k * 10.0, **kw))
        anoms.append(_anom(addr, WEB, outcome="confirmed", start=k * 10.0))
    case("blocklist_exclusions", rows, anoms, cfg={"trusted_proxies": ["198.51.100.10/32"]})
    # sort: families, risk (None last), requests, address
    rows = [_row("198.51.100.30", max_risk=None), _row("198.51.100.4", max_risk=7),
            _row("198.51.100.31", max_risk=9, requests=50),
            _row("198.51.100.32", max_risk=9, requests=500), _row("2001:db8::1", max_risk=9,
                                                                   requests=500)]
    anoms = [_anom(r["ip"], WEB, outcome="confirmed") for r in rows]
    anoms.append(_anom("198.51.100.4", ("threat_intel_ip",)))
    case("sort_order", rows, anoms)
    # cell safety: a formula-looking campaign id, a control character in an id
    case("cells", [_row(ip, campaigns=["=HYPERLINK", "K1\x07"])],
         [_anom(ip, WEB, outcome="confirmed",
                campaign={"id": "=cmd", "kill_chain": {"events": []}})])
    case("truncated", [_row(ip)], [_anom(ip, WEB, outcome="confirmed")], kept=1, total=40)
    case("no_rows", [], [_anom(ip, WEB)])
    # AI fidelity
    case("aifid_raised", [_row(ip, ai="suspected", react="fired")],
         [_anom(ip, WEB, ai="suspected", suspected="medium", cors=("intel",),
                react=_react(effect="raised"))])
    # mode strict (or the family on another session): fired, no corroborator, no tier
    case("aifid_k0_rf", [_row(ip, react="fired")], [_anom(ip, WEB, react=_react())])
    # mode raise: the family alone gives ai_suspected low, behaviour only (74 reactions: the
    # pause line shows the median bin over all of them, not the sampled median)
    case("aifid_k0_alone", [_row(ip, ai="suspected", react="fired")],
         [_anom(ip, WEB, ai="suspected", suspected="low",
                react=_react(effect="behaviour_only", n=74))])
    # review F1: one session corroborated (medium), another behaviour only: the address is
    # never described as behaviour only
    case("aifid_mixed_corroborated", [_row(ip, ai="suspected", react="fired")],
         [_anom(ip, WEB, ai="suspected", suspected="medium", cors=("campaign", "ja4"),
                react=_react(effect="none")),
          _anom(ip, WEB, ai="suspected", suspected="low", start=900.0,
                react=_react(effect="behaviour_only", n=20))])
    # review F3: the family fired but adaptive is below medium: the blocker is the
    # precondition, not a missing corroborator
    case("aifid_rf_no_adaptive", [_row(ip, react="fired")],
         [_anom(ip, WEB, adaptive="low", react=_react())])
    case("aifid_no_adaptive", [_row(ip)], [_anom(ip, WEB, adaptive="low", react=_react(
        family="partial", rephrase="not_fired", follow="missing"))])
    case("aifid_contra", [_row(ip)], [_anom(ip, WEB, react=_react(
        family="contra", think="contra", reason="script"))])
    case("aifid_confirmed", [_row(ip, ai="confirmed")],
         [_anom(ip, WEB, ai="confirmed", tooling={"tool": "x"}, react=_react())])
    case("aifid_not_assessed", [_row(ip)], [_anom(ip, WEB, react=RX.not_assessed(
        "shared_identity"))])
    return c


def _seeded(seed: int, n: int) -> list[dict]:
    rnd = random.Random(seed)
    out = []
    kinds = sorted(SIG_SEV)
    for i in range(n):
        rows, anoms = [], []
        for j in range(rnd.randint(1, 6)):
            addr = f"198.51.{100 + rnd.randint(0, 1)}.{rnd.randint(1, 254)}"
            if any(r["ip"] == addr for r in rows):
                continue
            sigs = tuple(rnd.sample(kinds, rnd.randint(0, 4)))
            verdict = rnd.choice(("likely_malicious", "suspicious", "benign"))
            cisa = None
            if rnd.random() < 0.3:
                cisa = _cisa(rnd.sample([CISA_IP, CISA_JA4, CISA_UA, CISA_STRING],
                                        rnd.randint(1, 2)), attributed=rnd.random() < 0.7)
            ctx = {"ti": {"hit": True}} if rnd.random() < 0.15 else None
            al = None
            if rnd.random() < 0.15:
                al = {"net": addr + "/32", "conflict": rnd.choice(([], ["threat_intel"]))}
            rows.append(_row(addr, verdict=verdict, max_risk=rnd.choice((None, 3, 7, 9, 10)),
                             requests=rnd.randint(1, 900), cisa=cisa, ctx=ctx, allowlist=al,
                             first=float(j * 60), full_chain_observed=rnd.random() < 0.1))
            anoms.append(_anom(addr, sigs, verdict=verdict,
                               outcome=rnd.choice(("confirmed", "indicated", None)),
                               react=_react() if rnd.random() < 0.3 else None, start=j * 60.0))
        ti = [rows[0]["ip"]] if rows and rnd.random() < 0.3 else None
        out.append({"name": f"seeded_{seed}_{i}", "report": _report(rows, anoms),
                    "threat_ips": ti, "cfg": {}})
    return out


def cases() -> list[dict]:
    return _hand() + _seeded(31, 12)


def expected(case: dict) -> dict:
    from .config import Config
    cfg = Config.from_dict(case["cfg"]) if case["cfg"] else None
    rep = json.loads(json.dumps(case["report"], sort_keys=True))
    out = {}
    for mode in ("hide", "show"):
        out[mode] = hifi.evaluate(rep, case["threat_ips"], cfg, allowlisted=mode)
    meta = {"run": "vec", "window_end": rep["window"]["end"]}
    exports = {f: hifi.export(out["hide"]["rows"], f, meta) for f in hifi.FORMATS}
    ips = [r["ip"] for r in rep["ips"]["rows"]]
    return {**case, "evaluate": out, "exports": exports,
            "families": {ip: hifi.families_of(rep, ip, case["threat_ips"], cfg) for ip in ips},
            "aifid": {ip: aifid.reasons(rep, ip, cfg) for ip in ips}}


def vectors() -> dict:
    return {"version": hifi.HIFI_VERSION, "cases": [expected(c) for c in cases()]}
