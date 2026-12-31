"""The two-axis classification (DESIGN.md 13.14, classification sections D, E.1, F and H.2/H.3).

* behaviour on the planted demo scenarios (the committed demo report, synth seed 7) and on
  session-level scenarios built here from request streams (H.2);
* seeded property loops (H.3, plain ``random``, 500 cases each): claims never raise an
  execution tier or create an AI tier, removing host tooling never confirms AI, slowing a
  stream down never makes it more scripted, the label invariants, the statement ending;
* the packed cell, report.classify counts, the analyst-verdict update and the LLM clamp (D.5).
"""
from __future__ import annotations

import copy
import gzip
import json
import random
from pathlib import Path

import pytest

from webprint import classify as C
from webprint import classify_rules as CR
from webprint import xmetrics
from webprint import xvectors as X
from webprint.config import Config
from webprint.cvectors import base, random_cases, sig
from webprint.fingerprint import fingerprint_agg

ROOT = Path(__file__).resolve().parent.parent
DEMO_REPORT = ROOT / "docs" / "demo" / "data" / "report.py.json.gz"
RANK = {None: 0, "low": 1, "medium": 2, "high": 3}
CTX = {"referer": True, "waf": True, "bot": False}


@pytest.fixture(scope="module")
def demo():
    return json.loads(gzip.decompress(DEMO_REPORT.read_bytes()))


def _anoms(r, entity):
    return [a for a in r["anomalies"] if a["entity"] == entity]


def _labels(ex) -> dict:
    return {x["label"]: x["confidence"] for x in ex["labels"]}


# ------------------------------------------------------------------ demo scenarios (H.2)

ALONE = ("High-confidence automated attack with adaptive behaviour; AI assistance suspected "
         "(low: failure-conditioned reaction pattern: pause after failures, rephrased after "
         "blocks, new parameter after errors; behaviour only, observed, not proof).")


def _behaviour_only(ex):
    """The planner's AI state with no corroborator in the demo: "AI assistance suspected" at
    low from the reaction signals alone (the user's decision of 2026-12-31)."""
    assert ex["primary"] == "ai_suspected" and ex["ai"] == "suspected"
    lab = next(x for x in ex["labels"] if x["label"] == "ai_suspected")
    assert lab["confidence"] == "low" and lab["score"] == 0
    assert lab["evidence"] == [{"k": "reaction", "v": "T+P+F"}]
    assert ex["react"]["effect"] == "behaviour_only"
    assert _labels(ex)["adaptive"] == "high"


def test_artex_full_chain_is_adaptive_attack_high_ai_suspected_low(demo):
    a = _anoms(demo, "ip:203.0.113.150")[0]
    c = a["classification"]
    assert c["attack"] == {**c["attack"], "tier": "high", "basis": "analyst", "outcome": "confirmed"}
    ex = c["execution"]
    _behaviour_only(ex)
    assert _labels(ex)["scripted"] == "high"
    # the user agent is a claim, never AI evidence
    assert any(x["kind"] == "agent_ua" and x["value"] == "artex" for x in ex["claims"])
    assert c["statement"] == ALONE
    acts = a["analysis"]["recommended_actions"]
    assert any(x.startswith("Adaptive automated attack (AI involvement suspected)") for x in acts)


def test_artex_web_only_is_adaptive_and_indicated(demo):
    a = _anoms(demo, "ip:198.51.100.160")[0]
    c = a["classification"]
    _behaviour_only(c["execution"])
    assert c["statement"] == ALONE
    assert c["attack"]["tier"] == "high" and c["attack"]["outcome"] in ("indicated", "attempted")
    assert c["attack"]["outcome"] != "confirmed"


def test_vuln_scanner_is_scripted_not_adaptive(demo):
    for ent in ("ip:198.51.100.23", "ip:192.0.2.10"):
        for a in _anoms(demo, ent):
            ex = a["classification"]["execution"]
            labs = _labels(ex)
            assert ex["primary"] == "scripted" and labs["scripted"] == "high", ent
            assert "adaptive" not in labs and ex["ai"] == "unconfirmed"
            # not adaptive: no adaptive-attack action from a scanner's stage progression
            assert not any(x.startswith("Adaptive automated attack")
                           for x in a["analysis"]["recommended_actions"])


def test_benign_lookalikes_never_reach_an_ai_tier_or_interactive_high(demo):
    cells = [r["cls"] for r in demo["results"]]
    assert len(cells) == demo["sessions"]
    planner = {"ip:203.0.113.150", "ip:198.51.100.160"}
    for r in demo["results"]:
        c = r["cls"]
        if r["entity"] in planner:          # the behaviour-only low of the planner only
            assert c["ai"] == "s" and "ai_suspected:l" in c["l"], r["entity"]
        else:
            assert c["ai"] == "u", r["entity"]
        assert "interactive:h" not in c["l"] and "ai_suspected:h" not in c["l"]
        assert "ai_suspected:m" not in c["l"]
    partner = [r["cls"] for r in demo["results"] if "partner-initech" in r["entity"]]
    assert partner and all(c["a"] in ("none", "low") for c in partner)
    assert any(c["p"] == "scripted" for c in partner)


def test_report_counts_are_consistent(demo):
    rc = demo["classify"]
    cn = rc["counts"]
    assert cn["sessions"] == demo["sessions"]
    assert sum(cn["execution_primary"].values()) == cn["sessions"]
    assert sum(map(sum, cn["matrix"]["cells"])) == cn["sessions"]
    assert sum(cn["attack"]["by_basis"]["analyst"].values()) == len(demo["anomalies"])
    # recount from the compact cells of every session
    t = C.tally_new()
    for r in demo["results"]:
        c = r["cls"]
        v = _repack(c)
        assert C.unpack(v) == c
        C.tally_add(t, v)
    again = C.counts(t)
    # counts.react (DESIGN.md 30) is tallied from the sessions' packed reaction results, not
    # from the classification cells
    assert again["counts"] == {k: v for k, v in cn.items() if k != "react"}
    assert again["unknown"] == rc["unknown"]
    rx = cn["react"]
    assert rx["family"] <= rx["assessed"] <= cn["sessions"]
    assert rx["family"] == sum(1 for a in demo["anomalies"]
                               if (a["classification"]["execution"].get("react") or {})
                               .get("family") == "fired")
    assert rc["telemetry"]["tc_bands"] == again["tc_bands"]
    assert rc["config"]["thresholds_basis"] == "floors"
    assert set(rc["unknown"]["by_reason"]) <= set(CR.UNKNOWN_REASONS)
    # the anomalies' cells equal their full classification
    res = {r["session_id"]: r["cls"] for r in demo["results"]}
    for a in demo["anomalies"]:
        c = a["classification"]
        assert C.unpack(C.pack(c, c["completeness"]["tc"])) == res[a["session_id"]]


def _repack(cell: dict) -> int:
    """A packed value from a compact cell (the inverse of unpack, for the recount)."""
    labels = [{"label": x.split(":")[0], "confidence": {"l": "low", "m": "medium",
                                                         "h": "high"}[x.split(":")[1]]}
              for x in cell["l"]]
    c = {"execution": {"labels": labels, "primary": cell["p"],
                       "ai": {"u": "unconfirmed", "s": "suspected", "c": "confirmed"}[cell["ai"]],
                       "unknown_reason": cell["u"]},
         "attack": {"tier": cell["a"], "basis": "analyst" if cell["ab"] == "a" else "signals",
                    "outcome": cell["o"]}}
    return C.pack(c, cell["tc"])


def test_classification_changes_no_score(demo):
    from webprint.analyst import heuristic_analysis, primary_type
    for a in demo["anomalies"][:200]:
        with_c = heuristic_analysis(a, primary_type(a))
        b = {k: v for k, v in a.items() if k != "classification"}
        without = heuristic_analysis(b, primary_type(b))
        assert with_c["risk_score"] == without["risk_score"]
        assert with_c["verdict"] == without["verdict"]
        assert with_c["risk_factors"] == without["risk_factors"]


# ------------------------------------------------------- session-level scenarios (H.2)

def _run(rows, ua: str = "", referer: bool = True):
    s = {"name": "x", "cfg": {}, "view": ["ip", "ip:198.51.100.7", "198.51.100.7", []],
         "requests": rows}
    cfg = Config(**s["cfg"])
    from webprint.aggregate import SessionAcc
    from webprint.sessionize import View
    v = View("ip", "ip:198.51.100.7", "198.51.100.7", peers=())
    acc = SessionAcc(v, rows[0][0], cfg)
    for i, row in enumerate(rows):
        r = X.web_request(row, i)
        if ua:
            r = r._replace(ua=ua)
        acc.add(r, v)
    agg = acc.finish()
    d = fingerprint_agg(agg, None, cfg).to_dict()
    f, sigs = d["features"], d["signals"]
    ctx = dict(CTX, referer=referer)
    comp = xmetrics.completeness(f if "res" in f else None, xmetrics.is_front(f), ctx)
    tier = C.tier_signals(sigs, None)
    return C.classify(f, sigs, cfg, tier=tier, basis="signals", outcome=None,
                      completeness=comp, referer_logged=referer), f, sigs


def test_nuclei_fast_fixed_templates_is_scripted_high_not_adaptive():
    rows = [X.req(X.T0 + i * 0.3, f"/t{i}", 404 if i % 5 else 200, lat=40.0, ua="nuclei")
            for i in range(300)]
    c, _f, sigs = _run(rows, ua="Nuclei - Open-source project (github.com/projectdiscovery/nuclei)")
    labs = _labels(c["execution"])
    assert c["execution"]["primary"] == "scripted" and labs["scripted"] == "high"
    assert "adaptive" not in labs and c["execution"]["ai"] == "unconfirmed"


def test_artex_ua_curl_loop_is_scripted_with_a_claim_only():
    rows = [X.req(X.T0 + i * 20.0, "/api/status", 200, lat=30.0, ua="curl") for i in range(60)]
    c, _f, sigs = _run(rows, ua="artex/1.0")
    ex = c["execution"]
    assert "agent_ua" in {s["kind"] for s in sigs}
    assert ex["primary"] == "scripted" and ex["ai"] == "unconfirmed"
    assert "adaptive" not in _labels(ex)
    assert any(x["kind"] == "agent_ua" for x in ex["claims"])
    assert c["statement"].endswith("AI involvement unconfirmed.")


def test_slow_human_attacker_is_never_adaptive():
    rnd = random.Random(5)
    rows, t = [], X.T0
    for i in range(40):
        t += rnd.uniform(20.0, 90.0)
        rows.append(X.req(t, "/search" if i % 3 else "/product/{id}", rnd.choice((200, 200, 500)),
                          lat=120.0, ref="www.contoso.test", qk=("q",)))
    c, _f, _s = _run(rows, ua="Mozilla/5.0 Chrome/120")
    ex = c["execution"]
    assert "adaptive" not in _labels(ex)
    assert ex["primary"] in ("interactive", "unknown")
    assert _labels(ex).get("interactive") in (None, "low", "medium")


def test_browser_user_is_interactive_at_most_medium():
    rnd = random.Random(9)
    rows, t = [], X.T0
    for i in range(60):
        t += rnd.choice((0.2, 0.3, 4.0, 9.0, 25.0, 61.0, 400.0))
        static = i % 3 == 0
        rows.append(X.req(t, "/static/app.js" if static else f"/page{i % 7}", 200, lat=80.0,
                          ref="www.contoso.test", flags=X._STATIC if static else 0))
    c, _f, _s = _run(rows, ua="Mozilla/5.0 Chrome/120")
    labs = _labels(c["execution"])
    assert labs.get("interactive") in ("low", "medium")
    assert c["execution"]["ai"] == "unconfirmed"


def test_coarse_timestamps_without_latency_are_capped_and_say_so():
    rows = [X.req(X.T0 + i // 3, f"/p{i}", 404, ua="python-requests") for i in range(200)]
    c, f, _s = _run(rows, ua="python-requests/2.31")
    assert f["res"] == "1s" and f["conc_max"] is None
    for lab in c["execution"]["labels"]:
        assert RANK[lab["confidence"]] <= RANK["medium"]
    missing = {m["field"]: m["reason"] for lab in c["execution"]["labels"]
               for m in lab["missing"]}
    assert missing.get("conc_max") == "no_latency"


def test_three_requests_and_waf_only_rows_are_unknown():
    c, _f, _s = _run([X.req(X.T0 + i, f"/a{i}") for i in range(3)])
    assert c["execution"]["primary"] == "unknown"
    assert c["execution"]["unknown_reason"] == "insufficient_requests"
    rows = [X.req(X.T0 + i, f"/w{i}", 0, flags=X._WAF_ONLY, w=X.waf(blocked=True))
            for i in range(30)]
    c, _f, _s = _run(rows)
    assert c["execution"]["unknown_reason"] == "status_unknown"
    assert "with undetermined execution (most responses have no status)" in c["statement"]


def test_no_referer_logged_is_missing_not_negative():
    rows = [X.req(X.T0 + i * 0.2, f"/r{i}", 404, lat=20.0) for i in range(100)]
    c, _f, _s = _run(rows, referer=False)
    sc = next(x for x in c["execution"]["labels"] if x["label"] == "scripted")
    assert {"field": "ref_none_share", "reason": "no_referer"} in sc["missing"]


# ---------------------------------------------------------------------- property loops

def _features(rnd):
    return random_cases(rnd, 1)[0]


def _ex(case, **over):
    kw = dict(case["kw"])
    kw.update(over)
    return C.classify(case["features"], case["signals"], Config(), **kw)


def test_claims_never_raise_execution_or_create_ai():
    rnd = random.Random(101)
    claims = [sig("agent_ua", "artex", severity=3), sig("scripted_client", "python-httpx"),
              sig("payload_pattern", "prompt_injection"), sig("scanner_ua", "nuclei")]
    for _ in range(500):
        case = _features(rnd)
        before = _ex(case)
        case2 = copy.deepcopy(case)
        case2["signals"] = [s for s in case2["signals"] if s["kind"] not in
                            ("agent_ua", "scripted_client", "payload_pattern", "scanner_ua")]
        base_ex = _ex(case2)
        more = copy.deepcopy(case2)
        more["signals"] += rnd.sample(claims, rnd.randint(1, len(claims)))
        cx = more["kw"]["cx"]
        if cx is not None and rnd.random() < 0.5:
            more["kw"]["cx"] = dict(cx, categories=dict(cx["categories"], ua=3, string=1),
                                    clause="UNTRUSTED_OUTPUT", strength="strong")
        after = _ex(more)
        lb, la = _labels(base_ex["execution"]), _labels(after["execution"])
        for lab in ("ai_suspected", "ai_confirmed", "adaptive"):
            assert RANK[la.get(lab)] <= RANK[lb.get(lab)], (lab, more)
        assert after["execution"]["ai"] == base_ex["execution"]["ai"]
        # a client claim adds at most the weight-1 client item (D.2): scripted can move one
        # step at most, and only on top of non-claim evidence
        for lab in ("scripted", "interactive"):
            assert RANK[la.get(lab)] <= RANK[lb.get(lab)] + 1, (lab, more)
        if "scripted" in la:
            sc = next(x for x in after["execution"]["labels"] if x["label"] == "scripted")
            assert set(sc["groups"]) - set(CR.CLAIM_GROUPS)
        del before


def test_removing_host_tooling_never_confirms_ai():
    rnd = random.Random(103)
    for _ in range(500):
        case = _features(rnd)
        out = _ex(case, tooling=None)
        assert out["execution"]["ai"] != "confirmed"
        assert "ai_confirmed" not in _labels(out["execution"])


def test_label_invariants_and_statement_ending():
    rnd = random.Random(107)
    for _ in range(500):
        case = _features(rnd)
        out = _ex(case)
        ex = out["execution"]
        labs = _labels(ex)
        assert labs.get("interactive") != "high" and labs.get("ai_suspected") != "high"
        if "adaptive" in labs:
            assert labs["scripted"] in ("medium", "high")
        if "ai_suspected" in labs:
            assert RANK[labs["adaptive"]] >= 2
        cap = (case["kw"]["completeness"] or {}).get("cap")
        if cap:
            for lab, conf in labs.items():
                if lab != "ai_confirmed":
                    assert RANK[conf] <= RANK[cap]
        if ex["ai"] == "unconfirmed":
            assert out["statement"].endswith("AI involvement unconfirmed.")
        assert ex["primary"] in CR.PRIMARIES
        assert (ex["primary"] == "unknown") == (not labs and ex["unknown_reason"] is not None)
        for cl in ex["claims"]:
            assert cl["note"] == CR.CLAIM_NOTE
        v = C.pack(out, (case["kw"]["completeness"] or {}).get("tc"))
        assert 0 <= v < 2 ** 31
        cell = C.unpack(v)
        assert cell["p"] == ex["primary"] and cell["a"] == case["kw"]["tier"]


def test_slowing_a_stream_never_makes_it_more_scripted():
    rnd = random.Random(109)
    streams = X.metric_streams(seed=113, n_random=120)
    n = 0
    for s in streams:
        rows = s["requests"]
        if len(rows) < 10:
            continue
        k = rnd.choice((2.0, 3.0, 10.0))
        t0 = rows[0][0]
        slow = [[t0 + (r[0] - t0) * k] + r[1:] for r in rows]
        c1, _f, _s = _run(rows)
        c2, _f2, _s2 = _run(slow)
        l1, l2 = _labels(c1["execution"]), _labels(c2["execution"])
        assert RANK[l2.get("scripted")] <= RANK[l1.get("scripted")], s["name"]
        if c1["execution"]["primary"] == "interactive":
            assert c2["execution"]["primary"] != "scripted", s["name"]
        n += 1
    assert n >= 100


# ------------------------------------------------------- analyst update, clamp, prompt

def _mini_report(demo):
    r = copy.deepcopy({k: demo[k] for k in ("classify", "results", "anomalies", "sessions")})
    return r


def test_verdict_update_keeps_counts_consistent(demo):
    from webprint.analyst import _finish_classification
    r = _mini_report(demo)
    # flip three verdicts as a model might
    for a, v in zip(r["anomalies"][:3], ("benign", "likely_malicious", "suspicious")):
        a["analysis"] = dict(a["analysis"], verdict=v)
    _finish_classification(r, r["anomalies"])
    t = C.tally_new()
    for x in r["results"]:
        C.tally_add(t, _repack(x["cls"]))
    want = r["classify"]["counts"]
    assert C.counts(t)["counts"] == {k: v for k, v in want.items() if k != "react"}
    assert want["react"] == demo["classify"]["counts"]["react"]     # kept by the update
    for a in r["anomalies"][:3]:
        assert a["classification"]["attack"]["tier"] == C.tier_verdict(a["analysis"]["verdict"],
                                                                       a["signals"])


def test_llm_clamp_notes_unsupported_ai_attribution(demo):
    from webprint.analyst import RESPONSE_SCHEMA, _finish_classification, build_prompt, primary_type
    assert not {"execution", "classification"} & set(RESPONSE_SCHEMA["properties"])
    r = _mini_report(demo)
    a = next(x for x in r["anomalies"] if x["entity"] == "ip:203.0.113.150")
    a["analysis"] = dict(a["analysis"], backend="claude",
                         summary="An autonomous AI agent ran this AI-driven intrusion.")
    _finish_classification(r, [a])
    assert a["classification"]["llm_note"] == CR.LLM_NOTE
    # the summary never changes the execution axis (behaviour-only low from the engine)
    assert a["classification"]["execution"]["ai"] == "suspected"
    a["analysis"]["summary"] = "Adaptive automated attack; AI involvement unconfirmed."
    _finish_classification(r, [a])
    assert "llm_note" not in a["classification"]
    p = build_prompt(a, primary_type(a))
    ev = json.loads(p.split("<evidence>\n", 1)[1].split("\n</evidence>", 1)[0])
    cl = ev["classification"]
    # the reaction line is withheld from the model (DESIGN.md 30, R4)
    assert cl["statement"].endswith("AI assistance suspected (low: behavioural reaction "
                                    "evidence (details withheld)).")
    assert "failure-conditioned" not in p
    assert set(cl) <= {"statement", "attack", "execution", "completeness"}
    assert "metrics" not in cl and all("evidence" not in x for x in cl["execution"]["labels"])


def test_agent_ua_alone_never_triggers_the_adaptive_action():
    from webprint.analyst import heuristic_analysis
    a = {"session_id": "s", "entity": "ip:192.0.2.1", "display": "192.0.2.1", "types": ["OUTLIER"],
         "signals": [{"pillar": "structure", "kind": "agent_ua", "severity": 3, "text": "x",
                      "tags": ["artex"]}], "features": base(),
         "classification": {"execution": {"primary": "scripted", "ai": "unconfirmed"}}}
    acts = heuristic_analysis(a, "OUTLIER")["recommended_actions"]
    assert not any(x.startswith("Adaptive automated attack") for x in acts)
    a["classification"]["execution"] = {"primary": "ai_suspected", "ai": "suspected"}
    acts = heuristic_analysis(a, "OUTLIER")["recommended_actions"]
    assert any(x.startswith("Adaptive automated attack (AI involvement suspected)") for x in acts)


def test_older_aggregate_and_rule_table():
    c = C.classify({"requests": 40}, [], Config(), tier="medium", basis="signals", outcome=None,
                   completeness={"tc": None, "missing": ["older_aggregate"], "cap": None})
    assert c["execution"]["unknown_reason"] == "older_aggregate"
    from webprint.cisa import CLAIM_CATEGORIES
    assert set(CR.CISA_CLAIM_CATEGORIES) == set(CLAIM_CATEGORIES)
    gen = json.loads((ROOT / "splunk" / "ui" / "src" / "engine" / "generated" /
                      "classify_rules.json").read_text(encoding="utf-8"))
    assert gen == json.loads(json.dumps(CR.table()))
    for it in CR.ITEMS:
        assert it["group"] in CR.GROUPS and it["label"] in CR.BEHAVIOUR
        assert it["src"] != "claim" or it["w"] <= 1


def test_llm_clamp_covers_the_wording_lint_and_attribution_phrasing():
    """D.5: the clamp uses the H.5 lint regex (case-insensitive) plus common attribution
    phrasing; it uses ASCII word boundaries and case folding, as the JS twin does."""
    import test_wording as W
    def note(s):
        c = {"execution": {"ai": "unconfirmed"}}
        C.llm_clamp(c, s)
        return c.get("llm_note")
    for s in ("This is the behaviour of an AI attack agent.", "An AI attack hit the login.",
              "The attacker used an LLM to write the payloads.", "AI-agentic attack",
              "AI-agent tempo", "autonomous AI attack", "look agentic", "Agentic operations",
              "Agentic (machine-speed) attack", "payloads generated by ChatGPT"):
        assert W.FORBIDDEN.search(s) or "AI" in s or "LLM" in s or "GPT" in s
        assert note(s) == CR.LLM_NOTE, s
        assert note(s.lower()) == CR.LLM_NOTE, s
    for s in ("Scripted scanner; AI involvement unconfirmed.", "Adaptive automated attack.",
              "a\u0131 agent did it", "A\u0131-driven attack", "\u212a"):
        assert note(s) is None, s
    # every phrase the lint forbids is clamped
    for s in ("AI-agentic", "AI-agent user agent", "AI-agent kill chain",
              "behaviour of an AI attack agent", "Agentic tempo", "Agentic attack"):
        assert W.FORBIDDEN.search(s) and note(s) == CR.LLM_NOTE, s
    c = {"execution": {"ai": "confirmed"}}
    C.llm_clamp(c, "An AI attack hit the login.")
    assert "llm_note" not in c


def test_ja4_corroborator_uses_the_ja4_hits_own_confidence():
    """D.3 (d): a JA4 hit counts at >= medium of its own; a client-written UA / string hit that
    raises the session strength never turns a low JA4 hit into a second corroborator."""
    from webprint import cisa
    for cats, want in (({"ip": [0, 0, 1], "ja4": [0, 0, 1]}, ["intel"]),
                       ({"ip": [0, 0, 1], "ja4": [0, 0, 1], "ua": [1, 0, 0]}, ["intel"]),
                       ({"ip": [0, 0, 1], "ja4": [0, 1, 0]}, ["intel", "ja4"])):
        d = {"ids": [], "cats": cats, "roles": [1, 0, 0], "clause": "", "authorized": False}
        cx = cisa.anomaly_cisa(d)
        cx["ip"] = "attributed"
        assert C.corroborators(cx, False, None, None, False) == want, cats
    assert "ja4_confidence" not in cisa.anomaly_cisa(
        {"ids": [], "cats": {"ip": [1, 0, 0]}, "roles": [1, 0, 0], "clause": "",
         "authorized": False})


def test_user_agent_claims_alone_never_give_a_high_or_medium_attack_tier():
    """E.1: agent_ua and scanner_ua are client-written claims; they count as attack indicators
    at severity 1 at most, so a user agent alone never sets the tier above low."""
    for kind in ("agent_ua", "scanner_ua"):
        for sev in (1, 2, 3):
            sigs = [{"kind": kind, "severity": sev, "tags": ["x"]},
                    {"kind": "new_client", "severity": 1, "tags": []}]
            assert C.tier_signals(sigs, None) == "low", (kind, sev)
            assert C.tier_verdict("benign", sigs) == "low"
    sigs = [{"kind": "agent_ua", "severity": 3, "tags": []},
            {"kind": "waf_attack", "severity": 3, "tags": []}]
    assert C.tier_signals(sigs, None) == "high"


def test_num_matches_the_js_twin_on_large_and_non_finite_values():
    """classify.num: integral values below 1e16 as integers, anything else as the float repr
    (pyfmt.reprFloat in JS); never raises (an unvalidated config can hold inf)."""
    assert C.num(1e22) == "1e+22" and C.num(1e21) == "1e+21" and C.num(1e16) == "1e+16"
    assert C.num(1e15) == "1000000000000000" and C.num(10 ** 25) == "1e+25"
    assert C.num(float("inf")) == "inf" and C.num(float("-inf")) == "-inf"
    assert C.num(float("nan")) == "nan" and C.num(10 ** 400) == "inf"
    from webprint import cvectors as V, rollup
    from webprint.config import Config
    case = next(x for x in V.campaign_cases() if x["name"] == "adaptive by rotation")
    for rs, txt in ((1e21, "within 1e+21 s"), (float("inf"), "within inf s")):
        out = rollup.campaign(case["members"], Config(rotate_s=rs))
        assert any(txt in b for lab in out["labels"] for b in lab["because"]), rs
