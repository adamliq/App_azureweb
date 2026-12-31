"""Reaction to failures (DESIGN.md section 30): the pause after failures (T), rephrasing after
WAF blocks (P) and parameter follows after request-shape errors (F), on hand-built request
streams (webprint.rvectors) with no literal payload, the bounded per-session state, the packed
form and the classification ladder (raise to medium, never above, never a score)."""
from __future__ import annotations

import copy
import random

import pytest

from webprint import classify as C
from webprint import react as RX
from webprint import rvectors as RV
from webprint import xmetrics as XM
from webprint.config import Config, REACTION_MODES
from webprint.route import class_shape, payload_shape3, query_preredacted, raw_class

HAND = RV._hand()


def _state(block, key):
    v = block.get(key)
    return v.get("state") if isinstance(v, dict) else None


@pytest.mark.parametrize("s", HAND, ids=[s["name"] for s in HAND])
def test_hand_scenarios(s):
    """Each hand-built stream gives the outcome it was built for."""
    e = RV.expected(s)
    b = e["react"]
    for k, want in s["expect"].items():
        if k in ("family",):
            assert b["family"] == want, (b["family"], b.get("reason"))
        elif k == "reason":
            assert b["reason"] == want
        elif k in ("think", "rephrase", "follow"):
            st, _, why = want.partition(":")
            assert _state(b, k) == st, (k, b[k])
            if why:
                assert b[k]["reason"] == why, (k, b[k])
        elif k == "retries_excluded":
            assert b["think"]["retries_excluded"] > 0
        elif k == "no_latency":
            assert b["think"]["no_latency"] > 0 and "no_latency" in b["think"]["missing"]
        elif k == "reencoded":
            assert b["rephrase"]["reencoded"] > 0
        elif k == "basis":
            assert b["rephrase"]["basis"] == want
        elif k == "after_block":
            assert b["rephrase"]["after_block"] == want
        else:
            raise AssertionError(k)


def test_family_needs_two_signals_and_no_contra():
    T = {"state": "fired", "reason": None}
    N = {"state": "not_fired", "reason": None}
    X = {"state": "contra", "reason": "human"}
    assert RX.family_of({"think": T, "rephrase": T, "follow": N}) == ("fired", None)
    assert RX.family_of({"think": T, "rephrase": N, "follow": N}) == ("partial", None)
    assert RX.family_of({"think": X, "rephrase": T, "follow": T}) == ("contra", "human")
    assert RX.family_of({"think": N, "rephrase": N, "follow": N}) == ("not_fired", None)


def test_seeded_streams_are_deterministic_and_bounded():
    for s in RV._seeded(29, 24):
        a, b = RV.expected(s), RV.expected(copy.deepcopy(s))
        assert a["react"] == b["react"] and a["xm_react"] == b["xm_react"]
        x = a["xm_react"]
        if x and x.get("pools"):
            for p in x["pools"].values():
                if p:
                    assert sum(p["hist"]) == p["n"]


def test_racc_bounds():
    """The per-session reaction state is bounded (memory guard): 32 samples per pool, 32
    shapes, 8-entry route and follow rings, whatever the stream length."""
    rx = XM.RAcc()
    rnd = random.Random(5)
    for i in range(5000):
        rx.pools[i % 2].add(rnd.uniform(0, 30), False, False, False)
        rx.remember(rnd.getrandbits(32) | 1, rx.route_slot(rnd.getrandbits(32) | 1))
    assert all(len(p.samp) <= XM.REACT_SAMPLES for p in rx.pools)
    assert len(rx.sh) == XM.REACT_SHAPES and len(rx.ring) == XM.REACT_ROUTES
    assert rx.shapes_sat
    assert XM.REACT_SAMPLES == 32 and XM.REACT_SHAPES == 32 and XM.REACT_ROUTES == 8
    assert XM.REACT_FOLLOW_RING == 8


def test_racc_worst_case_size():
    """Memory guard: one open session's reaction state, every buffer full, stays under 5 KB
    (measured about 4.4 KB in CPython; allocated only after a failure, released at finish)."""
    import sys
    rx = XM.RAcc()
    rnd = random.Random(5)
    for i in range(3000):
        rx.pools[i % 2].add(rnd.uniform(0, 30), False, False, False)
        rx.remember(rnd.getrandbits(32) | 1, rx.route_slot(rnd.getrandbits(32) | 1))
        if len(rx.rp_routes) < XM.REACT_ROUTES:
            rx.rp_routes.append(rnd.getrandbits(32))
            rx.rs_routes.append(rnd.getrandbits(32))
        rx.fr.append(["/r", ("a", "b"), "GET", float(i), False])
        del rx.fr[:-XM.REACT_FOLLOW_RING]
    rx.bk = ["h", "/r", 1, 1.0, 0.0, 0.0, 0, True, 1, True]
    seen: set = set()

    def size(o) -> int:
        if id(o) in seen or isinstance(o, str):
            return 0
        seen.add(id(o))
        n = sys.getsizeof(o)
        if isinstance(o, (list, tuple, set)):
            n += sum(size(v) for v in o)
        elif hasattr(type(o), "__slots__"):
            n += sum(size(getattr(o, s)) for s in type(o).__slots__ if hasattr(o, s))
        return n
    total = size(rx)
    assert total <= 5120, total


def test_bins():
    edges = (0.25, 0.5, 1.0, 2.0, 4.0, 7.0, 10.0, 20.0, 60.0)
    assert XM.REACT_BINS == edges
    assert XM.react_bin(0.0) == 0 and XM.react_bin(0.99) == 2 and XM.react_bin(1.0) == 3
    assert XM.react_bin(10.0) == 6          # 10 s is the closed top of the planner band
    assert XM.react_bin(10.01) == 7 and XM.react_bin(600) == 9


def test_pack_round_trip():
    for s in HAND:
        b = RV.expected(s)["react"]
        u = RX.unpack(RX.pack(b))
        if b["family"] in ("not_assessed",):
            assert u["st"] == "not_assessed"
            continue
        assert u["st"] == b["family"]
        assert set(RX.fired_subs(b)) == {k for k, x in (("think", "T"), ("rephrase", "P"),
                                                        ("follow", "F")) if u[x] == "fired"}
    assert RX.unpack(0) is None and RX.pack(None) == 0


# --- shapes ---------------------------------------------------------------------------------

def _pct(s):
    return "".join("%{:02X}".format(ord(c)) if not c.isalnum() else c for c in s)


def test_shape_classes():
    q = chr(39)
    assert class_shape("abcDEF 123", False) == class_shape("x 9", False)
    assert class_shape("a" + q + "b", False) != class_shape("a b", False)
    a = "1" + q + " " + "o" + "r" + " 1=1"
    b = "1" + q + " " + "an" + "d" + " 1=1"
    ps_a = payload_shape3("/r", "id=" + _pct(a))
    ps_b = payload_shape3("/r", "id=" + _pct(b))
    assert ps_a[0] == ps_b[0]                         # wording never survives (claims)
    double = payload_shape3("/r", "id=" + _pct(_pct(a)))
    assert double[0] == ps_a[0] and double[1] != ps_a[1]   # an encoding round: same shape
    assert raw_class("%27") != raw_class("%2527")
    assert payload_shape3("/r", "") == (0, 0, False)


def test_shape_ignores_opaque_tokens():
    """Review F1: a random cache-buster, id or timestamp is one class, so a payload list
    replayed with a fresh nonce on every request keeps its shapes; the payload's own
    punctuation still separates rephrasings, and percent escapes never join a token."""
    q = chr(39)
    base = "id=" + _pct("1" + q + " " + "o" + "r" + " 1=1")
    shapes = {payload_shape3("/r", base + "&cb=" + cb)[:2] for cb in
              ("x7k2m9pq", "abcdefgh", "12345678", "q9w8e7r6t5", "zz00zz00")}
    assert len(shapes) == 1
    assert len({payload_shape3("/r", base + "&rid=" + v)[0] for v in
                ("3f2a-9c1d-11ee-8b4f", "0000-ab12-ffff-9999", "2026-01-01T10:00:00")}) == 1
    assert class_shape("x7k2", False) == class_shape("9z9", False) == "w"
    assert class_shape("a.b", False) == "a.a" and class_shape("........", False) == "."
    other = "id=" + _pct("1" + q + ")" + " " + "an" + "d" + " x(5)") + "&cb=x7k2m9pq"
    assert payload_shape3("/r", other)[0] != payload_shape3("/r", base + "&cb=x7k2m9pq")[0]
    assert raw_class("%271") == "%a9" and raw_class("%27x1") == "%aw"   # escapes stay apart
    assert raw_class("%2F") != raw_class("%2f")
    s = RV.cachebuster_replay((1.5, 5.0))
    b = RV.expected({"name": "cb", "cfg": {}, "view": ["ip", "ip:203.0.113.9", "203.0.113.9", []],
                     "requests": s, "expect": {}})["react"]
    assert b["rephrase"]["state"] == "contra" and b["rephrase"]["reason"] == "replay"
    assert b["family"] != "fired"


def test_preredacted_queries_have_no_shape():
    """A query redacted upstream (R2) is recognised and gives no shape; an ordinary one does."""
    from webprint.route import redact_query
    raw = "id=" + _pct("1" + chr(39) + " " + "o" + "r" + " 1=1") + "&page=2"
    red = redact_query(raw)
    assert red != raw and query_preredacted(red)
    assert payload_shape3("/r", red)[:2] == (0, 0) and payload_shape3("/r", red)[2]
    assert not query_preredacted(raw) and payload_shape3("/r", raw)[0] != 0
    assert not query_preredacted("page=2")


# --- classification -----------------------------------------------------------------------

def test_modes():
    assert REACTION_MODES == ("raise", "off")
    with pytest.raises(ValueError):
        Config(ai_reaction_mode="corroborate")
    with pytest.raises(ValueError):
        Config(hifi_min_families=4)


def test_texts_carry_no_value():
    """Reason texts are templates: counts, seconds and shares only."""
    for code in RX.MISSING_CODES:
        t = RX.MISSING_TEXT[code]
        assert "{" not in t.replace("{n}", "").replace("{k}", "")
    assert RX.NOTE == "observed client behaviour; not proof of AI involvement"


# --- the ladder (design 3, review R6/R7): property loops over random classify cases ---------

RANK = {None: 0, "low": 1, "medium": 2, "high": 3}


def _fired_block():
    sub = {"state": "fired", "reason": None, "missing": []}
    return {"v": RX.REACT_VERSION, "family": "fired", "reason": None,
            "think": dict(sub), "rephrase": dict(sub), "follow": dict(sub), "effect": "none",
            "note": RX.NOTE}


def _labels(ex):
    return {x["label"]: x["confidence"] for x in ex["labels"]}


def test_reaction_raises_low_to_medium_only():
    """The reaction family only ever raises a corroborated (k = 1) ai_suspected from low to
    medium; never without a corroborator, never above medium or the completeness cap, never
    another label, the attack axis or the primary; mode off changes nothing."""
    from webprint.cvectors import random_cases
    rnd = random.Random(301)
    seen_raise = 0
    for case in random_cases(rnd, 500):
        kw = dict(case["kw"])
        f0 = {k: v for k, v in case["features"].items() if k != "react"}
        f1 = dict(f0, react=_fired_block())
        a = C.classify(f0, case["signals"], Config(), **kw)
        b = C.classify(f1, case["signals"], Config(), **kw)
        off = C.classify(f1, case["signals"], Config(ai_reaction_mode="off"), **kw)
        la, lb = _labels(a["execution"]), _labels(b["execution"])
        assert a["attack"] == b["attack"] == off["attack"]
        for lab in ("scripted", "interactive", "adaptive", "ai_confirmed"):
            assert la.get(lab) == lb.get(lab)
        assert ("ai_suspected" in la) == ("ai_suspected" in lb)     # never creates an AI tier
        if "ai_suspected" in lb:
            assert RANK[lb["ai_suspected"]] >= RANK[la["ai_suspected"]]
            assert RANK[lb["ai_suspected"]] <= 2
            cap = (kw.get("completeness") or {}).get("cap")
            if cap:
                assert RANK[lb["ai_suspected"]] <= RANK[cap]
            if lb["ai_suspected"] != la["ai_suspected"]:
                seen_raise += 1
                assert b["execution"]["react"]["effect"] == "raised"
                lab = next(x for x in b["execution"]["labels"] if x["label"] == "ai_suspected")
                assert lab["because"][-1].startswith("failure-conditioned reaction pattern")
                assert {"k": "reaction", "v": "T+P+F"} in lab["evidence"]
        assert _labels(off["execution"]) == la
        assert off["execution"]["primary"] == a["execution"]["primary"] == b["execution"]["primary"]
        if b["execution"]["primary"] in ("interactive", "mixed"):
            assert b["execution"]["react"]["family"] == "contra"
            assert b["execution"]["react"]["reason"] == "interactive"
        assert "react" not in a["execution"]
    assert seen_raise > 0


def test_reaction_never_changes_scores():
    """Execution assessment never changes a score or verdict: the heuristic analyst reads the
    same anomaly with and without the reaction block."""
    from webprint.analyst import heuristic_analysis
    rnd = random.Random(303)
    from webprint.cvectors import random_cases
    for case in random_cases(rnd, 100):
        a = {"entity": "ip:203.0.113.9", "kind": "ip", "types": ["OUTLIER"], "nn_score": 0.9,
             "signals": [dict(x, text=x.get("text", x["kind"])) for x in case["signals"]],
             "features": dict(case["features"])}
        b = copy.deepcopy(a)
        b["features"]["react"] = _fired_block()
        ha, hb = heuristic_analysis(a, "OUTLIER"), heuristic_analysis(b, "OUTLIER")
        assert ha["risk_score"] == hb["risk_score"] and ha["verdict"] == hb["verdict"]


def test_prompt_withholds_reaction_details():
    """features.react never reaches the model; the reaction because-line is replaced by a fixed
    text (DESIGN.md 30, R4)."""
    from webprint import analyst
    because = "failure-conditioned reaction pattern: pauses after blocks, rephrased retries; " \
              "observed behaviour, not proof"
    a = {"session_id": "s", "entity": "ip:203.0.113.9", "display": "203.0.113.9",
         "kind": "ip", "types": ["OUTLIER"], "signals": [],
         "features": {"r60": 3, "react": {"think": {"median_s": 3.21, "n": 17}}},
         "classification": {"statement": "Adaptive automation; " + because,
                            "execution": {"primary": "adaptive", "ai": "suspected", "labels": [
                                {"label": "ai_suspected", "confidence": "medium",
                                 "because": ["an attributed CISA address", because],
                                 "evidence": [{"k": "reaction", "v": "TP"}]}],
                                "react": {"family": "fired"}}}}
    p = analyst.build_prompt(a, "OUTLIER")
    assert "3.21" not in p and "failure-conditioned" not in p and '"react"' not in p
    assert analyst.REACT_WITHHELD in p and "an attributed CISA address" in p
    assert '"reaction"' not in p
