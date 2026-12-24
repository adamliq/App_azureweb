"""Pattern identification (DESIGN.md section 13): the library and its matcher, motifs and
sketches, archetypes, campaigns, the ARTEX-style signals, extra sources and the kill chain, and
the engine wiring (report blocks, state, determinism).

The micro-benchmark of the hottest function (Matcher.match) runs only with WEBPRINT_BENCH=1.
"""
from __future__ import annotations

import json
import os
import random
import sys
import time
from array import array
from collections import Counter
from pathlib import Path

import numpy as np
import pytest

sys.path.insert(0, str(Path(__file__).parent))
from webprint import archetypes as AR  # noqa: E402
from webprint import campaigns as CP  # noqa: E402
from webprint import engine, extras, patterns, synth  # noqa: E402
from webprint.config import KILL_CHAIN, STAGES, UA_CLASS_BIT, Config  # noqa: E402
from webprint.fingerprint import SIGNAL_KINDS  # noqa: E402
from webprint.motifs import (STEP_SYMBOLS, _Seq, motif_text, reference_motifs,  # noqa: E402
                             reference_sequence)
from webprint.patterns import (FIDX, LIBRARY, OBS_APIM, OBS_JA4, OBS_LOGIN, OBS_WAF,  # noqa: E402
                               PATTERN_FEATURES, SIG_IDX, Matcher, PatternDef, PatternState,
                               PatternView, library_version, load_library)
from webprint.sketch import KMV, CountMin, HyperLogLog, SpaceSaving, fixed_sum  # noqa: E402

ALL_OBS = OBS_WAF | OBS_LOGIN | OBS_APIM | OBS_JA4
DAY = 86_400.0
T0 = synth.LIVE_DAY.timestamp()


# ============================================================================ exemplars

def V(kind: str = "ip", *, ua=(), timing: str = "steady", motifs=(), sigs=None, obs=ALL_OBS,
      **feats) -> PatternView:
    """A PatternView from readable parts: features by name, signals {kind: severity or
    (severity, tags)}, UA classes by name."""
    f = array("d", [0.0] * len(PATTERN_FEATURES))
    for k, v in feats.items():
        f[FIDX[k]] = float(v)
    sigbits, sev, tags = 0, bytearray(len(SIGNAL_KINDS)), set()
    for k, v in (sigs or {}).items():
        s, tg = v if isinstance(v, tuple) else (v, ())
        i = SIG_IDX[k]
        sigbits |= 1 << i
        sev[i] = s
        tags.update(f"{k}:{t}" for t in tg)
    uab = 0
    for c in ua:
        uab |= UA_CLASS_BIT[c]
    st = int(feats.get("stages", 0))
    return PatternView(f, sigbits, sev, frozenset(tags), uab, tuple(motifs), timing,
                       tuple(1 if i < st else 0 for i in range(len(STAGES))), kind, obs)


EXEMPLARS = {
    "vuln_scanner": V(ua=("scripted", "scanner"), timing="burst", motifs=("N+>S>N+",),
                      distinct_routes=400, r404=0.8, requests=600,
                      sigs={"scanner_ua": 2, "sensitive_route_probe": 2, "path_enumeration": 3,
                            "machine_speed_crawl": 2, "waf_attack": 2, "bot_manager": 1}),
    "forced_browsing": V(ua=("scripted",), timing="burst", motifs=("N+>R>N+",),
                         distinct_routes=300, r404=0.9, sigs={"path_enumeration": 3,
                                                              "machine_speed_crawl": 2}),
    "secret_harvest": V(ua=("scripted",), motifs=("S>X",), distinct_routes=10,
                        sigs={"sensitive_route_probe": (3, ("success",)), "scanner_ua": 2,
                              "path_enumeration": 2, "large_response": 2}),
    "injection_probing": V(ua=("scripted",), motifs=("B+>R>B+",), waf_blocked=40,
                           sigs={"waf_attack": (3, ("sqli",)), "waf_rule_family_spread": 2,
                                 "backend_errors": 2}),
    "waf_evasion_tuning": V(motifs=("B+>M>B+",), waf_blocked=30, mutation_through=2,
                            sigs={"waf_attack": (2, ("sqli",)),
                                  "adaptive_mutation": (2, ("encoding",)),
                                  "waf_bypass_success": 3}),
    "credential_stuffing": V(ua=("scripted", "headless"), timing="burst", motifs=("R>l+>L",),
                             login_attempts=500, login_fail_ratio=0.98, login_ok=2,
                             sigs={"credential_stuffing": 3, "periodic_beacon": 2,
                                   "failure_burst": 2, "bot_manager": 1}),
    "password_spray": V("user", timing="sparse", motifs=("l+",), login_attempts=12,
                        login_fail_ratio=1.0, nets=3, sigs={"failure_burst": 2, "new_client": 1}),
    "distributed_spray": V("net", timing="sparse", motifs=("l+",), requests=3,
                           sigs={"distributed_stuffing": 2}),
    "distributed_scan": V("net", r404=0.9, distinct_routes=5, requests=4,
                          sigs={"distributed_scan": 2}),
    "bola_enumeration": V("key", motifs=("I+>D>I+",), ids_monotonic=1, r4xx=0.3, ids_max=900,
                          sigs={"id_enumeration": 3, "large_response": 2}),
    "api_key_leak": V("key", nets=5, sigs={"ip_churn_key": 2, "novel_ua_family": 1,
                                           "scripted_client": 2, "novel_api_operation": 2,
                                           "rare_ua": 1}),
    "api_key_guessing": V(motifs=("K+",), key_errors=200, sigs={"api_key_guessing": 3}),
    "token_replay": V("user", nets=3, token_errors=5,
                      sigs={"novel_network": 2, "token_abuse": 2, "client_switch": 2,
                            "novel_ua_family": 2}),
    "scraping": V(ua=("scripted", "headless"), timing="machine", motifs=("I+>R>I+",),
                  ok_ratio=0.95, static_share=0.01, ids_max=500, distinct_routes=50,
                  sigs={"machine_speed_crawl": 2, "large_response": 2}),
    "l7_flood": V(timing="burst", motifs=("Q+>R>Q+",), r429=0.5, tempo=2000,
                  sigs={"request_flood": 3, "cache_bust": 2}),
    "web_shell_c2": V(timing="periodic", motifs=("U>C+",), write_share=0.9,
                      sigs={"periodic_beacon": 2, "rare_route": 2, "waf_bypass_success": 2}),
    "origin_bypass": V(sigs={"origin_bypass": 3, "scripted_client": 1, "rare_route": 1}),
    "xff_spoofing": V(sigs={"xff_mismatch": (2, ("rotating", "bogon"))}),
    "domain_fronting": V(ua=("scripted",), sigs={"sni_mismatch": 2}),
    "aspnet_iis_exploitation": V(motifs=("A+>B+>E", "U>C"), viewstate_500=4, distinct_routes=10,
                                 sigs={"aspnet_probe": 3, "backend_errors": 2,
                                       "adaptive_mutation": 2, "waf_attack": (2, ("rce",)),
                                       "sensitive_route_probe": (2, ("success",))}),
    "agentic_attack": V(ua=("scripted", "agent", "headless"), timing="machine",
                        motifs=("S>B>X",), distinct_routes=400, subsecond_share=0.8,
                        static_share=0.0, r4xx=0.6, r404=0.3, stages=4,
                        sigs={"agentic_tempo": 3, "adaptive_mutation": 2, "stage_progression": 3,
                              "agent_ua": 3, "aspnet_probe": 2, "failure_burst": 2,
                              "credential_stuffing": 2, "waf_rule_family_spread": 2,
                              "path_enumeration": 2, "sensitive_route_probe": 2,
                              "waf_bypass_success": 2, "client_switch": 1,
                              "periodic_beacon": 2}),
    "cisa_artex_ioc": V(ua=("scripted",), timing="steady", motifs=("R+",), distinct_routes=6,
                        ok_ratio=0.9, requests=20,
                        sigs={"cisa_ioc": (2, ("ua", "medium", "ip_attributed"))}),
    # benign archetypes
    "browser_user": V(ua=("browser",), timing="interactive", motifs=("R>W>R",), static_share=0.4,
                      ok_ratio=0.97, r404=0.01, requests=60, distinct_routes=12),
    "spa_polling": V(ua=("browser",), timing="periodic", motifs=("R+",), distinct_routes=2,
                     ok_ratio=1.0, static_share=0.05, requests=300),
    "mobile_app_sync": V("key", ua=("app",), motifs=("R>I+>R",), ok_ratio=0.98,
                         distinct_routes=8, api_share=1.0, history=30),
    "partner_cron": V("key", ua=("scripted",), timing="periodic", motifs=("R+",), history=30,
                      nets=1, ok_ratio=1.0, distinct_routes=1),
    "search_crawler": V(ua=("goodbot",), timing="burst", motifs=("R+>I+",), bot_good=300,
                        ok_ratio=0.95, static_share=0.1, distinct_routes=200),
    "uptime_monitor": V(ua=("monitor",), timing="periodic", motifs=("R+",), ok_ratio=1.0,
                        distinct_routes=1),
    "health_probe": V("origin", ua=("healthprobe",), timing="periodic", motifs=("R+",),
                      health_share=1.0, distinct_routes=1, ok_ratio=1.0),
}
BENIGN = [d.id for d in LIBRARY if d.family == "benign"]


@pytest.fixture(scope="module")
def matcher() -> Matcher:
    return Matcher(LIBRARY, Config())


def _near_miss(d: PatternDef, v: PatternView) -> PatternView:
    """The exemplar with the pattern's required evidence (every require predicate, and every
    any_of predicate) made false."""
    t = list(v.to_tuple())
    feats = array("d")
    feats.frombytes(t[0])
    sigbits, sev, tags, uab, timing = t[1], bytearray(t[2]), set(t[3]), t[4], t[6]
    motifs = list(t[5])
    for p in d.require + d.any_of:
        if p.what == "sig":
            k = p.arg.split(":", 1)[0]
            if ":" in p.arg:
                tags.discard(p.arg)
            else:
                sigbits &= ~(1 << SIG_IDX[k])
                sev[SIG_IDX[k]] = 0
        elif p.what == "f":
            i = FIDX[p.arg]
            feats[i] = (p.value - 1.0 if p.value >= 1 else p.value / 2) if p.op == ">=" else p.value + 1.0
        elif p.what == "ua":
            uab &= ~UA_CLASS_BIT[p.arg]
        elif p.what == "timing":
            timing = "steady" if p.arg != "steady" else "burst"
        elif p.what == "motif":
            motifs = [m for m in motifs if p.arg not in m]
    t[0], t[1], t[2], t[3], t[4], t[5], t[6] = (feats.tobytes(), sigbits, bytes(sev),
                                                tuple(sorted(tags)), uab, tuple(motifs), timing)
    return PatternView.from_tuple(tuple(t))


# ============================================================================== library

def test_every_pattern_has_an_exemplar():
    assert sorted(EXEMPLARS) == sorted(d.id for d in LIBRARY)
    assert len(LIBRARY) == 29


@pytest.mark.parametrize("pid", [d.id for d in LIBRARY])
def test_pattern_matches_its_exemplar(pid, matcher):
    ms = matcher.match(EXEMPLARS[pid])
    assert ms, pid
    assert ms[0].id == pid, [(m.id, m.score) for m in ms]
    assert ms[0].score >= Config().pattern_min_score
    d = next(x for x in LIBRARY if x.id == pid)
    if d.family == "attack" and d.max_confidence == "high":
        assert ms[0].confidence in ("medium", "high")
    assert ms[0].because, "a match explains itself"


@pytest.mark.parametrize("pid", [d.id for d in LIBRARY])
def test_pattern_near_miss_does_not_match(pid, matcher):
    d = next(x for x in LIBRARY if x.id == pid)
    near = _near_miss(d, EXEMPLARS[pid])
    assert pid not in [m.id for m in matcher.match(near, keep_all=True)]


@pytest.mark.parametrize("pid", [d.id for d in LIBRARY if d.family != "benign"])
def test_attack_and_abuse_patterns_do_not_match_benign_archetypes(pid, matcher):
    for b in BENIGN:
        hits = [m for m in matcher.match(EXEMPLARS[b], keep_all=True) if m.id == pid]
        assert not hits or hits[0].score < Config().pattern_min_score, (pid, b, hits[0].score)


def test_benign_archetypes_top_match_is_benign(matcher):
    for b in BENIGN:
        ms = matcher.match(EXEMPLARS[b])
        assert ms and ms[0].family == "benign", (b, [(m.id, m.score) for m in ms])


def test_gated_equals_ungated(matcher):
    rng = random.Random(5)
    views = list(EXEMPLARS.values())
    views += [_near_miss(d, EXEMPLARS[d.id]) for d in LIBRARY]
    kinds = list(SIGNAL_KINDS)
    for _ in range(400):
        sigs = {k: rng.randint(1, 3) for k in rng.sample(kinds, rng.randint(0, 6))}
        feats = {n: rng.choice((0, 0.3, 0.9, 3, 25, 400)) for n in
                 rng.sample(PATTERN_FEATURES, 8)}
        views.append(V(rng.choice(("ip", "key", "user", "net", "origin")),
                       ua=rng.sample(("browser", "scripted", "headless", "agent", "app",
                                      "goodbot", "monitor"), rng.randint(0, 2)),
                       timing=rng.choice(patterns.TIMINGS[1:]), sigs=sigs, **feats))
    for v in views:
        a = [m.to_dict() for m in matcher.match(v, gated=True)]
        b = [m.to_dict() for m in matcher.match(v, gated=False)]
        assert a == b


def test_cisa_pattern_ranks_behind_the_behavioural_attack(matcher):
    """An indicator match adds to the verdict but does not replace the behavioural attack
    (DESIGN.md 26.5): agentic_attack with a strong CISA hit stays the top match; the CISA
    pattern's own score is unchanged and it is first when nothing else matched."""
    v = EXEMPLARS["agentic_attack"]
    sigs = {k: n for k, n in zip(SIGNAL_KINDS, v.sev) if n}
    sigs["cisa_ioc"] = (3, ("ua", "strong", "ip_attributed"))
    both = V(ua=("scripted", "agent", "headless"), timing="machine", motifs=("S>B>X",),
             distinct_routes=400, subsecond_share=0.8, r4xx=0.6, r404=0.3, stages=4, sigs=sigs)
    ms = matcher.match(both)
    ids = [m.id for m in ms]
    assert ids[0] == "agentic_attack" and "cisa_artex_ioc" in ids
    c = next(m for m in ms if m.id == "cisa_artex_ioc")
    every = {m.id: m.score for m in matcher.match(both, keep_all=True)}
    assert c.score == every["cisa_artex_ioc"]                   # the score is not changed
    assert matcher.match(EXEMPLARS["cisa_artex_ioc"])[0].id == "cisa_artex_ioc"


def test_match_is_pure_and_ordered(matcher):
    v = EXEMPLARS["agentic_attack"]
    a = [m.to_dict() for m in matcher.match(v)]
    assert a == [m.to_dict() for m in matcher.match(v)]
    beh = max((m["score"] for m in a if m["family"] in ("attack", "abuse")
               and m["id"] != patterns.CISA_PATTERN), default=None)
    keys = [((-min(m["score"], beh), 1) if m["id"] == patterns.CISA_PATTERN and beh is not None
             else (-m["score"], 0)) + (patterns.FAMILY_ORDER[m["family"]], m["id"]) for m in a]
    assert keys == sorted(keys)
    assert len(a) <= Config().pattern_top_k


def test_proto_scores_enter_the_score(matcher):
    v = EXEMPLARS["vuln_scanner"]
    i = [d.id for d in LIBRARY].index("vuln_scanner")
    lo, hi = np.zeros(len(LIBRARY)), np.zeros(len(LIBRARY))
    hi[i] = 1.0
    m0 = matcher.match(v, lo)[0]
    m1 = matcher.match(v, hi)[0]
    assert m0.id == m1.id == "vuln_scanner"
    assert m1.score == pytest.approx(round(0.75 * m1.rule + 0.25, 3))
    assert m0.score == pytest.approx(round(0.75 * m0.rule, 3))


def test_library_json_round_trip_and_version(tmp_path):
    for d in LIBRARY:
        assert PatternDef.from_dict(json.loads(json.dumps(d.to_dict()))) == d
    assert library_version(LIBRARY) == patterns.LIBRARY_VERSION
    assert library_version(LIBRARY) == library_version(tuple(PatternDef.from_dict(d.to_dict())
                                                             for d in LIBRARY))
    # an override replaces in place, a new id is appended
    over = LIBRARY[0].to_dict()
    over["name"] = "Scanner (site rule)"
    new = dict(LIBRARY[-1].to_dict(), id="site_rule", name="Site rule")
    f = tmp_path / "p.json"
    f.write_text(json.dumps([over, new]))
    defs = load_library(Config(pattern_file=str(f)))
    assert defs[0].name == "Scanner (site rule)" and defs[-1].id == "site_rule"
    assert len(defs) == len(LIBRARY) + 1
    assert library_version(defs) != patterns.LIBRARY_VERSION


@pytest.mark.parametrize("bad", [
    {"family": "evil"}, {"id": "Bad Id"}, {"kinds": ["planet"]},
    {"require": [{"what": "sig", "arg": "no_such_signal"}]},
    {"support": [{"what": "f", "arg": "no_such_feature", "op": ">=", "value": 1}]},
])
def test_library_override_validation(bad):
    d = dict(LIBRARY[0].to_dict(), **bad)
    with pytest.raises(ValueError):
        PatternDef.from_dict(d)


def test_explain_lists_every_applicable_pattern(matcher):
    every = matcher.match(EXEMPLARS["agentic_attack"], keep_all=True)
    assert len(every) >= len(matcher.match(EXEMPLARS["agentic_attack"]))
    assert all(m.missing is not None for m in every)


# ================================================================== motifs and sketches

def test_motif_sketch_is_bounded_and_exact_below_capacity():
    rng = random.Random(3)
    cap = 32
    s = _Seq(3, cap, True)
    for _ in range(50_000):
        s.push(rng.randrange(len(STEP_SYMBOLS)))
    s.finish()
    assert len(s.ss) <= cap and s.ss.evictions > 0
    assert len(s.head) <= 24
    # few distinct n-grams: counts equal the list-based reference exactly
    syms = [rng.choice((3, 3, 7, 9)) for _ in range(400)]
    s = _Seq(3, 4096, False)
    for x in syms:
        s.push(x)
    s.finish()
    got = {motif_text(k, 3, "class"): n for k, n, _e in s.ss.top(len(s.ss))}
    assert got == reference_motifs(syms, 3)
    assert reference_sequence([3, 3, 7]) == [(3, 1), (7, 0)]


def test_session_motif_fields_bounded_through_sessionizer():
    from webprint.aggregate import to_aggs
    from webprint.parser import WebRequest
    from webprint.sessionize import sessionize
    cfg = Config(min_events_ip=1, motif_session_cap=16, motif_top_k=8)
    rng = random.Random(9)
    reqs = [WebRequest(id=f"r{i}", category="afd", ts=T0 + i * 0.3, resource="fd",
                       host="www.contoso.test", method=rng.choice(("GET", "POST")),
                       path=f"/p{rng.randrange(500)}", route=f"/p{rng.randrange(500)}",
                       status=rng.choice((200, 404, 403, 500, 302)), ua="python-requests/2",
                       ua_family="python-requests", client_ip="203.0.113.9",
                       socket_ip="203.0.113.9") for i in range(5000)]
    aggs = to_aggs(sessionize(reqs, cfg), cfg)
    a = max(aggs, key=lambda x: x.requests)
    assert 0 < len(a.motifs) <= cfg.motif_top_k
    assert len(a.route_motifs) <= 4
    assert len(a.step_head.split(">")) <= 24
    assert sum(a.gap_hist) == a.requests - 1 or sum(a.gap_hist) <= a.requests


def test_space_saving_bounds_and_hll_kmv_cms():
    ss = SpaceSaving(10)
    for i in range(10_000):
        ss.add(i % 37 if i % 3 else 0)
    assert len(ss) == 10 and ss.top(1)[0][0] == 0
    h1, h2 = HyperLogLog(12), HyperLogLog(12)
    for i in range(5000):
        (h1 if i % 2 else h2).add_str(f"s{i}")
    h = h1.copy()
    h.merge(h2)
    h.merge(h2)                                       # idempotent union
    assert abs(h.estimate() - 5000) < 5000 * 0.05
    k = KMV(64)
    for i in range(10):
        k.add(i * 7919)
    assert k.estimate() == 10
    cm = CountMin(1 << 12, 4)
    for i in range(1000):
        cm.add(f"m{i % 10}")
    assert cm.estimate("m3") >= 100 and cm.estimate("absent") <= 1000
    rows = np.random.default_rng(1).random((50, 8))
    assert np.array_equal(fixed_sum(rows), fixed_sum(rows[::-1]))


# =========================================================================== archetypes

def _rows(n: int, dim: int = 64, seed: int = 1) -> list[tuple[str, dict]]:
    rng = random.Random(seed)
    out = []
    centres = [[rng.randrange(dim) for _ in range(6)] for _ in range(5)]
    for i in range(n):
        c = centres[i % 5]
        r = {x: 1.0 + rng.random() * 0.1 for x in c}
        r[rng.randrange(dim)] = 0.2
        norm = sum(v * v for v in r.values()) ** 0.5
        out.append((f"s{i}", {k: v / norm for k, v in r.items()}))
    return out


def _fit(rows, cfg):
    thr = AR.sample_threshold(len(rows), cfg.archetype_sample)
    sample = sorted(((AR.in_sample(s, thr), s, r) for s, r in rows
                     if AR.in_sample(s, thr) is not None), key=lambda t: (t[0], t[1]))
    return AR.fit(AR.csr([r for _h, _s, r in sample]), cfg, dim=64)


def test_archetype_discovery_is_deterministic():
    cfg = Config(archetype_k=8, archetype_iters=30, archetype_batch=64, archetype_sample=300)
    rows = _rows(600)
    a1, c1, i1 = _fit(rows, cfg)
    a2, c2, i2 = _fit(list(reversed(rows)), cfg)    # input order does not matter
    assert [a.id for a in a1] == [a.id for a in a2]
    assert np.array_equal(c1, c2) and np.array_equal(i1, i2)
    assert 2 <= len(a1) <= 8
    sizes = [a.size for a in a1]
    assert sizes == sorted(sizes, reverse=True)
    # assignment equals a brute-force argmax
    Q = AR.csr([r for _s, r in rows[:50]])
    ids, sims = AR.assign_block(c1, Q, 0.0)
    for j, (_s, r) in enumerate(rows[:50]):
        dots = [sum(v * c1[k, col] for col, v in r.items()) for k in range(len(c1))]
        assert ids[j] == int(np.argmax(dots))
        assert sims[j] == pytest.approx(max(dots), abs=1e-5)


def test_archetype_ids_stable_across_refit():
    cfg = Config(archetype_k=8, archetype_iters=30, archetype_batch=64, archetype_sample=300)
    a1, c1, _ = _fit(_rows(600), cfg)
    thr = AR.sample_threshold(600, 300)
    rows = _rows(600, seed=1)
    sample = sorted(((AR.in_sample(s, thr), s, r) for s, r in rows
                     if AR.in_sample(s, thr) is not None))
    a2, c2, _ = AR.fit(AR.csr([r for _h, _s, r in sample]), cfg, dim=64, prev=a1, prev_centres=c1)
    assert {a.id for a in a2} == {a.id for a in a1}


def test_populations_are_idempotent_and_drift_flags():
    p = AR.Populations(2)
    for d in range(7):
        day = f"2026-12-{d + 1:02d}"
        for i in range(40):
            p.add(0, day, f"a{d}-{i}", f"k{i}")
            p.add(1, day, f"b{d}-{i}", f"k{i}")
    before = p.sess.copy()
    p.add(0, "2026-12-03", "a2-5", "k5")                 # a re-run of a day: no change
    assert np.array_equal(before, p.sess)
    arch = [AR.Archetype("A01", 1), AR.Archetype("A02", 1)]
    days = [f"2026-12-{d + 1:02d}" for d in range(7)]
    rep = AR.population_report(arch, p, days, ["2026-12-08"], {0: [80, 40], 1: [0, 0]},
                               (T0, T0 + DAY), Config())
    st = {a["id"]: a["status"] for a in rep["archetypes"]}
    assert st["A02"] == "vanished" and st["A01"] == "drift_up"
    assert rep["drift"]["jsd"] > 0


# ============================================================================ campaigns

def _cand(sid, entity, start, P="vuln_scanner", M="N+>S>N+", day=None, **kw):
    d = {"sid": sid, "entity": entity, "start": start, "end": start + 600,
         "ckey": CP._net_of(entity), "day": day or patterns.day_of(start),
         "sig": {"P": P, "M": M, "U": "go-http-client", "J": "-", "T": "interactive",
                 "H": "www.contoso-shop.test"},
         "attack": (P, 0.7, "medium"), "maxsev": 3, "success": (), "hosts": ["www.contoso-shop.test"],
         "categories": {"afd": 10}, "ips": [entity[3:]], "origins": [], "stages": {}}
    d.update(kw)
    return d


def test_campaigns_link_across_days():
    cfg = Config()
    ps = PatternState()
    day1 = [_cand("a", "ip:198.18.1.10", T0 - 2 * DAY), _cand("b", "ip:198.18.2.10", T0 - 2 * DAY + 60)]
    m1, _t, new1 = CP.link(day1, ps, cfg, "r1")
    assert len(new1) == 1 and set(m1.values()) == new1
    cid = next(iter(new1))
    # the next day, one new network with the same kit: joins the campaign (one key would not
    # be enough to found a campaign of its own)
    m2, touched, new2 = CP.link([_cand("c", "ip:198.18.3.10", T0 - DAY)], ps, cfg, "r2")
    assert not new2 and m2 == {0: cid}
    c = ps.campaigns[cid]
    CP.refresh(ps, c)
    assert len(c.days) == 2 and c.networks == 3 and c.sessions == 3
    assert CP.is_flaggable(c, cfg)
    # a different pattern never links, even with the same client and sequence
    m3, _t, _n = CP.link([_cand("d", "ip:198.18.4.10", T0, P="credential_stuffing")], ps, cfg, "r3")
    assert m3.get(0) != cid


def test_campaign_linking_is_idempotent_and_merges_into_oldest():
    cfg = Config()
    ps = PatternState()
    cands = [_cand(f"s{i}", f"ip:203.0.{i}.9", T0 + i) for i in range(4)]
    CP.link(cands, ps, cfg, "r1")
    snap = (json.dumps({k: CP.campaign_to_dict(v) for k, v in ps.campaigns.items()}, sort_keys=True),
            {k: bytes(v) for k, v in ps.campaign_hll.items()})
    CP.link(cands, ps, cfg, "r1")
    assert snap == (json.dumps({k: CP.campaign_to_dict(v) for k, v in ps.campaigns.items()},
                               sort_keys=True), {k: bytes(v) for k, v in ps.campaign_hll.items()})
    # two campaigns, then a candidate holding a key of each: merged into the older id
    ps = PatternState()

    def c(sid, ent, t, M, U, T):
        x = _cand(sid, ent, t, M=M)
        x["sig"].update(U=U, J="j", T=T, H="-")
        return x
    CP.link([c("a", "ip:1.1.1.1", T0, "A>B>C", "u1", "t1"),
             c("b", "ip:1.1.2.1", T0, "A>B>C", "u1", "t1")], ps, cfg)
    CP.link([c("c", "ip:2.1.1.1", T0 + 9, "Z>Z>Z", "u2", "t2"),
             c("d", "ip:2.1.2.1", T0 + 9, "Z>Z>Z", "u2", "t2")], ps, cfg)
    assert sorted(ps.campaigns) == ["K0001", "K0002"]
    m, _t, new = CP.link([c("e", "ip:3.1.1.1", T0 + 20, "A>B>C", "u2", "t2")], ps, cfg)
    assert not new and m == {0: "K0001"}
    assert ps.campaigns["K0002"].merged_into == "K0001"
    k1 = ps.campaigns["K0001"]
    CP.refresh(ps, k1)
    assert k1.sessions == 5 and k1.networks == 5


def test_link_groups_equals_all_pairs_reference():
    rng = random.Random(4)
    for _ in range(30):
        keys = [[f"k{rng.randrange(12)}" for _ in range(rng.randint(0, 3))] for _ in range(25)]
        groups = CP.link_groups(keys)
        comp = {}
        for g, ms in enumerate(groups):
            for i in ms:
                comp[i] = g
        for i in range(25):
            for j in range(25):
                if set(keys[i]) & set(keys[j]):
                    assert comp[i] == comp[j]
        # a candidate without keys cannot link (it is never in a group)
        assert sorted(i for g in groups for i in g) == [i for i in range(25) if keys[i]]


def test_band_keys_skip_dash_components():
    ks = CP.band_keys({"P": "vuln_scanner", "M": "-", "U": "curl", "J": "-", "T": "b3", "H": "h"})
    assert ks == ["P=vuln_scanner|U=curl|J=-|T=b3"][:0] + ["P=vuln_scanner|H=h|U=curl|T=b3"]


def test_agentic_keys_link_only_on_the_same_target():
    """Two operators running the same agentic framework (same TLS stack and motif) against
    different sites are two operations: every agentic key carries the target host."""
    a = {"P": "agentic_attack", "M": "N>M+>N", "U": "python-httpx", "J": "t13d", "T": "p4",
         "H": "portal.example"}
    b = dict(a, U="python-requests", T="m", H="www.example")
    assert not set(CP.band_keys(a)) & set(CP.band_keys(b))
    assert all("H=portal.example" in k for k in CP.band_keys(a))
    # the same framework rotating its address against the same site still links
    assert set(CP.band_keys(a)) & set(CP.band_keys(dict(a, U="python-requests")))
    # other patterns keep tooling keys: a kit returning on another site links
    sa, sb = dict(a, P="credential_stuffing"), dict(b, P="credential_stuffing")
    assert set(CP.band_keys(sa)) & set(CP.band_keys(sb))


def test_archetype_samples_are_distinct_entities():
    acc = AR.LabelAcc(1)
    for i in range(50):                      # one busy entity holds every top exemplar
        acc.add(0, (), 0.99, T0 + i, "key:apim/busy", f"s{i}", "")
    for i in range(200):
        acc.add(0, (), 0.5 + i / 1000, T0 + i, f"ip:198.51.100.{i % 100}", f"t{i}", "")
    arch = [AR.Archetype("A01", 250)]
    acc.apply(arch)
    ents = arch[0].sample_entities
    assert ents[0] == "key:apim/busy" and len(ents) == len(set(ents)) == 5
    # exact despite pruning: the best four other entities by their best similarity
    want = sorted({f"ip:198.51.100.{i % 100}": -(0.5 + i / 1000) for i in range(200)}.items(),
                  key=lambda kv: kv[1])
    assert ents[1:] == [e for e, _ in want[:4]]


def test_campaign_eviction_ttl_and_max():
    cfg = Config(campaign_max=2, campaign_ttl_days=10)
    ps = PatternState()
    for i in range(4):
        cs = [_cand(f"x{i}", f"ip:10.{i}.0.1", T0 + i * DAY, M=f"M{i}>X>Y"),
              _cand(f"y{i}", f"ip:10.{i}.1.1", T0 + i * DAY, M=f"M{i}>X>Y")]
        for c in cs:
            c["sig"]["H"] = "-"
        CP.link(cs, ps, cfg)
    assert CP.evict(ps, T0 + 3 * DAY + 1, cfg) == 2
    assert sorted(ps.campaigns) == ["K0003", "K0004"]
    assert all(v in ps.campaigns for v in ps.campaign_keys.values())


# ================================================== extra sources and the kill chain (13.9)

@pytest.fixture(scope="module")
def artex_extras():
    """The extra-source records of scenario 15 alone (no web estate needed)."""
    rng = random.Random(15)
    w = synth.Writer(random.Random(1))
    es = synth.Estate(w)
    synth.s_artex_full(es, rng, T0)
    return w


def _events(w, cfg):
    stats = Counter()
    evs = []
    from webprint.parser import parse_record
    for rec in w.extras:
        it = parse_record(rec, cfg, stats)
        if it is not None:
            evs.append(it)
    return evs, stats


def test_extras_parse_redact_and_episodes(artex_extras):
    cfg = Config(**synth.config_overlay())
    evs, stats = _events(artex_extras, cfg)
    assert {e.source for e in evs} == set(extras.SOURCES)
    blob = json.dumps([list(e) for e in evs])
    assert "whoami /all" not in blob and "urlcache" not in blob    # command lines never kept
    v = extras.verbs_of("curl.exe", "curl -H Metadata:true http://169.254.169.254/metadata/"
                                    "identity/oauth2/token")
    assert "imds" in v and "download" in v
    eps = extras.reduce_events(list(evs), cfg, Counter())
    by = Counter(d["source"] for d in eps if d["qualified"])
    assert by["mde_proc"] >= 1 and by["kv"] >= 2 and by["aad_audit"] == 1
    assert by["aad_signin"] == 1 and by["graph"] == 1


def test_kill_chain_full_artex(artex_extras):
    cfg = Config(**synth.config_overlay())
    evs, _ = _events(artex_extras, cfg)
    eps = extras.qualifying(extras.reduce_events(list(evs), cfg, Counter()), {})
    eps.sort(key=lambda d: (d["first"], d["key"]))
    t0 = T0 + 9 * 3600
    c = CP.Campaign("K0001", ips=["203.0.113.150"], hosts={synth.PORTAL: 1}, first_seen=t0,
                    origins=[synth.PORTAL_ORIGIN],
                    agentic=True)
    joined, unlinked = CP.join_episodes([c], {"K0001": t0}, eps, cfg)
    assert not unlinked
    web = {"recon": t0, "probe": t0 + 360, "exploit": t0 + 1200}
    kc = CP.kill_chain(web, joined["K0001"], {"upload_ok": 1}, cfg, [])
    assert kc["full_chain"] and kc["order_ok"] and kc["machine_speed"]
    assert list(kc["stages"]) == list(KILL_CHAIN)
    assert kc["elapsed_s"] <= cfg.killchain_window
    joins = {j for e in kc["events"] for j in e["joins"]}
    assert {"device", "ip", "identity"} <= joins
    # without the IP join, identity carries the chain transitively (audit -> app reads)
    c2 = CP.Campaign("K0002", hosts={synth.PORTAL: 1}, origins=[synth.PORTAL_ORIGIN], first_seen=t0)
    j2, _u = CP.join_episodes([c2], {"K0002": t0}, eps, cfg)
    assert {e["stage"] for e in j2["K0002"]} >= {"foothold", "privilege", "credential_access"}
    # the window: a campaign three days earlier gets nothing
    c3 = CP.Campaign("K0003", ips=["203.0.113.150"], first_seen=t0 - 3 * DAY)
    j3, u3 = CP.join_episodes([c3], {"K0003": t0 - 3 * DAY}, eps, cfg)
    assert not j3 and u3


def test_kill_chain_web_only_is_not_full():
    cfg = Config()
    kc = CP.kill_chain({"recon": T0, "probe": T0 + 60}, [], {}, cfg, ["mde_proc", "kv"])
    assert not kc["full_chain"]
    assert kc["missing_stages"] == ["credential_attack", "exploit", "foothold", "privilege",
                                    "credential_access", "cloud_recon"]
    assert kc["missing_sources"] == ["mde_proc", "kv"]


def test_extras_profile_novelty():
    cfg = Config()
    d = {"source": "mde_proc", "device": "web01", "parent": "w3wp.exe", "children": ["csc.exe"],
         "ips": [], "actors": [], "n": 2, "qualified": False, "novelty": True}
    prof = extras.learn_profile({}, [dict(d, children=["conhost.exe"])], cfg)
    assert extras.is_novel(d, prof) and not extras.is_novel(d, {})
    assert [x["why"] for x in extras.qualifying([d], prof)] == ["novel"]


# ======================================================= engine: report, state, determinism

@pytest.fixture(scope="module")
def estate(tmp_path_factory):
    out = tmp_path_factory.mktemp("estate")
    paths = synth.generate(out, days=3)
    cfg = Config(workers=1, partitions=4)
    for k, v in synth.config_overlay().items():
        setattr(cfg, k, v)
    with engine.aggs_from_paths([paths["baseline"], paths["baseline_extras"]], cfg,
                                purpose="baseline") as run:
        st = engine.build_baseline(run, cfg)
    st.save(out / "state")
    return out, paths, cfg


def _detect(out: Path, paths, workers: int = 1, readonly: bool = True, state=None) -> dict:
    st = state or engine.State.load(out / "state")
    st.cfg.workers = 1
    st.cfg.partitions = 4
    with engine.aggs_from_paths([paths["live"], paths["live_extras"]], st.cfg) as run:
        st.cfg.workers = workers
        return engine.detect(run, st, pattern_readonly=readonly), st


def test_baseline_pattern_state(estate):
    out, _p, _c = estate
    st = engine.State.load(out / "state")
    ps = st.patterns
    assert ps is not None and ps.archetypes and ps.centres.shape[0] == len(ps.archetypes)
    assert ps.motif_cms is not None and ps.motif_common
    assert ps.campaigns and ps.prototypes.shape[0] == len(LIBRARY)
    assert ps.library_version == patterns.LIBRARY_VERSION
    assert (out / "state" / (out / "state" / "CURRENT").read_text().strip() / "patterns" /
            "campaigns.jsonl.gz").exists()


def test_detect_report_blocks_and_artex_chain(estate):
    out, paths, _c = estate
    rep, _st = _detect(out, paths)
    for k in ("patterns", "archetypes", "emerging", "vanished", "drift", "motifs", "campaigns",
              "extras_unlinked"):
        assert k in rep, k
    assert rep["patterns"]["library_version"] == patterns.LIBRARY_VERSION
    assert rep["sources"]["mde_proc"] > 0 and rep["sources"]["graph"] > 0
    full = [a for a in rep["anomalies"] if a["entity"] == "ip:203.0.113.150"]
    assert full and "agentic_attack" in [m["id"] for m in full[0]["matched_patterns"]]
    camp = full[0]["campaign"]
    assert camp["agentic"] and camp["full_chain"]
    kc = camp["kill_chain"]
    assert list(kc["stages"]) == list(KILL_CHAIN) and kc["elapsed_s"] <= 10_800
    assert {"device", "ip", "identity"} <= {j for e in kc["events"] for j in e["joins"]}
    web = [a for a in rep["anomalies"] if a["entity"] == "ip:198.51.100.160"]
    assert web and web[0]["campaign"]["agentic"] and not web[0]["campaign"]["full_chain"]
    assert {"recon", "probe"} <= set(web[0]["campaign"]["kill_chain"]["stages"])
    for a in rep["anomalies"][:50]:
        assert {"matched_patterns", "archetype", "timing", "stages", "campaign"} <= set(a)
    types = Counter(t for a in rep["anomalies"] for t in a["types"])
    assert types["PATTERN"] >= 1 and types["CAMPAIGN"] >= 1
    # the slow scanner returns every day: one vuln_scanner campaign over all days
    slow = [c for c in rep["campaigns"] if c["signature"]["P"] == "vuln_scanner"
            and len(c["days"]) >= 4]
    assert slow and slow[0]["networks"] >= 3
    em = [e for e in rep["emerging"] if e["kind"] == "new"]
    assert any(any(s.startswith("ip:34.100.") for s in e["sessions_sample"]) for e in em)


def test_detect_workers_do_not_change_the_report(estate):
    out, paths, _c = estate
    st = engine.State.load(out / "state")
    st.cfg.workers, st.cfg.partitions = 1, 4
    with engine.aggs_from_paths([paths["live"], paths["live_extras"]], st.cfg) as run:
        r1 = engine.detect(run, st, pattern_readonly=True)
        st = engine.State.load(out / "state")
        st.cfg.workers = 3
        r2 = engine.detect(run, st, pattern_readonly=True)
    assert json.dumps(r1, sort_keys=True, default=repr) == json.dumps(r2, sort_keys=True,
                                                                       default=repr)


def test_detect_updates_pattern_state_idempotently(estate, tmp_path):
    out, paths, _c = estate
    import shutil
    d = tmp_path / "state"
    shutil.copytree(out / "state", d)
    st = engine.State.load(d)
    st.cfg.workers, st.cfg.partitions = 4, 4      # speed only: results do not depend on it
    # one aggregation, four detects (detect never changes the run)
    with engine.aggs_from_paths([paths["live"], paths["live_extras"]], st.cfg) as run:
        ro = engine.detect(run, engine.State.load(d), pattern_readonly=True)
        assert not engine.State.load(d).patterns_changed
        r1 = engine.detect(run, st, pattern_readonly=False)
        assert st.patterns_changed
        st.save(d)
        st = engine.State.load(d)
        r2 = engine.detect(run, st, pattern_readonly=False)
        st.save(d)
        st = engine.State.load(d)
        r3 = engine.detect(run, st, pattern_readonly=False)
    dump = lambda r: json.dumps(r, sort_keys=True, default=repr)  # noqa: E731
    assert dump(r2) == dump(r3)
    # the second run knows the campaigns: nothing is new any more
    assert not any(c["new"] for c in r2["campaigns"])
    assert {c["id"] for c in r1["campaigns"]} == {c["id"] for c in r2["campaigns"]}
    assert ro["campaigns"] and all(c["new"] or c["id"] for c in ro["campaigns"])


def test_refit_keeps_archetype_ids(estate, tmp_path):
    out, _p, _c = estate
    st = engine.State.load(out / "state")
    before = {a.id for a in st.patterns.archetypes}
    n = engine.refit_archetypes(st)
    assert n >= 2 and len({a.id for a in st.patterns.archetypes} & before) >= n // 2


def test_patterns_cli_list_and_export(estate, tmp_path, capsys):
    from webprint import cli
    out, _p, _c = estate
    assert cli.main(["patterns", "list", "--json"]) == 0
    lib = json.loads(capsys.readouterr().out)
    lib = lib["patterns"] if isinstance(lib, dict) else lib
    assert len(lib) == len(LIBRARY)
    assert cli.main(["patterns", "export", "--state", str(out / "state"), "--out",
                     str(tmp_path / "exp")]) == 0
    assert (tmp_path / "exp" / "centroids.npy").exists()
    assert (tmp_path / "exp" / "prototypes.npy").exists()


# ========================================================================== benchmark

@pytest.mark.skipif(os.environ.get("WEBPRINT_BENCH") != "1", reason="set WEBPRINT_BENCH=1")
def test_bench_matcher_match(matcher):
    """The hottest pattern function: Matcher.match over a realistic mix (mostly browsing
    sessions that the gates reject, a few attacks). Target (13.11): >= 50 000 sessions/s."""
    rng = random.Random(2)
    pool = list(EXEMPLARS.values())
    benign = [EXEMPLARS[b] for b in BENIGN]
    views = [rng.choice(pool) if rng.random() < 0.1 else rng.choice(benign)
             for _ in range(50_000)]
    protos = np.random.default_rng(0).random((len(views), len(LIBRARY))).astype(np.float32)
    t = time.perf_counter()
    for j, v in enumerate(views):
        matcher.match(v, protos[j])
    dt = time.perf_counter() - t
    rate = len(views) / dt
    print(f"\nMatcher.match: {rate:,.0f} sessions/s ({dt * 1e6 / len(views):.1f} us/session)")
    assert rate > 5_000


def test_old_state_prototypes_load_after_rename(tmp_path):
    """Pattern names and texts changed (classification wording, stage 1); a state saved with the
    old library (its library.json names "AI-agentic attack (ARTEX-style)") still loads, and its
    learned agentic_attack prototype still applies: prototypes are keyed by id."""
    from webprint.embed import HashingEmbedder
    cfg = Config()
    emb = HashingEmbedder()
    defs = LIBRARY
    decl = patterns.ProtoSet.declared(defs, emb)
    arr = decl.to_array()
    i = decl.ids.index("agentic_attack")
    arr[i] = 0.0
    arr[i, 7] = 1.0                       # a learned row unlike the declared one
    d = tmp_path / "patterns"
    d.mkdir()
    old = [p.to_dict() for p in defs]
    for p in old:
        if p["id"] == "agentic_attack":
            p["name"] = "AI-agentic attack (ARTEX-style)"
    (d / "library.json").write_text(json.dumps({"version": "old", "patterns": old}), encoding="utf-8")
    np.save(d / "prototypes.npy", arr)
    (d / "prototypes.json").write_text(json.dumps({"ids": decl.ids, "learned": [
        x == "agentic_attack" for x in decl.ids]}), encoding="utf-8")
    st = PatternState.load(d, cfg)
    assert st.library_version == "old"
    ps = st.protoset(defs, emb)
    j = ps.ids.index("agentic_attack")
    assert ps.learned[j] and ps.rows[j] == {7: 1.0}
    lib = {p.id: p for p in defs}
    assert lib["agentic_attack"].name.startswith("Adaptive automated attack")
