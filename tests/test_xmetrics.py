"""Execution metrics (webprint/xmetrics.py; DESIGN.md 13.14, classification C.1-C.13).

The accumulator against list-based references on seeded random streams (500 cases each, plain
`random`, no new dependency), the bounds on its state, the schema-2 aggregate and its schema-1
reading, completeness and telemetry, and the classification blocks of a demo report. The JS twin
is checked against generated/xmetric_vectors.json by splunk/ui/test/classify.test.mjs.
"""
from __future__ import annotations

import json
import math
import random
import statistics
import sys

import pytest

from webprint import xmetrics, xvectors
from webprint.aggregate import SCHEMA_VERSION, SessionAcc, SessionAgg
from webprint.config import Config
from webprint.parser import WebRequest
from webprint.route import FLAG_BIT, route_family
from webprint.sessionize import View
from webprint.xmetrics import (NR, R_STOP, T_OK, TRIGGERS, XAcc, completeness, metrics,
                               reaction_stats, telemetry)

T0 = 1_765_670_400.0
CASES = 500
V = View("ip", "ip:203.0.113.9", "203.0.113.9")


def _req(i, ts, route="/a", status=200, lat=0.0, host="www.contoso.test", method="GET", ua="Chrome",
         ref="", qk=()):
    return WebRequest(id=f"r{i}", category="afd", ts=ts, host=host, method=method, path=route,
                      route=route, status=status, latency_ms=lat, ua_family=ua, referer_host=ref,
                      query_keys=qk)


def _stream(rnd: random.Random, n: int | None = None, ordered: bool = True) -> list[WebRequest]:
    n = n if n is not None else rnd.randint(2, 80)
    t = T0
    out = []
    for i in range(n):
        t += rnd.choice((0.0, 0.01, 0.3, 0.9, 1.0, 2.0, 7.5, 31.0, 75.0, 400.0))
        ts = t if ordered or rnd.random() > 0.1 else t - 3.0
        out.append(_req(i, ts, rnd.choice(("/a", "/b/{id}/c", "/b/{id}/d", "/x.php", "/")),
                        rnd.choice((200, 200, 302, 401, 403, 404, 429, 500)),
                        rnd.choice((0.0, 5.0, 200.0, 1500.0, 60000.0)),
                        ua=rnd.choice(("Chrome", "curl")), ref=rnd.choice(("", "www.contoso.test")),
                        qk=rnd.choice(((), ("q",), ("q", "id")))))
    return out


def _agg(reqs, cfg=None) -> SessionAgg:
    cfg = cfg or Config()
    acc = SessionAcc(V, reqs[0].ts, cfg)
    for r in reqs:
        acc.add(r, V)
    return acc.finish()


# ------------------------------------------------------------------------------ references

def _ref_window(ts: list[float], w: float) -> int:
    best = 0
    for k, t in enumerate(ts):
        n = sum(1 for j in range(k + 1) if t - ts[j] < w)
        best = max(best, n)
    return best


def _ref_conc(reqs) -> tuple[int, int]:
    """(max in flight, requests started while another was in flight), half-open intervals."""
    ends, best, busy = [], 0, 0
    for r in reqs:
        if r.latency_ms <= 0:
            continue
        live = [e for e in ends if e > r.ts]
        if live:
            busy += 1
        ends = live + [r.ts + r.latency_ms / 1000.0]
        best = max(best, len(ends))
    return best, busy


def _ref_bursts(ts: list[float], gap: float, mn: int) -> tuple[int, int]:
    bursts = req = run = 0
    for a, b in zip(ts, ts[1:] + [None]):
        if b is not None and b - a < gap:
            run += 1
            continue
        if run >= mn:
            bursts += 1
            req += run + 1
        run = 0
    return bursts, req


def test_windows_concurrency_gaps_and_bursts_equal_the_references():
    rnd = random.Random(7)
    cfg = Config()
    for _ in range(CASES):
        reqs = _stream(rnd)
        a = _agg(reqs, cfg)
        x = a.xm
        ts = [r.ts for r in reqs]
        assert x["m"] == len(reqs)
        assert x["r60_max"] == _ref_window(ts, 60.0) and not x["r60_sat"]
        assert x["r900_max"] == _ref_window(ts, 900.0) and not x["r900_sat"]
        cmax, busy = _ref_conc(reqs)
        assert (x["conc_max"], x["conc_n"]) == (cmax, busy)
        gaps = [b - a_ for a_, b in zip(ts, ts[1:])]
        assert x["gap_n"] == len(gaps)
        if len(gaps) >= 2 and statistics.fmean(gaps) > 0:
            ref = statistics.pstdev(gaps) / statistics.fmean(gaps)
            got = math.sqrt(x["gap_m2"] / x["gap_n"]) / x["gap_mean"]
            assert got == pytest.approx(ref, rel=1e-9, abs=1e-12)
        assert (x["bursts"], x["burst_req"]) == _ref_bursts(ts, cfg.burst_gap, cfg.burst_min)
        assert x["active_s"] == pytest.approx(sum(min(g, cfg.pause_s) for g in gaps))
        assert x["pauses"] == sum(1 for g in gaps if g >= cfg.pause_s)
        assert x["idle_n"] == sum(1 for g in gaps if g >= cfg.idle_s)


def test_every_triggering_request_gets_exactly_one_reaction():
    rnd = random.Random(8)
    cfg = Config()
    for _ in range(CASES):
        reqs = _stream(rnd, ordered=rnd.random() < 0.5)
        a = _agg(reqs, cfg)
        rm = a.xm["rm"]
        from webprint.motifs import step_symbol
        trig = [xmetrics.trigger_of(step_symbol(r), r) for r in reqs]
        if rm is None:
            assert not any(t > 0 for t in trig)
            continue
        assert sum(rm) == sum(1 for t in trig if t >= 0)
        rows = [rm[i * NR:(i + 1) * NR] for i in range(len(TRIGGERS))]
        assert sum(r[R_STOP] for r in rows) == (1 if trig[-1] >= 0 else 0)
        st = reaction_stats(rm, cfg)
        assert st["rca_classes"] <= len(TRIGGERS) - 1
        assert st["rca_branching"] <= st["rca_classes"]
        for v in st["rca_dep"].values():
            assert 0.0 <= v <= 1.0


def test_scaling_time_never_raises_rate_burst_or_concurrency():
    """H.3 at the metric level: stretching every gap by k > 1 never raises a rate, the requests
    in bursts or the concurrency, and leaves the gap CV unchanged."""
    rnd = random.Random(9)
    cfg = Config()
    for _ in range(CASES):
        reqs = _stream(rnd)
        k = rnd.choice((1.5, 2.0, 10.0))
        slow = [r._replace(ts=T0 + (r.ts - T0) * k) for r in reqs]
        a, b = _agg(reqs, cfg).xm, _agg(slow, cfg).xm
        assert b["r60_max"] <= a["r60_max"] and b["r900_max"] <= a["r900_max"]
        assert b["burst_req"] <= a["burst_req"]
        assert b["conc_max"] <= a["conc_max"]
        ma, mb = metrics(_agg(reqs, cfg), cfg), metrics(_agg(slow, cfg), cfg)
        if ma["gap_cv"] is not None and mb["gap_cv"] is not None:
            assert abs(ma["gap_cv"] - mb["gap_cv"]) <= 0.0011


def test_client_claims_never_change_timing_rate_or_reaction_metrics():
    """A user agent or referer is written by the client: changing it moves only the claim-based
    values (UA class, referer shares, browser consistency), never timing, rate, concurrency or
    the reaction matrix."""
    rnd = random.Random(10)
    cfg = Config()
    # traffic (design 0.1.7 section 4) describes the client-written user agents themselves
    claim = {"ua_browser", "browser_inconsistent", "ref_self_share", "ref_none_share",
             "traffic"}
    for _ in range(CASES):
        reqs = _stream(rnd)
        other = [r._replace(ua_family=rnd.choice(("Chrome", "artex", "python-requests")),
                            ua="artex/1.0", referer_host=rnd.choice(("", "www.contoso.test", "evil.test")))
                 for r in reqs]
        ma, mb = metrics(_agg(reqs, cfg), cfg), metrics(_agg(other, cfg), cfg)
        for key in ma:
            if key not in claim:
                assert ma[key] == mb[key], key


def test_state_is_bounded_on_a_flood():
    cfg = Config(rate_deque_cap=256, conc_cap=8, recover_k=3)
    x = XAcc(cfg)
    hosts = [f"h{i}.test" for i in range(100)]
    for i in range(20_000):
        r = _req(i, T0 + i * 0.001, f"/r{i}", 403 if i % 2 else 200, lat=5000.0, host=hosts[i % 100],
                 qk=(f"k{i}",))
        x.add(r, 13 if i % 2 else 17, r.ts, True)
    assert len(x.tw) - x.h900 <= 256 and len(x.tw) <= 256 + 2 * xmetrics.COMPACT + 2
    assert len(x.nw) - x.hn <= 256 and len(x.nw) <= 256 + 2 * xmetrics.COMPACT + 2
    assert len(x.heap) <= 8 and len(x.ring) <= 3 and len(x.hosts) <= xmetrics.HOSTS_CAP
    assert len(x.params) <= xmetrics.PARAMS_CAP and len(x.routes) <= xmetrics.ROUTES_HEAD
    d = x.finish("")
    assert d["r60_sat"] and d["r900_sat"] and d["conc_sat"] and d["params_sat"]
    assert d["r60_max"] == 256 and d["conc_max"] == 8 and d["params_n"] == xmetrics.PARAMS_CAP


def test_open_session_overhead_is_small():
    """Per-open-session overhead of the execution metrics after a typical 30-request session:
    the slots, the window timestamps (8 bytes each), the heap and small sets; strings shared
    with the request are not counted. Measured about 3.4 KB with query keys (the design's
    target was about 1 KB; a SessionAcc of the same session is about 50 KB). The reaction
    slots (DESIGN.md 30: previous-request fields, the ok histogram) add about 0.1 KB; the
    reaction state itself (RAcc, only after a failure) is bounded in tests/test_react.py."""
    rnd = random.Random(11)
    x = XAcc(Config())
    for i, r in enumerate(_stream(rnd, 30)):
        x.add(r, 17, r.ts, i % 3 == 0)
    seen: set = set()

    def size(o) -> int:
        if id(o) in seen or isinstance(o, str):
            return 0
        seen.add(id(o))
        n = sys.getsizeof(o)
        if isinstance(o, (list, tuple, set)):
            n += sum(size(v) for v in o)
        return n
    total = sys.getsizeof(x) + sum(size(getattr(x, s)) for s in XAcc.__slots__
                                   if hasattr(x, s) and s != "rx")
    assert total <= 4352, total


def test_schema_2_round_trip_and_schema_1_reads_as_older():
    a = _agg(_stream(random.Random(12), 40))
    assert SCHEMA_VERSION == 3 and a.xm["v"] == xmetrics.XM_VERSION     # 3: marks (0.1.7)
    d = json.loads(json.dumps(a.to_dict()))
    assert d["v"] == 3 and SessionAgg.from_dict(d) == a
    d2 = dict(d)
    d2.pop("marks")
    d2["v"] = 2
    assert SessionAgg.from_dict(d2).marks == {}                 # schema 2 reads, no marks
    d.pop("xm")
    d["v"] = 1
    old = SessionAgg.from_dict(d)
    assert old.xm is None and metrics(old, Config()) is None
    assert completeness(None, True, {})["missing"] == ["older_aggregate"]
    d["v"] = 4
    with pytest.raises(ValueError):
        SessionAgg.from_dict(d)


def test_route_family_cases():
    assert route_family("/a/{id}/b") == "/a/"
    assert route_family("/admin/login.php") == "/admin/"
    assert route_family("/") == "/"
    assert route_family("/{id}") == "/"
    assert route_family("noslash") == "noslash"


def test_completeness_caps_and_front_door_inputs():
    met = {"res": "ms", "status_unknown_share": 0.0, "lat_cov": 1.0, "ja4_share": 1.0,
           "baseline_ready": True}
    full = completeness(met, True, {"referer": True, "waf": True, "bot": True})
    assert full["tc"] == 1.0 and full["cap"] is None and full["missing"] == []
    coarse = completeness({**met, "res": "1s", "lat_cov": 0.5}, True, {})
    assert coarse["missing"] == ["ms_ts", "latency", "referer", "waf", "bot_manager"]
    assert coarse["tc"] == 0.36 and coarse["cap"] == "low"
    apim = completeness({**met, "res": "1s"}, False, {})
    assert apim["missing"] == ["ms_ts", "referer"] and apim["cap"] == "medium"
    rnd = random.Random(13)
    for _ in range(CASES):
        m = {"res": rnd.choice(("ms", "1s")), "status_unknown_share": rnd.random(),
             "lat_cov": rnd.random(), "ja4_share": rnd.choice((None, rnd.random())),
             "baseline_ready": rnd.random() < 0.5}
        c = completeness(m, rnd.random() < 0.5, {k: rnd.random() < 0.5 for k in ("referer", "waf", "bot")})
        assert 0.0 <= c["tc"] <= 1.0
        assert c["cap"] == ("low" if c["tc"] < 0.4 else "medium" if c["tc"] < 0.7 else None)


def test_telemetry_field_shares_and_not_measurable():
    t = telemetry({"f_requests": 4, "f_latency": 3, "f_status0": 1, "f_ja4": 0})
    assert t["fields"]["latency"] == 0.75 and t["fields"]["status"] == 0.75
    assert t["fields"]["ja4"] == 0.0
    ids = [x["id"] for x in t["not_measurable"]]
    assert {"payload_contents", "state_handling", "js_execution", "link_following", "app_authz",
            "mfa_outcome", "field_names"} == set(ids)
    assert telemetry({})["fields"]["latency"] is None


def test_metric_vectors_cover_the_edge_cases():
    """The hand-built streams of the vectors hold the values the design names (H.1)."""
    by = {s["name"]: xvectors.expected(s) for s in xvectors._hand()}
    m = {k: v["metrics"] for k, v in by.items()}
    assert m["nine_gaps_cv_null"]["gap_cv"] is None and m["ten_gaps_cv"]["gap_cv"] is not None
    assert m["mean_zero"]["gap_cv"] is None
    assert m["heap_end_equals_ts"]["conc_max"] == 1
    assert m["heap_at_cap"]["conc_max"] == 4 and m["heap_at_cap"]["conc_sat"]
    assert m["deque_at_cap"]["r60_sat"] and m["deque_at_cap"]["r60_max"] == 8
    assert m["tv_n4"]["rca_dep_max"] is None and m["tv_n5"]["rca_dep_max"] is not None
    assert by["pause_beats_retry"]["xm"]["rm"][6:12] == [1, 2, 1, 0, 0, 0]
    assert [m[f"limit_{k}"]["post_limit"] for k in
            ("abandon", "pause", "slow", "persist", "challenge_pass", "block_continue")] == \
        ["abandon", "pause", "slow", "persist", "pass", "continue"]
    assert m["equal_second_1s"]["res"] == "1s" and m["welford_mixed_scales"]["res"] == "ms"
    assert m["waf_only_status_unknown"]["status_unknown_share"] == 1.0


def test_no_payload_or_query_values_in_metrics():
    """Redaction is unchanged: the metrics hold counts, rates, route templates' hashes and
    query-key names only (never a query value; the parser never kept one)."""
    a = _agg([_req(i, T0 + i, "/s", qk=("secret_name",)) for i in range(12)])
    text = json.dumps(a.xm) + json.dumps(metrics(a, Config()))
    assert "secret_name" not in text and "/s" not in text


# ------------------------------------------------------------------------------ demo report

@pytest.fixture(scope="module")
def demo_report():
    from pathlib import Path
    from webprint import ir
    d = Path(__file__).resolve().parents[1] / "docs" / "demo" / "data"
    cfg = json.loads((d / "config.json").read_text(encoding="utf-8"))
    res = ir.run(cfg=cfg, baseline=[d / "baseline.wpir.csv.gz", d / "baseline_extras.wpir.csv.gz"],
                 live=[d / "live.wpir.csv.gz", d / "live_extras.wpir.csv.gz"])
    r = res["report"]
    return json.loads(r) if isinstance(r, str) else r


def test_demo_report_carries_metrics_completeness_and_telemetry(demo_report):
    r = demo_report
    assert r["classify"]["version"] == xmetrics.CLASSIFY_VERSION == 2
    tel = r["classify"]["telemetry"]
    assert tel["requests"] == r["parse_stats"]["f_requests"] > 0
    assert set(tel["fields"]) == {"ms_ts", "latency", "referer", "ja4", "ua", "status", "bot",
                                  "payload_shape", "preredacted"}
    for a in r["anomalies"]:
        c = a["classification"]
        assert c["version"] == 2
        comp = c["completeness"]
        assert 0.0 <= comp["tc"] <= 1.0 and comp["res"] in ("ms", "1s")
        assert a["features"]["res"] == comp["res"]
        assert set(c["metrics"]) <= set(xmetrics.METRIC_SUMMARY_KEYS)
        # the execution metrics change no score: the heuristic risk reads none of them
        f = a["features"]
        assert "rca_matrix" in f and "gap_cv" in f


def test_huge_or_non_finite_latency_never_holds_an_in_flight_slot():
    """A latency above LAT_MAX_MS (or inf / nan) is not measured: one such request does not
    make every later request overlap (conc_share, conc_max) and is not counted in lat_cov."""
    from webprint.xvectors import req, run_stream, T0
    from webprint.xmetrics import metrics, LAT_MAX_MS
    out = []
    for bad in (50.0, LAT_MAX_MS * 2, 1e12, float("inf"), float("nan")):
        rows = [req(T0, "/a", lat=bad)] + [req(T0 + 10 * i, f"/p{i}", lat=50.0)
                                            for i in range(1, 40)]
        agg, cfg = run_stream({"cfg": {}, "view": ["ip", "ip:203.0.113.9", "203.0.113.9", []],
                               "requests": rows})
        m = metrics(agg, cfg)
        out.append((m["conc_max"], m["conc_share"]))
    assert out == [(1, 0.0)] * 5
