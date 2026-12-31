"""Per-IP time lapse (report.ips.rows[].timeline, IPS_VERSION 4; splunk/DESIGN.md 23.14).

T-PY-1 the step table and its power-of-two folds; T-PY-2 exact sparse rows of a hand-built
address; T-PY-3 the timeline's column sums equal the row's status, WAF and non-thin requests;
T-PY-4 the points cap in build order; T-PY-5 targeted and no-baseline runs; T-PY-6 the IpAcc
totals unchanged; T-PY-7 order-freedom of the fold under add, merge and the spill tuple;
T-PY-8 tally_missing is 0 on every fixture.
"""
from __future__ import annotations

import gzip
import itertools
import json
import random
from pathlib import Path
from types import SimpleNamespace as NS

import pytest

from webprint import classify as C
from webprint import ipstats, ir
from webprint.aggregate import SessionAgg
from webprint.classify_rules import MATRIX_COLS

ROOT = Path(__file__).resolve().parent.parent
DEMO = ROOT / "docs" / "demo" / "data"
T0 = 1_797_206_400.0
D1 = 86400


def case(name: str) -> dict:
    return next(c for c in ir.ipstats_cases() if c["name"] == name)


def rows_of(block: dict) -> dict:
    return {r["ip"]: r for r in block["rows"]}


# ------------------------------------------------------------------ T-PY-1

@pytest.mark.parametrize("span,step", [
    (0, 60), (7200, 60), (7201, 300), (28800, 300), (28801, 900), (172800, 900),
    (172801, 3600), (1209600, 3600), (1209601, 86400), (399 * D1, 86400)])
def test_step_boundaries(span, step):
    s, t0, nb = ipstats.timeline_step(T0, T0 + span)
    assert s == step and t0 == T0 // step * step and nb <= ipstats.TL_BUCKETS_MAX


@pytest.mark.parametrize("days,step", [(401, 2 * D1), (800, 4 * D1), (1600, 8 * D1)])
def test_step_folds_by_powers_of_two(days, step):
    s, t0, nb = ipstats.timeline_step(T0, T0 + days * D1)
    assert s == step and nb <= ipstats.TL_BUCKETS_MAX and t0 % step == 0
    # every step divides every larger one: re-keying is exact
    for a, b in itertools.combinations(sorted({*ipstats.TL_STEPS, s}), 2):
        assert b % a == 0


def test_steps_nest_for_any_time():
    rnd = random.Random(5)
    for _ in range(2000):
        t = T0 + rnd.uniform(-500 * D1, 500 * D1)
        steps = list(ipstats.TL_STEPS) + [D1 * 2 ** k for k in range(1, 5)]
        for g, big in itertools.combinations(steps, 2):
            assert (int(t // g) * g) // big == int(t // big)


# ------------------------------------------------------------------ T-PY-2

def test_hand_built_address_exact_rows():
    out = ipstats.run_case({**case("timeline"), "tl_points": None})
    b = out["ips"]
    r = rows_of(b)["203.0.113.160"]
    tl = r["timeline"]
    assert (tl["step"], tl["nb"], tl["tally_missing"]) == (86400, 21, 0)
    assert tl["t0"] == (T0 + 100) // 86400 * 86400
    unk = 1 << MATRIX_COLS.index("unknown")
    assert tl["rows"] == [
        # i started active anom req blk 2xx 3xx 4xx 5xx none det chal log allow sev tier exec
        [0, 1, 1, 1, 12, 5, 7, 0, 5, 0, 0, 1, 0, 2, 7, 3, 0, unk],
        [2, 1, 1, 0, 4, 0, 4, 0, 0, 0, 0, 0, 4, 0, 0, 0, 0, unk],
        [5, 2, 2, 1, 9, 0, 1, 0, 0, 8, 0, 0, 0, 0, 0, 2, 0, unk],
        [20, 1, 1, 0, 30, 0, 30, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, unk]]
    assert tl["thin"] == [[(T0 + 3 * D1) // D1 * D1, D1, 5]]
    # active across buckets: a 30-minute session at a 1-minute step
    c = rows_of(b)["198.51.100.71"]["timeline"]
    assert c["step"] == 60 and c["nb"] == 31
    assert [x[2] for x in c["rows"]] == [1] * 2 + [2] + [1] * 28
    assert all(x[16] == -1 and x[17] == 0 for x in c["rows"] if x[1] == 0)
    # a 450-day span folds to 2 days
    assert rows_of(b)["198.51.100.70"]["timeline"]["step"] == 2 * D1


def test_tier_and_exec_from_the_packed_classification():
    acc = ipstats.IpAcc()
    agg = SessionAgg.from_dict(case("timeline")["aggs"][1])
    acc.add(agg, None, False, 0, 3600, 0, 0)
    base = {"execution": {"labels": [], "primary": "scripted", "ai": "suspected",
                          "unknown_reason": None},
            "attack": {"tier": "medium", "basis": "signals", "outcome": "attempted"}}
    cls_a = C.pack(base, None)
    cls_b = C.pack({**base, "execution": {**base["execution"], "primary": "unknown"},
                    "attack": {**base["attack"], "tier": "high"}}, None)
    lv = [(agg.start, agg.end, 7, 1, cls_a, True), (agg.start + 5, agg.end, 5, 2, cls_b, False)]
    acc.ses = 2                                 # two lives on one session's fold
    tl = ipstats._row_timeline(acc, lv, 3600)
    row = tl["rows"][0]
    assert row[:3] == [0, 2, 2] and all(x[1] == 0 for x in tl["rows"][1:])
    assert row[16] == 3 and row[15] == 2
    assert row[17] == (1 << MATRIX_COLS.index("scripted")) | (1 << MATRIX_COLS.index("unknown"))
    assert tl["tally_missing"] == 0


# ------------------------------------------------------------------ T-PY-3 / T-PY-8

def _check_sums(block: dict) -> None:
    for r in block["rows"]:
        tl = r["timeline"]
        if tl is None:
            continue
        assert tl["tally_missing"] == 0, r["ip"]
        cols = list(zip(*tl["rows"])) if tl["rows"] else [()] * 18
        s = [sum(c) for c in cols]
        st = r["status"]
        assert s[6:11] == [st["2xx"], st["3xx"], st["4xx"], st["5xx"], st["none"]], r["ip"]
        thin_blk = r["waf"]["block"] - s[5]
        assert thin_blk >= 0
        w = r["waf"]
        assert s[11:15] == [w["detect"], w["challenge"], w["log"], w["allow"]], r["ip"]
        thin_req = sum(x[2] for x in tl["thin"])
        assert s[4] + thin_req == r["requests"], r["ip"]
        assert all(0 <= x[0] < tl["nb"] for x in tl["rows"])
        assert [x[0] for x in tl["rows"]] == sorted({x[0] for x in tl["rows"]})


@pytest.mark.parametrize("name", [c["name"] for c in ir.ipstats_cases()])
def test_column_sums_equal_the_row(name):
    out = ipstats.run_case(case(name))
    for b in (out["ips"], out["finished"]):
        _check_sums(b)
        assert b["version"] == 6          # 6: rows[].traffic (design 0.1.7)
        assert b["caps"]["timeline"] == {"buckets_per_row": 400, "points": b["timeline"]["points_max"]}


def test_demo_report_sums_and_tally():
    rep = json.loads(gzip.decompress((DEMO / "report.py.json.gz").read_bytes()))
    b = rep["ips"]
    assert b["version"] == 6 and b["timeline"]["rows_with"] == len(b["rows"])
    assert b["timeline"]["omitted_rows"] == 0
    _check_sums(b)
    assert b["timeline"]["points"] == sum(len(r["timeline"]["rows"]) + len(r["timeline"]["thin"])
                                          for r in b["rows"])


def test_no_window_has_no_timeline():
    out = ipstats.run_case(case("thin_only"))
    assert out["ips"]["timeline"]["rows_with"] == 0
    assert all(r["timeline"] is None for r in out["ips"]["rows"])


# ------------------------------------------------------------------ T-PY-4

def test_points_cap_in_build_order():
    out = ipstats.run_case(case("timeline"))
    b = out["ips"]
    assert [r["ip"] for r in b["rows"]] == ["203.0.113.160", "198.51.100.71", "198.51.100.70",
                                           "2001:db8:5::97"]
    om = [r["ip"] for r in b["rows"] if r.get("timeline_omitted")]
    assert om == ["198.51.100.71"]
    assert rows_of(b)["198.51.100.71"]["timeline"] is None
    t = b["timeline"]
    assert (t["rows_with"], t["rows_total"], t["points"], t["omitted_rows"], t["points_max"]) == \
        (3, 4, 9, 1, 12)
    # finish re-sorts by risk and never touches a timeline
    f = rows_of(out["finished"])
    for ip, r in rows_of(b).items():
        assert f[ip]["timeline"] == r["timeline"]
        assert f[ip].get("timeline_omitted") == r.get("timeline_omitted")
    again = ipstats.run_case(case("timeline"))
    assert ir.canonical(again["ips"]) == ir.canonical(b)
    assert ipstats.TL_POINTS_MAX == 40_000           # restored


# ------------------------------------------------------------------ T-PY-5

def test_targeted_and_not_compared_runs():
    c = {**case("timeline"), "tl_points": None, "targeted": True, "compared": False}
    full = rows_of(ipstats.run_case({**case("timeline"), "tl_points": None})["ips"])
    out = ipstats.run_case(c)
    b = out["ips"]
    assert b["version"] == 6 and b["totals"]["baseline"] is None
    for r in b["rows"]:
        assert r["baseline"] is None and r["timeline"] == full[r["ip"]]["timeline"]


def test_net_copies_are_excluded():
    c = json.loads(json.dumps(case("timeline")))
    c["tl_points"] = None
    a = c["aggs"][1]
    net = dict(a, entity="net:203.0.113.0/24", display="203.0.113.0/24", kind="net",
               session_id="net:203.0.113.0/24@x")
    c["aggs"].insert(2, net)
    for k in ("maxsev", "types"):
        c[k].insert(2, c[k][1])
    want = rows_of(ipstats.run_case({**case("timeline"), "tl_points": None})["ips"])
    got = rows_of(ipstats.run_case(c)["ips"])
    for ip in want:
        assert got[ip]["timeline"] == want[ip]["timeline"]


# ------------------------------------------------------------------ T-PY-6

def test_acc_totals_unchanged():
    for c in ir.ipstats_cases():
        part = ipstats.IpPart(tuple(c["window"]) if c.get("window") else None)
        for d in c.get("aggs", ()):
            a = SessionAgg.from_dict(d)
            if a.kind == "ip":
                part.add(a, None, False, 0)
        for acc in part.accs.values():
            tj = acc.tl_json()
            sums = [sum(v[i] for v in tj["vals"]) for i in range(10)]
            assert sums == acc.st + acc.waf
    # the "ipstats" partials (IpAcc.to_json) of the vectors are unchanged by the fold
    want = json.loads((ROOT / "tests" / "fixtures" / "ir" / "vectors.json")
                      .read_text(encoding="utf-8"))["ipstats"]
    for inp, out in want:
        assert json.loads(json.dumps(ipstats.run_case(inp)["partials"])) == out["partials"]


# ------------------------------------------------------------------ T-PY-7

def _accs(aggs, window, order):
    part = ipstats.IpPart(window)
    for i in order:
        a = aggs[i]
        if a.kind == "ip":
            part.add(a, None, False, 0)
    return part.accs


def test_fold_is_order_free_under_add_merge_and_spill(tmp_path):
    c = case("timeline")
    aggs = [SessionAgg.from_dict(d) for d in c["aggs"]]
    win = tuple(c["window"])
    ref = {k: v.tl_json() for k, v in _accs(aggs, win, range(len(aggs))).items()}
    rnd = random.Random(3)
    for trial in range(40):
        order = list(range(len(aggs)))
        rnd.shuffle(order)
        # split the shuffled sessions over 1-4 partials, spill them, merge in a random order
        cuts = sorted(rnd.sample(range(1, len(order)), rnd.randint(0, 3)))
        parts = [order[a:b] for a, b in zip([0] + cuts, cuts + [len(order)])]
        merged: dict = {}
        tups = []
        for p in parts:
            for k, acc in _accs(aggs, win, p).items():
                tups.append((k, acc.to_tuple()))
        rnd.shuffle(tups)
        for k, t in tups:
            x = ipstats.IpAcc.from_tuple(t)
            if k in merged:
                merged[k].merge(x)
            else:
                merged[k] = x
        got = {k: v.tl_json() for k, v in merged.items()}
        assert got == ref, trial


def test_spill_round_trip_and_old_tuples():
    c = case("timeline")
    aggs = [SessionAgg.from_dict(d) for d in c["aggs"]]
    accs = _accs(aggs, tuple(c["window"]), range(len(aggs)))
    for acc in accs.values():
        t = acc.to_tuple()
        assert len(t) == 34
        x = ipstats.IpAcc.from_tuple(t)
        assert x.tl_json() == acc.tl_json() and x.to_json() == acc.to_json()
        old = ipstats.IpAcc.from_tuple(t[:33])           # a spill from before the time lapse
        assert old.tlg == 0 and old.tl is None and old.to_json() == acc.to_json()
        older = ipstats.IpAcc.from_tuple(t[:32])         # ... and before the asset cells
        assert older.cells == {} and older.tl is None


def test_single_key_address_stores_nothing():
    a = SessionAgg.from_dict(case("timeline")["aggs"][4])
    acc = ipstats.IpAcc()
    acc.add(a, None, False, 0, 3600, 0, 0)
    assert acc.tl is None and acc.tlg == 60
    acc.add(a, None, False, 0, 3600, 0, 0)               # the same bucket again
    assert acc.tl is None and acc.tl_json()["vals"] == [acc.st + acc.waf]


def test_rekey_collapses_to_one_key():
    acc = ipstats.IpAcc()
    mk = lambda s, e: NS(start=s, end=e, requests=1, bytes_in=0, bytes_out=0,
                         edges=[], waf_actions={}, first_block=0.0, ok_after_block=0,
                         stages=None, ok_hosts=(), hosts=(), direct=None, origins=(),
                         distinct_routes=0, forwarded=0, xff=None, resource_ids=None)
    acc.add(mk(T0, T0 + 10), None, False, 0, 3600, 0, 0, assets=False)
    acc.add(mk(T0 + 120, T0 + 130), None, False, 0, 3600, 0, 0, assets=False)
    assert acc.tl is not None and list(acc.tl[0]) == [T0 // 60, T0 // 60 + 2]
    acc.add(mk(T0 + 200, T0 + 5 * D1), None, False, 0, 3600, 0, 0, assets=False)
    # the span is now 5 days: a 1-hour step, and the three starts share one hour
    assert acc.tlg == 3600 and acc.tl is None and acc.k1 == T0 // 3600
