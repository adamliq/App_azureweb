"""Asset engagement, report.assets v1 (DESIGN.md section 27): the frozen build vectors, the
REDUCE rid vector and the origin_rid2 join in every plan, the FPRINT cell fold, the parent's
population and build, caps, old inputs, determinism and targeted runs."""
from __future__ import annotations

import gzip
import json
import logging
from collections import Counter
from pathlib import Path

import pytest

from webprint import assets, ipstats, ir
from webprint.config import Config

ROOT = Path(__file__).resolve().parent.parent
FROZEN = ROOT / "tests" / "fixtures" / "assets_vectors.json"
DEMO = ROOT / "docs" / "demo" / "data"


def _cases() -> list[dict]:
    return json.loads(FROZEN.read_text(encoding="utf-8"))["cases"]


# ------------------------------------------------------------------------------ vectors (27.11)

@pytest.mark.parametrize("case", _cases(), ids=lambda c: c["name"])
def test_frozen_vectors(case):
    got = ipstats.run_case(json.loads(json.dumps(case["input"])))["assets"]
    assert ir.canonical(got) == ir.canonical(case["expected"]), case["name"]


def test_frozen_vectors_cover_the_contract():
    names = {c["name"] for c in _cases()}
    assert names == {"cross_layer", "cross_layer_targeted", "sab_and_w2s", "campaign_collapse",
                     "cap_overflow", "no_resource_ids", "no_addresses", "old_aggregate",
                     "cisa_per_resource", "thin_spray", "astral_resource_id", "series_cap",
                     "waf_only_policy", "cisa_fields_no_assets_fields", "cisa_red_cell",
                     # the review regressions (DESIGN.md 27.11)
                     "folded_mixed_tiers", "folded_virtual_policy_a", "folded_virtual_policy_b",
                     "rules_over_and_hosts_more", "ip_rows_cut_row", "pop_over",
                     "thin_blocked_with_cell"}


def _other(a: dict, filt: bool) -> list:
    """The UI's exact "other" column (contract 5.5) of every row."""
    cols = a["cols"]["data"]
    CF = a["cols"]["fields"]
    keep = set()
    for i, c in enumerate(cols):
        d = dict(zip(CF, c))
        if not filt or d["anomalous"] > 0 or d["cisa"] >= 2 or d["cisa_attr"] == 1:
            keep.add(i)
    out = [[r["requests"], r["blocked"], r["ips"], list(r["outcome_pairs"])] for r in a["rows"]]
    F = a["cells"]["fields"]
    for cell, det in zip(a["cells"]["data"], a["cells"]["detail"]):
        d = dict(zip(F, cell))
        if d["col"] not in keep:
            continue
        o = out[d["row"]]
        o[0] -= d["requests"]
        o[1] -= d["blocked"]
        if o[2] is not None:
            o[2] -= d["ips"]
        oc = det.get("oc") or [1 if d["outcome"] == k + 1 else 0 for k in range(3)]
        for k in range(3):
            o[3][k] -= oc[k]
    return out


@pytest.mark.parametrize("case", _cases(), ids=lambda c: c["name"])
def test_vector_other_column_is_never_negative(case):
    """Review C-3: a folded row's cell counts its keys' pairs, so "other" stays >= 0."""
    a = case["expected"]
    for filt in (True, False):
        for o in _other(a, filt):
            assert min(o[0], o[1], *o[3]) >= 0 and (o[2] is None or o[2] >= 0), case["name"]


def test_folded_cell_tier_does_not_depend_on_key_order():
    """Review C-3: (more):waf merging a virtual WAF cell and a WAF policy cell with ATT_OK has
    the worst of the keys' own tiers, whichever key sorts first."""
    by = {c["name"]: c["expected"] for c in _cases()}
    a, b = by["folded_virtual_policy_a"], by["folded_virtual_policy_b"]
    assert a["cells"]["data"] == b["cells"]["data"]
    waf = [c for c in a["cells"]["data"] if a["rows"][c[0]]["layer"] == 1]
    assert [c[2] for c in waf] == [3] and waf[0][3] & assets.F_VIRTUAL
    m = by["folded_mixed_tiers"]
    (cell,), (det,) = m["cells"]["data"], m["cells"]["detail"]
    assert cell[2] == 3 and det["oc"] == m["rows"][0]["outcome_pairs"] == [1, 0, 1]


def test_rules_over_counts_dropped_hits():
    """Review C-2: the hits REDUCE's label cap dropped (rid_rules "\x00") and the cell's own
    cap drops reach dropped.rules_over, the same in either session order."""
    c = next(c for c in _cases() if c["name"] == "rules_over_and_hosts_more")
    assert c["expected"]["dropped"]["rules_over"] == 3 + 44
    inp = json.loads(json.dumps(c["input"]))
    for k in ("aggs", "types", "maxsev", "pats"):
        inp[k] = inp[k][::-1]
    assert ipstats.run_case(inp)["assets"]["dropped"]["rules_over"] == 47
    det = c["expected"]["cells"]["detail"]
    assert any(d.get("hosts_more") and len(d["hosts"]) == assets.ASSETS_HOSTS for d in det)


def test_ip_rows_lists_the_rows_of_a_cut_threat_ips_row():
    """Review C-1: an address engaging more than RES_ROW_CAP resources has its Threat IPs row's
    resources cut at 16; ip_rows lists every kept (not folded) row it engaged."""
    c = next(c for c in _cases() if c["name"] == "ip_rows_cut_row")
    rep = ipstats.run_case(json.loads(json.dumps(c["input"])))
    a = rep["assets"]
    row = next(r for r in rep["ips"]["rows"] if r["ip"] == "203.0.113.150")
    assert row["resources_more"] > 0
    listed = {e["id"] for e in row["resources"]}
    rows = a["ip_rows"]["203.0.113.150"]
    assert rows == sorted(rows) and all(not a["rows"][i]["folded"] for i in rows)
    assert {a["rows"][i]["id"] for i in rows} - listed            # the filter needs ip_rows
    assert len(rows) == sum(1 for r in a["rows"] if not r["folded"])


def test_pop_over_counts_keys_in_any_order():
    """Review nit 5a: resources_over counts the keys beyond ASSETS_POP_MAX once each."""
    c = next(c for c in _cases() if c["name"] == "pop_over")
    a = c["expected"]
    assert a["dropped"]["resources_over"] > 0 and a["totals"]["resources"] == 2
    inp = json.loads(json.dumps(c["input"]))
    inp["thin"] = dict(reversed(list(inp["thin"].items())))
    assert ipstats.run_case(inp)["assets"]["dropped"] == a["dropped"]
    pop = assets.AssetPop(1, False, False)
    saved = assets.ASSETS_POP_MAX
    try:
        assets.ASSETS_POP_MAX = 2
        for order in (["d", "c", "b", "a", "d", "c"], ["a", "b", "c", "d", "a", "d"]):
            pop = assets.AssetPop(1, False, False)
            for k in order:
                pop._get(pop.pop, k)
            assert sorted(pop.pop) == ["a", "b"] and pop.dropped["resources_over"] == 2
    finally:
        assets.ASSETS_POP_MAX = saved


def test_thin_block_counts_in_ips_blocked():
    """Review nit 5b: an address whose cell was not blocked but whose thin sessions were."""
    c = next(c for c in _cases() if c["name"] == "thin_blocked_with_cell")
    rows = {r["name"]: r for r in c["expected"]["rows"]}
    assert rows["shop-web"]["ips_blocked"] == 1


def test_vectors_do_not_depend_on_the_thin_order():
    for c in _cases():
        inp = json.loads(json.dumps(c["input"]))
        if not inp.get("thin"):
            continue
        inp["thin"] = dict(reversed(list(inp["thin"].items())))
        assert ir.canonical(ipstats.run_case(inp)["assets"]) == ir.canonical(c["expected"])


def test_run_case_restores_the_caps():
    before = (assets.ASSETS_COLS, assets.ASSETS_CELLS, assets.ASSETS_LAYER_ROWS)
    c = next(c for c in _cases() if c["name"] == "cap_overflow")
    ipstats.run_case(json.loads(json.dumps(c["input"])))
    assert (assets.ASSETS_COLS, assets.ASSETS_CELLS, assets.ASSETS_LAYER_ROWS) == before
    with pytest.raises(ValueError):
        ipstats.run_case({"aggs": [], "assets_caps": {"IPS_TOP": 1}})


def test_cisa_red_cell_reads_as_the_contract():
    c = next(c for c in _cases() if c["name"] == "cisa_red_cell")
    a = ipstats.run_case(json.loads(json.dumps(c["input"])))["assets"]
    rows = a["rows"]
    cols = a["cols"]["data"]
    F = a["cells"]["fields"]
    by = {}
    for cell, det in zip(a["cells"]["data"], a["cells"]["detail"]):
        d = dict(zip(F, cell))
        by[(rows[d["row"]]["name"], cols[d["col"]][1])] = (d, det)
    apim = [v for k, v in by.items() if k[0] == "contoso-apim" and k[1] == "203.0.113.150"]
    (d, det), = apim
    assert d["outcome"] == 3 and d["flags"] & assets.F_CISA and not d["flags"] & assets.F_ATT_OK
    assert det["s404"] == d["requests"] and det["iocq"] > 0
    weak = [v for v in by.values() if v[0]["flags"] & assets.F_CISA_WEAK]
    assert weak and all(v[0]["outcome"] < 3 for v in weak)      # blocked / authorized: not red


def test_reduce_vectors_are_current():
    want = json.loads((ROOT / "tests" / "fixtures" / "ir" / "vectors.json")
                      .read_text(encoding="utf-8"))["assets"]
    assert want == json.loads(json.dumps(ir.assets_vectors()))


# ------------------------------------------------------------------------------ REDUCE (27.4)

def _agg(name: str) -> dict:
    c = next(x for x in ir._assets_reduce_cases() if x["name"] == name)
    return ir._assets_reduce_vector(c)["expected"]


def test_rid_vector_slots():
    (a,) = _agg("rid_vector")
    rids = a["resource_ids"]
    fd, am, web = sorted(rids)
    #                req blk ok oab join 2xx 3xx 4013 404 4xx 5xx 0 wdet first last ioc iocq
    assert rids[fd][:13] == [8, 1, 2, 2, 0, 2, 0, 2, 1, 1, 1, 1, 1]
    assert rids[fd][15:] == [3, 1]          # blocked strong hit and weak: R_IOC only (27.4)
    # backend credit: origin_status, joined, never blocked; the exact APIM row is skipped and
    # its backend arrives through the Front Door row's origin_rid2 (one request, counted once)
    assert rids[am][:13] == [1, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 0] and rids[am][15:] == [1, 1]
    assert rids[web][:13] == [2, 0, 1, 1, 2, 0, 1, 0, 1, 0, 0, 0, 0] and rids[web][15:] == [1, 1]
    assert rids[fd][13] < rids[fd][14]
    assert len(a["edge_rm"]) == len(a["edges"])
    edges = {tuple(e): m for e, m in zip(a["edges"], a["edge_rm"])}
    assert edges[("api.contoso-shop.test", "GET", "/api/orders")] == 0b111
    assert edges[("portal.contoso-shop.test", "GET", "/basket")] == 0b101
    assert a["rid_rules"] == {fd: {"SQLI/942100": 1, "XSS/941100": 1}}


def test_authorized_strong_hit_is_not_qualifying():
    (a,) = _agg("cisa_authorized")
    (v,) = a["resource_ids"].values()
    assert v[15:] == [2, 0]


def test_rid_caps_and_code_point_order():
    (a,) = _agg("caps_and_order")
    keys = [k for k in sorted(a["resource_ids"]) if k != "(other)"]
    assert len(keys) == 32 and "(other)" in a["resource_ids"]
    assert any(m >> 31 for m in a["edge_rm"])                       # uint32: bit 31 is used
    assert keys.index(next(k for k in keys if k.endswith("site-\uff21"))) < \
        keys.index(next(k for k in keys if k.endswith("site-\U0001F600")))
    over, rr = a["rid_rules"].values()
    assert len(rr) == 256 and max(rr) == "SQLI/900255"
    # the hits beyond the cap travel with the session (review C-2): FPRINT counts them
    assert over == {"hits": 4} and next(iter(a["rid_rules"])) == "\x00"


def test_non_ip_views_emit_no_asset_fields():
    from webprint.aggregate import acc_factory
    from webprint.sessionize import sessionize
    c = next(x for x in ir._assets_reduce_cases() if x["name"] == "rid_vector")
    cfg = Config(min_events_ip=1)
    for s in sessionize(c["requests"], cfg, acc_factory(cfg)):
        a = s.finish(cfg)
        if a.kind != "ip":
            assert a.edge_rm == [] and a.rid_rules == {}


def test_session_agg_without_asset_fields_reads_as_partial():
    from webprint.aggregate import SessionAgg
    from webprint.aggregate import acc_factory
    from webprint.sessionize import sessionize
    c = next(x for x in ir._assets_reduce_cases() if x["name"] == "rid_vector")
    cfg = Config(min_events_ip=1)
    a = next(s.finish(cfg) for s in sessionize(c["requests"], cfg, acc_factory(cfg))
             if s.kind == "ip")
    d = a.to_dict()
    assert SessionAgg.from_wire(a.to_wire()) == a and SessionAgg.from_dict(d) == a
    del d["edge_rm"], d["rid_rules"]
    old = SessionAgg.from_dict(d)
    assert old.edge_rm == [] and old.rid_rules == {}
    cells: dict = {}
    assets.cell_add(cells, old, None, 0.0, 0)
    assert cells[assets.SPECIAL][2] == 1 and all(c[assets.C_PART] == 1 for k, c in cells.items()
                                                 if k != assets.SPECIAL)


# ------------------------------------------------------------------------------ JOIN (27.3)

def _rows(reqs) -> list:
    return [[r.id, r.category, r.corr, r.origin_rid, r.origin_rid2] for r in reqs]


def test_origin_rid2_reference_and_streaming():
    from webprint.correlate import Correlator, correlate
    from webprint.parser import WebRequest, parse_record
    from webprint.waf import WafHit
    v = ir.assets_vectors()["join"]
    cfg = Config.from_dict(v["cfg"])
    st: Counter = Counter()
    items = [it for it in (parse_record(r, cfg, st) for r in v["records"])
             if type(it) in (WebRequest, WafHit)]
    ref = correlate(items, cfg)
    # the vector's expected rows also pass the enricher, which leaves the join fields alone
    assert _rows(ref) == v["expected"]
    fronts = [x for x in v["expected"] if x[1] == "afd"]
    assert sum(1 for x in fronts if x[4]) == 2          # the ip: and the key: APIM calls
    # the call whose Front Door row also took a join-3 App Service row: no origin_rid2 (C-4)
    assert any(x[3].endswith("/other-site") and not x[4] for x in fronts)
    c = Correlator(cfg)
    out = []
    for it in sorted(items, key=lambda x: (x.ts, x.id)):
        out.extend(c.push(it))
    out.extend(c.flush())
    assert sorted(_rows(out)) == sorted(_rows(ref))
    assert c.stats["assets_rid2_missed"] == 0


def test_app_patch_clears_a_stale_origin_rid2():
    """Review C-4: whatever order the patches reach a Front Door row in, an App Service patch
    that replaces its APIM origin_rid leaves no origin_rid2 (correlate() never sets one)."""
    from webprint.correlate import Patch, apply_patch
    from webprint.parser import WebRequest
    f = WebRequest("afd|x", "afd", 1.0, origin_rid="apim|a")
    rid2 = Patch("g", "ip:1", 1.0, "afd|x", 0, "", "app|one", True)
    app = Patch("g", "ip:1", 1.0, "afd|x", 200, "", "app|other", False)
    for r in (apply_patch(apply_patch(f, rid2), app), apply_patch(apply_patch(f, app), rid2)):
        assert (r.origin_rid, r.origin_rid2) == ("app|other", "")


def test_origin_rid2_first_apim_row_wins():
    from webprint.correlate import Patch, apply_patch
    from webprint.parser import WebRequest
    f = WebRequest("afd|x", "afd", 1.0, origin_rid="apim|a")
    p1 = Patch("g", "ip:1", 1.0, "afd|x", 0, "", "app|one", True)
    p2 = Patch("g", "ip:1", 1.0, "afd|x", 0, "", "app|two", True)
    assert apply_patch(apply_patch(f, p1), p2).origin_rid2 == "app|one"
    assert apply_patch(WebRequest("afd|y", "afd", 1.0, origin_rid="app|s"), p1).origin_rid2 == ""
    assert apply_patch(f, p1).origin_status is None          # nothing else changes


def test_origin_rid2_parallel_plan_credits_the_ip_session(tmp_path):
    """The plan's B-JOIN patch reaches the Front Door row's ip: view: the App Service backend
    of an exact APIM join counts in the attacker's ip: session even when the APIM row itself
    sits in a key: session (the 25.5 correction, DESIGN.md 27.3)."""
    from webprint import engine
    recs, overlay = ir.assets_join_records()
    v = ir.assets_vectors()["join"]
    web = next(x[4] for x in v["expected"] if x[4])
    for parts in (64, 5, 1):
        cfg = Config.from_dict({**overlay, "partitions": parts, "join_shards": parts,
                                "min_events_ip": 1})
        with engine.aggs_from_records(recs, cfg) as run:
            aggs = {a.entity: a for a in run}
            assert run.parse_stats["patch_orphans"] == 0
        for ip in ("198.51.100.21", "198.51.100.22"):
            a = aggs["ip:" + ip]
            assert web in a.resource_ids, (parts, ip)
            assert a.resource_ids[web][assets.R_JOIN] == 1
        assert web not in aggs["ip:198.51.100.23"].resource_ids
        # a front row an App Service patch re-joined keeps no origin_rid2 (review C-4)
        assert web not in aggs["ip:198.51.100.25"].resource_ids, parts
        assert any(k.endswith("/other-site") for k in aggs["ip:198.51.100.25"].resource_ids)


# ------------------------------------------------------------------------------ helpers (27.5)

def test_kmv_and_caps():
    v: list = []
    for h in range(200, 0, -1):
        assets.kmv_add(v, h * 1000)
    assert len(v) == assets.ASSETS_KMV and v == sorted(v) and v[0] == 1000
    est, exact = assets.kmv_est(v)
    assert not exact and est == ((assets.ASSETS_KMV - 1) << 32) // v[-1]
    assert assets.kmv_est([5, 7]) == (2, True)
    d: dict = {}
    for k in ("d", "c", "b", "a", "e"):
        assets.cap_put(d, k, 1, 3)
    assert sorted(d) == ["a", "b", "c"] and assets.cap_put(d, "z", 1, 3) == 1
    # the count dropped (refused or evicted) does not depend on the arrival order (review C-2)
    from webprint.aggregate import _cap_put
    labels = [f"L{i:03d}" for i in range(260)]
    for put in (assets.cap_put, _cap_put):
        for order in (labels, labels[::-1]):
            m: dict = {}
            assert sum(put(m, k, 2, 256) for k in order) == 8 and len(m) == 256
    hosts: list = []
    for h in ("e.test", "a.test", "\U0001F600.test", "\uff21.test", "a.test", "b.test", "f.test"):
        assets.small_put(hosts, h)
    assert hosts == ["a.test", "b.test", "e.test", "f.test", "\uff21.test"]   # ASSETS_HOSTS + 1
    assert assets.path_hash("h|GET /") == assets.path_hash("h|GET /")


def test_thin_rid_cap_and_other():
    m: dict = {}
    assets.thin_rid_add(m, {f"app|{c}": [2, 1] + [0] * 15 for c in "edcba"})
    assets.thin_rid_add(m, {"(other)": [3, 0] + [0] * 15})
    assert sorted(m) == ["(other)", "app|a", "app|b", "app|c", "app|d"]
    assert m["(other)"] == [5, 1]
    o: dict = {}
    assets.thin_rid_merge(o, [["app|z", [1, 1]], ["(other)", [2, 0]]])
    assets.thin_rid_merge(o, m)
    assert sorted(o) == ["(other)", "app|a", "app|b", "app|c", "app|d"]
    assert o["(other)"] == [8, 2]
    assert sum(x[0] for x in o.values()) == 1 + 2 + 10 + 3


def test_outcome_tiers():
    c = assets._new_cell()
    c[assets.R_REQ] = 4
    assert assets.outcome_of(c, (), True) == (1, 0)
    c[assets.R_BLK] = 1
    assert assets.outcome_of(c, (), True)[0] == 2
    c[assets.R_IOC] = c[assets.R_IOCQ] = 1
    o, f = assets.outcome_of(c, (), True)
    assert o == 3 and f & assets.F_CISA
    assert assets.outcome_of(c, (), False)[0] == 2             # the gate is data.cisa alone
    assert assets.outcome_of(c, (), True, virtual=True)[0] == 2
    c[assets.C_PART] = 1
    assert assets.outcome_of(c, (), True)[:1] == (2,)
    w = assets._new_cell()
    w[assets.R_REQ] = 1
    w[assets.R_IOC] = 1
    o, f = assets.outcome_of(w, (), True)
    assert o == 1 and f == assets.F_CISA_WEAK
    a = assets._new_cell()
    a[assets.R_REQ] = 3
    a[assets.C_ATT] = {"sqli": [3, 1]}
    assert assets.outcome_of(a, {"sqli"}, True) == (3, assets.F_ATT | assets.F_ATT_OK)
    assert assets.outcome_of(a, set(), True) == (1, 0)


def test_risk_and_band():
    p = assets._Pop(0)
    assert assets.risk_of(p) == 0 and assets.band_of(0) == "none"
    p.ips, p.oc, p.anom, p.sab, p.cisa_ips = 10, [5, 3, 2], 4, 1, 1
    assert assets.risk_of(p) == min(100, 6 * 2 + 3 * 2 + 2 * 3 + 30 * 2 // 10 + 10 + 15)
    assert assets.band_of(60) == "high" and assets.band_of(30) == "medium"
    assert assets.band_of(1) == "low"


def test_campaign_collapse_fixed_point():
    g = assets.collapse({"a": ["K3"], "b": ["K1"], "c": ["K1", "K2"], "d": ["K2"],
                         "e": ["K9"]}, {"K3": "K1"})
    assert g == {"a": "K1", "b": "K1", "c": "K1"}            # K2 left with one member: dissolved
    assert assets.collapse({"a": ["K1"]}, {}) == {}
    assert assets._resolve("K1", {"K1": "K2", "K2": "K1"}) in ("K1", "K2")   # a cycle ends


def test_spill_and_thin_padding():
    acc = ipstats.IpAcc()
    t = acc.to_tuple()
    assert len(t) == 34 and t[32] == {} and t[33] == (0, 0, b"", b"")     # + the time lapse fold
    old = ipstats.IpAcc.from_tuple(t[:32])
    assert old.cells == {}
    acc.add_thin([1, 2, 10.0, 11.0, 0, 0, 0, 0, 1.0, [], []])            # before T_CISA
    assert acc.thin[ipstats.T_CISA] is None and acc.thin[ipstats.T_RID] == {}
    acc.add_thin([1, 2, 10.0, 11.0, 0, 0, 1, 0, 1.0, [], [], None,
                  [["afd|fd", [2, 1]]]])
    assert acc.thin[ipstats.T_RID] == {"afd|fd": [2, 1]}


# ------------------------------------------------------------------------------ config, log

def test_assets_disabled_gives_null(caplog):
    c = next(c for c in _cases() if c["name"] == "cross_layer")
    inp = json.loads(json.dumps(c["input"]))
    inp["cfg"] = {"assets_enabled": False}
    out = ipstats.run_case(inp)
    assert out["assets"] is None
    assert out["ips"]["rows"]                       # report.ips is unchanged by the switch
    on = ipstats.run_case(json.loads(json.dumps(c["input"])))
    assert ir.canonical(on["ips"]) == ir.canonical(out["ips"])
    assert all(p == on["partials"][k] for k, p in out["partials"].items())


def test_log_line(caplog):
    c = next(c for c in _cases() if c["name"] == "cap_overflow")
    with caplog.at_level(logging.INFO, logger="webprint.assets"):
        a = ipstats.run_case(json.loads(json.dumps(c["input"])))["assets"]
    msg = [r.getMessage() for r in caplog.records if r.name == "webprint.assets"]
    assert msg and msg[-1].startswith(f"assets: {len(a['rows'])} rows of ")
    assert f"({a['dropped']['cols_cut']} cut, {a['dropped']['cells_cut']} cells cut)" in msg[-1]


# ------------------------------------------------------------------------------ whole runs

def _demo_run(workers: int, **kw) -> dict:
    cfg = json.loads((DEMO / "config.json").read_text(encoding="utf-8"))
    return ir.run(cfg=cfg, baseline=[DEMO / "baseline.wpir.csv.gz",
                                     DEMO / "baseline_extras.wpir.csv.gz"],
                  live=[DEMO / "live.wpir.csv.gz", DEMO / "live_extras.wpir.csv.gz"],
                  workers=workers, **kw)["report"]


@pytest.fixture(scope="module")
def demo_reports():
    if not (DEMO / "manifest.json").exists():
        pytest.skip("no demo data")
    man = json.loads((DEMO / "manifest.json").read_text(encoding="utf-8"))
    tw = tuple(man["target_report"]["window"])
    return {"w1": _demo_run(1), "w3": _demo_run(3),
            "target": _demo_run(1, target=list(man["target_report"]["query"]), live_window=tw)}


def _cells_of(block: dict, ip: str) -> dict:
    """{row key: (cell, detail)} of the IP column `ip`."""
    cols = block["cols"]["data"]
    ci = next((i for i, c in enumerate(cols) if c[0] == 0 and c[1] == ip), None)
    out = {}
    if ci is None:
        return out
    for cell, det in zip(block["cells"]["data"], block["cells"]["detail"]):
        if cell[1] == ci:
            out[block["rows"][cell[0]]["key"]] = (cell[2:], det)
    return out


def test_demo_workers_identical(demo_reports):
    a, b = demo_reports["w1"], demo_reports["w3"]
    assert ir.canonical(a) == ir.canonical(b)
    blk = a["assets"]
    assert blk["version"] == 1 and blk["rows"] and blk["cells"]["data"]
    assert len(blk["cols"]["data"]) <= blk["caps"]["cols"]
    assert len(blk["cells"]["data"]) <= blk["caps"]["cells"]
    assert len(ir.canonical(blk)) <= 100_000              # PERFORMANCE gate (27.9)
    F = blk["cells"]["fields"]
    for cell, det in zip(blk["cells"]["data"], blk["cells"]["detail"]):
        d = dict(zip(F, cell))
        if d["paths"] is None or "partial" in det:
            continue
        classes = sum(det.get(k, 0) for k in ("s2xx", "s3xx", "s401_403", "s404", "s4xx",
                                              "s5xx", "s0"))
        assert classes == d["requests"]


def test_demo_other_column_is_never_negative(demo_reports):
    blk = demo_reports["w1"]["assets"]
    F = blk["cells"]["fields"]
    cols = blk["cols"]["data"]
    shown = {i for i, c in enumerate(cols) if c[3] > 0 or c[6] >= 2 or c[7]}
    for ri, row in enumerate(blk["rows"]):
        req = blk_ = 0
        oc = [0, 0, 0]
        for cell, det in zip(blk["cells"]["data"], blk["cells"]["detail"]):
            d = dict(zip(F, cell))
            if d["row"] != ri or d["col"] not in shown:
                continue
            req += d["requests"]
            blk_ += d["blocked"]
            if "oc" in det:
                oc = [x + y for x, y in zip(oc, det["oc"])]
            elif d["outcome"]:
                oc[d["outcome"] - 1] += 1
        assert row["requests"] - req >= 0 and row["blocked"] - blk_ >= 0
        assert all(x - y >= 0 for x, y in zip(row["outcome_pairs"], oc)), row["key"]


def test_demo_targeted_cells_equal_the_full_run(demo_reports):
    full, tgt = demo_reports["w1"]["assets"], demo_reports["target"]["assets"]
    assert tgt["targeted"] and tgt["partial"] == ["campaign", "origin_join", "waf_then_success"]
    assert all(r["band"] is None for r in tgt["rows"])
    assert not tgt["defaults"]["anomalous_only"]
    ip = "203.0.113.150"
    a, b = _cells_of(full, ip), _cells_of(tgt, ip)
    assert a and a == b


def test_stored_demo_report_has_assets():
    p = DEMO / "report.py.json.gz"
    if not p.exists():
        pytest.skip("no demo data")
    rep = json.loads(gzip.decompress(p.read_bytes()))
    assert rep.get("assets", {}).get("version") == 1
