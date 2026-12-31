"""Azure resource ids end to end (DESIGN.md 25.5): the parser keeps the whole resourceId
lower-cased (raw records, Log Analytics _ResourceId, through the IR), parse_resource_id splits
it without ever raising, SessionAcc counts it per ip: session, and report.ips lists it per row
and in totals.resources with the subscription and resource-group rollups. IR files of version 1
(the slot held the last segment only) still read and give the same report apart from the new
resource fields.
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from webprint import ir, ipstats, parser
from webprint.aggregate import RID_SESSION_CAP, acc_factory
from webprint.config import Config
from webprint.parser import RID_MAX, WebRequest, parse_resource_id
from webprint.sessionize import sessionize
from webprint.waf import WafVerdict

FIX = Path(__file__).parent / "fixtures" / "ir"
T0 = 1_797_206_400.0
A = "203.0.113.150"
SUB = "11111111-2222-3333-4444-555555555555"
FD = (f"/SUBSCRIPTIONS/{SUB}/RESOURCEGROUPS/RG-SHOP-EDGE/PROVIDERS/MICROSOFT.CDN/PROFILES/"
      "Contoso-FD")
FD_LOW = FD.lower()
NONE = {"subscription": None, "resource_group": None, "provider": None, "name": None}


# ============================================================================ parse_resource_id

@pytest.mark.parametrize("rid,want", [
    (FD, {"subscription": SUB, "resource_group": "rg-shop-edge",
          "provider": "microsoft.cdn/profiles", "name": "contoso-fd"}),
    (FD_LOW, {"subscription": SUB, "resource_group": "rg-shop-edge",
              "provider": "microsoft.cdn/profiles", "name": "contoso-fd"}),
    ("/subscriptions/s/resourceGroups/rg/providers/Microsoft.Web/sites/app1/slots/staging",
     {"subscription": "s", "resource_group": "rg", "provider": "microsoft.web/sites",
      "name": "app1"}),                                          # extra segments: top level
    ("/subscriptions/s/resourceGroups/rg/providers/Microsoft.ApiManagement/service/apim/",
     {"subscription": "s", "resource_group": "rg", "provider": "microsoft.apimanagement/service",
      "name": "apim"}),                                          # trailing slash
    ("/subscriptions/s/resourceGroups/rg", {**NONE, "subscription": "s",
                                             "resource_group": "rg"}),
    ("/subscriptions/s/resourceGroups/rg/providers/Microsoft.Web/sites",
     {**NONE, "subscription": "s", "resource_group": "rg"}),     # no name
    ("/subscriptions/s/resourceGroups//providers/a/b/c", {**NONE, "subscription": "s"}),
    ("/subscriptions//resourceGroups/rg/providers/a/b/c", NONE),
    ("subscriptions/s/resourceGroups/rg/providers/a/b/c", NONE),  # no leading slash
    ("/tenants/t/providers/Microsoft.aadiam", NONE),
    ("contoso-fd", NONE),                                         # an IR version 1 value
    ("", NONE),
    ("/", NONE),
    ("/subscriptions/s/resourceGroups/rg/providers/a/b/" + "n" * RID_MAX, NONE),   # too long
])
def test_parse_resource_id(rid, want):
    assert parse_resource_id(rid) == want


@pytest.mark.parametrize("bad", [None, 5, 3.5, [], {}, b"/subscriptions/x"])
def test_parse_resource_id_never_raises(bad):
    assert parse_resource_id(bad) == NONE


def test_resource_id_keeps_the_last_segment_as_before():
    for raw, kept, last_raw, last_kept, parts, slot in ir.resource_id_vectors():
        assert last_raw == last_kept                    # `resource` is unchanged by the IR
        assert kept == (raw.lower() if len(raw) <= RID_MAX else last_raw)
        assert slot == raw.lower()
        assert parts == parse_resource_id(kept)
    assert parser._resource_id("x" * (RID_MAX + 1)) == "x" * (RID_MAX + 1)  # no slash: itself
    long = "/a/" + "b" * RID_MAX
    assert parser._resource_id(long) == "b" * RID_MAX


@pytest.mark.parametrize("typ,rid", [
    ("frontdoor", "afd|" + FD_LOW),
    ("frontdoor", "afd|contoso-fd"),                                  # by category
    ("waf", "afd|/subscriptions/s/resourcegroups/g/providers/"
            "microsoft.network/frontdoorwebapplicationfirewallpolicies/p"),
    ("apim", "apim|/subscriptions/s/resourcegroups/g/providers/microsoft.apimanagement/"
             "service/x"),
    ("appservice", "app|/subscriptions/s/resourcegroups/g/providers/microsoft.web/sites/x"),
    ("appservice", "app|legacy"),
    ("frontdoor", "afd|/subscriptions/s/resourcegroups/g/providers/microsoft.network/"
                  "frontdoors/classic"),
])
def test_resource_entry_type(typ, rid):
    e = ipstats.resource_entry(rid)
    assert e["type"] == typ and e["id"] == rid.split("|", 1)[1]


# ================================================================================== the parser

def _rec(cat: str, **kw) -> dict:
    base = {"time": "2026-12-14T09:00:00Z", "resourceId": FD}
    if cat == "afd":
        p = {"trackingReference": "r1", "httpMethod": "GET", "requestUri":
             "https://www.contoso.test/x", "hostName": "www.contoso.test", "clientIp": A,
             "socketIp": A, "httpStatusCode": "200", "userAgent": "Mozilla/5.0"}
        base["category"] = "FrontDoorAccessLog"
    elif cat == "waf":
        p = {"trackingReference": "r2", "clientIP": A, "socketIP": A,
             "requestUri": "https://www.contoso.test/x", "host": "www.contoso.test",
             "policy": "p", "policyMode": "prevention", "ruleName":
             "Microsoft_DefaultRuleSet-2.1-SQLI-942100", "action": "Block"}
        base["category"] = "FrontDoorWebApplicationFirewallLog"
    elif cat == "apim":
        p = {"method": "GET", "url": "https://api.contoso.test/orders", "responseCode": 200,
             "callerIpAddress": A, "apiId": "orders", "correlationId": "c1"}
        base["category"] = "GatewayLogs"
    else:
        p = {"CIp": A, "CsHost": "web.azurewebsites.net", "CsMethod": "GET",
             "CsUriStem": "/", "ScStatus": "200"}
        base["category"] = "AppServiceHTTPLogs"
    base["properties"] = p
    base.update(kw)
    return base


@pytest.mark.parametrize("cat", ["afd", "waf", "apim", "app"])
def test_parser_keeps_the_whole_id(cat):
    cfg = Config()
    it = parser.parse_record(_rec(cat), cfg)
    assert it.resource_id == FD_LOW and it.resource == "contoso-fd"
    # through the IR: the slot carries the lower-cased id, the parser reads the same item
    row = ir.project_record(_rec(cat))
    assert row[2] == FD_LOW
    assert parser.parse_record(ir.row_to_record(row), cfg) == it


def test_log_analytics_resource_id_and_missing_id():
    cfg = Config()
    la = _rec("afd")
    del la["resourceId"]
    la["_ResourceId"] = FD
    it = parser.parse_record(la, cfg)
    assert it.resource_id == FD_LOW and it.resource == "contoso-fd"
    assert ir.project_record(la)[2] == FD_LOW
    none = _rec("app")
    del none["resourceId"]
    it = parser.parse_record(none, cfg)
    assert it.resource_id == "" and it.resource == ""
    assert ir.project_record(none)[2] == ""


def test_waf_only_request_keeps_the_waf_records_id():
    from webprint.correlate import _waf_only
    h = parser.parse_record(_rec("waf"), Config())
    assert h.resource_id == FD_LOW
    r = _waf_only([h], Config())
    assert r.category == "waf" and r.resource_id == FD_LOW and r.resource == "contoso-fd"


def test_ir_version_1_rows_read_as_before():
    """The IR 1 fixture (resourceid slot = the last segment, not lower-cased) parses to the same
    items as the IR 2 fixture, apart from resource_id, which is then the bare last segment."""
    cfg = Config()
    v1 = list(ir.iter_rows([FIX / "odd.v1.wpir.csv"]))
    v2 = list(ir.iter_rows([FIX / "odd.wpir.csv"]))
    assert len(v1) == len(v2)
    n = 0
    for a, b in zip(v1, v2):
        x = parser.parse_record(ir.row_to_record(a), cfg)
        y = parser.parse_record(ir.row_to_record(b), cfg)
        if isinstance(y, WebRequest) or type(y).__name__ == "WafHit":
            assert x.resource == y.resource
            assert x.resource_id == x.resource
            # an older IR file carries the four kept APIM headers only (its header-name set is
            # theirs) and no App Service cookie-presence slot (design 0.1.7 section 4.3)
            hs = (dict(hset=0, hpres=0) if getattr(y, "category", "") in ("apim", "app")
                  else {})
            assert x._replace(resource_id="", **hs) == y._replace(resource_id="", **hs)
            n += 1
        else:
            assert x == y
    assert n > 5


# ====================================================================== SessionAcc and report

def _afd(i: int, ts: float, rid: str, cat: str = "afd", blocked: bool = False, **kw):
    w = None
    if blocked:
        w = WafVerdict(rules=("942100",), groups=("SQLI",), actions=("block",),
                       final_action="block", mode="prevention", blocked=True, matched=True,
                       bot="", challenge="", custom=(), match_vars=())
    d = dict(id=f"{cat}|{i}", category=cat, ts=ts, resource=parser._resource(rid),
             resource_id=parser._resource_id(rid), host="www.contoso.test", method="GET",
             path=f"/p{i}", route=f"/p{i}", status=403 if blocked else 200, ua="Mozilla/5.0",
             ua_family="Chrome", client_ip=A, socket_ip=A if cat in ("afd", "waf") else "",
             waf=w)
    d.update(kw)
    return WebRequest(**d)


def test_session_counts_requests_and_blocks_per_resource():
    cfg = Config(min_events_ip=1)
    app = "/subscriptions/s2/resourceGroups/rg-web/providers/Microsoft.Web/sites/legacy"
    reqs = [_afd(0, T0, FD), _afd(1, T0 + 1, FD, blocked=True),
            _afd(2, T0 + 2, FD, cat="waf", blocked=True),            # WAF-only: the profile
            _afd(3, T0 + 3, app, cat="app"), _afd(4, T0 + 4, "")]    # no id: not counted
    (s,) = [x.finish(cfg) for x in sessionize(reqs, cfg, acc_factory(cfg)) if x.kind == "ip"]
    # [requests, blocked] of the 17-slot rid vector (DESIGN.md 27.4)
    assert {k: v[:2] for k, v in s.resource_ids.items()} == {"afd|" + FD_LOW: [3, 2],
                                                              "app|" + app.lower(): [1, 0]}


def test_backend_of_a_joined_front_request_is_credited():
    """review resources-only-front-record: an APIM request joined to its Front Door request
    (join 2, exact) and an App Service request joined to it (join 3, heuristic) credit their
    service or site to the client's ip: session, which only holds the front request."""
    from collections import Counter
    from webprint.correlate import correlate
    cfg = Config(min_events_ip=1, afd_backend=["192.0.2.0/24"])
    apim = ("/subscriptions/s1/resourceGroups/rg-api/providers/Microsoft.ApiManagement/"
            "service/contoso-apim")
    app = "/subscriptions/s2/resourceGroups/rg-web/providers/Microsoft.Web/sites/shop-web"
    reqs = []
    for i in range(3):
        reqs.append(_afd(i, T0 + i * 10, FD, tracking_ref=f"ref{i}"))
        reqs.append(_afd(100 + i, T0 + i * 10 + 0.05, apim, cat="apim", tracking_ref=f"ref{i}",
                         client_ip="192.0.2.7", host="contoso-apim.azure-api.net"))
    # a forwarded Front Door request and the App Service row it reached
    reqs.append(_afd(9, T0 + 100, FD, origin_forwarded=True, latency_ms=40.0, tracking_ref="ref9",
                     backend_host="shop-web.azurewebsites.net", backend_path="/cart"))
    reqs.append(_afd(10, T0 + 100.01, app, cat="app", client_ip="192.0.2.8",
                     host="shop-web.azurewebsites.net", path="/cart", route="/cart",
                     ref="", tracking_ref=""))
    out = correlate(reqs, cfg, Counter())
    front = {r.id: r for r in out if r.category == "afd"}
    assert front["afd|0"].origin_rid == "apim|" + apim.lower()
    sess = {x.entity: x.finish(cfg) for x in sessionize(out, cfg, acc_factory(cfg))}
    rids = sess["ip:" + A].resource_ids
    rids = {k: v[:2] for k, v in rids.items()}         # [requests, blocked] (DESIGN.md 27.4)
    assert rids["afd|" + FD_LOW] == [4, 0]
    assert rids["apim|" + apim.lower()] == [3, 0]      # the front rows' origin_rid, not the APIM rows
    assert front["afd|9"].origin_rid == "app|" + app.lower()     # join 3 (heuristic)
    assert rids["app|" + app.lower()] == [1, 0]


def test_session_resource_cap():
    cfg = Config(min_events_ip=1)
    reqs = [_afd(i, T0 + i, f"/subscriptions/s/resourceGroups/g/providers/a/b/n{i:03d}")
            for i in range(RID_SESSION_CAP + 3)]
    (s,) = [x.finish(cfg) for x in sessionize(reqs, cfg, acc_factory(cfg)) if x.kind == "ip"]
    assert len(s.resource_ids) == RID_SESSION_CAP + 1 and s.resource_ids["(other)"][:2] == [3, 0]


def test_other_sessions_carry_no_resource_ids():
    cfg = Config(min_events_ip=1)
    reqs = [_afd(i, T0 + i, FD, cat="apim", subscription="key1", client_ip=A)
            for i in range(3)]
    for s in (x.finish(cfg) for x in sessionize(reqs, cfg, acc_factory(cfg))):
        assert (s.resource_ids != {}) == (s.kind == "ip")


def test_report_rows_and_totals():
    out = ipstats.run_case(next(c for c in ir.ipstats_cases() if c["name"] == "day"))
    f = out["finished"]
    rows = {r["ip"]: r for r in f["rows"]}
    a = rows["203.0.113.150"]
    assert [(e["type"], e["name"], e["requests"], e["blocked"]) for e in a["resources"]] == [
        ("frontdoor", "contoso-fd", 68, 10), ("apim", "contoso-apim", 40, 0),
        ("waf", "wafpolicy1", 2, 0)]
    assert a["resources_more"] == 0
    assert rows["198.51.100.9"]["resources"][0]["subscription"] is None   # an IR 1 name
    t = f["totals"]["resources"]
    assert t["total"] == 5 and len(t["rows"]) == 5
    assert [e["requests"] for e in t["rows"]] == sorted((e["requests"] for e in t["rows"]),
                                                       reverse=True)
    subs = {e["subscription"]: e for e in t["subscriptions"]}
    assert subs[None]["blocked"] == 20 and subs[None]["malicious_ips"] == 0   # C: suspicious
    assert sum(e["requests"] for e in t["subscriptions"]) == sum(e["requests"] for e in t["rows"])
    assert sum(e["resources"] for e in t["resource_groups"]) == t["total"]
    # before finish the verdict-dependent counts are null
    assert all(e["malicious_ips"] is None for e in out["ips"]["totals"]["resources"]["rows"])


def test_report_row_cap_and_rollups():
    out = ipstats.run_case(next(c for c in ir.ipstats_cases() if c["name"] == "spray"))
    f = out["finished"]
    r = next(r for r in f["rows"] if r["ip"] == "198.51.100.30")
    assert len(r["resources"]) == ipstats.RES_ROW_CAP and r["resources_more"] == 2
    keys = [(-e["requests"], e["id"]) for e in r["resources"]]
    assert keys == sorted(keys)
    t = f["totals"]["resources"]
    assert t["total"] == 18 and len(t["subscriptions"]) == 2 and len(t["resource_groups"]) == 6
    assert all(e["ips"] == 1 for e in t["subscriptions"])


def test_aggregates_without_resource_ids_give_empty_tables():
    out = ipstats.run_case(next(c for c in ir.ipstats_cases()
                                if c["name"] == "pre_change_aggregates"))
    assert out["finished"]["totals"]["resources"] == {
        "total": 0, "rows": [], "subscriptions": [], "resource_groups": []}
    assert all(r["resources"] == [] for r in out["finished"]["rows"])


# ================================================================== the synthetic estate, IR 1

@pytest.fixture(scope="module")
def estate(tmp_path_factory):
    from webprint import synth
    from webprint.analyst import analyse_all
    from webprint.cli import main
    from webprint.engine import State, aggs_from_paths, detect
    d = tmp_path_factory.mktemp("resources")
    synth.generate(d, seed=7, days=3)
    state = d / "state"
    assert main(["baseline", str(d / "baseline.jsonl"), "--state", str(state), "--config",
                 str(d / "config.json"), "--workers", "1"]) == 0

    def run(paths):
        st = State.load(state)
        with aggs_from_paths(paths, st.cfg) as r:
            rep = detect(r, st, pattern_readonly=True)
        analyse_all(rep, "heuristic", None, campaign_min_keys=st.cfg.campaign_min_keys)
        return rep

    # the live day through the IR (version 2), and the same rows as version 1 wrote them
    v2 = d / "live.wpir.csv"
    ir.project_files([d / "live.jsonl"], v2)
    v1 = d / "live.v1.wpir.csv"
    rows = []
    for row in ir.iter_rows([v2]):
        row = list(row)
        if row[0] in ir.WEB_TYPES and row[2]:
            row[2] = row[2].rstrip("/").rsplit("/", 1)[-1]
        rows.append(row)
    ir.write_ir(rows, v1, {"ir": 1, "kind": "web"})
    for p in (v1, v2):
        ir.write_records([p], p.with_suffix(".jsonl"))
    return {"v2": run([v2.with_suffix(".jsonl")]), "v1": run([v1.with_suffix(".jsonl")])}


def _without_resources(rep: dict) -> dict:
    rep = json.loads(json.dumps(rep))
    rep["ips"]["totals"].pop("resources")
    for r in rep["ips"]["rows"]:
        r.pop("resources")
        r.pop("resources_more")
    for r in rep["assets"]["rows"]:                  # report.assets rows (DESIGN.md 27.6)
        for k in ("by_category", "id", "key", "name", "provider", "resource_group",
                  "subscription"):
            r.pop(k)
    return rep


def test_estate_resources(estate):
    b = estate["v2"]["ips"]
    rows = {r["ip"]: r for r in b["rows"]}
    artex = rows["203.0.113.150"]
    by_type = {e["type"]: e for e in artex["resources"]}
    assert {"frontdoor", "apim"} <= set(by_type)
    fd = by_type["frontdoor"]
    assert fd["provider"] == "microsoft.cdn/profiles" and fd["name"] == "contoso-fd"
    assert fd["resource_group"] == "rg-shop-edge" and fd["subscription"]
    assert fd["blocked"] > 0 and fd["id"].startswith("/subscriptions/")
    origin = rows["192.0.2.150"]
    assert [e["type"] for e in origin["resources"]] == ["appservice"]
    assert origin["resources"][0]["name"] == "legacy-reports"
    t = b["totals"]["resources"]
    assert {e["type"] for e in t["rows"]} >= {"frontdoor", "apim", "appservice"}
    assert {e["resource_group"] for e in t["resource_groups"]} >= {
        "rg-shop-edge", "rg-shop-api", "rg-shop-web"}
    assert all(e["malicious_ips"] is not None for e in t["rows"])
    fdt = next(e for e in t["rows"] if e["id"] == fd["id"])
    assert fdt["malicious_ips"] >= 1 and fdt["ips"] >= fdt["malicious_ips"]


def test_estate_ir_version_1_gives_the_same_report(estate):
    """IR 1 files (last segment only) give today's report: everything equal apart from the
    resource fields, which then hold bare names with no subscription or group."""
    v1, v2 = estate["v1"], estate["v2"]
    assert ir.canonical(_without_resources(v1)) == ir.canonical(_without_resources(v2))
    t = v1["ips"]["totals"]["resources"]
    assert t["total"] >= 3 and all(e["subscription"] is None for e in t["rows"])
    assert {e["id"] for e in t["rows"]} >= {"contoso-fd"}


def test_text_report_lists_the_resources(capsys):
    from webprint.cli import _print_threat_ips
    f = ipstats.run_case(next(c for c in ir.ipstats_cases() if c["name"] == "day"))["finished"]
    f["totals"]["resources"]["rows"][0]["name"] = "evil\x1b[31mname"
    _print_threat_ips(f, None)
    out = capsys.readouterr().out
    line = next(x for x in out.splitlines() if "Azure resources targeted" in x)
    assert "evil?[31mname (frontdoor, rg-edge) 68 req from 1 IPs, 1 malicious, 10 blocked" in line
    assert "\x1b" not in out
