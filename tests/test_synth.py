"""Tests for the synthetic estate (webprint/synth.py).

The estate is generated once per module (a few seconds). The checks are about shape and
planting, not detection: every category and both APIM shapes are present, duplicates and bare
arrays occur, every planted entity really appears in the raw records, the same seed gives the
same bytes, and the scale writer's text equals the dict writer's records.
"""
from __future__ import annotations

import filecmp
import io
import json
import os
import random
import time
from collections import Counter
from pathlib import Path

import pytest

from webprint import synth as S

SAMPLE = Path(__file__).parent / "fixtures" / "sample.json"


def _records(path: Path):
    """(body kind, record) for every record of a JSONL file of Event Hub bodies."""
    with open(path, encoding="utf-8") as fp:
        for line in fp:
            body = json.loads(line)
            if isinstance(body, list):
                for r in body:
                    yield "array", r
            else:
                assert set(body) == {"records"}
                for r in body["records"]:
                    yield "records", r


def _ips(rec: dict) -> set[str]:
    """Every client-side address a record names (the parser decides which one is the entity)."""
    p, out = rec["properties"], set()
    for k in ("clientIp", "socketIp", "clientIP", "socketIP", "CIp"):
        if p.get(k):
            out.add(p[k])
    if rec.get("callerIpAddress"):
        out.add(rec["callerIpAddress"])
    xff = (p.get("requestHeaders") or {}).get("X-Forwarded-For")
    if xff:
        out.add(xff)
    return out


@pytest.fixture(scope="module")
def estate(tmp_path_factory):
    out = tmp_path_factory.mktemp("synth")
    t = time.perf_counter()
    paths = S.generate(out, seed=7)
    elapsed = time.perf_counter() - t
    expected = json.loads(paths["expected"].read_text())
    live = list(_records(paths["live"]))
    base = list(_records(paths["baseline"]))
    return {"paths": paths, "expected": expected, "live": live, "base": base, "elapsed": elapsed}


def test_generation_is_fast_and_moderate(estate):
    assert estate["elapsed"] < 20
    c = estate["expected"]["counts"]
    assert 60_000 <= c["baseline_records"] <= 160_000
    assert 30_000 <= c["live_records"] <= 100_000


def test_same_seed_identical_files(estate, tmp_path):
    again = S.generate(tmp_path, seed=7)
    for k, p in estate["paths"].items():
        assert filecmp.cmp(p, again[k], shallow=False), k


def test_other_seed_differs(estate, tmp_path):
    other = S.generate(tmp_path, seed=8)
    assert not filecmp.cmp(estate["paths"]["live"], other["live"], shallow=False)


def test_every_category_and_shape(estate):
    for recs in (estate["base"], estate["live"]):
        cats = Counter(r["category"] for _, r in recs)
        assert {"FrontDoorAccessLog", "FrontDoorWebApplicationFirewallLog", "GatewayLogs",
                "AppServiceHTTPLogs"} <= set(cats)
        apim = [r for _, r in recs if r["category"] == "GatewayLogs"]
        native = [r for r in apim if "callerIpAddress" in r]
        la = [r for r in apim if "ApiId" in r["properties"]]
        assert native and la and len(native) + len(la) == len(apim)
        # the Log Analytics shape has no caller IP and no correlation id, as in the sample
        assert all("CallerIpAddress" not in r["properties"] and "correlationId" not in r for r in la)
        assert all(r["properties"]["RequestHeaders"]["Ocp-Apim-Subscription-Key"] == "****" for r in la)
        kinds = Counter(k for k, _ in recs)
        assert kinds["array"] and kinds["records"]


def test_keys_match_the_sample():
    """Every key of the user's sample records appears in the synthetic record of that category
    (AFD and App Service fully; WAF; the APIM la shape)."""
    sample = {r["category"]: r for r in json.loads(SAMPLE.read_text())}
    w = S.Writer(random.Random(1))
    es = S.Estate(w)
    es.web(1765670400.0, "198.51.100.1", S.WWW, "/search", query="q=%27", ua=S.UA_CHROME,
           waf=S._attack("sqli", "QueryParamValue:q", "'"))
    es.web(1765670401.0, "198.51.100.1", S.WWW, "/", ua=S.UA_CHROME)
    es.api(1765670402.0, "", "catalog", "list-items", via_afd=False, shape="la", sub="unlimited", ua="x")
    got = {}
    for r in w.records:
        got.setdefault(r["category"], r)
    for cat, rec in sample.items():
        mine = got[cat]
        assert set(rec) - {"location"} <= set(mine), cat
        missing = set(rec["properties"]) - set(mine["properties"])
        assert not missing, (cat, missing)
        for k, v in rec["properties"].items():
            if v is not None and mine["properties"][k] is not None:
                assert type(v) is type(mine["properties"][k]), (cat, k)


def test_time_format_and_paired_waf_rows(estate):
    live = [r for _, r in estate["live"]]
    for r in live[:2000]:
        t = r["time"]
        assert len(t) == 28 and t.endswith("Z") and t[19] == "."
    refs = {r["properties"]["trackingReference"] for r in live if r["category"] == "FrontDoorAccessLog"}
    waf = [r for r in live if r["category"] == "FrontDoorWebApplicationFirewallLog"]
    assert waf and all(r["properties"]["trackingReference"] in refs for r in waf)
    actions = Counter(r["properties"]["action"] for r in waf)
    assert {"AnomalyScoring", "Block", "Allow", "Log"} <= set(actions)
    # detection-mode policy on admin.: Block rows, and the request still reached the origin
    adm = [r for r in waf if r["properties"]["host"] == S.ADMIN]
    assert adm and all(r["properties"]["policyMode"] == "detection" for r in adm)


def test_duplicates_present(estate):
    with open(estate["paths"]["live"], encoding="utf-8") as fp:
        lines = fp.read().splitlines()
    assert len(lines) - len(set(lines)) >= 3


def test_origin_rows_from_proxy_ranges(estate):
    app = [r["properties"] for _, r in estate["live"] if r["category"] == "AppServiceHTTPLogs"]
    via_afd = [p for p in app if p["CIp"].startswith("147.243.")]
    via_apim = [p for p in app if p["CIp"] == S.APIM_VIP]
    assert via_afd and via_apim
    assert all(p["CsHost"] == S.ORDERS_API for p in via_apim)
    # a cookie is logged (the parser must redact it)
    assert any(p["Cookie"] for p in app)
    # mobile traffic via AFD carries the exact-join headers
    native = [r for _, r in estate["live"] if r["category"] == "GatewayLogs" and "callerIpAddress" in r]
    assert any("X-Azure-Ref" in r["properties"]["requestHeaders"] for r in native)


def test_expected_manifest(estate):
    e = estate["expected"]
    names = [x["name"] for x in e["scenarios"]]
    # the 16 attacks of section 18.4; scenario 14 (emerging, not judged) is listed with BENIGN
    assert names == [x.name for x in S.SCENARIOS] and len(names) == 15
    assert "emerging_shop_agent" in [x["name"] for x in e["benign"]]
    for x in e["scenarios"] + e["benign"]:
        assert x["planted"], x["name"]
        for ent in x["planted"]:
            assert any(ent == p or (p.endswith("*") and ent.startswith(p[:-1])) for p in x["entities"]), \
                (x["name"], ent)
    assert set(e["planted"]) >= {p for x in e["scenarios"] for p in x["planted"]}
    assert e["patterns"]["browser"] == ["browser_user"]
    assert e["groups"]["browser"] and e["noise"]
    cfg = json.loads(estate["paths"]["config"].read_text())
    assert cfg["device_map"] == {"web-iis01": S.PORTAL_ORIGIN}
    assert cfg["known_scanners"] == ["192.0.2.10/32"]


def test_every_planted_entity_is_in_the_records(estate):
    """Each planted ip:, key:, net: and origin: entity is backed by raw records."""
    e = estate["expected"]
    live_ips, base_ips = set(), set()
    subs, la_no_ip_no_sub = set(), 0
    for _, r in estate["live"]:
        live_ips |= _ips(r)
        if r["category"] == "GatewayLogs":
            p = r["properties"]
            subs.add(p.get("apimSubscriptionId") or p.get("ApimSubscriptionId"))
            if "ApiId" in p and not p.get("ApimSubscriptionId"):
                la_no_ip_no_sub += 1
    for _, r in estate["base"]:
        base_ips |= _ips(r)
    for ent in e["planted"]:
        kind, _, val = ent.partition(":")
        if kind == "ip":
            assert val in live_ips or val in base_ips, ent
        elif kind == "net":
            prefix = val.rsplit(".", 1)[0] + "."
            assert any(ip.startswith(prefix) for ip in live_ips | base_ips), ent
        elif kind == "key":
            sub = val.split("/", 1)[1]
            assert sub in subs or ent.endswith("partner-umbrella"), ent
        elif kind == "origin":
            assert la_no_ip_no_sub >= 200
    # the vanished partner is in the baseline and not on the live day
    assert "198.51.100.42" in base_ips and "198.51.100.42" not in live_ips


def test_scenario_shapes(estate):
    live = [r for _, r in estate["live"]]
    afd = [r["properties"] for r in live if r["category"] == "FrontDoorAccessLog"]
    # 1: 400 distinct paths in ~10 min, mostly 404, /.git/config served
    sc = [p for p in afd if p["socketIp"] == "198.51.100.23"]
    assert len({p["requestUri"] for p in sc}) >= 380
    assert sum(p["httpStatusCode"] == "404" for p in sc) / len(sc) > 0.7
    assert any(p["requestUri"].endswith("/.git/config") and p["httpStatusCode"] == "200" for p in sc)
    # 11: one socket, many spoofed private client IPs
    x = [p for p in afd if p["socketIp"] == "198.51.100.99"]
    assert len({p["clientIp"] for p in x}) >= 25 and all(p["clientIp"].startswith("10.") for p in x)
    # 8: no AFD row at all for the origin-bypass IP
    assert not any(p["socketIp"] == "192.0.2.150" for p in afd)
    # 15: ARTEX UA, ASP.NET probes, webshell upload, and all five extra sources on the live day
    a = [p for p in afd if p["socketIp"] == "203.0.113.150"]
    assert any("ARTEX" in p["userAgent"] for p in a)
    assert any("/a~1.aspx" in p["requestUri"] for p in a)
    assert any(p["httpMethod"] == "PUT" and p["httpStatusCode"] == "201" for p in a)
    xcats = Counter(r["category"] for _, r in _records(estate["paths"]["live_extras"]))
    assert set(xcats) == {"AdvancedHunting-DeviceProcessEvents", "AuditEvent", "AuditLogs",
                          "SignInLogs", "MicrosoftGraphActivityLogs"}
    # 16: no extra-source record from its IP
    assert not any("198.51.100.160" in json.dumps(r) for _, r in _records(estate["paths"]["live_extras"]))
    # 12: the slow scanner on every baseline day from its own /24, and live from 198.18.11/24
    base_afd = [r["properties"] for _, r in estate["base"] if r["category"] == "FrontDoorAccessLog"]
    nets = {p["socketIp"].rsplit(".", 1)[0] for p in base_afd if p["userAgent"] == S.UA_GO
            and p["socketIp"].startswith("198.18.")}
    assert nets == {f"198.18.{d}" for d in range(1, 11)}
    assert any(p["socketIp"].startswith("198.18.11.") for p in afd)
    # 13: the kit on 2026-12-11 from 198.19.8/24 and 198.19.9/24, same UA and JA4 as scenario 3
    kit = [p for p in base_afd if p["socketIp"].startswith("198.19.")]
    s3 = [p for p in afd if p["socketIp"].startswith("91.200.")]
    assert kit and s3 and {p["userAgent"] for p in kit} == {p["userAgent"] for p in s3}
    assert {p["sslJA4"] for p in kit} == {p["sslJA4"] for p in s3}


def test_redaction_material_present(estate):
    """Things the parser must redact really occur: cookies, la bodies, a masked key header,
    and WAF match values."""
    live = [r for _, r in estate["live"]]
    la = [r["properties"] for r in live if r["category"] == "GatewayLogs" and "ApiId" in r["properties"]]
    assert any(p["ResponseBody"] for p in la)
    waf = [r["properties"] for r in live if r["category"] == "FrontDoorWebApplicationFirewallLog"]
    assert any(m["matchVariableValue"] for p in waf for m in p["details"]["matches"])


# ------------------------------------------------------------------------------- scale mode
def _calls(w):
    w.afd(1765700000.123, ip="1.2.3.4", host=S.WWW, method="GET", path='/a"b\\c', query="q=%27x",
          ua=S.UA_CHROME, bytes_out=100, ja4="j", referer="https://x/\u00e9")
    w.afd(1765700001.5, ip="1.2.3.4", host=S.API, method="POST", path="/orders", ua="\u00fc", bytes_out=1,
          cache="HIT", socket_ip="9.9.9.9")
    w.afd(1765700001.5, ip="1.2.3.4", host=S.PORTAL, method="POST", path="/x", ua="u", bytes_out=1,
          origin="", cache="N/A", status=403)
    w.waf(1765700002, ref="abc", ip="1.2.3.4", host=S.WWW, path="/p", query="a=b", rule=S.BLOCKING,
          action="Block", matches=[("QueryParamValue:q", "' or \"1\"=1" * 20)])
    w.waf(1765700002, ref="abc", ip="1.2.3.4", host=S.WWW, path="/p", rule="R", action="Log")
    for shape in ("native", "la"):
        for bs, err in ((200, ""), (None, "SubscriptionKeyInvalid"), (0, "")):
            for sub in ("mobile-app", ""):
                w.apim(1765700003.25, shape=shape, api="orders", op="get-order", method="POST",
                       path="/orders/1", query="x=1", status=401 if err else 200, backend_status=bs,
                       sub=sub, ip="5.6.7.8", xff="1.1.1.1" if sub else "", azure_ref="r" if sub else "",
                       ua=S.UA_EDGE, error=err, error_source="authentication" if err else "",
                       user="u1" if sub else "")
    w.app(1765700004, site="shop-web", host=S.SHOP_WEB, cip="147.243.1.1", method="GET", stem="/x",
          ua='UA "q"', bytes_out=5, cookie="a=b; c=d", referer="r")
    w.app(1765700004, site="zz", host=S.SHOP_WEB, cip="147.243.1.1", method="GET", stem="/x",
          query="a=1", ua="UA", bytes_out=5, status=500)


def test_scale_writer_equals_writer():
    w = S.Writer(random.Random(3))
    _calls(w)
    buf = io.StringIO()
    sw = S.ScaleWriter(buf, random.Random(3))
    _calls(sw)
    sw.flush()
    lines = [json.loads(x) for x in buf.getvalue().splitlines()]
    assert lines == w.records


def test_scale_writer_equals_writer_on_estate_sample():
    """Replay a slice of the real estate's calls through both writers."""
    class Tap:
        def __init__(self, rng):
            self.rng, self.calls = rng, []

        def __getattr__(self, name):
            def rec(*a, **k):
                self.calls.append((name, a, k))
                return "ref-%d" % len(self.calls)
            return rec
    tap = Tap(random.Random(1))
    es = S.Estate(tap)
    S.s_artex_web(es, random.Random(2), S.LIVE_DAY.timestamp())
    calls = [c for c in tap.calls if c[0] in ("afd", "waf", "apim", "app")][:3000]
    w = S.Writer(random.Random(9))
    buf = io.StringIO()
    sw = S.ScaleWriter(buf, random.Random(9))
    for name, a, k in calls:
        getattr(w, name)(*a, **k)
        getattr(sw, name)(*a, **k)
    sw.flush()
    assert [json.loads(x) for x in buf.getvalue().splitlines()] == w.records


def _tree(root: Path) -> dict[str, bytes]:
    return {str(p.relative_to(root)): p.read_bytes() for p in sorted(root.rglob("*")) if p.is_file()}


def test_generate_scale_workers_identical(tmp_path):
    a = S.generate_scale(tmp_path / "a", records=60_000, days=2, workers=1, files=30, plant=True)
    S.generate_scale(tmp_path / "b", records=60_000, days=2, workers=3, files=30, plant=True)
    ta, tb = _tree(tmp_path / "a"), _tree(tmp_path / "b")
    assert ta == tb
    names = [n for n in ta if n.startswith("live/web-")]
    assert len(names) == 48                          # 30 files a day -> 2 parts per hour
    total = 0
    cats = Counter()
    for n, data in ta.items():
        if "/web-" in n:
            for line in data.decode().splitlines():
                rec = json.loads(line)
                cats[rec["category"]] += 1
                total += 1
    assert total >= 60_000
    share = {k: v / total for k, v in cats.items()}
    assert 0.4 < share["FrontDoorAccessLog"] < 0.7 and share["GatewayLogs"] > 0.1
    exp = json.loads(a["expected"].read_text())
    assert exp["planted"] and len(exp["scenarios"]) == 15


def test_generate_scale_gzip_deterministic(tmp_path):
    S.generate_scale(tmp_path / "a", records=5_000, days=1, gzip=True, plant=False, files=2)
    S.generate_scale(tmp_path / "b", records=5_000, days=1, gzip=True, plant=False, files=2)
    assert _tree(tmp_path / "a") == _tree(tmp_path / "b")
    assert sorted(p.name for p in (tmp_path / "a" / "live").iterdir())[0].endswith(".jsonl.gz")


@pytest.mark.skipif(os.environ.get("WEBPRINT_BENCH") != "1", reason="set WEBPRINT_BENCH=1")
def test_bench_scale_writer(tmp_path):
    n = 400_000
    t = time.perf_counter()
    S.generate_scale(tmp_path, records=n, days=1, plant=False)
    dt = time.perf_counter() - t
    print(f"\nsynth --scale: {n / dt:,.0f} records/s per process ({n} records in {dt:.2f} s)")
    w = S.ScaleWriter(io.StringIO(), random.Random(1))
    t = time.perf_counter()
    for k in range(100_000):
        w.afd(1765700000.0 + k, ip="198.51.100.1", host=S.WWW, method="GET", path="/products/1001",
              ua=S.UA_CHROME, bytes_out=1000, ja4="j")
    dt = time.perf_counter() - t
    print(f"ScaleWriter.afd: {100_000 / dt:,.0f} lines/s")


def test_variants_0_1_9(tmp_path):
    """0.1.9 (design 16.4): the variant flags are additive. With them: a missing day, the
    crawler and the 60 s probe, a Front Door / WAF pair and an APIM / App Service pair on each
    side of every 6 h line, a campaign on day 3, and the same bytes for the same seed."""
    kw = dict(days=4, vary_days=True, long_sessions=True, boundary_joins=True, gap_days=(2,))
    paths = S.generate(tmp_path / "a", seed=7, **kw)
    base = [r for _, r in _records(paths["baseline"])]
    day0 = S.LIVE_DAY.timestamp() - 4 * 86400

    def ts(r):
        t = r.get("time") or r.get("TimeGenerated") or r["properties"].get("TimeGenerated")
        return S._parse_iso(t)

    days = Counter(int((ts(r) - day0) // 86400) for r in base)
    assert days[2] < 0.01 * days[1], days            # the gap day (late rows of day 1 only)
    ips = Counter(ip for r in base for ip in _ips(r))
    assert ips[S.VARIANT_PROBE_IP] >= 2 * 1440       # a probe a minute on days 0 and 1 (2 is the gap)
    assert ips[S.VARIANT_CRAWLER_IP] > 100 and ips[S.VARIANT_CAMPAIGN_IP] > 100
    # every 6 h line of a written day has a WAF row just before and its access row just after
    lines = [day0 + d * 86400 + h * 3600 for d in (0, 1, 3) for h in (0, 6, 12, 18)]
    near = [(ts(r), r["category"]) for r in base if S.VARIANT_JOIN_IPS[0] in _ips(r)]
    for line in lines:
        cats = {(c, t >= line) for t, c in near if abs(t - line) < 1}
        assert ("FrontDoorWebApplicationFirewallLog", False) in cats and ("FrontDoorAccessLog", True) in cats, line
    again = S.generate(tmp_path / "b", seed=7, **kw)
    for k, p in paths.items():
        assert filecmp.cmp(p, again[k], shallow=False), k
