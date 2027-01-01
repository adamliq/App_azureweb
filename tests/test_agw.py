"""Azure Application Gateway access and firewall logs (design 0.1.7 section 3, stage A).

The parser on the three record shapes (Log Analytics resource-specific rows, the Event Hub /
storage shape, AzureDiagnostics), DetailedData redaction at parse time and in the sink, the WAF
fold (Detection mode: a match is never a block; the mode precedence of review R32), the
TransactionId join, the IR round trip, the CISA compat digest, and the synthetic scenario end to
end (``synth --scenario agw-artex``). Every value is synthetic (contoso names, documentation
address ranges); the CANARY strings must never survive redaction.
"""
from __future__ import annotations

import json
import re
from collections import Counter
from pathlib import Path

import pytest

from webprint import cisa, ir, parser
from webprint.config import Config
from webprint.correlate import correlate
from webprint.parser import WebRequest, read_items, redact_record
from webprint.route import FLAG_BIT
from webprint.waf import WafHit, verdict

FIX = Path(__file__).resolve().parent / "fixtures" / "agw"
ROOT = Path(__file__).resolve().parent.parent
SHAPES = ("la", "eventhub", "azurediag")
CANARY = re.compile(r"CANARY|pw-canary", re.I)


def _records(shape: str) -> list[dict]:
    return [json.loads(x) for x in (FIX / f"{shape}.jsonl").read_text().splitlines() if x]


def _items(shape: str, cfg: Config | None = None, stats=None, keep=False) -> list:
    cfg = cfg or Config()
    stats = Counter() if stats is None else stats
    out = []
    for r in _records(shape):
        it = parser.parse_record(r, cfg, stats, keep=keep)
        if it is not None:
            out.append(it)
    return out


# ----------------------------------------------------------------------------- parsing

def test_categories_and_aliases():
    from webprint.config import AFD_ONLY_CATS, FRONT_CATS, WEB_CATEGORIES, web_category
    assert web_category("ApplicationGatewayAccessLog") == "agw"
    assert web_category("AGWAccessLogs") == "agw"
    assert web_category("applicationgatewayfirewalllog") == "agwf"
    assert web_category("AGWFirewallLogs") == "agwf"
    assert web_category("ApplicationGatewayPerformanceLog") == ""
    assert {"agw", "agwf"} <= set(WEB_CATEGORIES)
    assert set(FRONT_CATS) == {"afd", "waf", "agw", "agwf"} and AFD_ONLY_CATS == ("afd", "waf")
    assert ir.WEB_FIELDS["agw"] == parser._FIELDS["agw"]
    assert ir.WEB_FIELDS["agwf"] == parser._FIELDS["agwf"]
    assert "message" not in parser._FIELDS["agwf"]            # review R8
    assert len(parser._FIELDS["agw"]) <= ir.NSLOTS - 1


def test_three_shapes_parse_alike():
    la = _items("la")
    assert la and la == _items("eventhub") == _items("azurediag")


def test_access_row_fields():
    rows = [x for x in _items("la") if type(x) is WebRequest]
    r = rows[0]
    assert r.category == "agw" and r.id == "agw|0a1b2c3d4e5f60718293a4b5c6d7e8f1"
    assert r.tracking_ref == "0a1b2c3d4e5f60718293a4b5c6d7e8f1"
    assert (r.host, r.method, r.path, r.query_keys) == ("portal.contoso.test", "GET", "/search",
                                                        ("page", "q"))
    assert r.ts == int(r.ts)                                   # whole seconds
    assert r.status == 200 and r.origin_status == 200 and r.origin_forwarded
    assert r.backend_host == "10.0.2.20" and r.socket_ip == "" and r.client_ip == "203.0.113.5"
    assert r.waf_mode == "detection" and r.tls == "1.3" and r.http_version == "1.1"
    assert r.resource == "agw-contoso-prod"
    assert r.resource_id.endswith("/applicationgateways/agw-contoso-prod")
    blocked = [x for x in rows if x.status == 403][0]
    assert blocked.origin_status is None and not blocked.origin_forwarded
    assert blocked.waf_mode == "prevention"
    assert not any(CANARY.search(json.dumps(list(x), default=str)) for x in rows)


def test_layer4_and_loopback_rows_are_counted_and_dropped():
    st = Counter()
    items = _items("la", stats=st)
    assert st["agw_l4"] == 1 and st["agw_internal"] == 1
    assert not any(getattr(x, "client_ip", "") == "127.0.0.1" for x in items)
    kept = _items("la", keep=True)
    lo = [x for x in kept if getattr(x, "client_ip", "") == "127.0.0.1"]
    assert len(lo) == 1 and lo[0].has("health_probe")


def test_firewall_rows_fold_and_redaction():
    hits = [x for x in _items("la") if type(x) is WafHit]
    assert all(h.src == "agwf" and h.id.startswith("agwf|") for h in hits)
    by = {(h.tracking_ref[-1], h.rule_id): h for h in hits}
    m = by[("1", "942100")]
    assert (m.ruleset, m.version, m.group, m.action, m.mode) == ("DRS", "2.1", "SQLI",
                                                                 "anomalyscoring", "")
    assert m.match_vars == ("ARGS:q",)
    d = by[("1", "949110")]
    assert (d.group, d.action, d.mode) == ("BLOCKING", "block", "detection")
    b = by[("3", "949110")]
    assert (b.action, b.mode) == ("block", "prevention")
    pw = by[("2", "941100")]
    assert pw.match_vars == ("ARGS:password",) and pw.match_values == ("***",)
    for h in hits:                       # matched values never survive (only shapes / exemplars)
        assert not any(CANARY.search(v) for v in h.match_values), h


@pytest.mark.parametrize("data,var,value", [
    ("Matched Data: CANARYX found within ARGS:id: CANARYX rest", "ARGS:id", "aaaaaaa"),
    ("CANARYX found within [ARGS:pwd:CANARYX]", "ARGS:pwd", "***"),
    ("Matched Data: CANARYX found within REQUEST_COOKIES:sid: CANARYX", "REQUEST_COOKIES:sid",
     "***"),
    ("Matched Data: /a/b.ashx found within REQUEST_FILENAME: /a/b.ashx", "REQUEST_FILENAME",
     "/a/b.ashx"),
    ("no variable at all CANARYX", "", None),
])
def test_matched_data_redaction(data, var, value):
    got = parser._agw_match(data)
    assert got[0] == var
    if value is not None:
        assert got[1] == value
    assert not CANARY.search(got[1]) and not CANARY.search(parser.redact_agw_data(data))


# --------------------------------------------------------------------------- redaction

@pytest.mark.parametrize("shape", SHAPES)
def test_sink_redaction_keeps_the_parse(shape):
    recs = _records(shape)
    red = [redact_record(r) for r in recs]
    text = json.dumps(red)
    assert not CANARY.search(text)
    assert "Message" not in text and '"message"' not in text      # quotes matched values
    cfg = Config()
    a = [x for x in (parser.parse_record(r, cfg, Counter()) for r in recs) if x is not None]
    b = [x for x in (parser.parse_record(r, cfg, Counter()) for r in red) if x is not None]
    assert [x.id for x in a] == [x.id for x in b]
    assert [getattr(x, "match_values", None) for x in a] == \
        [getattr(x, "match_values", None) for x in b]
    assert [getattr(x, "query_keys", None) for x in a] == [getattr(x, "query_keys", None) for x in b]


def test_sink_digest_keeps_ids_without_transaction_id():
    r = _records("la")[0]
    r = {k: v for k, v in r.items() if k != "TransactionId"}
    a = parser.parse_record(r, Config(), Counter())
    b = parser.parse_record(redact_record(r), Config(), Counter())
    assert a.id == b.id and a.id.startswith("agw|")


# ------------------------------------------------------------------------------ the fold

def _hit(action: str, mode: str, group="SQLI", ruleset="DRS") -> WafHit:
    return WafHit("x", 0.0, "t", "agw", "", mode, "r", ruleset, "2.1", group, "942100", action,
                  "h", "/", (), "203.0.113.5", "", (), (), src="agwf")


def test_detected_never_blocks():
    v = verdict([_hit("anomalyscoring", "detection"), _hit("block", "detection", "BLOCKING")])
    assert v.matched and not v.blocked and v.mode == "detection"
    # an access row in Prevention cannot turn a Detected row into a block (review R32)
    v = verdict([_hit("anomalyscoring", "prevention"), _hit("block", "detection", "BLOCKING")])
    assert not v.blocked
    # Blocked is prevention whatever the access row said
    v = verdict([_hit("anomalyscoring", "detection"), _hit("block", "prevention", "BLOCKING")])
    assert v.blocked
    # Front Door rows (one policy mode) keep the 0.1.6 rule
    v = verdict([_hit("anomalyscoring", "prevention"), _hit("block", "", "BLOCKING")])
    assert v.blocked
    v = verdict([_hit("block", "", "BLOCKING")])
    assert not v.blocked


def test_mode_precedence_and_conflict_counter():
    from webprint.correlate import _agw_modes
    st = Counter()
    hs = _agw_modes([_hit("anomalyscoring", ""), _hit("block", "detection", "BLOCKING")],
                    "prevention", st)
    assert [h.mode for h in hs] == ["prevention", "detection"] and st["agw_mode_conflict"] == 1
    assert not verdict(hs).blocked
    st = Counter()
    hs = _agw_modes([_hit("anomalyscoring", ""), _hit("block", "prevention", "BLOCKING")],
                    "detection", st)
    assert verdict(hs).blocked and st["agw_mode_conflict"] == 1


# ------------------------------------------------------------------------------ the join

def test_join_by_transaction_id():
    cfg = Config(trusted_proxies=["10.0.5.4/32"])
    st = Counter()
    items = _items("la", cfg)
    from webprint.correlate import premark
    items = [premark(x, cfg) if type(x) is WebRequest else x for x in items]
    out = correlate(items, cfg, st)
    by = {r.tracking_ref: r for r in out}
    a = by["0a1b2c3d4e5f60718293a4b5c6d7e8f1"]
    assert a.category == "agw" and a.waf.matched and not a.waf.blocked and a.waf.mode == "detection"
    assert a.waf_mode == ""                         # used by the join, then cleared
    c = by["0a1b2c3d4e5f60718293a4b5c6d7e8f3"]
    assert c.waf.blocked and c.status == 403
    w = by["0a1b2c3d4e5f60718293a4b5c6d7e8f4"]       # firewall rows with no access row
    assert w.category == "agwf" and w.has("waf_only") and w.method == "-"
    assert st["agw_join"] == 3 and st["waf_only"] == 1
    proxy = [r for r in out if r.client_ip == "10.0.5.4"][0]
    assert proxy.flags & FLAG_BIT["via_proxy"]
    from webprint.sessionize import views
    assert views(proxy, cfg)[0].entity == "origin:agw/agw-contoso-prod"
    assert views(a, cfg)[0].entity == "ip:203.0.113.5"


def test_x_keys_never_meet_t_keys():
    from webprint.correlate import join_key
    r = [x for x in _items("la") if type(x) is WebRequest][0]
    assert join_key(r).startswith("x:")
    assert join_key(r._replace(category="afd")).startswith("t:")


def test_app_service_behind_agw_subnets_is_origin():
    from webprint.correlate import premark
    from webprint.sessionize import views
    cfg = Config(agw_subnets=["10.0.9.0/24"])
    r = WebRequest("app|1", "app", 0.0, resource="site", host="site.azurewebsites.net",
                   method="GET", path="/", route="/", status=200, client_ip="10.0.9.5")
    r = premark(r, cfg)
    assert r.flags & FLAG_BIT["via_agw"] and not r.has("direct")
    assert views(r, cfg)[0].entity == "origin:app/site"


# --------------------------------------------------------------------------------- IR

@pytest.mark.parametrize("shape", SHAPES)
def test_ir_round_trip(shape):
    recs = _records(shape)
    rows = [ir.project_record(r) for r in recs]
    assert all(r is not None for r in rows)
    for rec, row in zip(recs, rows):       # the rule message never leaves Splunk (review R8)
        msg = rec.get("Message") or (rec.get("properties") or {}).get("message")
        if msg:
            assert not any(msg in c for c in row)
    back = [ir.row_to_record(r) for r in rows]
    cfg = Config()
    a = [x for x in (parser.parse_record(r, cfg, Counter()) for r in recs) if x is not None]
    b = [x for x in (parser.parse_record(r, cfg, Counter()) for r in back) if x is not None]
    assert a == b


def test_ir_agwf_slot_carries_only_the_matched_data():
    rec = _records("eventhub")[1]
    row = ir.project_record(rec)
    i = 1 + ir.WEB_FIELDS["agwf"].index("details")
    assert row[0] == "agwf" and "found within" in row[i]
    assert rec["properties"]["details"]["message"] not in row[i]
    assert "rules/" not in row[i]


def test_spl_carries_the_agw_categories():
    m = ir.spl()
    assert '"agw"' in m["webprint_ir_web_project"] and '"agwf"' in m["webprint_ir_web_project"]
    assert "applicationgatewayaccesslog" in m["webprint_web_terms"]
    assert "agwfirewalllogs" in m["webprint_web_terms"]
    assert "timeStamp" in m["webprint_skew"]
    assert ir.IR_VERSION == 4


# ------------------------------------------------------------------------------- CISA

def test_cisa_table_compat_digest():
    m = cisa.default()
    assert "agw" in m.fields and "agwf" in m.fields
    assert m.digest != "fceb8a6c854a1e1c45fce076c183b0a754717feb26e6d02cb4ed3347b822f70e"
    ids, st = m.validate("c261455@fceb8a6c854a|c261455:315;c261455:320")
    assert (ids, st) == ("c261455:315;c261455:320", "")
    assert m.validate("c261455@000000000000|c261455:315") == ("", "digest")


def test_cisa_ids_and_needles_unchanged():
    import hashlib
    t = m = cisa.default().t
    h = hashlib.sha256(json.dumps([t["indicators"], t["ipset"], t["clauses"], t["retired"]],
                                  sort_keys=True).encode()).hexdigest()
    # the 0.1.6 table's indicators, address sets, clauses and retired ids (design D8)
    assert h == "c4bd0d4ae22caec0c884e7aea5e21d42f461f11d971fc3ecb6835f2ca8c4eb3c", m


# ------------------------------------------------------------------------- the scenario

@pytest.fixture(scope="module")
def scenario(tmp_path_factory):
    from webprint.cli import main
    d = tmp_path_factory.mktemp("agw")
    assert main(["synth", "--scenario", "agw-artex", "--out", str(d)]) == 0
    state = str(d / "state")
    assert main(["baseline", str(d / "baseline.jsonl"), "--state", state,
                 "--config", str(d / "config.json")]) == 0
    assert main(["tune", "--state", state, "--apply"]) == 0
    rc = main(["detect", str(d / "live.jsonl"), "--state", state,
               "--report", str(d / "live.report.json"), "--detail"])
    assert rc == 2
    report = json.loads((d / "live.report.json").read_text())
    return {"dir": d, "report": report,
            "expected": json.loads((d / "expected.json").read_text())}


def test_scenario_is_deterministic(tmp_path):
    from webprint import synth_agw
    a = synth_agw.generate(tmp_path / "a")
    b = synth_agw.generate(tmp_path / "b")
    for k in ("baseline", "live", "eventhub", "azurediag"):
        assert a[k].read_bytes() == b[k].read_bytes(), k


def test_scenario_shapes_parse_alike(scenario):
    d = scenario["dir"] / "formats"
    got = [list(read_items([d / f"{s}.jsonl"], Config(), Counter()))
           for s in ("canonical", "eventhub", "azurediag")]
    assert len(got[0]) >= 250 and got[0] == got[1] == got[2]


def test_scenario_counters_and_join(scenario):
    ps = scenario["report"]["parse_stats"]
    assert ps["agw_l4"] == 3 and ps["agw_internal"] == 1
    assert ps.get("waf_only", 0) == 0 and ps["agw_join"] > 150      # every firewall row joined
    assert ps["f_agw"] == ps["agw"] and ps.get("f_ms_ts_agw", 0) == 0
    assert ps["waf_mode_detection"] > 0.9 * ps["agw"]
    assert scenario["report"]["sources"]["agw"] == ps["agw"]


def _anoms(report, ent):
    return [a for a in report["anomalies"] if a["entity"] == ent]


def test_scenario_agent_is_the_top_threat(scenario):
    r, e = scenario["report"], scenario["expected"]
    rows = r["ips"]["rows"]
    top = max(rows, key=lambda x: (x.get("max_risk") or 0, x.get("requests") or 0))
    assert "ip:" + top["ip"] == e["agent"]["entity"]
    an = _anoms(r, e["agent"]["entity"])
    assert an and max(a["analysis"]["risk_score"] for a in an) == 10
    kinds = {s["kind"] for a in an for s in a["signals"]}
    assert {"waf_bypass_success", "waf_attack", "sensitive_route_probe",
            "credential_stuffing"} <= kinds
    cs = [s for a in an for s in a["signals"] if s["kind"] == "credential_stuffing"]
    assert any("login_post_repeat" in s["tags"] for s in cs)            # review R33
    # Detection mode: only the Prevention-hour requests were blocked
    assert top["waf"]["detect"] > 100 and top["waf"]["block"] == 15     # 14 + the 7.6 probe
    # whole seconds: no pause timing
    for a in an:
        c = a["classification"]
        assert c["metrics"]["res"] == "1s" and "ms_ts" in c["completeness"]["missing"]
        assert c["execution"]["react"]["think"]["missing"] == ["coarse_ts"]
        assert c["execution"]["ai"] != "confirmed"


def test_scenario_benign_actors(scenario):
    r, e = scenario["report"], scenario["expected"]
    rows = {x["ip"]: x for x in r["ips"]["rows"]}
    v = rows.get(e["validation"]["entity"][3:])
    assert v is None or (v.get("verdict") != "likely_malicious")
    for k in ("tester", "nat"):
        for a in _anoms(r, e[k]["entity"]):
            assert a["analysis"]["verdict"] != "likely_malicious", k
    assert any(s["entity"] == "origin:agw/agw-contoso-prod" for s in r["results"])


def test_scenario_report_has_no_canary_or_payload(scenario):
    text = json.dumps(scenario["report"])
    assert not CANARY.search(text)
    assert "pw-canary" not in text


def test_validation_client_ranks_below_the_agent(scenario):
    rows = scenario["report"]["ips"]["rows"]
    rank = [x["ip"] for x in sorted(rows, key=lambda x: (-(x.get("max_risk") or 0), x["ip"]))]
    assert rank[0] == "203.0.113.77"
    assert "192.0.2.10" not in rank[:1]


# --------------------------------------------- traffic features and S (0.1.7 stage B)

def _result(report, ent):
    return [r for r in report["results"] if r["entity"] == ent]


def test_scenario_traffic_and_payload_structure(scenario):
    """Design 0.1.7 sections 4-5 on the synthetic scenario: the agent's varied SQL injection
    fires S (it fills the payload slot: P has no blocks to rephrase in Detection mode); the
    DAST sweep reads "sweep"; repeated parameters are counted with names only; the NAT office
    reads "several clients"; browser rotation reads rotating_or_shared and react withholds
    (multi_client, R29). None of it moves a score: these are execution-axis or descriptive."""
    r, e = scenario["report"], scenario["expected"]
    ag = _result(r, e["agent"]["entity"])
    assert e["agent"]["pv"] in {x["traffic"]["pv"] for x in ag}
    assert e["agent"]["ua"] in {x["traffic"]["ua"][1] for x in ag}
    an = [a for a in _anoms(r, e["agent"]["entity"])
          if (a["classification"]["execution"].get("react") or {}).get("payload", {})
          .get("state") == "fired"]
    assert an
    for a in an:
        rx = a["classification"]["execution"]["react"]
        pv = rx["payload"]
        assert pv["slot"] and rx["rephrase"]["state"] != "fired"
        assert pv["react"] >= 4 and pv["focus_share"] >= 0.6
        assert a["classification"]["execution"]["ai"] != "confirmed"
    sw = _result(r, e["sweep"]["entity"])
    assert {x["traffic"]["pv"] for x in sw} == {"contra:" + e["sweep"]["pv"]}
    hp = {x["ip"]: x for x in r["ips"]["rows"]}["203.0.113.90"]["traffic"]["hpp"]
    assert hp["conflicting"] == e["hpp"]["conflicting"] and hp["names"] == ["id"]
    nat = _result(r, e["nat"]["entity"])
    assert {x["traffic"]["ua"][1] for x in nat} == {e["nat"]["ua"]}
    rot = _result(r, e["rotator"]["entity"])
    assert {x["traffic"]["ua"][1] for x in rot} == {e["rotator"]["ua"]}
    assert {x["traffic"]["pv"] for x in rot} == {"missing:multi_client"}
    assert r["traffic"]["hpp"]["requests"] >= 12 and "attack" not in r["traffic"]["hpp"]["text"]
    assert r["classify"]["counts"]["react"]["slot_s"] >= 1
    assert r["classify"]["counts"]["react"]["s_contra"]["sweep"] >= 1
    # decoys: an array parameter is never a repeated name
    dec = {x["ip"]: x for x in r["ips"]["rows"]}.get("192.0.2.80")
    assert dec is not None and "a[]" not in json.dumps(dec.get("traffic"))


def test_scenario_llm_prompt_has_no_traffic_or_s(scenario):
    from webprint.analyst import build_prompt
    for a in _anoms(scenario["report"], scenario["expected"]["agent"]["entity"]):
        p = build_prompt(a, a["types"][0])
        assert '"traffic"' not in p and "varied payload structure" not in p
        assert '"payload"' not in p


# ----------------------------------------------------------------------------- eval-dataset

def test_eval_dataset_on_the_scenario(scenario, capsys):
    from webprint.cli import main
    d = scenario["dir"]
    assert main(["eval-dataset", "--agw-access", str(d / "live.jsonl"),
                 "--config", str(d / "config.json"), "--json"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["join"]["rate"] == 1.0 and out["rows"]["agw_l4"] == 3
    assert out["timestamps"]["subsecond_share"] == 0.0
    assert out["top"][0]["ip"] == "203.0.113.77"
    t = out["focus"]["sessions"][0]["sub"]["T"]
    assert t["state"] == "missing" and t["missing"] == ["coarse_ts"]
    assert not CANARY.search(json.dumps(out))


def test_eval_dataset_refuses_out_in_the_repo(tmp_path):
    from webprint.cli import EXIT_USAGE, main
    rc = main(["eval-dataset", "--agw-access", str(FIX / "la.jsonl"),
               "--out", str(ROOT / "eval.json")])
    assert rc == EXIT_USAGE and not (ROOT / "eval.json").exists()
    from pathlib import Path as P
    rc = main(["eval-dataset", "--agw-access", str(FIX / "la.jsonl"),
               "--out", str(P.home() / ".webprint" / "x.json")])
    assert rc == EXIT_USAGE


# ------------------------------------------------------------------------------- lint

def test_no_literal_front_tier_pairs():
    """Review R40: front-tier code tests FRONT_CATS / AFD_ONLY_CATS, never the literal pair."""
    pat = re.compile(r'== "(afd|waf)" or [\w.]+ == "(afd|waf)"|in \("afd", "waf"\)')
    bad = []
    for p in sorted((ROOT / "webprint").glob("*.py")):
        if p.name == "config.py":
            continue
        for i, line in enumerate(p.read_text(encoding="utf-8").splitlines(), 1):
            if pat.search(line):
                bad.append(f"{p.name}:{i}")
    assert not bad, bad


def test_older_default_categories_read_agw():
    """A 0.1.6 state stored the then default categories: AGW rows are read after the upgrade;
    an explicit narrower list is kept."""
    assert Config.from_dict({"categories": ["afd", "waf", "apim", "app"]}).categories[-2:] == \
        ["agw", "agwf"]
    assert Config.from_dict({"categories": ["afd", "waf"]}).categories == ["afd", "waf"]


def test_gateway_and_app_service_rows_of_one_request_are_one_source(tmp_path):
    """Review F2: with agw_subnets, the App Service row of a request the gateway forwarded is
    the gateway row's twin (no request join): its marks never make a second source, a second
    host or a doubled count."""
    import datetime
    from webprint.engine import State, aggs_from_paths, detect
    base = json.loads((FIX / "la.jsonl").read_text().splitlines()[0])

    def run(with_app: bool) -> dict:
        recs = []
        for k in range(20):
            ts = datetime.datetime(2026, 11, 14, 20, 0, 10 + k * 2, tzinfo=datetime.timezone.utc)
            iso = ts.strftime("%Y-%m-%dT%H:%M:%SZ")
            q = "ref=1%27%20UNION%20SELECT%20name%20FROM%20artx_3f9a1c2e_i314--&n=" + str(k)
            a = dict(base)
            a.update(TimeGenerated=iso, RequestUri="/Track.aspx", RequestQuery=q,
                     OriginalRequestUriWithArgs="/Track.aspx?" + q, TransactionId="%032x" % (k + 1),
                     ClientIp="203.0.113.77")
            recs.append(a)
            if with_app:
                recs.append({"time": iso, "category": "AppServiceHTTPLogs",
                             "resourceId": "/SUBSCRIPTIONS/00000000-0000-0000-0000-000000000017/"
                                           "RESOURCEGROUPS/RG/PROVIDERS/MICROSOFT.WEB/SITES/portal",
                             "operationName": "Microsoft.Web/sites/AppServiceHTTPLogs/Write",
                             "properties": {"CIp": "10.0.9.5", "CsHost": "portal-prod.azurewebsites.net",
                                            "CsMethod": "GET", "CsUriStem": "/Track.aspx",
                                            "CsUriQuery": q, "ScStatus": 200, "SPort": "443",
                                            "TimeTaken": 40, "UserAgent": "curl/8.0",
                                            "ComputerName": "RD0"}})
        d = tmp_path / ("app" if with_app else "agw")
        d.mkdir()
        p = d / "in.jsonl"
        p.write_text("\n".join(json.dumps(r) for r in recs) + "\n")
        cfg = Config.from_dict({"spill_dir": str(d / "s"), "workers": 1,
                                "agw_subnets": ["10.0.9.0/24"]})
        st = State.cold(cfg)
        st.store.block_cells = st.cfg.score_block_cells
        with aggs_from_paths([str(p)], st.cfg) as runp:
            return detect(runp, st, learn=False, detail=True, detail_out=d / "r.jsonl",
                          pattern_readonly=True)["artex"]

    a, b = run(False), run(True)
    ta, tb = a["names"]["tokens"][0], b["names"]["tokens"][0]
    assert tb["sources"] == ta["sources"] == ["web:agw"] and tb["count"] == ta["count"] == 20
    assert "cross_source" not in tb["because"]
    wa = {w["id"]: w for w in a["workers"]}["i314"]
    wb = {w["id"]: w for w in b["workers"]}["i314"]
    assert (wb["score"], wb["conf"], wb["requests"]) == (wa["score"], wa["conf"], wa["requests"])
    assert "multi_host" not in wb["reasons"] and b["suppressed"]["back_tier"] >= 1
