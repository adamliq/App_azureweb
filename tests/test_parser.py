"""Parser: the user's four sample records, envelopes and files, redaction, de-duplication, the
fast time parser, key shapes, early rejects and the wire format (DESIGN.md section 5)."""
from __future__ import annotations

import copy
import gzip
import json
import marshal
import os
import random
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

import pytest


from webprint import parser  # noqa: E402
from webprint.config import Config  # noqa: E402
from webprint.parser import (TimeBucketDeduper, WebRequest, items_from_records,  # noqa: E402
                             parse_record, parse_time, read_items, records_from_body,
                             redact_record, unwire, wire, HP_BIT, HP_LOGGED)
from webprint.route import FLAG_BIT, FLAGS  # noqa: E402
from webprint.waf import WafHit, verdict  # noqa: E402

FIXTURE = Path(__file__).parent / "fixtures" / "sample.json"
TRACKING = ("08Q3gXgAAAAAe0s71BET/QYwmqtpHO7uAU0pDRURHRTA1MDgANjMxNTAwZDAtOTRiNS00YzIwLTljY2Yt"
            "NjFhNzMyOWQyYTgy")


@pytest.fixture()
def sample() -> list[dict]:
    return json.loads(FIXTURE.read_text())


def near(sample, base="2026-12-14T02:15:0"):
    """The sample with record times a few seconds apart (it spans years as given)."""
    out = copy.deepcopy(sample)
    for i, r in enumerate(out):
        r["time"] = f"{base}{i}.5Z"
    return out


def parse_all(recs, cfg=None, stats=None):
    cfg = cfg or Config()
    return [parse_record(r, cfg, stats) for r in recs]


def _noshape(r):
    return r._replace(pshape=0, penc=0, pstat=0, qpol=0)


def utc(s: str) -> float:
    return datetime.fromisoformat(s).replace(tzinfo=timezone.utc).timestamp()


# ------------------------------------------------------------------------- the user's sample

def test_sample_afd_access(sample):
    st = Counter()
    r = parse_record(sample[0], Config(), st)
    assert isinstance(r, WebRequest)
    assert r.id == "afd|" + TRACKING and r.category == "afd"
    assert r.ts == utc("2020-06-09T22:32:17.838342")           # 7-digit fraction cut to 6
    assert r.resource == "myfrontdoorprofile"
    assert r.host == "wafdemofrontdoorwebapp.azurefd.net"       # no port
    assert (r.method, r.path, r.route, r.query_keys, r.ids) == ("GET", "/", "/", ("q",), ())
    assert r.status == 403 and r.sub_status == ""               # "403" details equal the status
    assert r.error == ""                                         # NoError
    assert (r.bytes_in, r.bytes_out) == (715, 380)
    assert r.latency_ms == pytest.approx(3.0)                    # "0.003" s
    assert r.ua_family == "Edge" and r.ua.startswith("Mozilla/5.0")
    assert r.client_ip == r.socket_ip == "203.0.113.45" == r.best_ip
    assert r.tracking_ref == TRACKING
    assert r.origin_forwarded and r.backend_host == "wafdemowebappuscentral.azurewebsites.net"
    assert r.backend_path == "/"
    assert (r.cache, r.http_version, r.tls, r.pop) == ("CONFIG_NOCACHE", "2.0", "1.2", "SJC")
    assert r.has("payload:sqli") and not r.static and r.status_class == "4xx"
    assert not r.ok and r.waf is None
    assert st["afd"] == 1 and st["records"] == 1


def test_sample_waf(sample):
    h = parse_record(sample[1], Config())
    assert isinstance(h, WafHit)
    assert h.id == f"waf|{TRACKING}|Microsoft_DefaultRuleSet-1.1-SQLI-942100|block"
    assert h.ts == utc("2020-06-09T22:32:17.837681")
    assert h.tracking_ref == TRACKING and h.policy == "WafDemoCustomPolicy"
    assert (h.ruleset, h.version, h.group, h.rule_id) == ("DRS", "1.1", "SQLI", "942100")
    assert (h.action, h.mode) == ("block", "prevention")
    assert h.host == "wafdemofrontdoorwebapp.azurefd.net" and h.path == "/"
    assert h.query_keys == ("q",)
    assert h.client_ip == h.socket_ip == "203.0.113.45"
    # a match value is stored as the exemplar of its attack marker, never verbatim
    assert h.match_vars == ("QueryParamValue:q",) and h.match_values == ("' or ",)
    v = verdict([h])
    assert v.blocked and v.matched and v.final_action == "block" and v.groups == ("SQLI",)


def test_sample_apim_pascalcase_without_ip(sample):
    st = Counter()
    r = parse_record(sample[2], Config(), st)
    assert r.category == "apim" and r.id.startswith("apim|") and len(r.id) == 25
    assert r.ts == utc("2024-11-15T14:22:33.123456")
    assert r.resource == "myapiminstance" and r.host == "myapim.azure-api.net"
    assert (r.method, r.path) == ("GET", "/echo/resource")
    assert r.route == "api:echo-api/retrieve-resource"
    assert (r.api, r.operation, r.subscription, r.product) == (
        "echo-api", "retrieve-resource", "unlimited", "starter")
    assert r.user == ""                                          # UserId null
    assert (r.status, r.backend_status) == (200, 200)
    assert (r.bytes_in, r.bytes_out, r.latency_ms) == (128, 256, 87.0)   # TotalTime ms
    assert r.client_ip == "" and r.best_ip == ""
    assert st["apim_no_ip"] == 1
    assert r.ua == "Mozilla/5.0" and r.ua_family == "Mozilla"
    assert (r.cache, r.tls, r.http_version) == ("none", "1.2", "1.1")
    assert (r.backend_host, r.backend_path) == ("echo.azurewebsites.net", "/api/resource")
    assert r.error == "" and r.error_source == ""


def test_sample_app_service(sample):
    r = parse_record(sample[3], Config())
    assert r.category == "app" and r.id.startswith("app|")
    assert r.ts == utc("2024-11-15T14:25:10.987654")
    assert r.resource == "myappservice" and r.host == "myappservice.azurewebsites.net"
    assert (r.method, r.path, r.route) == ("GET", "/api/orders", "/api/orders")
    assert r.query_keys == ("filter", "id")
    assert (r.status, r.sub_status, r.error) == (200, "", "")   # ScSubStatus "0", Result Success
    assert (r.bytes_in, r.bytes_out, r.latency_ms) == (512, 2048, 45.0)   # TimeTaken ms
    assert r.client_ip == "203.0.113.67" and r.user == ""        # CsUsername "-"
    assert r.computer == "RD00155D4A1B2C" and r.referer_host == "example.com"
    assert r.ua_family == "Chrome" and r.ok


def test_sample_stats(sample):
    st = Counter()
    items = parse_all(sample, stats=st)
    assert all(i is not None for i in items)
    assert {k: st[k] for k in ("records", "afd", "waf", "apim", "app")} == {
        "records": 4, "afd": 1, "waf": 1, "apim": 1, "app": 1}


# ---------------------------------------------------------------------------- envelopes

def test_records_from_body_shapes(sample):
    as_list = records_from_body(json.dumps(sample))
    assert as_list == sample
    assert records_from_body(json.dumps({"records": sample}).encode()) == sample
    assert records_from_body({"value": sample}) == sample
    assert records_from_body(json.dumps(sample[0])) == [sample[0]]
    ndjson = "\n".join(json.dumps(r) for r in sample) + "\n"
    assert records_from_body(ndjson.encode()) == sample
    st = Counter()
    assert records_from_body(ndjson + "{not json\n", st) == sample
    assert st["bad_json"] == 1
    with pytest.raises(ValueError):
        records_from_body(b"nonsense")
    assert records_from_body([1, "x", sample[0]]) == [sample[0]]       # non-dicts dropped


def test_string_properties_and_flat_records(sample):
    st = Counter()
    rec = dict(sample[3], properties=json.dumps(sample[3]["properties"]))
    flat = {k: v for k, v in sample[3].items() if k != "properties"}
    flat.update(sample[3]["properties"])
    a, b, c = parse_record(sample[3], Config()), parse_record(rec, Config(), st), \
        parse_record(flat, Config())
    assert a == b == c
    assert st["string_properties"] == 1


def test_case_insensitive_and_aliases(sample):
    rec = copy.deepcopy(sample[3])
    rec["category"] = "HttpLogs"                       # legacy alias
    assert parse_record(rec, Config()).category == "app"
    rec = copy.deepcopy(sample[0])
    rec["category"] = "FrontdoorAccessLog"             # classic spelling
    rec["properties"] = {k.upper(): v for k, v in rec["properties"].items()}
    assert parse_record(rec, Config()) == parse_record(sample[0], Config())


def test_key_shape_equals_lowercased_merge(sample):
    """The shape map gives the same items as reading a lower-cased merge of top level and
    properties (properties winning)."""
    for rec in sample:
        merged = {k.lower(): v for k, v in rec.items() if k != "properties"}
        merged.update({k.lower(): v for k, v in rec["properties"].items()})
        assert parse_record(merged, Config()) == parse_record(rec, Config())


def test_classic_shield_copy_dropped(sample):
    st = Counter()
    edge = copy.deepcopy(sample[0])
    edge["properties"]["isReceivedFromClient"] = True
    shield = copy.deepcopy(sample[0])
    shield["properties"]["isReceivedFromClient"] = "false"
    assert parse_record(edge, Config(), st) is not None
    assert parse_record(shield, Config(), st) is None
    assert st["edge_shield"] == 1
    kept = parse_record(shield, Config(), keep=True)
    assert kept.has("edge_shield")


def test_native_apim_shape():
    rec = {"time": "2026-12-14T02:15:00.5+00:00", "category": "GatewayLogs",
           "callerIpAddress": "198.51.100.7:51234", "correlationId": "c0ffee",
           "durationMs": 152, "isRequestSuccess": False,
           "resourceId": "/SUBSCRIPTIONS/X/PROVIDERS/MICROSOFT.APIMANAGEMENT/SERVICE/Contoso-APIM",
           "properties": {
               "method": "get", "url": "https://api.contoso.com:443/orders/1234?expand=items",
               "responseCode": 401, "backendResponseCode": 0, "requestSize": 512,
               "responseSize": 90, "apiId": "orders", "operationId": "get-order",
               "apimSubscriptionId": "partner-a", "userId": "1",
               "requestHeaders": {"user-agent": "python-requests/2.31",
                                  "X-Forwarded-For": "203.0.113.9, 10.0.0.1",
                                  "X-Azure-Ref": "0abcREF", "Ocp-Apim-Subscription-Key": "k3y",
                                  "Authorization": "Bearer eyJsecret"},
               "lastError": {"reason": "SubscriptionKeyInvalid", "source": "authentication",
                             "message": "Access denied due to invalid subscription key k3y"},
               "requestBody": "password=hunter2"}}
    st = Counter()
    r = parse_record(rec, Config(), st)
    assert r.id == "apim|c0ffee" and r.client_ip == "198.51.100.7" and st["apim_no_ip"] == 0
    assert r.ts == utc("2026-12-14T02:15:00.5") and r.latency_ms == 152.0
    assert r.route == "api:orders/get-order" and r.ids == ("1234",)   # BOLA ids from the Url
    assert (r.status, r.backend_status) == (401, 0)
    assert (r.error, r.error_source) == ("SubscriptionKeyInvalid", "authentication")
    # the parser keeps the whole chain; premark decides what it is worth: the caller is not a
    # trusted proxy, so the header is the caller's claim (xff_spoof) and the caller is the client
    assert r.xff == "203.0.113.9, 10.0.0.1" and r.tracking_ref == "0abcREF"
    from webprint.correlate import premark
    p = premark(r, Config())
    assert p.xff == "203.0.113.9" and p.has("xff_spoof") and p.best_ip == "198.51.100.7"
    assert r.ua_family == "python-requests" and r.user == "1" and r.method == "GET"
    text = repr(r) + json.dumps(redact_record(rec))
    for secret in ("k3y", "eyJsecret", "hunter2", "Access denied", "items"):
        assert secret not in text, secret
    # the payload shape is taken before redaction (DESIGN.md 30, R2): a redacted record keeps
    # everything else and has no shape
    # the header-name set too (design 0.1.7 section 4.3, review R9): a sink record keeps the
    # four kept headers only, so its set is theirs (a documented gap of sink archives)
    red = parse_record(redact_record(rec), Config())
    assert red == _noshape(r)._replace(hset=red.hset, hpres=red.hpres)
    assert red.hset and red.hset != r.hset and red.hpres & HP_LOGGED


def test_afd_fields_and_flags():
    rec = {"time": "2026-12-14T02:15:00Z", "category": "FrontDoorAccessLog",
           "properties": {"trackingReference": "T1", "httpMethod": "POST",
                          "requestUri": "https://Shop.Contoso.com:443/Account/Login?ReturnUrl=%2F",
                          "clientIp": "10.1.2.3", "socketIp": "198.51.100.9:443",
                          "userAgent": "curl/8.4.0", "httpStatusCode": "0",
                          "httpStatusDetails": "OriginTimeout", "errorInfo": "OriginTimeout",
                          "sni": "other.example.com", "securityProtocol": "TLSv1.3",
                          "sslJA4": "t13d1516h2_8daaf6152771_b186095e22b6",
                          "originUrl": "N/A", "originName": "N/A", "cacheStatus": "miss",
                          "referrer": "https://evil.example/path?token=x", "timeTaken": "30.5"}}
    r = parse_record(rec, Config())
    assert r.host == "shop.contoso.com" and r.path == "/Account/Login"
    assert r.route == "/account/login" and r.has("login") and r.has("write")
    assert r.status == 0 and r.status_class == "0" and r.sub_status == "OriginTimeout"
    assert r.error == "OriginTimeout" and r.latency_ms == pytest.approx(30500.0)
    assert r.socket_ip == "198.51.100.9" and r.client_ip == "10.1.2.3"
    assert r.has("sni_mismatch") and r.sni == "other.example.com" and r.tls == "1.3"
    assert r.ja4.startswith("t13d") and r.cache == "MISS" and r.referer_host == "evil.example"
    assert not r.origin_forwarded and r.backend_host == ""
    assert r.ua_family == "curl"


def test_flag_vocabulary():
    assert len(FLAGS) == len(set(FLAGS))
    expected = {"static", "secret", "login", "write", "script", "double_encoded",
                "health_probe", "edge_shield", "waf_only", "via_afd", "via_apim", "direct",
                "xff_spoof", "hostile", "sni_mismatch", "allow", "known_scanner", "via_proxy",
                "via_agw"}
    expected |= {f"payload:{k}" for k in ("traversal", "sqli", "xss", "jndi", "cmd", "ssrf")}
    expected |= {f"aspnet:{k}" for k in ("tilde", "axd", "diag", "wsdl", "bin", "viewstate")}
    assert set(FLAGS) == expected
    assert all(FLAG_BIT[f] == 1 << i for i, f in enumerate(FLAGS))
    assert parser.FLAGS is FLAGS                              # re-exported


# ------------------------------------------------------------------------------ redaction

def test_redaction_of_sample(sample):
    rec = copy.deepcopy(sample[3])
    rec["properties"]["Cookie"] = "ASP.NET_SessionId=s3ss10n"
    rec["properties"]["CsUriQuery"] = "id=123&filter=active&token=t0k3n"
    rec["properties"]["CsUriStem"] = "/users/jane.doe@contoso.com/orders"
    items = parse_all([*sample, rec])
    red = [redact_record(r) for r in (*sample, rec)]
    text = repr(items) + json.dumps(red)
    for secret in ("s3ss10n", "t0k3n", "active", "jane.doe", "Hello from backend", "****",
                   "Ocp-Apim-Subscription-Key"):
        assert secret not in text, secret
    # the AFD query value is gone (the WAF match value is kept by design, truncated, 5.2)
    assert "1=1" not in repr(items[0]) + json.dumps(red[0])
    assert "dashboard" not in json.dumps(red)                   # Referer keeps its host only
    # a redacted record parses to the same item (ids included); an APIM sink record keeps the
    # four kept headers only, so its header-name set is theirs (design 0.1.7 4.3, R9 gap)
    got = [parse_record(r, Config()) for r in red]
    assert got == [_noshape(x)._replace(hset=g.hset, hpres=g.hpres)
                   if getattr(x, "category", "") == "apim" else _noshape(x)
                   for x, g in zip(items, got)]
    assert items[-1].path == "/users/{email}/orders"
    assert items[-1].hpres & HP_BIT["cookie"] and got[-1].hpres == items[-1].hpres


def test_waf_secret_values_masked():
    rec = {"time": "2026-12-14T02:15:00Z", "category": "FrontDoorWebApplicationFirewallLog",
           "properties": {"trackingReference": "T9", "requestUri": "https://a.example/login",
                          "ruleName": "Microsoft_DefaultRuleSet-2.1-SQLI-942100",
                          "action": "AnomalyScoring", "policyMode": "Detection",
                          "details": {"matches": [
                              {"matchVariableName": "PostParamValue:password",
                               "matchVariableValue": "Hunter2' or 1=1"},
                              {"matchVariableName": "CookieValue:sess", "matchVariableValue": "abc"},
                              {"matchVariableName": "PostParamValue:q",
                               "matchVariableValue": "x\x00y" + "z" * 100}],
                              "data": "Matched Data: Hunter2 found within ARGS:password"}}}
    h = parse_record(rec, Config())
    assert h.match_values[0] == "***" and h.match_values[1] == "***"
    assert h.match_values[2] == "a" * 64          # only the shape of a value without a marker
    assert h.mode == "detection" and h.action == "anomalyscoring"
    red = json.dumps(redact_record(rec))
    assert "Hunter2" not in red and "abc" not in red
    assert parse_record(redact_record(rec), Config()) == h


def test_redact_record_never_raises():
    assert redact_record(None) == {}
    assert redact_record({"category": "Other", "x": 1}) == {"category": "Other", "x": 1}
    assert redact_record({"category": "GatewayLogs", "properties": "{broken"})


# -------------------------------------------------------------------------- early rejects

def test_rejects_counted_in_order(sample):
    cfg = Config(allow_cidrs=["203.0.113.0/24"], categories=["afd", "waf", "app"])
    st = Counter()
    probe = copy.deepcopy(sample[0])
    probe["properties"]["userAgent"] = "Edge Health Probe"
    probe["properties"]["socketIp"] = "147.243.1.1"             # from Front Door's backend
    probe["properties"]["isReceivedFromClient"] = False        # shield is checked first
    assert parse_record(probe, cfg, st) is None
    assert st["edge_shield"] == 1 and st["health_probe"] == 0
    probe["properties"]["isReceivedFromClient"] = True
    assert parse_record(probe, cfg, st) is None and st["health_probe"] == 1
    assert parse_record(sample[0], cfg, st) is None and st["allow_rejected"] == 1
    assert parse_record(sample[1], cfg, st) is None and st["allow_rejected"] == 2
    assert parse_record(sample[2], cfg, st) is None and st["skipped_category"] == 1
    app = parse_record(sample[3], cfg, st)                       # allow: bit only
    assert app is not None and app.has("allow")
    bad = copy.deepcopy(sample[3])
    bad["time"] = "yesterday"
    assert parse_record(bad, cfg, st) is None and st["bad_time"] == 1
    empty = {"time": sample[3]["time"], "category": "AppServiceHTTPLogs", "properties": {}}
    assert parse_record(empty, cfg, st) is None and st["bad_record"] == 1
    assert parse_record({"category": "AuditLogs"}, Config(extra_categories=[]), st) is None
    assert st["skipped_category"] == 2


def test_allow_uses_socket_ip_not_spoofable_client_ip(sample):
    rec = copy.deepcopy(sample[0])
    rec["properties"]["clientIp"] = "192.0.2.10"                 # forged XFF, allow-listed
    st = Counter()
    assert parse_record(rec, Config(allow_cidrs=["192.0.2.0/24"]), st) is not None
    assert st["allow_rejected"] == 0


# -------------------------------------------------------------------------- de-duplication

def test_items_from_records_removes_duplicates(sample):
    st = Counter()
    sample = near(sample)
    recs = sample + [copy.deepcopy(r) for r in sample] + [redact_record(sample[3])]
    items = list(items_from_records(recs, Config(), st))
    assert len(items) == 4 and st["duplicates"] == 5
    # a duplicate older than the horizon is let through (never a false drop)
    st = Counter()
    late = near(sample, "2026-12-15T02:15:0")
    items = list(items_from_records([sample[3], late[3], sample[3]], Config(), st))
    assert len(items) == 3 and st["duplicates"] == 0


def test_deduper_rotation_and_overflow():
    st = Counter()
    d = TimeBucketDeduper(horizon=120, bucket=60, bucket_cap=2, stats=st)
    assert not d.seen(0, "a") and d.seen(1, "a")
    assert not d.seen(2, "b") and not d.seen(3, "c")             # bucket full: kept, counted
    assert st["dedup_overflow"] == 1 and not d.seen(4, "c")       # c was never remembered
    assert st["dedup_overflow"] == 2
    d.advance(200)                                                # floor = bucket 1
    assert not d.seen(0, "a")                                     # older than the horizon
    assert len(d) == 0 and not d.seen(150, "a") and d.seen(170, "a")
    d.advance(10_000)
    assert len(d) == 0


# ------------------------------------------------------------------------------------ time

def _reference_time(s):
    """entraprint's parse_time: fraction cut to 6 digits, Z -> +00:00, naive = UTC."""
    import re
    s = re.sub(r"(\.\d{1,6})\d*", r"\1", s.strip()).replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(s)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.timestamp()


def test_parse_time_bit_identical():
    rng = random.Random(7)
    corpus = ["2020-06-09T22:32:17.8383427Z", "2024-02-29T23:59:59.9999999Z",
              "2023-02-29T00:00:00Z", "2000-02-29T12:00:00+05:30", "1999-12-31T23:59:60Z",
              "2026-12-14 02:15:00", "2026-12-14T02:15:00-08:00", "2026-12-14T24:00:00Z",
              "2026-13-01T00:00:00Z", "2026-12-14T02:15:00.Z", "2026-12-14", "garbage",
              "2026-12-14T02:15:00+0530", "1970-01-01T00:00:00Z", "1969-12-31T23:59:59.5Z"]
    for _ in range(3000):
        y = rng.choice([1970, 1999, 2000, 2004, 2024, 2026, 2100])
        mo, d = rng.randint(1, 12), rng.randint(1, 31)
        frac = "".join(rng.choice("0123456789") for _ in range(rng.randint(0, 7)))
        off = rng.choice(["Z", "", "+00:00", "+05:30", "-08:00", "+14:00"])
        corpus.append(f"{y:04d}-{mo:02d}-{d:02d}T{rng.randint(0, 23):02d}:{rng.randint(0, 59):02d}:"
                      f"{rng.randint(0, 59):02d}{'.' + frac if frac else ''}{off}")
    for s in corpus:
        assert parse_time(s) == _reference_time(s), s
    assert parse_time(None) is None and parse_time(12) is None


def test_parse_time_cache_bound():
    parser._EPOCH.clear()
    for i in range(parser.TIME_CACHE + 10):
        parse_time(f"2026-12-14T{i // 3600 % 24:02d}:{i // 60 % 60:02d}:{i % 60:02d}Z"
                   if i < 86400 else "2026-12-14T00:00:00Z")
    assert len(parser._EPOCH) <= parser.TIME_CACHE


# ------------------------------------------------------------------------------ wire format

def test_wire_roundtrip(sample):
    items = parse_all(sample)
    req = items[0]._replace(waf=verdict([items[1]]))
    for it in (req, *items):
        t = wire(it)
        assert type(t) is tuple
        back = unwire(marshal.loads(marshal.dumps(t, 4)))
        assert back == it and type(back) is type(it)
    assert type(unwire(wire(req)).waf).__name__ == "WafVerdict"


# ------------------------------------------------------------------------------ files

def test_iter_records_files(tmp_path, sample):
    sample = near(sample)
    (tmp_path / "a.json").write_text(json.dumps(sample))
    (tmp_path / "b.json").write_text(json.dumps({"records": sample[:2]}))
    (tmp_path / "c.jsonl").write_text("\n".join(json.dumps(r) for r in sample[2:]) + "\n\n")
    with gzip.open(tmp_path / "d.jsonl.gz", "wt") as fh:
        fh.write(json.dumps({"records": sample}) + "\n")
    (tmp_path / "notes.txt").write_text("ignored: not a json file")
    recs = list(parser.iter_records([tmp_path]))
    assert len(recs) == 4 + 2 + 2 + 4
    st = Counter()
    items = list(read_items([tmp_path], Config(), st))
    assert len(items) == 4 and st["duplicates"] == 8


def test_iter_chunk(tmp_path, sample):
    p = tmp_path / "x.jsonl"
    p.write_text("\n".join(json.dumps({"records": sample}) for _ in range(2)) + "\n")
    chunk = parser.jsonio.Chunk(0, str(p), 0, -1)
    out = list(parser.iter_chunk(chunk))
    assert [(a, b) for a, b, _ in out] == [(0, i) for i in range(4)] + [(1, i) for i in range(4)]
    j = tmp_path / "y.json"
    j.write_text(json.dumps(sample))
    out = list(parser.iter_chunk(parser.jsonio.Chunk(1, str(j), 0, -1)))
    assert [(a, b) for a, b, _ in out] == [(i, 0) for i in range(4)]


# ------------------------------------------------------------------------------ benchmark

@pytest.mark.skipif(os.environ.get("WEBPRINT_BENCH") != "1", reason="set WEBPRINT_BENCH=1")
def test_bench_parse_record(sample):
    cfg = Config()
    for rec in sample:
        n = 20_000
        recs = []
        for i in range(n):
            r = copy.deepcopy(rec)
            p = r["properties"]
            for k, v in (("requestUri", f"https://shop.contoso.com/orders/{i % 500}?page={i}"),
                         ("Url", f"https://api.contoso.com/orders/{i % 500}"),
                         ("CsUriStem", f"/api/orders/{i % 500}")):
                if k in p:
                    p[k] = v
            r["time"] = f"2026-12-14T02:{i // 60 % 60:02d}:{i % 60:02d}.{i:07d}Z"
            recs.append(r)
        t0 = time.perf_counter()
        for r in recs:
            parse_record(r, cfg)
        dt = time.perf_counter() - t0
        print(f"\nparse_record {rec['category']}: {n / dt:,.0f} records/s")


def test_payload_shape_computed_before_redaction(sample):
    """DESIGN.md 30 (R1/R2): the payload shape is taken from the raw query before redaction and
    kept only as a hash; the redacted query never carries the value. An already redacted query
    gives no shape and is counted."""
    from webprint.route import payload_shape, redact_query
    st = Counter()
    r = parse_record(sample[0], Config(), st)
    raw = sample[0]["properties"].get("requestUri", "")
    q = raw.split("?", 1)[1] if "?" in raw else ""
    assert r.pshape and r.penc and (r.pshape, r.penc) == payload_shape(r.path, q)
    rec = copy.deepcopy(sample[0])
    rec["properties"]["requestUri"] = raw.split("?", 1)[0] + "?" + redact_query(q)
    st2 = Counter()
    r2 = parse_record(rec, Config(), st2)
    assert (r2.pshape, r2.penc) == (0, 0) and st2["f_q_preredacted"] == 1
