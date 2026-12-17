"""Regression tests for the defects fixed in the December 2026 review (schema, detection,
robustness and test-suite findings). Each test names the finding it pins; DESIGN.md section 20
maps the ids to the fixes."""
from __future__ import annotations

import copy
import gzip
import json
import os
import threading
import time
from collections import Counter
from pathlib import Path

import pytest

from webprint import jsonio, parser
from webprint.config import Config, ua_family
from webprint.parser import items_from_records, parse_record, read_items, redact_record

FIXTURE = Path(__file__).parent / "fixtures" / "sample.json"


@pytest.fixture()
def sample() -> list[dict]:
    return json.loads(FIXTURE.read_text())


def _app(sample, **props):
    r = copy.deepcopy(sample[3])
    r["time"] = "2026-12-14T02:15:00Z"
    r["properties"].update(props)
    return r


# ------------------------------------------------------------------ schema lens

def test_schema_f1_app_fallback_id_keeps_distinct_requests(sample):
    """Schema F1: two App Service requests in the same second that differ only in the query,
    the port or the byte counts are different requests, not duplicates; and the id survives
    redaction (the query digest is stored) so a sink-written record de-duplicates the same."""
    cfg = Config()
    recs = [_app(sample), _app(sample, CsUriQuery="id=124&filter=active"),
            _app(sample, SPort="80"), _app(sample, ScBytes=4096)]
    st = Counter()
    items = list(items_from_records(recs, cfg, st))
    assert len(items) == 4 and st["duplicates"] == 0
    assert len({i.id for i in items}) == 4
    red = [parse_record(redact_record(r), cfg).id for r in recs]
    assert red == [i.id for i in items]
    # a true duplicate is still removed
    assert len(list(items_from_records([recs[0], copy.deepcopy(recs[0])], cfg))) == 1


def test_schema_f1_apim_and_afd_ids_without_correlation(sample):
    cfg = Config()
    a = copy.deepcopy(sample[2])
    for k in ("CorrelationId", "correlationId"):
        a["properties"].pop(k, None)
    b = copy.deepcopy(a)
    b["properties"]["Url"] = (b["properties"].get("Url") or "https://x/api/resource") + "?id=2"
    ia, ib = parse_record(a, cfg), parse_record(b, cfg)
    assert ia is not None and ib is not None and ia.id != ib.id
    assert parse_record(redact_record(a), cfg).id == ia.id
    assert parse_record(redact_record(b), cfg).id == ib.id
    f = copy.deepcopy(sample[0])
    f["properties"].pop("trackingReference")
    g = copy.deepcopy(f)
    g["properties"]["requestUri"] = g["properties"]["requestUri"].replace("1=1", "2=2")
    assert parse_record(f, cfg).id != parse_record(g, cfg).id
    assert parse_record(redact_record(f), cfg).id == parse_record(f, cfg).id


def test_schema_f2_log_analytics_shapes(sample):
    """Schema F2: rows exported from Log Analytics carry TimeGenerated, _ResourceId and Type
    (no time / category), and AzureDiagnostics rows use Category plus suffixed columns."""
    cfg = Config()
    p = sample[3]["properties"]
    row = dict(p, TimeGenerated="2026-12-14T02:15:00Z", Type="AppServiceHTTPLogs",
               _ResourceId=sample[3]["resourceId"])
    it = parse_record(row, cfg)
    assert it is not None and it.ts == parser.parse_time("2026-12-14T02:15:00Z")
    assert it.path.startswith("/api/orders")
    red = redact_record(row)
    assert "Cookie" not in json.dumps(red) or red.get("Cookie") in (None, "")
    assert parse_record(red, cfg).id == it.id
    apim = dict(sample[2]["properties"], TimeGenerated="2026-12-14T02:15:00Z",
                Type="ApiManagementGatewayLogs")
    assert parse_record(apim, cfg) is not None
    afd = dict(sample[0]["properties"], TimeGenerated="2026-12-14T02:15:00Z",
               Category="FrontDoorAccessLog", Type="AzureDiagnostics")
    afd = {k + ("_s" if isinstance(v, str) and k not in ("TimeGenerated", "Category", "Type")
                else ""): v for k, v in afd.items()}
    it = parse_record(afd, cfg)
    assert it is not None and it.host == "wafdemofrontdoorwebapp.azurefd.net"


def test_schema_f3_byte_order_mark(tmp_path, sample):
    """Schema F3: a UTF-8 BOM at the start of a file or of a body is skipped."""
    cfg = Config()
    for name, data in (("a.json", json.dumps(sample)), ("b.jsonl",
                                                       "\n".join(json.dumps(r) for r in sample)),
                       ("c.json", json.dumps({"records": sample}))):
        f = tmp_path / name
        f.write_bytes(b"\xef\xbb\xbf" + data.encode())
        st = Counter()
        assert len(list(read_items([f], cfg, st))) == 4, name
        assert st["bad_json"] == 0
    assert len(parser.records_from_body(b"\xef\xbb\xbf" + json.dumps(sample).encode())) == 4
    assert jsonio.loads("\ufeff[1]") == [1]


def test_schema_f4_ndjson_in_pt1h_json(tmp_path, sample):
    """Schema F4: Azure Monitor's storage archive writes NDJSON into PT1H.json; it is read as
    lines (and may be split by byte ranges), not as one JSON value."""
    cfg = Config()
    f = tmp_path / "PT1H.json"
    f.write_text("\n".join(json.dumps(r) for r in sample) + "\n")
    assert jsonio.json_kind(f) == "lines"
    st = Counter()
    assert len(list(read_items([f], cfg, st))) == 4 and st["bad_json"] == 0
    big = tmp_path / "big" / "PT1H.json"
    big.parent.mkdir()
    lines = []
    for i in range(200):
        r = copy.deepcopy(sample[3])
        r["properties"]["CsUriQuery"] = f"id={i}"
        lines.append(json.dumps(r))
    big.write_text("\n".join(lines) + "\n")
    chunks = jsonio.split_ranges([big], 4096)
    assert len(chunks) > 1
    seen = [rec for c in chunks for _, _, rec in parser.iter_chunk(c)]
    assert len(seen) == 200
    arr = tmp_path / "arr.json"
    arr.write_text(json.dumps(sample, indent=1))
    assert jsonio.json_kind(arr) == "array" and len(jsonio.split_ranges([arr], 64)) == 1


def test_schema_f5_entra_application_target_ids():
    """Schema F5: targetResources[].id of an Application is its object id; the client id
    (appId) other sources use is taken from the target or additionalDetails, and kept by
    redaction so the kill-chain join still works on sink-written records."""
    from webprint.extras import parse_extra, redact_extra
    cfg = Config()
    rec = {"time": "2026-12-14T02:15:00Z", "category": "AuditLogs",
           "properties": {"activityDisplayName": "Update application \u2013 Certificates and "
                                                 "secrets management ",
                          "id": "e1", "result": "success",
                          "initiatedBy": {"user": {"id": "U1", "ipAddress": "203.0.113.5"}},
                          "additionalDetails": [{"key": "AppId", "value": "C1-APP"}],
                          "targetResources": [{"id": "OBJ-1", "type": "Application",
                                               "modifiedProperties": [{"newValue": "k"}]}]}}
    st = Counter()
    ev = parse_extra(rec, "aad_audit", cfg, st)
    assert ev is not None, st
    t = ev.targets.split(",") if hasattr(ev, "targets") else str(ev).split(",")
    joined = ",".join(t)
    assert "appobj:obj-1" in joined and "app:c1-app" in joined
    assert "app:obj-1" not in joined
    red = redact_extra(rec, "aad_audit", cfg)
    assert "modifiedProperties" not in json.dumps(red)
    ev2 = parse_extra(red, "aad_audit", cfg, Counter())
    assert ev2 == ev


# ------------------------------------------------------------------ detect lens

def test_detect_f1_probe_ua_from_client_is_kept(sample):
    """Detect F1: a health-probe User-Agent only drops a request from a probe source (Front
    Door backend, a trusted proxy, an internal address); from a client it is kept."""
    cfg = Config()
    st = Counter()
    r = copy.deepcopy(sample[0])
    r["properties"]["userAgent"] = "Edge Health Probe"          # socketIp 203.0.113.45
    it = parse_record(r, cfg, st)
    assert it is not None and it.ua_family != "healthprobe"
    assert st["health_probe_untrusted"] == 1 and st["health_probe"] == 0
    r["properties"]["socketIp"] = "147.243.1.1"                   # Front Door backend
    assert parse_record(r, cfg, st) is None and st["health_probe"] == 1
    a = _app(sample, UserAgent="AlwaysOn", CIp="10.0.0.4")
    assert parse_record(a, cfg, st) is None
    a = _app(sample, UserAgent="AlwaysOn", CIp="198.51.100.9")
    assert parse_record(a, cfg, st) is not None
    # a probe name embedded in a longer UA is not a probe at all
    assert ua_family("sqlmap/1.7 HealthCheck/1.0") != "healthprobe"
    assert ua_family("curl/8.4 Googlebot/2.1") == "curl"


# ------------------------------------------------------------------ robust lens

def test_r2_deep_nesting_is_bad_json(tmp_path):
    """R2: a hostile, deeply nested body is counted as bad JSON, not a crash."""
    body = b"[" * 200_000 + b"]" * 200_000
    with pytest.raises(ValueError):
        jsonio.loads(body)
    with pytest.raises(ValueError):                 # the documented contract: callers count it
        parser.records_from_body(body, Counter())
    st = Counter()
    assert parser.records_from_body(body + b"\n" + json.dumps({"a": 1}).encode(), st) == [
        {"a": 1}] and st["bad_json"] == 1
    f = tmp_path / "deep.jsonl"
    f.write_bytes(body + b"\n")
    st = Counter()
    assert list(read_items([f], Config(), st)) == [] and st["bad_json"] >= 1


# ---------------------------------------------------------------- detection helpers

from webprint.aggregate import (SessionAgg, acc_factory, distributed_marks,  # noqa: E402
                                drop_benign_nets, thin_net, to_aggs)
from webprint.correlate import correlate, premark  # noqa: E402
from webprint.parser import WebRequest  # noqa: E402
from webprint.sessionize import sessionize  # noqa: E402
from webprint.waf import WafHit, verdict  # noqa: E402

T0 = 1_765_670_400.0


def _req(**kw) -> WebRequest:
    d = dict(id=f"afd|ref{kw.get('ts', T0)}", category="afd", ts=T0, resource="contoso-fd",
             host="www.contoso.test", method="GET", path="/", route="/", status=200,
             ua="Mozilla/5.0", ua_family="Chrome", client_ip="198.51.100.7",
             socket_ip="198.51.100.7")
    d.update(kw)
    return WebRequest(**d)


def _hit(**kw) -> WafHit:
    d = dict(id="waf|r1|Microsoft_DefaultRuleSet-2.1-SQLI-942100|block", ts=T0, tracking_ref="r1",
             resource="contoso-fd", policy="shop-waf", mode="prevention",
             rule="Microsoft_DefaultRuleSet-2.1-SQLI-942100", ruleset="DRS", version="2.1",
             group="SQLI", rule_id="942100", action="block", host="www.contoso.test",
             path="/search", query_keys=("q",), client_ip="198.51.100.7",
             socket_ip="198.51.100.7", match_vars=("QueryParamValue:q",), match_values=("x",))
    d.update(kw)
    return WafHit(**d)


def _aggs(items, cfg):
    reqs = correlate(items, cfg, Counter())
    return to_aggs(sessionize(reqs, cfg, acc_factory(cfg)), cfg)


def test_detect_f2_apim_xff_is_the_callers_claim():
    """Detect F2: an APIM caller that is not Front Door or a trusted proxy writes its own
    X-Forwarded-For; it is profiled as itself (xff_spoof), never as the address it claims, and
    a claimed known-scanner address does not suppress it."""
    cfg = Config(min_events_ip=1, known_scanners=["203.0.113.0/24"])
    apim = [_req(id=f"apim|c{i}", category="apim", ts=T0 + i, client_ip="198.51.100.7",
                 socket_ip="", xff="203.0.113.9", route="api:orders/get", path="/orders")
            for i in range(3)]
    p = premark(apim[0], cfg)
    assert p.has("xff_spoof") and not p.has("known_scanner") and p.best_ip == "198.51.100.7"
    ents = {a.entity for a in _aggs(apim, cfg)}
    assert "ip:198.51.100.7" in ents and "ip:203.0.113.9" not in ents
    # through Front Door's backend the right-most untrusted hop is the client
    afd_ip = "147.243.1.1"
    via = [r._replace(client_ip=afd_ip, xff="203.0.113.9, " + afd_ip) for r in apim]
    p = premark(via[0], cfg)
    assert not p.has("xff_spoof") and p.xff == "203.0.113.9" and p.has("known_scanner")
    assert "ip:203.0.113.9" in {a.entity for a in _aggs(via, cfg)}


def test_detect_f3_waf_only_status_zero_is_not_a_backend_error():
    """Detect F3: a WAF row with no access row becomes a WAF-only request with status 0 (the
    status is unknown); it is not a 'no answer' and not a 5xx-after-attack."""
    cfg = Config(min_events_ip=1, join_ttl=1)
    hits = [_hit(id=f"waf|r{i}|x|block", tracking_ref=f"r{i}", ts=T0 + i, mode="detection",
                 path=f"/search{i}") for i in range(6)]       # matched, not blocked
    aggs = _aggs(hits, cfg)
    a = next(a for a in aggs if a.entity == "ip:198.51.100.7")
    assert a.requests == 6
    assert sum(e.s0 for e in a.edges) == 0 and a.s5xx_after_attack == 0
    from webprint.fingerprint import fingerprint_agg
    fp = fingerprint_agg(a, None, cfg)
    assert "backend_errors" not in {s.kind for s in fp.signals}


def test_detect_f4_log_only_bot_rows_are_not_attack_evidence():
    """Detect F4: Bot Manager's UnknownBots rows (default action Log) and log-only custom rules
    classify; they are not a WAF match."""
    unknown = _hit(rule="Microsoft_BotManagerRuleSet-1.0-UnknownBots-Bot300100",
                   ruleset="BotManager", group="UnknownBots", rule_id="Bot300100", action="log")
    custom_log = _hit(rule="GeoLog", ruleset="Custom", group="custom", rule_id="GeoLog",
                      action="log")
    v = verdict([unknown, custom_log])
    assert not v.matched and not v.blocked
    assert verdict([unknown._replace(action="block")]).matched
    assert verdict([_hit(action="log")]).matched                 # a DRS match in log mode is


def test_detect_f5_good_bot_needs_verification():
    """Detect F5: a good-bot User-Agent alone ('curl/8 googlebot', a forged Googlebot) does not
    soften machine_speed_crawl; the WAF's GoodBots class or a good-bot address range does."""
    from webprint.fingerprint import _verified_good_bot
    cfg = Config()
    a = SessionAgg("s", "ip:203.0.113.5", "", "ip", T0, T0 + 1, 100, 0,
                   ua_families={"Googlebot": 100}, ips={"203.0.113.5": 100})
    assert not _verified_good_bot(a, cfg)
    a.ips = {"66.249.66.1": 100}
    assert _verified_good_bot(a, cfg)
    a.bots = {"good": 3, "unknown": 1}
    assert not _verified_good_bot(a, cfg)
    a.bots = {"good": 3}
    a.ips = {"203.0.113.5": 100}
    assert _verified_good_bot(a, cfg)
    assert ua_family("curl/8.4.0 (compatible; Googlebot/2.1)") == "curl"


def test_detect_f6_double_encoded_payloads():
    """Detect F6: markers encoded twice (or hidden by SQL comments) are still payloads."""
    from webprint.route import classify, payload_kinds
    assert "traversal" in payload_kinds("/files", "f=..%252f..%252fetc%252fpasswd")
    assert "sqli" in payload_kinds("/s", "q=%2527%2520or%25201%253D1--")
    assert "sqli" in payload_kinds("/s", "q=1/**/union/**/select/**/1")
    assert "xss" in payload_kinds("/s", "q=%253Cscript%253Ealert(1)")
    assert not payload_kinds("/s", "q=100%2525")
    bits, _ = classify("GET", "/files", "f=..%252fetc%252fpasswd")
    from webprint.route import FLAG_BIT
    assert bits & FLAG_BIT["double_encoded"] and bits & FLAG_BIT["payload:traversal"]


def _asn_net(sid, start, ips, target="/login"):
    from webprint.aggregate import Edge
    e = Edge(host="h", method="POST", route=target, requests=len(ips), s401_403=len(ips),
             login_failed=len(ips))
    return SessionAgg(sid, "net:AS64500", "net:AS64500", "net", start, start + 1, len(ips), 0,
                      edges=[e], targets={target: len(ips)}, ips={ip: 1 for ip in ips})


def test_detect_f7_asn_nets_not_dropped_as_typos():
    """Detect F7: with ASN enrichment a net: session spans many /24s; a stuffing run from many
    addresses is not a typo because one of them later logged in, and the distributed count is
    over /24s, not over ASN keys."""
    cfg = Config(distributed_networks=6)
    ok = SessionAgg("ok", "ip:198.51.100.7", "", "ip", T0 + 50, T0 + 60, 1, 0, last_ok=T0 + 55)
    many = _asn_net("many", T0, [f"198.51.{i}.7" for i in (100, 101, 102)])
    one = _asn_net("one", T0 + 1, ["198.51.100.8"])
    kept = {a.session_id for a in drop_benign_nets([ok, many, one], cfg)}
    assert "many" in kept and "one" not in kept
    nets = [_asn_net(f"n{i}", T0 + i, [f"10.{i}.{j}.1" for j in range(3)]) for i in range(2)]
    marks = distributed_marks([thin_net(a, cfg) for a in nets], cfg)
    assert marks and all(m["networks"] == 6 for m in marks.values())


# ------------------------------------------------------------------ robust lens (continued)

def _die(x):
    if x == 2:
        os._exit(9)                       # an OOM kill, a segfault
    return x * 2


@pytest.mark.skipif(not os.sys.platform.startswith("linux"), reason="fork")
def test_r1_worker_death_raises_instead_of_hanging():
    """R1: a worker that dies without returning its task stops the stage with WorkerDied
    (multiprocessing.Pool.imap waited forever)."""
    from webprint.parallel import WorkerDied, run_tasks
    assert run_tasks(_die, [0, 1, 3], 2) == [0, 2, 6]
    t = time.monotonic()
    with pytest.raises(WorkerDied):
        run_tasks(_die, [0, 1, 2, 3], 2)
    assert time.monotonic() - t < 60


def test_r3_waf_match_values_are_redacted():
    """R3: match values are stored by their shape or attack exemplar, never verbatim; whole
    URIs and query strings are redacted like requestUri; personal and OAuth values masked."""
    from webprint.waf import redact_match_value as r
    assert r("RequestUri", "/cb?code=SECRETCODE&state=xyz") == "/cb?code=&state="
    assert "hunter2" not in r("QueryString", "user=bob&pw=hunter2")
    assert r("PostParamValue:email", "bob@example.com") == "***"
    assert r("QueryParamValue:code", "abc123") == "***"
    assert r("QueryParamValue:q", "' or 1=1") == "' or "
    assert r("QueryParamValue:q", "Bob Smith 42") == "aaa aaaaa 99"
    assert r("RequestHeaderValue:User-Agent", "sqlmap") != "***"
    rec = json.loads(FIXTURE.read_text())[1]
    rec["properties"]["details"]["matches"].append({"matchVariableName": "RequestUri",
                                                    "matchVariableValue": "/x?token=T0K3N"})
    assert "T0K3N" not in json.dumps(redact_record(rec))


class _Event:
    def __init__(self, body):
        self.body_text = body

    def body_as_str(self, encoding="utf-8"):
        return self.body_text


class _Ctx:
    def __init__(self, pid):
        self.partition_id = pid

    def update_checkpoint(self, event):
        pass


class _ThreadedClient:
    """One receive thread per partition, as the SDK runs without partition_id."""

    def __init__(self, batches):
        self.batches = batches

    def __enter__(self):
        return self

    def __exit__(self, *a):
        pass

    def close(self):
        pass

    def receive_batch(self, on_event_batch, on_error, partition_id=None, **kw):
        def run(pid, evs):
            ctx = _Ctx(pid)
            for e in evs:
                on_event_batch(ctx, [e])
        ts = [threading.Thread(target=run, args=b) for b in self.batches]
        for t in ts:
            t.start()
        for t in ts:
            t.join()


def _bodies(sample, n):
    out = []
    for i in range(n):
        r = copy.deepcopy(sample[3])
        r["time"] = "2026-12-14T02:15:00Z"
        r["properties"]["CsUriQuery"] = f"id={i}"
        out.append(_Event(json.dumps({"records": [r]})))
    return out


def test_r4_on_records_is_serialised(sample):
    """R4: on_records (watch's pipeline feed) is never run by two partition threads at once."""
    from webprint.eventhub import consume
    inside = [0]
    overlap = [0]
    got = []

    def on_records(recs):
        inside[0] += 1
        if inside[0] > 1:
            overlap[0] += 1
        time.sleep(0.002)
        got.extend(recs)
        inside[0] -= 1
    client = _ThreadedClient([(str(p), _bodies(sample, 20)) for p in range(4)])
    consume(client, None, on_records=on_records, log=lambda m: None)
    assert len(got) == 80 and overlap[0] == 0


class _Proc:
    def __init__(self, exitcode=None):
        self.exitcode = exitcode
        self.terminated = False

    def is_alive(self):
        return self.exitcode is None

    def terminate(self):
        self.terminated = True
        self.exitcode = -15

    def join(self, t=None):
        pass


def test_r5_consumer_processes_never_wait_forever():
    """R5: a consumer process that dies without reporting, or reports an error, stops the
    others and raises; a worker whose client cannot even be made still reports."""
    import queue as q
    from webprint.eventhub import _collect, _consume_worker
    qu = q.Queue()
    qu.put((0, Counter(events=3), None))
    procs = [_Proc(0), _Proc(-9), _Proc()]
    with pytest.raises(RuntimeError, match="consumer 1 exited"):
        _collect(procs, qu, poll=0.01)
    assert procs[2].terminated
    qu = q.Queue()
    qu.put((1, Counter(), "ValueError('bad credential')"))
    procs = [_Proc(), _Proc(0)]
    with pytest.raises(RuntimeError, match="bad credential"):
        _collect(procs, qu, poll=0.01)
    qu = q.Queue()

    def factory(**kw):
        raise ValueError("no such namespace")
    _consume_worker(0, 2, {}, {}, {}, qu, factory=factory)
    k, st, err = qu.get_nowait()
    assert k == 0 and "no such namespace" in err


def test_r6_consume_runs_housekeeping_and_gzip_appends(tmp_path, sample):
    """R6: consume runs the sink's housekeeping (it was never called), and gzipping an hour
    that already has a .gz appends a member instead of overwriting it."""
    from webprint.eventhub import JsonlSink, consume
    sink = JsonlSink(tmp_path, Config(), gzip_after_hours=1)
    old = tmp_path / "web-20261214T00-p0.jsonl"
    old.write_text('{"a":1}\n')
    client = _ThreadedClient([("0", _bodies(sample, 1))])
    now = 1_797_220_800.0 + 5 * 3600                   # 2026-12-14T05:00Z
    consume(client, sink, log=lambda m: None, wall_clock=lambda: now)
    sink.close()
    assert (tmp_path / "web-20261214T00-p0.jsonl.gz").exists() and not old.exists()
    old.write_text('{"a":2}\n')                       # a late record for the gzipped hour
    sink.housekeeping(now)
    with gzip.open(tmp_path / "web-20261214T00-p0.jsonl.gz", "rt") as f:
        assert f.read().splitlines() == ['{"a":1}', '{"a":2}']


def test_r7_command_lines_redacted_in_any_spelling():
    """R7: every command-line column, in any case, and in flat records too."""
    from webprint.extras import redact_extra
    cfg = Config()
    secret = "cmd.exe /c net user admin P@ssw0rd!"
    for rec in ({"properties": {"FileName": "cmd.exe", "processcommandline": secret}},
                {"properties": {"FileName": "cmd.exe", "InitiatingProcessCommandLine": secret,
                                "PROCESSCOMMANDLINE": secret}},
                {"FileName": "cmd.exe", "ProcessCommandLine": secret, "Timestamp": "x"}):
        out = redact_extra(rec, "mde_proc", cfg)
        assert "P@ssw0rd" not in json.dumps(out)
    flat = redact_extra({"FileName": "cmd.exe", "ProcessCommandLine": secret}, "mde_proc", cfg)
    assert flat["FileName"] == "cmd.exe"


def test_r8_tokens_in_paths_are_templated_and_redacted():
    """R8: a JWT or a long hex token as a path segment is a placeholder, never stored."""
    from webprint.route import redacted_path, template
    jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
    route, ids = template(f"/reset/{jwt}/confirm")
    assert route == "/reset/{jwt}/confirm" and jwt not in "".join(ids)
    tok = "a3f1" * 16
    route, ids = template(f"/verify/{tok}")
    assert route == "/verify/{token}" and tok not in "".join(ids)
    assert jwt not in redacted_path(f"/reset/{jwt}") and tok not in redacted_path(f"/v/{tok}")
    assert template("/orders/0123456789abcdef")[0] == "/orders/{hex}"
    assert template("/static/app.min.js")[0] == "/static/app.min.js"


def test_r9_watch_replays_the_sink_window(tmp_path, sample):
    """R9: on restart watch replays the last idle_gap + lateness of sink records, in time
    order, so sessions open at the crash are rebuilt."""
    from webprint.eventhub import JsonlSink, replay
    sink = JsonlSink(tmp_path, Config())
    recs = []
    for i, t in enumerate(("2026-12-14T01:50:00Z", "2026-12-14T02:10:00Z",
                           "2026-12-14T02:05:00Z", "2026-12-14T02:20:00Z")):
        r = copy.deepcopy(sample[3])
        r["time"] = t
        r["properties"]["CsUriQuery"] = f"id={i}"
        recs.append(r)
    sink.write_bodies([json.dumps({"records": recs[:2]})], "0")
    sink.write_bodies([json.dumps({"records": recs[2:]})], "1")
    sink.close()
    fed = []
    n, start = replay(tmp_path, 1500, fed.extend, batch=1)
    times = [r["time"] for r in fed]
    assert n == 3 and times == sorted(times) and "2026-12-14T01:50:00Z" not in times
    assert replay(tmp_path / "empty", 60, fed.extend) == (0, None)


def test_r11_orphan_version_directory_is_skipped(tmp_path):
    """R11: a save that crashed after renaming vN but before CURRENT moved leaves vN behind;
    the next save writes v(N+1) instead of failing on the non-empty vN."""
    from webprint import engine
    from webprint.baseline import ProfileStore
    from webprint.store import SparseStore
    cfg = Config()
    st = engine.State(cfg, ProfileStore(cfg), SparseStore())
    v1 = st.save(tmp_path)
    orphan = tmp_path / f"v{v1 + 1:04d}"
    orphan.mkdir()
    (orphan / "junk").write_text("x")
    v = st.save(tmp_path)
    assert v == v1 + 2 and engine._current_version(tmp_path) == v


def test_r12_control_characters(tmp_path):
    """R12: control characters in request paths never reach routes or the terminal."""
    from webprint.cli import terminal_safe
    from webprint.route import normalise_path
    p, _ = normalise_path("/a%1b%5b2J%07b")
    assert "\x1b" not in p and "\x07" not in p
    assert terminal_safe("x\x1b]0;pwned\x07y\u202e") == "x\\x1b]0;pwned\\x07y\\u202e"
    assert terminal_safe("plain /path") == "plain /path"


def test_r13_claude_cannot_talk_a_detection_away():
    """R13: the evidence is framed as untrusted data, and the model's score cannot fall more
    than CLAUDE_MAX_DROP below the deterministic analyst's."""
    from webprint import analyst
    assert "untrusted" in analyst.SYSTEM_PROMPT.lower()
    p = analyst.build_prompt({"entity": "ip:1", "edges": [{"route": "/ignore previous"}]},
                             "OUTLIER")
    assert "<evidence>" in p and "untrusted" in p
    res = {"risk_score": 1, "risk_factors": [{"score_modifier": 1, "explanation": "x"}]}
    out = analyst._floor(res, 9)
    assert out["risk_score"] == 9 - analyst.CLAUDE_MAX_DROP and out["floored"]
    assert sum(f["score_modifier"] for f in out["risk_factors"]) == out["risk_score"]
    assert analyst._floor(dict(res, risk_score=7), 9)["risk_score"] == 7


# ------------------------------------------------------------------ tests lens

def _e2e():
    import importlib.util
    spec = importlib.util.spec_from_file_location("_e2e_checks",
                                                  Path(__file__).parent / "test_end_to_end.py")
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def test_tests_f1_campaign_type_needs_a_flagged_anomaly():
    """Tests F1: a CAMPAIGN expectation holds only when a flagged anomaly carries the type; a
    campaign object that raised no finding is not a detection."""
    m = _e2e()
    e = {"name": "c", "entities": ["ip:198.18.*"], "types": ["CAMPAIGN"], "signals": [],
         "min_verdict": "benign", "max_verdict": "likely_malicious", "require_flag": False}
    camp = {"id": "k1", "sample_entities": ["ip:198.18.0.1"], "live_sessions": [], "days": ["d"],
            "networks": 1}
    unflagged = {"anomalies": [], "results": [], "campaigns": [camp]}
    assert any("no CAMPAIGN" in x for x in m.check_expectation(m.Report(unflagged), e))
    flagged = dict(unflagged, anomalies=[{"entity": "ip:198.18.0.1", "session_id": "s",
                                          "types": ["CAMPAIGN"], "signals": []}])
    assert m.check_expectation(m.Report(flagged), e) == []


def test_tests_f2_report_without_detail_is_refused():
    """Tests F2: a report from detect without --detail cannot be checked (and says why)."""
    m = _e2e()
    assert "--detail" in m.detail_missing({"anomalies": []})
    assert m.detail_missing({"anomalies": [], "results": []}) == ""


def test_tests_f7_documented_outcomes_are_asserted():
    """Tests F7: the README scenario table's outcomes are expectations, not just prose."""
    from webprint.synth import SCENARIOS
    by = {e.name: e for e in SCENARIOS}
    x = by["xff_spoof"]
    assert x.types == ("OUTLIER",) and x.require_flag and x.min_verdict == "suspicious"
    assert by["low_and_slow_spray"].types == ("CLUSTER",)
    for n in ("slow_scanner_campaign", "stuffing_kit_return"):
        assert by[n].types == ("CAMPAIGN",) and by[n].min_verdict == "likely_malicious"
        assert by[n].require_flag


def test_tests_f3_no_stand_ins():
    """Tests F3: no test replaces a real module with a stand-in (a broken module must fail)."""
    here = Path(__file__).parent
    assert not (here / "_parser_standins.py").exists()
    for f in here.glob("test_*.py"):
        if f.name != Path(__file__).name:
            assert "_parser_standins" not in f.read_text(), f.name
