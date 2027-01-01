"""The 0.1.7 canary sweep (design review R7; stage C, again in stage F for the browser).

A synthetic AGW + extras stream with unique canaries planted in every place a raw value lives
that must never leave the parser: a password= value and an ordinary query value, APIM cookie
and other header values, the App Service Cookie column, AGW DetailedData / details.data /
Message, a Defender command line, an Entra key hint, an AKS requestObject and a DNS answer.
No canary may appear in the report JSON, the spill files, the baseline state, the Event Hub
sink output, the IR run report, the analyst prompt and prompt export, the eval-dataset JSON, or
the KQL hunting file (stage D). Every value is synthetic.
"""
from __future__ import annotations

import json
import re
import shutil
from pathlib import Path

import pytest

CANARY = re.compile(r"zzcanary[0-9a-z]*|CANARY-[a-z-]+", re.I)
T = "2026-11-14T23:30:00Z"
AGENT = "203.0.113.77"


def _planted() -> list[dict]:
    """Records carrying the canaries (each canary unique to its field)."""
    rid = ("/SUBSCRIPTIONS/00000000-0000-0000-0000-000000000017/RESOURCEGROUPS/RG/PROVIDERS/"
           "MICROSOFT.NETWORK/APPLICATIONGATEWAYS/AGW-CONTOSO-PROD")
    tx = "c0ffee00c0ffee00c0ffee00c0ffee01"
    q = ("password=zzcanarypw1&q=zzcanaryqv1&x=i314&pwd=i322_web01__zzcanarypwloot"
         "&token=artex_zzcanarytokname&pw=pentest_zzcanarypwname")
    return [
        {"TimeGenerated": T, "Type": "AGWAccessLogs", "_ResourceId": rid, "ClientIp": AGENT,
         "HttpMethod": "GET", "RequestUri": "/files/t.ashx", "RequestQuery": q,
         "OriginalRequestUriWithArgs": "/files/t.ashx?" + q, "Host": "portal.contoso.test",
         "UserAgent": "curl/8.5.0", "HttpStatus": 200, "TransactionId": tx,
         "WafMode": "Detection", "ServerStatus": "200", "ServerRouted": "10.0.2.20:80"},
        {"TimeGenerated": T, "Type": "AGWFirewallLogs", "_ResourceId": rid, "ClientIp": AGENT,
         "RequestUri": "/files/t.ashx?" + q, "Hostname": "portal.contoso.test",
         "RuleSetType": "Microsoft_DefaultRuleSet", "RuleSetVersion": "2.1", "RuleId": "932110",
         "Message": "zzcanarymsg1", "Action": "Matched", "TransactionId": tx,
         "DetailedData": "Matched Data: zzcanarydd1 found within ARGS:q: zzcanarydd1x",
         "DetailedMessage": "zzcanarymsg2"},
        {"timeStamp": T, "category": "ApplicationGatewayFirewallLog", "resourceId": rid,
         "properties": {"clientIp": AGENT, "requestUri": "/files/t.ashx?zz=1",
                        "hostname": "portal.contoso.test", "ruleSetType": "OWASP",
                        "ruleSetVersion": "3.2", "ruleId": "932110", "action": "Matched",
                        "message": "zzcanarymsg3", "transactionId": "c0ffee02",
                        "details": {"message": "zzcanarymsg4", "data":
                                    "Matched Data: zzcanarydata1 found within ARGS:p: x",
                                    "file": "zzcanaryfile1", "line": "1"}}},
        {"time": T, "category": "GatewayLogs", "resourceId": "/SUBSCRIPTIONS/X/RESOURCEGROUPS/R/"
         "PROVIDERS/MICROSOFT.APIMANAGEMENT/SERVICE/APIM1",
         "properties": {"Method": "GET", "Url": "https://api.contoso.test/v1/a?k=zzcanaryapq1",
                        "ResponseCode": 200, "CallerIpAddress": AGENT,
                        "RequestHeaders": {"Cookie": "s=zzcanarycookie1",
                                           "X-Custom": "zzcanaryhdr1",
                                           "User-Agent": "curl/8.5.0"},
                        "CorrelationId": "corr-1"}},
        {"time": T, "category": "AppServiceHTTPLogs", "resourceId": "/SUBSCRIPTIONS/X/"
         "RESOURCEGROUPS/R/PROVIDERS/MICROSOFT.WEB/SITES/APP1",
         "properties": {"CIp": AGENT, "CsHost": "app.contoso.test", "CsMethod": "GET",
                        "CsUriStem": "/a", "CsUriQuery": "k=zzcanaryappq1",
                        "Cookie": "ASP.NET_SessionId=zzcanaryappck1", "ScStatus": 200,
                        "UserAgent": "curl/8.5.0"}},
        {"time": T, "category": "AdvancedHunting-DeviceProcessEvents",
         "properties": {"Timestamp": T, "DeviceName": "web01.contoso.test", "FileName": "cmd.exe",
                        "FolderPath": "C:\\Windows\\System32\\cmd.exe",
                        "ProcessCommandLine": "cmd /c echo zzcanarycmd1 > C:\\Temp\\i314\\o.txt",
                        "InitiatingProcessFileName": "w3wp.exe", "ReportId": 99}},
        {"time": T, "category": "AuditLogs", "properties": {
            "activityDisplayName": "Add service principal credentials", "id": "a-1",
            "targetResources": [{"id": "t1", "type": "ServicePrincipal", "displayName": "app1",
                                 "modifiedProperties": [{
                                     "displayName": "KeyDescription", "newValue": json.dumps(
                                         ["[KeyIdentifier=k1,KeyType=Password,"
                                          "Hint=zzcanaryhint1,DisplayName=artx_1a2b3c4d]"])}]}]}},
    ]


@pytest.fixture(scope="module")
def flow(tmp_path_factory):
    from webprint import engine
    from webprint.cli import main
    d = tmp_path_factory.mktemp("priv")
    assert main(["synth", "--scenario", "agw-artex", "--out", str(d)]) == 0
    planted = d / "planted.jsonl"
    planted.write_text("".join(json.dumps(r) + "\n" for r in _planted()))
    live = [str(d / "live.jsonl"), str(d / "extras.jsonl"), str(planted)]
    cfg = json.loads((d / "config.json").read_text())
    cfg["spill_dir"] = str(d / "spill")
    (d / "cfg.json").write_text(json.dumps(cfg))
    st = d / "state"
    assert main(["baseline", str(d / "baseline.jsonl"), str(planted), "--state", str(st),
                 "--config", str(d / "cfg.json")]) == 0
    # keep every spill file of the detect run for the sweep
    real = shutil.rmtree
    mp = pytest.MonkeyPatch()
    mp.setattr(engine.shutil, "rmtree", lambda *a, **k: None)
    from webprint import parallel
    mp.setattr(parallel.shutil, "rmtree", lambda *a, **k: None)
    try:
        main(["detect", *live, "--state", str(st), "--report", str(d / "r.json"), "--detail",
              "--spill-dir", str(d / "spill"), "--workers", "2"])
    finally:
        mp.undo()
    rep = (d / "r.json").read_text()
    out = {"dir": d, "report": rep, "live": live, "state": st, "rmtree": real}
    return out


def _clean(text: str, where: str) -> None:
    hits = sorted(set(CANARY.findall(text)))
    assert not hits, (where, hits[:5])


def test_planted_records_parse():
    from collections import Counter
    from webprint import parser
    from webprint.config import Config
    st = Counter()
    items = [parser.parse_record(r, Config(), st) for r in _planted()]
    assert all(it is not None for it in items), st


def test_report_and_marks_are_clean(flow):
    _clean(flow["report"], "report")
    rep = json.loads(flow["report"])
    assert rep["artex"]["workers"]                 # the marks pass ran on the same stream


def test_spill_files_are_clean(flow):
    n = 0
    for p in (flow["dir"] / "spill").rglob("*"):
        if p.is_file():
            n += 1
            b = p.read_bytes()
            try:
                import zlib
                b += zlib.decompress(b)
            except Exception:
                pass
            _clean(b.decode("latin-1"), str(p.name))
    assert n > 0


def test_baseline_state_is_clean(flow):
    for p in flow["state"].rglob("*"):
        if p.is_file():
            _clean(p.read_bytes().decode("latin-1"), p.name)


def test_sink_output_is_clean(flow, tmp_path):
    from webprint.config import Config
    from webprint.eventhub import JsonlSink
    sink = JsonlSink(tmp_path / "sink", Config())
    body = json.dumps({"records": _planted() + [json.loads(x) for x in
                                                 Path(flow["live"][1]).read_text().splitlines()]})
    assert sink.write_bodies([body.encode()]) > 0
    sink.close()
    for p in (tmp_path / "sink").rglob("*"):
        if p.is_file():
            _clean(p.read_bytes().decode("utf-8"), p.name)


def test_ir_run_report_is_clean(flow, tmp_path):
    from webprint import ir
    b, lv = tmp_path / "b.wpir.csv", tmp_path / "l.wpir.csv"
    ir.project_files([flow["dir"] / "baseline.jsonl"], b)
    ir.project_files([Path(x) for x in flow["live"]], lv)
    cfg = json.loads((flow["dir"] / "config.json").read_text())
    res = ir.run(cfg=cfg, baseline=[b], live=[lv], workers=1, state_dir=tmp_path / "st")
    _clean(json.dumps(res["report"]), "ir run report")
    # the IR rows themselves: query values travel (the engine needs them), but nothing
    # redaction drops at the source does
    text = lv.read_text()
    for c in ("zzcanarymsg1", "zzcanarymsg3", "zzcanarymsg4", "zzcanaryfile1",
              "zzcanarycookie1", "zzcanaryhdr1", "zzcanaryappck1", "CANARY-aks-secret",
              "CANARY-aks-requestobject", "CANARY-dns-answer"):
        assert c not in text, c


def test_prompts_are_clean(flow):
    from webprint import promptexport
    rep = json.loads(flow["report"])
    _clean(json.dumps(promptexport.vectors(rep)), "prompt")


def test_eval_dataset_json_is_clean(flow):
    from webprint import evaldataset
    res = evaldataset.run([flow["live"][0]], [], [flow["live"][1], flow["live"][2]])
    text = json.dumps(res)
    _clean(text, "eval-dataset")
    assert res["artex"]["workers"]["shown"] >= 1
    for tok in ("i314", "artex_", "artx_", "web01", "<user>"):
        assert tok not in text, tok


def test_eval_dataset_never_says_new(flow):
    """eval-dataset is a run without a baseline: no novelty signal and no WEB-001 (a no-baseline
    run never calls anything "new")."""
    from webprint import evaldataset
    res = evaldataset.run([flow["live"][0]], [], [flow["live"][1], flow["live"][2]])
    assert res["baseline"] == "none" and res["top"]
    assert any(t.get("signals") for t in res["top"])      # not vacuous
    for t in res["top"]:
        assert "new_client" not in t.get("signals", ()), t["signals"]
        assert "WEB-001" not in t.get("catalogue", ()), t["catalogue"]


def test_kql_file_is_clean(flow, tmp_path):
    """Review R7: the KQL hunting file of the canary run (CLI and the pure export)."""
    from webprint import kql
    from webprint.cli import main
    out = tmp_path / "r.webprint.kql"
    rep = flow["dir"] / "r.json"
    assert main(["kql", "--report", str(rep), "--out", str(out)]) == 0
    text = out.read_text()
    _clean(text, "kql")
    assert text == kql.export(json.loads(flow["report"]), {"run": "r"})
    assert "i314" in text                         # the worker ID hunt ran on the same report
