"""High-fidelity Threat IPs (DESIGN.md section 30, review R15-R17): the three families, the
selection, the sort, the allow-list handling, the exports' safety and the CLI; and the
per-IP AI-fidelity reason list (webprint.aifid)."""
from __future__ import annotations

import csv
import io
import json

import pytest

from webprint import aifid, hifi, hvectors as HV
from webprint import classify as C
from webprint import allowlist as AL
from webprint.config import NetClassifier

CASES = {c["name"]: c for c in HV.cases()}


def _ev(name, **kw):
    c = CASES[name]
    from webprint.config import Config
    cfg = Config.from_dict(c["cfg"]) if c["cfg"] else None
    return hifi.evaluate(c["report"], c["threat_ips"], cfg, **kw)


def _fams(name, **kw):
    return {r["ip"]: r["families"] for r in _ev(name, **kw)["rows"]}


def test_families():
    ip = "203.0.113.150"
    assert _fams("telemetry_web") == {ip: ["telemetry", "web"]}
    assert _fams("web_only") == {}
    assert _ev("web_only")["near"] == 1
    assert _fams("web_one_signal") == {}                   # one signal: no web family
    assert _fams("web_claims_only") == {ip: ["listed", "telemetry"]}   # WEB-031 only lists
    assert _fams("web_not_lm") == {}                       # the verdict gates web
    for n in ("intel_static_web", "intel_splunk_ti", "intel_es_activity", "intel_context_ips"):
        assert _fams(n) == {ip: ["listed", "web"]}, n
    assert _fams("intel_web031_telemetry") == {ip: ["listed", "telemetry"]}
    assert _fams("three_families") == {ip: ["listed", "telemetry", "web"]}


def test_web_verdict_is_independent_of_other_families():
    """Review F2: a threat-intel hit or a host-telemetry kill chain that lifts the row to likely
    malicious never also supplies the web family's verdict."""
    ip = "203.0.113.150"
    assert hifi.families_of(CASES["web_verdict_from_intel_only"]["report"], ip)["families"] \
        == ["listed"]
    assert hifi.families_of(CASES["web_verdict_from_kill_chain_only"]["report"],
                            ip)["families"] == ["telemetry"]
    assert _fams("web_verdict_own") == {ip: ["listed", "web"]}
    a = CASES["web_verdict_from_intel_only"]["report"]["anomalies"][0]
    from webprint import analyst as A
    assert A.heuristic_risk(a) >= 7 > hifi.web_score(a)


def test_cisa_counts_only_attributed_network_categories():
    """Claim categories (ua, string, ...) never list an address; ip/ja4 strength is recomputed
    over those categories only, and the vendored ip hits are low confidence."""
    assert _fams("cisa_claim_only") == {"203.0.113.150": ["telemetry", "web"]}
    r = _ev("cisa_claim_only")["rows"][0]
    assert any("client-written" in n for n in r["notes"])
    assert _fams("cisa_ip_weak") == {} and _fams("cisa_ip_ja4_medium") == {}


def test_full_chain_alone_is_context():
    assert _fams("full_chain_context_only") == {}
    f = hifi.families_of(CASES["full_chain_context_only"]["report"], "203.0.113.150")
    assert f["families"] == ["web"] and any("context only" in n for n in f["notes"])


def test_thresholds():
    assert _fams("min_families_3") == {}
    assert _fams("web_min_signals_3") == {}


def test_allowlist_handling():
    assert _fams("allowlisted_hidden") == {}
    assert list(_fams("allowlisted_hidden", allowlisted="show")) == ["203.0.113.150"]
    rows = _ev("allowlisted_conflict")["rows"]
    assert rows[0]["allowlist"] == {"net": "203.0.113.150/32", "conflict": ["threat_intel"]}
    assert rows[0]["blocklist"] == "allowlisted"
    # an earlier apply's threat_intel conflict counts when no threat list is given
    assert _fams("prev_threat_intel") == {"203.0.113.150": ["listed", "web"]}


def test_blocklist_exclusions_and_txt():
    rows = _ev("blocklist_exclusions")["rows"]
    why = {r["ip"]: r["blocklist"] for r in rows}
    assert why == {"10.1.2.3": "non_global", "100.64.1.1": "non_global",
                   "127.0.0.1": "non_global", "fe80::1": "non_global",
                   "198.51.100.9": "multi_client", "198.51.100.10": "trusted",
                   "2001:db8::7": "yes", "192.0.2.1": "yes"}
    txt = hifi.export(rows, "txt")
    assert txt == "192.0.2.1\n2001:db8::7\n"               # numeric order, LF, documentation ranges kept
    # every allow-listed row stays off the block list, even in conflict and shown
    assert hifi.export(_ev("allowlisted_conflict", allowlisted="show")["rows"], "txt") == ""


def test_sort_order_none_last():
    assert [r["ip"] for r in _ev("sort_order")["rows"]] == [
        "198.51.100.4", "198.51.100.32", "2001:db8::1", "198.51.100.31", "198.51.100.30"]


def test_truncated_caveat():
    e = _ev("truncated")
    assert e["truncated"] and any("of 40" in c for c in e["caveats"])
    assert _ev("no_rows") == {**_ev("no_rows"), "rows": [], "considered": 0}


def test_csv_and_lookup_cells_are_safe():
    rows = _ev("cells")["rows"]
    meta = {"run": "r1", "window_end": "2026-12-14T23:59:56Z"}
    for fmt in ("csv", "lookup"):
        text = hifi.export(rows, fmt, meta)
        assert text.endswith("\r\n") and "\x07" not in text
        recs = list(csv.reader(io.StringIO(text)))
        head = recs[0]
        assert all(h == h.lower() for h in head)
        for rec in recs[1:]:
            assert len(rec) == len(head)
            for cell in rec:
                assert len(cell) <= hifi.CELL_MAX
                assert not cell or cell[0] not in "=+@-\t\r" or cell.startswith("'")
    lk = list(csv.reader(io.StringIO(hifi.export(rows, "lookup", meta))))
    assert lk[0] == list(hifi.LOOKUP_HEADER) and lk[1][1] == "1"
    assert lk[1][-1] == "2026-12-14T23:59:56Z" and lk[1][8].isdigit()
    c = list(csv.reader(io.StringIO(hifi.export(rows, "csv", meta))))
    assert c[0] == list(hifi.CSV_HEADER) and c[1][-1] == "yes"
    with pytest.raises(ValueError):
        hifi.export(rows, "xml")


def test_reason_texts_are_templates():
    """Reasons carry numbers and ids only: never a user agent, host, route or free text."""
    for c in HV.cases():
        for mode in ("hide", "show"):
            for r in hifi.evaluate(c["report"], c["threat_ips"], None, allowlisted=mode)["rows"]:
                for line in r["reasons"]:
                    assert line[0].isalpha() and "/" not in line and "http" not in line


def test_vectors_current():
    """The vectors the JS twin reads are what this module computes."""
    from pathlib import Path
    p = Path(__file__).resolve().parent.parent / "splunk/ui/src/engine/generated/hifi_vectors.json"
    doc = json.loads(p.read_text())
    assert doc == json.loads(json.dumps(HV.vectors()))


def test_intel_reasons_shared_with_allowlist():
    row = {"ip": "203.0.113.5", "ctx": {"ti": {"hit": True}, "tm": 3}}
    an = [{"signals": [{"kind": "threat_intel_ip"}]}]
    got = AL.intel_reasons("203.0.113.5", row, an, {"203.0.113.5": {"activity": 1}},
                           NetClassifier(["203.0.113.0/24"]), {"203.0.113.5"})
    assert got == list(AL.INTEL_ORDER)
    assert AL.intel_reasons("203.0.113.6", None, (), {}, None) == []


# --- AI fidelity ----------------------------------------------------------------------------

def _reasons(name):
    c = CASES[name]
    return aifid.reasons(c["report"], "203.0.113.150")


def test_aifid_reason_lists():
    r = _reasons("aifid_raised")
    assert r["ai"] == "suspected" and r["confidence"] == "medium" and r["raised"]
    assert r["ceiling"] == "medium" and r["corroborators"]["present"] == ["intel"]
    assert [f["id"] for f in r["fired"]] == ["think", "rephrase", "follow"]
    r = _reasons("aifid_k0_rf")
    assert r["ai"] == "unconfirmed" and "no_external_corroborator" in [m["id"] for m in r["missing"]]
    assert "with the reaction pattern it would then be medium" in r["next"]
    assert r["effect"] == "none"
    # mode raise, the family alone (the user's decision of 2026-12-31): low, behaviour only
    r = _reasons("aifid_k0_alone")
    assert r["ai"] == "suspected" and r["confidence"] == "low" and not r["raised"]
    assert r["effect"] == "behaviour_only" and r["corroborators"]["present"] == []
    assert r["next"] == aifid.NEXT["k0_alone"] and r["next"].startswith("medium needs one "
                                                                         "external corroborator")
    for c in ("intel", "campaign", "analyst", "ja4"):            # the real corroborators
        assert C.R["corroborator"][c] in r["next"]
    m = {x["id"]: x["text"] for x in r["missing"]}
    assert "low at most" in m["no_external_corroborator"] and "no AI tier" not in m[
        "no_external_corroborator"]
    think = next(f["text"] for f in r["fired"] if f["id"] == "think")
    assert think.startswith("median pause 2-4 s after 74 ") and "0.68" not in think   # R-b
    assert "under 1 s: 70% of reactions to successes, 10% after failures" in think
    assert "median pause 3.1 s after 12 " in next(f["text"] for f in _reasons("aifid_raised")[
        "fired"] if f["id"] == "think")
    # review F1: a corroborated medium on one session, behaviour only on another: not
    # described as behaviour only
    r = _reasons("aifid_mixed_corroborated")
    assert r["confidence"] == "medium" and r["effect"] == "none"
    assert r["corroborators"]["present"] == ["campaign", "ja4"]
    assert "no_external_corroborator" not in [m["id"] for m in r["missing"]]
    # review F3: below the adaptive precondition the blocker is the precondition, not a
    # missing corroborator; with the family fired but no label (strict), the text says so
    r = _reasons("aifid_rf_no_adaptive")
    assert not r["precondition"]["met"] and r["next"] == aifid.NEXT["no_adaptive"]
    assert "no_external_corroborator" not in [m["id"] for m in r["missing"]]
    m = {x["id"]: x["text"] for x in _reasons("aifid_k0_rf")["missing"]}
    assert m["no_external_corroborator"] == aifid.NO_COR_NO_LABEL
    assert "low at most" not in m["no_external_corroborator"]
    r = _reasons("aifid_no_adaptive")
    assert not r["precondition"]["met"] and r["next"] == aifid.NEXT["no_adaptive"]
    r = _reasons("aifid_contra")
    assert [x["id"] for x in r["contra"]] == ["think"]
    r = _reasons("aifid_confirmed")
    assert r["ceiling"] == "high" and "no_host_telemetry" not in [m["id"] for m in r["missing"]]
    assert "no_external_corroborator" not in [m["id"] for m in r["missing"]]
    r = _reasons("aifid_not_assessed")
    assert "shared_identity" in [m["id"] for m in r["missing"]] and not r["fired"]
    for c in HV.cases():
        for row in c["report"]["ips"]["rows"]:
            x = aifid.reasons(c["report"], row["ip"])
            assert x["note"].startswith("observed client behaviour")
            assert x["ceiling"] in ("medium", "high")
            for m in x["missing"]:
                assert m["id"] in __import__("webprint.react", fromlist=["x"]).MISSING_CODES
                assert row["ip"] not in m["text"]


# --- CLI ------------------------------------------------------------------------------------

def _write(tmp_path, name):
    p = tmp_path / f"{name}.report.json"
    rep = dict(CASES[name]["report"])
    p.write_text(json.dumps(rep))
    return p


def test_cli_ips(tmp_path, capsys):
    from webprint.cli import main
    p = _write(tmp_path, "telemetry_web")
    assert main(["ips", "--report", str(p), "--high-fidelity"]) == 0
    out = capsys.readouterr().out
    assert "High-fidelity IPs: 1 of 1" in out and "telemetry + web" in out
    o = tmp_path / "b.txt"
    assert main(["ips", "--report", str(p), "--high-fidelity", "--format", "txt",
                 "--out", str(o)]) == 0
    assert o.read_text() == "203.0.113.150\n"
    assert main(["ips", "--report", str(p), "--format", "lookup"]) == 0
    out = capsys.readouterr().out
    assert out.startswith("ip,webprint_hifi,") and ",telemetry.report," not in out
    assert main(["ips", "--report", str(p), "--ip", "203.0.113.150", "--ai-fidelity"]) == 0
    out = capsys.readouterr().out
    assert "AI fidelity of 203.0.113.150: AI involvement unconfirmed" in out
    assert "  Fired: think: Median pause " in out                    # sentence starts (R-c)
    assert out.rstrip().endswith("Observed client behaviour; not proof of AI involvement.")
    assert "High fidelity: qualifies: telemetry, web" in out
    assert main(["ips", "--report", str(p), "--ip", "203.0.113.150", "--ai-fidelity",
                 "--format", "json"]) == 0
    doc = json.loads(capsys.readouterr().out)
    assert doc["high_fidelity"]["families"] == ["telemetry", "web"]
    assert main(["ips", "--report", str(p), "--ai-fidelity"]) == 64
    assert main(["ips", "--report", str(p), "--ip", "192.0.2.99", "--ai-fidelity"]) == 64
    p2 = _write(tmp_path, "web_only")
    assert main(["ips", "--report", str(p2), "--high-fidelity", "--format", "txt"]) == 0
    assert capsys.readouterr().out == ""


def test_cli_uses_the_runs_own_floors(tmp_path, capsys):
    """Review: without --config, `webprint ips` (selection, exports, AI fidelity, summary line)
    uses the floors the report echoes in classify.config, as the app's hifiCfg does."""
    from pathlib import Path

    from webprint.cli import main
    rep = json.loads(json.dumps(CASES["web_only"]["report"]))
    ip = "203.0.113.150"
    p = tmp_path / "r.json"
    p.write_text(json.dumps(rep))
    assert main(["ips", "--report", str(p), "--high-fidelity", "--format", "txt"]) == 0
    assert capsys.readouterr().out == ""                    # default: two families
    rep["classify"] = {"config": {"hifi_min_families": 1, "react_min_n": 9}}
    p.write_text(json.dumps(rep))
    assert hifi.report_cfg(rep) == {"hifi_min_families": 1, "hifi_web_min_signals": 2,
                                    "react_min_n": 9}
    want = hifi.export(hifi.evaluate(rep, None, {"hifi_min_families": 1})["rows"], "txt", {})
    assert main(["ips", "--report", str(p), "--high-fidelity", "--format", "txt"]) == 0
    assert capsys.readouterr().out == want == ip + "\n"
    assert main(["ips", "--report", str(p), "--ip", ip, "--ai-fidelity"]) == 0
    assert "High fidelity: qualifies: web" in capsys.readouterr().out
    rep["ips"]["totals"] = {"ips": 1}
    p.write_text(json.dumps(rep))
    assert main(["ips", "--report", str(p)]) == 0
    assert "High-fidelity IPs: 1 (1 or more independent families)" in capsys.readouterr().out
    ui = (Path(__file__).resolve().parents[1] / "splunk/ui/src/ui/model/hifi.js").read_text()
    for k in hifi.REPORT_CFG_KEYS:                           # the app reads the same keys
        assert f'"{k}"' in ui or f"{k}:" in ui, k


def test_families_independent_of_ai_state():
    """The AI state (none, behaviour-only low, raised medium, confirmed) and the reaction
    block never change an address's High-fidelity families, its order or the block list."""
    import copy
    for c in HV.cases():
        base = hifi.evaluate(c["report"], c["threat_ips"], c["cfg"] or None)
        for ai, conf, eff in (("unconfirmed", None, "none"), ("suspected", "low", "behaviour_only"),
                              ("suspected", "medium", "raised"), ("confirmed", "high", "none")):
            rep = copy.deepcopy(c["report"])
            for row in rep["ips"]["rows"]:
                row.setdefault("classify", {})["ai"] = ai
            for a in rep["anomalies"]:
                ex = a.setdefault("classification", {}).setdefault("execution", {})
                ex["ai"] = ai
                ex["labels"] = [x for x in ex.get("labels") or ()
                                if x.get("label") not in ("ai_suspected", "ai_confirmed")]
                if conf:
                    ex["labels"].append({"label": "ai_" + ai, "confidence": conf,
                                         "evidence": [{"k": "reaction", "v": "T+P+F"}]})
                if isinstance(ex.get("react"), dict):
                    ex["react"]["effect"] = eff
            got = hifi.evaluate(rep, c["threat_ips"], c["cfg"] or None)
            strip = [(r["ip"], r["families"], r["blocklist"]) for r in got["rows"]]
            assert strip == [(r["ip"], r["families"], r["blocklist"]) for r in base["rows"]], \
                (c["name"], ai, conf)
            assert got["near"] == base["near"] and got["considered"] == base["considered"]
