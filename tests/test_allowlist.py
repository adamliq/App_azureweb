"""The IP allow-list (DESIGN.md section 29): parsing and validation of the three file formats,
the limits, canonical export bytes, merge diffs, apply/finalize semantics on hand-built and demo
reports (suppression, conflicts, expiry against the window end, idempotency, reversibility),
the CLI and the default-bytes guarantee. JS parity: splunk/ui/test/allowlist.test.mjs on
ir.vectors()["allowlist"] and tests/test_js_parity.py on the demo run."""
from __future__ import annotations

import copy
import gzip
import hashlib
import json
from pathlib import Path

import pytest

from webprint import allowlist as A
from webprint import ir
from webprint.cli import _exit_for, main

ROOT = Path(__file__).resolve().parent.parent
DEMO = ROOT / "docs" / "demo" / "data"
FIX = ROOT / "tests" / "fixtures" / "allowlist" / "demo.csv"


def codes(res, kind="errors"):
    return [(e["line"], e["code"]) for e in res[kind]]


# ------------------------------------------------------------------------------ parsing

def test_csv_basic_aliases_and_quotes():
    r = A.parse_text("Reason,CIDR,Expires\r\n\"Monitoring, \"\"EU\"\"\",2001:db8:10::/48,"
                     "2027-06-30T00:00:00Z\r\nPartner,198.51.100.0/24,\r\n", name="x.csv")
    assert r["format"] == "csv" and r["errors"] == []
    assert r["entries"] == [
        {"net": "198.51.100.0/24", "reason": "Partner", "expires": None, "added": None},
        {"net": "2001:db8:10::/48", "reason": 'Monitoring, "EU"',
         "expires": "2027-06-30T00:00:00Z", "added": None}]
    assert codes(r, "warnings") == [(2, "broad")]


@pytest.mark.parametrize("text,code", [
    ("ip;reason\n1.2.3.4;x\n", "header"),
    ("reason\nx\n", "header"),
    ("", "header"),
])
def test_csv_header_errors(text, code):
    r = A.parse_text(text, "csv")
    assert codes(r) == [(0, code)] and r["entries"] == []
    if ";" in text:
        assert "semicolons" in r["errors"][0]["message"]


def test_csv_rows():
    r = A.parse_text("ip,reason\n203.0.113.1,\"open\n203.0.113.2,a,b\n\n203.0.113.3\n"
                     "203.0.113.4,\"a\rb\"\n", "csv")
    assert codes(r) == [(2, "quote"), (3, "columns"), (6, "quote")]
    assert [e["net"] for e in r["entries"]] == ["203.0.113.3/32"]


def test_txt_grammar():
    r = A.parse_text("# comment\n203.0.113.7  expires=2027-01-31  # Qualys # CHG-1\n"
                     "198.51.100.0/24\t# NAT\n203.0.113.8#x\n203.0.113.9 extra\n"
                     "203.0.113.10 expires=2027-01-01 EXPIRES=2027-01-02\n\n", name="l.txt")
    assert r["format"] == "txt"
    assert codes(r) == [(4, "chars"), (5, "token"), (6, "token")]
    assert r["entries"][1] == {"net": "203.0.113.7/32", "reason": "Qualys # CHG-1",
                               "expires": "2027-01-31", "added": None}


def test_txt_named_file_with_csv_header_is_csv():
    assert A.parse_text("ip,reason\n203.0.113.1,x\n", name="whitelist.txt")["format"] == "csv"
    assert A.parse_text("203.0.113.1\n", name="whitelist.txt")["format"] == "txt"
    assert A.parse_text('{"version": 1, "entries": []}')["format"] == "json"


@pytest.mark.parametrize("item,code", [
    ("203.0.113.0/15", "too_broad"), ("2001:db8::/47", "too_broad"),
    ("203.0.113.7/24", "host_bits"), ("2001:db8::1/64", "host_bits"),
    ("::ffff:1.2.3.4", "mapped"), ("::1.2.3.4", "address"), ("fe80::1%eth0", "chars"),
    ("[2001:db8::1]", "chars"), ("01.2.3.4", "address"), ("1.2.3.4:80", "address"),
    ("1.2.3.4/33", "prefix"), ("1" * 50, "too_long"),
])
def test_item_errors(item, code):
    r = A.parse_text(item + "\n", "txt")
    assert codes(r) == [(1, code)]
    if code == "host_bits":
        assert "did you mean" in r["errors"][0]["message"]


def test_broad_warning_and_accepted_prefixes():
    r = A.parse_text("203.0.0.0/20\n203.0.113.0/24\n2001:db8::/56\n2001:db8::/64\n", "txt")
    assert r["errors"] == []
    assert [c for c in codes(r, "warnings") if c[1] == "broad"] == [(1, "broad"), (3, "broad")]


@pytest.mark.parametrize("text,epoch", [
    ("2027-01-31", 1801439999), ("2027-01-31T18:00:00Z", 1801418400),
    ("2028-02-29", 1835481599), ("2027-02-29", None), ("2027-02-30", None),
    ("2100-02-29", None), ("1999-12-31", None), ("3000-01-01", None),
    ("2027-01-01t00:00:00z", None), ("2027-01-01T24:00:00Z", None), ("2027-1-1", None),
    ("2027-01-01T00:00:00", None),
])
def test_expiry_grammar(text, epoch):
    assert A.expires_epoch(text) == epoch
    r = A.parse_text(f"203.0.113.1 expires={text}\n", "txt")
    assert (r["errors"] == []) == (epoch is not None)


def test_reason_cleaned_and_truncated():
    r = A.parse_text("203.0.113.1  # " + "x" * 300 + "\n203.0.113.2  # a\x07b\u202ec\n", "txt")
    assert codes(r, "warnings") == [(1, "reason_truncated")]
    assert len(r["entries"][0]["reason"]) == A.REASON_MAX and r["entries"][0]["reason"][-1] == "\u2026"
    assert r["entries"][1]["reason"] == "abc"


def test_dup_keeps_first():
    r = A.parse_text("203.0.113.1 # a\n203.0.113.1/32 # b\n", "txt")
    assert codes(r, "warnings") == [(2, "dup")] and r["entries"][0]["reason"] == "a"


def test_bytes_bom_and_encoding():
    assert A.parse_text(b"\xef\xbb\xbfip\r\n203.0.113.1\r\n", name="a.csv")["entries"][0]["net"] \
        == "203.0.113.1/32"
    assert codes(A.parse_text(b"203.0.113.1 \xff\n")) == [(0, "encoding")]
    assert codes(A.parse_text("x\ud800")) == [(0, "encoding")]


def test_limits():
    assert codes(A.parse_text(b" " * (A.MAX_BYTES + 1))) == [(0, "too_large")]
    assert codes(A.parse_text("\n" * (A.MAX_LINES + 1), "txt")) == [(0, "too_many_lines")]
    r = A.parse_text("203.0.113.1  # " + "r" * 1100 + "\n203.0.113.2\n", "txt")
    assert codes(r) == [(1, "too_long")] and len(r["entries"]) == 1
    many = [f"10.{(i >> 8) & 255}.{i & 255}.1" for i in range(A.MAX_ENTRIES + 1)]
    assert codes(A.parse_text("\n".join(many), "txt")) == [(0, "too_many")]
    ok = A.parse_text("\n".join(many[:-1]), "txt")
    assert len(ok["entries"]) == A.MAX_ENTRIES and ok["errors"] == []
    m = A.merge(ok["entries"], [{"net": "203.0.113.1/32"}])
    assert m["errors"][0]["code"] == "too_many" and len(m["entries"]) == A.MAX_ENTRIES
    r = A.parse_text("x\n" * 250, "txt")
    assert len(r["errors"]) == A.REPORT_MAX and r["errors_more"] == 50


@pytest.mark.parametrize("text,code", [
    ('{"__proto__": {"x": 1}, "version": 1, "entries": []}', "forbidden_key"),
    ('{"version": 1, "entries": [{"ip": NaN}]}', "json"),
    ('{"version": 1, "entries": [{"ip": "1.2.3.4", "x": {"a": [1]}}]}', "json"),
    ("[" * 5000 + "]" * 5000, "json"),
    ('{"version": true, "entries": []}', "version"),
    ('{"version": "1", "entries": []}', "version"),
    ('{"allow_cidrs": []}', "version"),
    ('{"version": 1, "entries": {}}', "json"),
    ("[1]", "json"),
])
def test_json_file_errors(text, code):
    r = A.parse_text(text, "json")
    assert codes(r) == [(0, code)] and r["entries"] == []


def test_json_entries():
    r = A.parse_text('{"version": 1.0, "entries": [{"cidr": "198.51.100.0/24", "reason": "a"}, '
                     '{"ip": 5}, 7, {"ip": "203.0.113.1", "constructor": null}, '
                     '{"ip": "203.0.113.2", "reason": "x", "reason": "last"}, '
                     '{"ip": "203.0.113.3", "owner": "o"}], "extra": 1}')
    assert codes(r) == [(2, "field_type"), (3, "entry_type"), (4, "forbidden_key")]
    assert r["errors"][0]["where"] == "entries[1]"
    assert [e["reason"] for e in r["entries"]] == ["a", "last", ""]
    assert (0, "unknown_key") in codes(r, "warnings") and (6, "unknown_key") in codes(r, "warnings")


def test_json_digest_mismatch():
    e = A.parse_text("203.0.113.1 # a\n", "txt")["entries"]
    doc = json.loads(A.export(e, "json"))
    assert A.parse_text(json.dumps(doc))["warnings"] == []
    doc["entries"][0]["reason"] = "b"
    assert codes(A.parse_text(json.dumps(doc)), "warnings") == [(0, "digest_mismatch")]


# ------------------------------------------------------------------------------ list operations

def test_formula_round_trip():
    e = [{"net": "203.0.113.7/32", "reason": '=HYPERLINK("x")', "expires": None, "added": None}]
    csv = A.export(e, "csv")
    assert csv == 'ip,reason,expires\r\n203.0.113.7,"\'=HYPERLINK(""x"")",\r\n'
    assert A.parse_text(csv, name="a.csv")["entries"] == e
    for f in ("txt", "json"):
        assert A.parse_text(A.export(e, f), name=f"a.{f}")["entries"] == e


@pytest.mark.parametrize("reason", ["'=SUM(A1)", "''=x", "'-1", "'@a", "'", "''", "'a", "-1"])
def test_apostrophe_formula_round_trip(reason):
    """A reason that already starts with "'"s before a formula character comes back unchanged
    (csv_cell adds one more "'", the reader strips one)."""
    e = [{"net": "203.0.113.7/32", "reason": reason, "expires": None, "added": None}]
    got = A.parse_text(A.export(e, "csv"), name="a.csv")
    assert got["entries"] == e and A.digest(got["entries"]) == A.digest(e)
    assert A.merge(e, got["entries"], "merge")["diff"]["changed"] == []


@pytest.mark.parametrize("text", [
    '{"version":1,"entries":[{"ip":"1.2.3.4","reason":"r"}],"x":' + "1" * 5000 + "}",
    '{"version": 1, "entries": [], "x": ' + "1" * 5000 + "}"])
def test_json_long_number_parity(text):
    """A number past Python's 4,300-digit int limit is a number, as JSON.parse reads it: an
    unknown key warning, not a whole-file json error."""
    r = A.parse_text(text.encode(), None, "big.json")
    assert r["errors"] == [] and [w["code"] for w in r["warnings"]] == ["unknown_key"]
    assert len(r["entries"]) == text.count('"ip"')


@pytest.mark.parametrize("cell,want", [("=1", "'=1"), ("-1", "-1"), ("-x", "'-x"), ("@a", "'@a"),
                                       ("'=1", "''=1"), ("'a", "'a"), ("'-1", "''-1"),
                                       ("a,b", '"a,b"'), ("1e5", "1e5"), ("", "")])
def test_csv_cell(cell, want):
    assert A.csv_cell(cell) == want


def test_digest_independent_of_order_and_added():
    a = A.parse_text("203.0.113.2 # b\n203.0.113.1 # a\n", "txt")["entries"]
    b = [dict(e, added="2026-12-26") for e in reversed(a)]
    assert A.digest(a) == A.digest(b) and A.digest([]) is None
    assert A.export(a, "txt") == A.export(b, "txt")


def test_merge_and_replace_diffs():
    cur = [{"net": "203.0.113.1/32", "reason": "a", "expires": None, "added": "2026-12-01"},
           {"net": "203.0.113.2/32", "reason": "b", "expires": None, "added": None}]
    inc = [{"net": "203.0.113.1/32", "reason": "a2", "expires": None, "added": None},
           {"net": "203.0.113.3/32", "reason": "c", "expires": None, "added": None}]
    m = A.merge(cur, inc, "merge")
    assert [e["net"] for e in m["entries"]] == ["203.0.113.1/32", "203.0.113.2/32", "203.0.113.3/32"]
    assert m["entries"][0]["added"] == "2026-12-01"      # an import without added keeps it
    d = m["diff"]
    assert [x["net"] for x in d["added"]] == ["203.0.113.3/32"] and d["removed"] == []
    assert d["changed"] == [{"net": "203.0.113.1/32", "before": {"reason": "a", "expires": None},
                             "after": {"reason": "a2", "expires": None}}]
    r = A.merge(cur, inc, "replace")
    assert [e["net"] for e in r["entries"]] == ["203.0.113.1/32", "203.0.113.3/32"]
    assert [x["net"] for x in r["diff"]["removed"]] == ["203.0.113.2/32"]


# ------------------------------------------------------------------------------ apply

@pytest.fixture(scope="module")
def vreport():
    from webprint.ipstats import finish
    r = A._vreport()
    finish(r)
    return r


def _applied(r, entries=A._VENTRIES, ti=("192.0.2.77",)):
    r = copy.deepcopy(r)
    A.apply(r, entries, list(ti) if ti is not None else None)
    return r


def test_apply_marks_and_conflicts(vreport):
    r = _applied(vreport)
    rows = {x["ip"]: x for x in r["ips"]["rows"]}
    assert rows["203.0.113.7"]["allowlist"] == {"net": "203.0.113.7/32", "conflict": []}
    assert rows["203.0.113.13"]["allowlist"]["net"] == "203.0.113.0/24"      # longest prefix
    assert rows["203.0.113.8"]["allowlist"]["conflict"] == ["cisa"]
    assert rows["203.0.113.9"]["allowlist"]["conflict"] == ["kill_chain"]
    assert rows["203.0.113.10"]["allowlist"]["conflict"] == ["splunk_ti"]     # ctx.ti.hit
    assert rows["203.0.113.11"]["allowlist"]["conflict"] == ["splunk_ti"]     # ctx.tm
    assert rows["203.0.113.13"]["allowlist"]["conflict"] == ["threat_intel"]  # WEB-031 signal
    assert rows["198.51.100.6"]["allowlist"]["conflict"] == ["splunk_ti"]     # ES activity
    assert "allowlist" not in rows["192.0.2.1"]          # expired 1 s before the window end
    assert rows["198.51.100.5"]["allowlist"]["net"] == "198.51.100.0/25"      # expires == end
    al = r["allowlist"]
    assert (al["entries"], al["active"], al["expired"], al["expired_hits"]) == (11, 10, 1, 1)
    assert al["evaluated_at"] == "2026-12-14T23:59:56Z"
    assert {c["ip"]: c["why"] for c in al["conflicts"]}["192.0.2.77"] == ["threat_intel"]
    # net anomalies: covered whole (198.51.100.0/24 is not inside the /25); key anomalies never
    an = {a["entity"]: a.get("allowlist") for a in r["anomalies"]}
    assert an["net:203.0.113.0/24"]["net"] == "203.0.113.0/24"
    assert sorted(an["net:203.0.113.0/24"]["conflict"]) == an["net:203.0.113.0/24"]["conflict"]
    assert "cisa" in an["net:203.0.113.0/24"]["conflict"]       # a member row's conflict
    assert an["net:198.51.100.0/24"] is None and an["key:abc"] is None and an["net:AS64500"] is None
    assert an["ip:203.0.113.7|curl"]["net"] == "203.0.113.7/32"
    # campaigns are never hidden, only badged
    camps = {c["id"]: c.get("allowlist") for c in r["campaigns"]}
    assert camps == {"K1": {"ips": 2, "conflict": True}, "K2": {"ips": 1, "conflict": False},
                     "K3": None}


def test_suppression_surfaces(vreport):
    r = _applied(vreport)
    t, t0 = r["ips"]["totals"], vreport["ips"]["totals"]
    rows = r["ips"]["rows"]
    sup = [x["ip"] for x in rows if A.suppressed_row(x)]
    assert set(sup) == {"203.0.113.7", "198.51.100.5", "192.0.2.2"}
    assert t["allowlisted"] == 3 and r["allowlist"]["suppressed"]["ips"] == 3
    assert [x["ip"] for x in rows[-3:]] == sup and rows[-1]["ip"] in sup   # ranked last
    assert t["likely_malicious"] == t0["likely_malicious"] - 2
    assert t["benign_anomalous"] == t0["benign_anomalous"] - 1
    assert t["requests"] == t0["requests"] and t["ips"] == t0["ips"]    # traffic facts kept
    assert {a["id"]: a["ips"] for a in r["ips"]["attack_types"]} == {"sqli": 1}
    # a marked row without anomalies keeps its badge and is never moved or hidden
    z = next(x for x in rows if x["ip"] == "203.0.113.12")
    assert z["allowlist"]["conflict"] == [] and not A.suppressed_row(z)
    # scores and verdicts are never changed
    for a, b in zip(r["anomalies"], vreport["anomalies"]):
        assert a["analysis"] == b["analysis"]
    for x in rows:
        y = next(y for y in vreport["ips"]["rows"] if y["ip"] == x["ip"])
        assert (x["verdict"], x["max_risk"]) == (y["verdict"], y["max_risk"])
    # the exit code ignores suppressed anomalies but counts conflicts
    only = copy.deepcopy(r)
    only["anomalies"] = [a for a in only["anomalies"] if a["entity"] == "ip:203.0.113.7"]
    assert _exit_for(only, 0) == 0
    only["anomalies"][0]["allowlist"]["conflict"] = ["cisa"]
    assert _exit_for(only, 0) == 2


def test_idempotent_reversible_and_finalize(vreport):
    base = ir.canonical(vreport)
    r = _applied(vreport)
    once = ir.canonical(r)
    A.apply(r, A._VENTRIES, ["192.0.2.77"])
    assert ir.canonical(r) == once
    A.finalize(r)
    assert ir.canonical(r) == once
    A.apply(r, [])
    assert ir.canonical(r) == base
    A.apply(r, None)
    assert ir.canonical(r) == base


def test_reapply_without_threat_list_keeps_ti_conflicts(vreport):
    r = _applied(vreport)
    A.apply(r, A._VENTRIES, None)
    assert {c["ip"]: c["why"] for c in r["allowlist"]["conflicts"]}["192.0.2.77"] == ["threat_intel"]
    r2 = _applied(vreport, ti=[])
    assert "192.0.2.77" not in {c["ip"] for c in r2["allowlist"]["conflicts"]}


def test_finalize_after_context_change(vreport):
    r = _applied(vreport)
    row = next(x for x in r["ips"]["rows"] if x["ip"] == "198.51.100.5")
    assert A.suppressed_row(row)
    row["ctx"] = {"ti": {"hit": True}, "tm": 0}
    A.finalize(r)
    assert row["allowlist"]["conflict"] == ["splunk_ti"] and not A.suppressed_row(row)
    assert r["ips"]["totals"]["allowlisted"] == 2


def test_no_window_means_all_active(vreport):
    r = copy.deepcopy(vreport)
    r["window"] = None
    A.apply(r, A._VENTRIES)
    assert r["allowlist"]["expired"] == 0 and r["allowlist"]["evaluated_at"] is None


# ------------------------------------------------------------------------------ the demo report

@pytest.fixture(scope="module")
def demo():
    return json.loads(gzip.decompress((DEMO / "report.py.json.gz").read_bytes()))


def test_demo_default_bytes_unchanged(demo):
    """apply(report, None) and apply(report, []) leave the demo report byte-identical, and its
    canonical sha is still the manifest's (no allow-list: no report.allowlist key)."""
    man = json.loads((DEMO / "manifest.json").read_text(encoding="utf-8"))
    base = ir.canonical(demo)
    assert hashlib.sha256(base.encode()).hexdigest() == man["report"]["canonical_sha256"]
    for x in (None, []):
        r = copy.deepcopy(demo)
        A.apply(r, x)
        assert ir.canonical(r) == base


def test_demo_fixture(demo):
    entries, _ = A.load([FIX])
    r = copy.deepcopy(demo)
    A.apply(r, entries, threat_ips=[])
    al = r["allowlist"]
    assert (al["entries"], al["active"], al["expired"], al["expired_hits"]) == (5, 4, 1, 1)
    assert al["suppressed"] == {"ips": 2, "anomalies": 2}
    assert [(c["ip"], c["why"]) for c in al["conflicts"]] == [("203.0.113.150", ["cisa", "kill_chain"])]
    assert r["ips"]["totals"]["likely_malicious"] == demo["ips"]["totals"]["likely_malicious"] - 1
    assert [x["ip"] for x in r["ips"]["rows"][-2:]] == ["198.51.100.23", "192.0.2.10"]
    assert r["ips"]["rows"][0]["ip"] == "203.0.113.150"          # the conflict is ranked as before
    A.apply(r, [])
    assert ir.canonical(r) == ir.canonical(demo)


# ------------------------------------------------------------------------------ CLI

def test_cli_check_export_diff(tmp_path, capsys):
    assert main(["allowlist", "check", str(FIX), "--config", str(DEMO / "config.json"),
                 "--window-end", "2026-12-14T23:59:56Z"]) == 0
    out = capsys.readouterr().out
    assert "5 entries, sha256" in out and "in_allow_cidrs: 192.0.2.240/28" in out
    assert "known_scanner_overlap: 192.0.2.10/32" in out and "expired_now: 198.51.100.160/32" in out
    bad = tmp_path / "bad.txt"
    bad.write_text("203.0.113.7/24\n10.0.0.0/8\n", encoding="utf-8")
    assert main(["allowlist", "check", str(bad)]) == 64
    assert "host_bits" in capsys.readouterr().out
    for f in ("csv", "txt", "json"):
        out_f = tmp_path / f"o.{f}"
        assert main(["allowlist", "export", str(FIX), "--to", f, "--out", str(out_f)]) == 0
        assert out_f.read_bytes() == A.export(A.load([FIX])[0], f).encode("utf-8")
    capsys.readouterr()
    new = tmp_path / "new.txt"
    new.write_text("192.0.2.10 # changed\n203.0.113.99 # new\n", encoding="utf-8")
    assert main(["allowlist", "diff", str(FIX), str(new), "--json", "--mode", "replace"]) == 0
    d = json.loads(capsys.readouterr().out)["diff"]
    assert (len(d["added"]), len(d["changed"]), len(d["removed"])) == (1, 1, 4)
    assert main(["detect", "x.jsonl", "--state", "s", "--allowlist", str(bad)]) == 64
    assert "host_bits" in capsys.readouterr().err


def test_cli_apply(tmp_path, demo, capsys):
    rp = tmp_path / "r.json"
    rp.write_text(json.dumps(demo), encoding="utf-8")
    out = tmp_path / "o.json"
    assert main(["allowlist", "apply", "--report", str(rp), "--allowlist", str(FIX),
                 "--out", str(out)]) == 0
    r = json.loads(out.read_text(encoding="utf-8"))
    assert r["allowlist"]["suppressed"]["ips"] == 2
    out2 = tmp_path / "o2.json"
    assert main(["allowlist", "apply", "--report", str(out), "--out", str(out2)]) == 0
    assert ir.canonical(json.loads(out2.read_text(encoding="utf-8"))) == ir.canonical(demo)
    from webprint.cli import _print_report
    import io
    buf = io.StringIO()
    _print_report(r, 0, buf)
    text = buf.getvalue()
    assert "Allow-listed (" in text and "allow-listed addresses hidden" in text
    assert "[allow-listed: conflict cisa, kill_chain]" in text


def test_vectors_current():
    have = json.loads((ROOT / "tests" / "fixtures" / "ir" / "vectors.json").read_text(encoding="utf-8"))
    assert have["allowlist"] == json.loads(json.dumps(A.vectors()))


def test_context_attach_finalizes(vreport):
    """A context attach on an allow-listed report re-finalizes it: removing the context drops
    the Splunk TI conflicts, so those rows become suppressed."""
    from webprint import context
    r = _applied(vreport)
    assert {c["ip"] for c in r["allowlist"]["conflicts"]} >= {"203.0.113.10", "198.51.100.6"}
    context.attach(r, None, {})
    ips = {c["ip"] for c in r["allowlist"]["conflicts"]}
    assert "203.0.113.10" not in ips and "198.51.100.6" not in ips and "203.0.113.8" in ips
    row = next(x for x in r["ips"]["rows"] if x["ip"] == "203.0.113.10")
    assert A.suppressed_row(row)


def test_artex_allowlisted_items_and_rollups_are_marked_and_stripped():
    """Review F3 (design 0.1.7 7.3): a mark seen only from allow-listed addresses, the address's
    artex roll-up and a campaign whose addresses are all allow-listed are marked (the UI moves
    them to "authorised testing"); a re-apply without the entry strips every mark."""
    from webprint import artex, marks as M
    from webprint.config import Config
    cfg = Config()
    t0 = 1.8e9
    m = artex.MAcc(cfg.marks_ids_max)
    for k in range(5):
        m.add(M.web_marks("/reports/pentest-2026-q4/run", "", False, False), t0 + k, "agw",
              "portal.contoso.test", True)
    part = artex.PartAcc()
    part.add("ip:198.51.100.20", "ip", "s1", m.finish(True), cfg)
    blk, ips, camps = artex.build(part, None, cfg, window=(t0, t0 + 3600),
                                  member_of={"s1": "C1"}, sources={})
    rep = {"artex": blk, "window": {},
           "ips": {"rows": [{"ip": "198.51.100.20", "artex": ips["198.51.100.20"]}]},
           "anomalies": [], "campaigns": [{"id": "C1", "ips": ["198.51.100.20"],
                                           "artex": camps["C1"]}]}
    ents = A.parse_text("198.51.100.20\n")["entries"]
    A._artex_allow(rep, A.Matcher(ents))
    tok = rep["artex"]["names"]["tokens"][0]
    assert tok["allowlisted"] is True and tok["note"] == M.PENTEST_NOTE   # the UI rewrites it
    assert rep["ips"]["rows"][0]["artex"]["allowlisted"] is True
    assert rep["campaigns"][0]["artex"]["allowlisted"] is True
    A._strip(rep)
    assert "allowlisted" not in tok
    assert "allowlisted" not in rep["ips"]["rows"][0]["artex"]
    assert "allowlisted" not in rep["campaigns"][0]["artex"]
