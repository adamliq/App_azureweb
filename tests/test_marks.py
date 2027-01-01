"""ARTEX worker IDs and self-naming tokens (design 0.1.7 sections 6 and 7, stage C).

Token grammar and guards (decoys, boundaries, exclusions, StartExperiences, hex, GUID, JWT,
random base64 chunks), loot decoding with the <user> rule, password-like parameters, extras
keep classes, AKS and DNS shapes, scoring and confidence, the namespace guard, the attack-like
rule, the authorised-tester rule, the IR gates, baseline state and the analyst prompt. Every
value is synthetic (contoso, documentation address ranges, invented IDs).
"""
from __future__ import annotations

import json
from collections import Counter
from pathlib import Path

import pytest

from webprint import artex, extras, ir, marks as M, parser
from webprint.config import Config

ROOT = Path(__file__).resolve().parent.parent


def _w(text):
    return [w for w, _, _ in M.scan(text)[0]]


def _n(text):
    return [lit for lit, _ in M.scan(text)[2]]


# ----------------------------------------------------------------------------- grammar

@pytest.mark.parametrize("text,ids", [
    ("/app/data/tasks/7/i314", ["i314"]), ("C:\\Temp\\i329\\x.log", ["i329"]),
    ("/x/i0164/y", ["i0164"]), ("a_i12_b", ["i12"]), ("i1234567", ["i1234567"]),
    ("/i12345678", []), ("abc318", []), ("0xi318f", []), ("i314x", []),
    ("/drivers/I386/", []), ("v=i686", []), ("i16", []), ("I915", []),
    ("3f2504e0-4f89-11d3-9a0c-0305e82c3301", []), ("Ab9C_i123_xYz8Lm", []),
    ("\uff49\uff13\uff11\uff14", []), ("\u0130314", []), ("i314\n", []),
])
def test_worker_tokens(text, ids):
    assert _w(text) == ids


def test_task_path_and_keyword():
    ws, _, ns = M.scan("C:\\Windows\\Temp\\i329\\artex_relay.log")
    assert ws == (("i329", "", True),) and ns == (("artex_relay", "artex_relay"),)
    assert M.scan("/app/data/tasks/7/i314")[0] == (("i314", "7", False),)
    assert M.scan("\\\\srv\\s\\tasks\\12\\i0042\\o")[0] == (("i0042", "12", False),)


@pytest.mark.parametrize("text,names", [
    ("x artex_drop_12 y", ["artex_drop_12"]), ("ARTEX-Relay", ["artex-relay"]),
    ("'artx_3f9a1c2e'", ["artx_3f9a1c2e"]), ("artx9f2e", []), ("artexpert", []),
    ("0x9fa3artx77e2c41b", []), ("/support/StartExperiencesApp/faq", []),
    ("xY9_artx_k2LmQ0pZ7aa", []),                      # a random base64url state (R1)
    ("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhcnRleCJ9.c2lnbmF0dXJlX2FydGV4", []),   # a JWT (R1)
    ("/reports/pentest-2026-q4.pdf", ["pentest-2026-q4"]),
])
def test_name_tokens(text, names):
    assert _n(text) == names


def test_name_classes():
    assert M.name_class("artx_3f9a1c2e") == "artx_<hex8>"
    assert M.name_class("artex_drop_12") == "artex_drop_N"
    assert M.name_class("pentest-2026-q4") == "pentest-N-qN"
    assert M.is_bare("artex") and not M.is_bare("artex_drop")


def test_loot_decoding_and_user_rule():
    ws, ls, _ = M.scan("type C:\\Users\\Public\\i322_web01__C__Users_jdoe__Desktop__notes.txt")
    assert ws == (("i322", "", False),)
    assert ls == (("i322", "web01", "C:\\Users_<user>\\Desktop\\notes.txt"),)
    assert M.decode_loot("C__Users__alice__OneDrive - Contoso__x.docx") == \
        "C:\\Users\\<user>\\OneDrive - Contoso\\x.docx"
    assert M.decode_loot("Users__alice__Library__a.txt") == "Users\\<user>\\Library\\a.txt"
    assert M.decode_loot("D__data__a@b.example") == "D:\\data\\{email}"
    assert M.decode_loot("C__x__eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.sig") == \
        "C:\\x\\{jwt}"
    assert len(M.decode_loot("a" * 400)) <= M.LOOT_MAX


def test_web_marks_reads_values_not_names_and_withholds_secrets():
    assert M.web_marks("/x", "i314=1", False, False) == ""            # never parameter names
    assert M.web_marks("/x", "q=i314", False, False) == "w:i314"
    m = M.web_marks("/x", "password=pentest_summer&q=i314", False, False, Counter())
    assert m == "n:~pentest_<a>;w:i314" and "summer" not in m      # review: no letter kept
    assert "n:pentest" not in m                                       # review R2
    assert M.web_marks("/x", "q=i314", True, False) == ""             # pre-redacted query
    assert M.web_marks("/a%252Fi314", "", False, False) == "w:i314"   # second decoding round
    assert M.web_marks("/go/click.aspx", "cid=1%27%3BSELECT%20%2A%20FROM%20zqvault_keys--",
                       False, True) == "q:zqvault_keys"
    assert M.web_marks("/x", "q=i314", False, False, excl=frozenset({"i314"})) == ""


def test_keep_classes_prefixes_and_hashing():
    assert M.keep_class("w:i314") == "mark_id" and M.keep_class("w:i314!t7") == "mark"
    assert M.keep_class("n:artex") == "mark" and M.keep_class("p:zqvault") == ""
    assert M.odd_prefix("zqvault_keys") == "zqvault" and M.odd_prefix("users_x") == ""
    h = M.hash_names("n:artx_3f9a1c2e", extras._name_hash)
    assert h.startswith("n:#") and h.endswith("~artx_<hex8>") and "3f9a1c2e" not in h


def test_spl_gate_is_a_superset_of_the_python_gate():
    """Review R14: every text Python takes a mark from passes the SPL gate."""
    for t, *_ in json.loads((ROOT / "splunk/ui/src/engine/generated/marks_vectors.json")
                            .read_text())["gate"]:
        if any(M.scan(t)):
            assert M.spl_gate(t), t
    for t in ("/x/i314", "tasks/7/i42", "i322_web01__C__x", "zz artex", "PenTest"):
        assert M.spl_gate(t)
    assert not M.spl_gate("abc318 and other text")


# ----------------------------------------------------------------------------- extras

def _ev(rec, cat, cfg=None, stats=None):
    return extras.parse_extra(rec, cat, cfg or Config(), stats if stats is not None else Counter())


def _mde(parent, cmd, folder="C:\\x.exe"):
    return {"time": "2026-11-14T22:00:00Z", "category": "AdvancedHunting-DeviceProcessEvents",
            "properties": {"Timestamp": "2026-11-14T22:00:00Z", "DeviceName": "web01",
                           "FileName": "python3", "FolderPath": folder,
                           "ProcessCommandLine": cmd, "InitiatingProcessFileName": parent,
                           "ReportId": 7}}


def test_extras_keep_rules():
    st = Counter()
    e = _ev(_mde("bash", "python3 /app/data/tasks/7/i314/run.py"), "mde_proc", stats=st)
    assert e.kind == "mark" and e.marks == "w:i314!t7" and st["extras_kept_mark"] == 1
    st = Counter()
    e = _ev(_mde("bash", "setup.exe /i100 /quiet"), "mde_proc", stats=st)
    assert e.kind == "mark_id" and st["extras_kept_mark_id"] == 1           # review R24
    assert _ev(_mde("bash", "pnputil /add C:\\Drivers\\I386\\n.inf"), "mde_proc") is None
    e = _ev(_mde("w3wp.exe", "cmd /c x C:\\Users\\Public\\i322_web01__C__a.txt"), "mde_proc")
    assert e.kind == "proc_spawn" and "l:i322|web01|" in e.marks


def test_mark_events_never_become_episodes():
    cfg = Config()
    evs = [_ev(_mde("bash", f"python3 /app/data/tasks/7/i31{k}/r.py"), "mde_proc") for k in
           range(5)]
    xm = artex.XMarks(cfg.marks_extra_max)
    assert extras.reduce_events(evs, cfg, Counter(), marks=xm) == []
    assert len(xm.stream) == 5 and set(xm.ids) == {f"i31{k}" for k in range(5)}


def test_audit_names_read_only_display_names():
    rec = {"time": "2026-11-14T22:00:00Z", "category": "AuditLogs", "properties": {
        "activityDisplayName": "Add service principal credentials", "id": "x",
        "targetResources": [{"id": "1", "type": "ServicePrincipal", "displayName": "portal-sync",
                             "modifiedProperties": [
                                 {"displayName": "KeyDescription", "newValue": json.dumps(
                                     ["[KeyIdentifier=i999,KeyType=Password,"
                                      "DisplayName=artx_3f9a1c2e]"])},
                                 {"displayName": "KeyHint", "newValue": "\"artex_hint\""}]}]}}
    e = _ev(rec, "aad_audit")
    assert e.marks == "n:artx_3f9a1c2e;p:artx"            # key ids and hints never read (R4)
    e = _ev(rec, "aad_audit", Config(extras_hash_names=True))
    assert e.marks.startswith("n:#") and "3f9a1c2e" not in e.marks       # review R3


def _aks_table():
    return {"TimeGenerated": "2026-11-15T03:00:00Z", "Type": "AKSAuditAdmin", "AuditId": "a1",
            "Verb": "create", "ObjectRef": {"resource": "pods", "namespace": "artex-relay",
                                            "name": "relay-0"},
            "User": {"username": "system:serviceaccount:artex-relay:default"},
            "SourceIps": ["10.0.3.4"], "RequestUri": "/api/v1/namespaces/artex-relay/pods?x=1",
            "ResponseStatus": {"code": 201}, "RequestObject": {"x": "CANARY-req"}}


def test_aks_shapes():
    st = Counter()
    a = _ev(_aks_table(), "aks_audit", stats=st)
    ev = {"auditID": "a1", "verb": "create", "requestURI": "/api/v1/namespaces/artex-relay/pods",
          "objectRef": {"resource": "pods", "namespace": "artex-relay", "name": "relay-0"},
          "user": {"username": "system:serviceaccount:artex-relay:default"},
          "sourceIPs": ["10.0.3.4"], "responseStatus": {"code": 201},
          "requestObject": {"x": "CANARY-req"}}
    b = _ev({"time": "2026-11-15T03:00:00Z", "category": "kube-audit-admin",
             "properties": {"log": json.dumps(ev)}}, "aks_audit")
    c = _ev({"time": "2026-11-15T03:00:00Z", "Category": "kube-audit-admin",
             "log_s": json.dumps(ev)}, "aks_audit")
    for e in (a, b, c):
        assert e.kind == "mark" and e.marks == "n:artex-relay;p:artex;p:relay"
        assert e.actor == "sa:artex-relay:default" and e.ip == "10.0.3.4"
        assert "CANARY" not in json.dumps(e)
    plain = dict(_aks_table(), ObjectRef={"resource": "pods", "namespace": "shop",
                                          "name": "web-0"},
                 RequestUri="/api/v1/namespaces/shop/pods")
    st = Counter()
    assert _ev(plain, "aks_audit", stats=st) is None and st["extras_rejected_aks"] == 1
    red = extras.redact_extra({"time": "t", "category": "kube-audit-admin",
                               "properties": {"log": json.dumps(ev)}}, "aks_audit", Config())
    assert "CANARY" not in json.dumps(red)


def test_dns_shapes():
    st = Counter()
    a = _ev({"TimeGenerated": "2026-11-15T03:00:00Z", "Type": "DNSQueryLogs",
             "QueryName": "vps.artex.", "ResponseCode": 3, "QueryType": "A",
             "SourceIpAddress": "10.0.2.20"}, "dns", stats=st)
    assert a.marks == "n:artex" and a.detail == "NXDOMAIN" and not a.ok
    b = _ev({"TimeGenerated": "2026-11-15T03:00:00Z", "Type": "AZFWDnsQuery",
             "QueryName": "artex-relay.example.net", "ResponseCode": "NOERROR",
             "SourceIp": "10.0.2.20"}, "dns")
    assert b.marks == "n:artex-relay;p:artex" and b.ip == "10.0.2.20"
    c = _ev({"TimeGenerated": "2026-11-15T03:00:00Z", "Category": "AzureFirewallDnsProxy",
             "msg_s": "DNS Request: 10.0.2.20:5353 - 4711 A IN vps.artex. udp 40 false 512 "
                      "NXDOMAIN qr,rd,ra 40 0.001s"}, "dns")
    assert c.marks == "n:artex" and c.ip == "10.0.2.20" and c.detail == "NXDOMAIN"
    assert _ev({"TimeGenerated": "2026-11-15T03:00:00Z", "Type": "DNSQueryLogs",
                "QueryName": "login.contoso.test"}, "dns", stats=st) is None
    assert st["extras_rejected_dns"] == 1


def test_ir_round_trip_of_the_new_sources():
    recs = [_aks_table(),
            {"time": "2026-11-15T03:00:00Z", "category": "kube-audit-admin",
             "properties": {"log": json.dumps({"auditID": "b", "verb": "get",
                                               "objectRef": {"name": "i314-job"},
                                               "requestObject": {"x": "CANARY-req"}})}},
            {"TimeGenerated": "2026-11-15T03:00:00Z", "Type": "DNSQueryLogs",
             "QueryName": "vps.artex.", "ResponseCode": 3, "SourceIpAddress": "10.0.2.20"},
            _mde("bash", "python3 /app/data/tasks/7/i314/run.py")]
    cfg = Config()
    for rec in recs:
        row = ir.project_record(rec)
        assert row is not None and "CANARY" not in ir.format_row(row)
        a = parser.parse_record(rec, cfg, Counter())
        b = parser.parse_record(ir.row_to_record(row), cfg, Counter())
        assert a == b and a is not None
    plain = {"TimeGenerated": "2026-11-15T03:00:00Z", "Type": "DNSQueryLogs",
             "QueryName": "login.contoso.test"}
    assert ir.project_record(plain) is None                   # SPL keeps gate hits only
    assert "parse_stats.extras_rejected_dns" in ir.KNOWN_DIFFERENCES
    kv = {"time": "2026-11-15T03:00:00Z", "category": "AuditEvent",
          "resourceId": "/SUBSCRIPTIONS/X/VAULTS/KV1", "operationName": "SecretSet",
          "properties": {"id": "https://kv1.vault.azure.net/secrets/artex-relay-db/1"}}
    row = ir.project_record(kv)
    assert row[0] == "kv"                                         # wp_mark: not a ~drop row
    assert ir.project_record(dict(kv, properties={"id": "https://kv1.vault.azure.net/"
                                                        "secrets/db/1"}))[0] == ir.DROP
    m = ir.spl()
    assert "wp_mark" in m["webprint_ir_extras_project"]
    assert "kube-audit" not in m["webprint_extra_terms"]         # off by default (R41)
    assert "kube-audit" in m["webprint_extra_terms_marks"]


# ------------------------------------------------------------------- scoring and report

def _part(sessions, cfg):
    p = artex.PartAcc()
    for ent, sid, reqs, sess_attack in sessions:
        m = artex.MAcc(cfg.marks_ids_max)
        for mk, ts, att, host in reqs:
            m.add(mk, ts, "agw", host, att)
        p.add(ent, "ip", sid, m.finish(sess_attack), cfg)
    return p


T0 = 1794689000.0


def test_scores_strong_and_lead():
    cfg = Config()
    p = _part([("ip:203.0.113.77", "s1", [("w:i314!t7", T0, True, "h"),
                                          ("w:i322", T0 + 30, True, "h"),
                                          ("w:i329!k;n:artex_relay", T0 + 60, True, "h")],
                False)], cfg)
    blk, ips, _ = artex.build(p, None, cfg, window=(T0, T0 + 600), member_of={},
                              sources={"web": {"agw": 3}})
    by = {w["id"]: w for w in blk["workers"]}
    assert set(by) == {"i314", "i329"}                     # i322: near only (score 1)
    assert by["i314"]["score"] == 4 and by["i314"]["missing"] == ["short_run"]
    assert by["i314"]["conf"] == "lead" and by["i314"]["wording"] == M.WORKER_LEAD
    assert ips["203.0.113.77"]["workers"] == ["i314", "i329"]


def test_lifetime_point_needs_a_long_run():
    cfg = Config()
    p = _part([("ip:203.0.113.77", "s1", [("w:i314!t7", T0, True, "h")], False)], cfg)
    long = artex.build(p, None, cfg, window=(T0 - 4 * 86400, T0 + 60), member_of={},
                       sources={})[0]["workers"][0]
    assert "short_lifetime" in long["reasons"] and long["missing"] == []


def test_not_attack_like_and_namespace_guard():
    cfg = Config()
    shop = [(f"ip:198.51.100.{i}", f"s{i}", [(f"w:i{48000 + i * 100 + k}", T0 + k, False, "shop")
                                             for k in range(30)], False) for i in range(10)]
    p = _part(shop, cfg)
    blk = artex.build(p, None, cfg, window=(T0, T0 + 600), member_of={}, sources={})[0]
    assert blk["workers"] == [] and blk["suppressed"]["not_attack_like"] == 300   # R22
    # attack-like, but one ID family of 300 IDs on a host is an application namespace
    p = _part([(e, s, [(m, t, True, h) for m, t, _, h in r], a) for e, s, r, a in shop], cfg)
    blk = artex.build(p, None, cfg, window=(T0, T0 + 600), member_of={}, sources={})[0]
    assert blk["workers"] == [] and blk["suppressed"]["app_namespace"] == 300
    # an upload / web-shell session makes its IDs attack-like (R22)
    p = _part([("ip:203.0.113.9", "s", [("w:i314!k", T0, False, "h")], True)], cfg)
    assert artex.build(p, None, cfg, window=None, member_of={}, sources={})[0]["workers"]


def test_authorized_tester_and_pentest_rules():
    cfg = Config(cisa_authorized=[{"cidr": "198.51.100.200/32"}])
    from webprint import cisa
    p = _part([("ip:198.51.100.200", "t", [("n:pentest-2026-q4", T0, False, "h")], False),
               ("ip:192.0.2.80", "u", [("n:pentest-canary-run", T0, False, "h")], False),
               ("ip:203.0.113.9", "v", [("n:pentest-canary-run", T0, True, "h")], False)], cfg)
    blk = artex.build(p, None, cfg, window=None, member_of={}, sources={},
                      auth=cisa.authorizer(cfg))[0]
    nm = blk["names"]
    assert [d["class"] for d in nm["authorized"]] == ["pentest-N-qN"]
    assert nm["authorized"][0]["note"] == M.AUTHORIZED_NOTE
    lead = [d for d in nm["tokens"] if d["class"] == "pentest-canary-run"][0]
    assert lead["conf"] == "lead" and lead["note"] == M.PENTEST_NOTE
    assert "198.51.100.200" not in nm["by_ip"]
    assert nm["by_ip"]["203.0.113.9"]["pivot"] == "ip:203.0.113.9"


def test_bare_keyword_never_strong_by_cross_source():
    cfg = Config()
    x = artex.XMarks(cfg.marks_extra_max)

    class E:
        def __init__(s, src, mk, ip):
            s.source, s.ts, s.ip, s.actor, s.device, s.marks, s.kind = src, T0, ip, "", "", mk, \
                "mark"
    x.add_event(E("dns", "n:artex", "10.0.2.20"))
    x.add_event(E("kv", "n:artex", "10.0.2.21"))
    blk = artex.build(artex.PartAcc(), x, cfg, window=None, member_of={}, sources={})[0]
    assert blk["names"]["tokens"][0]["class"] == "artex"
    assert blk["names"]["tokens"][0]["conf"] == "lead"                     # review R26


def test_empty_block_wording():
    blk = artex.empty_block(Config(), artex.sources_block({}, {}, ()))
    assert blk["sources"]["dns"] == "not_in_run" and blk["gaps"] == ["smb"]
    text = json.dumps(blk)
    assert "not ARTEX" not in text and "absence is not evidence" in text


def test_marks_never_feed_classification():
    """Marks reach no signal, label, AI state or risk: the classification modules never read
    them (grep), and the analyst prompt withholds them (design 10.4)."""
    for mod in ("classify.py", "react.py", "fingerprint.py", "patterns.py", "campaigns.py",
                "hifi.py", "aifid.py", "analyst.py", "rollup.py"):
        src = (ROOT / "webprint" / mod).read_text()
        for needle in ("import artex", "from .artex", "from . import marks", "marks as M",
                       ".marks", '"artex"]', "artex."):
            assert needle not in src, (mod, needle)


def test_baseline_state_holds_no_marks(tmp_path):
    """Review R6: a baseline learned from the AGW scenario keeps no loot, name or SQL text."""
    from webprint.cli import main
    d = tmp_path / "s"
    assert main(["synth", "--scenario", "agw-artex", "--out", str(d)]) == 0
    st = d / "state"
    assert main(["baseline", str(d / "live.jsonl"), str(d / "extras.jsonl"), "--state",
                 str(st), "--config", str(d / "config.json")]) == 0
    blob = b"".join(p.read_bytes() for p in st.rglob("*") if p.is_file())
    for needle in (b"web01", b"<user>", b"artex_drop", b"artx_", b"zqvault", b"i322_",
                   b"notes.txt"):
        assert needle not in blob, needle


def test_scenario_expectations(tmp_path):
    from webprint.cli import main
    d = tmp_path / "s"
    assert main(["synth", "--scenario", "agw-artex", "--out", str(d)]) == 0
    st = str(d / "state")
    assert main(["baseline", str(d / "baseline.jsonl"), "--state", st,
                 "--config", str(d / "config.json")]) == 0
    main(["detect", str(d / "live.jsonl"), str(d / "extras.jsonl"), "--state", st,
          "--report", str(d / "r.json"), "--detail"])
    r = json.loads((d / "r.json").read_text())
    a = r["artex"]
    exp = json.loads((d / "expected.json").read_text())
    by = {w["id"]: w for w in a["workers"]}
    assert set(by) == set(exp["workers"])
    assert all(w["conf"] == "strong" and w["ips"] == ["203.0.113.77"] for w in by.values())
    assert by["i314"]["task"] == "7" and "mde_proc" in by["i314"]["sources"]
    # review R25: one count per joined request (access row), not per firewall row
    from urllib.parse import unquote_plus
    n = sum(1 for x in (d / "live.jsonl").read_text().splitlines()
            if '"AGWAccessLogs"' in x and "i314" in unquote_plus(json.loads(x).get("RequestQuery", "")))
    assert by["i314"]["requests"] == n + 1                    # + the Defender sighting
    assert by["i322"]["loot"][0]["path"] == "C:\\Users_<user>\\Desktop\\notes.txt"
    assert a["layout"] and a["layout"][0]["device"] == "web01"
    assert a["suppressed"]["not_attack_like"] > 100           # the shop's item IDs
    cls = {d_["class"]: d_ for d_ in a["names"]["tokens"]}
    assert {"artex_drop_N", "artx_<hex8>", "artex_relay", "artex-relay"} <= set(cls)
    assert cls["artex-relay"]["conf"] == "strong" and "cross_source" in cls["artex-relay"]["because"]
    assert cls["artex"]["conf"] == "lead"                       # bare keyword in DNS (R26)
    assert [d_["class"] for d_ in a["names"]["authorized"]] == ["pentest-N-qN"]
    gen = {g["prefix"]: g for g in a["generic"]}
    assert gen["zqvault"]["kinds"] == ["kv", "web:sql"] and gen["zqvault"]["conf"] == "low"
    assert gen["artex"]["named"]
    ips = {x["ip"]: x for x in r["ips"]["rows"]}
    assert ips["203.0.113.77"]["artex"]["best"] == "strong"
    for ip in ("192.0.2.10", "192.0.2.80", "203.0.113.120"):     # validation, decoys, sweep
        assert "artex" not in ips.get(ip, {}), ip
    assert a["sources"]["aks_audit"] == "in_run" and a["sources"]["dns"] == "in_run"
    ps = r["parse_stats"]
    assert ps["extras_kept_mark"] == 1 and ps["extras_kept_mark_id"] == 1
    assert ps["extras_rejected_dns"] == 1
    # nothing marks-related reaches the analyst prompt (design 10.4)
    from webprint.analyst import build_prompt
    for an in r["anomalies"]:
        p = json.dumps(build_prompt(an, (an.get("types") or ["OUTLIER"])[0]))
        for needle in ("i314", "i322", "artex_", "artx_", "artex-relay", "web01", "<user>",
                       "zqvault"):
            assert needle not in p, needle


# ----------------------------------------------------------------- 0.1.7 review fixes


def test_secret_class_keeps_no_letter_of_the_value():
    assert M.secret_class("pentest_hunter") == "pentest_<a>"
    assert M.secret_class("artx_letmein_now") == "artx_<a>_<a>"
    assert M.secret_class("artex_sk9f8e7d6c") == "artex_<a>"
    assert M.secret_class("artx_3f9a1c2e") == "artx_<hex8>"
    assert M.secret_class("pentest-2026-q4") == "pentest-N-<a>"
    assert M.secret_class("artex") == "artex"
    for q, secret in (("password=pentest_hunter", "hunter"), ("pwd=artx_letmein_now", "letmein"),
                      ("api_key=artex_sk9f8e7d6c", "sk9f"), ("pw=pentest_summer2026", "summer"),
                      ("user_pw=artx_zzcanary", "zzcanary")):
        m = M.web_marks("/login", q, False, False)
        assert m.startswith("n:~") and secret not in m, (q, m)


def test_loot_in_a_password_like_value_is_dropped():
    m = M.web_marks("/a", "password=i314_web01__zzcanarypw1", False, False)
    assert m == "w:i314" and "zzcanary" not in m and "web01" not in m
    m = M.web_marks("/a", "token=i314_host__Hunter2Secret&q=i322_web01__C__x.txt", False, False)
    assert "Hunter2" not in m and "l:i322|web01|C:\\x.txt" in m and "w:i314" in m


def test_hash_names_class_carries_no_name():
    import hashlib
    h = M.hash_names("n:artex_zzvault_name", lambda s: hashlib.sha256(s.encode()).hexdigest())
    assert h.startswith("n:#") and h.endswith("~artex_<a>_<a>") and "zzvault" not in h


def test_percent_encoded_names_and_ids_are_decoded_before_the_gate():
    assert M.web_marks("/a", "x=%61rtex_out", False, False) == "n:artex_out"
    assert M.web_marks("/a", "x=%2561rtex_out", False, False) == "n:artex_out"   # twice
    assert M.web_marks("/a", "id=%69314%2Fx", False, False) == "w:i314"
    assert M.web_marks("/tasks/7/%69314", "", False, False) == "w:i314!t7"
    assert M.web_marks("/a", "x=%2Fhome%2F", False, False) == ""         # no letter encoded
    assert M.web_marks("/a%2", "q=%zz%61", False, False) == ""


def test_loot_name_scores_on_its_own():
    """Review F1: a worker seen only as decoded loot names (one address, one night) is shown."""
    cfg = Config()
    p = _part([("ip:203.0.113.77", "s1", [
        ("l:i512|web01|C:\\Users\\<user>\\Desktop\\notes.txt;w:i512", T0, True, "h"),
        ("l:i519|web01|C:\\inetpub\\wwwroot\\web.config;w:i519", T0 + 60, True, "h")],
                False)], cfg)
    blk = artex.build(p, None, cfg, window=(T0, T0 + 3600), member_of={},
                      sources={"web": {"agw": 2}})[0]
    by = {w["id"]: w for w in blk["workers"]}
    assert set(by) == {"i512", "i519"}
    assert "loot" in by["i512"]["reasons"] and by["i512"]["score"] == 3
    assert "loot" not in by["i512"]["evidence"] and by["i512"]["conf"] == "lead"
    assert {x["id"] for x in blk["loot"]} == {"i512", "i519"}


def test_relations_alone_never_show_a_worker():
    """Review F4: a scanner crawling /item/i48200 .. i48239 on a 4-day run earns near_id and
    short_lifetime on every ID; with no anchor of its own no ID is shown."""
    cfg = Config()
    p = _part([("ip:203.0.113.50", "s1", [(f"w:i{48200 + k}", T0 + k, True, "shop.contoso.test")
                                          for k in range(40)], False)], cfg)
    blk, ips, _ = artex.build(p, None, cfg, window=(T0 - 4 * 86400, T0 + 60), member_of={},
                              sources={"web": {"agw": 40}})
    assert blk["workers"] == [] and blk["suppressed"]["relation_only"] == 40
    assert "203.0.113.50" not in ips


def test_back_tier_row_is_not_a_second_source():
    """Review F2: an App Service row an Application Gateway forwarded (origin: view) is the same
    request as the gateway's row: with AGW in the run it adds no source, host or count."""
    cfg = Config()
    p = artex.PartAcc()
    m = artex.MAcc(cfg.marks_ids_max)
    for k in range(20):
        m.add("n:artx_3f9a1c2e;w:i314!k", T0 + k, "agw", "gw.contoso.test", True)
    p.add("ip:203.0.113.77", "ip", "s1", m.finish(False), cfg)
    b = artex.MAcc(cfg.marks_ids_max)
    for k in range(20):
        b.add("n:artx_3f9a1c2e;w:i314!k", T0 + k, "app", "portal-prod.azurewebsites.net", True,
              "agw")
    p.add("origin:app/portal", "origin", "s2", b.finish(False), cfg)
    blk = artex.build(p, None, cfg, window=(T0, T0 + 600), member_of={},
                      sources={"web": {"agw": 20, "app": 20}})[0]
    t = blk["names"]["tokens"][0]
    assert t["sources"] == ["web:agw"] and t["count"] == 20 and "cross_source" not in t["because"]
    w = blk["workers"][0]
    assert w["requests"] == 20 and "multi_host" not in w["reasons"] and w["conf"] == "lead"
    assert blk["suppressed"]["back_tier"] == 2
    # without the front tier's logs the back-tier row is all there is: it counts
    blk = artex.build(p, None, cfg, window=(T0, T0 + 600), member_of={},
                      sources={"web": {"app": 20}})[0]
    assert blk["names"]["tokens"][0]["count"] == 40
