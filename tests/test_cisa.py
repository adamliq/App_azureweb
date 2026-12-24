"""CISA ARTEX rule indicators (DESIGN.md section 26): the matcher on the frozen vectors,
redaction and the stored key, the IR slot, the engine (signal, pattern, verdict, report.cisa,
report.ips) and the prompt."""
from __future__ import annotations

import base64
import copy
import json
import random
from collections import Counter
from pathlib import Path

import pytest

from webprint import analyst, cisa, correlate, engine, ir, parser
from webprint.config import Config

ROOT = Path(__file__).resolve().parent.parent
VECTORS = ROOT / "tests" / "fixtures" / "cisa" / "vectors.json"
FIXTURE = ROOT / "tests" / "fixtures" / "cisa" / "artex_fixture.json"
T0 = 1765411200.0          # 2025-12-11T00:00:00Z
DAY = 86400.0
LISTED = "38.244.50.120"   # c261455:87 (not shared egress)
SHARED = "104.28.225.223"  # c261455:131 (Cloudflare egress, shared)


def _m() -> cisa.Matcher:
    return cisa.default()


def _vec():
    return json.loads(VECTORS.read_text(encoding="utf-8"))


# ------------------------------------------------------------------------------- matcher

def test_vectors_match_the_frozen_expectations():
    d = _vec()
    m = _m()
    assert d["table"] == m.tag and d["table_digest"] == m.digest
    assert len(d["cases"]) == 69
    for c in d["cases"]:
        r = m.evaluate(c["record"], c["source"])
        e = c["expect"]
        got = {"slot": r.slot, "roles": ";".join(r.roles), "ioc": r.ioc, "strength": r.strength,
               "qualifies": r.qualifies, "clause": r.clause, "attributed": r.attributed,
               "shared_egress": r.shared_egress, "claimed": r.claimed}
        assert got == e, c["name"]
        cell = m.cell(c["record"], c["source"])
        assert cell == (f"{m.tag}|{r.slot}" if r.slot else "")
        assert m.validate(cell) == (r.slot, "")


def test_table_counts_and_shared_egress():
    m = _m()
    t = m.t
    assert len(t["indicators"]) == 454
    modes = Counter(i["mode"] for i in t["indicators"])
    assert modes == {"ipv4": 207, "hash": 89, "token": 92, "substring": 52, "domain": 12,
                     "ipv6": 2}
    shared = sorted((i["id"] for i in t["indicators"] if i["shared_egress"]), key=cisa.idnum)
    assert shared == ["c261455:131", "c261455:138", "c261455:139", "c261455:140"]


@pytest.mark.parametrize("ua,hit", [
    ("smartexpress/2.1", False), ("startExecution", False), ("chartExport", False),
    ("cartExpiry", False), ("SmartEx/1.0", False), ("ARTEX-agent/1.3", True),
    ("ArTeX-AgEnT", True)])
def test_token_boundaries_and_fold(ua, hit):
    m = _m()
    rec = {"category": "FrontDoorAccessLog", "time": "2026-12-20T01:00:00Z",
           "properties": {"userAgent": ua, "clientIp": "192.0.2.1", "socketIp": "192.0.2.1",
                          "requestUri": "https://shop.test/"}}
    slot = m.slot(rec, "afd")
    assert ("c261455:320" in slot) is hit
    if not hit:
        assert "c261455:322" not in slot


def test_random_tokens_give_no_hits():
    m = _m()
    rnd = random.Random(7)
    for i in range(2000):
        raw = bytes(rnd.getrandbits(8) for _ in range(rnd.randint(32, 1500)))
        tok = (base64.urlsafe_b64encode if i % 2 else base64.b64encode)(raw).decode()
        rec = {"category": "AppServiceHTTPLogs", "time": "2026-12-20T01:00:00Z",
               "properties": {"CsUriQuery": "t=" + tok, "Cookie": tok, "CIp": "192.0.2.1",
                              "CsHost": "shop.test", "CsUriStem": "/"}}
        assert m.slot(rec, "app") == "", tok[:80]


def test_merge_and_strength_rules():
    assert cisa.merge("c261455:87", ["c261455:87@c"]) == "c261455:87@c"
    assert cisa.merge("c261455:87@c", ["c261455:87@a"]) == "c261455:87@a"
    assert cisa.merge("c261455:320;c261455:2", []) == "c261455:320;c261455:2"
    assert cisa.strength_of((("ua", 0),), "") == "strong"
    assert cisa.strength_of((("domain", 1), ("ip", 1)), "") == "strong"
    assert cisa.strength_of((("domain", 1),), "") == "medium"
    assert cisa.strength_of((("string", 2),), "medium") == "medium"
    assert cisa.strength_of((("ip", 2),), "") == "weak"


def test_summary_is_order_independent_and_capped():
    m = _m()
    ips = [i["id"] for i in m.t["indicators"] if i["category"] == "ip"][:70]
    iocs = [x + "@c" for x in ips] + ["c261455:320", "c261455:87@a"]
    srcs = ["afd"] * len(iocs)
    a = cisa.SummaryAcc(m)
    b = cisa.SummaryAcc(m)
    for i, s in zip(iocs, srcs):
        a.add(i, s, T0)
    for i, s in reversed(list(zip(iocs, srcs))):
        b.add(i, s, T0)
    da, db = a.to_dict(), b.to_dict()
    assert da == db
    assert len(da["ids"]) == cisa.SESSION_IDS and "c261455:320" in da["ids"]
    assert cisa.summary_strength(da) == "strong" and cisa.qualifies(da)


REVIEW_CASES = {   # review findings F2 / F3 / F5 / F6: (slot, strength) pinned by name
    "shared_egress_ip_mention_is_weak": ("c261455:131", "weak"),
    "shared_egress_ip_mention_plus_domain_is_medium": ("c261455:131;c261455:296", "medium"),
    "listed_ip_mention_is_medium": ("c261455:87", "medium"),
    "json_u2028_before_token_no_hit": ("", ""),
    "json_u2029_before_domain_no_hit": ("", ""),
    "json_backspace_before_ipv4_no_hit": ("", ""),
    "json_u2028_after_token_hits": ("c261455:315;c261455:320", "strong"),
    "audit_json_u2028_before_token_no_hit": ("", ""),
    "kv_claim_ipaddr_non_ascii_port_mention_only": ("c261455:99", "medium"),
    "kv_claim_ipaddr_ascii_port_hits": ("c261455:99@a", "weak"),
    "fold_kelvin_sign_folds_to_k": ("c261455:315;c261455:338", "strong"),
}


def test_review_vectors_keep_their_meaning():
    """The vectors named after review findings assert what their names say (a --accept rewrite
    must not silently flip them)."""
    cases = {c["name"]: c for c in _vec()["cases"]}
    assert "fold_kelvin_sign_no_hit" not in cases
    m = _m()
    for name, (slot, strength) in REVIEW_CASES.items():
        c = cases[name]
        r = m.evaluate(c["record"], c["source"])
        assert (r.slot, r.strength) == (slot, strength), name
        assert (c["expect"]["slot"], c["expect"]["strength"]) == (slot, strength), name


def test_json_cells_escape_as_splunk_json_extract():
    """F3: U+0008 / U+2028 / U+2029 inside an object or array value are written as Splunk's
    json_extract writes them (\\u0008, \\u2028, \\u2029); an escaped backslash before a b stays."""
    assert cisa.cell({"a": "\u2028x\bq\\b\u2029"}) == '{"a":"\\u2028x\\u0008q\\\\b\\u2029"}'
    assert cisa.cell(["\\\b"]) == '["\\\\\\u0008"]'
    assert cisa.cell("\u2028raw") == "\u2028raw"            # top-level strings stay verbatim
    assert cisa.cell({"k": "\u00e9"}) == '{"k":"\u00e9"}'


def test_slot_ip_port_is_ascii_only():
    """F5: Splunk PCRE's \\d is ASCII; the slot-only IP regex uses [0-9] in every engine."""
    m = _m()
    assert m.s_id("144.172.64.128:443") == "c261455:99"
    assert m.s_id("144.172.64.128:\u0661\u0662") == ""
    assert "\\d" not in m.s_re_src


# ------------------------------------------------------------------------- redaction / key

def _afd(ts: float, ip: str, ua: str = "Mozilla/5.0 Chrome/120", uri: str = "/", **props):
    p = {"clientIp": ip, "socketIp": ip, "userAgent": ua, "hostName": "shop.test",
         "requestUri": "https://shop.test" + uri, "httpMethod": "GET", "httpStatusCode": "200",
         "trackingReference": f"ref-{ip}-{ts}"}
    p.update(props)
    t = engine_iso(ts)
    return {"time": t, "category": "FrontDoorAccessLog", "operationName":
            "Microsoft.Cdn/Profiles/AccessLog/Write",
            "resourceId": "/SUBSCRIPTIONS/S/RESOURCEGROUPS/RG/PROVIDERS/MICROSOFT.CDN/PROFILES/FD",
            "properties": p}


def engine_iso(ts: float) -> str:
    from datetime import datetime, timezone
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def test_redaction_stores_ids_not_text_and_never_rematches():
    cfg = Config()
    raw = _afd(T0, "192.0.2.5", ua="Mozilla/5.0 (compatible; ARTEX-agent/1.3)",
               uri="/x?u=probe%40jiancai008.com")
    red = parser.redact_record(copy.deepcopy(raw), cfg)
    key = red[cisa.KEY]
    m = _m()
    assert key.startswith(m.tag + "|") and "c261455:320" in key
    text = json.dumps(red)
    # the query value is redacted; the key keeps its id, never the matched text
    assert "jiancai008" not in text and len(key.split("|", 1)[1].split(";")) >= 2
    st1, st2 = Counter(), Counter()
    a = parser.parse_record(raw, cfg, st1)
    b = parser.parse_record(red, cfg, st2)
    assert a.ioc == b.ioc and a.ioc
    # forged / unknown ids are dropped; another digest is ignored and counted
    forged = dict(red)
    forged[cisa.KEY] = m.tag + "|c261455:320;c261455:999999"
    st = Counter()
    assert parser.parse_record(forged, cfg, st).ioc == "c261455:320"
    stale = dict(red)
    stale[cisa.KEY] = "c261455@000000000000|c261455:320"
    st = Counter()
    assert parser.parse_record(stale, cfg, st).ioc == ""
    assert st["cisa_stale_key"] == 1 and cisa.status(m, st).startswith("partial")
    bad = dict(red)
    bad[cisa.KEY] = "nonsense"
    st = Counter()
    parser.parse_record(bad, cfg, st)
    assert st["cisa_bad_key"] == 1


def test_no_redaction_mask_hits_the_table():
    m = _m()
    for mask in ("*", "***", "<redacted>", "REDACTED", "x" * 40, "0" * 64):
        rec = {"category": "AppServiceHTTPLogs", "time": "2026-12-20T01:00:00Z",
               "properties": {"CsUriQuery": "a=" + mask, "UserAgent": mask, "CIp": "192.0.2.1"}}
        assert m.slot(rec, "app") == ""


def test_cisa_off_leaves_items_empty():
    cfg = Config(cisa_rules=[])
    raw = _afd(T0, LISTED, ua="ARTEX-agent/1.3")
    assert parser.parse_record(raw, cfg, Counter()).ioc == ""
    assert cisa.for_cfg(cfg) is None


def test_config_rejects_ua_only_authorization_and_bad_suppression():
    with pytest.raises(ValueError):
        Config(cisa_authorized=[{"ua": "ARTEX-agent"}])
    with pytest.raises(ValueError):
        Config(cisa_suppress=[{"id": "c261455:432", "fields": ["x"]}])
    Config(cisa_authorized=[{"cidr": "192.0.2.0/24", "ua": "ARTEX"}])
    Config(cisa_suppress=[{"id": "c261455:432", "sources": ["app"]}])


def test_suppression_is_counted():
    cfg = Config(cisa_suppress=[{"id": "c261455:320"}])
    st = Counter()
    r = parser.parse_record(_afd(T0, "192.0.2.5", ua="ARTEX-agent/1.3"), cfg, st)
    assert "c261455:320" not in r.ioc and st["cisa_suppressed"] == 1


# ------------------------------------------------------------------------------ IR slot

def test_ir_cell_equals_the_record_slot_and_round_trips():
    m = _m()
    for c in _vec()["cases"]:
        row = ir.project_record(c["record"])
        if row is None:
            continue
        assert row[1 + ir.IOC_SLOT] == m.cell(c["record"], c["source"]), c["name"]


# ------------------------------------------------------------------------- engine roles

def test_premark_roles_attributed_and_claimed():
    cfg = Config()
    st = Counter()
    # Front Door: the socket IP is attributed, a different client IP is claimed
    r = parser.parse_record(_afd(T0, "192.0.2.5", clientIp=LISTED), cfg, st)
    assert correlate.premark(r, cfg).ioc == "c261455:87@c"
    r = parser.parse_record(_afd(T0, LISTED), cfg, st)
    assert correlate.premark(r, cfg).ioc == "c261455:87@a"
    assert st["cisa_records"] == 2 and st["cisa_hit:c261455:87|afd"] == 2


# ------------------------------------------------------------------------------- engine

def _state(tmp_path):
    from test_engine import baseline_aggs, build_state
    return build_state(tmp_path / "st", baseline_aggs())


def _detect(tmp_path, recs, **kw):
    from test_engine import cfg_small
    st = _state(tmp_path)
    for k, v in kw.items():
        setattr(st.cfg, k, v)
    with engine.aggs_from_records(recs, st.cfg) as run:
        return engine.detect(run, st)


def _browse(ip: str, t: float, n: int = 6, ua: str = "Mozilla/5.0 Chrome/120") -> list[dict]:
    return [_afd(t + i * 20, ip, ua=ua, uri=f"/products/{i}") for i in range(n)]


def _anom(rep, ip):
    return [a for a in rep["anomalies"] if a["entity"].startswith("ip:" + ip)]


def test_engine_strong_ua_is_likely_malicious(tmp_path):
    rep = _detect(tmp_path, _browse("192.0.2.77", T0 + 6 * DAY, 4,
                                    ua="Mozilla/5.0 (compatible; ARTEX-agent/1.3)"))
    a = _anom(rep, "192.0.2.77")
    assert a, rep["anomalies"]
    a = a[0]
    assert a["cisa"]["strength"] == "strong"
    assert any(s["kind"] == "cisa_ioc" and s["severity"] == 3 for s in a["signals"])
    assert analyst.heuristic_analysis(a, analyst.primary_type(a))["verdict"] == "likely_malicious"
    rc = rep["cisa"]
    assert rc["status"] == "on" and rc["hits"]["by_strength"]["strong"] >= 1
    assert [i["id"] for i in rc["indicators"]] == ["c261455:315", "c261455:320"]
    assert rep["ips"]["version"] == 2 and rep["ips"]["totals"]["cisa"]["ips_strong"] == 1
    row = [r for r in rep["ips"]["rows"] if r["ip"] == "192.0.2.77"][0]
    assert row["cisa"]["strength"] == "strong"
    assert not any(k.startswith(cisa.HIT_PREFIX) for k in rep["parse_stats"])


def test_engine_single_request_from_listed_address_is_kept_and_capped(tmp_path):
    rep = _detect(tmp_path, [_afd(T0 + 6 * DAY, LISTED)])
    a = _anom(rep, LISTED)
    assert a, "a qualifying thin session is kept (min_events_ip exemption)"
    a = a[0]
    assert a["cisa"]["ip"] == "attributed" and a["cisa"]["strength"] == "weak"
    an = analyst.heuristic_analysis(a, analyst.primary_type(a))
    assert an["verdict"] != "likely_malicious" and an["risk_score"] <= 6
    row = [r for r in rep["ips"]["rows"] if r["ip"] == LISTED]
    assert row and row[0]["cisa"]["attributed"]


def test_engine_shared_egress_only_is_not_an_anomaly(tmp_path):
    rep = _detect(tmp_path, [_afd(T0 + 6 * DAY, SHARED)])
    assert not _anom(rep, SHARED)
    t = rep["ips"]["totals"]["cisa"]
    assert t["ips_matching"] == 1 and t["ips_shared_egress"] == 1 and t["thin_ips"] == 1
    assert rep["cisa"]["hits"]["weak_only_sessions"] == 1
    # review ux-indicator-shared-egress-never-shown: the indicator entry carries the table's flag
    ind = {x["id"]: x for x in rep["cisa"]["indicators"]}
    assert ind["c261455:131"]["shared_egress"] is True
    assert all(x["shared_egress"] is cisa.default().ind[x["id"]]["shared_egress"]
               for x in rep["cisa"]["indicators"])


def test_engine_authorized_testing_has_no_cisa_factors(tmp_path):
    recs = _browse("192.0.2.77", T0 + 6 * DAY, 4, ua="Mozilla/5.0 (compatible; ARTEX-agent/1.3)")
    rep = _detect(tmp_path, recs, cisa_authorized=[{"cidr": "192.0.2.0/24"}])
    for a in _anom(rep, "192.0.2.77"):
        assert a["cisa"]["authorized"]
        an = analyst.heuristic_analysis(a, analyst.primary_type(a))
        assert any("Authorized ARTEX testing" in f["explanation"] for f in an["risk_factors"])
        assert not any("CISA ARTEX indicator" in f["explanation"] for f in an["risk_factors"])
    assert rep["cisa"]["hits"]["authorized_sessions"] >= 1


def test_engine_cisa_off_report_shape(tmp_path):
    rep = _detect(tmp_path, _browse("192.0.2.77", T0 + 6 * DAY, 4), cisa_rules=[])
    assert rep["cisa"] == {"status": "off", "tables": [], "hits": None, "indicators": []}
    assert rep["ips"]["totals"]["cisa"] is None and rep["ips"]["data"]["cisa"] is False


# -------------------------------------------------------------------------------- prompt

def test_prompt_has_ids_but_no_indicator_values(tmp_path):
    rep = _detect(tmp_path, _browse("192.0.2.77", T0 + 6 * DAY, 4,
                                    ua="Mozilla/5.0 (compatible; ARTEX-agent/1.3)"))
    a = _anom(rep, "192.0.2.77")[0]
    a = dict(a)
    a.pop("edges", None)
    a.pop("fingerprint", None)
    a.pop("features", None)
    p = analyst.build_prompt(a, analyst.primary_type(a))
    assert analyst.CISA_CONTEXT in p and "c261455:320" in p
    m = _m()
    ev = json.loads(p.split("<evidence>\n", 1)[1].split("\n</evidence>", 1)[0])
    # what the CISA feature adds (evidence.cisa, the cisa_ioc signal) carries no value; the
    # session's own evidence (its user-agent family) is unchanged by this feature
    added = json.dumps([ev["cisa"], [x for x in ev["signals"] if x["kind"] == "cisa_ioc"]])
    for i in m.t["indicators"]:
        if len(i["value"]) >= 4 and i["value"].lower() != "artex":   # the rule's own name
            assert i["value"].lower() not in added.lower(), i["id"]
    for k in ("description", "falsepositives"):
        assert str(m.t["rule"].get(k) or "")[:40] not in p


def test_report_cisa_tables_meta():
    m = _m()
    meta = m.meta()
    assert meta["tag"] == m.tag and meta["indicators"] == 454
    assert meta["rule"]["level"] == "high" and meta["rule"]["tlp"]


def test_artex_fixture_ir_cell_survives_redaction():
    """The prototype's 59 ARTEX records (every source family): the IR cell of the raw record
    equals the cell of its redacted copy (matched before redaction, the stored key carries the
    ids)."""
    cfg = Config()
    recs = json.loads(FIXTURE.read_text(encoding="utf-8"))["records"]
    assert len(recs) == 59
    hits = 0
    for r in recs:
        red = parser.redact_record(copy.deepcopy(r), cfg)
        a, b = ir.project_record(r), ir.project_record(red)
        assert a is not None and b is not None, r["category"]
        assert a[1 + ir.IOC_SLOT] == b[1 + ir.IOC_SLOT], r["category"]
        hits += bool(a[1 + ir.IOC_SLOT])
    assert hits == 41


def test_indicator_matches_never_link_campaigns(tmp_path):
    """F1: weak IP-only sessions (one listed address, one GET /) must not join a campaign with a
    strong ARTEX actor through a signature P of cisa_artex_ioc, and so must not pick up its
    campaign factor, joined stages or corroboration (DESIGN.md 26.5)."""
    from webprint import patterns
    weak = ["38.244.50.120", "101.53.80.20", "205.214.59.31", "124.155.252.63"]
    t = T0 + 6 * DAY
    recs = [_afd(t + k * 300, ip) for k, ip in enumerate(weak)]
    recs += _browse("192.0.2.77", t, 6, ua="Mozilla/5.0 (compatible; ARTEX-agent/1.3)")
    recs += [_afd(t + 900 + i * 30, "192.0.2.78", uri=f"/x?next=https://xcai.pro/{i}")
             for i in range(3)]
    rep = _detect(tmp_path, recs)
    for c in rep.get("campaigns") or []:
        assert c["signature"].get("P") != patterns.CISA_PATTERN, c["signature"]
        assert not (c["signature"].get("P") or "").startswith("anom:cisa_ioc"), c["signature"]
    assert all(_anom(rep, ip) for ip in weak)
    for ip in weak:
        for a in _anom(rep, ip):
            assert a["cisa"]["strength"] == "weak"
            assert not a.get("campaign"), (ip, a.get("campaign"))
            an = analyst.heuristic_analysis(a, analyst.primary_type(a))
            assert an["verdict"] != "likely_malicious" and an["risk_score"] <= 6, an


def test_signature_p_skips_the_cisa_pattern():
    from types import SimpleNamespace as N
    from webprint import patterns
    ms = [N(id=patterns.CISA_PATTERN, family="attack", score=0.9),
          N(id="agentic_attack", family="attack", score=0.8)]
    assert patterns.sig_attack(ms).id == "agentic_attack"
    assert patterns.sig_attack(ms[:1]) is None


def test_occurrence_scan_equals_the_per_needle_scan():
    """F4: the grouped occurrence scan finds the same ids as the gate plus one find per needle,
    on values with needles spliced in at random places (repeats, overlaps, edges)."""
    m = _m()
    rnd = random.Random(11)
    alpha = "abcdefghijklmnopqrstuvwxyz0123456789-._/%:=@ "
    for opaque in (False, True):
        needles = m.opaque if opaque else m.gated
        groups = m._ogroups if opaque else m._ggroups
        gate = m.ogate if opaque else m.gate
        for _ in range(3000):
            parts = []
            for _k in range(rnd.randint(0, 6)):
                parts.append("".join(rnd.choice(alpha) for _j in range(rnd.randint(0, 12))))
                if rnd.random() < 0.7:
                    parts.append(rnd.choice(needles))
            s = "".join(parts)
            want = m._scan(s, needles) if gate.search(s) else set()
            assert m._scan_groups(s, groups) == want, s


def test_scan_cost_does_not_grow_with_the_needle_count():
    """F4: a long value that hits the gate is not scanned once per needle (cost bound, loose)."""
    import time
    m = _m()
    rnd = random.Random(3)
    vals = ["".join(rnd.choice("abcdefghijklmnopqrstuvwxyz0123456789") for _ in range(2100))
            + "/artex?" for _ in range(200)]
    t = time.perf_counter()
    for v in vals:
        m._field_hits(v)
    per_scan = (time.perf_counter() - t) / len(vals)
    t = time.perf_counter()
    for v in vals:
        m._scan(v, m.gated)
    per_find = (time.perf_counter() - t) / len(vals)
    assert per_scan < per_find, (per_scan, per_find)


def test_engine_shared_egress_mention_is_not_an_anomaly(tmp_path):
    """F2: a shared-egress address only mentioned in text (an SPA sending the WARP client's IP to
    a geo endpoint) is weak: no cisa_artex_ioc anomaly; a listed non-shared mention stays medium."""
    t = T0 + 6 * DAY
    rep = _detect(tmp_path, [_afd(t, "147.243.1.1", uri=f"/api/geo?ip={SHARED}")])
    for a in _anom(rep, "147.243.1.1"):
        assert a["cisa"]["strength"] == "weak"
        an = analyst.heuristic_analysis(a, analyst.primary_type(a))
        assert an["verdict"] != "likely_malicious" and an["risk_score"] <= 6
    m = _m()
    assert m.info("c261455:131", "afd").strength == "weak"
    assert m.info("c261455:87", "afd").strength == "medium"
    assert m.info("c261455:131;c261455:296", "afd").strength == "medium"


def test_indicator_source_and_claim_only():
    """report.cisa.indicators[].source says who controls the evidence; a hit on client-written
    categories only is attack evidence, not attribution (classification design G.1)."""
    from webprint import cisa as C
    host = frozenset({"mde_proc"})
    assert C.indicator_source("ua", {"afd": 3}, host) == "claim"
    assert C.indicator_source("string", {}, host) == "claim"
    assert C.indicator_source("hash", {"mde_proc": 1}, host) == "host"
    assert C.indicator_source("ip", {"afd": 1}, host) == "intel"
    assert C.indicator_source("ja4", {"afd": 1}, host) == "infra"
    assert C.claim_only({"ua": 1, "tool": 2}) and C.claim_only(["string"])
    assert not C.claim_only({}) and not C.claim_only({"ua": 1, "ip": 1})
