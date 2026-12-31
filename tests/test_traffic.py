"""Traffic features and payload structure (design 0.1.7 sections 4 and 5 with review R16-R18,
R20, R21, R25, R29-R31, R38): repeated parameter names and payload entropy before redaction,
APIM header-name sets and expected-header presence, user-agent rotation per session and site-wide
spikes, the S sub-signal of the reaction family and its slot. Every request here is synthetic
(contoso names, documentation addresses); no value but counts and hashes is asserted to leave the
parser."""
from __future__ import annotations

import json
import math
import random
from collections import Counter

import pytest

from webprint import ir, parser, react as RX, route, traffic, xmetrics
from webprint.aggregate import SessionAcc
from webprint.config import Config
from webprint.parser import (EXPECTED_HEADERS, HP_AFD, HP_APP, HP_BIT, HP_LOGGED, WebRequest,
                             parse_record)
from webprint.route import (FLAG_BIT, LOG2, payload_shape4, qpol_names, query_keys,
                            query_pollution, value_entropy_q)
from webprint.sessionize import View

T0 = 1_797_206_400.0
V = View("ip", "ip:203.0.113.9", "203.0.113.9")


# ------------------------------------------------------------------- repeated parameters (4.2)

def _q(rawq):
    qp, tr = query_pollution(rawq)
    return {"dup": qp & 15, "conf": qp >> 4 & 15, "rep": qp >> 8 & 255,
            "names": qpol_names(qp, query_keys(rawq)), "trunc": tr, "raw": qp}


def test_pollution_counts_names_not_values():
    q = _q("id=1&id=2&tag=a&tag=a&x=1")
    assert (q["dup"], q["conf"], q["rep"], q["names"]) == (2, 1, 2, ["id", "tag"])
    q = _q("id=1&ID=1&Id=3")                       # names as query_keys takes them
    assert (q["dup"], q["conf"], q["rep"]) == (1, 1, 3)


@pytest.mark.parametrize("rawq", ["", "-", "a=1", "a[]=1&a[]=2", "=1&=2", "a=1&b=2&c=3"])
def test_pollution_decoys_are_zero(rawq):
    assert _q(rawq)["raw"] == 0


def test_pollution_decodes_names_and_truncates():
    assert _q("na%6De=1&name=2")["names"] == ["name"]
    assert _q("a+b=1&a%20b=1")["dup"] == 1 and _q("a+b=1&a%20b=1")["conf"] == 0
    assert _q("%C3%A9=1&%C3%A9=2")["names"] == ["\u00e9"]       # non-ASCII names, decoded
    many = "&".join(f"k{i}=1" for i in range(70)) + "&k1=2"
    q = _q(many)
    assert q["trunc"] and q["raw"] == 0                          # pair 71 is not read
    q = _q("&".join(["z=1"] * 300))
    assert q["rep"] == 64 and q["dup"] == 1


def test_parser_counts_truncation_and_keeps_no_value():
    stats = Counter()
    rec = {"category": "FrontDoorAccessLog", "time": "2026-12-14T00:00:07.5Z", "properties": {
        "trackingReference": "t1", "httpMethod": "GET", "clientIp": "203.0.113.9",
        "requestUri": "https://www.contoso.test/a?" + "&".join(f"k{i}=v{i}" for i in range(80)),
        "httpStatusCode": "200", "userAgent": "curl/8.0"}}
    r = parse_record(rec, Config(), stats)
    assert stats["hpp_truncated"] == 1 and r.qpol == 0
    rec["properties"]["requestUri"] = "https://www.contoso.test/a?sel=red&sel=canary-value-77"
    r = parse_record(rec, Config(), Counter())
    assert r.qpol & 15 == 1 and "canary-value-77" not in json.dumps(list(r))


# -------------------------------------------------------------------------- entropy (5.1, R16)

def _h(v):
    n = len(v)
    c = Counter(ch if ord(ch) < 128 else "\x00u" for ch in v)
    return -sum(x / n * math.log2(x / n) for x in c.values())


@pytest.mark.parametrize("v", ["abcd", "aaaa", "1' union select null--", "\u00e9\u00e8\u00ea\u00eb",
                               "a\u00e9b\u00e8", "x" * 128, "0123456789abcdef" * 8])
def test_entropy_equals_shannon_on_the_table(v):
    q, rep = value_entropy_q(v)
    assert q == min(255, round(_h(v) * 32))
    n = len(v)
    d = len({v[i:i + 2] for i in range(n - 1)})
    assert rep == round(255 * (1 - d / (n - 1)) + 1e-9) or abs(rep - 255 * (1 - d / (n - 1))) <= 0.5


def test_log2_table_and_quantisation():
    assert LOG2[1] == 0.0 and LOG2[2] == 1.0 and LOG2[128] == 7.0 and len(LOG2) == 129
    assert value_entropy_q("abcd") == (64, 0)        # 2 bits per character
    assert value_entropy_q("aaaa") == (0, 170)       # one bigram over 3: 2/3 repetitive


def test_pstat_packs_longest_value_and_counts():
    ps, pe, pre, pst = payload_shape4("/x", "a=abc&b=" + "q" * 10 + "&c=xyzw")
    assert not pre and pst >> 24 == 2                 # 'abc' is below PV_MIN_LEN
    assert pst & 255 == 0 and pst >> 8 & 255 == 227  # q*10: no entropy, one bigram of 9
    assert pst >> 16 & 255 == 64                     # q_max from 'xyzw'
    assert payload_shape4("/x", "a=1&b=2")[3] == 0
    assert payload_shape4("/x", "a=&b=")[2]          # a redacted query: no numbers at all
    many = "&".join(f"k{i}=value{i}x" for i in range(30))
    assert payload_shape4("/x", many)[3] >> 24 == 15


def test_pshape_unchanged_by_the_value_tiebreak():
    """pstat rides in the shape memo; the pshape of a query must not depend on it."""
    a = payload_shape4("/x", "q=abcd&q=wxyz")[0]
    b = payload_shape4("/x", "q=wxyz&q=abcd")[0]
    assert a == b


# --------------------------------------------------------------------- header sets (4.3, R18)

def _apim(headers, ua="Mozilla/5.0 (Windows NT 10.0) Chrome/131.0"):
    return {"category": "GatewayLogs", "time": "2026-12-14T00:00:07.5Z",
            "resourceId": "/SUBSCRIPTIONS/X/RESOURCEGROUPS/RG/PROVIDERS/MICROSOFT.APIMANAGEMENT/"
                          "SERVICE/APIM-CONTOSO",
            "properties": {"method": "GET", "url": "https://api.contoso.test/orders?id=1",
                           "responseCode": 200, "callerIpAddress": "198.51.100.7",
                           "requestHeaders": headers, "correlationId": "c1"}}


def test_header_set_is_names_only_and_order_free():
    h1 = {"User-Agent": "Mozilla/5.0 Chrome/131.0", "Accept": "*/*",
          "Accept-Language": "en", "Cookie": "session=canary-cookie-91", "X-Custom": "v"}
    h2 = [{"name": k, "value": v} for k, v in reversed(list(h1.items()))]
    a = parse_record(_apim(h1), Config(), Counter())
    b = parse_record(_apim(json.dumps(h2)), Config(), Counter())
    assert a.hset == b.hset != 0 and a.hpres == b.hpres
    assert a.hpres & HP_LOGGED and a.hpres & HP_BIT["cookie"] and a.hpres & HP_BIT["accept"]
    assert not a.hpres & HP_BIT["referer"]
    h3 = dict(h1, Cookie="other")                     # values never change the set
    assert parse_record(_apim(h3), Config(), Counter()).hset == a.hset
    assert "canary-cookie-91" not in json.dumps(list(a))


def test_header_bad_names_skipped_and_counted():
    st = Counter()
    r = parse_record(_apim({"Accept": "x", "bad name": "1", "\u212aey": "1", "x" * 65: "1"}),
                     Config(), st)
    assert st["hset_bad_name"] == 3
    ok = parse_record(_apim({"Accept": "x"}), Config(), Counter())
    assert r.hset == ok.hset


def test_empty_header_value_is_named_but_not_present():
    r = parse_record(_apim({"Accept-Language": "", "Accept": "*/*"}), Config(), Counter())
    assert r.hset and not r.hpres & HP_BIT["accept-language"] and r.hpres & HP_BIT["accept"]


def test_ir_carries_names_and_presence_only():
    h = {"User-Agent": "Mozilla/5.0 Chrome/131.0", "Accept-Language": "en-GB",
         "Authorization": "Bearer canary-token-55", "Cookie": "", "X-Forwarded-For": "203.0.113.9"}
    rec = _apim(h)
    row = ir.project_record(rec)
    text = json.dumps(row)
    assert "canary-token-55" not in text and "en-GB" not in text
    back = ir.row_to_record(row)
    a = parse_record(rec, Config(), Counter())
    b = parse_record(back, Config(), Counter())
    assert (a.hset, a.hpres, a.ua, a.xff) == (b.hset, b.hpres, b.ua, b.xff)


def test_app_service_cookie_presence_and_sink():
    rec = {"category": "AppServiceHTTPLogs", "time": "2026-12-14T00:00:07.5Z",
           "resourceId": "/SUBSCRIPTIONS/X/RESOURCEGROUPS/RG/PROVIDERS/MICROSOFT.WEB/SITES/APP1",
           "properties": {"CIp": "198.51.100.7", "CsHost": "app1.contoso.test",
                          "CsMethod": "GET", "CsUriStem": "/a", "ScStatus": 200,
                          "UserAgent": "curl/8.0", "Cookie": "ASP.NET_SessionId=canary-sess-3",
                          "Referer": "https://www.contoso.test/x"}}
    r = parse_record(rec, Config(), Counter())
    assert r.hpres == HP_APP | HP_BIT["cookie"] | HP_BIT["referer"]
    row = ir.project_record(rec)
    assert "canary-sess-3" not in json.dumps(row)
    r2 = parse_record(ir.row_to_record(row), Config(), Counter())
    assert r2.hpres == r.hpres
    rec["properties"]["Cookie"] = "-"
    assert not parse_record(rec, Config(), Counter()).hpres & HP_BIT["cookie"]
    assert ir.project_record(rec)[ir.WEB_FIELDS["app"].index("cookie") + 1] == ""


def test_front_door_referer_bit_and_agw_none():
    rec = {"category": "FrontDoorAccessLog", "time": "2026-12-14T00:00:07.5Z", "properties": {
        "trackingReference": "t1", "httpMethod": "GET", "clientIp": "203.0.113.9",
        "requestUri": "https://www.contoso.test/a", "httpStatusCode": "200",
        "referer": "https://www.contoso.test/"}}
    assert parse_record(rec, Config(), Counter()).hpres == HP_AFD | HP_BIT["referer"]


# ---------------------------------------------------------------- per-session accumulators

def _req(i, ts, ua="curl/8.0", fam="curl", route_="/a", status=200, flags=0, ps=0, pst=0,
         qpol=0, qk=(), hset=0, hpres=0):
    return WebRequest(id=f"r{i}", category="afd", ts=ts, host="www.contoso.test", method="GET",
                      path=route_, route=route_, status=status, ua=ua, ua_family=fam,
                      flags=flags, pshape=ps, pstat=pst, qpol=qpol, query_keys=qk, hset=hset,
                      hpres=hpres)


def _agg(reqs, cfg=None):
    cfg = cfg or Config()
    acc = SessionAcc(V, reqs[0].ts, cfg)
    for r in reqs:
        acc.add(r, V)
    return acc.finish()


def _tr(reqs, **kw):
    a = _agg(reqs)
    return a, traffic.session_block(a.xm, Config(), kind="ip", good_bot=False,
                                    ja4s=kw.get("ja4s", a.ja4s),
                                    ja4_share=kw.get("ja4_share"), ua_families=a.ua_families)


def test_single_ua_session_keeps_no_table():
    a, b = _tr([_req(i, T0 + i) for i in range(20)])
    t = a.xm["traffic"]
    assert len(t["tab"]) == 1 and t["tab"][0][1] == 20 and b["ua"]["state"] == "not_rotating"


def test_rotation_vs_nat_vs_few():
    rot = [_req(i, T0 + i * 3, ua=f"tool/{i}") for i in range(30)]
    _, b = _tr(rot)
    assert b["ua"]["state"] == "rotating_or_shared" and b["ua"]["distinct"] == 30
    _, b = _tr(rot, ja4_share=1.0, ja4s={"t13d_x": 30})
    assert b["ua"]["state"] == "rotating"                      # JA4 logged, one TLS stack
    _, b = _tr(rot, ja4_share=1.0, ja4s={"a": 10, "b": 10, "c": 10})
    assert b["ua"]["state"] == "rotating_or_shared"
    nat = [_req(i, T0 + i * 3, ua=f"browser/{i % 6}") for i in range(120)]
    _, b = _tr(nat)
    assert b["ua"]["state"] == "contra:stable_clients"
    _, b = _tr(rot[:8])
    assert b["ua"]["state"] is None and b["ua"]["missing"] == ["few_requests"]


def test_switches_in_the_same_whole_second_are_ties():
    reqs = [_req(i, T0 + i // 2, ua=f"tool/{i % 2}") for i in range(20)]
    a, _ = _tr(reqs)
    assert a.xm["traffic"]["sw"] == 9          # only across seconds (review R31)
    reqs = [_req(i, T0 + i * 0.4 + 0.1, ua=f"tool/{i % 2}") for i in range(20)]
    a, _ = _tr(reqs)
    assert a.xm["traffic"]["sw"] == 19


def test_ua_table_is_bounded():
    a, b = _tr([_req(i, T0 + i, ua=f"tool/{i}") for i in range(200)])
    t = a.xm["traffic"]
    assert len(t["tab"]) == xmetrics.UA_SLOTS and t["over"] == 200 - xmetrics.UA_SLOTS
    assert b["ua"]["capped"] and t["win"] <= xmetrics.UA_RING


def test_hpp_and_headers_roll_up():
    qk = ("id", "x")
    qp = query_pollution("id=1&id=2&x=3")[0]
    hp = HP_LOGGED | HP_BIT["accept"]
    reqs = [_req(i, T0 + i, ua="Mozilla/5.0 Chrome/131", fam="Chrome",
                 qpol=qp if i < 3 else 0, qk=qk, hset=11 if i % 2 else 12, hpres=hp)
            for i in range(10)]
    reqs[0] = reqs[0]._replace(hpres=hp | HP_BIT["accept-language"])
    a, b = _tr(reqs)
    assert b["hpp"] == {"requests": 3, "conflicting": 3, "max_repeat": 2, "names": ["id"],
                        "missing": []}
    h = b["headers"]
    assert h["sources"] == ["apim"] and len(h["sets"]) == 2 and h["always"] == ["accept"]
    assert h["sometimes"] == ["accept-language"]
    assert h["browser_claim_missing"] == {"accept-language": 9}
    _, b = _tr([_req(i, T0 + i) for i in range(10)])
    assert b["headers"]["missing"] == ["no_headers"]


# --------------------------------------------------------------- site-wide series (4.1, R17)

def test_kmv_exact_below_k_and_estimate_above():
    k = 128
    m = traffic._Kmv()
    hs = random.Random(3).sample(range(1, 1 << 32), 5000)
    for h in hs[:100]:
        m.add(h, k)
    assert m.estimate(k) == 100
    for h in hs:
        m.add(h, k)
    est = m.estimate(k)
    assert est == math.floor(127 * 4294967296.0 / float(sorted(hs)[127]))
    assert 0.7 * 5000 < est < 1.3 * 5000


def _site(sessions, window, cfg=None):
    cfg = cfg or Config()
    parts = []
    for p in range(2):
        s = traffic.SiteAcc(window, cfg)
        for i, (ent, xm) in enumerate(sessions):
            if i % 2 == p:
                s.add(ent, ent[3:], xm, None)
        parts.append(s.to_tuple())
    m = traffic.SiteAcc(window, cfg)
    for t in parts:
        m.merge_tuple(json.loads(json.dumps(t)))
    return m.report(cfg, baseline=False)


def _xm(uas, ts):
    return {"traffic": {"tab": [[xmetrics.ua_hash(u), 1, int(ts)] for u in uas], "over": 0,
                        "win": len(uas), "sw": 0, "hpp": [0, 0, 0], "hpp_names": [], "hs": [],
                        "hs_over": 0, "n": len(uas), "hp_or": 0, "hp_and": 0, "bcm": [0, 0]}}


def test_spikes_need_history_and_say_rose():
    window = (T0, T0 + 20 * 3600)
    sess = []
    for h in range(20):
        n = 70 if h == 15 else 5
        for j in range(n):
            sess.append((f"ip:198.51.100.{(h * 7 + j) % 250}",
                         _xm([f"ua-{h}-{j}"], T0 + h * 3600 + 5)))
    rep = _site(sess, window)
    sp = rep["ua_series"]["spikes"]
    assert len(sp) == 1 and sp[0]["bucket"] == 15 and sp[0]["distinct"] == 70
    assert "rose" in sp[0]["text"] and "new" not in sp[0]["text"]
    assert rep["ua_series"]["missing"] == ["short_history"]
    short = _site([s for s in sess if s[1]["traffic"]["tab"][0][2] >= T0 + 10 * 3600], window)
    assert short["ua_series"]["spikes"] == []


def test_header_rarity_needs_a_population():
    xm = lambda hs: {"traffic": dict(_xm(["a"], T0)["traffic"], hs=[[hs, 3]],
                                     hp_or=HP_LOGGED)}
    few = [(f"ip:198.51.100.{i}", xm(7 if i else 99)) for i in range(10)]
    rep = _site(few, (T0, T0 + 3600))
    assert rep["headers"]["sets"] == [] and "small_population" in rep["headers"]["missing"]
    many = [(f"ip:198.51.100.{i}", xm(7 if i else 99)) for i in range(150)]
    rep = _site(many, (T0, T0 + 3600))
    assert [s["set"] for s in rep["headers"]["sets"]] == ["hs:00000063"]
    assert "no_baseline" in rep["headers"]["missing"]
    assert rep["headers"]["logged"] == {"apim": []}


# ---------------------------------------------------------------- S, payload structure (5.3)

PV = dict(n=20, distinct=16, top=2, over=0, hq=[0, 0, 4, 10, 6, 0, 0, 0, 0, 0], nq=20,
          q_sum=20 * 110, q_sq=20 * 110 * 110 + 4000, rep_sum=0, routes=1, focus=20, sweep=0,
          react=6, tied=0)


def _pv(**kw):
    return RX.payload_variation(dict(PV, **kw), 0, Config())


def test_s_states():
    assert _pv()["state"] == "fired"
    assert _pv(top=13)["state"] == "template"
    assert _pv(distinct=3)["state"] == "template"
    assert _pv(sweep=10, routes=4)["state"] == "sweep"
    assert _pv(hq=[0, 0, 0, 0, 0, 16, 4, 0, 0, 0], q_sum=20 * 180,
               q_sq=20 * 180 * 180 + 100)["state"] == "random"
    assert _pv(react=3) == dict(_pv(react=3), state="band", reason="no_reaction")
    assert _pv(focus=10)["reason"] == "unfocused"
    assert _pv(distinct=8)["reason"] == "low_variety"
    assert _pv(hq=[10, 10, 0, 0, 0, 0, 0, 0, 0, 0])["reason"] == "unstructured"
    assert _pv(n=5)["missing"] == ["few_payloads"]
    assert RX.payload_variation(None, 3, Config())["missing"] == ["pre_redacted"]
    assert RX.payload_variation(None, 0, Config())["missing"] == ["few_payloads"]


def test_s_fills_the_slot_only_without_p_and_never_vetoes():
    T = {"state": "fired", "reason": None}
    N = {"state": "not_fired", "reason": None}
    S = {"state": "fired"}
    assert RX.family_of({"think": T, "rephrase": N, "follow": N, "payload": S}) == ("fired", None)
    assert RX.family_of({"think": T, "rephrase": T, "follow": N, "payload": S}) == ("fired", None)
    assert RX.family_of({"think": N, "rephrase": T, "follow": N, "payload": S}) == \
        ("partial", None)                          # P and S share one slot
    for c in RX.PV_CONTRAS:
        assert RX.family_of({"think": T, "rephrase": N, "follow": T,
                             "payload": {"state": c}}) == ("fired", None)
    b = {"think": T, "rephrase": N, "follow": N, "payload": dict(S, slot=True)}
    assert RX.letters(b) == "T+S"


@pytest.mark.parametrize("st", [None, "missing", "band", "fired", "template", "random", "sweep"])
def test_pack_s_round_trip(st):
    b = {"payload": {"state": st, "n": 300, "distinct": 40, "slot": st == "fired",
                     "missing": ["few_payloads"] if st == "missing" else []}}
    v = RX.pack_s(b)
    if st is None:
        assert v == 0 and RX.unpack_s(v) is None
        return
    u = RX.unpack_s(v)
    assert u == {"S": st, "n": 127, "d": 40, "slot": st == "fired",
                 "miss": ["few_payloads"] if st == "missing" else []}
    assert v < 1 << 20


B_SQLI = FLAG_BIT["payload:sqli"]


def _attack(n, status_of, fam_of=lambda i: "/go/", shape_of=lambda i: 1000 + i, dt=3.0,
            ts_of=None):
    out = []
    for i in range(n):
        out.append(_req(i, ts_of(i) if ts_of else T0 + i * dt, route_=fam_of(i) + "click.aspx", status=status_of(i),
                        flags=B_SQLI, ps=shape_of(i), pst=110 | 3 << 24))
    return out


def test_sacc_counts_reactions_to_errors_with_new_shapes():
    a = _agg(_attack(30, lambda i: 500 if i % 3 == 0 else 200))
    pv = a.xm["traffic"]["pv"]
    assert pv["n"] == 30 and pv["distinct"] == 30 and pv["react"] == 10 and pv["focus"] == 30
    a = _agg(_attack(30, lambda i: 404))                       # 404s are not reactions
    assert a.xm["traffic"]["pv"]["react"] == 0
    a = _agg(_attack(30, lambda i: 500 if i % 3 == 0 else 200, ts_of=lambda i: T0 + i // 2))
    pv = a.xm["traffic"]["pv"]                                 # same-second pairs: ties (R31)
    assert pv["tied"] > 0 and pv["react"] + pv["tied"] == 10
    a = _agg(_attack(30, lambda i: 500, shape_of=lambda i: 7))
    assert a.xm["traffic"]["pv"]["react"] == 0                # a replayed shape is no reaction


def test_sweep_actor_never_fires_s():
    fams = ["/a/", "/b/", "/c/", "/d/", "/e/", "/f/"]
    a = _agg(_attack(36, lambda i: 500, fam_of=lambda i: fams[i // 6],
                     shape_of=lambda i: 50 + i % 6))
    pv = RX.payload_variation(a.xm["traffic"]["pv"], 0, Config())
    assert pv["state"] == "sweep"


def test_only_payload_requests_count_for_s():
    reqs = [_req(i, T0 + i * 3, status=500, ps=900 + i, pst=110 | 1 << 24) for i in range(20)]
    a = _agg(reqs)                                             # WAF-like, no payload kinds
    assert a.xm["traffic"]["pv"] is None


def test_distinct_shapes_are_not_capped_by_the_table():
    """A long session with more shapes than the per-session table: the distinct ratio uses the
    KMV estimate, so a varied session is not "template" by its length alone, and a replayed
    list larger than the table still is."""
    rnd = random.Random(5)
    varied = _attack(400, lambda i: 500 if i % 4 == 0 else 200,
                     shape_of=lambda i: rnd.randrange(1, 1 << 32))
    pv = _agg(varied).xm["traffic"]["pv"]
    assert pv["distinct"] == xmetrics.PV_SHAPES and pv["over"] > 0
    assert 0.7 * 400 < pv["distinct_est"] < 1.3 * 400
    assert RX.payload_variation(pv, 0, Config())["state"] != "template"
    pool = [rnd.randrange(1, 1 << 32) for _ in range(100)]
    replay = _attack(1000, lambda i: 500, shape_of=lambda i: pool[i % 100])
    pv = _agg(replay).xm["traffic"]["pv"]
    assert 70 < pv["distinct_est"] < 130
    assert RX.payload_variation(pv, 0, Config())["state"] == "template"
