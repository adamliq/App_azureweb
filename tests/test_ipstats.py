"""ipstats.py: report.ips, the Threat IPs block (DESIGN.md section 25, splunk/DESIGN.md 23).

Hand-built aggregates (ir.ipstats_cases, also the `ipstats` vectors of the JS engine) pin every
formula of 23.4/23.5: success after block across sessions, the first-malicious fallback, the
time-to-block null cases, buckets over midnight and for a 3-day window, halves of one day, the
caps and `other`, thin-only and sign-in-only addresses, ip+ua merging, IPv6 networks, WAF
detection mode, spray against focused. SessionAcc's three counters on real requests (blocked,
detection mode, forwarded through a trusted Front Door proxy and an APIM X-Forwarded-For hop,
spoofed). Then the synthetic estate: the six planted attackers, finish idempotent, the block
identical for workers=1 and workers=N, targeted rows equal to the full run's, runs without
extras or WAF logs, aggregate files written before the change, and the text report.
"""
from __future__ import annotations

import gzip
import json
import math
from collections import Counter
from pathlib import Path

import pytest

from webprint import ipstats, ir
from webprint.aggregate import SessionAgg, acc_factory
from webprint.config import Config
from webprint.parser import WebRequest
from webprint.route import FLAG_BIT
from webprint.sessionize import Sessionizer, sessionize, views
from webprint.waf import WafVerdict

T0 = 1_797_206_400.0          # 2026-12-14T00:00:00Z
A = "203.0.113.150"
PROXY = "192.0.2.10"


def case(name: str) -> dict:
    c = next(c for c in ir.ipstats_cases() if c["name"] == name)
    return ipstats.run_case(c)


def row(block: dict, ip: str) -> dict:
    return next(r for r in block["rows"] if r["ip"] == ip)


# =================================================================================== helpers

@pytest.mark.parametrize("window,want", [
    (None, ("day", 0.0, 0)),
    ((T0 + 100, T0 + 80000), ("hour", T0, 23)),
    ((T0 - 600, T0 + 4000), ("hour", T0 - 3600, 3)),            # two UTC days: hourly
    ((T0, T0 + 86400 + 3599), ("hour", T0, 25)),
    ((T0, T0 + 2 * 86400), ("day", T0, 3)),                     # three days: daily
    ((T0 + 7200, T0 + 7200), ("hour", T0 + 7200, 1)),
])
def test_window_unit(window, want):
    assert ipstats.window_unit(window) == want


@pytest.mark.parametrize("window,sides", [
    ((T0, T0 + 86399), [(0, 12), (12, 24)]),
    # review ux-targeted-compare-empty-half: halves of the window itself, never an empty side
    ((T0 + 14 * 3600, T0 + 86399), [(0, 5), (5, 10)]),          # the window starts at 14:00
    ((T0 + 3600, T0 + 5 * 3600), [(0, 2), (3, 5)]),             # odd: the middle hour in neither
    ((T0 + 9 * 3600 + 5, T0 + 10 * 3600 + 600), [(0, 1), (1, 2)]),   # a targeted 09:00-10:10 run
    ((T0 + 7200, T0 + 7300), []),                               # one hour: no compare
    ((T0 - 600, T0 + 4000), [(0, 1), (1, 3)]),                  # two days: day 1 against day 2
    ((T0, T0 + 4 * 86400), [(3, 4), (4, 5)]),                   # >= 3 days: the last two days
])
def test_compare_sides(window, sides):
    unit, _t0, nb = ipstats.window_unit(window)
    assert ipstats._compare_sides(window, unit, nb) == sides


def test_median_and_small_helpers():
    assert ipstats.median([]) is None
    assert ipstats.median([3.0]) == 3.0
    assert ipstats.median([5.0, 1.0, 2.0]) == 2.0
    assert ipstats.median([1.0, 2.0, 4.0, 10.0]) == 3.0
    assert ipstats.median([0.0001, 0.0002]) == 0.0
    assert ipstats.address_of("ip:203.0.113.5|Chrome") == "203.0.113.5"
    assert ipstats.address_of("ip:2001:db8::1") == "2001:db8::1"
    assert ipstats.mitre_split("T1190 Exploit Public-Facing Application") == \
        ("T1190", "Exploit Public-Facing Application")
    assert ipstats.mitre_split("T1059") == ("T1059", "")
    # the 16 smallest names whatever the order they arrive in
    names = [f"h{i:03d}.test" for i in range(40)]
    s1, s2 = set(), set()
    for n in names:
        ipstats._add_small(s1, n)
    for n in reversed(names):
        ipstats._add_small(s2, n)
    assert sorted(s1) == sorted(s2) == names[:16]


def test_known_nets_ipv6_and_never_stale():
    from types import SimpleNamespace as NS
    cfg = Config()
    prof = NS(profiles={"ip:198.51.100.7": 1, "ip:2001:db8:5::1|Chrome": 1, "key:x/y": 1})
    nets = ipstats.known_nets(prof, cfg)
    assert nets == {"198.51.100.0/24", "2001:db8:5::/64"}
    prof.profiles["ip:192.0.2.1"] = 1
    assert "192.0.2.0/24" in ipstats.known_nets(prof, cfg)
    # review known-nets-cache-stale: a learn and an evict between polls that keep the number of
    # profiles the same must still show both changes
    p = NS(profiles={"ip:198.51.100.7": 1, "ip:203.0.113.9": 1})
    assert ipstats.known_nets(p, cfg) == {"198.51.100.0/24", "203.0.113.0/24"}
    del p.profiles["ip:203.0.113.9"]
    p.profiles["ip:192.0.2.44"] = 1
    assert ipstats.known_nets(p, cfg) == {"198.51.100.0/24", "192.0.2.0/24"}


def test_site_name():
    # review app-sites-mixed-names: one App Service site is one name in assets.app_sites
    assert ipstats.site_name("legacy-reports.azurewebsites.net") == "legacy-reports"
    assert ipstats.site_name("legacy-reports.scm.azurewebsites.net") == "legacy-reports"
    assert ipstats.site_name("www.contoso.test") == "www.contoso.test"
    assert ipstats.site_name(".azurewebsites.net") == ".azurewebsites.net"
    r = row(case("day")["finished"], "2001:db8:5::96")
    assert r["assets"]["app_sites"] == ["legacy-reports"]


def test_thin_week_days_and_series():
    """review thin-hours-cap-undercounts-days-series: a low-and-slow address under
    min_events_ip, one 2-request session an hour for 7 days, is active on all 7 days in its row,
    the series and the compare sides, and its requests land on the day they were made."""
    b = case("thin_week")["finished"]
    r = row(b, "198.18.0.9")
    assert r["days_seen"] == 7 and r["buckets"] == list(range(7))
    assert r["requests"] == 3 + 336
    assert b["series"]["ips"] == [2] * 7
    assert b["series"]["requests"] == [3 + 96] + [96] * 6
    assert sum(b["series"]["requests"]) == b["totals"]["requests"]
    assert b["compare"]["previous"]["ips"] == b["compare"]["current"]["ips"] == 2
    assert b["compare"]["previous"]["requests"] == b["compare"]["current"]["requests"] == 96
    # the tally keeps the 64 smallest hours but every day, with the requests of each
    t = case("thin_week")  # noqa: F841  (the tally itself)
    c = next(c for c in ir.ipstats_cases() if c["name"] == "thin_week")
    tt = c["thin"]["198.18.0.10"]
    assert len(tt[ipstats.T_HOURS]) == ipstats.THIN_HOURS_CAP
    assert tt[ipstats.T_DAYS] == [[math.floor(T0 / 86400) + d, 48] for d in range(7)]


def test_thin_cap_is_order_independent():
    from types import SimpleNamespace as NS
    hours = list(range(200))
    out = []
    for order in (hours, hours[::-1], hours[100:] + hours[:100]):
        tally: dict = {}
        for h in order:
            s = T0 + h * 3600 + 1
            ipstats.thin_add(tally, NS(addr=A, entity="ip:" + A, start=s, last=s + 1, n=h + 1,
                                       bytes_in=0, bytes_out=0, nblk=0, fwd=0))
        out.append(ipstats.thin_records(tally))
    assert out[0] == out[1] == out[2]
    hs = out[0][0][1][ipstats.T_HOURS]
    assert hs == [[math.floor(T0 / 3600) + h, h + 1] for h in range(ipstats.THIN_HOURS_CAP)]


def test_half_day_morning_compare():
    b = case("half_day_morning")["finished"]
    c = b["compare"]
    assert c["basis"] == "half"
    assert (c["previous"]["from"], c["previous"]["to"]) == (0, 1)
    assert (c["current"]["from"], c["current"]["to"]) == (1, 2)
    assert c["previous"]["ips"] == 1 and c["current"]["ips"] == 1


# ============================================================================== the formulas

def test_day_case_row_formulas():
    out = case("day")
    b = out["finished"]
    r = row(b, A)
    # two sessions and a thin tally
    assert r["sessions"] == 3 and r["requests"] == 112
    assert r["first_seen"] == T0 + 3600 and r["last_seen"] == T0 + 70010
    assert r["duration_s"] == 66410.0 and r["active_s"] == 410.0        # 300 + 100 + 10
    assert r["days_seen"] == 1 and r["buckets"] == [1, 12, 19]
    assert r["status"] == {"2xx": 60, "3xx": 0, "4xx": 48, "5xx": 2, "none": 0}
    assert r["waf"] == {"block": 11, "detect": 0, "challenge": 0, "log": 50, "allow": 0}
    # success after block: the 15 of the blocked session, then every ok of the later one
    assert r["success_after_block"] == 25
    # first malicious = the first probe motif (before the first block)
    assert r["first_malicious"] == T0 + 3650
    assert r["time_to_detect_s"] == 50.0 and r["time_to_block_s"] == 50.0
    assert r["baseline"] == "new" and r["signins"] == {"failed": 40, "ok": 0}
    assert r["types"] == ["OUTLIER", "PATTERN"]                       # canonical order
    assert r["attacks"] == [{"id": "agentic_attack", "sessions": 1, "requests": 100,
                             "blocked": 10, "failed": 40, "succeeded": 50,
                             "succeeded_basis": "status_2xx", "corroborated": 0,
                             "mitre": ["T1059", "T1110", "T1190", "T1505.003", "T1595.002",
                                       "T1595.003"]}]
    assert r["stages"] == ["recon", "probe"]
    assert r["assets"] == {"hosts": ["contoso-apim.azure-api.net", "portal.contoso-shop.test"],
                           "n_hosts": 2, "afd": ["portal.contoso-shop.test"],
                           "apim_apis": ["orders"], "app_sites": [],
                           "origins": ["portal-origin.contoso-shop.test"]}
    assert r["paths"] == 63 and r["paths_per_min"] == round(63 / (410 / 60), 2)
    assert r["aggressiveness"] == "focused"
    assert r["attribution"] == {"direct": 72, "forwarded": 40, "spoofed_claims": 4,
                                "direct_share": round(72 / 112, 4)}
    assert r["verdict"] == "likely_malicious" and r["max_risk"] == 10
    # returning (its own profile), new in a known /24, IPv6 new in a known /64
    assert row(b, "198.51.100.7")["baseline"] == "returning"
    c = row(b, "198.51.100.9")
    assert c["baseline"] == "new_in_known_net"
    # WAF in detection mode: block rules that did not block
    assert c["waf"]["block"] == 0 and c["waf"]["detect"] == 20
    # no motif stage, no block: the start of the first flagged session; never blocked
    assert c["first_malicious"] == T0 + 50000 and c["time_to_detect_s"] == 0.0
    assert c["time_to_block_s"] is None
    d = row(b, "2001:db8:5::96")
    assert d["net"] == "2001:db8:5::/64" and d["baseline"] == "new_in_known_net"
    assert d["direct_to_origin"] is True
    assert d["assets"]["app_sites"] == ["legacy-reports"]          # one name per site
    assert d["attacks"][0]["mitre"] == ["T1190"]
    # the not-anomalous row has no verdict fields
    bn = row(b, "198.51.100.7")
    assert bn["verdict"] is None and bn["first_malicious"] is None and bn["anomalies"] == 0
    # final order: risk, anomalies, requests, address
    assert [x["ip"] for x in b["rows"]] == [A, "2001:db8:5::96", "198.51.100.9",
                                             "198.51.100.7"]
    # detect order before finish: anomalies, requests, address
    assert [x["ip"] for x in out["ips"]["rows"]] == [A, "198.51.100.9", "2001:db8:5::96",
                                                     "198.51.100.7"]


def test_day_case_totals_series_compare():
    b = case("day")["finished"]
    t = b["totals"]
    assert (t["ips"], t["thin_ips"], t["thin_requests"]) == (5, 1, 3)
    assert b["rows_total"] == 4 and b["rows_kept"] == 4
    assert t["requests"] == 143 and t["sessions"] == 8
    assert t["anomalous"] == 3 and t["likely_malicious"] == 2 and t["suspicious"] == 1
    assert t["benign_anomalous"] == 0 and t["verdicts_complete"] is True
    assert t["baseline"] == {"returning": 1, "new_in_known_net": 2, "new": 1}
    assert t["new_malicious"] == 1
    assert t["blocked_requests"] == 11 and t["blocked_share"] == round(11 / 143, 4)
    assert t["waf_detect"] == 20
    assert t["success_after_block"] == 25 and t["ips_success_after_block"] == 1
    assert t["malicious_blocked"] == 1
    assert t["median_time_to_block_s"] == 50.0
    assert t["median_time_to_detect_s"] == 25.0                     # (50 + 0) / 2
    assert t["attribution"] == {"direct": 100, "forwarded": 43, "spoofed_claims": 4,
                                "ips_forwarded": 2}                # the thin-only IP too
    assert t["direct_to_origin"] == 1
    # sign-ins: every tallied IP; one has no web request
    assert t["signins"] == {"failed": 43, "ok": 1, "ips": 2, "ips_without_web": 1}
    assert b["data"] == {"waf": True, "signin": True, "defender": False, "cisa": True}
    s = b["series"]
    assert len(s["ips"]) == b["buckets"] == 23
    assert s["ips"][1] == 1 and s["ips"][5] == 1 and s["ips"][19] == 1   # thin hours count
    assert s["requests"][1] == 100 and s["requests"][5] == 3 and s["requests"][19] == 2
    assert sum(s["requests"]) == t["requests"]
    assert s["new"][1] == 1 and sum(s["new"]) == t["baseline"]["new"]
    assert s["malicious"][1] == 1 and s["malicious"][16] == 1
    cmp_ = b["compare"]
    assert cmp_["basis"] == "half"
    # 23 hourly buckets: 11 against 11, the middle hour (11:00) in neither
    assert cmp_["previous"] == {"from": 0, "to": 11, "ips": 3, "new": 1, "requests": 108,
                                "malicious": 1}
    assert cmp_["current"] == {"from": 12, "to": 23, "ips": 3, "new": 0, "requests": 35,
                               "malicious": 2}
    assert b["hist"]["requests"] == [2, 1, 1, 0, 0]
    assert b["hist"]["duration"] == [1, 2, 0, 0, 1, 0]
    assert b["other"] == {"ips": 1, "sessions": 2, "requests": 3, "bytes_in": 0, "bytes_out": 0,
                          "blocked_requests": 0, "anomalous": 0, "cisa_ips": 0}
    assert [a["id"] for a in b["attack_types"]] == ["agentic_attack", "credential_stuffing",
                                                    "origin_bypass"]
    at = b["attack_types"][0]
    assert (at["ips"], at["likely_malicious"], at["requests"]) == (1, 1, 100)
    assets = {(x["kind"], x["name"]): (x["ips"], x["likely_malicious"]) for x in b["assets"]}
    assert assets[("api", "orders")] == (1, 1)
    assert assets[("app", "legacy-reports")] == (1, 1)
    assert ("host", "www.contoso-shop.test") not in assets      # no anomalous IP got a 2xx
    assert b["assets"][0]["likely_malicious"] >= b["assets"][-1]["likely_malicious"]
    assert b["mitre"]["T1190"] == "Exploit Public-Facing Application"
    assert b["mitre"]["T1110.004"] == "Brute Force: Credential Stuffing"
    assert "geo" not in b and all("asn" not in r for r in b["rows"])


def test_detect_leaves_verdict_fields_null():
    b = case("day")["ips"]
    assert all(r["verdict"] is None and r["max_risk"] is None for r in b["rows"])
    t = b["totals"]
    for k in ("likely_malicious", "suspicious", "benign_anomalous", "new_malicious",
              "malicious_blocked", "median_time_to_block_s", "median_time_to_detect_s"):
        assert t[k] is None
    assert b["series"]["malicious"] is None
    assert b["compare"]["previous"]["malicious"] is None
    assert b["attack_types"] is None and b["assets"] is None


def test_not_compared_without_a_baseline():
    """compared=False (a targeted run without a baseline, splunk/DESIGN.md 22.12): seen-before
    is not answered; every other number is unchanged. compared absent is today's output."""
    c = next(c for c in ir.ipstats_cases() if c["name"] == "day")
    assert "compared" not in c
    on = ipstats.run_case(c)
    assert ipstats.run_case(dict(c, compared=True)) == on
    off = ipstats.run_case(dict(c, compared=False))
    for k in ("ips", "finished"):
        b, ref = off[k], on[k]
        assert all(r["baseline"] is None for r in b["rows"])
        assert b["totals"]["baseline"] is None and b["series"]["new"] is None
        assert b["compare"]["previous"]["new"] is None and b["compare"]["current"]["new"] is None
        assert b["totals"]["new_malicious"] is None
        assert [r["ip"] for r in b["rows"]] == [r["ip"] for r in ref["rows"]]
        for r, q in zip(b["rows"], ref["rows"]):
            assert {x: v for x, v in r.items() if x != "baseline"} == \
                {x: v for x, v in q.items() if x != "baseline"}
        assert b["series"]["ips"] == ref["series"]["ips"]
        assert b["totals"]["likely_malicious"] == ref["totals"]["likely_malicious"]
    assert off["partials"] == on["partials"] and off["assets"] == on["assets"]


def test_partials():
    p = case("day")["partials"]
    assert set(p) == {A, "198.51.100.7", "198.51.100.9", "2001:db8:5::96"}   # no thin, no net
    a = p[A]
    assert a["sessions"] == 2 and a["requests"] == 110
    assert a["first_block"] == T0 + 3700 and a["first_motif"] == T0 + 3650
    assert a["bucket_requests"] == [[1, 100], [12, 10]]
    assert a["attacks"] == [["agentic_attack", [1, 100, 10, 50]]]


def test_session_over_midnight_two_day_window():
    b = case("midnight")["finished"]
    assert (b["unit"], b["t0"], b["buckets"]) == ("hour", T0 - 3600, 3)
    r = row(b, A)
    assert r["days_seen"] == 2 and r["buckets"] == [0, 1]
    assert b["series"]["requests"] == [7, 0, 4]       # the session counts in its start hour,
    assert b["series"]["ips"] == [2, 1, 1]            # plus the thin request at 23:51
    assert b["compare"]["basis"] == "day"
    assert (b["compare"]["previous"]["from"], b["compare"]["previous"]["to"]) == (0, 1)
    assert (b["compare"]["current"]["from"], b["compare"]["current"]["to"]) == (1, 3)
    assert b["compare"]["previous"]["ips"] == 2 and b["compare"]["current"]["ips"] == 2
    assert b["totals"]["signins"] is None and b["data"]["signin"] is False


def test_three_day_window_is_daily():
    b = case("three_days")["finished"]
    assert (b["unit"], b["buckets"]) == ("day", 3)
    r = row(b, A)
    assert r["days_seen"] == 2 and r["buckets"] == [0, 2]
    assert b["series"]["requests"] == [5, 7, 9] and b["series"]["malicious"] == [1, 0, 1]
    assert b["compare"]["previous"]["from"] == 1 and b["compare"]["current"]["to"] == 3
    assert b["compare"]["current"]["malicious"] == 1
    # first malicious falls back to the flagged session (the third), two days after first seen
    assert r["time_to_detect_s"] == 172800.0


def test_caps_and_other():
    out = case("caps")
    b = out["finished"]
    assert b["caps"] == {"anomalous": 1, "top": 1, "cisa": 2000,
                         "timeline": {"buckets_per_row": 400, "points": 40000}}
    assert b["rows_total"] == 6 and b["rows_kept"] == 2
    # the anomalous IP with the highest severity, and the busiest other IP
    assert sorted(r["ip"] for r in b["rows"]) == ["192.0.2.1", "198.51.100.1"]
    assert b["other"]["anomalous"] == 2 and b["other"]["ips"] == 4
    assert b["other"]["requests"] == 190 - 10 - 50 and b["other"]["blocked_requests"] == 4
    assert b["totals"]["anomalous"] == 3 and b["totals"]["verdicts_complete"] is False
    # population numbers still cover every address
    assert b["totals"]["ips"] == 6 and sum(b["series"]["requests"]) == 190
    # time to block 0: the block is the first malicious request
    assert row(b, "192.0.2.1")["time_to_block_s"] == 0.0


def test_top_ties_break_by_address(monkeypatch):
    c = next(c for c in ir.ipstats_cases() if c["name"] == "caps")
    c = dict(c, caps=[1, 2])
    b = ipstats.run_case(c)["finished"]
    assert sorted(r["ip"] for r in b["rows"]) == ["192.0.2.1", "198.51.100.1", "198.51.100.2"]


def test_ip_ua_entities_merge_into_one_row():
    b = case("ip_ua")["finished"]
    (r,) = b["rows"]
    assert r["ip"] == "203.0.113.5" and r["sessions"] == 3 and r["requests"] == 19
    # 2 after the block in the first session; the overlapping curl session started before the
    # block and had none of its own (undercount, documented); the later Chrome one adds 4
    assert r["success_after_block"] == 6
    # seen before only with another UA family: not returning, its /24 is known
    assert r["baseline"] == "new_in_known_net"


def test_spray_rule():
    b = case("spray")["finished"]
    assert row(b, "198.51.100.30")["aggressiveness"] == "spray"        # 24 paths a minute
    assert row(b, "198.51.100.31")["aggressiveness"] == "spray"        # 3 hosts
    assert row(b, "198.51.100.31")["paths_per_min"] < 10
    assert row(b, "198.51.100.32")["aggressiveness"] == "focused"      # 49 paths
    assert b["totals"]["aggressiveness"] == {"spray": 2, "focused": 1}


def test_detection_mode_targeted():
    b = case("detection_mode_targeted")["finished"]
    r = row(b, A)
    assert r["waf"]["block"] == 0 and r["waf"]["detect"] == 12
    assert r["first_malicious"] == T0 + 40 and r["time_to_block_s"] is None
    assert b["totals"]["signins"]["ips_without_web"] is None      # targeted: extras unfiltered
    assert b["totals"]["signins"]["ips"] == 2


def test_aggregates_from_before_the_change():
    b = case("pre_change_aggregates")["finished"]
    r = row(b, A)
    assert r["waf"]["block"] == 7
    assert r["time_to_block_s"] is None and r["success_after_block"] == 0
    assert r["attribution"]["direct"] == 12
    assert r["attacks"][0]["mitre"] == ["T1595.002", "T1595.003"]


def test_thin_only_and_no_window():
    b = case("thin_only")["finished"]
    assert (b["unit"], b["t0"], b["buckets"]) == ("day", 0.0, 0)
    assert b["rows"] == [] and b["compare"] is None and b["series"]["ips"] == []
    assert b["totals"]["ips"] == 1 and b["totals"]["thin_ips"] == 1
    assert b["other"]["ips"] == 1 and b["other"]["requests"] == 2


def test_geo_when_enrichment_is_on():
    b = case("geo")["finished"]
    assert b["geo"] == {"asn": [["AS64500", 2, 1]], "country": [["DE", 1, 1], ["US", 1, 0]]}
    assert row(b, A)["asn"] == "AS64500" and row(b, A)["country"] == "DE"   # tie: code point


def test_finish_is_idempotent():
    for c in ir.ipstats_cases():
        out = ipstats.run_case(c)
        rep = {"anomalies": (c.get("report") or {}).get("anomalies", []),
               "ips": json.loads(json.dumps(out["finished"]))}
        ipstats.finish(rep)
        assert rep["ips"] == out["finished"], c["name"]


def test_vectors_are_current():
    want = json.loads((Path(__file__).parent / "fixtures" / "ir" / "vectors.json")
                      .read_text(encoding="utf-8"))["ipstats"]
    assert want == json.loads(json.dumps(ir.ipstats_vectors()))


# ============================================================ SessionAcc counters on requests

def _waf(blocked: bool, mode: str = "prevention", action: str = "block") -> WafVerdict:
    return WafVerdict(rules=("942100",), groups=("SQLI",), actions=(action,), final_action=action,
                      mode=mode, blocked=blocked, matched=True, bot="", challenge="", custom=(),
                      match_vars=())


def _afd(i: int, ts: float, **kw) -> WebRequest:
    d = dict(id=f"afd|{i}", category="afd", ts=ts, resource="contoso-fd",
             host="www.contoso.test", method="GET", path=f"/p{i}", route=f"/p{i}", status=200,
             ua="Mozilla/5.0", ua_family="Chrome", client_ip=A, socket_ip=A)
    d.update(kw)
    return WebRequest(**d)


def _aggs(reqs, cfg) -> dict[str, SessionAgg]:
    return {s.entity: s for s in (x.finish(cfg) for x in sessionize(reqs, cfg, acc_factory(cfg)))}


def test_acc_first_block_and_successes_after_it():
    cfg = Config(min_events_ip=1)
    reqs = [_afd(0, T0, status=200),
            _afd(1, T0 + 1, status=403, waf=_waf(True)),
            _afd(2, T0 + 2, status=200),
            _afd(3, T0 + 3, status=302),
            _afd(4, T0 + 4, status=403, waf=_waf(True)),
            _afd(5, T0 + 5, status=404),
            _afd(6, T0 + 6, status=200, waf=_waf(True)),    # blocked: never a success
            _afd(7, T0 + 7, status=200, waf=_waf(False, "detection"))]  # detection: a success
    a = _aggs(reqs, cfg)[f"ip:{A}"]
    assert a.first_block == T0 + 1 and a.ok_after_block == 3 and a.forwarded == 0
    assert a.waf_actions == {"block": 4}
    assert sum(e.waf_blocked for e in a.edges) == 3       # the detection-mode one did not block


def test_acc_forwarded_and_spoofed():
    cfg = Config(min_events_ip=1, trusted_proxies=[PROXY + "/32"])
    reqs = [_afd(0, T0),                                       # direct
            _afd(1, T0 + 1, socket_ip=PROXY),                  # behind a trusted proxy
            _afd(2, T0 + 2, socket_ip=""),                     # no socket IP
            _afd(3, T0 + 3, flags=FLAG_BIT["xff_spoof"], client_ip="10.1.1.1"),  # spoofed claim
            WebRequest(id="apim|1", category="apim", ts=T0 + 4, resource="contoso-apim",
                       host="api.contoso.test", method="GET", path="/orders", route="/orders",
                       status=200, client_ip="198.51.100.200", xff=A),   # trusted XFF hop
            WebRequest(id="app|1", category="app", ts=T0 + 5, resource="contoso-web",
                       host="contoso-web.azurewebsites.net", method="GET", path="/", route="/",
                       status=200, client_ip=A)]                          # direct to origin
    ents = [v.entity for r in reqs for v in views(r, cfg)]
    assert ents.count(f"ip:{A}") == 6 and "ip:10.1.1.1" not in ents      # never a claimed row
    a = _aggs(reqs, cfg)[f"ip:{A}"]
    assert a.requests == 6 and a.forwarded == 3
    assert a.xff.get("spoofed") == 1


def test_thin_tallies_from_the_sessionizer():
    cfg = Config(min_events_ip=3)
    tally: dict = {}
    sz = Sessionizer(cfg, acc_factory(cfg), on_drop=lambda acc: ipstats.thin_add(tally, acc))
    reqs = [_afd(0, T0 + 10, bytes_in=5, bytes_out=7, waf=_waf(True), status=403),
            _afd(1, T0 + 1210, socket_ip=""),                 # forwarded, same session
            _afd(2, T0 + 9000)]                               # a second thin session
    kept = []
    for r in reqs:
        for v in views(r, cfg):
            kept.extend(sz.feed(v, r))
    kept.extend(sz.close())
    assert kept == []
    (addr, t), = ipstats.thin_records(tally)
    assert addr == A
    h, d = math.floor(T0 / 3600), math.floor(T0 / 86400)
    assert t == [2, 3, T0 + 10, T0 + 9000, 5, 7, 1, 1, 1200.0, [[h, 2], [h + 2, 1]], [[d, 3]],
                 None, []]                          # no CISA hit, no resource id (T_RID)


# =============================================================================== sign-ins

def _signin(i: int, ip: str, ok: bool, ts: float):
    from webprint.extras import ExtraEvent
    return ExtraEvent(f"s{i}", "aad_signin", "signin_ok" if ok else "signin_failed", ts, ip,
                      "upn:a@contoso.test", "", "portal", "", "" if ok else "50126", ok)


def test_signin_tally_counts_every_episode():
    from webprint.extras import reduce_events
    evs = [_signin(0, "198.51.100.1", False, T0), _signin(1, "198.51.100.1", True, T0 + 5),
           _signin(2, "", False, T0), _signin(3, "2001:db8::9", False, T0 + 1),
           _signin(4, "198.51.100.1", False, T0 + 86400)]          # a second episode
    si: dict = {}
    eps = reduce_events(evs, Config(), Counter(), signins=si)
    assert eps == []                    # none qualifies, every episode is still tallied
    assert si == {"198.51.100.1": [2, 1], "2001:db8::9": [1, 0]}
    assert ipstats.signins_from_episodes(
        [{"source": "aad_signin", "key": "x:aad_signin|198.51.100.1", "fail": 2, "ok": 1},
         {"source": "kv", "key": "x:kv|v|a|198.51.100.1", "fail": 0, "ok": 9}]) == \
        {"198.51.100.1": [2, 1]}


def test_signin_tally_cap(tmp_path, monkeypatch):
    from webprint import parallel
    monkeypatch.setattr(ipstats, "SIGNIN_IPS_MAX", 2)
    monkeypatch.setattr(parallel, "extras_task", lambda a: ([], Counter(), {
        "10.0.0.1": [1, 0], "10.0.0.2": [5, 0], "10.0.0.3": [1, 0], "10.0.0.4": [0, 3]}, None))
    (tmp_path / "x" / "00000").mkdir(parents=True)
    si: dict = {}
    _eps, st = parallel.reduce_extras(tmp_path, Config(partitions=1), 1, si)
    assert si == {"10.0.0.2": [5, 0], "10.0.0.4": [0, 3]}
    assert st["ips_signin_truncated"] == 2


# ======================================================================= the synthetic estate

ATTACKERS = ("203.0.113.150", "198.51.100.160", "198.51.100.23", "203.0.113.88",
             "192.0.2.150")


def _drop_waf(src: Path, dst: Path) -> None:
    with open(src, encoding="utf-8") as fi, open(dst, "w", encoding="utf-8") as fo:
        for line in fi:
            d = json.loads(line)
            recs = d.get("records") if isinstance(d, dict) else d
            if isinstance(recs, list):
                recs[:] = [r for r in recs if not (isinstance(r, dict) and "WebApplicationFirewall"
                                                   in str(r.get("category", "")))]
                if not recs:
                    continue
            fo.write(json.dumps(d) + "\n")


@pytest.fixture(scope="module")
def estate(tmp_path_factory):
    from webprint import synth
    from webprint.analyst import analyse_all
    from webprint.cli import main
    from webprint.engine import State, aggs_from_paths, detect
    d = tmp_path_factory.mktemp("ipstats")
    synth.generate(d, seed=7, days=4)
    state = d / "state"
    assert main(["baseline", str(d / "baseline.jsonl"), str(d / "baseline_extras.jsonl"),
                 "--state", str(state), "--config", str(d / "config.json"), "--workers", "1"]) == 0
    assert main(["tune", "--state", str(state), "--apply"]) == 0
    live = [d / "live.jsonl", d / "live_extras.jsonl"]

    def run(paths=live, target=None, workers=1, analyse=True):
        st = State.load(state)
        st.cfg.workers = workers
        with aggs_from_paths(paths, st.cfg, target=target) as r:
            rep = detect(r, st, pattern_readonly=True)
        if analyse:
            analyse_all(rep, "heuristic", None, campaign_min_keys=st.cfg.campaign_min_keys)
        return rep

    full = run()
    exp = json.loads((d / "expected.json").read_text())
    sc = next(x for x in exp["scenarios"] if x["name"] == "credential_stuffing_cluster")
    flagged = {a["entity"] for a in full["anomalies"]}
    stuffing = next(e for e in sc["planted"] if e in flagged)[3:]
    return {"dir": d, "state": state, "live": live, "run": run, "full": full,
            "stuffing": stuffing}


def test_estate_attackers(estate):
    b = estate["full"]["ips"]
    rows = {r["ip"]: r for r in b["rows"]}
    for ip in ATTACKERS + (estate["stuffing"],):
        assert ip in rows, ip
        r = rows[ip]
        assert r["anomalies"] >= 1 and r["verdict"] == "likely_malicious", ip
        assert r["time_to_detect_s"] is not None and r["time_to_detect_s"] >= 0
    artex = rows["203.0.113.150"]
    assert artex["aggressiveness"] == "spray" and artex["full_chain"] is True
    assert artex["devices"] == ["web-iis01"]
    assert artex["signins"]["failed"] > 0
    assert artex["waf"]["block"] > 0 and artex["success_after_block"] > 0
    assert artex["time_to_block_s"] is not None and artex["time_to_block_s"] > 0
    assert {"credential_attack", "foothold", "credential_access", "cloud_recon"} <= \
        set(artex["stages"])
    # the behavioural pattern stays the attack; the CISA indicator match is the row's cisa
    assert artex["attacks"][0]["id"] == "agentic_attack"
    assert artex["cisa"] is not None and artex["cisa"]["strength"] == "strong"
    assert {"T1190", "T1110"} <= set(artex["mitre"])
    assert artex["attribution"]["forwarded"] > 0                      # APIM via its XFF hop
    assert rows["198.51.100.23"]["aggressiveness"] == "spray"
    assert rows["198.51.100.23"]["time_to_block_s"] is not None      # the scanner is blocked
    bola = rows["203.0.113.88"]
    assert bola["aggressiveness"] == "focused" and bola["time_to_block_s"] is None
    assert bola["bytes_out"] > 10_000_000
    ob = rows["192.0.2.150"]
    assert ob["direct_to_origin"] is True and ob["status"]["2xx"] == ob["requests"]
    assert ob["waf"]["block"] == 0 and ob["time_to_block_s"] is None
    st = rows[estate["stuffing"]]
    assert st["attacks"][0]["id"] == "credential_stuffing" and st["time_to_block_s"] is None
    # the most dangerous first
    assert b["rows"][0]["max_risk"] == max(r["max_risk"] or -1 for r in b["rows"])
    t = b["totals"]
    assert t["ips"] == t["thin_ips"] + b["rows_total"]
    assert t["likely_malicious"] >= 6 and t["verdicts_complete"] is True
    assert sum(b["series"]["requests"]) == t["requests"]
    assert sum(t["baseline"].values()) == b["rows_total"]
    assert b["data"] == {"waf": True, "signin": True, "defender": True, "cisa": True}
    assert t["signins"]["ips"] >= 1
    assert estate["full"]["requests"] >= t["requests"] - t["thin_requests"]


def test_estate_workers_do_not_change_the_block(estate):
    one = estate["full"]["ips"]
    four = estate["run"](workers=4)["ips"]
    assert ir.canonical(one) == ir.canonical(four)


def test_estate_finish_idempotent(estate):
    from webprint.analyst import analyse_all
    rep = json.loads(json.dumps(estate["full"]))
    before = ir.canonical(rep["ips"])
    ipstats.finish(rep)
    assert ir.canonical(rep["ips"]) == before
    analyse_all(rep, "heuristic")
    assert ir.canonical(rep["ips"]) == before


@pytest.mark.parametrize("ip", ATTACKERS + ("stuffing",))
def test_estate_targeted_rows_equal_the_full_run(estate, ip):
    from webprint.target import PARTIAL, Target
    ip = estate.get(ip, ip)
    full = {r["ip"]: r for r in estate["full"]["ips"]["rows"]}[ip]
    rep = estate["run"](target=Target.parse([ip]))
    assert "ips_population" in rep["target"]["partial"] and "ips_population" in PARTIAL
    b = rep["ips"]
    assert [r["ip"] for r in b["rows"]] == [ip]
    (r,) = b["rows"]
    # the window (and so the bucket indices) is the target's own; campaign-linked fields and
    # pattern scores are partial (splunk/DESIGN.md 23.7)
    skip = {"buckets", "campaigns", "devices", "full_chain", "attacks", "stages", "mitre",
            "types", "max_risk", "verdict", "max_severity"}
    for k in full:
        if k not in skip:
            assert r[k] == full[k], (ip, k)
    assert r["verdict"] == full["verdict"]
    assert b["totals"]["signins"] is None or b["totals"]["signins"]["ips_without_web"] is None


def test_estate_without_extras_or_waf(estate, tmp_path):
    nox = estate["run"](paths=estate["live"][:1])["ips"]
    assert nox["data"]["signin"] is False and nox["data"]["defender"] is False
    assert nox["totals"]["signins"] is None
    assert all(r["signins"] is None and r["devices"] == [] for r in nox["rows"])
    nowaf = tmp_path / "live_nowaf.jsonl"
    _drop_waf(estate["live"][0], nowaf)
    b = estate["run"](paths=[nowaf])["ips"]
    assert b["data"]["waf"] is False
    assert b["totals"]["blocked_requests"] == 0 and b["totals"]["waf_detect"] == 0
    assert all(r["time_to_block_s"] is None for r in b["rows"])


def test_estate_aggregate_files_from_before_the_change(estate, tmp_path):
    from webprint.cli import main
    agg = tmp_path / "aggs.jsonl.gz"
    assert main(["export", str(estate["live"][0]), "--config", str(estate["dir"] / "config.json"),
                 "--out", str(agg)]) == 0
    old = tmp_path / "old.jsonl"
    with gzip.open(agg, "rt", encoding="utf-8") as fi, open(old, "w", encoding="utf-8") as fo:
        fo.write(fi.readline())                        # the header line, as written
        for line in fi:
            d = json.loads(line)
            for k in ("first_block", "ok_after_block", "forwarded", "resource_ids"):
                d.pop(k, None)
            fo.write(json.dumps(d, separators=(",", ":")) + "\n")
    b = estate["run"](paths=[old])["ips"]
    assert b["totals"]["thin_ips"] == 0                      # aggregate files carry no tallies
    assert b["totals"]["success_after_block"] == 0
    assert b["totals"]["attribution"]["forwarded"] == 0
    assert all(r["time_to_block_s"] is None for r in b["rows"])
    assert any(r["waf"]["block"] > 0 for r in b["rows"])
    assert b["totals"]["resources"]["total"] == 0 and all(r["resources"] == [] for r in b["rows"])


def test_text_report_prints_top_threat_ips(estate, capsys):
    from webprint.cli import _print_report
    _print_report(estate["full"])
    out = capsys.readouterr().out
    assert "Top threat IPs" in out and "203.0.113.150" in out.split("Top threat IPs", 1)[1]


def test_ipv6_text_forms_are_separate_rows_with_one_net():
    """splunk/DESIGN.md 23.8: rows key on the address text; two spellings of one IPv6 address
    stay two rows (the known gap targeting shares), with the same normalised /64."""
    c = {"name": "v6", "window": [T0, T0 + 100],
         "aggs": [ir._ipagg("ip:2001:db8::1", T0, T0 + 10, 3, [ir._ok_edge("x.test", 3)]),
                  ir._ipagg("ip:2001:DB8::1", T0 + 1, T0 + 11, 4, [ir._ok_edge("x.test", 4)])],
         "profiles": ["ip:2001:db8::7"]}
    f = ipstats.run_case(c)["finished"]
    rows = {r["ip"]: r for r in f["rows"]}
    assert set(rows) == {"2001:db8::1", "2001:DB8::1"}
    assert {r["net"] for r in rows.values()} == {"2001:db8::/64"}
    assert all(r["baseline"] == "new_in_known_net" for r in rows.values())
    assert [r["ip"] for r in f["rows"]] == ["2001:DB8::1", "2001:db8::1"]   # by requests
