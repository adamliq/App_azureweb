"""target.py and targeted runs (DESIGN.md section 24, splunk/DESIGN.md section 22).

The grammar and its error codes; which views a target keeps, and why a forged client IP or a
spoofed X-Forwarded-For can neither pull another client's requests in nor push the target's
out; the emission counters; and targeted detects on the synthetic estate against the full run
(per-session results equal, population results not evaluated, the ARTEX chain complete, the
state never changed, the SPL superset of the rows giving the same report).
"""
from __future__ import annotations

import hashlib
import json
from collections import Counter
from pathlib import Path

import pytest

from webprint import ir, parallel
from webprint.config import Config
from webprint.correlate import premark
from webprint.parser import WebRequest
from webprint.route import FLAG_BIT
from webprint.sessionize import View, views
from webprint.target import (
    MAX_TARGETS,
    NOT_EVALUATED,
    PARTIAL,
    SEARCH_MIN_PREFIX,
    WITHOUT_BASELINE,
    Target,
    TargetError,
    parse_targets,
    split_items,
)

T0 = 1_797_206_400.0          # 2026-12-14T00:00:00Z
AFD_EGRESS = "147.243.10.20"  # in the default afd_backend
PROXY = "192.0.2.10"
TGT = "203.0.113.150"
OTHER = "198.51.100.7"
B_XFF = FLAG_BIT["xff_spoof"]


# ================================================================================ grammar

@pytest.mark.parametrize("items,cidrs", [
    (["203.0.113.150"], ["203.0.113.150/32"]),
    (["203.0.113.7/24"], ["203.0.113.0/24"]),
    ([" 203.0.113.150/20 "], ["203.0.112.0/20"]),
    (["203.0.0.0/16"], ["203.0.0.0/16"]),
    (["2001:DB8:0005:0000:0000:0000:0000:0096"], ["2001:db8:5::96/128"]),
    (["2001:db8:5::96/64"], ["2001:db8:5::/64"]),
    (["2001:db8:5::/48"], ["2001:db8:5::/48"]),
    (["1:2:3:4:5:6:7::"], ["1:2:3:4:5:6:7:0/128"]),
    (["::fffe:0102:0304"], ["::fffe:102:304/128"]),   # ::ffff: (mapped) is refused
    (["1.2.3.4/032"], ["1.2.3.4/32"]),
    (["2001:db8::1", "9.9.9.9", "1.2.3.0/24", "1.2.3.4", "1.2.3.4/32"],
     ["1.2.3.0/24", "1.2.3.4/32", "9.9.9.9/32", "2001:db8::1/128"]),
])
def test_parse_valid_and_normalised(items, cidrs):
    got, query, errors = parse_targets(items)
    assert errors == [] and got == cidrs
    assert query == [x.strip() for x in items]


@pytest.mark.parametrize("item,code", [
    ("1" * 50, "too_long"),
    ("1.2.3.4:443", "address"), ("[2001:db8::1]", "chars"), ("fe80::1%eth0", "chars"),
    ("1.2.3.4 5", "chars"), ("1.2.3.4\u00e9", "chars"), ("x", "chars"),
    ("::1.2.3.4", "address"),                          # embedded dotted quad, not mapped
    # IPv4-mapped IPv6, any spelling (review F1): the dotted normal form would fail the SPL check
    ("::ffff:1.2.3.4", "mapped"), ("::ffff:102:304", "mapped"),
    ("0:0:0:0:0:ffff:cb00:7196", "mapped"), ("::FFFF:CB00:7196/120", "mapped"),
    ("::ffff:0:0/96", "mapped"), ("0:0:0:0:0:ffff:203.0.113.150", "mapped"),
    ("01.2.3.4", "address"), ("1.2.3.256", "address"), ("1.2.3", "address"),
    ("1::2::3", "address"), (":::", "address"), ("12345::", "address"),
    ("1:2:3:4:5:6:7:8:9", "address"), (":1:2:3:4:5:6:7", "address"), ("/24", "address"),
    ("1.2.3.4/", "prefix"), ("1.2.3.4/33", "prefix"), ("1.2.3.4/0024", "prefix"),
    ("1.2.3.4/2a", "prefix"), ("1.2.3.4/24/24", "prefix"), ("2001:db8::/129", "prefix"),
    ("203.0.0.0/15", "too_broad"), ("0.0.0.0/0", "too_broad"), ("2001:db8::/47", "too_broad"),
])
def test_parse_error_codes(item, code):
    cidrs, query, errors = parse_targets([item])
    assert cidrs == [] and query == [item.strip()]
    assert errors == [{"item": item.strip(), "code": code}]
    with pytest.raises(TargetError) as e:
        Target.parse([item])
    assert e.value.errors == errors


def test_empty_duplicates_and_too_many():
    assert parse_targets([]) == ([], [], [{"item": "", "code": "empty"}])
    assert parse_targets(["", "  "]) == ([], [], [{"item": "", "code": "empty"}])
    assert parse_targets(["1.2.3.4", "1.2.3.4/32"])[0] == ["1.2.3.4/32"]
    items = [f"10.{i}.0.0/16" for i in range(MAX_TARGETS)]
    assert parse_targets(items)[2] == []
    cidrs, _q, errors = parse_targets(items + ["10.0.0.0/16", "10.99.0.0/16", "10.98.0.0/16"])
    assert len(cidrs) == MAX_TARGETS and errors == [{"item": "10.99.0.0/16", "code": "too_many"}]


def test_search_prefix_and_split():
    assert parse_targets(["10.0.0.0/8"], SEARCH_MIN_PREFIX) == (["10.0.0.0/8"], ["10.0.0.0/8"], [])
    assert parse_targets(["10.0.0.0/7"], SEARCH_MIN_PREFIX)[2][0]["code"] == "too_broad"
    assert parse_targets(["2001:db8::/32"], SEARCH_MIN_PREFIX)[0] == ["2001:db8::/32"]
    assert split_items(" 1.2.3.4,,5.6.7.8\n2001:db8::1\t") == ["1.2.3.4", "5.6.7.8", "2001:db8::1"]
    assert split_items("") == [] and split_items(",, ") == []
    assert Target.parse("203.0.113.150, 198.51.100.0/24").cidrs == ("198.51.100.0/24",
                                                                    "203.0.113.150/32")


def test_payload_round_trip_and_report():
    t = Target.parse(["203.0.113.150"], (T0, T0 + 86400))
    assert t.payload() == {"cidrs": ["203.0.113.150/32"], "query": ["203.0.113.150"],
                           "window": [T0, T0 + 86400]}
    assert Target.from_payload(t.payload()) == t

    class L:
        def __init__(self, entity, kind):
            self.entity, self.kind = entity, kind

    rep = t.report(Counter(target_requests=5, target_other_requests=7),
                   [L("ip:203.0.113.150", "ip"), L("net:203.0.113.0/24", "net"),
                    L("net:203.0.113.0/24", "net")])
    assert rep == {"version": 1, "query": ["203.0.113.150"], "cidrs": ["203.0.113.150/32"],
                   "window": {"start": "2026-12-14T00:00:00Z", "end": "2026-12-15T00:00:00Z"},
                   "requests": 5, "other_requests": 7, "claimed_requests": 0, "sessions": 3,
                   "nets": ["net:203.0.113.0/24"], "not_evaluated": list(NOT_EVALUATED),
                   "partial": list(PARTIAL), "baseline": "used", "without_baseline": []}
    assert Target.parse(["1.2.3.4"]).report({}, [])["window"] is None
    cold = t.report({}, [], baseline=False)
    assert cold["baseline"] == "none" and cold["without_baseline"] == list(WITHOUT_BASELINE)
    assert list(cold)[-2:] == ["baseline", "without_baseline"]
    assert WITHOUT_BASELINE == ("outlier", "seen_before", "novelty", "rarity", "origin_bypass",
                                "motif_novelty", "extras_novelty", "learned_prototypes",
                                "archetype", "campaign_history", "completeness_baseline")


# ============================================================================= keep rules

def cfg_(**kw) -> Config:
    base = dict(min_events_ip=1, trusted_proxies=[PROXY + "/32"])
    base.update(kw)
    return Config(**base)


def req(**kw) -> WebRequest:
    d = dict(id="afd|r1", category="afd", ts=T0, resource="contoso-fd", host="www.contoso.test",
             method="GET", path="/", route="/", status=200, ua="Mozilla/5.0",
             ua_family="Chrome", client_ip=OTHER, socket_ip=OTHER)
    d.update(kw)
    return WebRequest(**d)


def apim(**kw) -> WebRequest:
    d = dict(id="apim|c1", category="apim", ts=T0, resource="contoso-apim",
             host="api.contoso.test", method="GET", path="/orders", route="/orders",
             status=200, client_ip=OTHER, socket_ip="")
    d.update(kw)
    return WebRequest(**d)


def app(**kw) -> WebRequest:
    d = dict(id="app|1", category="app", ts=T0, resource="contoso-web", host="www.contoso.test",
             method="GET", path="/", route="/", status=200, client_ip=TGT)
    d.update(kw)
    return WebRequest(**d)


def kept(r: WebRequest, cfg: Config, target: str = TGT) -> tuple[list[str], bool]:
    t = Target.parse([target])
    r = premark(r, cfg)
    ents = [v.entity for v in views(r, cfg) if t.keep(v)]
    return ents, (not ents and t.claims(r))     # claims count only requests not kept


def test_front_door_socket_ip_decides():
    cfg = cfg_()
    # the target behind no proxy, with a forged clientIp header: still the target
    assert kept(req(socket_ip=TGT, client_ip="192.0.2.99"), cfg) == ([f"ip:{TGT}"], False)
    # another client forging clientIp=<target>: not pulled in, counted as a claim
    assert kept(req(socket_ip=OTHER, client_ip=TGT), cfg) == ([], True)
    # behind a trusted proxy the clientIp is believed
    assert kept(req(socket_ip=PROXY, client_ip=TGT), cfg) == ([f"ip:{TGT}"], False)
    assert kept(req(socket_ip=PROXY, client_ip=OTHER), cfg) == ([], False)


def test_apim_x_forwarded_for_trust():
    cfg = cfg_()
    # via Front Door: the trusted right-most hop is the client
    assert kept(apim(client_ip=AFD_EGRESS, xff=f"{TGT}, {AFD_EGRESS}"), cfg)[0] == [f"ip:{TGT}"]
    # a direct caller claiming to be the target: B_XFF, not kept, a claim
    r = premark(apim(client_ip=OTHER, xff=TGT), cfg)
    assert r.flags & B_XFF
    assert kept(apim(client_ip=OTHER, xff=TGT), cfg) == ([], True)
    # the target calling directly with a spoofed header naming someone else: still the target
    assert kept(apim(client_ip=TGT, xff=OTHER), cfg) == ([f"ip:{TGT}"], False)
    # a subscription key: the key view is dropped, the ip copy kept
    ents, _ = kept(apim(client_ip=TGT, subscription="partner-acme"), cfg)
    assert ents == [f"ip:{TGT}"]


def test_app_service_rows():
    cfg = cfg_()
    assert kept(app(client_ip=TGT), cfg) == ([f"ip:{TGT}"], False)     # origin bypass
    ents, claim = kept(app(client_ip=AFD_EGRESS), cfg)                  # behind Front Door
    assert ents == [] and not claim
    assert kept(app(client_ip=OTHER, user="alice"), cfg) == ([], False)


def test_ip_ua_entities_and_nets():
    cfg = cfg_(entity_mode="ip+ua")
    assert kept(req(socket_ip=TGT, client_ip=TGT), cfg)[0] == [f"ip:{TGT}|Chrome"]
    t = Target.parse(["203.0.113.0/24", "2001:db8:5::/64"])
    v = lambda e: View(e.split(":", 1)[0], e, e)
    assert t.keep(v("net:203.0.113.0/24"))
    assert not t.keep(v("net:203.0.112.0/23"))          # wider than the target
    assert t.keep(v("net:2001:db8:5::/64")) and not t.keep(v("net:2001:db8::/48"))
    assert not t.keep(v("net:AS13335")) and not t.keep(v("net:garbage"))
    assert t.keep(v("ip:2001:db8:5::96")) and t.keep(v("ip:2001:db8:5:0:ffff::1|Chrome"))
    assert not t.keep(v("ip:2001:db8:6::1"))
    for e in ("key:contoso-apim/partner-acme", "user:contoso-apim/203.0.113.150",
              "origin:app/contoso-web"):
        assert not t.keep(v(e)) and not t.keep_entity(e)
    assert Target.parse(["203.0.113.150"]).contains("203.0.113.150:443")
    assert Target.parse(["2001:db8:5::96"]).contains("[2001:db8:5::96]:443")


class _Sp:
    def __init__(self):
        self.recs = []

    def add(self, stage, part, rec):
        self.recs.append(rec)


def test_emit_views_filter_and_counters():
    cfg = cfg_()
    t = Target.parse([TGT])
    st: Counter = Counter()
    sp = _Sp()
    r = premark(apim(client_ip=TGT, subscription="partner-acme"), cfg)
    vs = views(r, cfg)
    assert [v.kind for v in vs] == ["key", "ip"]
    parallel._emit_views(sp, r, (0, 0, 0), cfg, vs, t, st)
    assert [x[1] for x in sp.recs] == [f"ip:{TGT}"]
    # primary flag and peers unfiltered
    assert sp.recs[0][6][5] is False and sp.recs[0][6][4] == ("key:contoso-apim/partner-acme",)
    parallel._emit_views(sp, premark(req(socket_ip=OTHER, client_ip=TGT), cfg), (0, 0, 1), cfg,
                         None, t, st)
    parallel._emit_views(sp, premark(req(), cfg), (0, 0, 2), cfg, None, t, st)
    assert len(sp.recs) == 1
    # the telemetry counters (f_*, classification stage 3) count the kept request only
    assert st.pop("f_requests") == 1 and st.pop("f_ua", 0) <= 1
    assert {k: v for k, v in st.items() if not k.startswith("f_")} == st
    assert st == Counter(target_requests=1, target_other_requests=2, target_claimed_requests=1)
    sp2 = _Sp()
    parallel._emit_views(sp2, r, (0, 0, 0), cfg, vs)         # untargeted: every view
    assert len(sp2.recs) == 2


def test_baseline_purpose_refuses_a_target(tmp_path):
    with pytest.raises(ValueError):
        parallel.run_plan([], Config(), tmp_path, purpose="baseline", target=Target.parse([TGT]))


# =================================================================== the synthetic estate

# the credential-stuffing cluster's addresses depend on the estate's length: its member is
# taken from expected.json ("stuffing")
ATTACKERS = ("203.0.113.150", "198.51.100.160", "198.51.100.23", "203.0.113.88", "192.0.2.150",
             "stuffing")


def _state_digest(d: Path) -> str:
    h = hashlib.sha256()
    for p in sorted(d.rglob("*")):
        if p.is_file():
            h.update(str(p.relative_to(d)).encode() + b"\0" + p.read_bytes())
    return h.hexdigest()


@pytest.fixture(scope="module")
def estate(tmp_path_factory):
    from webprint import synth
    from webprint.analyst import analyse_all
    from webprint.cli import main
    from webprint.engine import State, aggs_from_paths, detect
    d = tmp_path_factory.mktemp("target")
    synth.generate(d, seed=7, days=4)
    state = d / "state"
    assert main(["baseline", str(d / "baseline.jsonl"), str(d / "baseline_extras.jsonl"),
                 "--state", str(state), "--config", str(d / "config.json"), "--workers", "1"]) == 0
    assert main(["tune", "--state", str(state), "--apply"]) == 0
    live = [d / "live.jsonl", d / "live_extras.jsonl"]

    def run(target=None, paths=live, learn=False):
        st = State.load(state)
        st.cfg.workers = 1
        with aggs_from_paths(paths, st.cfg, target=target) as r:
            rep = detect(r, st, detail=True, learn=learn)
        analyse_all(rep, "heuristic", None, campaign_min_keys=st.cfg.campaign_min_keys)
        return rep

    full = run()
    exp = json.loads((d / "expected.json").read_text())
    sc = next(x for x in exp["scenarios"] if x["name"] == "credential_stuffing_cluster")
    flagged = {a["entity"] for a in full["anomalies"]}
    stuffing = next(e for e in sc["planted"] if e in flagged)[3:]
    return {"dir": d, "state": state, "live": live, "run": run, "full": full,
            "stuffing": stuffing}


def _verdict(a):
    return (a.get("analysis") or {}).get("verdict")


# rarity against the live batch (batch_popularity, partial in a targeted run)
BATCH_SIGNALS = ("rare_route", "rare_ua")


def kinds(a: dict) -> list[str]:
    return [s["kind"] for s in a["signals"] if s["kind"] not in BATCH_SIGNALS]


@pytest.mark.parametrize("ip", ATTACKERS)
def test_targeted_sessions_equal_the_full_run(estate, ip):
    full = estate["full"]
    ip = estate.get(ip, ip)
    rep = estate["run"](Target.parse([ip]))
    tg = rep["target"]
    assert tg["cidrs"] == [f"{ip}/32"] and tg["query"] == [ip] and tg["window"] is None
    assert tg["requests"] > 0 and tg["other_requests"] > 0 and tg["sessions"] >= 1
    assert tg["not_evaluated"] == list(NOT_EVALUATED) and tg["partial"] == list(PARTIAL)
    assert rep["clusters"] == [] and rep["archetypes"] == [] and rep["emerging"] == []
    assert rep["vanished"] == [] and rep["drift"] == {"jsd": 0.0, "top": []}
    assert "target" not in full and "target_requests" not in full["parse_stats"]
    ents = {r["entity"] for r in rep["results"]}
    assert ents == {f"ip:{ip}"}
    fa = {a["session_id"]: a for a in full["anomalies"]}
    assert rep["anomalies"], ip
    for a in rep["anomalies"]:
        f = fa[a["session_id"]]
        assert "CLUSTER" not in a["types"]
        assert [t for t in a["types"] if t not in ("CLUSTER", "CAMPAIGN")] == \
               [t for t in f["types"] if t not in ("CLUSTER", "CAMPAIGN")]
        # the live batch's route and user-agent popularity is partial (batch_popularity): it
        # holds the target's sessions only, so a client family other live clients share can
        # read as rare ("Rare client software"), which moves a score a little
        assert a["nn_score"] == pytest.approx(f["nn_score"], abs=0.01)
        assert a["features"] == f["features"] and a["stages"] == f["stages"]
        assert kinds(a) == kinds(f)
        assert [m["id"] for m in a["matched_patterns"][:1]] == \
               [m["id"] for m in f["matched_patterns"][:1]]
        assert _verdict(a) == _verdict(f) == "likely_malicious"
        assert a["archetype"] is None or "status" not in a["archetype"]
    fr = {r["session_id"]: r for r in full["results"]}
    for r in rep["results"]:
        assert r["nn_score"] == pytest.approx(fr[r["session_id"]]["nn_score"], abs=0.01)


def test_artex_full_chain(estate):
    rep = estate["run"](Target.parse(["203.0.113.150"]))
    (a,) = [a for a in rep["anomalies"] if a["entity"] == "ip:203.0.113.150"]
    assert a["matched_patterns"][0]["id"] == "agentic_attack"
    assert _verdict(a) == "likely_malicious"
    c = a["campaign"]
    assert c["full_chain"] is True
    ev = {f"{e['stage']}/{e['source']}/{e['join']}" for e in c["kill_chain"]["events"]}
    assert {"credential_attack/aad_signin/ip", "foothold/mde_proc/device",
            "credential_access/kv/ip", "privilege/aad_audit/ip", "cloud_recon/graph/ip"} <= ev
    camp = [x for x in rep["campaigns"] if x["id"] == c["id"]]
    assert camp and camp[0]["kill_chain"]["full_chain"] is True


def test_benign_ip_is_not_flagged(estate):
    full = estate["full"]
    flagged = {a["entity"] for a in full["anomalies"]}
    cands = sorted(r["entity"] for r in full["results"] if r["kind"] == "ip" and not r["types"]
                   and r["entity"] not in flagged and r["entity"].count(".") == 3
                   and not r["matched_patterns"][:1] or False)
    ip = cands[len(cands) // 2][3:]
    rep = estate["run"](Target.parse([ip]))
    assert rep["target"]["sessions"] >= 1
    assert not [a for a in rep["anomalies"] if _verdict(a) == "likely_malicious"]
    assert all(not r["types"] for r in rep["results"])


def test_targeted_range_keeps_the_net_session(estate):
    rep = estate["run"](Target.parse(["203.0.113.0/24"]))
    assert "net:203.0.113.0/24" in rep["target"]["nets"]
    assert {r["entity"] for r in rep["results"]} >= {"ip:203.0.113.150", "net:203.0.113.0/24"}
    assert all(r["entity"].startswith(("ip:203.0.113.", "net:203.0.113.0/24"))
               for r in rep["results"])


def test_targeted_run_never_learns(estate):
    from webprint.engine import State, aggs_from_paths, detect
    st = State.load(estate["state"])
    with aggs_from_paths(estate["live"][:1], st.cfg, target=Target.parse([TGT])) as r:
        with pytest.raises(ValueError, match="never learns"):
            detect(r, st, learn=True)


def test_cli_targeted_detect_never_changes_the_state(estate, tmp_path, capsys):
    from webprint.cli import main
    state = estate["state"]
    before = _state_digest(state)
    rp = tmp_path / "t.json"
    rc = main(["detect", *map(str, estate["live"]), "--state", str(state), "--report", str(rp),
               "--detail", "--target-ip", "203.0.113.150,192.0.2.150", "--workers", "2"])
    assert rc == 2                                       # anomalies found
    assert _state_digest(state) == before
    rep = json.loads(rp.read_text())
    assert rep["target"]["cidrs"] == ["192.0.2.150/32", "203.0.113.150/32"]
    assert {a["entity"] for a in rep["anomalies"]} == {"ip:192.0.2.150", "ip:203.0.113.150"}
    assert "Targeted: 192.0.2.150/32, 203.0.113.150/32" in capsys.readouterr().out
    # a pattern run that would otherwise save its state: still unchanged
    assert main(["detect", str(estate["live"][0]), "--state", str(state),
                 "--target-ip", "198.51.100.23"]) in (0, 2)
    assert _state_digest(state) == before


@pytest.mark.parametrize("args,msg", [
    (["--target-ip", "1.2.3.4:80"], "1.2.3.4:80"),
    (["--target-ip", "10.0.0.0/8"], "too broad"),
    (["--target-ip", "203.0.113.150", "--learn"], "never learns"),
])
def test_cli_refuses_bad_targets(estate, args, msg, capsys):
    from webprint.cli import EXIT_USAGE, main
    before = _state_digest(estate["state"])
    assert main(["detect", str(estate["live"][0]), "--state", str(estate["state"]), *args]) \
        == EXIT_USAGE
    assert msg in capsys.readouterr().err
    assert _state_digest(estate["state"]) == before


def test_spl_superset_gives_the_same_report(estate, tmp_path):
    """A targeted run on the full IR equals one on the rows target_row_keep keeps (what the
    targeted SPL fetches), except the counters of the rows that were not fetched."""
    from webprint.analyst import analyse_all
    from webprint.engine import State, aggs_from_paths, detect
    d = estate["dir"]
    full_ir = tmp_path / "live.wpir.csv"
    ir.project_files([d / "live.jsonl", d / "live_extras.jsonl"], full_ir)
    tg = Target.parse(["203.0.113.150", "192.0.2.150"])
    rows = list(ir.iter_rows([full_ir]))
    sub = [r for r in rows if ir.target_row_keep(r, tg.cidrs)]
    assert len(sub) < len(rows) / 5
    sub_ir = tmp_path / "sub.wpir.csv"
    ir.write_ir(sub, sub_ir)
    reps = []
    for p in (full_ir, sub_ir):
        recs = tmp_path / (p.stem + ".jsonl")
        ir.write_records([p], recs)
        st = State.load(estate["state"])
        st.cfg.workers = 1
        with aggs_from_paths([recs], st.cfg, target=tg) as r:
            rep = detect(r, st, detail=True)
        analyse_all(rep, "heuristic", None, campaign_min_keys=st.cfg.campaign_min_keys)
        rep.pop("parse_stats")
        reps.append((rep["target"].pop("other_requests"), ir.canonical(rep)))
    assert reps[0][0] > reps[1][0]
    assert reps[0][1] == reps[1][1]


def test_ipv6_target(estate, tmp_path):
    """The estate has no IPv6 clients: the ARTEX attacker is rewritten to 2001:db8:5::96."""
    d = estate["dir"]
    paths = []
    for p in estate["live"]:
        q = tmp_path / p.name
        q.write_text(p.read_text().replace("203.0.113.150", "2001:db8:5::96"))
        paths.append(q)
    rep = estate["run"](Target.parse(["2001:db8:5::/64"]), paths)
    assert rep["target"]["cidrs"] == ["2001:db8:5::/64"]
    (a,) = [a for a in rep["anomalies"] if a["entity"] == "ip:2001:db8:5::96"]
    assert _verdict(a) == "likely_malicious"
    assert a["matched_patterns"][0]["id"] == "agentic_attack"
    assert a["campaign"] and a["campaign"]["full_chain"] is True
    assert all(r["entity"] in ("ip:2001:db8:5::96", "net:2001:db8:5::/64")
               for r in rep["results"])
    assert d.exists()


def test_mapped_targets_never_reach_the_spl_builders():
    """Review F1: every CIDR the grammar accepts passes the SPL check; mapped ones are refused."""
    for items in (["::ffff:0:0/95"], ["::fffe:102:304"], ["1::ffff:102:304"], ["2001:db8::1"]):
        c = Target.parse(items).cidrs
        assert ir.target_census_search(list(c)) and ir.target_web_search(list(c))
    with pytest.raises(TargetError) as e:
        Target.parse(["::ffff:102:304"])
    assert e.value.errors == [{"item": "::ffff:102:304", "code": "mapped"}]
    # a net key in the mapped range is still read by covers_net (net keys skip the check)
    assert Target.parse(["::/48"]).covers_net("::ffff:102:300/120")


def test_ir_run_and_fetch_take_a_string_target(estate, tmp_path, monkeypatch):
    """Review F1: a plain string is split like the JS runIr, not into characters."""
    d = estate["dir"]
    b, bx = tmp_path / "b.wpir.csv", tmp_path / "bx.wpir.csv"
    l, lx = tmp_path / "l.wpir.csv", tmp_path / "lx.wpir.csv"
    ir.project_files([d / "baseline.jsonl", d / "baseline_extras.jsonl"], b, bx)
    ir.project_files([d / "live.jsonl", d / "live_extras.jsonl"], l, lx)
    cfg = json.loads((d / "config.json").read_text())
    res = ir.run(cfg=cfg, baseline=[b, bx], live=[l, lx], live_window=(T0, T0 + 86400),
                 target="203.0.113.150")
    assert res["report"]["target"]["cidrs"] == ["203.0.113.150/32"]
    assert res["report"]["target"]["query"] == ["203.0.113.150"]
    seen = []

    def fake(url, search, earliest, latest, **kw):
        seen.append(search)
        yield b"cat,f00\r\n~end,\r\n"

    monkeypatch.setattr(ir, "export_search", fake)
    ir.fetch("https://splunk:8089", 0, 3600, tmp_path / "f", auth="x",
             target="203.0.113.150, 198.51.100.23", extras=False)
    assert seen == [ir.target_web_search(["198.51.100.23/32", "203.0.113.150/32"])]


def test_ir_run_with_a_target(estate, tmp_path):
    d = estate["dir"]
    b, bx = tmp_path / "b.wpir.csv", tmp_path / "bx.wpir.csv"
    l, lx = tmp_path / "l.wpir.csv", tmp_path / "lx.wpir.csv"
    ir.project_files([d / "baseline.jsonl", d / "baseline_extras.jsonl"], b, bx)
    ir.project_files([d / "live.jsonl", d / "live_extras.jsonl"], l, lx)
    cfg = json.loads((d / "config.json").read_text())
    w = (T0, T0 + 86400)
    res = ir.run(cfg=cfg, baseline=[b, bx], live=[l, lx], live_window=w,
                 target=["203.0.113.150"])
    t = res["report"]["target"]
    assert t["window"] == {"start": "2026-12-14T00:00:00Z", "end": "2026-12-15T00:00:00Z"}
    assert any(a["entity"] == "ip:203.0.113.150" for a in res["report"]["anomalies"])
    with pytest.raises(ValueError):
        ir.run(cfg=cfg, baseline=[b], live=[l], target=["203.0.113.150"], learn=True)


# ===================================================================== without a baseline

def _cold(estate, ip="203.0.113.150", paths=None):
    from webprint.analyst import analyse_all
    from webprint.engine import State, aggs_from_paths, detect
    cfg = Config.from_dict(json.loads((estate["dir"] / "config.json").read_text()))
    cfg.workers = 1
    st = State.cold(cfg)
    tg = Target.parse([ip])
    with aggs_from_paths(paths or estate["live"], cfg, target=tg) as r:
        rep = detect(r, st, baseline=False)
    analyse_all(rep, "heuristic", None, campaign_min_keys=cfg.campaign_min_keys)
    assert len(st.store) == 0 and st.version == 0 and st.patterns is None
    return rep


NOVELTY = ("new_client", "novel_api_operation", "novel_country", "novel_host", "novel_method",
           "novel_ja4", "novel_network", "novel_route", "novel_ua_family", "rare_route", "rare_ua",
           "rare_ja4", "unusual_hour")


def test_cold_targeted_run(estate):
    rep = _cold(estate)
    tg = rep["target"]
    assert tg["baseline"] == "none" and tg["without_baseline"] == list(WITHOUT_BASELINE)
    assert tg["sessions"] == len(rep["results"]) >= 1
    rows = rep["results"] + rep["anomalies"]
    assert all("OUTLIER" not in r["types"] for r in rows)
    assert all(r["nn_score"] is None and r["nn_session"] is None
               and r["own_history_score"] is None for r in rows)
    assert rep["thresholds"]["outlier"] is None and rep["score_distribution"] == {}
    assert not {s["kind"] for r in rows for s in r["signals"]} & set(NOVELTY)
    for a in rep["anomalies"]:
        assert not any("Very low similarity" in f["explanation"]
                       for f in a["analysis"]["risk_factors"])
        if a.get("campaign"):
            assert a["campaign"]["new"] is None
    (a,) = [a for a in rep["anomalies"] if a["entity"] == "ip:203.0.113.150"]
    assert a["types"] == ["PATTERN"] and a["matched_patterns"][0]["id"] == "agentic_attack"
    assert _verdict(a) == "likely_malicious"
    assert all(c["new"] is None for c in rep["campaigns"]) and rep["campaigns"]
    ips = rep["ips"]
    assert ips["rows"] and all(r["baseline"] is None for r in ips["rows"])
    assert ips["totals"]["baseline"] is None and ips["totals"]["new_malicious"] is None
    assert ips["series"]["new"] is None
    assert all(ips["compare"][s]["new"] is None for s in ("previous", "current"))
    assert all(m["baseline"] is None for m in rep["motifs"]["shared"])
    assert rep["motifs"]["novel"] == []
    for r in rep["results"]:
        assert all(m["novel"] is None for m in r.get("motifs") or ())


def test_cold_targeted_run_is_deterministic(estate):
    assert ir.canonical(_cold(estate)) == ir.canonical(_cold(estate))


def test_cold_benign_ip_may_flag_nothing(estate):
    full = estate["full"]
    flagged = {a["entity"] for a in full["anomalies"]}
    cands = sorted(r["entity"] for r in full["results"] if r["kind"] == "ip" and not r["types"]
                   and r["entity"] not in flagged and r["entity"].count(".") == 3)
    rep = _cold(estate, cands[len(cands) // 2][3:])
    assert rep["target"]["sessions"] >= 1 and rep["anomalies"] == []
    assert all(not r["types"] for r in rep["results"])


def test_cold_detect_refusals(estate):
    from webprint.engine import State, aggs_from_paths, detect
    cfg = Config.from_dict(json.loads((estate["dir"] / "config.json").read_text()))
    cfg.workers = 1
    with aggs_from_paths(estate["live"][:1], cfg) as r:
        with pytest.raises(ValueError, match="needs a target"):
            detect(r, State.cold(cfg), baseline=False)
    tg = Target.parse([TGT])
    with aggs_from_paths(estate["live"][:1], cfg, target=tg) as r:
        with pytest.raises(ValueError, match="empty state"):
            detect(r, State.load(estate["state"]), baseline=False)
    with aggs_from_paths(estate["live"][:1], cfg, target=tg) as r:
        with pytest.raises(ValueError, match="never learns"):
            detect(r, State.cold(cfg), baseline=False, learn=True)


def test_cli_no_baseline(estate, tmp_path, capsys, monkeypatch):
    from webprint.cli import main
    monkeypatch.chdir(tmp_path)
    rp = tmp_path / "r.json"
    rc = main(["detect", *map(str, estate["live"]), "--config", str(estate["dir"] / "config.json"),
               "--target-ip", TGT, "--no-baseline", "--report", str(rp), "--workers", "1"])
    assert rc == 2
    assert sorted(p.name for p in tmp_path.iterdir()) == ["r.json"]       # no state dir
    rep = json.loads(rp.read_text())
    assert rep["target"]["baseline"] == "none" and rep["results"]
    out = capsys.readouterr().out
    assert f"Targeted (no baseline): {TGT}: " in out
    assert "(outlier, seen-before and novelty not evaluated)" in out


@pytest.mark.parametrize("args,msg", [
    (["--no-baseline"], "--no-baseline needs --target-ip"),
    (["--no-baseline", "--target-ip", TGT, "--state", "S"], "--no-baseline never reads a state"),
    (["--no-baseline", "--target-ip", TGT, "--learn"], "never learns"),
    (["--target-ip", TGT], "--state is required unless --no-baseline"),
    (["--no-baseline", "--target-ip", "1.2.3.4:80"], "1.2.3.4:80"),
])
def test_cli_no_baseline_refusals(estate, tmp_path, args, msg, capsys, monkeypatch):
    from webprint.cli import EXIT_USAGE, main
    monkeypatch.chdir(tmp_path)
    assert main(["detect", str(estate["live"][0]), *args]) == EXIT_USAGE
    assert msg in capsys.readouterr().err
    assert list(tmp_path.iterdir()) == []


def test_ir_run_without_a_baseline(estate, tmp_path):
    d = estate["dir"]
    b = tmp_path / "b.wpir.csv"
    l, lx = tmp_path / "l.wpir.csv", tmp_path / "lx.wpir.csv"
    ir.project_files([d / "live.jsonl", d / "live_extras.jsonl"], l, lx)
    cfg = json.loads((d / "config.json").read_text())
    w = (T0, T0 + 86400)
    res = ir.run(cfg=cfg, baseline=[], live=[l, lx], live_window=w, target=[TGT],
                 use_baseline=False)
    assert res["tune"] is None and res["ir"]["baseline"] == {} and res["ir"]["live"]
    t = res["report"]["target"]
    assert t["baseline"] == "none" and t["window"]["start"] == "2026-12-14T00:00:00Z"
    with pytest.raises(ValueError, match="needs a target"):
        ir.run(cfg=cfg, baseline=[], live=[l, lx], use_baseline=False)
    with pytest.raises(ValueError, match="no baseline input"):
        ir.run(cfg=cfg, baseline=[b], live=[l, lx], target=[TGT], use_baseline=False)
    rp = tmp_path / "r.json"
    assert ir.main(["run", "--no-baseline", "--target-ip", TGT, "--live", str(l), str(lx),
                    "--config", str(d / "config.json"), "--report", str(rp),
                    "--canonical"]) == 0
    assert json.loads(rp.read_text())["target"]["baseline"] == "none"
    assert ir.main(["run", "--no-baseline", "--live", str(l), "--report", str(rp)]) == 2
    assert ir.main(["run", "--no-baseline", "--target-ip", TGT, "--baseline", str(l),
                    "--live", str(l), "--report", str(rp)]) == 2
    assert ir.main(["run", "--live", str(l), "--report", str(rp)]) == 2
