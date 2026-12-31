"""Stage 5 of the two-axis classification (DESIGN.md 13.14 F.4, F.5): campaign and address
rollups, the 1 min / 15 min / 1 day series, and the analyse_all adjustment. The rollups
describe; they change no campaign id, membership, score, verdict or ranking."""
from __future__ import annotations

import copy
import gzip
import json
import random
import subprocess
from pathlib import Path

import pytest

from webprint import classify as C
from webprint import rollup as RU
from webprint.config import Config
from webprint.cvectors import (ADA_H, ADA_M, INT_M, SCR_H, SCR_L, SUS, T0, TL_FILE, TL_HASH,
                               TL_WEAK, UNK, address_cases, campaign_cases, mem)

ROOT = Path(__file__).resolve().parent.parent
DEMO = ROOT / "docs" / "demo" / "data"
AI_TIERS = ("ai_suspected", "ai_confirmed")


@pytest.fixture(scope="module")
def demo():
    return json.loads(gzip.decompress((DEMO / "report.py.json.gz").read_bytes()))


@pytest.fixture(scope="module")
def head_demo():
    """The committed demo report before this stage's change (the parent of the stage 5 commit
    when run from it; the current HEAD otherwise)."""
    try:
        raw = subprocess.run(["git", "show", "HEAD:docs/demo/data/report.py.json.gz"], cwd=ROOT,
                             capture_output=True, check=True).stdout
        return json.loads(gzip.decompress(raw))
    except (subprocess.CalledProcessError, OSError, gzip.BadGzipFile):
        return None


# ------------------------------------------------------------------ demo report

def test_campaign_ids_membership_and_scores_unchanged(demo, head_demo):
    if head_demo is None:
        pytest.skip("no git history")
    key = lambda r: [(c["id"], sorted(c.get("live_sessions") or []), c.get("max_risk"))  # noqa: E731
                     for c in r.get("campaigns") or []]
    assert key(demo) == key(head_demo)
    sc = lambda r: [(a["session_id"], (a.get("analysis") or {}).get("risk_score"), (a.get("analysis") or {}).get("verdict"), a.get("campaign"))  # noqa: E731
                    for a in r["anomalies"]]
    assert sc(demo) == sc(head_demo)


def test_every_campaign_and_listed_ip_has_a_rollup(demo):
    assert demo["ips"]["version"] == 5
    for c in demo["campaigns"]:
        cl = c["classification"]
        assert cl["version"] == RU.ROLLUP_VERSION
        assert cl["primary"] in C.R["primaries"]
        assert sum(cl["attack"]["tiers"].values()) == sum(cl["exec_mix"].values())
        assert cl["statement"]
        # AI involvement only from host telemetry joined to the campaign
        if cl["ai"] == "confirmed":
            assert cl["tooling"] and all(t["join"] == "high" for t in cl["tooling"])
        for x in cl["claims"]:
            assert x["note"] == C.R["claim_note"]
    for r in demo["ips"]["rows"]:
        rc = r["classify"]
        assert sum(rc["exec"].values()) == rc["sessions"] == sum(rc["attack_tiers"].values())
        assert rc["r24h_max"] <= r["requests"]


def test_series_sums_equal_the_session_matrix(demo):
    rc = demo["classify"]
    ser = rc["series"]
    m = rc["counts"]["matrix"]
    nc = len(ser["cols"])
    assert ser["cols"] == m["cols"] and ser["tiers"] == m["rows"]
    day = ser["scales"]["86400"]
    tot = [[0] * nc for _ in ser["tiers"]]
    req = 0
    for row in day["rows"]:
        assert len(row) == 2 + len(ser["tiers"]) * nc
        for i in range(len(ser["tiers"])):
            for j in range(nc):
                tot[i][j] += row[1 + i * nc + j]
        req += row[-1]
    assert tot == m["cells"]
    assert req == demo["requests"] or req <= demo["requests"]
    for s in ("60", "900"):
        sc = ser["scales"][s]
        assert sum(sum(r[1:-1]) for r in sc["rows"]) <= rc["counts"]["sessions"]
        assert all(0 <= r[0] for r in sc["rows"])
        assert [r[0] for r in sc["rows"]] == sorted({r[0] for r in sc["rows"]})


def test_series_cells_are_never_negative(demo):
    for sc in demo["classify"]["series"]["scales"].values():
        for r in sc["rows"]:
            assert min(r[1:]) >= 0


# ------------------------------------------------------------------ the vectors

CAMPAIGN_EXPECT = {
    "empty": ("unknown", "unconfirmed"), "one adaptive session": ("adaptive", "unconfirmed"),
    "two adaptive medium": ("adaptive", "unconfirmed"), "three adaptive high": ("adaptive", "unconfirmed"),
    "adaptive by rotation": ("adaptive", "unconfirmed"), "rotation on another host": ("scripted", "unconfirmed"),
    "rotation window edge": ("scripted", "unconfirmed"), "scripted by requests": ("scripted", "unconfirmed"),
    "scripted by sequence": ("scripted", "unconfirmed"), "scripted by overlap": ("scripted", "unconfirmed"),
    "interactive": ("interactive", "unconfirmed"), "interactive vetoed by scripted high": ("unknown", "unconfirmed"),
    "conflicting": ("mixed", "unconfirmed"), "tooling on the host": ("ai_confirmed", "confirmed"),
    "artefact path only": ("ai_confirmed", "confirmed"), "suspected members and claims": ("ai_suspected", "suspected"),
    "behaviour-only members stay low": ("ai_suspected", "suspected"),
    "one corroborated and one behaviour-only member": ("ai_suspected", "suspected"),
    "two corroborated and one behaviour-only member": ("ai_suspected", "suspected"),
}


def test_campaign_vectors_cover_every_primary():
    cfg = Config()
    cases = campaign_cases()
    assert len(cases) == 19
    seen = set()
    for case in cases:
        out = RU.campaign(case["members"], cfg, tooling=case["tooling"],
                          kill_chain=case["kill_chain"], cisa=case["cisa"])
        seen.add(out["primary"])
        assert (out["primary"], out["ai"]) == CAMPAIGN_EXPECT[case["name"]], case["name"]
        if out["primary"] in ("unknown", "mixed"):
            assert out["unknown_reason"] in ("no_label", "conflicting")
    assert seen == set(C.R["primaries"])
    # the file-artefact-only tooling confirms at medium, never high (CISA tooling categories)
    art = next(c for c in cases if c["name"] == "artefact path only")
    lab = {x["label"]: x["confidence"] for x in RU.campaign(art["members"], cfg, tooling=art["tooling"])["labels"]}
    assert lab["ai_confirmed"] == "medium"


ADDRESS_EXPECT = [  # primary, accounts targeted, 24 h peak, resumed, schedule, after a limit
    ("unknown", 0, 0, 0, None, None), ("scripted", 2, 100, 0, None, "persist"),
    ("scripted", 0, 615, 5, 3600.0, "persist"), ("adaptive", 0, 100, 1, None, "pause"),
    ("unknown", 0, 15, 0, 3600.0, None), ("mixed", 64, 40, 0, None, None),
    ("ai_suspected", 0, 80, 0, 100.0, "abandon"),
]


def test_address_vectors():
    cfg = Config()
    cases = address_cases()
    assert len(cases) == len(ADDRESS_EXPECT)
    for ss, want in zip(cases, ADDRESS_EXPECT):
        out = RU.address(ss, cfg)
        got = tuple(out[k] for k in ("primary", "accounts_targeted", "r24h_max", "resumed",
                                     "sched_period_s", "post_limit_mode"))
        assert got == want
        assert sum(out["exec"].values()) == out["sessions"] == len(ss)
    assert RU.address(cases[5], cfg)["accounts_capped"]


# ------------------------------------------------------------------ properties (H.3)

def _rand_members(rng, n):
    pool = [ADA_M, ADA_H, SCR_H, SCR_L, INT_M, UNK]
    ms = []
    t = T0
    for i in range(n):
        t += rng.choice([1.0, 30.0, 600.0])
        ms.append(mem(rng.choice(pool), t, t + rng.choice([5.0, 120.0]), f"ip:198.51.100.{i % 7}",
                      net=f"n{i % 3}", requests=rng.randint(3, 50), seq=rng.choice([None, "a", "b"]),
                      lim=rng.choice([None, t + 2.0]), sigs=rng.choice([(), ("ua_ai_agent",), ("prompt_text",)])))
    return ms


def test_claims_never_create_an_ai_tier():
    """User agents, AI-like wording and prompt text (claims) never reach ai_suspected or
    ai_confirmed: with no suspected member and no host tooling the campaign stays unconfirmed."""
    rng = random.Random(5)
    cfg = Config()
    for _ in range(300):
        ms = _rand_members(rng, rng.randint(1, 9))
        cisa = {"categories": {"ua": 1, "string": 2, "tool": 1}}
        out = RU.campaign(ms, cfg, tooling=[], cisa=cisa)
        assert out["ai"] == "unconfirmed" and out["primary"] not in AI_TIERS
        assert not any(lab["label"] in AI_TIERS for lab in out["labels"])


def test_removing_tooling_never_confirms_and_weak_joins_never_confirm():
    rng = random.Random(9)
    cfg = Config()
    for _ in range(200):
        ms = _rand_members(rng, rng.randint(1, 6))
        withs = RU.campaign(ms, cfg, tooling=[TL_HASH, TL_FILE])
        without = RU.campaign(ms, cfg, tooling=[])
        weak = RU.campaign(ms, cfg, tooling=[TL_WEAK])
        assert withs["ai"] == "confirmed"
        assert without["ai"] != "confirmed" and weak["ai"] != "confirmed"


def test_suspected_members_cap_at_medium():
    cfg = Config()
    ms = [mem(SUS, T0 + i, T0 + i + 5, f"ip:203.0.113.{i}") for i in range(5)]
    out = RU.campaign(ms, cfg)
    lab = {x["label"]: x["confidence"] for x in out["labels"]}
    assert out["ai"] == "suspected" and lab["ai_suspected"] == "medium"


def test_rollups_are_deterministic_and_order_stable():
    rng = random.Random(11)
    cfg = Config()
    for _ in range(50):
        ms = sorted(_rand_members(rng, 8), key=lambda m: (m["start"], m["entity"]))
        a = json.dumps(RU.campaign(ms, cfg, tooling=[TL_HASH]), sort_keys=True)
        b = json.dumps(RU.campaign(copy.deepcopy(ms), cfg, tooling=[TL_HASH]), sort_keys=True)
        assert a == b


def test_tooling_union_dedupes_sorts_and_caps():
    many = [dict(TL_HASH, ts=T0 + i) for i in range(20)]
    u = RU.tooling_union([], many + many)
    assert len(u) == RU.TOOLING_MAX
    assert [t["ts"] for t in u] == sorted(t["ts"] for t in u)


# ------------------------------------------------------------------ analyse_all

def test_series_add_and_remove_round_trip():
    S = RU.series_new((T0, T0 + 3 * 86400))
    RU.series_add(S, T0 + 100, 7, ADA_M)
    RU.series_add(S, T0 + 100, 7, ADA_M, -1)
    RU.series_add(S, T0 + 100, 7, SCR_H)
    out = RU.series_out(S)
    back = RU.series_out(RU.series_of(out))
    assert out == back
    day = out["scales"]["86400"]["rows"]
    assert sum(sum(r[1:-1]) for r in day) == 1 and day[0][-1] == 7


def test_adjust_follows_a_tier_move():
    cfg = Config()
    ms = [mem(SCR_L, T0, T0 + 5, "ip:203.0.113.1"), mem(SCR_H, T0 + 10, T0 + 15, "ip:203.0.113.2")]
    camp = RU.campaign(ms, cfg)
    S = RU.series_new((T0, T0 + 86400))
    for m in ms:
        RU.series_add(S, m["start"], m["requests"], m["cls"])
    rep = {"classify": {"series": RU.series_out(S)},
           "campaigns": [{"id": "K1", "classification": camp}], "ips": {"rows": []}}
    old = C.unpack(SCR_L)["a"]
    new_cls = SCR_H
    a = {"start": T0, "requests": 10, "campaign": {"id": "K1"}, "kind": "ip", "entity": "ip:203.0.113.1"}
    RU.adjust(rep, [(a, SCR_L, new_cls)])
    tiers = rep["campaigns"][0]["classification"]["attack"]["tiers"]
    assert tiers[old] == (0 if old != C.unpack(new_cls)["a"] else 2)
    assert sum(tiers.values()) == 2
    day = rep["classify"]["series"]["scales"]["86400"]["rows"]
    assert sum(sum(r[1:-1]) for r in day) == 2


def test_campaign_behaviour_only_members_never_medium():
    """Review F1: behaviour alone supports only low; a campaign of behaviour-only members (no
    external corroborator on any) stays low, and medium needs two corroborated members."""
    cfg = Config()
    want = {"suspected members and claims": "medium", "behaviour-only members stay low": "low",
            "one corroborated and one behaviour-only member": "low",
            "two corroborated and one behaviour-only member": "medium"}
    for case in campaign_cases():
        if case["name"] not in want:
            continue
        out = RU.campaign(case["members"], cfg, tooling=case["tooling"],
                          kill_chain=case["kill_chain"], cisa=case["cisa"])
        lab = next(x for x in out["labels"] if x["label"] == "ai_suspected")
        assert lab["confidence"] == want[case["name"]], case["name"]
        if "behaviour-only" in case["name"]:
            assert any("behaviour only" in b for b in lab["because"])
