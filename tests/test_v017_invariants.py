"""0.1.7 must not change what 0.1.6 decided on the default demo (design section 12.3).

``tests/fixtures/golden_016.json`` holds, per session of the committed default demo report of
release 0.1.6, the risk score, verdict, attack tier, campaign, execution primary and label
confidences and the AI state, plus the High-fidelity rows and the CISA ids per address
(``tests/v017_golden.py``). The regenerated demo report must give the same. An intentional
item-4 change (design 12.2) is listed in INTENTIONAL with its reason; there is none today.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))

from v017_golden import golden_of, load_report  # noqa: E402

GOLDEN = ROOT / "tests" / "fixtures" / "golden_016.json"
DEMO = ROOT / "docs" / "demo" / "data" / "report.py.json.gz"
INTENTIONAL: dict[str, str] = {}        # session id -> reason (design 12.2, stage B only)


def test_default_demo_keeps_the_016_decisions():
    want = json.loads(GOLDEN.read_text(encoding="utf-8"))
    got = json.loads(json.dumps(golden_of(load_report(DEMO))))
    assert got["hifi"] == want["hifi"]
    assert got["cisa"] == want["cisa"]
    assert set(got["sessions"]) == set(want["sessions"])
    diff = [sid for sid in want["sessions"]
            if got["sessions"][sid] != want["sessions"][sid] and sid not in INTENTIONAL]
    assert not diff, diff[:5]


def test_default_demo_has_no_agw_rows():
    rep = load_report(DEMO)
    assert "agw" not in rep["sources"] and "agwf" not in rep["sources"]
    assert not any(k.startswith("agw") for k in rep["parse_stats"])


def _decisions(report: dict) -> dict:
    """Per session: what scores decide (risk, verdict, attack tier, campaign)."""
    out = {}
    for sid, row in golden_of(report)["sessions"].items():
        out[sid] = {k: row.get(k) for k in ("risk_score", "verdict", "tier", "campaign")}
    return out


def test_agw_scenario_scores_ignore_traffic_features_and_s(tmp_path):
    """Design 12.3 on the synthetic AGW scenario: with S forced to "missing" (pv_min_n out of
    reach) and the UA-rotation and header rules out of reach, every score, verdict, attack tier
    and campaign is the same; only the execution axis may differ."""
    from webprint.cli import main
    d = tmp_path / "agw"
    assert main(["synth", "--scenario", "agw-artex", "--out", str(d)]) == 0
    base = json.loads((d / "config.json").read_text())
    off = dict(base, pv_min_n=10 ** 9, ua_rot_min_req=10 ** 9, hset_rare_min_pop=10 ** 9)
    reps = []
    for name, cfg in (("on", base), ("off", off)):
        (d / f"{name}.json").write_text(json.dumps(cfg))
        st = str(d / f"state-{name}")
        assert main(["baseline", str(d / "baseline.jsonl"), "--state", st,
                     "--config", str(d / f"{name}.json")]) == 0
        main(["detect", str(d / "live.jsonl"), "--state", st,
              "--report", str(d / f"{name}.report.json"), "--detail"])
        reps.append(json.loads((d / f"{name}.report.json").read_text()))
    on, off_ = reps
    assert on["classify"]["counts"]["react"]["s_fired"] >= 1
    assert off_["classify"]["counts"]["react"]["s_fired"] == 0
    assert _decisions(on) == _decisions(off_)
    assert golden_of(on)["hifi"] == golden_of(off_)["hifi"]
