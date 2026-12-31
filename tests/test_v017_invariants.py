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
