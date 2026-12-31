"""The local evaluation on AIR-DS-2026-001 (design 0.1.7 section 11.3, review R36).

AIR-DS-2026-001 (Renzon Cruz, Hugging Face ``r3nzsec/air-ds-2026-001-artex-mizan-chain``,
CC BY-NC 4.0, gated) is not part of webprint: obtain it yourself. This test is skipped unless
``WEBPRINT_AIRDS`` names a directory holding the Application Gateway access and firewall files
(``*AGWAccessLogs*`` and ``*AGWFirewallLogs*``, optionally gzipped) and ``WEBPRINT_AIRDS_IP``
names the address to check; no dataset value is committed. It asserts generic properties only
and prints the aggregates. A failure is reported as a finding, never fixed by moving a
threshold.
"""
from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
DIR = os.environ.get("WEBPRINT_AIRDS")
IP = os.environ.get("WEBPRINT_AIRDS_IP")

pytestmark = [pytest.mark.airds,
              pytest.mark.skipif(not (DIR and IP), reason="WEBPRINT_AIRDS / WEBPRINT_AIRDS_IP "
                                                          "not set (local evaluation only)")]


def _git_status() -> str | None:
    try:
        return subprocess.run(["git", "status", "--porcelain"], cwd=ROOT, capture_output=True,
                              text=True, timeout=60).stdout
    except (OSError, subprocess.SubprocessError):
        return None


def _files(pat: str) -> list[str]:
    return sorted(str(p) for p in Path(DIR).iterdir() if pat.lower() in p.name.lower())


def test_airds_generic_properties():
    from webprint import evaldataset
    before = _git_status()
    res = evaldataset.run(_files("agwaccess") or _files("access"),
                          _files("agwfirewall") or _files("firewall"), ip=IP)
    print(json.dumps(res, indent=1, sort_keys=True))
    assert res["top"] and res["top"][0]["ip"] == IP
    assert res["timestamps"]["subsecond_share"] == 0.0
    for s in res["focus"]["sessions"]:
        assert s["sub"]["T"]["missing"] == ["coarse_ts"]
        assert s["ai"] != "confirmed"
    # Detection-mode matches are never blocks: what was blocked is at most the Prevention rows
    assert res["top"][0]["waf"]["detect"] >= 0
    # marks (design 0.1.7 11.3): checks, never tuning targets
    ax = res["artex"]
    assert ax["workers"]["shown"] >= 1 and ax["workers"]["only_focus"]
    assert ax["names"]["classes"] >= 1 and ax["names"]["only_focus"]
    if before is not None:
        assert _git_status() == before
