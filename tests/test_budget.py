"""0.1.8 stage B: the sampled baseline (the sampling block, the SPL window clause, the state
format 3, the report's sampling.baseline, the Append refusal) and its JS parity."""
from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

from webprint import budget, ir

ROOT = Path(__file__).resolve().parent.parent
DEMO = ROOT / "docs" / "demo" / "data"
UI = ROOT / "splunk" / "ui"
D0 = 1796342400                                   # 2026-12-04 00:00 UTC, the demo baseline's first day
BLOCKS = [[D0 + i * 86400 + (i % 2) * 43200, D0 + i * 86400 + (i % 2) * 43200 + 7200] for i in range(7)]
SAMPLING = {"v": 1, "method": "tiles", "tile_s": 7200, "blocks": BLOCKS, "est_rows": 9000,
            "total_rows": 100000, "fraction_bp": 900, "min_bp": 200, "strata": [7, 14],
            "budget_rows": 10000}


def test_vectors_and_helpers():
    v = budget.vectors()
    for d in v["ok"]:
        assert budget.check_sampling(d) == d
    for d in v["bad"]:
        with pytest.raises(ValueError):
            budget.check_sampling(d)
    s = v["ok"][0]
    assert budget.sampled_arg(s) == v["arg"]
    assert budget.parse_sampled(v["arg"], s["blocks"]) == s
    assert budget.sampled_line(s) == v["line"]
    assert budget.kql_line(s) == v["kql"]
    assert budget.sampled_line(None) is None
    for bp, txt in v["fmt_bp"]:
        assert budget.fmt_bp(bp) == txt
    with pytest.raises(ValueError):
        budget.check_sampling({**s, "fraction_bp": True})
    with pytest.raises(ValueError):
        budget.check_sampling({**s, "blocks": [[5, 10], [8, 12]]})


def test_window_clause_numbers_only():
    w = ir.window_where(100, 200)
    assert "wp_w>=100 AND wp_w<200" in w
    for a, b in [("1", 2), (1, "2) OR 1=1"), (5, 5), (6, 5), (float("nan"), 3)]:
        with pytest.raises((ValueError, TypeError)):
            ir.window_where(a, b)
    assert ir.window_web_search(100, 200).startswith("`webprint_base` `webprint_web_terms`")


def _run(tmp_path, sampled):
    cfg = json.loads((DEMO / "config.json").read_text(encoding="utf-8"))
    m = json.loads((DEMO / "manifest.json").read_text(encoding="utf-8"))
    return ir.run(cfg=cfg, baseline=[DEMO / f for f in m["baseline"]], live=[DEMO / f for f in m["live"]],
                  baseline_window=BLOCKS, baseline_sampled=sampled, state_dir=tmp_path / "state")


def test_state_format_3_and_report(tmp_path):
    from webprint.engine import State
    res = _run(tmp_path, SAMPLING)
    assert res["report"]["sampling"]["baseline"] == SAMPLING
    meta = json.loads((tmp_path / "state").joinpath(_current(tmp_path / "state"), "state.json").read_text())
    assert meta["format"] == 3 and meta["sampling"] == SAMPLING
    st = State.load(tmp_path / "state")
    assert st.sampling == SAMPLING
    # the KQL and the prompt carry the line
    from webprint import kql
    assert budget.kql_line(SAMPLING) in kql.build(res["report"])[0]
    # R6: no Append onto a sample
    from webprint import cli
    m = json.loads((DEMO / "manifest.json").read_text(encoding="utf-8"))
    rc = cli.main(["baseline", str(DEMO / m["baseline"][0]), "--state", str(tmp_path / "state"), "--append"])
    assert rc != 0
    # a corrupt block is refused at load
    p = (tmp_path / "state").joinpath(_current(tmp_path / "state"), "state.json")
    bad = dict(meta, sampling={**SAMPLING, "v": 2})
    p.write_text(json.dumps(bad))
    with pytest.raises(Exception):
        State.load(tmp_path / "state")


def _current(d: Path) -> str:
    c = d / "CURRENT"
    return c.read_text().strip() if c.exists() else ""


def test_exact_run_has_no_sampling_key(tmp_path):
    res = _run(tmp_path, None)
    assert "baseline" not in res["report"].get("sampling", {})


def test_blocks_must_equal_the_window(tmp_path):
    with pytest.raises(ValueError):
        _run(tmp_path, {**SAMPLING, "blocks": BLOCKS[:3]})


NODE = shutil.which("node")


@pytest.mark.skipif(not NODE, reason="node is needed for the JS engine")
def test_sampled_baseline_js_parity(tmp_path):
    m = json.loads((DEMO / "manifest.json").read_text(encoding="utf-8"))
    out = tmp_path / "js"
    cmd = [NODE, str(UI / "tools" / "parity_dump.mjs"), "--dir", str(DEMO), "--out", str(out),
           "--baseline", ",".join(m["baseline"]), "--live", ",".join(m["live"]),
           "--config", str(DEMO / "config.json"),
           "--baseline-window", ";".join(f"{a},{b}" for a, b in BLOCKS),
           "--baseline-sampling", json.dumps(SAMPLING)]
    p = subprocess.Popen(cmd, cwd=str(UI), stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        py = _run(tmp_path, SAMPLING)
    finally:
        _, err = p.communicate(timeout=1800)
    assert p.returncode == 0, err[-3000:]
    from tests.test_js_parity import assert_same
    assert_same(ir.canonical(py["tune"]), (out / "tune.json").read_text(encoding="utf-8"), "tune")
    assert_same(ir.canonical(py["report"]), (out / "report.json").read_text(encoding="utf-8"), "report")
