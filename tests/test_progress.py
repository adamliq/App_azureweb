"""Progress lines, step timings and worker records."""
from __future__ import annotations

import io
import json

from webprint.progress import TAG, Progress, silent, stderr


def test_lines_and_timings():
    buf = io.StringIO()
    p = Progress("detect", buf, every=0.0)
    p.step("map", "Parsing", total=10)
    p.tick(5)
    p.note(records=10)
    p.count(5)
    p.step("reduce", "Sessionizing")
    p.record("fingerprint", 100, 0.5)
    p.record("fingerprint", 50, 0.25)
    p.finish()
    lines = [json.loads(line.split(" ", 1)[1]) for line in buf.getvalue().splitlines()]
    assert all(line.startswith(TAG) for line in buf.getvalue().splitlines())
    assert lines[0]["step"] == "map" and lines[-1]["step"] == "done"
    assert any(m["done"] == 10 and m["records"] == 10 for m in lines)
    t = p.timings()
    assert t["map"][0] == 10 and t["fingerprint"] == (150, 0.75) and "reduce" in t
    s = p.summary()
    assert [x["step"] for x in s["steps"]] == ["map", "reduce"] and s["steps"][0]["items"] == 10


def test_silent_and_closed_stream():
    assert silent(None).stream is None
    p = Progress("x")
    assert silent(p) is p
    buf = io.StringIO()
    q = Progress("x", buf)
    buf.close()
    q.step("map", "m")                                        # a closed stream never raises
    assert q.stream is None
    assert stderr("x").stream is not None


# ------------------------------------------------------------------------ progress v2

import re
from pathlib import Path

import pytest

from webprint.progress import STAGES, eta_secs, label

ROOT = Path(__file__).resolve().parents[1]


def _lines(text: str) -> list[dict]:
    return [json.loads(x.split(" ", 1)[1]) for x in text.splitlines() if x.startswith(TAG + " ")]


def test_v2_keys_params_warn_counts_and_final_summary():
    buf = io.StringIO()
    p = Progress("detect", buf, every=0.0, params={"source": "files", "baseline": "none"})
    p.skip("neighbours", "no baseline")
    p.step("map", unit="records")
    p.count(7)
    p.put("records", 7)
    p.warn("truncated", "showing the 2 riskiest of 9 flagged sessions")
    p.warn("truncated", "showing the 2 riskiest of 9 flagged sessions")
    p.step("join", total=4, unit="shards")
    p.finish(outcome={"sessions": 3})
    ls = _lines(buf.getvalue())
    assert all(m["v"] == 2 for m in ls)
    assert ls[0]["params"] == {"source": "files", "baseline": "none"}
    assert all("params" not in m for m in ls[1:])
    assert ls[0]["label"] == "Reading records" and ls[0]["unit"] == "records"
    j = next(m for m in ls if m["step"] == "join")
    assert j["total"] == 4 and j["total_kind"] == "exact" and j["unit"] == "shards"
    assert ls[0]["skipped"] == {"neighbours": "no baseline"}
    assert ls[-1]["warn"][0]["n"] == 2 and ls[-1]["counts"]["records"] == 7
    end = ls[-1]
    assert end["step"] == "done" and end["status"] == "done"
    assert end["summary"]["outcome"] == {"sessions": 3}
    assert [s[0] for s in end["summary"]["stages"]] == ["map", "join"]


def test_eta_rules():
    assert eta_secs(50, None, 10, 1, 1) is None
    assert eta_secs(4, 100, 10, 1, 1) is None            # below 5 %
    assert eta_secs(50, 100, 2.9, 10, 10) is None        # before 3 s
    assert eta_secs(100, 100, 30, 3, 3) is None          # done
    assert eta_secs(120, 100, 30, 3, 3) is None          # past an estimate
    assert eta_secs(50, 100, 5, 2, 10) == 25             # slower rate, up to 5 s
    assert eta_secs(100, 1000, 4, 1, 2.5) == 900         # whole minutes
    assert eta_secs(100, 1000, 4, 0.95, 2.5) == 960


def test_stage_catalog_equals_the_browser_engine():
    js = (ROOT / "splunk/ui/src/engine/progress.js").read_text(encoding="utf-8")
    body = js[js.index("export const STAGES"):js.index("].map(")]
    pairs = re.findall(r'\["([a-z_]+)", "([^"]*)"\]', body)
    assert tuple(pairs) == STAGES
    assert label("map") == "Reading records" and label("nope") == "nope"


@pytest.fixture(scope="module")
def estate(tmp_path_factory):
    from webprint import synth
    d = tmp_path_factory.mktemp("progress")
    synth.generate(d, seed=7, days=3)
    return d


def _cli(argv, capsys):
    from webprint.cli import main
    rc = main(argv)
    out = capsys.readouterr()
    return rc, out.out, out.err


def test_cli_progress_is_a_side_channel(estate, tmp_path, capsys):
    """T1 (Python): stdout, the state and the report are the same bytes with and without
    --progress; the lines go to stderr only; join counts shards, reduce partitions, tune
    finishes, and --no-baseline lists neighbours and clusters as skipped."""
    d = estate
    outs = {}
    for flag in ([], ["--progress"]):
        k = "on" if flag else "off"
        st = tmp_path / f"state-{k}"
        rc, o1, e1 = _cli(["baseline", str(d / "baseline.jsonl"), str(d / "baseline_extras.jsonl"),
                           "--state", str(st), "--config", str(d / "config.json"), "--workers", "1",
                           *flag], capsys)
        assert rc == 0
        rc, o2, e2 = _cli(["tune", "--state", str(st), "--apply", *flag], capsys)
        assert rc == 0
        rep = tmp_path / f"r-{k}.json"
        rc, o3, e3 = _cli(["detect", str(d / "live.jsonl"), str(d / "live_extras.jsonl"),
                           "--state", str(st), "--report", str(rep), "--workers", "1", *flag], capsys)
        cold = tmp_path / f"c-{k}.json"
        rc4, o4, e4 = _cli(["detect", str(d / "live.jsonl"), str(d / "live_extras.jsonl"),
                            "--config", str(d / "config.json"), "--target-ip", "203.0.113.150",
                            "--no-baseline", "--report", str(cold), "--workers", "1", *flag], capsys)
        outs[k] = {"stdout": [o1, o2, re.sub(r"\d+\.\d+s", "", o3), o4], "rc": (rc, rc4),
                   "report": rep.read_bytes(), "cold": cold.read_bytes(),
                   "err": [e1, e2, e3, e4]}
    assert outs["on"]["stdout"] == outs["off"]["stdout"]
    assert outs["on"]["rc"] == outs["off"]["rc"]
    assert outs["on"]["report"] == outs["off"]["report"]
    assert outs["on"]["cold"] == outs["off"]["cold"]
    assert all(TAG not in e for e in outs["off"]["err"])
    base, tune_l, det, cold_l = (_lines(e) for e in outs["on"]["err"])
    j = [m for m in base if m["step"] == "join"]
    assert j[0]["total"] % 2 == 0 and j[0]["unit"] == "shards"
    r = [m for m in base if m["step"] == "reduce"]
    assert r[0]["unit"] == "partitions"
    steps = {s[0]: s for s in base[-1]["steps"]}
    assert steps["reduce"][3] == r[0]["total"], "reduce counts partitions"
    assert base[-1]["counts"]["sessions"] > 0 and base[-1]["status"] == "done"
    assert tune_l[-1]["status"] == "done" and tune_l[-1]["summary"]["outcome"]["threshold"]
    assert {m["step"] for m in det} >= {"map", "fingerprint", "neighbours", "classify", "ips",
                                        "results", "analyst", "done"}
    assert det[0]["params"]["baseline"] is None
    assert cold_l[0]["params"]["baseline"] == "none"
    assert cold_l[0]["params"]["target"] == ["203.0.113.150"], "the validated CIDRs, never the text as typed"
    assert cold_l[-1]["skipped"] == {"neighbours": "no baseline", "clusters": "no baseline"}
    assert "neighbours" not in {m["step"] for m in cold_l}
    assert cold_l[-1]["counts"]["flagged"] >= 0


def test_ir_run_progress(tmp_path, capsys):
    from webprint import ir
    demo = ROOT / "docs" / "demo" / "data"
    if not (demo / "live.wpir.csv.gz").exists():
        pytest.skip("no demo data")
    rp = tmp_path / "r.json"
    assert ir.main(["run", "--no-baseline", "--target-ip", "203.0.113.150",
                    "--live", str(demo / "live.wpir.csv.gz"), str(demo / "live_extras.wpir.csv.gz"),
                    "--report", str(rp), "--progress"]) == 0
    ls = _lines(capsys.readouterr().err)
    assert ls and ls[-1]["status"] == "done"
    assert ls[-1]["skipped"]["neighbours"] == "no baseline"
    assert ls[0]["params"]["target"] == ["203.0.113.150"]


def test_target_params_are_validated_cidrs_only():
    from webprint.target import target_params
    assert target_params(["Authorization: Splunk abcdef0123", "not-an-ip"]) == []
    assert target_params(["203.0.113.150", "x"]) == []
    assert target_params(" 10.1.2.0/24, 2001:db8::1 ") == ["10.1.2.0/24", "2001:db8::1"]
    assert target_params(["203.0.113.150", "203.0.113.150/32"]) == ["203.0.113.150"]


def test_cli_progress_on_a_terminal_unless_no_progress(monkeypatch):
    import argparse
    from webprint import cli
    a = argparse.Namespace(progress=False, no_progress=False, logs=["x"])
    monkeypatch.setattr(cli, "_stderr_tty", lambda: False)
    assert cli._prog(a, "detect") is None
    monkeypatch.setattr(cli, "_stderr_tty", lambda: True)
    p = cli._prog(a, "detect")
    assert p is not None and p.params["source"] == "files"
    a.no_progress = True
    assert cli._prog(a, "detect") is None
