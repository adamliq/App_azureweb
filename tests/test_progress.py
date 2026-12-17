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
