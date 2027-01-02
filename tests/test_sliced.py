"""0.1.9 stage D (design 7, 15, 16): the Python sliced baseline build (webprint/sliced.py).

Every case compares the sliced build with the one-shot (webprint/parallel.py run_plan) over the
same records: the merged AggRun (every aggregate, requests, sources, window, extras, parse
counters) and the canonical state digest of the State built from it; where node is available
also the browser's sliced build of the same IR files (splunk/ui/tools/sliced_dump.mjs), whose
digest must be the same. Edge cases are made by copying related rows of the demo IR (a Front
Door row and its WAF hit, a Front Door row and its APIM request, an APIM request and the App
Service request it reached) with new times and references, so they sit on 6 h lines
(splunk/ui/test/sliced.test.mjs makes the same kinds of rows in JS).
"""
from __future__ import annotations

import hashlib
import json
import math
import os
import random
import re
import shutil
import subprocess
import sys
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

import pytest

from webprint import budget, ir, sliced, statedigest as SD, treecodec
from webprint.config import Config
from webprint.correlate import B_HORIZON, B_VIA_AFD, BFact, JoinBSweep, join_b_group
from webprint.engine import aggs_from_paths, build_baseline
from webprint.parser import WebRequest

ROOT = Path(__file__).resolve().parent.parent
UI = ROOT / "splunk" / "ui"
DEMO = ROOT / "docs" / "demo" / "data"
AGW = DEMO / "agw"
DUMP = UI / "tools" / "sliced_dump.mjs"
NODE = shutil.which("node")
HOUR, CELL = 3600, 21600
LINE = datetime(2026, 12, 8, 6, tzinfo=timezone.utc).timestamp()     # a 6 h line in the demo


def _node_ok() -> bool:
    if not NODE:
        return False
    try:
        v = subprocess.run([NODE, "--version"], capture_output=True, text=True, timeout=30).stdout
        return int(v.strip().lstrip("v").split(".")[0]) >= 22
    except (OSError, ValueError, subprocess.SubprocessError):
        return False


HAVE_NODE = _node_ok()


def _man(d: Path) -> dict:
    return json.loads((d / "manifest.json").read_text(encoding="utf-8"))


def _cfgd(d: Path, **over) -> dict:
    return dict(json.loads((d / "config.json").read_text(encoding="utf-8")), **over)


def _files(d: Path) -> list[Path]:
    return [d / f for f in _man(d)["baseline"]]


def _config(cfgd: dict) -> Config:
    c = Config.from_dict(cfgd)
    c.workers = 1
    return c


def _canon_run(run) -> str:
    """The merged run in a comparable form (the parse counters apart)."""
    h = hashlib.sha256()
    for a in run:
        h.update(treecodec.encode(a.to_wire()))
    rest = {"sessions": run.sessions, "requests": run.requests, "window": run.window,
            "episodes": run.episodes, "signins": run.signins, "sources": dict(run.sources),
            "site_via": run.site_via, "artex_x": run.artex_x,
            "marks": sorted(run.marks.items()) if isinstance(run.marks, dict) else run.marks}
    h.update(treecodec.encode(json.loads(json.dumps(rest, sort_keys=True, default=str))))
    return h.hexdigest()


def _digest(run, cfg) -> dict:
    st = build_baseline(run, cfg)
    st.version = 1          # the browser's settle(): the digests are compared with Node's
    return SD.state_digests(st)


def oneshot(cfgd: dict, files, tmp: Path, window=None) -> dict:
    cfg = _config(cfgd)
    bf = tmp / "oneshot.jsonl"
    ir.write_records(list(files), bf, window=window, stats=Counter())
    with aggs_from_paths([bf], cfg, purpose="baseline") as run:
        out = {"run": _canon_run(run), "stats": +Counter(run.parse_stats), "digest": _digest(run, cfg)}
    bf.unlink()
    return out


def sliced_build(cfgd: dict, files, tmp: Path, *, cell_s: int = CELL, window=None, store=None,
                 cache: bool = False, oneshot_ok: bool = True, progress=None) -> dict:
    cfg = _config(cfgd)
    d = tmp / f"cells-{cell_s}-{random.random():.9f}"
    cells = sliced.cells_of(ir._windows(window), cell_s=cell_s) if window else None
    part = sliced.partition_ir(list(files), d, cells=cells, window=window, cell_s=cell_s)
    try:
        ci = sliced.cache_inputs(cfg, part) if cache else None
        run, build, fallback, built = sliced.build_sliced(cfg, part, store=store, cache=ci,
                                                          oneshot=oneshot_ok, progress=progress)
        with run:
            out = {"run": _canon_run(run), "stats": +Counter(run.parse_stats),
                   "digest": _digest(run, cfg)}
        out.update(build=build, fallback=fallback, built=built, part=part)
        return out
    finally:
        shutil.rmtree(d, ignore_errors=True)


def js_sliced(files, cfg_path: Path, cell_s: int = CELL) -> dict:
    """The browser's sliced build of the same IR files (Node): its state digests."""
    p = subprocess.run([NODE, str(DUMP), "--cell", str(cell_s), "--config", str(cfg_path),
                        "--no-oneshot", *map(str, files)], cwd=str(UI), capture_output=True,
                       text=True, timeout=3600)
    assert p.returncode == 0, p.stderr[-4000:]
    out = json.loads(p.stdout)
    assert out["sliced"]["fallback"] is None, out["sliced"]
    return out["sliced"]


def same(name: str, cfgd: dict, files, tmp: Path, *, cell_s: int = CELL, window=None,
         js: bool = False, expect_fallback=None) -> dict:
    """sliced = one-shot (run, parse counters, state digest), and = the browser's (js)."""
    a = oneshot(cfgd, files, tmp, window)
    b = sliced_build(cfgd, files, tmp, cell_s=cell_s, window=window)
    if expect_fallback == "any":
        assert b["fallback"] in sliced.FALLBACK_CODES, f"{name}: fallback {b['fallback']}"
    else:
        assert b["fallback"] == expect_fallback, f"{name}: fallback {b['fallback']}"
    assert b["run"] == a["run"], f"{name}: the merged run"
    assert b["stats"] == a["stats"], f"{name}: the parse counters"
    assert b["digest"] == a["digest"], f"{name}: the state digest"
    if js and HAVE_NODE and window is None and b["fallback"] is None:
        cp = tmp / "config.json"
        cp.write_text(json.dumps(cfgd), encoding="utf-8")
        j = js_sliced(files, cp, cell_s)
        bad = [k for k in SD.PARTS + ("state",) if j["state"][k] != b["digest"][k]]
        assert not bad, f"{name}: the browser's sliced state differs in {bad}"
        assert j["facts"]["carriedJoinGroups"] == b["build"].stats["carriedJoinGroups"], name
    return b


# ----------------------------------------------------------------------------- IR edits

def _rows(path: Path) -> list[list[str]]:
    return list(ir.iter_rows([path]))


def _t_of(row) -> float:
    s = row[1]
    base = datetime.strptime(s[:23], "%Y-%m-%dT%H:%M:%S.%f").replace(tzinfo=timezone.utc)
    return round(base.timestamp() * 1000) / 1000 + float("0." + s[23:27]) / 1000


def _iso(t: float) -> str:
    ms = math.floor(t * 1000)
    frac = math.floor((t * 1000 - ms) * 10000 + 0.5)
    d = datetime.fromtimestamp(ms / 1000, timezone.utc)
    return d.strftime("%Y-%m-%dT%H:%M:%S.") + f"{ms % 1000:03d}" + f"{frac:04d}"[:4] + "Z"


def _retime(row, t: float) -> list[str]:
    return [row[0], _iso(t)] + list(row[2:])


def _az_ref(row):
    m = re.search(r'"X-Azure-Ref","([^"]+)', ",".join(row))
    return m.group(1) if m else None


class Edits:
    """Related demo rows and copies of them with new times and references."""

    def __init__(self) -> None:
        self.rows = _rows(DEMO / "baseline.wpir.csv.gz")
        by_ref: dict = {}
        for r in self.rows:
            ref = None
            if r[0] in ("afd", "waf"):
                ref = r[3] or None
            elif r[0] == "apim":
                ref = _az_ref(r)
            if ref:
                by_ref.setdefault(ref, []).append(r)

        def pick(want):
            for ref, ls in by_ref.items():
                if len(ls) == 2 and all(any(x[0] == c for x in ls) for c in want):
                    return ref, ls
            raise AssertionError(want)
        self.afd_waf = pick(["afd", "waf"])
        self.afd_apim = pick(["afd", "apim"])
        apps = {f"{r[4]}|{r[6]}": r for r in self.rows if r[0] == "app"}
        self.apim_app = None
        for r in self.rows:
            if r[0] != "apim":
                continue
            m = re.match(r"^https?://([^/]+)(/[^?]*)", r[16] or "")
            if not m:
                continue
            a = apps.get(f"{m.group(1)}|{m.group(2)}")
            if a is not None and _az_ref(r) is None:
                self.apim_app = (r, a)
                break
        assert self.apim_app
        self.n = 0

    def copy(self, rows, times, ref=None):
        self.n += 1
        n = self.n
        out = []
        for r, t in zip(rows, times):
            x = _retime(r, t)
            if ref:
                x = [c.replace(ref, f"{ref}z{n}") for c in x]
            if r[0] == "apim" and r[25]:
                cid = r[25]
                x = [c.replace(cid, f"{cid[:-6]}{str(100000 + n)[1:]}z") for c in x]
            out.append(x)
        return out


def _write(path: Path, rows, sentinel: bool = False) -> Path:
    ir.write_ir(rows, path, {"kind": "mixed"}, sentinel=sentinel)
    return path


def _trimmed_demo(tmp: Path, lo: float, hi: float) -> list[Path]:
    """The demo baseline (web and extras) limited to [lo, hi): a shorter base for the edits."""
    out = []
    for f in _files(DEMO):
        rows = [r for r in _rows(f) if (lambda t: t is None or lo <= t < hi)(ir.row_time(r))]
        out.append(_write(tmp / ("t-" + f.name.replace(".gz", "")), rows, sentinel=True))
    return out


# ----------------------------------------------------------------------------- units

def _sweep_items(rnd: random.Random, n: int) -> list:
    t = 1_800_000_000.0
    out = []
    for i in range(n):
        t += rnd.choice((0.0, 0.001, 0.5, 2.0, 5.0, 30.0))
        if rnd.random() < 0.45:
            out.append(BFact("b:h|/p", t, f"afd|{i % 40:04d}", rnd.choice((0.0, 50.0, 900.0, 4000.0)),
                             rnd.choice(("chrome", "curl")), rnd.choice(("afd", "apim")), "g", "e",
                             ("g", "e", t - 1, "x") if rnd.random() < 0.2 else ()))
        else:
            r = WebRequest(*[None] * len(WebRequest._fields))._replace(
                id=f"app|{i % 97:04d}", ts=t, category="app", flags=rnd.choice((0, B_VIA_AFD)),
                ua_family=rnd.choice(("chrome", "curl")), status=200, sub_status=0,
                resource_id="/r", ref="", corr="")
            out.append(r)
    out.sort(key=lambda x: (x.ts, x.id))
    return out


def test_join_b_sweep_resumed_at_any_cut_equals_the_one_shot():
    """correlate.JoinBSweep: the sweep stopped at any cut C (items before C fed, drain(C),
    state(C, unswept)) and resumed from its state gives join_b_group's output, in order."""
    from webprint.correlate import WINDOW_AFTER
    rnd = random.Random(5)
    for trial in range(30):
        items = _sweep_items(rnd, rnd.randint(5, 300))
        want = list(join_b_group(items, None, Counter()))
        cuts = sorted(rnd.uniform(items[0].ts, items[-1].ts + 20) for _ in range(rnd.randint(1, 4)))
        got, st, rest = [], None, list(items)
        stats = Counter()
        for C in cuts:
            sw = JoinBSweep(treecodec.decode(treecodec.encode(st)) if st is not None else None)
            now = [x for x in rest if x.ts < C]
            rest = [x for x in rest if x.ts >= C]
            out: list = []
            for x in now:
                sw.feed(x, stats, out)
            sw.drain(C, out)
            got.extend(out)
            st = sw.state(C, min((x.ts for x in rest), default=float("inf")))
            if st is not None:
                assert all(f[1] >= min([C] + [a[2] for a in st["pending"]] + [x.ts for x in rest]) - WINDOW_AFTER
                           for f in st["facts"])
        sw = JoinBSweep(st)
        out = []
        for x in rest:
            sw.feed(x, stats, out)
        sw.drain(float("inf"), out)
        got.extend(out)
        assert got == want, trial
    assert B_HORIZON > 0


def test_treecodec_round_trips_types_and_refuses_classes():
    v = {"a": -0.0, "b": float("nan"), "c": [float("inf"), float("-inf"), 1.5, 2 ** 40, -3, True, None],
         (1, "x"): ((), (1, 2.0, "id"), {"s", "t"}, frozenset({3, 1})), 7: b"\x00\xff",
         "h": "\ud800x\U0001F600"}
    b = treecodec.encode(v)
    w = treecodec.decode(b)
    assert treecodec.encode(w) == b
    assert math.copysign(1, w["a"]) == -1 and w["b"] != w["b"]
    assert type(w["c"]) is list and type(w[(1, "x")]) is tuple and type(w[(1, "x")][2]) is set
    assert w[7] == b"\x00\xff" and w["h"] == "\ud800x\U0001F600" and type(w["c"][3]) is int
    assert list(w) == list(v)
    for bad in (Counter(a=1), BFact("k", 1.0, "i", 0.0, "", "afd"), object()):
        with pytest.raises(TypeError):
            treecodec.encode({"x": bad})


def test_h64_seq0_cells_and_keys_are_the_vectors():
    v = json.loads((UI / "src" / "engine" / "generated" / "vectors.json").read_text(encoding="utf-8"))
    assert v["sliced"] == json.loads(json.dumps(sliced.vectors()))
    assert sliced.h64("") == "cbf29ce484222325" and sliced.h64("x\ud800y") == sliced.h64("x\ufffdy")
    with pytest.raises(sliced.SlicedError):
        sliced.seq0_of(budget.SEQ_EPOCH - 1)
    g = sliced.grid_cells(LINE - 100, LINE + CELL + 5)
    assert [(c["s0"], c["s1"]) for c in g] == [(LINE - 100, LINE), (LINE, LINE + CELL), (LINE + CELL, LINE + CELL + 5)]


# ----------------------------------------------------------------------------- the demo

def test_demo_sliced_equals_one_shot_and_the_golden_reports(tmp_path):
    """The demo with extras at 6 h: sliced = one-shot = the browser's sliced build; `ir run
    --baseline-days` gives the golden tune and detect reports; 1 h cells too."""
    cfgd = _cfgd(DEMO)
    b = same("demo 6 h", cfgd, _files(DEMO), tmp_path, js=True)
    assert b["build"].stats["carriedJoinGroups"] > 0 and b["build"].stats["restarts"] == 0
    same("demo 1 h", cfgd, _files(DEMO), tmp_path, cell_s=HOUR)
    m = _man(DEMO)
    facts: dict = {}
    res = ir.run(cfg=cfgd, baseline=_files(DEMO), live=[DEMO / f for f in m["live"]],
                 baseline_days=True, sliced_out=facts)
    assert hashlib.sha256(ir.canonical(res["report"]).encode()).hexdigest() == m["report"]["canonical_sha256"]
    assert ir.canonical(res["tune"]) == m["tune"]
    assert facts["cells"] == 40 and facts["built"] == 40 and facts["fallback"] is None
    assert all(isinstance(v, (int, float)) or v is None for v in facts.values())


def test_agw_sliced_at_6h_1h_and_15min(tmp_path):
    for cs in (CELL, HOUR, 900):
        same(f"agw {cs}", _cfgd(AGW), _files(AGW), tmp_path, cell_s=cs, js=True)


def test_edge_cases_on_cell_lines(tmp_path):
    """T groups straddling a line by 50 ms, a WAF hit 650 s after its access row (R1: J covers
    join_ttl); APIM and App Service pairs across a line and a fact with an old front (R2);
    duplicate facts and duplicate rows at a line (R3); a session carried across three cells and
    an entity that never resyncs for 3 days (R10); an ip in two groups; rows without a time
    (R9). At 6 h and 1 h, and with max_session 1 h."""
    E = Edits()
    rows = []
    ref, ls = E.afd_waf
    afd = next(r for r in ls if r[0] == "afd")
    waf = next(r for r in ls if r[0] == "waf")
    rows += E.copy([afd, waf], [LINE - 0.03, LINE + 0.02], ref)
    rows += E.copy([afd, waf], [LINE - 650, LINE + 50], ref)
    rows += E.copy([afd, waf], [LINE + CELL - 0.05, LINE + CELL], ref)
    apim, app = E.apim_app
    dt = _t_of(apim) - _t_of(app)
    rows += E.copy([app, apim], [LINE - 0.5, LINE - 0.5 + dt])
    rows += E.copy([apim, app], [LINE - 60, LINE + 60])
    aref, als = E.afd_apim
    afd2 = next(r for r in als if r[0] == "afd")
    apim2 = next(r for r in als if r[0] == "apim")
    rows += E.copy([afd, waf], [LINE - 1000, LINE - 500], ref)
    rows += E.copy([afd2, apim2], [LINE - 5 * HOUR - 50 * 60, LINE - 1100], aref)
    m = re.match(r"^https?://([^/]+)(/[^?]*)", apim2[16] or "")
    app_for = m and next((r for r in E.rows if r[0] == "app" and r[4] == m.group(1) and r[6] == m.group(2)), None)
    if app_for:
        rows.append(_retime(app_for, LINE - 1100 - 0.004))
    two = E.copy([apim], [LINE - 1])
    rows += [two[0], two[0], _retime(app, LINE - 1 - dt), _retime(app, LINE + 0.3)]
    d = E.copy(ls, [LINE - 0.001, LINE - 0.001], ref)
    rows += d + d
    apps = [r for r in E.rows if r[0] == "app"]
    t = LINE - 2 * HOUR
    while t < LINE - 2 * HOUR + 3 * 86400:
        rows.append(_retime(apps[10], t))
        t += 1200
    ip = apps[3][3]
    afd3 = next((r for r in E.rows if r[0] == "afd" and r[11] == ip), afd)
    rows += [_retime(apps[3], LINE + 100), _retime(afd3, LINE + 100)]
    bad = [[r[0], "not-a-time"] + list(r[2:]) for i, r in enumerate(E.rows) if i % 997 == 0]
    rows += bad
    base = _trimmed_demo(tmp_path, LINE - 86400, LINE + 3 * 86400 + HOUR)
    files = base + [_write(tmp_path / "edits.wpir.csv", rows)]
    b = same("edges 6 h", _cfgd(DEMO), files, tmp_path, js=True)
    assert b["build"].stats["carriedJoinGroups"] > 0 and b["build"].stats["restarts"] == 0
    assert b["build"].stats["maxCarryRows"] > 0
    assert b["part"].counts[0] >= len(bad), "the untimed rows go to the first cell"
    same("edges 1 h", _cfgd(DEMO), files, tmp_path, cell_s=HOUR, js=True)
    same("edges, max_session 1 h", _cfgd(DEMO, max_session=3600), files, tmp_path, js=True)


def test_the_join_span_guard_sticky_restart_and_the_one_shot_fallback(tmp_path):
    """A reference that recurs 63 min after its group closed restarts the build with the key
    sticky (D5); one repeated every 5 min for 2 days pins the carry: the one-shot (R6); without
    the one-shot the error carries numbers only."""
    E = Edits()
    ref, ls = E.afd_waf
    afd = next(r for r in ls if r[0] == "afd")
    base = _trimmed_demo(tmp_path, LINE - 86400, LINE + 2 * 86400 + HOUR)
    f1 = _write(tmp_path / "sticky.wpir.csv", E.copy([afd, afd], [LINE - 2000, LINE + 1800], ref))
    b = same("sticky", _cfgd(DEMO), base + [f1], tmp_path, js=True)
    assert b["build"].stats["restarts"] == 1 and len(b["build"].sticky) == 1
    rep = []
    t = LINE - HOUR
    while t < LINE + 2 * 86400:
        rep.append(_retime(afd, t))
        t += 300
    f2 = _write(tmp_path / "pinned.wpir.csv", rep)
    same("pinned", _cfgd(DEMO), base + [f2], tmp_path, expect_fallback="any")
    with pytest.raises(sliced.JoinSpanError) as ei:
        sliced_build(_cfgd(DEMO), base + [f2], tmp_path, oneshot_ok=False)
    e = ei.value
    assert e.fallback and e.code in sliced.FALLBACK_CODES and isinstance(e.facts["hitCell"], int)
    assert ref not in json.dumps(e.facts) and ref not in str(e)
    fresh = E.copy([afd], [0], ref)[0]
    rep2 = []
    t = LINE - HOUR
    while t < LINE + 2 * 86400:
        rep2.append(_retime(fresh, t))
        t += 300
    f3 = _write(tmp_path / "pinned2.wpir.csv", rep2)
    same("pinned (fresh)", _cfgd(DEMO), base + [f3], tmp_path, expect_fallback="join_pinned")


def test_windows_gaps_partial_days_and_one_cell(tmp_path):
    """A baseline window starting mid-day and ending mid-cell (a partial day), an 18 h gap
    (three empty cells), and a window of one cell."""
    files = _files(DEMO)
    d0 = LINE - 6 * HOUR
    same("partial window", _cfgd(DEMO), files, tmp_path, window=[(d0 + 5 * HOUR + 17, d0 + 3 * 86400 + 4 * HOUR)])
    base = _trimmed_demo(tmp_path, LINE - 86400, LINE + 3 * 86400)
    cut = []
    for f in base:
        rows = [r for r in _rows(f) if not (lambda t: t is not None and LINE <= t < LINE + 3 * CELL)(ir.row_time(r))]
        cut.append(_write(tmp_path / ("gap-" + f.name), rows, sentinel=True))
    b = same("a gap", _cfgd(DEMO), cut, tmp_path, js=True)
    assert sum(1 for n in b["part"].counts if n == 0) >= 3
    one = [_write(tmp_path / "one.wpir.csv", [r for r in _rows(_files(DEMO)[0])
                                              if (lambda t: t is not None and LINE - CELL <= t < LINE)(ir.row_time(r))],
                  sentinel=True)]
    b = same("one cell", _cfgd(DEMO), one, tmp_path, js=True)
    assert len(b["part"].cells) == 1


def _synth_ir(tmp: Path, *flags, days: int = 4, live_day=None) -> list[Path]:
    from webprint import synth
    d = tmp / ("synth-" + "-".join(f.strip("-") for f in flags))
    kw = dict(vary_days="--vary-days" in flags, long_sessions="--long-sessions" in flags,
              boundary_joins="--boundary-joins" in flags,
              gap_days=(2,) if "--gap-days" in flags else ())
    old = synth.LIVE_DAY
    if live_day is not None:
        synth.LIVE_DAY = live_day
    try:
        paths = synth.generate(d, seed=7, days=days, **kw)
    finally:
        synth.LIVE_DAY = old
    out = d / "bl.wpir.csv"
    ir.project_files([paths["baseline"], paths["baseline_extras"]], out)
    return [out]


def test_synth_variants_non_identical_days_long_sessions_boundary_joins_gap_day(tmp_path):
    """design 16.4: --vary-days --long-sessions --boundary-joins --gap-days 2 at 6 h and 1 h."""
    files = _synth_ir(tmp_path, "--vary-days", "--long-sessions", "--boundary-joins", "--gap-days")
    b = same("variants 6 h", _cfgd(DEMO), files, tmp_path, js=True)
    assert b["build"].stats["carriedJoinGroups"] > 0 and b["build"].stats["restarts"] == 0
    assert sum(1 for n in b["part"].counts if n == 0) >= 3, b["part"].counts
    same("variants 1 h", _cfgd(DEMO), files, tmp_path, cell_s=HOUR, js=True)


def test_a_dst_change_and_non_utc_time_zones(tmp_path):
    """A window crossing the US DST change (2027-03-14): the digest is the same with TZ set to
    America/New_York, Asia/Kolkata and Australia/Lord_Howe as in UTC (nothing reads local
    time), and equals the one-shot and the browser's."""
    files = _synth_ir(tmp_path, "--boundary-joins", days=4,
                      live_day=datetime(2027, 3, 16, tzinfo=timezone.utc))
    b = same("dst", _cfgd(DEMO), files, tmp_path, js=True)
    c0 = b["part"].cells[0]["s0"]
    assert c0 < datetime(2027, 3, 14, 7, tzinfo=timezone.utc).timestamp() < b["part"].cells[-1]["s1"]
    script = (
        "import json, sys, tempfile; from pathlib import Path; "
        "from webprint import sliced, statedigest as SD; from webprint.config import Config; "
        "from webprint.engine import build_baseline; "
        "c = Config.from_dict(json.load(open(sys.argv[1]))); c.workers = 1; d = tempfile.mkdtemp(); "
        "p = sliced.partition_ir(sys.argv[2:], Path(d)); r = sliced.build_sliced(c, p)[0]; "
        "st = build_baseline(r, c); st.version = 1; r.close(); print(SD.state_digests(st)['state'])")
    (tmp_path / "c.json").write_text(json.dumps(_cfgd(DEMO)), encoding="utf-8")
    outs = set()
    for tz in ("UTC", "America/New_York", "Asia/Kolkata", "Australia/Lord_Howe"):
        p = subprocess.run([sys.executable, "-c", script, str(tmp_path / "c.json"), *map(str, files)],
                           cwd=str(ROOT), env=dict(os.environ, TZ=tz), capture_output=True, text=True,
                           timeout=1200)
        assert p.returncode == 0, p.stderr[-3000:]
        outs.add(p.stdout.strip())
    assert outs == {b["digest"]["state"]}


# ----------------------------------------------------------------------------- partials

class _Stop(Exception):
    pass


def test_partials_resume_after_a_kill_reuse_corruption_and_expiry(tmp_path):
    """--partials: a build stopped after cell 6 resumes and builds only the cells not stored;
    the same window again builds nothing; a corrupt stored block is found and only its cell is
    built again; expired entries are deleted; Delete removes every file. The manifest holds no
    address. The state is the one-shot's every time."""
    files = _synth_ir(tmp_path, "--boundary-joins", "--long-sessions", days=3)
    cfgd = _cfgd(DEMO)
    want = oneshot(cfgd, files, tmp_path)["digest"]
    P = tmp_path / "partials"

    def stop_after(n):
        def f(ev):
            if ev.get("how") == "built" and ev["cell"] >= n:
                raise _Stop()
        return f
    with pytest.raises(_Stop):
        sliced_build(cfgd, files, tmp_path, store=sliced.PartialStore(P), cache=True, progress=stop_after(6))
    b = sliced_build(cfgd, files, tmp_path, store=sliced.PartialStore(P), cache=True)
    assert b["digest"] == want
    n = len(b["part"].cells)
    assert b["built"] == list(range(7, n)), b["built"]
    assert b["build"].stats["reused"] == 7
    again = sliced_build(cfgd, files, tmp_path, store=sliced.PartialStore(P), cache=True)
    assert again["built"] == [] and again["build"].stats["reused"] == n and again["digest"] == want
    man = (P / "manifest.json").read_text(encoding="utf-8")
    assert not re.search(r"\b\d{1,3}(\.\d{1,3}){3}\b", man), "no address in the manifest"
    # a flipped byte in one stored cell's partition block: that cell only is built again
    st = sliced.PartialStore(P)
    names = sorted(st.entries, key=lambda k: (st.entries[k]["i"], st.entries[k]["variant"]))
    victim = next(k for k in names if st.entries[k]["i"] == 3 and st.entries[k]["variant"] == "chain")
    f = P / "c" / f"{victim}.wpy"
    data = bytearray(f.read_bytes())
    fh = sliced._File(bytes(data), None)
    off, ln, _sha = fh.header["blocks"][sliced.B_PARTS]      # partition 0 (the head tuples come last)
    data[fh.body + off + ln // 2] ^= 0xFF
    f.write_bytes(bytes(data))
    c = sliced_build(cfgd, files, tmp_path, store=sliced.PartialStore(P), cache=True)
    assert c["digest"] == want and c["built"] == [3], c["built"]
    assert c["build"].stats["corrupt"] == 1
    # expiry: a clock 49 h later deletes every entry (48 h idle TTL) and its files
    later = time.time() + 49 * 3600
    st = sliced.PartialStore(P, now=lambda: later)
    assert st.entries == {} and not any((P / "c").iterdir()) and not any((P / "k").iterdir())
    d = sliced_build(cfgd, files, tmp_path, store=sliced.PartialStore(P), cache=True)
    assert d["digest"] == want and len(d["built"]) == n
    sliced.PartialStore(P).delete_all()
    assert not any((P / "c").iterdir()) and json.loads((P / "manifest.json").read_text())["entries"] == {}


def test_partials_next_day_rolling_window_reuses_and_rebases(tmp_path):
    """Window W, then the next day's window (shifted by a day, its end mid-cell): the stored
    cells are reused (the fresh day-start variant, D8) or rebased through their heads (10.3);
    only the new cells are built; the state equals a fresh one-shot of the new window."""
    files = _files(DEMO)
    cfgd = _cfgd(DEMO)
    ts = [t for t in (ir.row_time(r) for r in ir.iter_rows(files)) if t is not None]
    d0 = (int(min(ts)) // 86400) * 86400
    P = tmp_path / "partials"
    w1 = [(d0 + 86400, d0 + 5 * 86400)]
    a = sliced_build(cfgd, files, tmp_path, window=w1, store=sliced.PartialStore(P), cache=True)
    assert a["digest"] == oneshot(cfgd, files, tmp_path, w1)["digest"]
    assert a["build"].stats["fresh"] >= 3
    w2 = [(d0 + 2 * 86400, d0 + 6 * 86400 + 3 * HOUR)]
    b = sliced_build(cfgd, files, tmp_path, window=w2, store=sliced.PartialStore(P), cache=True)
    assert b["digest"] == oneshot(cfgd, files, tmp_path, w2)["digest"]
    s = b["build"].stats
    assert s["reused"] + s["rebased"] == 12 and b["built"] == [12, 13, 14, 15, 16], (s, b["built"])


# ----------------------------------------------------------------------------- CLI

def test_cli_ir_run_and_baseline_with_baseline_days(tmp_path):
    """`ir run --baseline-days` gives the report without it; `webprint baseline --baseline-days`
    the same state; the sliced flags need --baseline-days; --partials reuses on a second run."""
    from webprint import cli
    m = _man(AGW)
    common = ["run", "--config", str(AGW / "config.json"), "--baseline", *map(str, _files(AGW)),
              "--live", *[str(AGW / f) for f in m["live"]], "--canonical"]
    assert ir.main(common + ["--report", str(tmp_path / "a.json")]) == 0
    assert ir.main(common + ["--report", str(tmp_path / "b.json"), "--baseline-days",
                             "--partials", str(tmp_path / "p")]) == 0
    assert ir.main(common + ["--report", str(tmp_path / "c.json"), "--baseline-days", "--cell-s", "3600",
                             "--partials", str(tmp_path / "p")]) == 0
    a = (tmp_path / "a.json").read_text()
    assert (tmp_path / "b.json").read_text() == a == (tmp_path / "c.json").read_text()
    assert ir.main(common + ["--report", str(tmp_path / "d.json"), "--partials", str(tmp_path / "p")]) == 2
    assert ir.main(common + ["--report", str(tmp_path / "d.json"), "--baseline-days", "--cell-s", "1000"]) == 2
    # webprint baseline on raw logs
    from webprint import synth
    paths = synth.generate(tmp_path / "s", seed=3, days=3, boundary_joins=True)
    logs = [str(paths["baseline"]), str(paths["baseline_extras"])]
    assert cli.main(["baseline", *logs, "--state", str(tmp_path / "s1"), "--workers", "1"]) == 0
    assert cli.main(["baseline", *logs, "--state", str(tmp_path / "s2"), "--workers", "1",
                     "--baseline-days", "--partials", str(tmp_path / "p2")]) == 0
    from webprint.engine import State
    d1 = SD.state_digests(State.load(tmp_path / "s1"))
    d2 = SD.state_digests(State.load(tmp_path / "s2"))
    assert {k: v for k, v in d1.items() if k != "meta"} == {k: v for k, v in d2.items() if k != "meta"}
    assert cli.main(["baseline", *logs, "--state", str(tmp_path / "s3"), "--cell-s", "3600"]) == cli.EXIT_USAGE


def test_fetch_cells_the_browser_s_cell_slices(tmp_path, monkeypatch):
    """`ir fetch --cells`: per UTC 6 h cell, the web events of [p0 - pad, p1 + pad) in disjoint
    slices with the cell's window clause, the extras over the same range, every file keeping
    the cell's window."""
    seen = []

    def fake(url, search, earliest, latest, **kw):
        seen.append((search, earliest, latest))
        yield b"cat,f00\r\n~end,\r\n"

    monkeypatch.setattr(ir, "export_search", fake)
    e = datetime(2026, 12, 8, 3, tzinfo=timezone.utc).timestamp()
    l = e + 9 * HOUR
    res = ir.fetch("https://splunk:8089", e, l, tmp_path, auth="x", slice_s=7200, pad=600, cells=True)
    cells = sliced.cells_of([(e, l)])
    assert [(c["s0"], c["s1"]) for c in cells] == [(e, e + 3 * HOUR), (e + 3 * HOUR, l)]
    web = [(s, a, b) for s, a, b in seen if "webprint_ir_web" in s]
    assert [(a, b) for _, a, b in web] == [(e - 600, e + 6600), (e + 6600, e + 3 * HOUR + 600),
                                           (e + 3 * HOUR - 600, e + 3 * HOUR + 6600),
                                           (e + 3 * HOUR + 6600, e + 3 * HOUR + 13800),
                                           (e + 3 * HOUR + 13800, e + 3 * HOUR + 21000),
                                           (e + 3 * HOUR + 21000, l + 600)]
    assert web[0][0] == ir.window_web_search(e, e + 3 * HOUR)
    ext = [(a, b) for s, a, b in seen if s == "`webprint_ir_extras`"]
    assert ext == [(e - 600, e + 3 * HOUR + 600), (e + 3 * HOUR - 600, l + 600)]
    for p in res["files"]:
        meta = json.loads(Path(p).read_text().splitlines()[0][4:])
        k = int(Path(p).name[1:6])
        assert meta["window"] == [cells[k]["s0"], cells[k]["s1"]]


# ----------------------------------------------------------------------------- 1M

@pytest.mark.slow
def test_the_1m_fixture_sliced_equals_one_shot_and_the_browser(tmp_path):
    """The 1M fixture (`webprint synth --scale`, about 1M baseline records over 7 days,
    generated here and deleted): the Python sliced build = the Python one-shot = the browser's
    sliced build (Node), state digest. Prints the times and peak RSS (PERFORMANCE.md)."""
    from webprint import synth
    import resource
    d = tmp_path / "scale"
    synth.generate_scale(d, records=1_142_857, days=8, seed=7, workers=4)
    logs = sorted((d / "baseline").glob("*.jsonl"))
    irf = tmp_path / "bl1m.wpir.csv"
    ir.project_files(logs, irf)
    shutil.rmtree(d)
    cfgd = json.loads((DEMO / "config.json").read_text(encoding="utf-8"))
    t = time.time()
    a = oneshot(dict(cfgd), [irf], tmp_path)
    t1 = time.time() - t
    t = time.time()
    b = sliced_build(dict(cfgd), [irf], tmp_path)
    t2 = time.time() - t
    rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss // 1024
    recs = b["build"].stats["records"]
    print(f"\n1M fixture: {recs} records, {len(b['part'].cells)} cells; one-shot {t1:.0f} s, "
          f"sliced {t2:.0f} s; peak RSS {rss} MB; carried groups {b['build'].stats['carriedJoinGroups']}")
    assert recs > 900_000 and b["fallback"] is None
    assert b["run"] == a["run"] and b["stats"] == a["stats"] and b["digest"] == a["digest"]
    if HAVE_NODE:
        cp = tmp_path / "config.json"
        cp.write_text(json.dumps(cfgd), encoding="utf-8")
        t = time.time()
        j = js_sliced([irf], cp)
        print(f"1M fixture: the browser's sliced build (Node) {time.time() - t:.0f} s")
        assert j["state"] == b["digest"]
