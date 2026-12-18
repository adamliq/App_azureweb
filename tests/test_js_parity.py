"""JS parity (splunk/DESIGN.md 16.3): the browser engine (splunk/ui/src/engine) against the Python
engine on the same IR.

The Python side is ``webprint.ir.run`` (baseline, tune --apply, detect --detail, heuristic
analyst); the JS side is ``node splunk/ui/tools/parity_dump.mjs``, which runs the same flow. The
canonical reports (``ir.canonical``) and tune outputs must be byte-identical; the tolerances of
``splunk/ui/test/parity_tolerances.json`` are applied first (none are in use today). The demo IR
is also compared stage by stage (aggregates, fingerprints, vectors), so a difference names the
first diverging session. A golden test keeps ``splunk/ui/src/engine/generated`` current.
"""
from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
UI = ROOT / "splunk" / "ui"
DEMO = ROOT / "docs" / "demo" / "data"
DUMP = UI / "tools" / "parity_dump.mjs"
GENERATED = UI / "src" / "engine" / "generated"
TOLERANCES = UI / "test" / "parity_tolerances.json"
NODE = shutil.which("node")
FILES = ["baseline.wpir.csv.gz", "baseline_extras.wpir.csv.gz", "live.wpir.csv.gz",
         "live_extras.wpir.csv.gz"]


def _node_ok() -> bool:
    if not NODE:
        return False
    try:
        v = subprocess.run([NODE, "--version"], capture_output=True, text=True, timeout=30).stdout
        return int(v.strip().lstrip("v").split(".")[0]) >= 22
    except (OSError, ValueError, subprocess.SubprocessError):
        return False


needs_node = pytest.mark.skipif(not _node_ok(), reason="node >= 22 is needed for the JS engine")


# ------------------------------------------------------------------------------- helpers

def first_diff(a, b, path: str = "") -> str | None:
    """The JSON path of the first difference of two parsed documents (None when equal)."""
    if type(a) is not type(b) and not (isinstance(a, (int, float)) and isinstance(b, (int, float))):
        return f"{path or '/'}: {type(a).__name__} {str(a)[:120]!r} != {type(b).__name__} {str(b)[:120]!r}"
    if isinstance(a, dict):
        for k in sorted(set(a) | set(b)):
            if k not in a or k not in b:
                return f"{path}/{k}: only in {'python' if k in a else 'js'}"
            d = first_diff(a[k], b[k], f"{path}/{k}")
            if d:
                return d
        return None
    if isinstance(a, list):
        for i, (x, y) in enumerate(zip(a, b)):
            sid = x.get("session_id") if isinstance(x, dict) else None
            d = first_diff(x, y, f"{path}[{i}{' ' + sid if sid else ''}]")
            if d:
                return d
        if len(a) != len(b):
            return f"{path}: {len(a)} items != {len(b)}"
        return None
    if a != b:
        return f"{path or '/'}: {str(a)[:120]!r} != {str(b)[:120]!r}"
    return None


def _tolerances() -> list[dict]:
    doc = json.loads(TOLERANCES.read_text(encoding="utf-8"))
    return [t for t in doc.get("tolerances", ()) if t.get("active", True)]


def _get(doc, path: str):
    cur = doc
    for part in path.strip("/").split("/"):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return None, None
    return cur, part


def apply_tolerances(py: dict, js: dict) -> None:
    """For each tolerated path (class T1: equal or one unit in the n-th decimal), copy the
    Python value into the JS document when it is within the tolerance."""
    for t in _tolerances():
        a, _ = _get(py, t["path"])
        b, _ = _get(js, t["path"])
        if not isinstance(a, (int, float)) or not isinstance(b, (int, float)):
            continue
        if abs(a - b) <= 10 ** -int(t["decimals"]) * 1.000001:
            parent, key = _get(js, t["path"].rsplit("/", 1)[0])[0], t["path"].rsplit("/", 1)[1]
            parent[key] = a


def assert_same(py_text: str, js_text: str, what: str) -> None:
    if py_text == js_text:
        return
    py, js = json.loads(py_text), json.loads(js_text)
    apply_tolerances(py, js)
    d = first_diff(py, js)
    assert d is None, f"{what}: first difference at {d}"


def run_node(data: Path, out: Path, *extra: str, cfg: Path | None = None) -> subprocess.Popen:
    cmd = [NODE, str(DUMP), "--dir", str(data), "--out", str(out),
           "--baseline", ",".join(FILES[:2]), "--live", ",".join(FILES[2:])]
    if cfg is not None:
        cmd += ["--config", str(cfg)]
    return subprocess.Popen(cmd + list(extra), cwd=str(UI), stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, text=True)


def wait_node(p: subprocess.Popen) -> None:
    out, err = p.communicate(timeout=1800)
    assert p.returncode == 0, f"parity_dump failed:\n{err[-4000:]}"


def run_python(data: Path, cfg: dict, *, learn: bool = False) -> dict:
    from webprint import ir
    res = ir.run(cfg=cfg, baseline=[data / f for f in FILES[:2]], live=[data / f for f in FILES[2:]],
                 learn=learn)
    return {"report": ir.canonical(res["report"]), "tune": ir.canonical(res["tune"]),
            "results": ir.canonical(res["results"]) if res.get("results") else None}


def compare(data: Path, out: Path, cfg_over: dict, *, learn: bool = False) -> None:
    """Python and JS on one IR directory (the node process runs while Python works)."""
    cfg = json.loads((data / "config.json").read_text(encoding="utf-8"))
    cfg.update(cfg_over)
    cpath = out / "config.json"
    out.mkdir(parents=True, exist_ok=True)
    cpath.write_text(json.dumps(cfg), encoding="utf-8")
    p = run_node(data, out / "js", *(["--learn"] if learn else []), cfg=cpath)
    try:
        py = run_python(data, cfg, learn=learn)
    finally:
        wait_node(p)
    assert_same(py["tune"], (out / "js" / "tune.json").read_text(encoding="utf-8"), "tune")
    assert_same(py["report"], (out / "js" / "report.json").read_text(encoding="utf-8"), "report")
    if py["results"] is not None:
        assert_same(py["results"], (out / "js" / "results.json").read_text(encoding="utf-8"),
                    "results")


# --------------------------------------------------------------------------- generated files

def test_generated_files_current(tmp_path):
    """splunk/ui/src/engine/generated equals a fresh `python -m webprint.jsexport`."""
    from webprint import jsexport
    jsexport.write(tmp_path)
    for name in jsexport.FILES:
        fresh = (tmp_path / name).read_text(encoding="utf-8")
        have = (GENERATED / name).read_text(encoding="utf-8")
        assert fresh == have, f"generated/{name} is stale: run python -m webprint.jsexport"


def test_tolerances_file_is_valid():
    doc = json.loads(TOLERANCES.read_text(encoding="utf-8"))
    for t in doc.get("tolerances", ()):
        assert t["class"] in ("T1", "T2") and t["path"].startswith("/") and t.get("reason")
        assert isinstance(t["decimals"], int)


# ------------------------------------------------------------------------------- demo IR

@pytest.fixture(scope="module")
def demo(tmp_path_factory):
    """The demo IR (synthetic estate, seed 7) through both engines, with stage dumps."""
    out = tmp_path_factory.mktemp("demo")
    p = run_node(DEMO, out / "js", "--stages", cfg=DEMO / "config.json")
    try:
        py = run_python(DEMO, json.loads((DEMO / "config.json").read_text(encoding="utf-8")))
    finally:
        wait_node(p)
    return {"py": py, "js": out / "js"}


@needs_node
def test_demo_report_identical(demo):
    assert_same(demo["py"]["tune"], (demo["js"] / "tune.json").read_text(encoding="utf-8"), "tune")
    assert_same(demo["py"]["report"], (demo["js"] / "report.json").read_text(encoding="utf-8"),
                "report")


@needs_node
def test_demo_digest_matches_manifest(demo):
    """The browser demo checks this digest (docs/demo/data/manifest.json)."""
    man = json.loads((DEMO / "manifest.json").read_text(encoding="utf-8"))
    got = json.loads((demo["js"] / "summary.json").read_text(encoding="utf-8"))["report_sha256"]
    py = hashlib.sha256(demo["py"]["report"].encode("utf-8")).hexdigest()
    assert got == py
    if man["report"]["canonical_sha256"] != py:
        pytest.skip("docs/demo/data is older than the Python engine (regenerate with ir.demo)")
    assert got == man["report"]["canonical_sha256"]
    assert (demo["js"] / "tune.json").read_text(encoding="utf-8") == man["tune"]


def _lines(p: Path) -> list[str]:
    return p.read_text(encoding="utf-8").splitlines()


def _first_line_diff(py: list[str], js: list[str], what: str) -> None:
    for i, (a, b) in enumerate(zip(py, js)):
        if a != b:
            sid = json.loads(a).get("session_id")
            d = first_diff(json.loads(a), json.loads(b))
            pytest.fail(f"{what}: line {i} (session {sid}) differs at {d}")
    assert len(py) == len(js), f"{what}: {len(py)} lines != {len(js)}"


@pytest.fixture(scope="module")
def demo_stages(tmp_path_factory):
    """Python stage dumps of the demo IR: aggregates of both runs, baseline fingerprints and
    vectors (the same passes engine.build_baseline makes, with one worker)."""
    import numpy as np
    from webprint import ir
    from webprint.baseline import ProfileStore
    from webprint.config import Config
    from webprint.engine import DIM, _FixedFronted, aggs_from_paths
    from webprint.fingerprint import doc_freq, fingerprint_agg, learn_stop_tokens
    from webprint.embed import HashingEmbedder
    tmp = tmp_path_factory.mktemp("stages")
    cfg = Config.from_dict(json.loads((DEMO / "config.json").read_text(encoding="utf-8")))
    cfg.workers = 1
    out: dict[str, list[str]] = {}
    for which, purpose in (("baseline", "baseline"), ("live", "detect")):
        rec = tmp / f"{which}.jsonl"
        ir.write_records([DEMO / f"{which}.wpir.csv.gz", DEMO / f"{which}_extras.wpir.csv.gz"], rec)
        with aggs_from_paths([rec], cfg, purpose=purpose) as run:
            out[f"aggs_{which}"] = [ir.canonical(a.to_dict()) for a in run]
            if which != "baseline":
                continue
            fps, df = [], {}
            from collections import Counter
            df = Counter()
            for path in run.parts:
                ps = ProfileStore(cfg)
                ps.window_start = run.window[0] if run.window else None
                ps.fronted = _FixedFronted(cfg, run.site_via)
                for a in run.iter_part(Path(path)):
                    fp = fingerprint_agg(a, ps, cfg, None, run.first_use)
                    ps.update(a)
                    doc_freq(df, fp.tokens)
                    fps.append(fp)
            out["fingerprints"] = [ir.canonical(fp.to_dict()) for fp in fps]
            emb = HashingEmbedder(DIM, learn_stop_tokens(df, len(fps), cfg))
            vec = []
            for fp in fps:
                row = emb.embed_one(fp.tokens)
                cols = sorted(row)
                bits = np.asarray([row[c] for c in cols], dtype=np.float32).view(np.uint32)
                vec.append(json.dumps({"session_id": fp.session_id, "indices": cols,
                                       "bits": [int(x) for x in bits]}, separators=(", ", ": ")))
            out["vectors"] = vec
    return out


@needs_node
@pytest.mark.parametrize("stage", ["aggs_baseline", "aggs_live", "fingerprints", "vectors"])
def test_demo_stage(demo, demo_stages, stage):
    js = _lines(demo["js"] / f"{stage}.jsonl")
    py = demo_stages[stage]
    if stage == "vectors":
        py = [json.dumps(json.loads(x), separators=(",", ":")) for x in py]
        js = [json.dumps(json.loads(x), separators=(",", ":")) for x in js]
    _first_line_diff(py, js, stage)


# ------------------------------------------------------------------- synthetic variants

@pytest.fixture(scope="module")
def estate3(tmp_path_factory):
    """A second synthetic estate (seed 3, 4 days) projected to IR."""
    from webprint import ir, synth
    out = tmp_path_factory.mktemp("estate3")
    paths = synth.generate(out / "raw", seed=3, days=4)
    for name in ("baseline", "baseline_extras", "live", "live_extras"):
        ir.project_files([paths[name]], out / f"{name}.wpir.csv.gz")
    shutil.copy(paths["config"], out / "config.json")
    return out


VARIANTS = {
    "default": ({}, False),
    "ip+ua": ({"entity_mode": "ip+ua"}, False),
    "learn": ({}, True),
    "patterns-off": ({"patterns": ""}, False),
    "no-library": ({"patterns": "motifs,archetypes,campaigns,extras"}, False),
    "no-motifs": ({"patterns": "library,archetypes,campaigns,extras"}, False),
    "no-archetypes": ({"patterns": "library,motifs,campaigns,extras"}, False),
    "no-campaigns": ({"patterns": "library,motifs,archetypes,extras"}, False),
    "no-extras": ({"patterns": "library,motifs,archetypes,campaigns"}, False),
}


@needs_node
@pytest.mark.parametrize("variant", sorted(VARIANTS))
def test_estate3_variant(estate3, tmp_path, variant):
    over, learn = VARIANTS[variant]
    compare(estate3, tmp_path, over, learn=learn)


# ------------------------------------------------------------------- targeted runs (22.9)

LIVE_WINDOW = (1797206400.0, 1797292800.0)          # the demo's live day, 2026-12-14
TARGETED = {
    "ip": (["203.0.113.150"], None),
    "cidr": (["203.0.113.0/24"], LIVE_WINDOW),       # a net: view kept, the window in report.target
    "two-ips": (["198.51.100.23,192.0.2.150"], None),
}


def compare_targeted(data: Path, out: Path, target: list[str], live_window=None) -> dict:
    """`python -m webprint.ir run --target-ip` against `parity_dump.mjs --target-ip` on one IR
    directory: canonical reports and results byte-identical. Returns the parsed report."""
    from webprint import ir
    cfg = json.loads((data / "config.json").read_text(encoding="utf-8"))
    out.mkdir(parents=True, exist_ok=True)
    extra: list[str] = []
    for t in target:
        extra += ["--target-ip", t]
    if live_window:
        extra += ["--live-window", f"{live_window[0]:.0f},{live_window[1]:.0f}"]
    p = run_node(data, out / "js", *extra, cfg=data / "config.json")
    try:
        res = ir.run(cfg=cfg, baseline=[data / f for f in FILES[:2]], live=[data / f for f in FILES[2:]],
                     target=[x for t in target for x in t.split(",")], live_window=live_window)
    finally:
        wait_node(p)
    py_report = ir.canonical(res["report"])
    assert_same(py_report, (out / "js" / "report.json").read_text(encoding="utf-8"), "targeted report")
    if res.get("results"):
        assert_same(ir.canonical(res["results"]),
                    (out / "js" / "results.json").read_text(encoding="utf-8"), "targeted results")
    return json.loads(py_report)


def _has_target_run() -> bool:
    import inspect
    from webprint import ir
    return "target" in inspect.signature(ir.run).parameters


needs_target = pytest.mark.skipif(not _has_target_run(), reason="webprint.ir.run has no target yet")


@needs_node
@needs_target
@pytest.mark.parametrize("case", sorted(TARGETED))
def test_targeted_identical(tmp_path, case):
    target, window = TARGETED[case]
    rep = compare_targeted(DEMO, tmp_path, target, window)
    t = rep["target"]
    assert t["requests"] > 0 and t["sessions"] > 0
    assert rep["clusters"] == [] and rep["archetypes"] == []
    if case == "ip":
        camp = [c for c in rep["campaigns"] if "203.0.113.150" in c.get("ips", [])]
        assert camp and camp[0]["kill_chain"]["full_chain"]
    if case == "cidr":
        assert t["nets"] == ["net:203.0.113.0/24"]
        assert t["window"] == {"start": "2026-12-14T00:00:00Z", "end": "2026-12-15T00:00:00Z"}


@pytest.fixture(scope="module")
def demo_v6(tmp_path_factory):
    """The demo IR with 203.0.113.150 rewritten to 2001:db8:5::96 (the estate has no IPv6
    clients), in every file, so both engines read the same text."""
    import gzip
    out = tmp_path_factory.mktemp("demo_v6")
    for name in FILES:
        text = gzip.decompress((DEMO / name).read_bytes()).decode("utf-8")
        (out / name).write_bytes(gzip.compress(
            text.replace("203.0.113.150", "2001:db8:5::96").encode("utf-8"), mtime=0))
    shutil.copy(DEMO / "config.json", out / "config.json")
    return out


@needs_node
@needs_target
def test_targeted_ipv6_identical(demo_v6, tmp_path):
    rep = compare_targeted(demo_v6, tmp_path, ["2001:db8:5::/64"])
    assert rep["target"]["cidrs"] == ["2001:db8:5::/64"]
    ents = {a["entity"] for a in rep["anomalies"]}
    assert "ip:2001:db8:5::96" in ents


if __name__ == "__main__":  # pragma: no cover
    sys.exit(pytest.main([__file__, "-q"]))
