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


# ------------------------------------------------------------------- Threat IPs (23)

def _has_ips() -> bool:
    try:
        import webprint.ipstats  # noqa: F401
    except ImportError:
        return False
    return True


needs_ips = pytest.mark.skipif(not _has_ips(), reason="webprint has no ipstats yet (splunk/DESIGN.md 23)")


def assert_ips_same(py_text: str, js_text: str, what: str) -> dict:
    """report.ips of both engines byte-identical (canonical form); returns Python's block. The
    whole report is compared elsewhere; this names the first differing ips path on its own."""
    from webprint import ir
    py, js = json.loads(py_text), json.loads(js_text)
    assert "ips" in py and "ips" in js, f"{what}: report.ips missing ({'ips' in py}, {'ips' in js})"
    if ir.canonical(py["ips"]) != ir.canonical(js["ips"]):
        d = first_diff(py["ips"], js["ips"], "/ips")
        assert d is None, f"{what}: first difference at {d}"
    return py["ips"]


@needs_node
@needs_ips
def test_demo_ips_identical(demo):
    ips = assert_ips_same(demo["py"]["report"], (demo["js"] / "report.json").read_text(encoding="utf-8"),
                          "demo report.ips")
    assert ips["version"] == 1 and ips["unit"] == "hour" and ips["buckets"] == 24
    rows = {r["ip"]: r for r in ips["rows"]}
    a = rows["203.0.113.150"]
    assert (a["requests"], a["full_chain"], a["devices"], a["aggressiveness"]) == (801, True, ["web-iis01"], "spray")
    assert [r["ip"] for r in ips["rows"][:4]] == ["203.0.113.150", "203.0.113.88", "198.51.100.160",
                                                  "198.51.100.23"]
    assert ips["rows_kept"] <= ips["rows_total"] and ips["totals"]["thin_ips"] > 0
    # Azure resources (DESIGN.md 25.5): the attacker's rows list the estate's resources, the
    # totals hold the table and its rollups
    assert a["resources"] and all(e["requests"] > 0 for e in a["resources"])
    assert {e["type"] for e in a["resources"]} <= {"frontdoor", "waf", "apim", "appservice"}
    res = ips["totals"]["resources"]
    assert res["total"] >= len(res["rows"]) > 0 and res["subscriptions"] and res["resource_groups"]
    assert all(e["malicious_ips"] is not None for e in res["rows"])
    if _ir_version(DEMO / "live.wpir.csv.gz") >= 2:       # whole ids: the parts parse
        assert all(e["subscription"] for e in res["rows"])


@needs_node
@needs_ips
@pytest.mark.parametrize("variant", ["no-patterns", "ip+ua"])
def test_demo_ips_variant_identical(tmp_path, variant):
    """report.ips with the pattern layers off (no attacks, campaigns or devices) and in ip+ua
    mode (rows merge the address's UA-family sessions)."""
    over = {"no-patterns": {"patterns": ""}, "ip+ua": {"entity_mode": "ip+ua"}}[variant]
    compare(DEMO, tmp_path, over)
    py = json.loads((tmp_path / "js" / "report.json").read_text(encoding="utf-8"))
    assert "ips" in py and py["ips"]["rows"]


def _ir_version(path: Path) -> int:
    import gzip
    with gzip.open(path, "rt", encoding="utf-8") as fp:
        return int(json.loads(fp.readline()[4:]).get("ir", 1))


def _strip_resources(report: dict) -> dict:
    """The report without what only the whole resource ids give (DESIGN.md 25.5)."""
    ips = report.get("ips") or {}
    (ips.get("totals") or {}).pop("resources", None)
    for r in ips.get("rows") or ():
        r.pop("resources", None)
        r.pop("resources_more", None)
    return report


@needs_node
@needs_ips
def test_ir_v1_reads_the_same(estate3, tmp_path):
    """Old IR (version 1: the web resourceid slot holds the last segment only) gives the same
    report as IR 2 in both engines, but for report.ips resources; and the two engines agree on
    the old file."""
    from webprint import ir
    if _ir_version(estate3 / "live.wpir.csv.gz") < 2:
        pytest.skip("the projection writes IR 1")
    old = tmp_path / "v1"
    old.mkdir()
    for name in FILES:
        rows = []
        for row in ir.iter_rows([estate3 / name]):
            if row[0] in ir.WEB_CATS and row[2]:
                row = list(row)
                row[2] = row[2].rstrip("/").rsplit("/", 1)[-1]
            rows.append(row)
        ir.write_ir(rows, old / name, {"ir": 1, "kind": "mixed"})
    shutil.copy(estate3 / "config.json", old / "config.json")
    assert _ir_version(old / "live.wpir.csv.gz") == 1
    compare(old, tmp_path / "cmp", {})                     # Python and JS on IR 1
    cfg = json.loads((estate3 / "config.json").read_text(encoding="utf-8"))
    v1 = json.loads((tmp_path / "cmp" / "js" / "report.json").read_text(encoding="utf-8"))
    v2 = json.loads(run_python(estate3, cfg)["report"])
    ids = [e["id"] for e in v1["ips"]["totals"]["resources"]["rows"]]
    assert ids and not any("/" in x for x in ids)
    assert all(e["subscription"] is None for e in v1["ips"]["totals"]["resources"]["rows"])
    assert any(e["subscription"] for e in v2["ips"]["totals"]["resources"]["rows"])
    assert ir.canonical(_strip_resources(v1)) == ir.canonical(_strip_resources(v2))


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
    if "ips" in rep:                                  # Threat IPs (23.7): the target's rows only
        from webprint.target import Target
        tg = Target.parse([x for t in target for x in t.split(",")])
        assert rep["ips"]["rows"] and all(tg.contains(r["ip"]) for r in rep["ips"]["rows"])
        assert "ips_population" in t["partial"]
        if rep["ips"]["totals"]["signins"] is not None:
            assert rep["ips"]["totals"]["signins"]["ips_without_web"] is None
        if case == "ip":
            r = rep["ips"]["rows"][0]
            assert (r["ip"], r["requests"], r["full_chain"]) == ("203.0.113.150", 801, True)
            assert r["resources"]
            assert rep["ips"]["totals"]["resources"]["total"] == len(r["resources"]) + r["resources_more"]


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
