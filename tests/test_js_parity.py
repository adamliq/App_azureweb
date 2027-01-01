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
import random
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


def run_node(data: Path, out: Path, *extra: str, cfg: Path | None = None,
             baseline: bool = True) -> subprocess.Popen:
    cmd = [NODE, str(DUMP), "--dir", str(data), "--out", str(out)]
    cmd += ["--baseline", ",".join(FILES[:2])] if baseline else ["--no-baseline"]
    cmd += ["--live", ",".join(FILES[2:])]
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


HIFI_DUMP = r"""
import { readFileSync, writeFileSync } from "node:fs";
import { pathToFileURL } from "node:url";
const [eng, inp, out] = process.argv.slice(2);
const H = await import(pathToFileURL(eng + "/hifi.js").href);
const A = await import(pathToFileURL(eng + "/aifid.js").href);
const { Config } = await import(pathToFileURL(eng + "/config.js").href);
const { report, threat_ips, cfg, meta } = JSON.parse(readFileSync(inp, "utf8"));
const c = Config.fromDict(cfg);
const res = { exports: {}, evaluate: {}, aifid: {} };
for (const mode of ["hide", "show"]) res.evaluate[mode] = H.evaluate(report, threat_ips, c, { allowlisted: mode });
for (const f of H.FORMATS) res.exports[f] = H.exportHifi(res.evaluate.hide.rows, f, meta);
for (const r of report.ips.rows) res.aifid[r.ip] = A.reasons(report, r.ip, c);
writeFileSync(out, JSON.stringify(res));
"""


@needs_node
def test_hifi_exports_identical(demo, tmp_path):
    """High-fidelity selection, its three exports (byte for byte) and the AI-fidelity reasons
    of every Threat IPs address: engine/hifi.js and aifid.js == webprint/hifi.py and aifid.py
    on the demo report."""
    from webprint import aifid, hifi
    from webprint.config import Config
    cfg_d = json.loads((DEMO / "config.json").read_text(encoding="utf-8"))
    cfg = Config.from_dict(cfg_d)
    report = json.loads(demo["py"]["report"])
    ti = list(cfg_d.get("threat_ips") or [])
    meta = {"run": "demo", "window_end": (report.get("window") or {}).get("end")}
    inp, out, script = tmp_path / "in.json", tmp_path / "out.json", tmp_path / "hifi_dump.mjs"
    inp.write_text(json.dumps({"report": report, "threat_ips": ti, "cfg": cfg_d, "meta": meta}),
                   encoding="utf-8")
    script.write_text(HIFI_DUMP, encoding="utf-8")
    p = subprocess.run([NODE, str(script), str(UI / "src" / "engine"), str(inp), str(out)],
                       cwd=str(UI), capture_output=True, text=True, timeout=600)
    assert p.returncode == 0, p.stderr[-2000:]
    js = json.loads(out.read_text(encoding="utf-8"))
    hide = hifi.evaluate(report, ti, cfg, allowlisted="hide")
    assert hide["rows"], "the demo has a High-fidelity address"
    assert js["evaluate"]["hide"] == json.loads(json.dumps(hide))
    assert js["evaluate"]["show"] == json.loads(json.dumps(hifi.evaluate(report, ti, cfg,
                                                                         allowlisted="show")))
    for f in hifi.FORMATS:
        assert js["exports"][f] == hifi.export(hide["rows"], f, meta), f
    for r in report["ips"]["rows"]:
        assert js["aifid"][r["ip"]] == json.loads(json.dumps(aifid.reasons(report, r["ip"], cfg))), r["ip"]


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
    assert ips["version"] == 6 and ips["unit"] == "hour" and ips["buckets"] == 24
    rows = {r["ip"]: r for r in ips["rows"]}
    a = rows["203.0.113.150"]
    assert (a["requests"], a["full_chain"], a["devices"], a["aggressiveness"]) == (810, True, ["web-iis01"], "spray")
    assert [r["ip"] for r in ips["rows"][:4]] == ["203.0.113.150", "198.51.100.160", "203.0.113.88",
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
    """The report without what only the whole resource ids give (DESIGN.md 25.5): the
    `report.ips` resources and the identity fields of the `report.assets` rows."""
    ips = report.get("ips") or {}
    (ips.get("totals") or {}).pop("resources", None)
    for r in ips.get("rows") or ():
        r.pop("resources", None)
        r.pop("resources_more", None)
    for r in (report.get("assets") or {}).get("rows") or ():   # report.assets (DESIGN.md 27.9)
        for k in ("by_category", "id", "key", "name", "provider", "resource_group", "subscription"):
            r.pop(k, None)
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
            assert (r["ip"], r["requests"], r["full_chain"]) == ("203.0.113.150", 810, True)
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


def compare_targeted_cold(data: Path, out: Path, target: list[str], live_window=None) -> dict:
    """`python -m webprint.ir run --no-baseline --target-ip` against `parity_dump.mjs
    --no-baseline --target-ip` (splunk/DESIGN.md 22.12): canonical reports byte-identical."""
    from webprint import ir
    out.mkdir(parents=True, exist_ok=True)
    extra: list[str] = []
    for t in target:
        extra += ["--target-ip", t]
    if live_window:
        extra += ["--live-window", f"{live_window[0]:.0f},{live_window[1]:.0f}"]
    p = run_node(data, out / "js", *extra, cfg=data / "config.json", baseline=False)
    try:
        rp = out / "report_py.json"
        assert ir.main(["run", "--no-baseline", *extra, "--config", str(data / "config.json"),
                        "--live", *[str(data / f) for f in FILES[2:]], "--report", str(rp),
                        "--results", str(out / "results_py.jsonl"), "--canonical"]) == 0
    finally:
        wait_node(p)
    py_report = rp.read_text(encoding="utf-8")
    js_report = (out / "js" / "report.json").read_text(encoding="utf-8")
    assert_same(py_report, js_report, "targeted report without a baseline")
    assert hashlib.sha256(py_report.encode()).hexdigest() == \
        hashlib.sha256(js_report.encode()).hexdigest()
    assert (out / "js" / "tune.json").read_text(encoding="utf-8") == "null"
    return json.loads(py_report)


def _assert_cold(rep: dict) -> None:
    t = rep["target"]
    assert t["baseline"] == "none" and t["without_baseline"]
    assert t["sessions"] > 0 and rep["thresholds"]["outlier"] is None
    assert all("OUTLIER" not in a["types"] and a["nn_score"] is None for a in rep["anomalies"])
    assert all(c["new"] is None for c in rep.get("campaigns") or ())
    if "ips" in rep:
        assert all(r["baseline"] is None for r in rep["ips"]["rows"])
        assert rep["ips"]["totals"]["baseline"] is None
        assert rep["ips"]["totals"]["new_malicious"] is None


@needs_node
@needs_target
def test_targeted_no_baseline_identical(tmp_path):
    target, window = TARGETED["ip"]
    rep = compare_targeted_cold(DEMO, tmp_path, target, window)
    _assert_cold(rep)
    assert any(a["entity"] == "ip:203.0.113.150" for a in rep["anomalies"])


@needs_node
@needs_target
def test_targeted_no_baseline_ipv6_identical(demo_v6, tmp_path):
    rep = compare_targeted_cold(demo_v6, tmp_path, ["2001:db8:5::/64"])
    _assert_cold(rep)
    assert rep["target"]["cidrs"] == ["2001:db8:5::/64"]


# --------------------------------------------------------------- CISA matcher (design 7.2)

CISA_DUMP = UI / "tools" / "cisa_dump.mjs"
CISA_VECTORS = ROOT / "tests" / "fixtures" / "cisa" / "vectors.json"


def _cisa_fuzz(n: int, seed: int) -> list[dict]:
    """Random raw records built on the frozen vector records: every string leaf replaced by a
    mix of table needles (any case, encoded, between boundary characters), listed addresses in
    IP spellings, look-alikes, non-ASCII, astral and lone-surrogate characters, numbers, nested
    JSON text; keys in other cases; APIM headers as objects and as name/value lists."""
    import random
    from webprint import cisa
    rnd = random.Random(seed)
    m = cisa.default()
    inds = m.t["indicators"]
    edges = ["", " ", "/", "-", "_", ".", "a", "Z", "0", "9", "%2F", "%3d", "%2", "x%41", "\u212a",
             "\u0130", "\u00e9", "\U0001F600", "\ud800", "\"", "\\", ",", ":", "@", "=", "&", "\n", "%40"]
    ips = [i["value"] for i in inds if i["category"] == "ip"]

    def needle() -> str:
        i = rnd.choice(inds)
        v = rnd.choice(i["needles"]) if rnd.random() < 0.6 else i["value"]
        if rnd.random() < 0.3:
            v = "".join(c.upper() if rnd.random() < 0.5 else c for c in v)
        if rnd.random() < 0.15 and len(v) > 2:                 # look-alikes
            k = rnd.randrange(len(v))
            v = v[:k] + rnd.choice("aZ09-_.") + v[k + 1:]
        return v

    def ipspell() -> str:
        v = rnd.choice(ips)
        r = rnd.random()
        if r < 0.15 and ":" not in v:
            return "::ffff:" + v
        if r < 0.3:
            return f"[{v}]:{rnd.randrange(65536)}" if ":" in v else f"{v}:{rnd.randrange(65536)}"
        if r < 0.4 and ":" in v:
            import ipaddress
            return ipaddress.ip_address(v).exploded.upper()
        if r < 0.5 and ":" not in v:
            return "0" + v
        if r < 0.55:
            return f" {v}%eth0 " if ":" in v else f" {v} "
        return v

    def text() -> str:
        parts = []
        for _ in range(rnd.randrange(1, 5)):
            r = rnd.random()
            if r < 0.55:
                parts.append(rnd.choice(edges) + needle() + rnd.choice(edges))
            elif r < 0.7:
                parts.append(rnd.choice(edges) + ipspell() + rnd.choice(edges))
            else:
                parts.append("".join(rnd.choice("abcXYZ019-_./%=&:;é ") for _ in range(rnd.randrange(0, 12))))
        return "".join(parts)

    def leaf(v):
        if isinstance(v, str):
            r = rnd.random()
            if r < 0.6:
                return text()
            if r < 0.7:
                return ipspell()
            if r < 0.75:
                return json.dumps({"k": text(), "n": [1, 1.0, 12345678901234567890, True, None]},
                                  ensure_ascii=rnd.random() < 0.5)
            return v
        if isinstance(v, dict):
            out = {}
            for k, x in v.items():
                k2 = k.upper() if rnd.random() < 0.1 else k.lower() if rnd.random() < 0.1 else k
                out.setdefault(k2, leaf(x))
            return out
        if isinstance(v, list):
            return [leaf(x) for x in v]
        if isinstance(v, (int, float)) and not isinstance(v, bool) and rnd.random() < 0.3:
            return rnd.choice([1.0, 2 ** 70, -3, 0.1])
        return v

    base = json.loads(CISA_VECTORS.read_text(encoding="utf-8"))["cases"]
    out = []
    for k in range(n):
        c = base[k % len(base)]
        rec = leaf(c["record"])
        if c["source"] == "apim" and rnd.random() < 0.3:          # list form of headers
            p = rec.get("properties", {})
            h = p.get("requestHeaders")
            if isinstance(h, dict):
                p["requestHeaders"] = [{"name": a, "value": b} for a, b in h.items()]
        if rnd.random() < 0.1 and isinstance(rec.get("properties"), dict):
            rec["properties"] = json.dumps(rec["properties"])       # properties as JSON text
        out.append({"source": c["source"], "record": rec})
    return out


def _cisa_py(case: dict) -> dict:
    from webprint import cisa
    m = cisa.default()
    rec, src = case["record"], case["source"]
    r = m.evaluate(rec, src)
    cell = m.cell(rec, src)
    inf = m.info(r.ioc, src) if r.ioc else None
    return {"slot": r.slot, "roles": list(r.roles), "ioc": r.ioc, "strength": r.strength,
            "clause": r.clause, "attributed": r.attributed, "shared_egress": r.shared_egress,
            "claimed": r.claimed, "qualifies": r.qualifies, "cell": cell,
            "ipset_hit": m.ipset_hit(rec, src), "validate": list(m.validate(cell)),
            "info": None if inf is None else {"cats": [list(x) for x in inf.cats],
                                              "ids": list(inf.ids), "strength": inf.strength,
                                              "clause": inf.clause}}


@needs_node
def test_cisa_matcher_identical(tmp_path):
    """engine/cisa.js == webprint/cisa.py on the frozen vectors and on random records (slot,
    roles, ioc, strength, cell, IP-set keep test, validation, per-request info)."""
    pytest.importorskip("webprint.cisa")
    base = json.loads(CISA_VECTORS.read_text(encoding="utf-8"))["cases"]
    cases = [{"source": c["source"], "record": c["record"]} for c in base] + _cisa_fuzz(4000, 11)
    inp, out = tmp_path / "in.jsonl", tmp_path / "out.jsonl"
    inp.write_text("".join(json.dumps(c) + "\n" for c in cases), encoding="utf-8")
    p = subprocess.run([NODE, str(CISA_DUMP), str(inp), str(out)], cwd=str(UI),
                       capture_output=True, text=True, timeout=600)
    assert p.returncode == 0, p.stderr[-4000:]
    js = [json.loads(x) for x in out.read_text(encoding="utf-8").splitlines() if x]
    assert len(js) == len(cases)
    hits = 0
    for k, (c, j) in enumerate(zip(cases, js)):
        py = _cisa_py(c)
        hits += bool(py["slot"] or py["roles"])
        d = first_diff(py, j)
        assert d is None, f"case {k} ({c['source']}): {d}\nrecord: {json.dumps(c['record'])[:600]}"
    assert hits > len(cases) // 4, "the random records exercise the matcher"


def _cisa_summary_py(doc: dict) -> dict:
    from webprint import cisa
    from webprint.ipstats import _cisa_json
    m = cisa.default()
    cap = doc["cap"]

    def acc(items):
        a = cisa.SummaryAcc(m, cap)
        for ioc, src, ts, au in items:
            a.add(ioc, src, ts, au)
        return a.to_dict()

    items, split = doc["summary"], doc["split"]
    whole, a, b = acc(items), acc(items[:split]), acc(items[split:])
    t1 = cisa.ip_add(cisa.ip_add(cisa.ip_new(), a), b)
    t2 = cisa.ip_merge(cisa.ip_merge(None, cisa.ip_add(cisa.ip_new(), a)),
                       cisa.ip_add(cisa.ip_new(), b))
    return {"whole": whole, "merged": cisa.merge_summary(a, b, m, cap), "row": cisa.ip_row(t1),
            "row2": cisa.ip_row(t2), "tally": _cisa_json(t1), "refs": cisa.catalogue_refs(whole),
            "anomaly": cisa.anomaly_cisa(whole) if whole else None,
            "episode": cisa.episode_cisa(whole),
            "union": cisa.union_cisa([cisa.episode_cisa(a), cisa.episode_cisa(b)]),
            "qualifies": cisa.qualifies(whole), "strength": cisa.summary_strength(whole),
            "role": cisa.summary_role(whole)}


@needs_node
def test_cisa_summaries_identical(tmp_path):
    """The engine summaries (DESIGN.md 4.1, 11.6) of random request sequences: SummaryAcc,
    merge_summary, the per-address tallies and rows, catalogue refs, anomaly / episode /
    campaign cisa dicts: engine/cisa.js == webprint/cisa.py."""
    pytest.importorskip("webprint.cisa")
    from webprint import cisa
    m = cisa.default()
    rnd = random.Random(5)
    iocs = []
    for c in _cisa_fuzz(3000, 7):
        r = m.evaluate(c["record"], c["source"])
        if r.ioc:
            iocs.append((r.ioc, c["source"]))
    assert len(iocs) > 300
    docs = []
    for _ in range(300):
        n = rnd.randrange(1, 40)
        items = [[*rnd.choice(iocs), 1765800000 + rnd.randrange(86400) + rnd.random(),
                  rnd.random() < 0.1] for _ in range(n)]
        docs.append({"summary": items, "split": rnd.randrange(0, n + 1),
                     "cap": rnd.choice((2, 4, 16, 32))})
    inp, out = tmp_path / "in.jsonl", tmp_path / "out.jsonl"
    inp.write_text("".join(json.dumps(d) + "\n" for d in docs), encoding="utf-8")
    p = subprocess.run([NODE, str(CISA_DUMP), str(inp), str(out)], cwd=str(UI),
                       capture_output=True, text=True, timeout=600)
    assert p.returncode == 0, p.stderr[-4000:]
    js = [json.loads(x) for x in out.read_text(encoding="utf-8").splitlines() if x]
    assert len(js) == len(docs)
    for k, (d, j) in enumerate(zip(docs, js)):
        py = json.loads(json.dumps(_cisa_summary_py(d)))
        diff = first_diff(py, j)
        assert diff is None, f"doc {k}: {diff}"



@needs_node
def test_cisa_fixture_report_identical(tmp_path):
    """The CISA extra fixture (tests/fixtures/cisa/artex_fixture.json: every category, IP roles,
    shared egress, Defender, sign-in, audit, Graph, Key Vault) projected to IR and analysed
    against the demo baseline: the canonical reports of both engines are byte-identical, and
    report.cisa lists every id the fixture's records match. (It found the JS pattern total T
    summed in another order than Python's, 1.2000000000000002 against 1.2: a score of 0.912
    against 0.913.)"""
    from webprint import cisa, ir, parser
    from webprint.config import extra_category, web_category
    recs = json.loads((ROOT / "tests" / "fixtures" / "cisa" / "artex_fixture.json")
                      .read_text(encoding="utf-8"))["records"]
    data = tmp_path / "data"
    data.mkdir()
    for f in FILES[:2]:
        shutil.copy(DEMO / f, data / f)
    rows = [r for r in (ir.project_record(x) for x in recs) if r is not None]
    web = [r for r in rows if r[0] in ir.WEB_FIELDS]
    ext = [r for r in rows if r[0] not in ir.WEB_FIELDS]
    ir.write_ir(web, data / "live_fx.wpir.csv", {"kind": "web"})
    ir.write_ir(ext, data / "live_fx_extras.wpir.csv", {"kind": "extras"})
    day = (parser.parse_time("2026-12-20T00:00:00Z"), parser.parse_time("2026-12-21T00:00:00Z"))
    cfg = json.loads((DEMO / "config.json").read_text(encoding="utf-8"))
    cfgp = tmp_path / "config.json"
    cfgp.write_text(json.dumps(cfg), encoding="utf-8")
    out = tmp_path / "js"
    p = subprocess.Popen([NODE, str(DUMP), "--dir", str(data), "--out", str(out), "--config", str(cfgp),
                          "--baseline", ",".join(FILES[:2]),
                          "--live", "live_fx.wpir.csv,live_fx_extras.wpir.csv",
                          "--live-window", f"{int(day[0])},{int(day[1])}"],
                         cwd=str(UI), stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    res = ir.run(cfg=cfg, baseline=[data / f for f in FILES[:2]],
                 live=[data / "live_fx.wpir.csv", data / "live_fx_extras.wpir.csv"], live_window=day)
    wait_node(p)
    py = ir.canonical(res["report"])
    assert_same(py, (out / "report.json").read_text(encoding="utf-8"), "cisa fixture report")
    rep = json.loads(py)
    got = {x["id"] for x in rep["cisa"]["indicators"]}
    m = cisa.default()
    want = set()
    for r in recs:
        raw = parser._category(r)
        src = web_category(raw) or extra_category(raw)
        if src:
            want |= {x.split("@")[0] for x in m.evaluate(r, src).slot.split(";") if x}
    assert rep["cisa"]["status"] == "on" and len(want) > 90 and not (want - got), sorted(want - got)
    assert sum(1 for a in rep["anomalies"] if a.get("cisa")) >= 5


@needs_node
def test_demo_no_detail_identical(tmp_path):
    """"Analyse without detail" (the memory guard's detail-off option): `ir run --no-detail`
    (detail=False: no results, 3 neighbours per session) against the JS engine's detail=false."""
    from webprint import ir
    cfg = json.loads((DEMO / "config.json").read_text(encoding="utf-8"))
    p = run_node(DEMO, tmp_path / "js", "--no-detail", cfg=DEMO / "config.json")
    try:
        res = ir.run(cfg=cfg, baseline=[DEMO / f for f in FILES[:2]], live=[DEMO / f for f in FILES[2:]],
                     detail=False)
    finally:
        wait_node(p)
    py = ir.canonical(res["report"])
    assert_same(py, (tmp_path / "js" / "report.json").read_text(encoding="utf-8"), "no-detail report")
    rep = json.loads(py)
    assert not rep.get("results")


# ------------------------------------------------------------------- sampled live (allow "sample")

SAMPLED = UI / "tools" / "sampled_dump.mjs"


@needs_node
@pytest.mark.parametrize("budget,block_hours", [(20000, 2), (30000, 3)])
def test_sampled_live_identical(tmp_path, budget, block_hours):
    """Sampled live (splunk/PERFORMANCE.md "Memory guard"): the browser engine fetches a sampled
    plan's slices padded on _time and keeps each row by its own record time (the slice's window,
    inside a block); `ir run --live-window "a,b;c,d" --live-budget-rows N` on the same slices,
    as `ir fetch` writes them, keeps the rows whose time is in a block. First the rows: the JS
    records equal Python's read_ir of the slices with the blocks, and every row of the live IR
    whose time is in a block is there exactly once (the pad covers the _time skew). Then the
    reports: byte-identical, with report.sampling in both."""
    from webprint import ir
    out = tmp_path / "js"
    p = subprocess.run([NODE, str(SAMPLED), "--dir", str(DEMO), "--out", str(out), "--budget", str(budget),
                        "--block-hours", str(block_hours)], cwd=str(UI), capture_output=True, text=True,
                       timeout=1800)
    assert p.returncode == 0, p.stderr[-4000:]
    plan = json.loads((out / "plan.json").read_text(encoding="utf-8"))
    blocks = [tuple(b) for b in plan["blocks"]]
    assert len(blocks) >= 2 and plan["sampling"] == {"live": {"blocks": plan["blocks"],
                                                              "budget_rows": budget}}
    slices = [out / "slices" / f for f in plan["files"]]
    # the rows: the same records in the same order as the JS engine read them
    py_recs = list(ir.read_ir(slices, window=blocks, slices=True))
    assert ir.canonical(py_recs) == (out / "records.json").read_text(encoding="utf-8")
    # ... and they are the live IR's rows inside the blocks, each once (the pad covers the skew)
    whole = [r for r in ir.read_ir([DEMO / f for f in FILES[2:]], window=blocks)]
    key = lambda r: json.dumps(r, sort_keys=True)  # noqa: E731
    assert sorted(map(key, (r for r in py_recs if r.get("category") != "webprint:slice"))) == \
        sorted(map(key, whole))
    assert 0 < len(whole) < sum(1 for _ in ir.read_ir([DEMO / f for f in FILES[2:]]))
    # the reports
    cfg = json.loads((DEMO / "config.json").read_text(encoding="utf-8"))
    res = ir.run(cfg=cfg, baseline=[DEMO / f for f in FILES[:2]], live=slices, live_window=blocks,
                 live_budget_rows=budget)
    py = ir.canonical(res["report"])
    assert_same(py, (out / "report.json").read_text(encoding="utf-8"), "sampled live report")
    rep = json.loads(py)
    assert rep["sampling"]["live"]["budget_rows"] == budget
    assert [tuple(b) for b in rep["sampling"]["live"]["blocks"]] == blocks


def test_live_window_blocks_and_budget_cli(tmp_path):
    """`ir run --live-window "a,b;c,d" --live-budget-rows N`: report.sampling only with the budget;
    the budget needs the blocks and no target; a target takes one block."""
    from webprint import ir
    man = json.loads((DEMO / "manifest.json").read_text(encoding="utf-8"))
    base = ["run", "--config", str(DEMO / man["config"]), "--baseline", *[str(DEMO / f) for f in FILES[:2]],
            "--live", *[str(DEMO / f) for f in FILES[2:]], "--canonical"]
    t0 = 1797206400
    w = f"{t0},{t0 + 4 * 3600};{t0 + 8 * 3600},{t0 + 12 * 3600}"
    r1 = tmp_path / "a.json"
    assert ir.main(base + ["--live-window", w, "--live-budget-rows", "12345", "--report", str(r1)]) == 0
    rep = json.loads(r1.read_text(encoding="utf-8"))
    assert rep["sampling"] == {"live": {"blocks": [[t0, t0 + 4 * 3600], [t0 + 8 * 3600, t0 + 12 * 3600]],
                                        "budget_rows": 12345}}
    r2 = tmp_path / "b.json"
    assert ir.main(base + ["--live-window", w, "--report", str(r2)]) == 0
    rep2 = json.loads(r2.read_text(encoding="utf-8"))
    assert "sampling" not in rep2
    assert {k: v for k, v in rep.items() if k != "sampling"} == rep2, "the blocks alone are the same run"
    assert ir.main(base + ["--live-budget-rows", "5", "--report", str(r2)]) == 2
    assert ir.main(base + ["--live-window", w, "--live-budget-rows", "0", "--report", str(r2)]) == 2
    assert ir.main(base + ["--live-window", w, "--target-ip", "203.0.113.150", "--report", str(r2)]) == 2
    with pytest.raises(ValueError):
        ir.run(cfg={}, baseline=[], live=[], live_budget_rows=5)


if __name__ == "__main__":  # pragma: no cover
    sys.exit(pytest.main([__file__, "-q"]))


# ------------------------------------------------------------------- IP allow-list (DESIGN.md 29)

ALLOWLIST = ROOT / "tests" / "fixtures" / "allowlist" / "demo.csv"


def _check_demo_allowlist(rep: dict, targeted: bool = False) -> None:
    from webprint import allowlist as AL
    al = rep["allowlist"]
    assert (al["entries"], al["active"], al["expired"]) == (5, 4, 1)
    assert al["evaluated_at"] == rep["window"]["end"]
    conflicts = {c["ip"]: c["why"] for c in al["conflicts"]}
    assert "cisa" in conflicts["203.0.113.150"] and "kill_chain" in conflicts["203.0.113.150"]
    rows = {r["ip"]: r for r in rep["ips"]["rows"]}
    assert rows["203.0.113.150"]["allowlist"]["conflict"] and not AL.suppressed_row(rows["203.0.113.150"])
    if not targeted:
        assert al["suppressed"]["ips"] == 2 and al["expired_hits"] == 1
        assert AL.suppressed_row(rows["198.51.100.23"]) and AL.suppressed_row(rows["192.0.2.10"])
        assert rep["ips"]["totals"]["allowlisted"] == 2
    # removing the list restores the default report bytes
    r = json.loads(json.dumps(rep))
    AL.apply(r, [])
    assert "allowlist" not in r


@needs_node
def test_demo_allowlist_identical(tmp_path):
    """The demo run with the allow-list fixture through both engines: byte-identical, with the
    known scanner and the synthetic scanner suppressed, the ARTEX attacker a conflict (CISA and
    a full kill chain), the expired entry counted, and the default bytes back without it."""
    from webprint import allowlist as AL, ir
    cfg = json.loads((DEMO / "config.json").read_text(encoding="utf-8"))
    entries, _ = AL.load([ALLOWLIST])
    p = run_node(DEMO, tmp_path / "js", "--allowlist", str(ALLOWLIST), cfg=DEMO / "config.json")
    try:
        res = ir.run(cfg=cfg, baseline=[DEMO / f for f in FILES[:2]],
                     live=[DEMO / f for f in FILES[2:]], allowlist=entries)
    finally:
        wait_node(p)
    py = ir.canonical(res["report"])
    assert_same(py, (tmp_path / "js" / "report.json").read_text(encoding="utf-8"), "allow-listed report")
    rep = json.loads(py)
    _check_demo_allowlist(rep)
    r = json.loads(py)
    AL.apply(r, [])
    man = json.loads((DEMO / "manifest.json").read_text(encoding="utf-8"))
    assert hashlib.sha256(ir.canonical(r).encode("utf-8")).hexdigest() == man["report"]["canonical_sha256"]


@needs_node
@needs_target
def test_targeted_allowlist_identical(tmp_path):
    """The targeted demo run on the ARTEX attacker with the allow-list: the conflict case."""
    from webprint import allowlist as AL, ir
    cfg = json.loads((DEMO / "config.json").read_text(encoding="utf-8"))
    entries, _ = AL.load([ALLOWLIST])
    p = run_node(DEMO, tmp_path / "js", "--target-ip", "203.0.113.150", "--allowlist", str(ALLOWLIST),
                 cfg=DEMO / "config.json")
    try:
        res = ir.run(cfg=cfg, baseline=[DEMO / f for f in FILES[:2]],
                     live=[DEMO / f for f in FILES[2:]], target=["203.0.113.150"], allowlist=entries)
    finally:
        wait_node(p)
    py = ir.canonical(res["report"])
    assert_same(py, (tmp_path / "js" / "report.json").read_text(encoding="utf-8"),
                "allow-listed targeted report")
    _check_demo_allowlist(json.loads(py), targeted=True)


# ---------------------------------------------------------------- 0.1.7: AGW scenario, KQL

@pytest.fixture(scope="module")
def agw_scenario(tmp_path_factory):
    """The synthetic Application Gateway + ARTEX scenario (synth --scenario agw-artex, seed 17:
    three baseline nights, one attack night, AKS / DNS / Defender / Entra extras) projected to
    IR and run through both engines (design 0.1.7 stage E)."""
    from webprint import ir, synth_agw
    out = tmp_path_factory.mktemp("agw")
    raw = out / "raw"
    paths = synth_agw.generate(raw)
    ir.project_files([paths["baseline"]], out / "baseline.wpir.csv.gz")
    ir.project_files([], out / "baseline_extras.wpir.csv.gz")
    ir.project_files([paths["live"]], out / "live.wpir.csv.gz")
    ir.project_files([paths["extras"]], out / "live_extras.wpir.csv.gz")
    shutil.copy(paths["config"], out / "config.json")
    cfg = json.loads((out / "config.json").read_text(encoding="utf-8"))
    p = run_node(out, out / "js", cfg=out / "config.json")
    try:
        from webprint import ir as _ir
        res = _ir.run(cfg=cfg, baseline=[out / f for f in FILES[:2]],
                      live=[out / f for f in FILES[2:]])
    finally:
        wait_node(p)
    return {"dir": out, "py_report": res["report"], "py": _ir.canonical(res["report"]),
            "tune": _ir.canonical(res["tune"]), "js": out / "js",
            "expected": json.loads(paths["expected"].read_text(encoding="utf-8"))}


@needs_node
def test_agw_scenario_report_identical(agw_scenario):
    """Application Gateway access and firewall rows, the x: join, Detection-mode folds, traffic
    features, payload structure S and the ARTEX marks: the same canonical report in both
    engines."""
    s = agw_scenario
    assert_same(s["tune"], (s["js"] / "tune.json").read_text(encoding="utf-8"), "tune")
    assert_same(s["py"], (s["js"] / "report.json").read_text(encoding="utf-8"), "report")
    rep = json.loads(s["py"])
    # the scenario exercises what the twin ports (otherwise the equality proves little)
    assert rep["sources"].get("agw") and rep["parse_stats"].get("agw_join")
    assert rep["artex"]["workers"] and rep["artex"]["names"]["tokens"]
    assert rep["traffic"]["ua_series"]["buckets"]
    assert any((r.get("traffic") or {}).get("pv") for r in rep.get("results") or ())


KQL_DUMP = r"""
import { readFileSync, writeFileSync } from "node:fs";
import { pathToFileURL } from "node:url";
const [eng, inp, out, opts] = process.argv.slice(2);
const K = await import(pathToFileURL(eng + "/kql.js").href);
writeFileSync(out, K.exportKql(JSON.parse(readFileSync(inp, "utf8")), JSON.parse(opts)));
"""


def _kql_js(tmp_path, report_text: str, opts: dict) -> str:
    inp, out, script = tmp_path / "rep.json", tmp_path / "out.kql", tmp_path / "kql_dump.mjs"
    inp.write_text(report_text, encoding="utf-8")
    script.write_text(KQL_DUMP, encoding="utf-8")
    p = subprocess.run([NODE, str(script), str(UI / "src" / "engine"), str(inp), str(out),
                        json.dumps(opts)], cwd=str(UI), capture_output=True, text=True,
                       timeout=600)
    assert p.returncode == 0, p.stderr[-2000:]
    return out.read_text(encoding="utf-8")


KQL_OPTS = ({"run": "agw"}, {"run": "agw", "what": "threats,hifi", "tables": "web",
                             "lookback": "7d", "max_ips": 3},
            {"what": "workers,names", "tables": "host,identity,aks,dns"})


@needs_node
@pytest.mark.parametrize("k", range(len(KQL_OPTS)))
def test_agw_scenario_kql_identical(agw_scenario, tmp_path, k):
    """The KQL file (design 0.1.7 section 8): kql.js on the JS report == kql.py on the Python
    report, byte for byte, for several option sets."""
    from webprint import kql
    opts = KQL_OPTS[k]
    want = kql.export(agw_scenario["py_report"], opts)
    js_text = (agw_scenario["js"] / "report.json").read_text(encoding="utf-8")
    assert _kql_js(tmp_path, js_text, opts) == want
    if k == 0:
        assert "let wp_workers" in want and "// ==== Threat IPs" in want


@needs_node
def test_demo_kql_identical(demo, tmp_path):
    """The default demo's KQL file in both engines (no marks: the generic hunts only)."""
    from webprint import kql
    want = kql.export(json.loads(demo["py"]["report"]), {"run": "demo"})
    js_text = (demo["js"] / "report.json").read_text(encoding="utf-8")
    assert _kql_js(tmp_path, js_text, {"run": "demo"}) == want


# --------------------------------------------------------------------------- state digest

@needs_node
@pytest.mark.parametrize("fixture", ["demo", "agw"])
def test_state_digest(tmp_path, fixture):
    """0.1.8 stage C: the tuned baseline state itself, not only the reports. The canonical
    digest (webprint/statedigest.py = splunk/ui/src/engine/statedigest.js) of every part
    (meta, profiles, popularity, store, stop tokens, patterns) is the same in both engines;
    on a difference the first differing store row / profile is named by position."""
    from webprint import statedigest as SD
    data = DEMO if fixture == "demo" else DEMO / "agw"
    man = json.loads((data / "manifest.json").read_text(encoding="utf-8"))
    cfg = json.loads((data / man["config"]).read_text(encoding="utf-8"))
    out = tmp_path / "js"
    p = subprocess.Popen([NODE, str(DUMP), "--dir", str(data), "--out", str(out),
                          "--state-digest", str(tmp_path / "js_state.json")],
                         cwd=str(UI), stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        st = SD.tuned_state(cfg, [data / f for f in man["baseline"]], tmp_path / "py",
                            tune_apply=man.get("flow", {}).get("tune_apply", True))
        py = SD.state_digests(st, records=True)
    finally:
        wait_node(p)
    js = json.loads((tmp_path / "js_state.json").read_text(encoding="utf-8"))
    bad = [k for k in SD.PARTS + ("state",) if py[k] != js[k]]
    where = {k: SD.first_diff(py["records"][k], js["records"][k]) for k in ("store", "profiles")}
    assert not bad, f"state parts {bad} differ; first differing record {where}"
    assert len(py["records"]["store"]) == st.store.n_rows > 0
    assert len(py["records"]["profiles"]) == len(st.profiles) > 0
