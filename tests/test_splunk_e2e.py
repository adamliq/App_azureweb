"""The Splunk app's JavaScript and browser tests, run from pytest (splunk/README.md, Tests).

* the prompt tables the browser uses for "Copy LLM prompt" are current
  (``python -m webprint.promptexport --check``), and the JS prompt equals
  ``analyst.build_prompt`` for every anomaly of the demo report;
* every Node unit test (``node --test splunk/ui/test/*.test.mjs``, which is ``npm test``);
* the Playwright browser specs (``splunk/ui/test/browser/*.spec.cjs``: every compute rung gives
  the Python report, ladder fallbacks, sleeping-tab resume, Edge ESM probe, every view renders,
  the demo boots); set ``WEBPRINT_BROWSER_TESTS=0`` to leave them out;
* the docker Splunk end to end run (``splunk/docker/run_e2e.sh``: HEC load, SPL fidelity, the
  installed app in Chromium on every rung against the Python engine, AppInspect). It reuses or
  creates the ``wp-https`` container and takes about ten minutes, so it runs only with
  ``WEBPRINT_DOCKER_E2E=1``.

Each part skips cleanly when what it needs (node >= 22, ``npm ci`` in splunk/ui, Playwright's
Chromium, docker) is missing.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
UI = ROOT / "splunk" / "ui"
DEMO = ROOT / "docs" / "demo" / "data"
NODE = shutil.which("node")
DOCKER = shutil.which("docker")


def _node_ok() -> bool:
    if not NODE:
        return False
    try:
        out = subprocess.run([NODE, "--version"], capture_output=True, text=True, timeout=30).stdout
        return int(out.strip().lstrip("v").split(".")[0]) >= 22
    except (OSError, ValueError, subprocess.SubprocessError):
        return False


NODE_OK = _node_ok()
needs_node = pytest.mark.skipif(not NODE_OK, reason="node >= 22 is needed for the JS engine")
needs_modules = pytest.mark.skipif(not (UI / "node_modules").is_dir(), reason="run npm ci in splunk/ui")


def _playwright_ok() -> bool:
    if not NODE_OK or not (UI / "node_modules" / "playwright").is_dir():
        return False
    probe = "const {chromium}=require('playwright');process.exit(require('fs').existsSync(chromium.executablePath())?0:1)"
    return subprocess.run([NODE, "-e", probe], cwd=UI, capture_output=True, timeout=60).returncode == 0


def _run(args: list[str], *, cwd: Path = UI, timeout: int = 1800, env: dict | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(args, cwd=cwd, capture_output=True, text=True, timeout=timeout,
                          env={**os.environ, **(env or {})})


def _tail(p: subprocess.CompletedProcess, n: int = 60) -> str:
    return "\n".join((p.stdout + "\n" + p.stderr).splitlines()[-n:])


def test_prompt_tables_current():
    p = _run([sys.executable, "-m", "webprint.promptexport", "--check"], cwd=ROOT, timeout=120)
    assert p.returncode == 0, "splunk/ui/src/engine/generated/prompt.json is stale: run python -m webprint.promptexport"


@needs_node
def test_js_prompt_equals_build_prompt(tmp_path):
    report = DEMO / "report.py.json.gz"
    if not report.exists():
        pytest.skip("no demo report")
    vec = tmp_path / "vectors.json"
    p = _run([sys.executable, "-m", "webprint.promptexport", "--vectors", str(report)], cwd=ROOT, timeout=300)
    assert p.returncode == 0, _tail(p)
    vec.write_text(p.stdout, encoding="utf-8")
    p = _run([NODE, "tools/prompt_check.mjs", str(report), str(vec)], timeout=300)
    assert p.returncode == 0, _tail(p)
    assert json.loads(p.stdout)["anomalies"] > 0


@needs_node
@needs_modules
def test_node_unit_tests():
    tests = sorted(str(x.relative_to(UI)) for x in (UI / "test").glob("*.test.mjs"))
    p = _run([NODE, "--test", *tests])
    assert p.returncode == 0, _tail(p)


@pytest.mark.skipif(os.environ.get("WEBPRINT_BROWSER_TESTS") == "0", reason="WEBPRINT_BROWSER_TESTS=0")
@needs_node
@needs_modules
def test_browser_specs():
    if not _playwright_ok():
        pytest.skip("Playwright's Chromium is not installed (npx playwright install chromium)")
    specs = sorted(str(x.relative_to(UI)) for x in (UI / "test" / "browser").glob("*.spec.cjs"))
    p = _run([NODE, "--test", *specs], timeout=3600)
    assert p.returncode == 0, _tail(p, 120)


@pytest.mark.skipif(os.environ.get("WEBPRINT_DOCKER_E2E") != "1", reason="set WEBPRINT_DOCKER_E2E=1 (about ten minutes)")
@pytest.mark.skipif(DOCKER is None, reason="docker is not installed")
@needs_node
@needs_modules
def test_docker_splunk_end_to_end():
    if _run([DOCKER, "info"], cwd=ROOT, timeout=60).returncode != 0:
        pytest.skip("the docker daemon is not running")
    if not _playwright_ok():
        pytest.skip("Playwright's Chromium is not installed")
    p = _run(["bash", "splunk/docker/run_e2e.sh"], cwd=ROOT, timeout=7200, env={"SKIP_BUILD": os.environ.get("SKIP_BUILD", "")})
    assert p.returncode == 0, _tail(p, 150)
