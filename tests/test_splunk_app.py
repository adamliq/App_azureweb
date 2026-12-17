"""The Splunk Cloud app (DESIGN.md 15, decisions.md #7): build, package and vet it.

Builds the bundles (`splunk/ui/build.mjs`), packages the reproducible `.spl`
(`splunk/ui/package.mjs`), runs the heuristic package checks (`splunk/ui/tools/check_package.mjs`)
and, when splunk-appinspect is installed, the AppInspect gate (`splunk/ui/tools/appinspect.sh`):
cloud and private_victoria precert passes with 0 error, 0 failure and 0 future_failure.

Skipped without Node or without `splunk/ui/node_modules` (run `npm ci` in splunk/ui first).
AppInspect is found on PATH or through WEBPRINT_APPINSPECT; the test does not install it.
"""
from __future__ import annotations

import configparser
import gzip
import hashlib
import io
import os
import shutil
import subprocess
import tarfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SPLUNK = ROOT / "splunk"
UI = SPLUNK / "ui"
APP = SPLUNK / "app" / "webprint"
NODE = shutil.which("node")

pytestmark = pytest.mark.skipif(
    NODE is None or not (UI / "node_modules").is_dir(),
    reason="needs node and splunk/ui/node_modules (npm ci)",
)


def _run(*args: str, env: dict | None = None) -> str:
    proc = subprocess.run(
        list(args), cwd=UI, capture_output=True, text=True, timeout=900,
        env={**os.environ, **(env or {})},
    )
    assert proc.returncode == 0, f"{' '.join(args)} failed:\n{proc.stdout}\n{proc.stderr}"
    return proc.stdout


def _version() -> str:
    conf = configparser.ConfigParser(interpolation=None)
    conf.read(APP / "default" / "app.conf", encoding="utf-8")
    return conf["id"]["version"]


@pytest.fixture(scope="module")
def spl(tmp_path_factory) -> Path:
    out = tmp_path_factory.mktemp("spl")
    _run(NODE, "build.mjs")
    _run(NODE, "package.mjs", "--out", str(out), env={"SOURCE_DATE_EPOCH": "1765000000"})
    return out / f"webprint-{_version()}.spl"


def test_package_is_reproducible(spl: Path, tmp_path: Path) -> None:
    _run(NODE, "package.mjs", "--out", str(tmp_path), env={"SOURCE_DATE_EPOCH": "1765000000"})
    again = tmp_path / spl.name
    assert hashlib.sha256(spl.read_bytes()).hexdigest() == hashlib.sha256(again.read_bytes()).hexdigest()


def test_package_layout(spl: Path) -> None:
    raw = spl.read_bytes()
    assert raw[:2] == b"\x1f\x8b" and raw[4:8] == b"\0\0\0\0", "gzip with a zero header mtime"
    with tarfile.open(fileobj=io.BytesIO(gzip.decompress(raw)), mode="r:") as tar:
        members = tar.getmembers()
    names = {m.name.rstrip("/") for m in members}
    for need in ("default/app.conf", "default/macros.conf", "metadata/default.meta", "README.md", "LICENSE",
                 "THIRD-PARTY-NOTICES.txt", "appserver/static/pages/webprint.js",
                 "appserver/static/pages/engine.host.mjs", "appserver/static/pages/engine.worker.mjs",
                 "default/data/ui/views/webprint.xml", "default/data/ui/nav/default.xml", "static/appIcon.png"):
        assert f"webprint/{need}" in names, need
    for m in members:
        assert m.name.startswith("webprint"), m.name
        assert not any(part.startswith(".") for part in m.name.split("/")), m.name
        assert m.uid == 0 and m.gid == 0, m.name
        assert m.mode == (0o755 if m.isdir() else 0o644), (m.name, oct(m.mode))
        assert m.isdir() or m.isfile(), m.name
        assert m.mtime == 1765000000, m.name
    for banned in ("default/inputs.conf", "default/web.conf", "default/server.conf", "default/restmap.conf",
                   "bin", "local", "metadata/local.meta"):
        assert f"webprint/{banned}" not in names, banned


def test_check_package(spl: Path) -> None:
    out = _run(NODE, "tools/check_package.mjs", str(spl))
    assert " 0 failed" in out


@pytest.mark.skipif(
    not (shutil.which("splunk-appinspect") or os.environ.get("WEBPRINT_APPINSPECT")),
    reason="splunk-appinspect not installed (set WEBPRINT_APPINSPECT or put it on PATH)",
)
def test_appinspect_gate(spl: Path) -> None:
    out = _run("sh", "tools/appinspect.sh", str(spl))
    assert "appinspect gate: PASS" in out
    assert "cloud: error 0, failure 0, future_failure 0" in out
    assert "private_victoria: error 0, failure 0, future_failure 0" in out
