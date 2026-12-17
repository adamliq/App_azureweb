"""Minimal stand-ins, used by the parser-layer tests only while a module they depend on is not
written yet (modules are written in parallel against DESIGN.md). Each stand-in implements the
part of the spec the tests touch and is installed only when the real module does not import.
"""
from __future__ import annotations

import gzip
import importlib
import json
import sys
import types
from dataclasses import dataclass


def _jsonio() -> types.ModuleType:
    m = types.ModuleType("webprint.jsonio")
    m.ORJSON = False

    def loads(b):
        if isinstance(b, (bytes, bytearray, memoryview)):
            b = bytes(b).decode("utf-8")
        return json.loads(b)

    def dumps_compact(obj):
        return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)

    def open_any(path, mode="rb"):
        path = str(path)
        return gzip.open(path, mode) if path.endswith(".gz") else open(path, mode)

    @dataclass(frozen=True)
    class Chunk:
        no: int
        path: str
        start: int
        end: int

    def iter_lines(chunk):
        with open_any(chunk.path) as fp:
            if chunk.end == -1:
                yield from fp
                return
            if chunk.start:
                fp.seek(chunk.start - 1)
                fp.readline()
            while fp.tell() < chunk.end:
                line = fp.readline()
                if not line:
                    break
                yield line

    def iter_array(fp, block=1 << 20):
        for x in json.loads(fp.read().decode("utf-8")):
            yield json.dumps(x).encode()

    m.loads, m.dumps_compact, m.open_any, m.Chunk = loads, dumps_compact, open_any, Chunk
    m.iter_lines, m.iter_array = iter_lines, iter_array
    return m


def _fingerprint() -> types.ModuleType:
    m = types.ModuleType("webprint.fingerprint")
    m.STOP_TOKENS = frozenset({"status:2xx", "status:3xx", "route:GET /", "static", "cat:afd",
                               "b:404:0", "b:4xx:0", "b:5xx:0", "b:waf:0", "b:burst:0"})
    return m


def install() -> None:
    import webprint
    for name, make in (("jsonio", _jsonio), ("fingerprint", _fingerprint)):
        full = f"webprint.{name}"
        try:
            importlib.import_module(full)
        except Exception:  # noqa: BLE001 - not written yet (or not importable yet)
            mod = make()
            sys.modules[full] = mod
            setattr(webprint, name, mod)
