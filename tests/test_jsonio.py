"""jsonio: loads with and without orjson, streamed arrays, byte-range chunks (DESIGN.md 2.3.1, 5.1)."""
from __future__ import annotations

import gzip
import io
import json
import os
import random
import subprocess
import sys

import pytest

from webprint import jsonio


def _value(rng: random.Random, depth: int = 0):
    r = rng.random()
    if depth > 3 or r < 0.3:
        return rng.choice([1, -2.5, 2 ** 70, 'a"b\\c,]}{[', None, True, "é" * rng.randint(0, 5),
                           "", "\u2028", "x" * rng.randint(0, 40)])
    if r < 0.6:
        return [_value(rng, depth + 1) for _ in range(rng.randint(0, 4))]
    return {f'k{i}"': _value(rng, depth + 1) for i in range(rng.randint(0, 4))}


def test_loads_bytes_and_str_and_big_integers():
    for b in (b'{"a":1}', '{"a":1}', b'[18446744073709551616]', '"\\ud800"'):
        assert jsonio.loads(b) == json.loads(b if isinstance(b, str) else b.decode())
    with pytest.raises(ValueError):
        jsonio.loads(b"{nope")


def test_dumps_compact_is_stdlib_and_sorted():
    assert jsonio.dumps_compact({"b": 1, "a": "é"}) == '{"a":"é","b":1}'


@pytest.mark.parametrize("block", [1, 3, 7, 64, 1 << 20])
def test_iter_array_equals_json_load(block):
    rng = random.Random(block)
    for t in range(60):
        arr = [_value(rng) for _ in range(rng.randint(0, 15))]
        raw = json.dumps(arr, ensure_ascii=bool(t % 2), indent=(t % 3) or None).encode()
        got = [json.loads(x) for x in jsonio.iter_array(io.BytesIO(raw), block)]
        assert got == arr


def test_split_ranges_reads_every_line_once(tmp_path):
    rng = random.Random(5)
    lines = [(json.dumps({"i": i, "pad": "x" * rng.randint(0, 60)}) + "\n").encode()
             for i in range(800)]
    p = tmp_path / "a.jsonl"
    p.write_bytes(b"".join(lines))
    for cb in (1, 13, 100, 999, 10 ** 7):
        chunks = jsonio.split_ranges([p], cb)
        assert [c.no for c in chunks] == list(range(len(chunks)))
        assert [ln for c in chunks for ln in jsonio.iter_lines(c)] == lines
    # .gz and .json files are never split
    g = tmp_path / "b.jsonl.gz"
    with gzip.open(g, "wb") as fp:
        fp.write(b"".join(lines))
    j = tmp_path / "c.json"
    j.write_text("[1,2]")
    cs = jsonio.split_ranges([g, j], 10)
    assert [(c.start, c.end) for c in cs] == [(0, -1), (0, -1)]
    assert list(jsonio.iter_lines(cs[0])) == lines


def test_open_any_text_and_gzip(tmp_path):
    p = tmp_path / "t.jsonl.gz"
    with jsonio.open_any(p, "wt") as fp:
        fp.write("é\n")
    with jsonio.open_any(p, "rb") as fp:
        assert fp.read() == "é\n".encode()


def test_without_orjson_gives_equal_objects():
    """The stdlib path (WEBPRINT_NO_ORJSON=1) parses to the same objects."""
    code = ("import json,sys;from webprint import jsonio;"
            "print(jsonio.ORJSON);print(json.dumps(jsonio.loads(sys.stdin.buffer.read()),"
            "sort_keys=True))")
    doc = json.dumps([_value(random.Random(9)) for _ in range(30)]).encode()
    outs = []
    for env in ({}, {"WEBPRINT_NO_ORJSON": "1"}):
        r = subprocess.run([sys.executable, "-c", code], input=doc, capture_output=True,
                           env={**os.environ, **env}, check=True)
        flag, body = r.stdout.decode().split("\n", 1)
        outs.append(body)
        if env:
            assert flag == "False"
    assert outs[0] == outs[1]
