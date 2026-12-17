"""Raw-log parity (DESIGN.md section 20): the parallel plan (byte-range MAP, join shards, entity
partitions, REDUCE) gives the same report and the same state bytes whatever the worker count,
the number of partitions and join shards, and the chunk size, including chunks that cut files
mid-way and an NDJSON file written as PT1H.json (Azure Monitor's storage archive), which is
split like a .jsonl file."""
from __future__ import annotations

import dataclasses
import gzip
import json
from pathlib import Path

import pytest

from webprint import engine, jsonio, synth
from webprint.config import Config


@pytest.fixture(scope="module")
def estate(tmp_path_factory):
    d = tmp_path_factory.mktemp("par")
    synth.generate_scale(str(d), records=10_000, days=2, seed=7, files=0, gzip=False,
                         workers=1, plant=True)
    # the live hour files once more as a single NDJSON PT1H.json
    live = sorted((d / "live").glob("*.jsonl"))
    arch = d / "archive"
    arch.mkdir()
    with open(arch / "PT1H.json", "wb") as out:
        for f in live:
            out.write(f.read_bytes())
    return d


def _run(d: Path, tmp: Path, live, **exec_kw) -> tuple[str, dict]:
    base = Config.from_dict(json.loads((d / "config.json").read_text()))
    cfg = dataclasses.replace(base, **exec_kw)
    with engine.aggs_from_paths([d / "baseline"], cfg, purpose="baseline") as run:
        st = engine.build_baseline(run, cfg)
    with engine.aggs_from_paths(live, cfg) as run:
        rep = engine.detect(run, st, detail=True)
    st.save(tmp / "state")
    files = {}
    for f in sorted((tmp / "state" / "v0001").rglob("*")):
        if f.is_file() and f.name != "state.json":
            b = f.read_bytes()
            files[str(f.relative_to(tmp / "state"))] = gzip.decompress(b) if f.suffix == ".gz" else b
    return json.dumps(rep, sort_keys=True), files


SETTINGS = (
    dict(workers=1, partitions=64, join_shards=64, chunk_bytes=64 << 20),
    dict(workers=3, partitions=7, join_shards=7, chunk_bytes=8_000),
    dict(workers=2, partitions=1, join_shards=1, chunk_bytes=20_000),
)


def test_raw_logs_give_the_same_report_and_state_for_any_execution_settings(estate, tmp_path):
    outs = []
    for i, kw in enumerate(SETTINGS):
        t = tmp_path / f"s{i}"
        t.mkdir()
        outs.append(_run(estate, t, [estate / "live"], **kw))
    assert '"anomalies"' in outs[0][0] and outs[0][1]
    for o in outs[1:]:
        assert o[0] == outs[0][0]
        assert o[1] == outs[0][1]


def test_ndjson_pt1h_json_is_split_and_gives_the_same_report(estate, tmp_path):
    arch = estate / "archive" / "PT1H.json"
    assert jsonio.json_kind(arch) == "lines"
    chunks = jsonio.split_ranges([arch], 20_000)
    assert len(chunks) > 3                     # streamed and split, not one whole-file task
    a = _run(estate, tmp_path / "a", [estate / "live"], workers=1)
    b = _run(estate, tmp_path / "b", [arch], workers=3, chunk_bytes=20_000)
    assert a == b
