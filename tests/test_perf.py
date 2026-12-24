"""The optimised hot paths against their reference implementations, and bounded structures.

Each optimisation in docs/PERFORMANCE.md keeps a slower reference next to it; these tests
check the two agree exactly (same floats, same rows, same order) on randomised inputs, so a
speed-up can never change a report. Run the micro-benchmarks with
`WEBPRINT_BENCH=1 pytest -s -k bench tests/test_perf.py`.
"""
from __future__ import annotations

import json
import math
import marshal
import os
import random
import time
from array import array
from dataclasses import asdict

import numpy as np
import pytest

import webprint.engine as E
from webprint import jsonio, parallel
from webprint.aggregate import SCHEMA_VERSION, SessionAgg, aggregate
from webprint.config import Config
from webprint.engine import _links_np, _links_pure
from webprint.parser import _iter_line_bodies, _records_of
from webprint.store import BatchHits, SparseStore

BENCH = os.environ.get("WEBPRINT_BENCH") == "1"


def _hits(n: int) -> BatchHits:
    return BatchHits([-1.0] * n, [-1] * n, [math.nan] * n, [-1] * n,
                     [[] for _ in range(n)], [[] for _ in range(n)])


def _random_store(rng: random.Random, dim: int = 32):
    """A store with duplicate vectors, several segments, dead rows and a tail."""
    protos = [{rng.randrange(dim): rng.choice([0.5, 1.0, 0.25]) for _ in range(rng.randint(1, 4))}
              for _ in range(rng.randint(1, 8))]
    n = rng.randint(1, 90)
    rows = []
    for _ in range(n):
        r = dict(rng.choice(protos)) if rng.random() < 0.7 else {rng.randrange(dim): rng.random()}
        rows.append({} if rng.random() < 0.1 else r)
    st = SparseStore(dim, rng.choice([7, 16, 1000]), rng.choice([64, 1 << 20]))
    st.add(rows, [{"session_id": f"s{i}", "entity": f"e{rng.randrange(6)}", "kind": "ip",
                   "start": float(i)} for i in range(n)])
    if rng.random() < 0.5:
        st._seal()
    for i in range(n):
        if rng.random() < 0.15:
            st._kill(i)
    if rng.random() < 0.3:
        extra = [dict(rng.choice(protos)) for _ in range(rng.randint(1, 10))]
        st.add(extra, [{"session_id": f"x{i}", "entity": f"e{rng.randrange(6)}", "kind": "ip",
                        "start": 100.0 + i} for i in range(len(extra))])
    return st, protos


# ------------------------------------------------------------------------- neighbour search

def test_unique_level_topk_equals_row_level(monkeypatch):
    """_score_into (top-k decided on unique vectors) == _score_into_rows (full row scores)."""
    import webprint.store as S
    rng = random.Random(11)
    for t in range(250):
        st, protos = _random_store(rng)
        dim = st.dim
        qs = [dict(rng.choice(protos)) if rng.random() < 0.6 else {rng.randrange(dim): rng.random()}
              for _ in range(rng.randint(1, 25))]
        if rng.random() < 0.2:
            qs.append({})
        Q = st._query_csr(qs)
        k = rng.choice([1, 3, 5])
        ents = [rng.choice([None, "e1", "e2", "e9"]) for _ in qs]
        own = [rng.choice([None, rng.randrange(st.n_rows), -1]) for _ in qs]
        # a tiny candidate cap forces the full-row path for some queries
        monkeypatch.setattr(S, "_TOPK_CAND_MAX", rng.choice([0, 1, 2, 4096, 4096]))
        a, b = _hits(len(qs)), _hits(len(qs))
        st._score_into(a, Q, 0, len(qs), k, ents, own)
        st._score_into_rows(b, Q, 0, len(qs), k, ents, own)
        for f in ("nn_score", "nn_row", "own_row", "top_rows", "top_scores"):
            assert getattr(a, f) == getattr(b, f), (t, f)
        assert [x if x == x else None for x in a.own_score] == \
               [x if x == x else None for x in b.own_score], t


def test_unique_index_cache_follows_mutation():
    """The per-segment unique index is rebuilt after rows are added or killed."""
    st = SparseStore(8, 4)
    st.add([{1: 1.0}] * 6, [{"session_id": f"s{i}", "entity": f"e{i}", "kind": "ip",
                             "start": float(i)} for i in range(6)])
    Q = st._query_csr([{1: 1.0}])
    res = _hits(1)
    st._score_into(res, Q, 0, 1, 3, [None], [None])
    assert res.top_rows[0] == [0, 1, 2]
    st._kill(0)
    res = _hits(1)
    st._score_into(res, Q, 0, 1, 3, [None], [None])
    assert res.top_rows[0] == [1, 2, 3]
    st.add([{1: 1.0}], [{"session_id": "s1", "entity": "e1", "kind": "ip", "start": 9.0}])
    res = _hits(1)
    st._score_into(res, Q, 0, 1, 3, [None], [None])        # s1 upserted: row 1 is now dead
    assert res.top_rows[0] == [2, 3, 4]


def test_topk_block_equals_topk_np():
    rng = np.random.default_rng(3)
    vals = np.array([0, 0, 0, 0.5, 0.25, 1.0, 0.75, -np.inf, 0.3], dtype=np.float32)
    for trial in range(300):
        B, n, k = int(rng.integers(1, 20)), int(rng.integers(1, 60)), int(rng.integers(1, 7))
        S = rng.choice(vals, size=(B, n))
        if trial % 3 == 0:
            S = rng.random((B, n)).astype(np.float32)
        if trial % 5 == 0:
            S[:] = -np.inf
        assert SparseStore._topk_block(S, k) == [SparseStore._topk_np(S[j], k)
                                                 for j in range(B)]


def test_score_block_is_the_sequential_float64_sum():
    """Per cell: float64 products summed in ascending column order, then float32."""
    rng = random.Random(4)
    st, _ = _random_store(rng, dim=24)
    st._seal()
    qs = [{rng.randrange(24): rng.random() for _ in range(rng.randint(0, 6))} for _ in range(30)]
    qp, qi, qd = st._query_csr(qs)
    for _base, seg in st._all_segments():
        got = seg.score_block(qp, qi, qd)
        for j, q in enumerate(qs):
            for u in range(seg.n_unique):
                row = seg.unique_row(u)
                acc = 0.0
                for c in sorted(q):
                    if c in row:
                        acc += float(np.float32(q[c])) * float(np.float32(row[c]))
                assert got[j, u] == np.float32(acc)


# ------------------------------------------------------------------------------- clusters

def _parts(roots):
    g: dict = {}
    for i, r in enumerate(roots):
        g.setdefault(r, []).append(i)
    return sorted(g.values())


@pytest.mark.parametrize("dense", [0, 4, 10 ** 9])
def test_links_np_equals_reference(monkeypatch, dense):
    """deg, best and the components of the cluster pass, sparse and dense block paths."""
    monkeypatch.setattr(E, "_LINKS_DENSE", dense)
    rng = random.Random(5 + dense % 7)
    for t in range(60):
        m = rng.randint(2, 120)
        protos = [{rng.randrange(64): 1.0 for _ in range(rng.randint(1, 5))}
                  for _ in range(rng.randint(1, 6))]
        ptr, ind, dat = array("q", [0]), array("i"), array("f")
        for _ in range(m):
            r = dict(rng.choice(protos))
            if rng.random() < 0.3:
                r[rng.randrange(64)] = rng.random()
            nrm = sum(v * v for v in r.values()) ** 0.5
            for c in sorted(r):
                ind.append(c)
                dat.append(r[c] / nrm)
            ptr.append(len(ind))
        ents = [f"e{rng.randrange(max(1, m // 3))}" for _ in range(m)]
        st = SparseStore(64, m, rng.choice([64, 256, 1 << 23]))
        st.add_csr(ptr, ind, dat, [{"session_id": f"q{n}", "entity": ents[n], "kind": "ip",
                                    "start": float(n)} for n in range(m)])
        thr = rng.choice([0.5, 0.8, 0.97])
        b = _links_pure(st, (ptr, ind, dat), ents, m, thr)
        for w in ((1, 3) if t % 10 == 0 else (1,)):        # 3: blocks scored in a pool
            a = _links_np(st, (ptr, ind, dat), ents, m, thr, w)
            assert a[0] == b[0] and a[1] == b[1] and _parts(a[2]) == _parts(b[2]), (t, w)


def test_clusters_memory_is_bounded_by_blocks():
    """3 000 identical sessions of different entities (9M links) cluster without listing the
    links: peak traced memory stays far below one tuple per link."""
    import tracemalloc
    from types import SimpleNamespace
    m = 3000
    ptr = array("q", range(0, 2 * m + 1, 2))
    ind = array("i", [3, 7] * m)
    dat = array("f", [0.6, 0.8] * m)
    lives = [SimpleNamespace(entity=f"ip:10.0.{i // 250}.{i % 250}", kind="ip", start=float(i),
                             sid=f"s{i}", eligible=True, maxsev=2) for i in range(m)]
    cfg = Config()
    tracemalloc.start()
    clusters, member, trunc = E._clusters(lives, (ptr, ind, dat), [0.0] * m, cfg)
    peak = tracemalloc.get_traced_memory()[1]
    tracemalloc.stop()
    assert len(clusters) == 1 and len(member) == m and not trunc
    assert peak < 400 << 20, peak          # one Python tuple per link would be > 1 GB


# ----------------------------------------------------------------------------- JSON, aggs

def test_orjson_big_integers_fall_back_to_json():
    """orjson widens integers beyond 64 bits to float; loads must return json's int."""
    for doc in (b"1180591620717411303424", b"[-9223372036854775809]",
                b'{"a":{"b":[18446744073709551616]}}', b'{"a":[1.5,2e30]}', b"1e400"):
        assert jsonio.loads(doc) == json.loads(doc)
        assert type(jsonio.loads(doc)) is type(json.loads(doc))


def test_line_bodies_skip_blank_lines_only():
    lines = [b'{"category":"x","a":1}\n', b"\n", b"   \r\n", b"\x0b\n", b"{bad\n",
             b'{"records":[{"category":"y"}]}\n', "   \n", "\u3000\n"]
    from collections import Counter
    st: Counter = Counter()
    got = list(_iter_line_bodies(lines, st))
    assert [i for i, _ in got] == [0, 5]
    assert st["bad_json"] == 1                      # "{bad"; str lines strip Unicode space
    assert _records_of({"category": "c", "records": [{"x": 1}]}) == \
           [{"category": "c", "records": [{"x": 1}]}]


def test_session_agg_to_dict_equals_asdict():
    from webprint.engine import requests_from_records
    from webprint.sessionize import sessionize
    from webprint.synth import generate
    import tempfile
    from pathlib import Path
    cfg = Config()
    with tempfile.TemporaryDirectory() as d:
        paths = generate(Path(d), seed=3, days=2)
        from webprint.parser import iter_records
        recs = list(iter_records([paths["live"]]))
    sessions = sessionize(requests_from_records(recs[:20000], cfg), cfg)
    assert sessions
    for s in sessions[:300]:
        a = aggregate(s, cfg)
        ref = asdict(a)
        ref["v"] = SCHEMA_VERSION
        assert marshal.dumps(a.to_dict()) == marshal.dumps(ref)
        assert SessionAgg.from_dict(a.to_dict()) == a


def test_intermediate_merge_streams(tmp_path):
    """More runs than merge_fanin: the intermediate merges write frames as they go and the
    result equals one heapq.merge."""
    rng = random.Random(8)
    runs = []
    for n in range(23):
        recs = sorted((rng.randrange(10 ** 6), n, i) for i in range(rng.randint(0, 9000)))
        parallel.write_run(tmp_path / f"r{n:03d}.run", recs)
        runs.extend(recs)
    got = list(parallel.merge_runs(tmp_path, fanin=4))
    assert got == sorted(runs)


# ------------------------------------------------------------- second pass (section 11)

def _random_json(rng: random.Random, depth: int = 0):
    r = rng.random()
    if depth > 4 or r < 0.35:
        return rng.choice([0, -3, 2 ** 40, 1.5, -0.0, 1e-7, float("nan"), None, True, False,
                           "", "a\nb", "é", "\u2028", "x\"y\\z", "\ud83d\ude00"])
    if r < 0.65:
        return [_random_json(rng, depth + 1) for _ in range(rng.randint(0, 4))]
    return {rng.choice(["a", "b", "é", "z", "A", "k\n"]) + str(rng.randint(0, 9)):
            _random_json(rng, depth + 1) for _ in range(rng.randint(0, 4))}


def test_dump_pretty_equals_json_dumps():
    """The streamed report writer gives json.dumps(indent=1, sort_keys=True) byte for byte."""
    import io
    rng = random.Random(11)
    for _ in range(300):
        o = _random_json(rng)
        for ea in (True, False):
            for depth in (0, 1, 2, 3):
                b = io.StringIO()
                jsonio.dump_pretty(o, b, ensure_ascii=ea, depth=depth)
                assert b.getvalue() == json.dumps(o, indent=1, sort_keys=True, ensure_ascii=ea)


def test_spill_frames_follow_record_size(tmp_path):
    """Frames hold at most FRAME records and, after the first, about FRAME_BYTES of marshal, so
    a merge's decoded frames stay small whatever the record size; the records read back equal."""
    big = [(i, "x" * 3000 + str(i)) for i in range(400)]
    small = [(i, i) for i in range(2000)]
    for name, recs in (("big", big), ("small", small)):
        p = tmp_path / f"{name}.run"
        parallel.write_run(p, iter(recs))
        assert list(parallel.read_run(p)) == recs
        counts = []
        with open(p, "rb") as fp:
            while h := fp.read(4):
                n = int.from_bytes(h, "little")
                counts.append(len(marshal.loads(fp.read(n))))
        assert max(counts) <= parallel.FRAME
        if name == "big":
            assert max(counts[1:]) <= parallel.FRAME_BYTES // 3000 + 1


def test_spiller_total_budget(tmp_path):
    """Past `limit` buffered records the largest buffers are written: the buffered total stays
    under the limit, and the merged runs equal the records sorted per destination."""
    rng = random.Random(3)
    sp = parallel.Spiller(tmp_path, "t", 500, False)
    want: dict = {}
    peak = 0
    for i in range(20_000):
        dest = rng.randrange(40)
        rec = (rng.random(), i)
        sp.add("p", dest, rec)
        want.setdefault(dest, []).append(rec)
        peak = max(peak, sp.total)
    sp.close()
    assert peak < 500 and sp.total == 0
    for dest, recs in want.items():
        got = list(parallel.merge_runs(tmp_path / "p" / f"{dest:05d}", 256))
        assert got == sorted(recs)


def test_block_index_trims_as_it_goes():
    """BlockIndex keeps at most 2 x cap blocks while adding, and keeps exactly the blocks (and
    the truncated count) of one stable sort of everything."""
    from webprint.aggregate import BlockIndex, WafBlock
    rng = random.Random(4)
    blocks = [WafBlock(f"ip:10.0.0.{rng.randrange(5)}", "", rng.choice("hk"),
                       f"/r{rng.randrange(3)}", float(rng.randrange(50))) for _ in range(5000)]
    idx = BlockIndex(cap=300)
    for b in blocks:
        idx.add(b)
        assert len(idx.blocks) < 600
    idx._index()
    ref = sorted(blocks, key=lambda b: (b.ts, b.entity, b.host, b.route))[:300]
    assert idx.blocks == ref and idx.truncated == len(blocks) - 300


def test_plan_with_small_spill_budgets_equals_default(monkeypatch):
    """A tiny Spiller budget and tiny frames (many runs, early flushes, the streamed b: join)
    give the same aggregates as the defaults on a synthetic estate with every join."""
    from webprint.parser import iter_records
    from webprint.synth import generate
    import tempfile
    from pathlib import Path
    with tempfile.TemporaryDirectory() as d:
        recs = list(iter_records([generate(Path(d), seed=6, days=2)["live"]]))[:30_000]
    cfg = Config(workers=1)
    with E.aggs_from_records(recs, cfg) as run:
        ref = [a.to_dict() for a in run]
    monkeypatch.setattr(parallel, "FRAME_BYTES", 512)
    small = Config(workers=1, spill_records=300, merge_fanin=8)
    with E.aggs_from_records(recs, small) as run:
        got = [a.to_dict() for a in run]
    assert got == ref and len(ref) > 50


# ------------------------------------------------------------------------- micro-benchmark

@pytest.mark.skipif(not BENCH, reason="set WEBPRINT_BENCH=1 to run micro-benchmarks")
def test_bench_neighbour_search():
    """search_many over a 60 000-row store with hot columns (queries per second)."""
    rng = np.random.default_rng(1)
    n, dim = 60_000, 2048
    hot = rng.choice(dim, 40, replace=False)
    st = SparseStore(dim)
    rows = []
    for i in range(n):
        cols = set(rng.choice(hot, 8, replace=False).tolist()) | \
               set(rng.integers(0, dim, 8).tolist())
        v = {int(c): float(rng.random()) for c in cols}
        nrm = sum(x * x for x in v.values()) ** 0.5
        rows.append({c: x / nrm for c, x in v.items()})
    st.add(rows, [{"session_id": f"s{i}", "entity": f"e{i % 5000}", "kind": "ip",
                   "start": float(i)} for i in range(n)])
    st._seal()
    qs = rows[:2000]
    Q = st._query_csr(qs)
    t = time.perf_counter()
    st.search_many(Q, 3, [f"e{i % 5000}" for i in range(len(qs))], list(range(len(qs))))
    dt = time.perf_counter() - t
    print(f"\nsearch_many: {len(qs) / dt:,.0f} queries/s against {n:,} rows")


def test_session_agg_wire_round_trip():
    """The private spill form (to_wire / marshal / from_wire) gives back an equal aggregate."""
    from webprint.engine import requests_from_records
    from webprint.parser import iter_records
    from webprint.sessionize import sessionize
    from webprint.synth import generate
    import tempfile
    from pathlib import Path
    cfg = Config()
    with tempfile.TemporaryDirectory() as d:
        recs = list(iter_records([generate(Path(d), seed=5, days=2)["live"]]))
    for s in sessionize(requests_from_records(recs[:20000], cfg), cfg)[:300]:
        a = aggregate(s, cfg)
        b = SessionAgg.from_wire(marshal.loads(marshal.dumps(a.to_wire(), 4)))
        assert b == a and b.to_dict() == a.to_dict()
    with pytest.raises(ValueError):
        SessionAgg.from_wire((SCHEMA_VERSION + 1,))


@pytest.mark.skipif(not BENCH, reason="set WEBPRINT_BENCH=1 to run micro-benchmarks")
def test_bench_sink_and_report_writer(tmp_path):
    """The consume sink (records/s through JsonlSink.write_bodies) and the streamed report
    writer against json.dumps + write_text."""
    from pathlib import Path
    from webprint.eventhub import JsonlSink
    from webprint.parser import iter_records
    from webprint.synth import generate
    recs = list(iter_records([generate(tmp_path / "g", seed=2, days=1)["live"]]))[:40_000]
    bodies = [json.dumps({"records": recs[i:i + 200]}).encode()
              for i in range(0, len(recs), 200)]
    sink = JsonlSink(tmp_path / "sink", Config())
    t = time.perf_counter()
    n = sink.write_bodies(bodies, "0")
    sink.close()
    dt = time.perf_counter() - t
    print(f"\nJsonlSink.write_bodies: {n / dt:,.0f} records/s")
    report = {"anomalies": [{"session_id": f"s{i}", "features": {"x": i, "y": [1.5] * 40},
                             "edges": [{"route": "/a/{id}", "n": i}] * 20}
                            for i in range(20_000)], "sessions": 20_000}
    t = time.perf_counter()
    jsonio.write_pretty(tmp_path / "r.json", report, ensure_ascii=False)
    t1 = time.perf_counter() - t
    t = time.perf_counter()
    Path(tmp_path / "r2.json").write_text(json.dumps(report, indent=1, sort_keys=True,
                                                     ensure_ascii=False) + "\n")
    t2 = time.perf_counter() - t
    assert (tmp_path / "r.json").read_bytes() == (tmp_path / "r2.json").read_bytes()
    print(f"report: write_pretty {t1:.2f} s, json.dumps + write_text {t2:.2f} s "
          f"({(tmp_path / 'r.json').stat().st_size >> 20} MB)")


# ------------------------------------------------------------- execution metrics budget (H.6)

_XM_BENCH = r'''
import json, resource, sys, time
from pathlib import Path
from webprint import aggregate
if sys.argv[1] == "off":
    class _Off:
        def __init__(self, cfg): pass
        def add(self, *a): pass
        def finish(self, step_head): return None
    aggregate.XAcc = _Off
from webprint import ir
d = Path(sys.argv[2])
cfg = json.loads((d / "config.json").read_text(encoding="utf-8"))
cfg["workers"] = 1
t = time.perf_counter()
ir.run(cfg=cfg, baseline=[d / "baseline.wpir.csv.gz", d / "baseline_extras.wpir.csv.gz"],
       live=[d / "live.wpir.csv.gz", d / "live_extras.wpir.csv.gz"])
print(json.dumps({"s": time.perf_counter() - t,
                  "rss": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss}))
'''


@pytest.mark.skipif(not BENCH, reason="set WEBPRINT_BENCH=1 to run micro-benchmarks")
def test_bench_execution_metrics_budget():
    """Classification design H.6: the execution metrics add at most 8% detect wall time and 10%
    peak RSS on the synth demo (whole ir.run, one worker; best of three runs each, in fresh
    processes, with XAcc stubbed out for the reference)."""
    import subprocess
    import sys
    from pathlib import Path
    d = Path(__file__).resolve().parents[1] / "docs" / "demo" / "data"
    res: dict = {"on": [], "off": []}
    for _ in range(3):
        for mode in ("off", "on"):
            out = subprocess.run([sys.executable, "-c", _XM_BENCH, mode, str(d)], capture_output=True,
                                 text=True, check=True, cwd=str(d.parents[2]))
            res[mode].append(json.loads(out.stdout.strip().splitlines()[-1]))
    s_on, s_off = min(x["s"] for x in res["on"]), min(x["s"] for x in res["off"])
    m_on, m_off = min(x["rss"] for x in res["on"]), min(x["rss"] for x in res["off"])
    print(f"\nexecution metrics: detect {s_off:.2f}s -> {s_on:.2f}s ({s_on / s_off - 1:+.1%}), "
          f"peak RSS {m_off // 1024} -> {m_on // 1024} MB ({m_on / m_off - 1:+.1%})")
    assert s_on <= s_off * 1.08
    assert m_on <= m_off * 1.10
