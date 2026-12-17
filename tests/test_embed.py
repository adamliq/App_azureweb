"""vectors.py and embed.py: float32 rounding, normalisation, dot in bincount order, numpy-free
.npy I/O, percentile parity, token_hash known values, embed_one / embed_csr equality."""
from __future__ import annotations

import math
import os
import random
import time

import numpy as np
import pytest

import _parser_standins

_parser_standins.install()

from webprint import vectors  # noqa: E402
from webprint.embed import HashingEmbedder, token_hash  # noqa: E402
from webprint.vectors import dot, f32, normalise, percentile, read_npy, write_npy  # noqa: E402


def test_token_hash_known_values():
    """Shared with entraprint (and its JavaScript twin): FNV-1a 32 + fmix32."""
    assert token_hash("sig:crawl") == 1890730282
    assert token_hash("route:GET /orders/{id}") == 2873122890
    assert token_hash("ua:python-requests") == 2405720740
    assert token_hash("") == 2872998923
    assert token_hash("\u00fc") == 3244136902


def test_f32_and_normalise():
    assert f32(0.1) == float(np.float32(0.1))
    assert f32(1e300) == 1e300                                   # out of range: unchanged
    row = normalise({5: 3.0, 1: 4.0, 9: 0.0})
    assert list(row) == [1, 5] and row[1] == float(np.float32(0.8))
    assert normalise({}) == {} and normalise({3: 0.0}) == {}


def _rand_row(rng, dim=64, nnz=12):
    return normalise({rng.randrange(dim): rng.uniform(-2, 2) for _ in range(nnz)})


def test_dot_matches_bincount_order():
    """dot == the store's scoring: products in float64 gathered in ascending column order and
    added with numpy.bincount, then float32."""
    rng = random.Random(3)
    for _ in range(300):
        a, b = _rand_row(rng), _rand_row(rng)
        cols = sorted(set(a) & set(b))
        w = np.array([a[j] * b[j] for j in cols], dtype=np.float64)
        ref = float(np.float32(np.bincount(np.zeros(len(cols), dtype=np.int64), weights=w,
                                           minlength=1)[0]))
        assert dot(a, b) == ref == dot(b, a)
    assert dot({1: 1.0}, {2: 1.0}) == 0.0


def test_percentile_matches_numpy(monkeypatch):
    rng = random.Random(1)
    monkeypatch.setattr(vectors, "NUMPY", False)
    for _ in range(2000):
        xs = [rng.uniform(-5, 5) for _ in range(rng.randint(1, 30))]
        p = rng.choice([0, 1, 5, 50, 95, 99, 100, rng.uniform(0, 100)])
        assert percentile(xs, p) == float(np.percentile(np.array(xs), p))
    with pytest.raises(ValueError):
        percentile([], 50)


@pytest.mark.parametrize("dtype,values", [
    ("<i8", [0, -1, 2 ** 40]), ("<i4", [1, -2, 3]), ("<f4", [0.5, f32(0.1), -2.0]),
    ("<f8", [0.1, 1e300]), ("<u4", [0, 2 ** 32 - 1]), ("|u1", [0, 255]), ("|b1", [True, False]),
    ("<u8", [2 ** 63 + 5]), ("<i4", []),
])
def test_npy_round_trip(tmp_path, dtype, values):
    p = tmp_path / "a.npy"
    write_npy(p, values, dtype)
    arr = np.load(p)
    assert arr.dtype == np.dtype(dtype) and arr.tolist() == values
    np.save(tmp_path / "b.npy", np.array(values, dtype=dtype))
    assert read_npy(tmp_path / "b.npy") == (values, dtype)
    with pytest.raises(ValueError):
        write_npy(p, [1], ">i4")


def _bag(rng, n=40):
    toks = ["sig:crawl", "pillar:pace", "kind:ip", "status:2xx", "route:GET /", "ua:curl",
            "host:shop.contoso.com", "b:req:5", "static"]
    toks += [f"route:GET /p{rng.randrange(500)}" for _ in range(n)]
    return {t: rng.choice([0.5, 1.0, 1.5, 2.0, 3.0]) for t in toks}


def test_embed_one_properties():
    e = HashingEmbedder(dim=2048, stop=["ua:curl"])
    bag = {"sig:crawl": 3.0, "status:2xx": 0.5, "ua:curl": 1.0, "route:GET /a": 1.0}
    row = e.embed_one(bag)
    assert row == e.embed_one(dict(reversed(list(bag.items()))))    # order-free
    assert list(row) == sorted(row)
    assert math.isclose(math.fsum(v * v for v in row.values()), 1.0, rel_tol=1e-6)
    only = e.embed_one({"sig:crawl": 3.0, "route:GET /a": 1.0})
    assert row == only                                              # stop tokens skipped
    assert e.embed_one({"status:2xx": 1.0}) == {}
    assert e.stop >= {"status:2xx", "ua:curl"}


def test_embed_csr_equals_embed_one(monkeypatch):
    rng = random.Random(9)
    bags = [_bag(rng) for _ in range(50)] + [{}]
    e = HashingEmbedder()
    rows = [e.embed_one(b) for b in bags]
    indptr, indices, data = e.embed_csr(bags)
    assert indptr.dtype == np.int64 and indices.dtype == np.int32 and data.dtype == np.float32
    for i, row in enumerate(rows):
        a, b = indptr[i], indptr[i + 1]
        assert dict(zip(indices[a:b].tolist(), data[a:b].tolist())) == row
    monkeypatch.setattr(vectors, "NUMPY", False)
    ip2, ix2, d2 = e.embed_csr(bags)
    assert list(ip2) == indptr.tolist() and list(ix2) == indices.tolist()
    assert list(d2) == data.tolist()


@pytest.mark.skipif(os.environ.get("WEBPRINT_BENCH") != "1", reason="set WEBPRINT_BENCH=1")
def test_bench_embed():
    rng = random.Random(1)
    bags = [_bag(rng, 50) for _ in range(20_000)]
    e = HashingEmbedder()
    e.embed_one(bags[0])
    t0 = time.perf_counter()
    for b in bags:
        e.embed_one(b)
    t1 = time.perf_counter()
    e.embed_csr(bags)
    t2 = time.perf_counter()
    print(f"\nembed_one: {len(bags) / (t1 - t0):,.0f} sessions/s; "
          f"embed_csr: {len(bags) / (t2 - t1):,.0f} sessions/s (~60 tokens each)")
