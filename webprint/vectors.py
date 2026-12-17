"""Sparse-row maths shared by the embedder, the store and the engine, with or without NumPy.

A web session embeds to a few dozen non-zeros out of 2048 dimensions, so rows are kept sparse
(``dict[int, float]``: column -> value) and never densified. Values are rounded to float32,
which is what the store's ``.npy`` segments hold, so the pure-Python path and the NumPy path
see the same numbers.

``dot`` adds the products in ascending column order, in float64, starting from 0.0, and rounds
the sum to float32. That is exactly what the store's blocked ``numpy.bincount`` scoring does
(it gathers postings column by column in ascending order and adds them in input order), so a
score computed here and one computed there agree bit for bit (DESIGN.md sections 2.5, 11.3).

``write_npy`` / ``read_npy`` are numpy-free 1-D ``.npy`` I/O (entraprint's, generalised to the
dtypes the store uses), so a store written with NumPy can be read without it.

``NUMPY`` is false when NumPy is missing or ``WEBPRINT_PURE=1``; read it at call time (tests
flip it).
"""
from __future__ import annotations

import ast
import math
import operator
import os
import struct
import sys
from array import array
from pathlib import Path
from typing import Sequence

try:  # pragma: no cover - which branch runs depends on the interpreter
    import numpy as np
except ImportError:  # e.g. Splunk's bundled Python
    np = None

NUMPY = np is not None and os.environ.get("WEBPRINT_PURE") != "1"

SparseRow = dict  # dict[int, float]: column -> float32-rounded value, L2-normalised

_F32 = struct.Struct("<f")


def f32(x: float) -> float:
    """Round to the nearest float32 (as a float32 array holds it). Values beyond float32 range
    are returned unchanged rather than raising."""
    try:
        return _F32.unpack(_F32.pack(x))[0]
    except OverflowError:
        return x


def f32_many(values: Sequence[float]) -> list[float]:
    """f32 of many values in one C loop (array('f') rounds exactly as struct does)."""
    return array("f", values).tolist()


def normalise(row: dict[int, float]) -> SparseRow:
    """L2-normalised copy: divide in float64 by sqrt(fsum of squares), round to float32, sorted
    by column, zeros dropped. An all-zero row stays empty. (map/operator forms of the same
    arithmetic: this runs once per session, millions of times.)"""
    if not row:
        return {}
    cols = sorted(row)
    vals = list(map(row.__getitem__, cols))
    n = math.sqrt(math.fsum(map(operator.mul, vals, vals)))
    if n == 0.0:
        return {}
    out = array("f", map(n.__rtruediv__, vals)).tolist()
    if 0.0 in out:                 # underflow or exact cancellation: drop the zeros
        return {j: v for j, v in zip(cols, out) if v != 0.0}
    return dict(zip(cols, out))


def dot(a: SparseRow, b: SparseRow) -> float:
    """Cosine of two normalised rows: products in float64, summed in ascending column order from
    0.0, then rounded to float32 (the store's bincount order)."""
    if len(a) > len(b):
        a, b = b, a
    common = sorted(j for j in a if j in b)
    s = 0.0
    for j in common:
        s += a[j] * b[j]
    return f32(s)


def percentile(values: Sequence[float], p: float) -> float:
    """Linear-interpolation percentile, matching numpy.percentile's default."""
    xs = sorted(values)
    if not xs:
        raise ValueError("percentile of an empty sequence")
    if NUMPY:
        return float(np.percentile(np.asarray(xs, dtype=np.float64), p))
    # numpy's "linear" method step by step (virtual index (n-1)q, clipped neighbours, and the
    # lerp that interpolates from the upper neighbour when gamma >= 0.5), so both paths agree.
    n = len(xs)
    virtual = (n - 1) * (p / 100.0)
    if virtual >= n - 1:
        return float(xs[-1])
    if virtual < 0:
        return float(xs[0])
    lo = math.floor(virtual)
    gamma = virtual - lo
    a, b = float(xs[lo]), float(xs[lo + 1])
    diff = b - a
    return b - diff * (1.0 - gamma) if gamma >= 0.5 else a + diff * gamma


# --------------------------------------------------------------------- .npy without NumPy

# dtype descr -> (array typecode, item size). Only little-endian 1-D arrays are written; bools
# are stored as bytes 0/1 ('|b1'), as NumPy does.
# gzip level of state files (profiles, store entities, campaigns): level 6 compresses profile
# shards 3.3x faster than the default 9 for 0.9% more bytes (docs/PERFORMANCE.md section 11);
# the writers use mtime 0, so the bytes still depend on the content only.
GZ_LEVEL = 6

_DTYPES = {"<i8": ("q", 8), "<i4": ("i", 4), "<i2": ("h", 2), "|i1": ("b", 1),
           "<u8": ("Q", 8), "<u4": ("I", 4), "<u2": ("H", 2), "|u1": ("B", 1),
           "<f4": ("f", 4), "<f8": ("d", 8), "|b1": ("B", 1)}


def _typecode(dtype: str) -> str:
    try:
        code, size = _DTYPES[dtype]
    except KeyError:
        raise ValueError(f"unsupported dtype {dtype!r}") from None
    if array(code).itemsize != size:  # pragma: no cover - exotic platforms
        raise ValueError(f"no {size}-byte array type for {dtype}")
    return code


def write_npy(path: Path, values: Sequence, dtype: str) -> None:
    """A 1-D .npy file (format 1.0) of `values` as `dtype` ('<i8', '<i4', '<f4', '<u4', '|u1',
    '|b1', ...), written without NumPy; numpy.load reads it."""
    code = _typecode(dtype)
    data = array(code, [int(bool(v)) for v in values] if dtype == "|b1" else values)
    if sys.byteorder != "little" and data.itemsize > 1:
        data.byteswap()
    header = f"{{'descr': '{dtype}', 'fortran_order': False, 'shape': ({len(data)},), }}"
    pad = 64 - (10 + len(header) + 1) % 64
    header = header + " " * pad + "\n"
    with open(path, "wb") as fh:
        fh.write(b"\x93NUMPY\x01\x00" + struct.pack("<H", len(header)) + header.encode("latin1"))
        fh.write(data.tobytes())


def read_npy(path: Path) -> tuple[list, str]:
    """(values, dtype) of a 1-D .npy file, without NumPy. Bools come back as True/False."""
    data, dtype = read_npy_array(path)
    values = data.tolist()
    if dtype == "|b1":
        values = [bool(v) for v in values]
    return values, dtype


def read_npy_array(path: Path) -> tuple[array, str]:
    """(array.array, dtype) of a 1-D .npy file: the raw bytes, no per-value Python objects
    (a store with millions of rows loads its row columns this way)."""
    raw = Path(path).read_bytes()
    if raw[:6] != b"\x93NUMPY":
        raise ValueError(f"{path} is not a .npy file")
    major = raw[6]
    if major == 1:
        hlen, start = struct.unpack("<H", raw[8:10])[0], 10
    else:
        hlen, start = struct.unpack("<I", raw[8:12])[0], 12
    header = ast.literal_eval(raw[start:start + hlen].decode("latin1"))
    dtype, shape = header["descr"], header["shape"]
    if header["fortran_order"] or len(shape) != 1:
        raise ValueError(f"{path}: only 1-D C-order arrays are supported, not {header}")
    code = _typecode(dtype)
    data = array(code)
    data.frombytes(raw[start + hlen:start + hlen + shape[0] * data.itemsize])
    if sys.byteorder != "little" and data.itemsize > 1:
        data.byteswap()
    return data, dtype
