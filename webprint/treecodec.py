"""A type-preserving, canonical codec for the partials and carries of a sliced baseline build
(0.1.9, design 15, review R25).

Carried p tuples hold seq tuples ``()`` and ``(1, ts, id)``, aggregates hold dicts with any key,
floats versus ints, sets and possibly bytes. Plain JSON turns tuples into lists (and comparing a
list with a tuple raises TypeError in the REDUCE sort) and loses set order, so this codec tags
what JSON cannot say:

  tuple      a JSON array (the common case: wire tuples, shuffle tuples)
  list       {"l": [...]}
  dict       {"d": [k0, v0, k1, v1, ...]}  (insertion order kept; keys of any type)
  set        {"s": [...]} in sorted order      frozenset  {"z": [...]} in sorted order
  bytes      {"b": "<base64>"}
  str, int, float (-0.0, NaN, +-inf included), bool, None: themselves

ints and floats stay apart because Python's json writes a float with a "." or an exponent (or
NaN / Infinity) and reads it back as a float. Lone surrogates survive (ASCII escapes). Any other
class (a NamedTuple, a Counter, a dataclass) is refused: the caller converts it, so a decoded
value is always of the type the engine compares.

Equal values give equal bytes (the carry signature is the sha256 of the bytes). It is not byte-
compatible with splunk/ui/src/engine/treecodec.js (D9): each engine reads only its own files.
"""
from __future__ import annotations

import base64
import json

_ENC = json.JSONEncoder(ensure_ascii=True, separators=(",", ":"), allow_nan=True,
                        check_circular=False)


def _sort_key(v):
    return (type(v).__name__, v)


def _pre(v):
    t = type(v)
    if t is str or t is int or t is float or t is bool or v is None:
        return v
    if t is tuple:
        return [_pre(x) for x in v]
    if t is list:
        return {"l": [_pre(x) for x in v]}
    if t is dict:
        out = []
        for k, x in v.items():
            out.append(_pre(k))
            out.append(_pre(x))
        return {"d": out}
    if t is set or t is frozenset:
        try:
            items = sorted(v)
        except TypeError:
            items = sorted(v, key=_sort_key)
        return {"s" if t is set else "z": [_pre(x) for x in items]}
    if t is bytes:
        return {"b": base64.b64encode(v).decode("ascii")}
    raise TypeError(f"treecodec: cannot encode a {t.__name__}")


def _post(v):
    t = type(v)
    if t is list:
        return tuple([_post(x) for x in v])
    if t is dict:
        if "l" in v:
            return [_post(x) for x in v["l"]]
        if "d" in v:
            d = v["d"]
            return {_post(d[i]): _post(d[i + 1]) for i in range(0, len(d), 2)}
        if "s" in v:
            return {_post(x) for x in v["s"]}
        if "z" in v:
            return frozenset(_post(x) for x in v["z"])
        if "b" in v:
            return base64.b64decode(v["b"])
        raise ValueError("treecodec: unknown tag")
    return v


def encode_str(v) -> str:
    """The canonical text of a value (ASCII)."""
    return _ENC.encode(_pre(v))


def encode(v) -> bytes:
    """The canonical bytes of a value."""
    return encode_str(v).encode("ascii")


def decode(b) -> object:
    """The value of encode()'s bytes (or text)."""
    if isinstance(b, (bytes, bytearray, memoryview)):
        b = bytes(b).decode("ascii")
    return _post(json.loads(b))


__all__ = ["encode", "encode_str", "decode"]
