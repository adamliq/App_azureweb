"""The canonical state digest (0.1.8 stage C, design 10.3): the byte stream of
splunk/ui/src/engine/statedigest.js, written from the Python State, so the JS and Python states
are compared directly, beyond the reports. Test and diagnostics only: nothing here is part of a
result, a report or an export.

The stream (both languages):
  N null   T / F bools   n f64 LE (every number; -0 as 0, NaN as the quiet NaN 0x7ff8...)
  s u32 byte length + UTF-8 (lone surrogates as surrogatepass)
  l u32 count + items          d u32 count + (key, value) sorted by the key's bytes
  S u32 count + items sorted by their encoded bytes (a set: order is not content)
  i integer vector: u32 count, a width byte (1, 2 or 8, the smallest that holds every element)
    and the elements LE
  f float32 vector: u32 count + f32 LE (NaN canonical 0x7fc00000)
  g float64 vector: u32 count + f64 LE (NaN canonical)
"""

from __future__ import annotations

import hashlib
import math
import struct
from array import array
from dataclasses import asdict, is_dataclass

PARTS = ("meta", "profiles", "popularity", "store", "stop_tokens", "patterns")
_NAN64 = struct.pack("<II", 0, 0x7FF80000)
_NAN32 = struct.pack("<I", 0x7FC00000)


class Vec:
    __slots__ = ("kind", "values")

    def __init__(self, kind: str, values) -> None:
        self.kind = kind
        self.values = values


def ints(v) -> Vec:
    return Vec("i", v)


def f32s(v) -> Vec:
    return Vec("f", v)


def f64s(v) -> Vec:
    return Vec("g", v)


def _u32(n: int) -> bytes:
    return struct.pack("<I", n)


def _f64(x: float) -> bytes:
    x = float(x)
    if math.isnan(x):
        return _NAN64
    return struct.pack("<d", 0.0 if x == 0 else x)


def _enc_str(s: str) -> bytes:
    b = str(s).encode("utf-8", "surrogatepass")
    return b"s" + _u32(len(b)) + b


def _enc_vec(out: list, v: Vec) -> None:
    import numpy as np
    a = v.values
    if v.kind in ("f", "g"):
        dt = "<f4" if v.kind == "f" else "<f8"
        x = np.asarray(a, dtype=dt).ravel()
        b = bytearray(x.tobytes())
        nan = np.isnan(x)
        if nan.any():
            w, pat = (4, _NAN32) if v.kind == "f" else (8, _NAN64)
            for i in np.nonzero(nan)[0]:
                b[i * w:(i + 1) * w] = pat
        out.append(v.kind.encode() + _u32(len(x)) + bytes(b))
        return
    x = np.asarray(a).ravel()
    n = len(x)
    if n:
        xi = x.astype(np.int64)
        lo, hi = int(xi.min()), int(xi.max())
    else:
        xi, lo, hi = np.zeros(0, dtype=np.int64), 0, 0
    lo, hi = min(lo, 0), max(hi, 0)
    if lo >= 0 and hi <= 0xFF:
        w, body = 1, xi.astype("<u1").tobytes()
    elif lo >= 0 and hi <= 0xFFFF:
        w, body = 2, xi.astype("<u2").tobytes()
    else:
        w, body = 8, xi.astype("<i8").tobytes()
    out.append(b"i" + _u32(n) + bytes([w]) + body)


def _enc(out: list, v) -> None:
    import numpy as np
    if v is None:
        out.append(b"N")
    elif isinstance(v, (bool, np.bool_)):
        out.append(b"T" if v else b"F")
    elif isinstance(v, (int, float, np.integer, np.floating)):
        out.append(b"n" + _f64(v))
    elif isinstance(v, str):
        out.append(_enc_str(v))
    elif isinstance(v, Vec):
        _enc_vec(out, v)
    elif isinstance(v, np.ndarray):
        _enc_vec(out, Vec("f" if v.dtype == np.float32 else "g" if v.dtype.kind == "f" else "i", v))
    elif isinstance(v, array):
        _enc_vec(out, Vec("f" if v.typecode == "f" else "g" if v.typecode == "d" else "i", v))
    elif isinstance(v, (bytes, bytearray)):
        _enc_vec(out, Vec("i", np.frombuffer(bytes(v), dtype=np.uint8)))
    elif isinstance(v, (list, tuple)):
        out.append(b"l" + _u32(len(v)))
        for x in v:
            _enc(out, x)
    elif isinstance(v, (set, frozenset)):
        items = sorted(encode(x) for x in v)
        out.append(b"S" + _u32(len(items)))
        out.extend(items)
    elif isinstance(v, dict):
        keyed = sorted(((_enc_str(_key(k)), x) for k, x in v.items()), key=lambda t: t[0])
        out.append(b"d" + _u32(len(keyed)))
        for kb, x in keyed:
            out.append(kb)
            _enc(out, x)
    elif is_dataclass(v):
        _enc(out, asdict(v))
    else:
        raise TypeError(f"statedigest: cannot encode {type(v).__name__}")


def _key(k) -> str:
    if isinstance(k, bool):
        return "true" if k else "false"
    if isinstance(k, float) and k.is_integer():
        return str(int(k))
    return str(k)


def encode(v) -> bytes:
    out: list = []
    _enc(out, v)
    return b"".join(out)


# ---------------------------------------------------------------------------- the parts

def _profile_records(ps) -> list:
    from .baseline import _ARR_SETS
    out = []
    for e in sorted(ps.profiles, key=lambda s: s.encode("utf-8", "surrogatepass")):
        p = ps.profiles[e]
        out.append([e, p.sessions, p.first_seen, p.last_seen, p.max_requests, p.max_bytes_out,
                    p.hours, p.status_classes, p.full, p.group,
                    [set(p.set(n)) for n in _ARR_SETS]])
    return out


def _popularity(ps) -> list:
    tabs = [[t.name, t.cap, t.max_keys, t.overflow, {k: set(lst) for k, lst in t.table.items()}]
            for t in (ps.route_entities, ps.ua_entities, ps.ja4_entities)]
    rows = ps.cms.rows
    return [tabs, None if rows is None else [ints(r) for r in rows]]


def _store_record(s, i: int) -> list:
    m = s.meta(i)
    r = s.row(i)
    cols = list(r.keys())
    return [m["session_id"], m["entity"], m["display"], m["kind"], m["start"], set(m["signals"]),
            m["max_severity"], m["alive"], ints(cols), f32s([r[c] for c in cols])]


def _nonzero_row(cols, vals) -> list:
    c, v = [], []
    for ci, vi in zip(cols, vals):
        if vi != 0:
            c.append(int(ci))
            v.append(float(vi))
    return [ints(c), f32s(v)]


def patterns_canon(pt):
    """The pattern state in the canonical shape (statedigest.js patternsCanon)"""
    import numpy as np
    if pt is None:
        return None
    if pt.prototypes is None:
        protos = None
    elif isinstance(pt.prototypes, np.ndarray):
        protos = [_nonzero_row(range(pt.prototypes.shape[1]), row) for row in pt.prototypes]
    else:
        protos = [_nonzero_row(sorted(r), [r[c] for c in sorted(r)]) for r in pt.prototypes]

    def hll(x):
        if x is None:
            return None
        x = np.asarray(x)       # (archetypes + 1, days, registers): canonical is day-major
        return [[ints(x[a, d]) for a in range(x.shape[0])] for d in range(x.shape[1])]

    cms = None
    if pt.motif_cms is not None:
        cms = [pt.motif_cms.width, pt.motif_cms.depth, ints(np.asarray(pt.motif_cms.table))]
    from .campaigns import campaign_to_dict
    return {
        "library_version": pt.library_version,
        "proto_ids": list(pt.proto_ids), "proto_learned": [bool(x) for x in pt.proto_learned],
        "prototypes": protos,
        "archetypes": [asdict(a) if is_dataclass(a) else dict(a) for a in pt.archetypes],
        "centres": None if pt.centres is None else f32s(np.asarray(pt.centres, dtype=np.float32)),
        "days": list(pt.days), "arch_hll": hll(pt.arch_hll), "arch_keys_hll": hll(pt.arch_keys_hll),
        "motif_cms": cms, "motif_common": set(pt.motif_common),
        "campaigns": {k: campaign_to_dict(c) for k, c in pt.campaigns.items()},
        "campaign_keys": dict(pt.campaign_keys),
        "campaign_hll": {k: ints(np.frombuffer(bytes(r), dtype=np.uint8))
                         for k, r in pt.campaign_hll.items()},
        "extras_profile": pt.extras_profile or {},
    }


def _digest_list(head, n: int, rec_of, per_record: list | None) -> str:
    h = hashlib.sha256(encode(head))
    h.update(b"l" + _u32(n))
    for i in range(n):
        b = encode(rec_of(i))
        h.update(b)
        if per_record is not None:
            per_record.append(hashlib.sha256(b).hexdigest())
    return h.hexdigest()


def state_digests(st, *, records: bool = False) -> dict:
    """{part: hex} for every part and "state" over them (statedigest.js stateDigests)."""
    rec = {"store": [], "profiles": []} if records else None
    one = lambda v: hashlib.sha256(encode(v)).hexdigest()  # noqa: E731
    ps = st.profiles
    profs = _profile_records(ps)
    d = {
        "meta": one([st.version, st.reported_until, st.sampling or None]),
        "profiles": _digest_list([ps.window_start, ps.site_via, len(ps.profiles)], len(profs),
                                 lambda i: profs[i], rec and rec["profiles"]),
        "popularity": one(_popularity(ps)),
        "store": _digest_list([st.store.dim, st.store.n_rows, len(st.store)], st.store.n_rows,
                              lambda i: _store_record(st.store, i), rec and rec["store"]),
        "stop_tokens": one(set(st.stop_tokens)),
        "patterns": one(patterns_canon(st.patterns)),
    }
    d["state"] = hashlib.sha256("\n".join(d[p] for p in PARTS).encode()).hexdigest()
    if rec is not None:
        d["records"] = rec
    return d


def first_diff(a: list, b: list) -> int:
    for i, (x, y) in enumerate(zip(a, b)):
        if x != y:
            return i
    return -1 if len(a) == len(b) else min(len(a), len(b))


def tuned_state(cfg: dict, baseline, workdir, *, tune_apply: bool = True, workers: int = 1):
    """The baseline state of ir.run after `webprint baseline` and `webprint tune --apply`, as
    State.load gives it (the state detect starts from): the state runIr's onState sees."""
    from pathlib import Path
    from collections import Counter
    from .config import Config
    from .engine import State, aggs_from_paths, build_baseline, tune
    from .ir import write_records
    work = Path(workdir)
    work.mkdir(parents=True, exist_ok=True)
    bfile, sdir = work / "baseline.jsonl", work / "state"
    write_records(list(baseline), bfile, window=None, stats=Counter())
    bcfg = Config.from_dict(Config.from_dict(cfg).to_dict())
    bcfg.workers = workers
    with aggs_from_paths([bfile], bcfg, purpose="baseline") as r:
        st = build_baseline(r, bcfg)
    State.save(st, sdir)
    st = State.load(sdir)
    st.cfg.workers = workers
    st.store.block_cells = st.cfg.score_block_cells
    tres = tune(st, 0.5, 0.02)
    if tune_apply:
        st.cfg.outlier_threshold = tres["suggested_outlier_threshold"]
        st.save(sdir)
    return State.load(sdir)
