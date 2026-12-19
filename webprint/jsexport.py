"""Tables for the browser port of the engine (splunk/DESIGN.md section 9.2).

``python -m webprint.jsexport --out splunk/ui/src/engine/generated`` writes, from the Python
modules themselves (never hand-copied): the Config defaults with their field types, the
float tables JS must not recompute with its own libm (``LOG1P_QN``), the pattern library and the
catalogue as the engine sees them, and test vectors for the ``py*.js`` helpers. A golden test
(tests/test_js_parity.py) checks that the files are current.

Pure additions: nothing in the engine imports this module.
"""
from __future__ import annotations

import argparse
import dataclasses
import json
import math
import random
from pathlib import Path

from .config import Config, EXEC_FIELDS

FILES = ("config.json", "tables.json", "library.json", "catalogue.json", "vectors.json")


def _ftype(t) -> str:
    s = str(t)
    for k in ("float", "int", "bool", "str"):
        if s == k:
            return k
    if s.startswith("list"):
        return "list"
    if s.startswith("dict"):
        return "dict"
    return s


def config_table() -> dict:
    cfg = Config()
    fields = []
    for f in dataclasses.fields(Config):
        fields.append({"name": f.name, "type": _ftype(f.type), "default": getattr(cfg, f.name),
                       "exec": f.name in EXEC_FIELDS})
    from . import __version__
    return {"fields": fields, "webprint": __version__}


def tables() -> dict:
    # math.log1p of every value fingerprint.qn can return (2**j - 1), as exact hex floats
    log1p = [float.hex(math.log1p((1 << j) - 1)) for j in range(64)]
    # aggregate._IV_EDGES (PERIOD_BASE * PERIOD_RATIO ** i): libm pow, so taken from Python
    from .aggregate import _IV_EDGES
    return {"log1p_qn": log1p, "iv_edges": [float.hex(x) for x in _IV_EDGES],
            "assets": assets_constants(), "context": context_constants()}


def context_constants() -> dict:
    """Splunk context constants (DESIGN.md 28; engine/context.js and ingest/context_spl.js
    must equal these): caps, the settings defaults and ranges. The non-global table is in
    ir.vectors()["context"] instead: the bundled tables carry no non-reserved IP literal."""
    from . import context, context_spl
    out = {k: getattr(context, k) for k in sorted(dir(context))
           if k.startswith("CTX_") and isinstance(getattr(context, k), (int, str))}
    out.update({k: getattr(context_spl, k) for k in sorted(dir(context_spl))
                if k.startswith("CTX_") and isinstance(getattr(context_spl, k), int)})
    out["CTX_DISPLAY_MIN_PREFIX"] = {str(k): v for k, v in context.CTX_DISPLAY_MIN_PREFIX.items()}
    out["CTX_PREPASS_CAPS"] = list(context_spl.CTX_PREPASS_CAPS)
    out["DEFAULTS"] = context.DEFAULTS
    out["RANGES"] = {k: list(v) for k, v in context._RANGES.items()}
    out["PARTIAL_ORDER"] = list(context.PARTIAL_ORDER)
    out["REASONS"] = list(context.REASONS)
    return out


def assets_constants() -> dict:
    """report.assets constants (DESIGN.md 27.2): caps, slot and flag numbers, field lists."""
    from . import aggregate, assets
    out = {k: getattr(assets, k) for k in sorted(dir(assets))
           if k.startswith(("ASSETS_", "R_", "C_", "F_")) and isinstance(getattr(assets, k), int)}
    out.update(RV=assets.RV, T_RID=assets.T_RID, RID_RULES_CAP=aggregate.RID_RULES_CAP,
               RID_SESSION_CAP=aggregate.RID_SESSION_CAP, LAYERS=list(assets.LAYERS),
               CELL_FIELDS=list(assets.CELL_FIELDS), COL_FIELDS=list(assets.COL_FIELDS))
    return out


def library() -> list:
    from . import patterns
    return [p.to_dict() if hasattr(p, "to_dict") else dataclasses.asdict(p)
            for p in patterns.LIBRARY]


def catalogue() -> dict:
    from . import catalogue as C
    out = {}
    for name in dir(C):
        v = getattr(C, name)
        if name.isupper() and isinstance(v, (dict, list, tuple, str, int, float)):
            try:
                json.dumps(v)
            except TypeError:
                continue
            out[name] = v
    return out


def vectors(seed: int = 11) -> dict:
    """Test vectors for py*.js (DESIGN.md 5.4)."""
    rnd = random.Random(seed)
    floats = [0.0, -0.0, 0.5, 1.5, 2.5, 0.125, 0.375, 1e-05, 1e16, 1.2345e-7, 123456789.125,
              2.675, 1.005, 0.1 + 0.2, 1 / 3, 2 ** 53, 2 ** 53 + 2, 1e22, 5e-324, 1.7976931348623157e308]
    for _ in range(300):
        e = rnd.randint(-12, 18)
        floats.append(rnd.uniform(-1, 1) * 10 ** e)
    for _ in range(100):
        floats.append(rnd.randint(-10 ** 6, 10 ** 6) / rnd.choice((2, 4, 8, 16, 1000, 10 ** 6)))
    fmt = []
    for x in map(float, floats):
        fmt.append({"x": float.hex(x), "repr": repr(x), "r3": repr(round(x, 3)),
                    "r6": repr(round(x, 6)), "f2": f"{x:.2f}", "f0": f"{x:.0f}"})
    strs = ["", "a", "B", "\u00e9", "\U0001F600", "\ufb01", "\uff21", "z", "~", "\ud7ff",
            "\ue000", "ab", "a\U0001F600", "a\uffff"]
    order = sorted(range(len(strs)), key=lambda i: strs[i])
    ints = ["12", " 7 ", "1_000", "\u0661\u0662", "-3", "x", "1.5", "", "+4"]
    int_out = []
    for s in ints:
        try:
            int_out.append(int(s))
        except ValueError:
            int_out.append(None)
    flts = ["1.5", " 2 ", "inf", "-Infinity", "nan", "1e3", "1_0.5", "x", ".5", "5."]
    flt_out = []
    for s in flts:
        try:
            v = float(s)
            flt_out.append(float.hex(v) if v == v else "nan")
        except ValueError:
            flt_out.append(None)
    rng = random.Random(7)
    rand = {"seed": 7, "random": [float.hex(rng.random()) for _ in range(5)],
            "randbelow": [rng.randrange(1000) for _ in range(5)],
            "sample": rng.sample(range(100), 10)}
    return {"floats": fmt, "strings": [s for s in strs], "string_order": order,
            "ints": [[s, v] for s, v in zip(ints, int_out)],
            "floats_in": [[s, v] for s, v in zip(flts, flt_out)], "random": rand,
            "sums": _sum_vectors(random.Random(seed + 1))}


def _sum_vectors(rnd: random.Random) -> list:
    """Float sums whose order matters (archetypes.py, 5.4): builtin sum (compensated since
    Python 3.12), math.fsum, numpy's pairwise np.sum and np.add.reduceat (first element plus
    the pairwise sum of the rest). Inputs span many magnitudes so every order shows."""
    out = []
    try:
        import numpy as np
    except ImportError:  # pragma: no cover - numpy is a dependency of the engine
        np = None
    for n in (1, 2, 7, 8, 9, 15, 16, 17, 100, 128, 129, 300, 1000, 2048):
        xs = [rnd.uniform(-1, 1) * 10.0 ** rnd.randint(-8, 12) for _ in range(n)]
        d = {"xs": [float.hex(x) for x in xs], "sum": float.hex(sum(xs)),
             "fsum": float.hex(math.fsum(xs))}
        if np is not None:
            a = np.asarray(xs, dtype=np.float64)
            d["np_sum"] = float.hex(float(a.sum()))
            d["np_reduceat"] = float.hex(float(np.add.reduceat(a[None, :], [0], axis=1)[0, 0]))
        out.append(d)
    return out


def write(out: Path) -> list[Path]:
    out.mkdir(parents=True, exist_ok=True)
    docs = {"config.json": config_table(), "tables.json": tables(), "vectors.json": vectors()}
    try:
        docs["library.json"] = library()
    except Exception:        # pragma: no cover - the library always loads
        docs["library.json"] = []
    docs["catalogue.json"] = catalogue()
    paths = []
    for name in FILES:
        p = out / name
        p.write_text(json.dumps(docs[name], sort_keys=True, indent=1, ensure_ascii=True) + "\n",
                     encoding="utf-8")
        paths.append(p)
    return paths


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="python -m webprint.jsexport")
    ap.add_argument("--out", default="splunk/ui/src/engine/generated")
    a = ap.parse_args(argv)
    for p in write(Path(a.out)):
        print(p)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
