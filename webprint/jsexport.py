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

FILES = ("config.json", "tables.json", "library.json", "catalogue.json", "vectors.json",
         "classify_vectors.json", "xmetric_vectors.json", "classify_rules.json",
         "react_vectors.json", "hifi_vectors.json", "marks_vectors.json",
         "kql_vectors.json")
_COMPACT = ("xmetric_vectors.json", "react_vectors.json", "hifi_vectors.json")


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
            "assets": assets_constants(), "context": context_constants(),
            "traffic": traffic_constants(), "marks": _marks_constants(),
            "kql": _kql_constants(), "baseline_budget": _budget_constants()}


def _budget_constants() -> dict:
    from . import budget
    return budget.constants()


def _kql_constants() -> dict:
    """KQL export templates and validator sources (design 0.1.7 section 8; kql.constants)."""
    from . import kql
    return kql.constants()


def _marks_constants() -> dict:
    """ARTEX marks grammar and tables (design 0.1.7 sections 6, 7; artex.constants)."""
    from . import artex
    return artex.constants()


def traffic_constants() -> dict:
    """Traffic and payload-structure constants (design 0.1.7 sections 4-5): the LOG2 table of
    the entropy (log2(i), i = 0..SHAPE_VALUE_MAX, as exact hex floats: JS must not use its
    own log), the header bits and the per-session caps."""
    from . import parser, route, traffic, xmetrics
    return {"log2": [float.hex(x) for x in route.LOG2], "pv_min_len": route.PV_MIN_LEN,
            "hpp_pairs_max": route.HPP_PAIRS_MAX,
            "expected_headers": list(parser.EXPECTED_HEADERS),
            "hp_afd": parser.HP_AFD, "hp_app": parser.HP_APP, "hp_logged": parser.HP_LOGGED,
            "hset_max_names": parser.HSET_MAX_NAMES,
            "hset_max_name_len": parser.HSET_MAX_NAME_LEN,
            "ua_slots": xmetrics.UA_SLOTS, "ua_ring": xmetrics.UA_RING,
            "hpp_names": xmetrics.HPP_NAMES, "hsets": xmetrics.HSETS,
            "pv_shapes": xmetrics.PV_SHAPES, "pv_fams": xmetrics.PV_FAMS,
            "pv_bins": xmetrics.PV_BINS, "pv_kmv": xmetrics.PV_KMV, "set_cap": traffic.SET_CAP, "set_top": traffic.SET_TOP,
            "ip_ua_slots": traffic.IP_UA_SLOTS, "ip_names": traffic.IP_NAMES,
            "spike_top": traffic.SPIKE_TOP, "max_buckets": traffic.MAX_BUCKETS,
            "version": traffic.TRAFFIC_VERSION}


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


def _sampling_vectors() -> dict:
    from . import budget
    return budget.vectors()


def _window_spl_vectors() -> list:
    """ir.window_where / ir.window_web_search (the SPL window clause, design 4.5, D3)."""
    from . import ir
    out = []
    for a, b in ((100, 200), (1796601600, 1796602500), (0, 1)):
        out.append({"a": a, "b": b, "where": ir.window_where(a, b),
                    "web": ir.window_web_search(a, b), "web_nocisa": ir.window_web_search(a, b, cisa=False),
                    "target": ir.target_web_search(["203.0.113.0/24"], window=(a, b))})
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
            "sums": _sum_vectors(random.Random(seed + 1)),
            "progress": progress_vectors(), "sampling": _sampling_vectors(),
            "window_spl": _window_spl_vectors(), "sliced": _sliced_vectors()}


def _sliced_vectors() -> dict:
    from . import sliced
    return sliced.vectors()


def progress_vectors(seed: int = 31) -> dict:
    """The progress v2 stage catalog and ETA cases (splunk/ui/src/engine/progress.js STAGES and
    etaSecs must equal webprint/progress.py; test/progress.test.mjs)."""
    from .progress import STAGES, eta_secs
    rnd = random.Random(seed)
    cases = [(0, None, 10.0, 5.0, 5.0), (5, 100, 10.0, 1.0, 1.0), (4, 100, 10.0, 1.0, 1.0),
             (50, 100, 2.9, 10.0, 10.0), (100, 100, 30.0, 3.0, 3.0), (120, 100, 30.0, 3.0, 3.0),
             (50, 100, 5.0, None, 10.0), (50, 100, 5.0, 0.0, 0.0), (50, 100, 5.0, 2.0, 10.0),
             (10, 1000, 4.0, 1.0, 2.5), (999, 1000, 60.0, 100.0, 50.0), (1, 2, 3.0, 1e-9, 1e-9)]
    for _ in range(200):
        total = rnd.choice((None, rnd.randint(1, 10 ** 7)))
        done = rnd.randint(0, (total or 10 ** 6) + 10)
        cases.append((done, total, round(rnd.uniform(0, 600), 3),
                      rnd.choice((None, round(rnd.uniform(0, 5e5), 3))),
                      round(rnd.uniform(0, 5e5), 3)))
    return {"stages": [list(x) for x in STAGES],
            "eta": [[d, t, s, e, a, eta_secs(d, t, s, e, a)] for d, t, s, e, a in cases]}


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


# ------------------------------------------------------------------ classification vectors

_EV_SOURCE = {"credential_attack": "aad_signin", "foothold": "mde_proc",
              "credential_access": "kv", "privilege": "aad_audit", "cloud_recon": "graph"}


def _event(stage: str, ts: float, conf: str = "strong", join: str = "ip") -> dict:
    return {"ts": ts, "stage": stage, "source": _EV_SOURCE[stage], "join": join, "joins": [join],
            "confidence": conf, "what": f"{stage} episode at {ts:.0f}", "n": 3, "verbs": [],
            "last": ts + 60.0, "device": "web01" if stage == "foothold" else ""}


def _kill_chain_cases(rnd: random.Random) -> list:
    """(web stages, events, success, missing sources) cases for campaigns.kill_chain: stage
    basis, full_chain_observed / full_chain_inferred and confirmed_by (DESIGN.md 13.14)."""
    cases = [
        ({"recon": 1000.0, "probe": 1100.0, "exploit": 1300.0}, [], {}, []),
        ({"probe": 1000.0, "exploit": 1300.0}, [_event("credential_access", 2000.0),
                                                _event("privilege", 2600.0)],
         {"sensitive_ok": 1}, ["mde_proc"]),
        ({"probe": 1000.0, "exploit": 1300.0}, [_event("foothold", 1500.0, join="device"),
                                                _event("privilege", 2000.0, "strong", "identity")],
         {}, ["kv"]),
        ({"probe": 1000.0, "exploit": 1300.0}, [_event("foothold", 1500.0, "weak", "device"),
                                                _event("privilege", 2000.0, "weak", "/24")],
         {}, []),
        ({"probe": 1000.0}, [_event("credential_attack", 900.0)], {}, []),
        ({"probe": 1000.0, "exploit": 1300.0}, [_event("foothold", 1500.0),
                                                _event("privilege", 30000.0)], {}, []),
        ({"recon": 1000.0, "probe": 1000.5, "credential_attack": 1001.0, "exploit": 1200.0},
         [_event("credential_attack", 1100.0), _event("cloud_recon", 1900.0, "weak", "/24"),
          _event("credential_access", 1800.0)], {"upload_ok": 2}, []),
        ({}, [], {}, []),
    ]
    stages_web = ("recon", "probe", "credential_attack", "exploit")
    for _ in range(60):
        web = {s: float(1000 + rnd.randint(0, 3600)) for s in stages_web if rnd.random() < 0.6}
        evs = []
        for st in _EV_SOURCE:
            if rnd.random() < 0.45:
                evs.append(_event(st, float(1000 + rnd.randint(0, 14000)),
                                  rnd.choice(("strong", "strong", "weak")),
                                  rnd.choice(("ip", "device", "identity", "/24"))))
        succ = {k: 1 for k in ("sensitive_ok", "waf_through_ok", "login_ok") if rnd.random() < 0.3}
        cases.append((web, evs, succ, []))
    return cases


def _sig(kind: str, sev: int, tags=()) -> dict:
    return {"pillar": "structure", "kind": kind, "severity": sev, "text": f"{kind} text",
            "details": [], "tags": list(tags), "refs": []}


_OUTCOME_SIGS = (("payload_pattern", 2, ()), ("sensitive_route_probe", 3, ()),
                 ("sensitive_route_probe", 3, ("env", "success")), ("unusual_method", 2, ()),
                 ("id_enumeration", 2, ()), ("waf_attack", 3, ("sqli",)),
                 ("waf_bypass_success", 3, ("ok",)), ("waf_bypass_success", 3, ()),
                 ("waf_then_success", 3, ()), ("adaptive_mutation", 3, ("through",)),
                 ("adaptive_mutation", 2, ()), ("agentic_tempo", 2, ()),
                 ("machine_speed_crawl", 3, ()), ("machine_speed_crawl", 1, ()),
                 ("stage_progression", 3, ("recon", "exploit", "fast")), ("agent_ua", 3, ()),
                 ("path_enumeration", 3, ()), ("novel_route", 1, ()))


def _anomaly_cases(rnd: random.Random) -> list:
    """Anomaly dicts for analyst.attack_outcome and the axis of heuristic risk factors."""
    out = [{"session_id": "s-none", "entity": "ip:198.51.100.250", "display": "198.51.100.250",
            "kind": "ip", "types": ["OUTLIER"], "signals": [_sig("novel_route", 1)],
            "features": {"waf_matched": 0, "stages": {}}, "nn_score": 0.4, "matched_patterns": []}]
    for i in range(80):
        sigs = []
        seen = set()
        for k, sev, tags in _OUTCOME_SIGS:
            if rnd.random() < 0.18 and k not in seen:
                seen.add(k)
                sigs.append(_sig(k, sev, tags))
        stages = {s: float(rnd.randint(0, 600)) for s in ("recon", "probe", "exploit", "post")
                  if rnd.random() < 0.3}
        feats = {"waf_matched": rnd.choice((0, 0, 3, 40)), "stages": stages}
        a = {"session_id": f"s{i}", "entity": f"ip:198.51.100.{i}", "display": f"198.51.100.{i}",
             "kind": "ip", "types": ["PATTERN"], "signals": sigs, "features": feats,
             "nn_score": 0.9, "matched_patterns": []}
        if i % 3 == 0:
            a["stages"] = stages
        if rnd.random() < 0.4:
            web = {s: float(1000 + rnd.randint(0, 600)) for s in ("probe", "exploit")}
            evs = [_event(st, float(1500 + rnd.randint(0, 3000)), rnd.choice(("strong", "weak")))
                   for st in ("foothold", "credential_access", "privilege")
                   if rnd.random() < 0.5]
            from .campaigns import kill_chain
            from .config import Config
            kc = kill_chain(web, evs, {"sensitive_ok": 1} if rnd.random() < 0.5 else {},
                            Config(), [])
            a["campaign"] = {"id": f"K{i:04d}", "days": 1, "networks": 1, "entities": 1,
                             "full_chain": kc.get("full_chain", False),
                             "full_chain_observed": kc.get("full_chain_observed", False),
                             "full_chain_inferred": kc.get("full_chain_inferred", False),
                             "kill_chain": kc, "success": {}}
        out.append(a)
    # a member of a confirmed campaign that made no attack request: not confirmed
    out.append({"session_id": "s-recon", "entity": "ip:198.51.100.251",
                "display": "198.51.100.251", "kind": "ip", "types": ["OUTLIER"],
                "signals": [_sig("new_client", 1)], "features": {"waf_matched": 0, "stages": {}},
                "nn_score": 0.4, "matched_patterns": [],
                "campaign": {"id": "K9", "days": 1, "networks": 1, "entities": 2,
                             "kill_chain": {"confirmed_by": {
                                 "source": "mde_proc", "stage": "foothold", "join": "device",
                                 "what": "w3wp.exe -> cmd.exe"}}}})
    return out


def classify_vectors(seed: int = 23) -> dict:
    """Vectors for the classification twins (generated/classify_vectors.json, checked by
    splunk/ui/test/classify.test.mjs): stage 2, the outcome basis."""
    from .analyst import attack_outcome, heuristic_analysis
    from .campaigns import kill_chain
    from .config import Config
    rnd = random.Random(seed)
    cfg = Config()
    kcs = [{"web": w, "events": e, "success": s, "missing": m,
            "out": kill_chain(w, e, s, cfg, m)} for w, e, s, m in _kill_chain_cases(rnd)]
    anoms = []
    for a in _anomaly_cases(rnd):
        # as a report gives it (keys sorted), so both twins read the same dict order
        a = json.loads(json.dumps(a, sort_keys=True))
        h = heuristic_analysis(a, "PATTERN")
        anoms.append({"anomaly": a, "outcome": attack_outcome(a),
                      "risk_factors": h["risk_factors"], "risk_score": h["risk_score"]})
    from .cvectors import rule_vectors, rollup_vectors
    return {"kill_chain": kcs, "anomalies": anoms, "rules": rule_vectors(),
            "rollups": rollup_vectors()}


def xmetric_vectors() -> dict:
    """Stage 3 vectors (generated/xmetric_vectors.json, one stream per line): execution metrics
    over hand-built and seeded request streams (webprint.xvectors) and route families."""
    from . import xvectors
    from .route import route_family
    streams = [xvectors.expected(st) for st in xvectors.metric_streams()]
    fams = {r: route_family(r) for r in xvectors.ROUTE_FAMILY_CASES}
    return {"fields": list(xvectors.FIELDS), "route_family": fams, "streams": streams}


def react_vectors() -> dict:
    """Reaction-to-failures vectors (generated/react_vectors.json, DESIGN.md section 30): hand-
    built and seeded request streams (webprint.rvectors) with the session's reaction state and
    the react.evaluate result, plus pack/unpack round trips."""
    from . import react as RX
    from . import rvectors
    streams = [rvectors.expected(st) for st in rvectors.streams()]
    packs = []
    for s in streams:
        b = s.get("react")
        if isinstance(b, dict):
            p = RX.pack(b)
            # the JS twin packs into two uint32 words [lo, hi] (a JSON number loses bits
            # above 2^53)
            packs.append({"name": s["name"], "packed": p, "words": [p & 0xFFFFFFFF, p >> 32],
                          "unpacked": RX.unpack(p)})
    from .route import payload_shape3, payload_shape4, query_pollution
    shapes = [{**c, "out": list(payload_shape3(c["path"], c["rawq"]))}
              for c in rvectors.shape_cases()]
    # 0.1.7 (design 5.1, 4.2): pstat and qpol of the same cases and of S / HPP edge cases
    extra = [{"path": "/q", "rawq": q} for q in (
        "a=1&a=2&b=3", "a=1&a=1", "a%5B%5D=1&a%5B%5D=2&a[]=3&a[]=4", "A=1&a=2&+a=3",
        "x=%27union+select+1%2C2--&x=abcd", "&".join(f"k{i}=v" for i in range(70)) + "&k1=z",
        "q=\u00e9\u00e9\u00e9\u00e9\u00e9&q=abcd", "=1&=2", "a=&a=", "p=aaaaaaaa&p=abababab")]
    shapes4 = [{**c, "out4": list(payload_shape4(c["path"], c["rawq"])),
                "qpol": list(query_pollution(c["rawq"]))}
               for c in list(rvectors.shape_cases()) + extra]
    # the packed S (react.pack_s; review R20): every state, slot and missing code
    blocks = [None, {"payload": None}]
    for st in RX.PV_STATES:
        for slot in (False, True):
            for miss in ([], ["few_payloads"], ["pre_redacted"], ["few_payloads", "pre_redacted"]):
                blocks.append({"payload": {"state": st, "n": 200 if slot else 9,
                                           "distinct": 7, "slot": slot, "missing": miss}})
    packs_s = [{"block": b, "sx": RX.pack_s(b), "unpacked": RX.unpack_s(RX.pack_s(b))}
               for b in blocks]
    packs_s += [{"name": s["name"], "block": s["react"], "sx": RX.pack_s(s["react"]),
                 "unpacked": RX.unpack_s(RX.pack_s(s["react"]))}
                for s in streams if isinstance(s.get("react"), dict)]
    return {"fields": list(rvectors.FIELDS), "streams": streams, "packs": packs,
            "shapes": shapes, "shapes4": shapes4, "packs_s": packs_s,
            "config": RX.config_echo(Config())}


def hifi_vectors() -> dict:
    """High-fidelity and AI-fidelity vectors (generated/hifi_vectors.json, DESIGN.md 30)."""
    from . import hvectors
    return hvectors.vectors()


def _compact(doc: dict) -> str:
    """Top-level keys sorted; a list of dicts written one compact item per line."""
    out = []
    for k in sorted(doc):
        v = doc[k]
        if isinstance(v, list) and v and isinstance(v[0], dict):
            body = "[\n" + ",\n".join(json.dumps(x, sort_keys=True, separators=(",", ":"),
                                                   ensure_ascii=True) for x in v) + "\n]"
        else:
            body = json.dumps(v, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
        out.append(json.dumps(k) + ":" + body)
    return "{\n" + ",\n".join(out) + "\n}\n"


def write(out: Path) -> list[Path]:
    out.mkdir(parents=True, exist_ok=True)
    docs = {"config.json": config_table(), "tables.json": tables(), "vectors.json": vectors()}
    try:
        docs["library.json"] = library()
    except Exception:        # pragma: no cover - the library always loads
        docs["library.json"] = []
    docs["catalogue.json"] = catalogue()
    docs["classify_vectors.json"] = classify_vectors()
    docs["xmetric_vectors.json"] = xmetric_vectors()
    from .classify_rules import table as classify_table
    docs["classify_rules.json"] = classify_table()
    docs["react_vectors.json"] = react_vectors()
    docs["hifi_vectors.json"] = hifi_vectors()
    from . import artex
    docs["marks_vectors.json"] = artex.vectors()
    from . import kql
    docs["kql_vectors.json"] = kql.vectors()
    paths = []
    for name in FILES:
        p = out / name
        if name in _COMPACT:
            p.write_text(_compact(docs[name]), encoding="utf-8")
        else:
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
