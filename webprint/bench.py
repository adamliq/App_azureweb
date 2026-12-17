"""`webprint bench`: throughput, memory and scaling of the pipeline (DESIGN.md section 2.8).

Each worker count runs in a **fresh subprocess**, so peak RSS does not carry over between
runs, and each run checks the report digest: `--workers` must never change a byte of the
report (section 2.3.7), so unequal digests fail the benchmark loudly. Timings come from the
engine's Progress hooks; they go to the benchmark output only, never into a report.
"""
from __future__ import annotations

import hashlib
import json
import os
import platform
import resource
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Callable, Sequence


def peak_rss() -> dict:
    """Peak RSS in bytes of this process and of its largest reaped child (ru_maxrss is KiB on
    Linux, bytes on macOS). Read the children figure after the pool has been joined."""
    scale = 1 if sys.platform == "darwin" else 1024
    me = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss * scale
    kids = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss * scale
    return {"parent": int(me), "largest_child": int(kids)}


def _machine() -> dict:
    cpu = platform.processor() or platform.machine()
    try:
        for line in Path("/proc/cpuinfo").read_text().splitlines():
            if line.startswith("model name"):
                cpu = line.split(":", 1)[1].strip()
                break
    except OSError:
        pass
    ram = None
    try:
        ram = os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES")
    except (ValueError, OSError, AttributeError):
        pass
    try:
        import numpy
        npv = numpy.__version__
    except ImportError:
        npv = None
    try:
        import orjson
        ojv = orjson.__version__
    except ImportError:
        ojv = None
    return {"cpu": cpu, "cores": os.cpu_count(), "ram_bytes": ram, "os": platform.platform(),
            "python": platform.python_version(), "numpy": npv, "orjson": ojv}


def digest(report: dict) -> str:
    return hashlib.sha256(json.dumps(report, sort_keys=True, separators=(",", ":"),
                                     ensure_ascii=False).encode()).hexdigest()[:16]


# ------------------------------------------------------------------------- one run (child)

def one_run(baseline: Sequence[str], live: Sequence[str], workers: int) -> dict:
    """baseline build + detect with `workers`; stage throughput from Progress timings."""
    from .config import Config
    from .engine import aggs_from_paths, build_baseline, detect
    from .progress import Progress
    cfg = Config()
    cfg.workers = workers
    out: dict = {"workers": workers, "stages": {}}
    t0 = time.perf_counter()
    pb = Progress("bench-baseline")
    with aggs_from_paths(baseline, cfg, purpose="baseline", prog=pb) as run:
        recs = run.parse_stats.get("records", 0)
        st = build_baseline(run, cfg, pb)
    pb.finish()
    tb = time.perf_counter() - t0
    pd = Progress("bench-detect")
    t1 = time.perf_counter()
    with aggs_from_paths(live, st.cfg, prog=pd) as run:
        live_recs = run.parse_stats.get("records", 0)
        report = detect(run, st, prog=pd)
    pd.finish()
    td = time.perf_counter() - t1
    for tag, prog in (("baseline", pb), ("detect", pd)):
        for step, (items, secs) in prog.timings().items():
            out["stages"][f"{tag}.{step}"] = {"items": items, "seconds": round(secs, 3),
                                              "per_s": round(items / secs, 1) if secs > 0 else None}
    out.update({"baseline_records": recs, "baseline_seconds": round(tb, 3),
                "baseline_records_per_s": round(recs / tb, 1) if tb else None,
                "live_records": live_recs, "detect_seconds": round(td, 3),
                "sessions": report["sessions"], "anomalies": len(report["anomalies"]),
                "digest": digest(report), "rss": peak_rss()})
    rss = out["rss"]
    rss["upper_bound"] = rss["parent"] + workers * rss["largest_child"]
    return out


def _child_main() -> None:      # python -m webprint.bench '<json args>'
    a = json.loads(sys.argv[1])
    if a.get("no_orjson"):
        os.environ["WEBPRINT_NO_ORJSON"] = "1"
    print(json.dumps(one_run(a["baseline"], a["live"], a["workers"])))


# ------------------------------------------------------------------------- micro-benchmarks

def _time(fn: Callable[[], int], min_s: float = 0.3) -> tuple[int, float]:
    n, t0 = 0, time.perf_counter()
    while True:
        n += fn()
        dt = time.perf_counter() - t0
        if dt >= min_s:
            return n, dt


def micro(sample: Sequence[dict] | None = None) -> dict:
    """The hottest functions in isolation (items per second) and the cache hit rates."""
    from . import route
    from .aggregate import SessionAcc
    from .config import Config, ua_family
    from .embed import HashingEmbedder, token_hash
    from .fingerprint import fingerprint_agg
    from .parser import parse_record, parse_time
    from .sessionize import sessionize
    from .store import SparseStore
    cfg = Config()
    if not sample:
        import random
        from .synth import Writer
        w = Writer(random.Random(7))
        t = 1765670400.0
        for i in range(2000):
            w.afd(t + i * 3, ip=f"198.51.100.{i % 50}", host="www.contoso-shop.test",
                  method="GET", path=f"/products/{i % 300}", ua="Mozilla/5.0 Chrome/120.0",
                  bytes_out=5000)
        sample = list(w.records)
    out: dict = {}
    by_cat: dict[str, list] = {}
    for r in sample:
        by_cat.setdefault(str(r.get("category", "?")).lower(), []).append(r)
    for cat, recs in sorted(by_cat.items()):
        n, dt = _time(lambda: sum(1 for r in recs if parse_record(r, cfg) is not None or True))
        out[f"parse_record[{cat}]"] = round(n / dt, 1)
    times = [r.get("time") or r.get("TimeGenerated") or "2026-12-14T02:15:00.1234567Z"
             for r in sample]
    n, dt = _time(lambda: sum(1 for s in times if parse_time(s) is not None or True))
    out["parse_time"] = round(n / dt, 1)
    paths = [f"/orders/{i}/items/{i * 7}" for i in range(500)] + ["/", "/index.html"] * 50
    n, dt = _time(lambda: sum(1 for p in paths if route.template(p)))
    out["template"] = round(n / dt, 1)
    n, dt = _time(lambda: sum(1 for p in paths if route.classify("GET", p, "", cfg) is not None))
    out["classify"] = round(n / dt, 1)
    uas = ["Mozilla/5.0 Chrome/120.0", "python-requests/2.31", "curl/8.1", "nuclei"] * 100
    n, dt = _time(lambda: sum(1 for u in uas if ua_family(u)))
    out["ua_family"] = round(n / dt, 1)
    toks = [f"route:GET /p/{i}" for i in range(1000)]
    n, dt = _time(lambda: sum(1 for x in toks if token_hash(x) >= 0))
    out["token_hash"] = round(n / dt, 1)
    from .engine import requests_from_records
    reqs = requests_from_records(sample, cfg)
    if reqs:
        sessions = sessionize(reqs, cfg)
        if sessions:
            s0 = sessions[0]

            def add_all() -> int:
                acc = SessionAcc(_view_of(s0), s0.start, cfg)
                for r in s0.events:
                    acc.add(r, _view_of(s0))
                return len(s0.events)
            n, dt = _time(add_all)
            out["SessionAcc.add"] = round(n / dt, 1)
            from .aggregate import aggregate
            aggs = [aggregate(s, cfg) for s in sessions]
            from .baseline import ProfileStore
            ps = ProfileStore(cfg)
            n, dt = _time(lambda: sum(1 for a in aggs if fingerprint_agg(a, ps, cfg)))
            out["fingerprint_agg"] = round(n / dt, 1)
            emb = HashingEmbedder()
            bags = [fingerprint_agg(a, ps, cfg).tokens for a in aggs]
            n, dt = _time(lambda: sum(1 for b in bags if emb.embed_one(b) is not None))
            out["embed_one"] = round(n / dt, 1)
            st = SparseStore()
            rows = [emb.embed_one(b) for b in bags] * 50
            st.add(rows, [{"session_id": f"s{i}", "entity": f"ip:e{i}", "kind": "ip",
                           "start": float(i)} for i in range(len(rows))])
            q = st._query_csr(rows[:64])
            n, dt = _time(lambda: len(st.search_many(q, 3, [None] * 64, [None] * 64).nn_row))
            out["score_block_queries"] = round(n / dt, 1)
    out["cache"] = {"template": _hit(route.template), "ua_family": _hit(ua_family),
                    "token_hash": _hit(token_hash)}
    return out


def _view_of(s):
    from .sessionize import View
    return View(s.kind, s.entity, s.display)


def _hit(fn) -> float | None:
    info = getattr(fn, "cache_info", None)
    if info is None:
        return None
    i = info()
    tot = i.hits + i.misses
    return round(i.hits / tot, 4) if tot else None


# ------------------------------------------------------------------------- driver

def run_bench(records: int = 1_000_000, inputs: Sequence[str] | None = None,
              workers: Sequence[int] = (1,), json_mode: str = "std", micro_bench: bool = False,
              out: str | None = None, keep: bool = False, json_out: str | None = None,
              *, stream=None) -> dict:
    """Generate (or take) data, run every worker count in a fresh subprocess per JSON backend,
    compare digests, print a Markdown table, optionally write JSON."""
    stream = stream or sys.stdout
    tmp = None
    base = Path(out) if out else Path(tempfile.mkdtemp(prefix="webprint-bench-"))
    if not out:
        tmp = base
    try:
        if inputs:
            baseline = [str(p) for p in inputs[:-1]] or [str(inputs[0])]
            live = [str(inputs[-1])]
        else:
            from .synth import generate_scale
            t0 = time.perf_counter()
            paths = generate_scale(base, records=records, days=2, seed=7,
                                   workers=max(workers))
            gen_s = time.perf_counter() - t0
            baseline, live = [str(paths["baseline"])], [str(paths["live"])]
        res: dict = {"machine": _machine(), "command": " ".join(sys.argv), "records": records,
                     "runs": []}
        if not inputs:
            res["synth_records_per_s"] = round(records / gen_s, 1) if gen_s else None
        modes = {"both": (False, True), "orjson": (False,), "std": (True,)}[json_mode]
        for no_orjson in modes:
            for w in workers:
                arg = json.dumps({"baseline": baseline, "live": live, "workers": w,
                                  "no_orjson": no_orjson})
                p = subprocess.run([sys.executable, "-m", "webprint.bench", arg],
                                   capture_output=True, text=True)
                if p.returncode != 0:
                    raise RuntimeError(f"bench run (workers={w}) failed:\n{p.stderr[-4000:]}")
                r = json.loads(p.stdout.strip().splitlines()[-1])
                r["json"] = "std" if no_orjson else "orjson"
                res["runs"].append(r)
        digests = {r["digest"] for r in res["runs"]}
        res["digests_equal"] = len(digests) <= 1
        one = next((r for r in res["runs"] if r["workers"] == 1), None)
        for r in res["runs"]:
            if one and r["baseline_seconds"]:
                sp = one["baseline_seconds"] / r["baseline_seconds"]
                r["speedup"] = round(sp, 2)
                r["efficiency"] = round(sp / r["workers"], 2)
        if micro_bench:
            res["micro"] = micro(_sample(live, 20_000))
        stream.write(markdown(res))
        if json_out:
            Path(json_out).write_text(json.dumps(res, indent=1, sort_keys=True))
        if not res["digests_equal"]:
            stream.write("\nERROR: report digests differ between worker counts: "
                         + ", ".join(sorted(digests)) + "\n")
        return res
    finally:
        if tmp is not None and not keep:
            shutil.rmtree(tmp, ignore_errors=True)


def _sample(paths: Sequence[str], n: int) -> list[dict]:
    """The first n records of the input (for the micro-benchmarks)."""
    from .parser import iter_records
    out = []
    for r in iter_records(paths):
        out.append(r)
        if len(out) >= n:
            break
    return out


def markdown(res: dict) -> str:
    m = res["machine"]
    lines = [f"Machine: {m['cpu']}, {m['cores']} cores, RAM {m.get('ram_bytes') or '?'} bytes; "
             f"{m['os']}; Python {m['python']}, numpy {m['numpy']}, orjson {m['orjson']}",
             f"Command: `{res['command']}`", "",
             "| json | workers | baseline rec/s | baseline s | detect s | sessions | speed-up | "
             "peak RSS parent MB | largest child MB | digest |",
             "|---|---|---|---|---|---|---|---|---|---|"]
    for r in res["runs"]:
        rss = r["rss"]
        lines.append(f"| {r['json']} | {r['workers']} | {r['baseline_records_per_s']} | "
                     f"{r['baseline_seconds']} | {r['detect_seconds']} | {r['sessions']} | "
                     f"{r.get('speedup', '')} | {rss['parent'] >> 20} | "
                     f"{rss['largest_child'] >> 20} | {r['digest']} |")
    if res["runs"]:
        lines += ["", "| stage (first run) | items | seconds | items/s |", "|---|---|---|---|"]
        for k, v in sorted(res["runs"][0]["stages"].items()):
            lines.append(f"| {k} | {v['items']} | {v['seconds']} | {v['per_s']} |")
    if "micro" in res:
        lines += ["", "| function | items/s |", "|---|---|"]
        for k, v in res["micro"].items():
            if k != "cache":
                lines.append(f"| {k} | {v} |")
        lines.append(f"\ncache hit rates: {res['micro']['cache']}")
    return "\n".join(lines) + "\n"


__all__ = ["run_bench", "micro", "peak_rss", "one_run", "markdown", "digest"]

if __name__ == "__main__":
    _child_main()
