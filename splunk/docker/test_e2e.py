#!/usr/bin/env python3
"""Steps 4 and 5 of the docker end-to-end test (splunk/DESIGN.md section 17).

4. SPL fidelity: run `webprint_ir_web` and `webprint_ir_extras` through the REST export for
   the baseline and live windows (one-day slices, padded), check the sentinel of every slice,
   and compare the rows, as a multiset, with `ir.project_record` on the very files that were
   loaded (plus the 12 KB WAF record). Typed JSON cells are compared parsed, because Splunk
   re-serialises JSON (its number formatting) and only the decoded value reaches the parser.
5. The Python engine on the SPL output: `ir.run` on the fetched IR must give the report it
   gives on the projected IR, byte for byte after `ir.canonical`.

Writes RESULTS.md (counts, timings, sizes, equality) and exits 1 when a check fails.

    python3 splunk/docker/test_e2e.py --work DIR --synth DIR/synth [--inline-macros]
"""
from __future__ import annotations

import argparse
import base64
import json
import os
import sys
import time
import urllib.parse
import urllib.request
import ssl
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent.parent))
sys.path.insert(0, str(HERE))

from webprint import __version__, cisa, ir, parser  # noqa: E402
from load import big_waf_record  # noqa: E402

BASELINE = ("2026-12-04T00:00:00Z", "2026-12-14T00:00:00Z")
LIVE = ("2026-12-14T00:00:00Z", "2026-12-15T00:00:00Z")
TYPED = {c: {ir.WEB_FIELDS[c].index(f) + 1 for f in t} for c, t in ir.WEB_TYPES.items()}
XTYPED = {s: {i + 1 for i, x in enumerate(sl) if x.type} for s, sl in ir.EXTRA_SLOTS.items()}


def _auth() -> str:
    pw = os.environ.get("SPLUNK_PASSWORD", "Webprint-test-1")
    return "Basic " + base64.b64encode(f"admin:{pw}".encode()).decode()


def splunk_get(url: str, path: str) -> dict:
    req = urllib.request.Request(url + path, headers={"Authorization": _auth()})
    with urllib.request.urlopen(req, context=ssl._create_unverified_context(), timeout=60) as r:
        return json.loads(r.read())


def norm(row: list[str]) -> tuple:
    """A row with typed JSON cells parsed and re-serialised canonically."""
    cat = row[0]
    typed = TYPED.get(cat) or XTYPED.get(cat) or ()
    out = list(row)
    for i in typed:
        if out[i]:
            try:
                out[i] = ir.canonical(json.loads(out[i]))
            except ValueError:
                pass
    return tuple(out)


def fetched_rows(files: list[str]) -> tuple[list[list[str]], dict]:
    rows, info = [], {"slices": 0, "complete": 0, "rows_read": 0, "outside": 0, "end_tags": []}
    for f in files:
        seen: list = []
        for row in ir.iter_rows([f], seen):
            info["rows_read"] += 1
            w = seen[0].meta.get("window")
            if not ir.in_windows(ir.row_time(row), [tuple(w)] if w else None):
                info["outside"] += 1
                continue
            rows.append(row)
        info["slices"] += 1
        info["complete"] += int(bool(seen and seen[0].complete))
        info["end_tags"].append(seen[0].cisa if seen else "")
    return rows, info


def expected_rows(paths: list[Path], window: tuple[float, float], big: bool) -> list[list[str]]:
    rows = []
    recs = list(parser.iter_records([str(p) for p in paths]))
    if big:
        recs.append(big_waf_record("2026-12-14T12:00:00.0000000Z"))
    for rec in recs:
        row = ir.project_record(rec)
        if row is not None and ir.in_windows(ir.row_time(row), [window]):
            rows.append(row)
    return rows


def compare(got: list[list[str]], want: list[list[str]]) -> dict:
    g, w = Counter(norm(r) for r in got), Counter(norm(r) for r in want)
    missing, extra = w - g, g - w
    by_cat = Counter(r[0] for r in got)
    out = {"rows": len(got), "expected": len(want), "equal": not missing and not extra,
           "by_cat": dict(sorted(by_cat.items())), "missing": sum(missing.values()),
           "extra": sum(extra.values())}
    if missing or extra:
        out["first_missing"] = [list(r) for r in list(missing)[:2]]
        out["first_extra"] = [list(r) for r in list(extra)[:2]]
        out["first_diff_slots"] = _slot_diffs(list(missing), list(extra))
    return out


def cisa_slot_check(got: list[list[str]], want: list[list[str]], tags: list[str]) -> dict:
    """The indicator slot f29 (design_final.md 11.2) row for row: every fetched row's f29 against
    `ir.project_record`'s for the same row (matched on every other cell), the hit rows by code
    and id, and the ~end tag of every slice."""
    k = ir.IOC_SLOT + 1
    tag = cisa.default().tag
    rest = lambda r: norm(r[:k] + r[k + 1:])  # noqa: E731
    pool: dict = {}
    for r in want:
        pool.setdefault(rest(r), []).append(r[k] if len(r) > k else "")
    same = differ = unmatched = 0
    hits = Counter()
    ids = Counter()
    for r in got:
        cell = r[k] if len(r) > k else ""
        lst = pool.get(rest(r))
        if not lst:
            unmatched += 1
        elif cell in lst:
            lst.remove(cell)
            same += 1
        else:
            differ += 1
        if cell:
            hits[r[0]] += 1
            for i in cell.partition("|")[2].split(";"):
                ids[i.split("@")[0]] += 1
    want_hits = sum(1 for r in want if len(r) > k and r[k])
    bad_tag = [t for t in tags if t != tag]
    return {"tag": tag, "rows": len(got), "f29_equal": same, "f29_differ": differ,
            "unmatched": unmatched, "hit_rows": sum(hits.values()), "hit_rows_expected": want_hits,
            "hits_by_cat": dict(sorted(hits.items())), "ids": dict(sorted(ids.items())),
            "end_tags_ok": not bad_tag and bool(tags), "end_tags": sorted(set(tags)),
            "ok": differ == 0 and unmatched == 0 and not bad_tag and bool(tags)
            and sum(hits.values()) == want_hits}


def _slot_diffs(missing, extra) -> list:
    """For missing/extra rows that share cat and f00..f02, the slots that differ."""
    idx = {}
    for r in extra:
        idx.setdefault(r[:4], r)
    out = []
    for r in missing:
        e = idx.get(r[:4])
        if e is not None:
            out.append({"cat": r[0], "slots": {f"f{i - 1:02d}": [r[i], e[i]]
                                               for i in range(1, len(r)) if r[i] != e[i]}})
        if len(out) >= 5:
            break
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--work", required=True)
    ap.add_argument("--synth", required=True)
    ap.add_argument("--url", default="https://localhost:8089")
    ap.add_argument("--inline-macros", action="store_true")
    ap.add_argument("--results", default=str(HERE / "RESULTS.md"))
    ap.add_argument("--slice", type=float, default=86400.0)
    # the synthetic extras bodies (shape C events) span up to an hour of record time, so the
    # _time pad must be the design's maximum (the skew search measures it; see RESULTS.md)
    ap.add_argument("--pad", type=float, default=3600.0)
    a = ap.parse_args()
    work, synth = Path(a.work), Path(a.synth)
    macros = ir.spl() if a.inline_macros else None
    info = splunk_get(a.url, "/services/server/info?output_mode=json")["entry"][0]["content"]
    res: dict = {"splunk": info.get("version"), "webprint": __version__,
                 "macros": "inline (generated)" if macros else "installed app"}
    ok = True
    plans = {"baseline": (BASELINE, ["baseline.jsonl", "baseline_extras.jsonl"], False),
             "live": (LIVE, ["live.jsonl", "live_extras.jsonl"], True)}
    ir_files: dict[str, list[str]] = {}
    proj_files: dict[str, list[str]] = {}
    for name, ((s, e), srcs, big) in plans.items():
        win = (parser.parse_time(s), parser.parse_time(e))
        out = work / "ir" / name
        t0 = time.time()
        f = ir.fetch(a.url, win[0], win[1], out, auth=_auth(), verify=False, slice_s=a.slice,
                     pad=a.pad, extras=True, macros=macros)
        dt = time.time() - t0
        files = f["files"]
        ir_files[name] = files
        rows, rinfo = fetched_rows(files)
        want = expected_rows([synth / x for x in srcs], win, big)
        cmp = compare(rows, want)
        cmp["cisa"] = cisa_slot_check(rows, want, rinfo.pop("end_tags"))
        nbytes = sum(Path(x).stat().st_size for x in files)
        res[name] = {"window": [s, e], "fetch_s": round(dt, 1), "slices": rinfo,
                     "bytes": nbytes, "bytes_per_row": round(nbytes / max(1, rinfo["rows_read"])),
                     "compare": cmp}
        ok &= cmp["equal"] and rinfo["complete"] == rinfo["slices"] and cmp["cisa"]["ok"]
        p = work / "proj" / f"{name}.wpir.csv.gz"
        p.parent.mkdir(parents=True, exist_ok=True)
        ir.write_ir(want, p, {"kind": "mixed", "window": list(win)})
        proj_files[name] = [str(p)]
        print(name, json.dumps(res[name])[:600], flush=True)
    # 4b. per-search timings over the live day (one search, no slicing), and the skew search
    res["timing"] = time_searches(a.url, macros, LIVE)
    res["skew"] = skew(a.url, macros, BASELINE[0], LIVE[1])
    # 5. the Python engine on the SPL output
    cfg = json.loads((synth / "config.json").read_text())
    t0 = time.time()
    spl_run = ir.run(cfg=cfg, baseline=ir_files["baseline"], live=ir_files["live"])
    t1 = time.time()
    proj_run = ir.run(cfg=cfg, baseline=proj_files["baseline"], live=proj_files["live"])
    a_c, b_c = ir.canonical(spl_run["report"]), ir.canonical(proj_run["report"])
    (work / "report_spl_py.json").write_text(a_c, encoding="utf-8")
    (work / "report_proj_py.json").write_text(b_c, encoding="utf-8")
    res["engine"] = {"report_equal": a_c == b_c, "run_s": round(t1 - t0, 1),
                     "sessions": spl_run["report"].get("sessions"),
                     "anomalies": len(spl_run["report"].get("anomalies") or []),
                     "parse_stats": spl_run["report"].get("parse_stats"),
                     "tune_equal": ir.canonical(spl_run["tune"]) == ir.canonical(proj_run["tune"]),
                     "ir": spl_run["ir"]}
    ok &= res["engine"]["report_equal"] and res["engine"]["tune_equal"]
    print("engine", json.dumps(res["engine"])[:400], flush=True)
    (work / "e2e.json").write_text(json.dumps(res, indent=1), encoding="utf-8")
    Path(a.results).write_text(results_md(res, ok), encoding="utf-8")
    print("PASS" if ok else "FAIL")
    return 0 if ok else 1


def _export_time(url: str, search: str, s: str, e: str) -> tuple[float, int, int]:
    data = urllib.parse.urlencode({"search": "search " + search, "output_mode": "csv",
                                   "count": "0", "earliest_time": parser.parse_time(s),
                                   "latest_time": parser.parse_time(e)}).encode()
    req = urllib.request.Request(url + "/services/search/v2/jobs/export", data=data,
                                 headers={"Authorization": _auth()})
    t0 = time.time()
    n = size = 0
    last = b""
    with urllib.request.urlopen(req, context=ssl._create_unverified_context(), timeout=3600) as r:
        for line in r:
            n += 1
            size += len(line)
            last = line
    return time.time() - t0, n, size


def skew(url: str, macros, s: str, e: str) -> dict:
    """The webprint_skew search (5000 newest events) and the same over every event of the
    estate, web and extra sources: the lag between _time and the record time, and the pad
    the planner derives from it (DESIGN.md 6.4)."""
    m = macros or ir.spl()
    out = {}
    full = m["webprint_skew"].replace("`webprint_web_terms`", "(`webprint_web_terms` OR "
                                      "`webprint_extra_terms`)").replace(" | head 5000", "")
    for name, q in (("macro", "`webprint_skew`"), ("all_events", full)):
        data = urllib.parse.urlencode({"search": "search " + ir.expand_macros(q, m),
                                       "output_mode": "json", "count": "0",
                                       "earliest_time": parser.parse_time(s),
                                       "latest_time": parser.parse_time(e)}).encode()
        req = urllib.request.Request(url + "/services/search/v2/jobs/export", data=data,
                                     headers={"Authorization": _auth()})
        with urllib.request.urlopen(req, context=ssl._create_unverified_context(),
                                    timeout=3600) as r:
            rows = [json.loads(x) for x in r.read().decode().splitlines() if x.strip()]
        res = (rows[-1].get("result") or {}) if rows else {}
        lag = max(abs(float(res.get("p01") or 0)), abs(float(res.get("p99") or 0)),
                  abs(float(res.get("min") or 0)), abs(float(res.get("max") or 0)))
        res["pad"] = min(3600, max(300, int(-(-lag // 1)) + 60))
        out[name] = res
    return out


def time_searches(url: str, macros, window) -> dict:
    """Wall time of the projection and of its parts over one window: the selection alone, the
    record extraction, the full web IR, the full extras IR (events per second, rows)."""
    m = macros or ir.spl()
    sel = ir.expand_macros("`webprint_base` `webprint_web_terms`", m)
    out = {}
    for name, q in (("select_web_events", sel + " | stats count"),
                    ("records", sel + " | " + m["webprint_records"] + " | stats count"),
                    ("ir_web", ir.expand_macros("`webprint_ir_web`", m)),
                    ("ir_web_nocisa", ir.expand_macros("`webprint_ir_web_nocisa`", m)),
                    ("ir_extras", ir.expand_macros("`webprint_ir_extras`", m)),
                    ("ir_extras_nocisa", ir.expand_macros("`webprint_ir_extras_nocisa`", m))):
        dt, n, size = _export_time(url, q, *window)
        out[name] = {"seconds": round(dt, 2), "lines": n, "bytes": size}
    return out


def results_md(r: dict, ok: bool) -> str:
    L = [f"# Docker end-to-end results ({'PASS' if ok else 'FAIL'})", "",
         f"Splunk {r['splunk']} (splunk/splunk:latest, HTTPS), webprint {r['webprint']}, "
         f"macros: {r['macros']}. Synthetic estate seed 7, loaded through HEC in the three "
         "Event Hub shapes (load.py) plus one 12 KB WAF record. Generated by `test_e2e.py`.", "",
         "## Step 4: SPL output against `ir.project_record`", "",
         "| window | slices (complete) | rows | expected | equal | missing | extra | bytes/row | fetch s |",
         "|---|---|---|---|---|---|---|---|---|"]
    for name in ("baseline", "live"):
        x = r[name]
        c = x["compare"]
        L.append(f"| {name} {x['window'][0][:10]}..{x['window'][1][:10]} | "
                 f"{x['slices']['slices']} ({x['slices']['complete']}) | {c['rows']} | "
                 f"{c['expected']} | {'yes' if c['equal'] else 'NO'} | {c['missing']} | "
                 f"{c['extra']} | {x['bytes_per_row']} | {x['fetch_s']} |")
    L += ["", "Rows per code (baseline): " + ", ".join(
        f"{k} {v}" for k, v in r["baseline"]["compare"]["by_cat"].items()),
        "", "Rows per code (live): " + ", ".join(
        f"{k} {v}" for k, v in r["live"]["compare"]["by_cat"].items()), ""]
    for name in ("baseline", "live"):
        c = r[name]["compare"]
        if not c["equal"]:
            L += [f"First differences ({name}):", "", "```",
                  json.dumps(c.get("first_diff_slots") or c.get("first_missing"), indent=1)[:3000],
                  "```", ""]
    L += ["## CISA ARTEX indicator slot f29 (SPL `webprint_cisa_web` / `_extras` against "
          "`ir.project_record`)", "",
          "| window | rows | f29 equal | f29 differ | unmatched | hit rows (expected) | hits by code | ids | `~end` tags |",
          "|---|---|---|---|---|---|---|---|---|"]
    for name in ("baseline", "live"):
        c = r[name]["compare"]["cisa"]
        L.append(f"| {name} | {c['rows']} | {c['f29_equal']} | {c['f29_differ']} | {c['unmatched']} | "
                 f"{c['hit_rows']} ({c['hit_rows_expected']}) | "
                 + (", ".join(f"{k} {v}" for k, v in c["hits_by_cat"].items()) or "-") + " | "
                 + (", ".join(f"{k} {v}" for k, v in c["ids"].items()) or "-") + " | "
                 + ", ".join(f"`{t}`" for t in c["end_tags"]) + f" ({'ok' if c['end_tags_ok'] else 'WRONG'}) |")
    L += [""]
    L += ["## Search timings (live day, one search each)", "",
          "| search | seconds | lines | bytes |", "|---|---|---|---|"]
    for k, v in r["timing"].items():
        L.append(f"| {k} | {v['seconds']} | {v['lines']} | {v['bytes']} |")
    L += ["", "Skew (lag between `_time` and the record time, seconds; pad = "
          "clamp(ceil(max |lag|) + 60, 300, 3600)):", ""]
    for k, v in r.get("skew", {}).items():
        L.append(f"* {k}: " + ", ".join(f"{x}={v[x]}" for x in sorted(v)))
    e = r["engine"]
    L += ["", "## Step 5: the Python engine on the SPL output", "",
          f"`ir.run` (baseline, tune --apply, detect --detail, heuristic analyst) on the fetched "
          f"IR: {e['sessions']} sessions, {e['anomalies']} anomalies, {e['run_s']} s.", "",
          f"* report equal to the report on the projected IR (canonical bytes): "
          f"**{'yes' if e['report_equal'] else 'NO'}**",
          f"* tune output equal: **{'yes' if e['tune_equal'] else 'NO'}**", "",
          "parse_stats: `" + json.dumps(e["parse_stats"], sort_keys=True) + "`", ""]
    return "\n".join(L) + "\n"


if __name__ == "__main__":
    sys.exit(main())
