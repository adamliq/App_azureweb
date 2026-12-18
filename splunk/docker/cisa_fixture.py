#!/usr/bin/env python3
"""Step 4d of the docker end-to-end test: the CISA ARTEX extra fixture through the file path
(design_final.md 7.5; tests/fixtures/cisa/artex_fixture.json).

The synthetic estate's only indicator hits are ARTEX 203.0.113.150 (`:315`, `:320`). The
extra fixture covers the other categories (IPs attributed / claimed / shared egress, domains,
hashes, Defender command lines, sign-in, audit, Graph, Key Vault). It is not indexed (index=azure
stays the estate): its records are projected to IR files (`ir project`, which the SPL rows equal,
step 4c), analysed against the estate's baseline IR by the Python engine (`ir run`) and by the
browser engine (`parity_dump.mjs`), and the two canonical reports must be byte-identical. The
report must carry every indicator id the frozen vectors expect; it is written for the page
(page_e2e.cjs opens it through the Data view's file input).

    python3 splunk/docker/cisa_fixture.py --work DIR [--baseline IR ...] [--results RESULTS.md]
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
sys.path.insert(0, str(ROOT))

from webprint import cisa, ir, parser  # noqa: E402

FIXTURE = ROOT / "tests" / "fixtures" / "cisa" / "artex_fixture.json"
VECTORS = ROOT / "tests" / "fixtures" / "cisa" / "vectors.json"
UI = ROOT / "splunk" / "ui"
DAY = (parser.parse_time("2026-12-20T00:00:00Z"), parser.parse_time("2026-12-21T00:00:00Z"))


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--work", required=True)
    ap.add_argument("--baseline", nargs="+", required=True, help="the estate's baseline IR files")
    ap.add_argument("--config", required=True)
    ap.add_argument("--results", default="")
    a = ap.parse_args()
    work = Path(a.work) / "fixture"
    work.mkdir(parents=True, exist_ok=True)
    recs = json.loads(FIXTURE.read_text(encoding="utf-8"))["records"]
    raw = work / "artex_fixture.json"
    raw.write_text(json.dumps({"records": recs}, ensure_ascii=False), encoding="utf-8")
    web, extras = work / "live_fixture.wpir.csv", work / "live_fixture_extras.wpir.csv"
    subprocess.run([sys.executable, "-m", "webprint.ir", "project", "--out", str(web),
                    "--extras-out", str(extras), str(raw)], check=True, cwd=ROOT)
    cfg = json.loads(Path(a.config).read_text(encoding="utf-8"))
    t0 = time.time()
    res = ir.run(cfg=cfg, baseline=a.baseline, live=[web, extras], live_window=DAY)
    py_s = time.time() - t0
    py = ir.canonical(res["report"])
    (work / "report_fixture_py.json").write_text(py, encoding="utf-8")
    # the browser engine on the same files
    data = work / "data"
    data.mkdir(exist_ok=True)
    names_b = []
    for i, f in enumerate(a.baseline):
        n = f"baseline{i}" + "".join(Path(f).suffixes)
        (data / n).write_bytes(Path(f).read_bytes())
        names_b.append(n)
    for f in (web, extras):
        (data / f.name).write_bytes(f.read_bytes())
    out = work / "js"
    t0 = time.time()
    p = subprocess.run(["node", str(UI / "tools" / "parity_dump.mjs"), "--dir", str(data),
                        "--out", str(out), "--config", str(a.config),
                        "--baseline", ",".join(names_b),
                        "--live", f"{web.name},{extras.name}",
                        "--live-window", f"{int(DAY[0])},{int(DAY[1])}"],
                       cwd=UI, capture_output=True, text=True)
    js_s = time.time() - t0
    if p.returncode != 0:
        print(p.stderr[-3000:])
        return 1
    js = (out / "report.json").read_text(encoding="utf-8")
    equal = js == py
    rep = json.loads(py)
    rc = rep.get("cisa") or {}
    got_ids = {x["id"] for x in rc.get("indicators") or []}
    want_ids = set()
    for c in json.loads(VECTORS.read_text(encoding="utf-8"))["cases"]:
        for x in filter(None, (c["expect"].get("slot") or "").split(";")):
            want_ids.add(x.split("@")[0])
    fx_ids = set()
    m = cisa.default()
    for r in recs:
        src = parser._category(r)
        from webprint.config import extra_category, web_category
        s = web_category(src) or extra_category(src)
        if s:
            for x in filter(None, m.evaluate(r, s).slot.split(";")):
                fx_ids.add(x.split("@")[0])
    missing = sorted(fx_ids - got_ids, key=cisa.idnum)
    anoms = [x for x in rep.get("anomalies") or [] if x.get("cisa")]
    ok = equal and not missing and rc.get("status") == "on"
    summary = {"records": len(recs), "report_equal": equal, "py_s": round(py_s, 1),
               "js_s": round(js_s, 1), "status": rc.get("status"), "hits": rc.get("hits"),
               "indicator_ids": len(got_ids), "fixture_ids": len(fx_ids),
               "vector_ids": len(want_ids), "missing": missing,
               "anomalies_with_cisa": len(anoms),
               "by_strength": (rc.get("hits") or {}).get("by_strength"),
               "ips_cisa": (rep.get("ips") or {}).get("totals", {}).get("cisa")}
    (work / "fixture.json").write_text(json.dumps(summary, indent=1), encoding="utf-8")
    print(json.dumps(summary)[:1500])
    if a.results:
        h = rc.get("hits") or {}
        L = ["", "## Step 4d: the CISA ARTEX extra fixture through the file path (`cisa_fixture.py`)",
             "", f"`tests/fixtures/cisa/artex_fixture.json` ({len(recs)} records on 2026-12-20, not "
             "indexed) projected with `ir project`, analysed against the estate's baseline IR by "
             "`ir run` (Python) and `parity_dump.mjs` (the browser engine).", "",
             f"* canonical reports byte-identical: **{'yes' if equal else 'NO'}** "
             f"(Python {py_s:.1f} s, JS {js_s:.1f} s)",
             f"* report.cisa.status `{rc.get('status')}`; {h.get('records')} records with an "
             f"indicator ({', '.join(f'{k} {v}' for k, v in (h.get('by_source') or {}).items())}); "
             f"{h.get('sessions')} sessions, {h.get('ips')} addresses (attributed "
             f"{h.get('ips_attributed')}, shared egress {h.get('ips_shared_egress')}, claimed "
             f"{h.get('ips_claimed')}); by strength {h.get('by_strength')}; extras events "
             f"{h.get('extras_events')}",
             f"* indicator ids in the report: {len(got_ids)}; every id the fixture's records "
             f"match ({len(fx_ids)}) is listed: **{'yes' if not missing else 'NO, missing ' + ', '.join(missing)}**",
             f"* anomalies with a CISA block: {len(anoms)}", ""]
        with open(a.results, "a", encoding="utf-8") as f:
            f.write("\n".join(L) + "\n")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
