#!/usr/bin/env python3
"""Step 4c of the docker end-to-end test: the CISA ARTEX indicator slot of the SPL projection
on the frozen vectors (design_final.md 7.3, 11.9; tests/fixtures/cisa/vectors.json).

Every vector's raw Event Hub record is fed to the SPL projection as `| makeresults | eval
_raw=...` (nothing is indexed: index=azure stays the synthetic estate) and the row Splunk
returns must equal `ir.project_record` on the same record, row for row, with f29 equal to the
vector's expected slot under the table tag. The `~end` row must carry the tag. Writes a markdown
section to --results (appended) and exits 1 on any difference.

    python3 splunk/docker/cisa_e2e.py [--url https://localhost:8089] [--results RESULTS.md]
"""
from __future__ import annotations

import argparse
import csv
import io
import json
import ssl
import sys
import time
import urllib.parse
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(HERE))

from webprint import cisa, ir  # noqa: E402
from test_e2e import _auth, norm  # noqa: E402

VECTORS = ROOT / "tests" / "fixtures" / "cisa" / "vectors.json"
WEB = {"frontdooraccesslog", "frontdoorwebapplicationfirewalllog", "gatewaylogs",
       "apimanagementgatewaylogs", "appservicehttplogs", "httplogs"}


def spl_string(s: str) -> str:
    return '"' + s.replace("\\", "\\\\").replace('"', '\\"') + '"'


def search(url: str, q: str) -> list[dict]:
    data = urllib.parse.urlencode({"search": q, "output_mode": "csv", "count": "0",
                                   "earliest_time": "0"}).encode()
    req = urllib.request.Request(url + "/services/search/v2/jobs/export", data=data,
                                 headers={"Authorization": _auth()})
    with urllib.request.urlopen(req, context=ssl._create_unverified_context(), timeout=600) as r:
        text = r.read().decode("utf-8")
    return list(csv.DictReader(io.StringIO(text)))


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--url", default="https://localhost:8089")
    ap.add_argument("--results", default="")
    a = ap.parse_args()
    m = ir.spl()
    tag = cisa.default().tag
    web = ir.expand_macros("`webprint_ir_web_body` `webprint_ir_tail`", m)
    xq = ir.expand_macros("`webprint_ir_extras`", m)
    xpre = ir.expand_macros("`webprint_base` `webprint_extra_terms`", m)
    assert xq.startswith(xpre), "webprint_ir_extras no longer starts with the base search"
    xbody = xq[len(xpre):].lstrip()
    doc = json.loads(VECTORS.read_text(encoding="utf-8"))
    rows_out, bad, hits, t0 = [], [], 0, time.time()
    for case in doc["cases"]:
        rec = case["record"]
        c = str(rec.get("category") or rec.get("Category") or "").lower()
        body = web if c in WEB else xbody
        q = (f"| makeresults | eval _raw={spl_string(json.dumps(rec, ensure_ascii=False))} | "
             + body.lstrip("| "))
        res = search(a.url, q)
        end = [x for x in res if x.get("cat") == "~end"]
        got = [[x["cat"]] + [x.get(f"f{i:02d}", "") for i in range(ir.NSLOTS)]
               for x in res if x.get("cat") != "~end"]
        want = ir.project_record(rec)
        want = [want] if want is not None else []
        exp = case["expect"]["slot"]
        exp_cell = f"{tag}|{exp}" if exp else ""
        k = ir.IOC_SLOT + 1
        f29 = got[0][k] if got else None
        ok_rows = [norm(r) for r in got] == [norm(r) for r in want]
        ok_cell = (f29 == exp_cell) if want else (not got)
        ok_end = len(end) == 1 and end[0].get("f29") == tag
        hits += int(bool(f29))
        rows_out.append((case["name"], c, f29, exp_cell, ok_rows and ok_cell and ok_end))
        if not (ok_rows and ok_cell and ok_end):
            bad.append({"case": case["name"], "got": got, "want": want, "end": end,
                        "expect": exp_cell})
    dt = time.time() - t0
    n = len(doc["cases"])
    print(f"cisa vectors through SPL: {n - len(bad)}/{n} equal, {hits} with an indicator cell, "
          f"{dt:.1f} s")
    for b in bad[:5]:
        print(json.dumps(b)[:1500])
    if a.results:
        L = ["", "## Step 4c: CISA ARTEX vectors through the SPL projection (`cisa_e2e.py`)", "",
             f"The {n} frozen vectors (`tests/fixtures/cisa/vectors.json`, table `{doc['table']}`) fed "
             "to the generated macros as `| makeresults | eval _raw=<record>` (nothing indexed; "
             "index=azure is unchanged): the row Splunk returns equals `ir.project_record` on the same "
             "record (every cell), f29 equals the vector's expected slot under the table tag, and the "
             f"`~end` row carries `{tag}`.", "",
             f"Result: **{n - len(bad)}/{n} equal**, {hits} records with an indicator cell, "
             f"{dt:.1f} s for {n} searches.", ""]
        if bad:
            L += ["Differences:", "", "```", json.dumps(bad[:5], indent=1)[:4000], "```", ""]
        with open(a.results, "a", encoding="utf-8") as f:
            f.write("\n".join(L) + "\n")
    return 0 if not bad else 1


if __name__ == "__main__":
    sys.exit(main())
