"""The 0.1.6 invariants of the default demo (design 0.1.7 section 12.3).

``golden_of(report)`` reduces a report to what 0.1.7 must not change on the default demo:
per session the risk score, verdict, attack tier, campaign, execution primary and label
confidences and the AI state; the High-fidelity rows and families; the CISA ids per address.
``tests/fixtures/golden_016.json`` was captured from release 0.1.6 (HEAD 0029f40) with
``python -m tests.v017_golden docs/demo/data/report.py.json.gz``.
"""
from __future__ import annotations

import gzip
import json
import sys
from pathlib import Path


def _sessions(report: dict) -> dict:
    out: dict = {}
    for r in report.get("results") or ():
        cls = r.get("cls") or {}
        camp = r.get("campaign")
        out[r["session_id"]] = {
            "campaign": camp.get("id") if isinstance(camp, dict) else camp,
            "exec_primary": cls.get("p"), "exec_labels": list(cls.get("l") or ()),
            "ai": cls.get("ai"), "attack": cls.get("a")}
    for a in report.get("anomalies") or ():
        an = a.get("analysis") or {}
        c = a.get("classification") or {}
        ex = c.get("execution") or {}
        camp = a.get("campaign")
        row = out.setdefault(a["session_id"], {})
        row.update({
            "risk_score": an.get("risk_score"), "verdict": an.get("verdict"),
            "tier": (c.get("attack") or {}).get("tier"),
            "campaign": camp.get("id") if isinstance(camp, dict) else camp,
            "exec_primary_full": ex.get("primary"),
            "exec_conf": sorted(f"{x.get('label')}:{x.get('confidence')}"
                                for x in ex.get("labels") or ()),
            "ai_state": ex.get("ai")})
    return dict(sorted(out.items()))


def golden_of(report: dict) -> dict:
    from webprint import hifi
    hf = hifi.evaluate(report)
    rows = (report.get("ips") or {}).get("rows") or ()
    return {
        "sessions": _sessions(report),
        "hifi": [{"ip": r["ip"], "families": r["families"], "verdict": r.get("verdict"),
                  "attack_tier": r.get("attack_tier"), "max_risk": r.get("max_risk")}
                 for r in hf["rows"]],
        "cisa": {r["ip"]: list((r.get("cisa") or {}).get("ids") or ())
                 for r in rows if (r.get("cisa") or {}).get("ids")},
    }


def load_report(path: str | Path) -> dict:
    p = Path(path)
    op = gzip.open if p.name.endswith(".gz") else open
    with op(p, "rt", encoding="utf-8") as fp:
        return json.load(fp)


if __name__ == "__main__":
    json.dump(golden_of(load_report(sys.argv[1])), sys.stdout, indent=0, sort_keys=True)
    sys.stdout.write("\n")
