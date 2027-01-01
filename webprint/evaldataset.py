"""``webprint eval-dataset``: a local evaluation on Application Gateway logs the user obtained
themselves (design 0.1.7 section 11.3, review R36).

It is meant for research datasets such as AIR-DS-2026-001 (Renzon Cruz, Hugging Face
``r3nzsec/air-ds-2026-001-artex-mizan-chain``, CC BY-NC 4.0, gated): nothing of such a dataset
is shipped with webprint, and this command never copies it. It runs the engine on the given
files without a baseline (a fresh, empty, in-memory state, as a targeted run without a
baseline does, but over every address) in a private temporary directory that is removed
afterwards, and prints aggregates only:

* rows parsed per category and the parser counters of the Application Gateway sources;
* the access / firewall join rate, the WAF mode mix and the timestamp resolution;
* the top addresses by risk, each with its signal kinds, catalogue ids and matched patterns
  (kinds and ids only: no signal text, path, query or user agent);
* for one address (``--ip``, else the top one): the reaction sub-signals (pause T, rephrase P,
  follow F) with their states and missing / contra codes, the execution label and the AI state;
* timings.

Nothing is written to disk except the temporary directory; ``--out`` (an aggregate JSON file)
is refused inside the repository and inside ``~/.webprint``. Thresholds are never changed
because of what it prints: a miss is a finding.
"""
from __future__ import annotations

import json
import os
import shutil
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TOP = 5


def _inside(p: Path, base: Path) -> bool:
    try:
        p.resolve().relative_to(base.resolve())
        return True
    except ValueError:
        return False


def check_out(out: str | None) -> Path | None:
    """The --out path, refused inside the repository or ~/.webprint (review R36)."""
    if not out:
        return None
    p = Path(out).expanduser()
    for base in (ROOT, Path.home() / ".webprint"):
        if _inside(p, base):
            raise ValueError(f"--out must not be inside {base}")
    return p


def _react(a: dict) -> dict:
    ex = (a.get("classification") or {}).get("execution") or {}
    rx = ex.get("react") or {}
    sub = {}
    for k, letter in (("think", "T"), ("rephrase", "P"), ("follow", "F")):
        b = rx.get(k) or {}
        sub[letter] = {"state": b.get("state"), "missing": list(b.get("missing") or ()),
                       "contra": list(b.get("contra") or ())}
    pv = rx.get("payload") or {}
    # S, varied payload structure (design 0.1.7 section 5.3): state, reason and counts only
    sub["S"] = {"state": pv.get("state"), "missing": list(pv.get("missing") or ()),
                "reason": pv.get("reason"), "n": pv.get("n"), "distinct": pv.get("distinct"),
                "react": pv.get("react"), "tied": pv.get("tied"), "slot": pv.get("slot")}
    tr = (a.get("features") or {}).get("traffic") or {}
    ua = tr.get("ua") or {}
    hp = tr.get("hpp") or {}
    return {"family": rx.get("family"), "effect": rx.get("effect"), "sub": sub,
            "traffic": {"ua_distinct": ua.get("distinct"), "ua_state": ua.get("state"),
                        "ua_missing": list(ua.get("missing") or ()),
                        "hpp_requests": hp.get("requests"),
                        "hpp_conflicting": hp.get("conflicting")},
            "primary": ex.get("primary"), "ai": ex.get("ai"),
            "labels": sorted(f"{x.get('label')}:{x.get('confidence')}"
                             for x in ex.get("labels") or ())}


def _artex(report: dict, pick: str | None) -> dict | None:
    """ARTEX marks as counts and normalised classes only (design 0.1.7 11.3): never a worker
    ID, a literal token, a loot path, a host or an address."""
    a = report.get("artex")
    if not isinstance(a, dict):
        return None
    ws = a.get("workers") or []
    nm = a.get("names") or {}
    toks = nm.get("tokens") or []
    ips = {ip for d in toks for ip in d.get("ips") or ()}
    wips = {ip for w in ws for ip in w.get("ips") or ()}
    return {
        "workers": {"shown": len(ws), "strong": sum(1 for w in ws if w.get("conf") == "strong"),
                    "scores": sorted((w.get("score") or 0 for w in ws), reverse=True),
                    "with_task_path": sum(1 for w in ws if w.get("task")),
                    "with_loot": sum(1 for w in ws if w.get("loot")),
                    "addresses": len(wips), "only_focus": bool(wips) and wips == {pick},
                    "suppressed": a.get("suppressed")},
        "names": {"classes": len(toks),
                  "requests": sum(d.get("count") or 0 for d in toks),
                  "strong_classes": sum(1 for d in toks if d.get("conf") == "strong"),
                  "addresses": len(ips), "only_focus": bool(ips) and ips == {pick},
                  "authorized": len(nm.get("authorized") or ()),
                  "benign": len(nm.get("benign") or ())},
        "generic": {"prefixes": len(a.get("generic") or ()),
                    "named": sum(1 for g in a.get("generic") or () if g.get("named"))}}


def summarise(report: dict, ip: str | None = None, elapsed: dict | None = None) -> dict:
    """The aggregates of one report (kinds, ids, counts; never a value of the input)."""
    ps = report.get("parse_stats") or {}
    g = lambda k: int(ps.get(k) or 0)          # noqa: E731
    joined, waf_only = g("agw_join"), g("waf_only")
    rows = (report.get("ips") or {}).get("rows") or []
    by_ip: dict[str, list] = {}
    for a in report.get("anomalies") or ():
        e = a.get("entity") or ""
        if e.startswith("ip:"):
            by_ip.setdefault(e[3:].split("|", 1)[0], []).append(a)
    top = []
    for r in sorted(rows, key=lambda r: (-(r.get("max_risk") or 0), -(r.get("requests") or 0),
                                         r.get("ip") or ""))[:TOP]:
        anoms = by_ip.get(r.get("ip"), [])
        top.append({
            "ip": r.get("ip"), "max_risk": r.get("max_risk"), "verdict": r.get("verdict"),
            "requests": r.get("requests"), "sessions": r.get("sessions"),
            "signals": sorted({s.get("kind") for a in anoms for s in a.get("signals") or ()}),
            "catalogue": sorted({c for a in anoms
                                 for c in (a.get("analysis") or {}).get("catalogue") or ()}),
            "patterns": sorted({m.get("id") for a in anoms
                                for m in (a.get("matched_patterns") or ())[:1]}),
            "waf": r.get("waf")})
    pick = ip or (top[0]["ip"] if top else None)
    focus = None
    if pick:
        anoms = sorted(by_ip.get(pick, []),
                       key=lambda a: -((a.get("analysis") or {}).get("risk_score") or 0))
        focus = {"ip": pick, "sessions": [dict(_react(a), session_id=a.get("session_id"),
                                               res=((a.get("classification") or {})
                                                    .get("metrics") or {}).get("res"))
                                          for a in anoms]}
    return {
        "rows": {k: g(k) for k in ("records", "agw", "agwf", "agw_l4", "agw_internal",
                                   "agwf_unknown_rule", "bad_time", "bad_record", "bad_json",
                                   "skipped_category", "duplicates")},
        "join": {"access_rows_joined": joined, "waf_only": waf_only,
                 "rate": round(joined / (joined + waf_only), 4) if joined + waf_only else None,
                 "mode_conflicts": g("agw_mode_conflict")},
        "waf_mode": {"detection_access_rows": g("waf_mode_detection"),
                     "share": round(g("waf_mode_detection") / g("agw"), 4) if g("agw") else None},
        "timestamps": {"subsecond_share": (round(g("f_ms_ts_agw") / g("f_agw"), 4)
                                           if g("f_agw") else None)},
        "sessions": report.get("sessions"), "requests": report.get("requests"),
        "anomalies": len(report.get("anomalies") or ()),
        "top": top, "focus": focus,
        "artex": _artex(report, pick),
        "baseline": "none",
        "timings_s": elapsed or {},
    }


def run(access: list[str], firewall: list[str], extra: list[str] | None = None, *,
        ip: str | None = None, config: dict | None = None) -> dict:
    """Run the engine on the files in a private temporary directory; return summarise()."""
    from .analyst import analyse_all
    from .config import Config
    from .engine import State, aggs_from_paths, detect
    paths = [str(Path(p)) for p in list(access) + list(firewall) + list(extra or ())]
    for p in paths:
        if not Path(p).exists():
            raise FileNotFoundError(p)
    tmp = Path(tempfile.mkdtemp(prefix="webprint-eval-"))
    t0 = time.monotonic()
    try:
        d = dict(config or {})
        d["spill_dir"] = str(tmp / "spill")
        d["workers"] = 1
        cfg = Config.from_dict(d)
        st = State.cold(cfg)
        st.store.block_cells = st.cfg.score_block_cells
        # every address against an empty baseline, with no novelty signals (a no-baseline
        # run never calls anything "new"); nothing is learned or saved
        with aggs_from_paths(paths, st.cfg) as runp:
            t1 = time.monotonic()
            report = detect(runp, st, learn=False, detail=True,
                            detail_out=tmp / "report.results.jsonl", pattern_readonly=True,
                            novelty=False)
        t2 = time.monotonic()
        analyse_all(report, "heuristic", None, campaign_min_keys=st.cfg.campaign_min_keys)
        t3 = time.monotonic()
        return summarise(report, ip, {"parse_and_sessions": round(t1 - t0, 2),
                                      "detect": round(t2 - t1, 2), "analyst": round(t3 - t2, 2)})
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def main(args) -> int:
    out = check_out(getattr(args, "out", None))
    cfg = None
    if getattr(args, "config", None):
        cfg = json.loads(Path(args.config).read_text(encoding="utf-8"))
    res = run(args.agw_access or [], args.agw_firewall or [], args.extra or [], ip=args.ip,
              config=cfg)
    text = json.dumps(res, indent=1, sort_keys=True)
    if out is not None:
        out.write_text(text + "\n", encoding="utf-8")
    if args.json_out or out is None:
        sys.stdout.write(text + "\n")
    return 0


if __name__ == "__main__":  # pragma: no cover
    os.sys.exit(1)
