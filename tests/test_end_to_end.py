"""End to end: synth -> baseline -> tune --apply -> detect, asserted against expected.json.

The assertions are scenario outcomes (DESIGN.md section 18.4), never golden totals: every planted
attack is flagged with the expected kind, signals, verdict, patterns, campaign and kill chain;
every benign look-alike stays below *likely malicious*; ordinary traffic matches its named
pattern; and ordinary live sessions are (almost) never flagged.

The run is a module-scoped fixture shared by every test (about 25 s). The checks themselves live
in plain functions (`check_expectation`, `check_groups`, `false_positives`) so the same code can
be run by hand against any report:

    python tests/test_end_to_end.py sample_data/expected.json live.report.json

(the report must come from `detect ... --detail`; without it the script says so and exits 2).
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

VERDICTS = {"benign": 0, "suspicious": 1, "likely_malicious": 2}


# ----------------------------------------------------------------------------- checks

def _matches(entity: str, patterns) -> bool:
    for p in patterns:
        if p.endswith("*"):
            if entity.startswith(p[:-1]):
                return True
        elif entity == p:
            return True
    return False


def _verdict(a: dict) -> str:
    return (a.get("analysis") or {}).get("verdict", "benign")


class Report:
    """Indexes over one detect report (run with detail=True)."""

    def __init__(self, report: dict):
        self.r = report
        self.anomalies = report.get("anomalies", [])
        self.results = report.get("results") or []
        self.campaigns = {c["id"]: c for c in report.get("campaigns", [])}
        self.by_session = {a["session_id"]: a for a in self.anomalies}

    def anomalies_of(self, ents) -> list[dict]:
        return [a for a in self.anomalies if _matches(a["entity"], ents)]

    def results_of(self, ents) -> list[dict]:
        return [s for s in self.results if _matches(s["entity"], ents)]

    def campaigns_of(self, ents) -> list[dict]:
        out = []
        for c in self.campaigns.values():
            ids = list(c.get("sample_entities", [])) + [s.split("@")[0] for s in
                                                       c.get("live_sessions", [])]
            if any(_matches(e, ents) for e in ids):
                out.append(c)
        return out


def check_expectation(rep: Report, e: dict) -> list[str]:
    """Problems with one scenario/benign expectation (empty list: it holds)."""
    name, ents = e["name"], e["entities"]
    errs: list[str] = []
    anoms = rep.anomalies_of(ents)
    flagged = [a for a in anoms if not a.get("suppressed")]
    sessions = rep.results_of(ents)

    if e.get("suppressed"):
        if not anoms or not all(a.get("suppressed") for a in anoms):
            errs.append(f"{name}: expected suppressed anomalies, got {len(anoms)} "
                        f"({len(flagged)} unsuppressed)")
        if any(_verdict(a) != "benign" for a in anoms):
            errs.append(f"{name}: suppressed anomaly is not benign")
        return errs

    if e.get("require_flag") and not flagged and not e.get("gap"):
        errs.append(f"{name}: nothing flagged")
    if e.get("require_flag") and e.get("gap") and not flagged:
        errs.append(f"{name}: (gap) nothing flagged at all")

    top = max((VERDICTS[_verdict(a)] for a in flagged), default=0)
    if top > VERDICTS[e["max_verdict"]]:
        worst = [a["entity"] for a in flagged if VERDICTS[_verdict(a)] > VERDICTS[e["max_verdict"]]]
        errs.append(f"{name}: verdict above {e['max_verdict']} on {worst[:5]}")
    if top < VERDICTS[e["min_verdict"]]:
        errs.append(f"{name}: best verdict {top} below {e['min_verdict']}")

    for t in e.get("types", []):
        # a type counts only on a flagged (unsuppressed) anomaly: a campaign object in the
        # report that raised no finding is not a detection
        ok = any(t in a["types"] for a in flagged)
        if not ok:
            errs.append(f"{name}: no {t} among {sorted({x for a in anoms for x in a['types']})}")

    pool = flagged if e.get("require_flag") else (anoms + sessions)
    have = {s["kind"] for a in pool for s in a.get("signals", [])}
    missing = [s for s in e.get("signals", []) if s not in have]
    if missing:
        errs.append(f"{name}: signals missing {missing} (have {sorted(have)})")

    matched = {m["id"] for a in anoms + sessions for m in a.get("matched_patterns", [])}
    for p in e.get("patterns", []):
        if p not in matched:
            errs.append(f"{name}: pattern {p} not matched (have {sorted(matched)})")
    for p in e.get("not_patterns", []):
        tops = [a["entity"] for a in anoms + sessions
                if a.get("matched_patterns") and a["matched_patterns"][0]["id"] == p]
        if tops:
            errs.append(f"{name}: {p} is the top match of {tops[:3]}")

    camp = e.get("campaign")
    if camp:
        cs = rep.campaigns_of(ents)
        if camp.get("agentic"):
            cs = [c for c in cs if c.get("agentic")]
        ok = [c for c in cs
              if len(c["days"]) >= camp.get("min_days", 0)
              and len(c["days"]) <= camp.get("max_days", 10 ** 6)
              and c["networks"] >= camp.get("min_networks", 0)
              and (not camp.get("first_seen_day") or c["days"][0] == camp["first_seen_day"])]
        if not ok:
            errs.append(f"{name}: no campaign {camp}; have "
                        f"{[(c['id'], c['days'][:1], len(c['days']), c['networks']) for c in cs]}")

    kc = e.get("kill_chain")
    if kc:
        chains = [c["kill_chain"] for c in rep.campaigns_of(ents) if c.get("kill_chain")]
        if not chains:
            errs.append(f"{name}: no kill chain")
        else:
            k = max(chains, key=lambda k: len(k.get("stages", {})))
            if k.get("full_chain") != kc["full_chain"]:
                errs.append(f"{name}: full_chain {k.get('full_chain')} != {kc['full_chain']}")
            miss = [s for s in kc.get("stages", []) if s not in k.get("stages", {})]
            if miss:
                errs.append(f"{name}: kill chain stages missing {miss}")
            ms = [s for s in kc.get("missing_stages", []) if s not in k.get("missing_stages", [])]
            if ms:
                errs.append(f"{name}: missing_stages lacks {ms}")
            joins = set(k.get("joins", []))
            for ev in k.get("events", []):
                joins.add(ev.get("join"))
                joins.update(ev.get("joins", []))
            jm = [j for j in kc.get("joins", []) if j not in joins]
            if jm:
                errs.append(f"{name}: joins missing {jm} (have {sorted(map(str, joins))})")
            if "missing_sources" in kc and sorted(k.get("missing_sources", [])) != sorted(
                    kc["missing_sources"]):
                errs.append(f"{name}: missing_sources {k.get('missing_sources')}")
            if kc.get("machine_speed") and not k.get("machine_speed"):
                errs.append(f"{name}: not machine speed")
            if kc.get("max_elapsed_s") and not k.get("elapsed_s", 10 ** 9) < kc["max_elapsed_s"]:
                errs.append(f"{name}: elapsed {k.get('elapsed_s')}")

    errs += _check_react(rep, e, anoms)

    if e.get("emerging"):
        ok = False
        for em in rep.r.get("emerging", []):
            sample = [s.split("@")[0] for s in em.get("sessions_sample", [])]
            if em.get("cluster_keys", 0) >= 5 and any(_matches(s, ents) for s in sample):
                ok = True
        if not ok:
            errs.append(f"{name}: not in an emerging entry")

    if e.get("vanished"):
        v = e["vanished"]
        ids = {x["id"] for x in rep.r.get("vanished", []) if v in x.get("sample_entities", [])}
        ids |= {x["id"] for x in rep.r.get("drift", {}).get("top", [])
                if x.get("z", 0) < 0 and v in x.get("sample_entities", [])}
        # An archetype that holds the entity's baseline sessions and dropped.
        arch = {a["id"]: a for a in rep.r.get("archetypes", [])}
        for x in rep.r.get("vanished", []) + [d for d in rep.r.get("drift", {}).get("top", [])
                                              if d.get("z", 0) < 0]:
            if v in arch.get(x["id"], {}).get("sample_entities", []):
                ids.add(x["id"])
        if not ids:
            errs.append(f"{name}: {v} not among vanished/drift-down samples")
    return errs


def _react_of(a: dict) -> dict:
    x = ((a.get("classification") or {}).get("execution") or {}).get("react")
    return x if isinstance(x, dict) else {}


def _check_react(rep: Report, e: dict, anoms: list) -> list[str]:
    """The reaction-to-failures expectations (DESIGN.md section 30): `react` on one flagged
    session; `not_react` on every session of the entities (the anomalies and the Threat IPs
    rows); `react_contra` seen; and never an AI tier without a corroborator."""
    name, errs = e["name"], []
    want = e.get("react")
    if want:
        ok = [a for a in anoms if not a.get("suppressed")
              and _react_of(a).get("family") == want.get("family")
              and all((_react_of(a).get(k) or {}).get("state") == v
                      for k, v in want.items() if k != "family")]
        if not ok:
            errs.append(f"{name}: no session with reaction {want}: "
                        f"{[(_react_of(a).get('family'), _react_of(a).get('reason')) for a in anoms]}")
    if e.get("not_react"):
        fired = [a["entity"] for a in anoms if _react_of(a).get("family") == "fired"]
        ips = [x[3:] for x in e["entities"] if x.startswith("ip:") and not x.endswith("*")]
        rows = [r for r in ((rep.r.get("ips") or {}).get("rows") or ()) if r.get("ip") in ips]
        fired += [r["ip"] for r in rows
                  if ((r.get("classify") or {}).get("react") or {}).get("family")]
        if fired and not e.get("gap"):
            errs.append(f"{name}: reaction family fired on {sorted(set(fired))[:5]}")
        tiers = [a["entity"] for a in anoms
                 if ((a.get("classification") or {}).get("execution") or {}).get("ai")
                 not in (None, "unconfirmed")]
        if tiers:
            errs.append(f"{name}: an AI tier on a reaction look-alike {tiers[:5]}")
        want_c = set(e.get("react_contra") or ())
        if want_c:
            seen = set()
            for a in anoms:
                x = _react_of(a)
                if x.get("family") == "contra":
                    seen.add(x.get("reason"))
                for k in ("think", "rephrase", "follow"):
                    v = x.get(k) or {}
                    if v.get("state") == "contra":
                        seen.add(v.get("reason"))
            if not seen & want_c:
                errs.append(f"{name}: no contra among {sorted(want_c)} (have {sorted(seen)})")
    return errs


def check_groups(rep: Report, expected: dict, share: float = 0.8) -> list[str]:
    """Named patterns (section 18.4). Ordinary groups (browsers, mobile, partners, Googlebot):
    the top pattern of at least `share` of the group's live sessions is one of the group's
    patterns. Scenario groups: every flagged session of the scenario's entities has one of them
    as its top pattern (a leaked key's session list also holds the real partner's ordinary cron
    sessions, which are rightly `partner_cron`)."""
    scen = {e["name"] for e in expected["scenarios"]}
    errs = []
    for group, pats in expected["patterns"].items():
        ents = expected["groups"].get(group, [])
        if group in scen:
            rows = [a for a in rep.anomalies_of(ents) if not a.get("suppressed")]
            need = len(rows)
        else:
            rows = rep.results_of(ents)
            need = share * len(rows)
        if not rows:
            errs.append(f"group {group}: no {'flagged' if group in scen else 'live'} sessions")
            continue
        top = [(r["matched_patterns"][0]["id"] if r.get("matched_patterns") else "")
               for r in rows]
        hit = sum(t in pats for t in top)
        if hit < need:
            others = sorted({t for t in top if t not in pats})
            errs.append(f"group {group}: {hit}/{len(rows)} match {pats} (others {others})")
    return errs


def false_positives(rep: Report, expected: dict) -> tuple[list[dict], list[dict], int]:
    """(likely-malicious, flagged, ordinary-session count) among ordinary live sessions: not
    planted, not background noise, not an entity of any expectation."""
    exclude = list(expected["planted"]) + list(expected["noise"]) + list(expected["noise_live"])
    for e in expected["scenarios"] + expected["benign"]:
        exclude += e["entities"]
    ex_exact = {x for x in exclude if not x.endswith("*")}
    ex_pref = [x for x in exclude if x.endswith("*")]

    def ordinary(entity: str) -> bool:
        base = entity
        if entity in ex_exact or _matches(entity, ex_pref):
            return False
        # net: copies of a planted IP's /24 count as planted.
        if base.startswith("net:"):
            net = base[4:].rsplit(".", 1)[0] + "."
            if any(x.startswith("ip:" + net) for x in ex_exact):
                return False
        return True

    rows = [r for r in rep.results if ordinary(r["entity"])]
    flagged = [a for a in rep.anomalies if ordinary(a["entity"]) and not a.get("suppressed")]
    lm = [a for a in flagged if _verdict(a) == "likely_malicious"]
    return lm, flagged, len(rows)


def all_problems(report: dict, expected: dict) -> list[str]:
    rep = Report(report)
    errs = []
    for e in expected["scenarios"] + expected["benign"]:
        errs += check_expectation(rep, e)
    errs += check_groups(rep, expected)
    lm, flagged, n = false_positives(rep, expected)
    if lm:
        errs.append(f"no-FP: likely_malicious ordinary sessions {[a['entity'] for a in lm]}")
    if len(flagged) > max(3, 0.02 * n):
        errs.append(f"no-FP: {len(flagged)} of {n} ordinary sessions flagged: "
                    f"{[a['entity'] for a in flagged][:10]}")
    return errs


# ----------------------------------------------------------------------------- the run

@pytest.fixture(scope="module")
def run(tmp_path_factory):
    from webprint.cli import main
    d = tmp_path_factory.mktemp("e2e")
    assert main(["synth", "--out", str(d)]) == 0
    state = str(d / "state")
    assert main(["baseline", str(d / "baseline.jsonl"), str(d / "baseline_extras.jsonl"),
                 "--state", state, "--config", str(d / "config.json")]) == 0
    assert main(["tune", "--state", state, "--apply"]) == 0
    rc = main(["detect", str(d / "live.jsonl"), str(d / "live_extras.jsonl"), "--state", state,
               "--report", str(d / "live.report.json"), "--detail"])
    assert rc == 2                       # anomalies at or above --min-risk 0
    expected = json.loads((d / "expected.json").read_text())
    report = json.loads((d / "live.report.json").read_text())
    return {"dir": d, "state": state, "expected": expected, "report": report, "rep": Report(report)}


def _ids(kind):
    from webprint.synth import expectations
    sc, bn = expectations(10)
    return [e.name for e in (sc if kind == "scenarios" else bn)]


@pytest.mark.parametrize("name", _ids("scenarios"))
def test_attack_scenario(run, name):
    e = next(x for x in run["expected"]["scenarios"] if x["name"] == name)
    assert check_expectation(run["rep"], e) == []


@pytest.mark.parametrize("name", _ids("benign"))
def test_benign_lookalike(run, name):
    e = next(x for x in run["expected"]["benign"] if x["name"] == name)
    assert check_expectation(run["rep"], e) == []


def test_groups_match_their_named_pattern(run):
    assert check_groups(run["rep"], run["expected"]) == []


def test_no_false_positives_on_ordinary_traffic(run):
    lm, flagged, n = false_positives(run["rep"], run["expected"])
    assert n > 200                       # enough ordinary traffic for the check to mean something
    assert [a["entity"] for a in lm] == []
    assert len(flagged) <= max(3, 0.02 * n), [a["entity"] for a in flagged]


def test_reaction_family_fires_on_the_planner_only(run):
    """DESIGN.md section 30: report.classify.counts.react.family counts the planner's sessions
    (and the documented Repeater gap); no ordinary or other planted address has the family."""
    rep = run["rep"]
    allowed = {"ip:203.0.113.150", "ip:198.51.100.160"}
    gap = {x for e in run["expected"]["benign"] if e.get("gap") and e.get("not_react")
           for x in e["entities"]}
    fired = [a["entity"] for a in rep.anomalies if _react_of(a).get("family") == "fired"]
    assert allowed <= set(fired)
    assert set(fired) - allowed <= gap, sorted(set(fired) - allowed - gap)
    rows = (rep.r.get("ips") or {}).get("rows") or []
    n = sum(((r.get("classify") or {}).get("react") or {}).get("family", 0) for r in rows)
    assert rep.r["classify"]["counts"]["react"]["family"] == len(fired) >= n
    # no corroborator in the demo: a fired family on an adaptive session gives "AI assistance
    # suspected" at low only (behaviour only); nowhere else an AI tier
    alone = set()
    for a in rep.anomalies:
        ex = a["classification"]["execution"]
        sus = [x for x in ex.get("labels") or () if x["label"] == "ai_suspected"]
        if a["entity"] not in allowed:
            assert not sus and ex["ai"] == "unconfirmed", a["entity"]
            continue
        if sus:
            assert ex["ai"] == "suspected" and sus[0]["confidence"] == "low"
            assert ex["react"]["family"] == "fired" and ex["react"]["effect"] == "behaviour_only"
            assert sus[0]["score"] == 0 and [e["k"] for e in sus[0]["evidence"]] == ["reaction"]
            assert sus[0]["because"][0].endswith("behaviour only, observed, not proof")
            alone.add(a["entity"])
        else:
            assert ex["ai"] == "unconfirmed" and ex["react"]["effect"] == "none"
    assert alone == allowed
    c = rep.r["classify"]["counts"]
    assert c["ai"]["suspected"] == c["react"]["behaviour_only"] == len(
        [a for a in rep.anomalies if a["entity"] in alone
         and a["classification"]["execution"]["ai"] == "suspected"])
    assert c["react"]["raised"] == 0


def test_pause_contrast_ignores_outcome_blind_cadence(run):
    """R-a: the flood cluster's ~1 s cadence (sleep uniform(0.5, 1.5) after every request,
    blocked or not) and the reaction look-alikes never fire the pause signal; the planner's
    sessions keep it. The Burp-Repeater look-alike (192.0.2.45) is the documented gap."""
    fired_t = {a["entity"] for a in run["rep"].anomalies
               if (_react_of(a).get("think") or {}).get("state") == "fired"}
    assert {"ip:203.0.113.150", "ip:198.51.100.160"} <= fired_t
    assert not [e for e in fired_t if e.startswith("ip:185.220.")], sorted(fired_t)
    for ip in ("198.51.100.201", "198.51.100.202", "192.0.2.44", "192.0.2.46", "192.0.2.47"):
        assert "ip:" + ip not in fired_t
    assert fired_t <= {"ip:203.0.113.150", "ip:198.51.100.160", "ip:192.0.2.45"}, sorted(fired_t)


def test_high_fidelity_demo(run):
    """DESIGN.md section 30 (R15): exactly the full-chain ARTEX address qualifies (telemetry +
    web; its CISA hits are client-written and not counted); the web-only one has one family."""
    from webprint import aifid, hifi
    h = hifi.evaluate(run["report"])
    assert [r["ip"] for r in h["rows"]] == ["203.0.113.150"]
    assert h["rows"][0]["families"] == ["telemetry", "web"]
    assert h["rows"][0]["blocklist"] == "yes"
    assert h["near"] >= 1
    assert hifi.families_of(run["report"], "198.51.100.160")["families"] == ["web"]
    txt = hifi.export(h["rows"], "txt")
    assert txt == "203.0.113.150\n"
    r160 = aifid.reasons(run["report"], "198.51.100.160")
    codes = [m["id"] for m in r160["missing"]]
    assert "no_external_corroborator" in codes and "no_host_telemetry" in codes
    assert [f["id"] for f in r160["fired"]] == ["think", "rephrase", "follow"]
    r150 = aifid.reasons(run["report"], "203.0.113.150")
    assert "no_external_corroborator" in [m["id"] for m in r150["missing"]]
    assert "no_host_telemetry" not in [m["id"] for m in r150["missing"]]
    assert r150["ceiling"] == "medium" and r150["ai"] == "suspected"
    for r in (r150, r160):
        assert r["confidence"] == "low" and r["effect"] == "behaviour_only" and not r["raised"]
        assert r["next"] == aifid.NEXT["k0_alone"]
    # the reaction look-alikes stay unlabelled (no adaptive precondition, or a contra)
    for ip in ("192.0.2.45", "192.0.2.44", "185.220.113.107"):
        r = aifid.reasons(run["report"], ip)
        assert r["ai"] == "unconfirmed" and r["confidence"] is None, ip


def test_noise_is_never_in_a_kill_chain(run):
    noise = set(run["expected"]["noise"]) | set(run["expected"]["noise_live"])
    for c in run["report"]["campaigns"]:
        if c.get("kill_chain"):
            assert not noise & set(c.get("sample_entities", [])), c["id"]


def test_artex_kill_chain_is_ordered_and_fast(run):
    rep = run["rep"]
    full = next(x for x in run["expected"]["scenarios"] if x["name"] == "artex_full_chain")
    camp = next(c for c in rep.campaigns_of(full["entities"]) if c.get("kill_chain"))
    k = camp["kill_chain"]
    assert camp["agentic"] and k["full_chain"] and k["order_ok"] and k["within_window"]
    # the web-to-host step is observed (a Defender foothold), and the outcome is confirmed by
    # host telemetry joined at strong confidence; the web exploit stage stays status-inferred
    assert k["full_chain_observed"] and not k["full_chain_inferred"]
    assert k["stage_basis"]["foothold"] == "corroborated" and k["stage_basis"]["exploit"] == "inferred"
    assert k["confirmed_by"]["join"] in ("ip", "device", "identity")
    a = rep.anomalies_of(full["entities"])
    assert a[0]["outcome"]["level"] == "confirmed"
    assert a[0]["matched_patterns"][0]["id"] == "agentic_attack"
    assert a[0]["matched_patterns"][0]["confidence"] == "high"
    assert a[0]["analysis"]["risk_score"] == 10


def test_web_only_run_degrades_gracefully(run, tmp_path):
    """Scenario 15 without the extra sources: still agentic, web stages only, and the report
    says which sources are missing instead of implying the later stages did not happen."""
    from webprint.cli import main
    d = run["dir"]
    out = tmp_path / "web.report.json"
    rc = main(["detect", str(d / "live.jsonl"), "--state", run["state"], "--report", str(out),
               "--pattern-readonly"])
    assert rc == 2
    rep = Report(json.loads(out.read_text()))
    full = next(x for x in run["expected"]["scenarios"] if x["name"] == "artex_full_chain")
    a = rep.anomalies_of(full["entities"])
    assert a and any(m["id"] == "agentic_attack" for m in a[0]["matched_patterns"])
    chains = [c for c in rep.campaigns_of(full["entities"]) if c.get("kill_chain")]
    assert chains and chains[0]["agentic"]
    k = chains[0]["kill_chain"]
    assert k["full_chain"] is False
    assert k["full_chain_observed"] is False and k["full_chain_inferred"] is False
    assert k["confirmed_by"] is None
    assert set(k["stage_basis"].values()) <= {"attempt", "inferred"}
    # without host telemetry nothing is confirmed, whatever the web responses were
    assert all(x["outcome"]["level"] != "confirmed" for x in rep.r["anomalies"])
    assert set(k["missing_sources"]) == {"mde_proc", "kv", "aad_audit", "aad_signin", "graph"}
    assert all(rep.r["sources"][s] == 0 for s in k["missing_sources"])


def detail_missing(report: dict) -> str:
    """'' when the report can be checked; else why not (detect ran without --detail, so the
    per-session results the group and false-positive checks read are absent)."""
    if "results" not in report:
        return ("the report has no per-session 'results': run detect with --detail "
                "(e.g. webprint detect ... --report R.json --detail)")
    return ""


if __name__ == "__main__":
    exp = json.loads(Path(sys.argv[1]).read_text())
    rpt = json.loads(Path(sys.argv[2]).read_text())
    why = detail_missing(rpt)
    if why:
        print(f"cannot check {sys.argv[2]}: {why}")
        sys.exit(2)
    problems = all_problems(rpt, exp)
    print("\n".join(problems) or "all expectations hold")
    lm_, fl_, n_ = false_positives(Report(rpt), exp)
    print(f"ordinary sessions {n_}: flagged {len(fl_)}, likely malicious {len(lm_)}")
    sys.exit(1 if problems else 0)


def test_allowlist_detect(run, tmp_path):
    """webprint detect --allowlist (DESIGN.md 29): the same scores and verdicts, the allow-listed
    scanners left out of the alerts and verdict totals, the ARTEX attacker kept as a conflict."""
    from webprint.cli import main
    d = run["dir"]
    fix = Path(__file__).resolve().parent / "fixtures" / "allowlist" / "demo.csv"
    out = tmp_path / "al.report.json"
    rc = main(["detect", str(d / "live.jsonl"), str(d / "live_extras.jsonl"), "--state", run["state"],
               "--report", str(out), "--detail", "--pattern-readonly", "--allowlist", str(fix)])
    assert rc == 2                       # the conflict and the other findings still alert
    rep = json.loads(out.read_text())
    al = rep["allowlist"]
    assert al["suppressed"]["ips"] >= 1
    assert any(c["ip"] == "203.0.113.150" and "cisa" in c["why"] for c in al["conflicts"])
    artex = [a for a in rep["anomalies"] if a["entity"] == "ip:203.0.113.150"]
    assert artex and artex[0]["analysis"]["risk_score"] == 10 and artex[0]["allowlist"]["conflict"]
    rows = {r["ip"]: r for r in rep["ips"]["rows"]}
    assert rows["198.51.100.23"]["allowlist"]["conflict"] == []
    assert rep["ips"]["totals"]["likely_malicious"] < run["report"]["ips"]["totals"]["likely_malicious"]
