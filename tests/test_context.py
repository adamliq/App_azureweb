"""The Splunk context engine (DESIGN.md section 28; splunk/DESIGN.md 26): the frozen parity
vectors (design section 13), ctx_input v1 validation, the owner and injection rules, the
run-scoped ip_intel feed (never saved), the CLI and ir.run wiring and the SPL builders.
engine/context.js and ingest/context_spl.js are held to the same vectors by
splunk/ui/test/context*.test.mjs."""
from __future__ import annotations

import contextlib
import copy
import hashlib
import io
import json
from pathlib import Path

import pytest

from webprint import context as C
from webprint import context_spl as S
from webprint import ir
from webprint.ir import canonical
from webprint.target import ctx_address, ctx_range

ROOT = Path(__file__).resolve().parents[1]
VEC_PATH = ROOT / "tests" / "fixtures" / "context" / "vectors.json"
VEC = json.loads(VEC_PATH.read_text(encoding="utf-8"))
VEC_SHA256 = "cf971f45a1214db75a46ff3fc006c09e1912a6169ec992dee2b405311711922f"
CASES = {c["name"]: c for c in VEC["cases"]}


def run_case(inp: dict) -> dict:
    inp = copy.deepcopy(inp)
    try:
        rep = copy.deepcopy(inp["report"])
        C.attach(rep, inp["ctx_input"], inp["cfg"])
        if inp["ctx_input"]:
            tl, st = C.threat_list(inp["ctx_input"], inp["cfg"]["threat_ips"])
        else:
            tl, st = list(inp["cfg"]["threat_ips"]), None
        rows = {r["ip"]: r["ctx"] for r in rep["ips"]["rows"] if "ctx" in r}
        return {"threat_ips": tl, "threat_list_stats": st, "context": rep.get("context"),
                "rows_ctx": rows}
    except ValueError as e:
        return {"error": str(e)}


# ------------------------------------------------------------------------------ frozen vectors

def test_vectors_are_the_frozen_file():
    assert hashlib.sha256(VEC_PATH.read_bytes()).hexdigest() == VEC_SHA256
    assert VEC["version"] == 1


def test_vectors_cover_every_named_case():
    assert set(CASES) >= {
        "absent", "not_available", "ti_feed_cidr_variant_c", "ti_feed_variant_a2_multifeed",
        "ti_display_mode", "notables_risk_macro", "notables_partial", "notables_raw_mode",
        "lookback_clamped", "prior_only", "guard_single_range", "guard_total", "guard_truncated",
        "scope_mismatch", "include_private"}


@pytest.mark.parametrize("name", sorted(CASES))
def test_vector_case(name):
    c = CASES[name]
    assert canonical(run_case(c["input"])) == canonical(c["expected"])


def test_vector_groups():
    for x, want in VEC["address"]:
        assert ctx_address(x) == want, x
    for x, ents, why in VEC["range"]:
        got, w = ctx_range(x, {4: 16, 6: 32})
        assert ([str(n[0]) for n in got] if not w else None, w) == (ents, why), x
    for x, cap, want in VEC["sanitise"]:
        assert C.clean(x, cap) == want, x
    for x, want in VEC["weight"]:
        assert C.weight(json.loads(x)) == want, x
    for s in VEC["settings"]:
        got, errs, dropped = C.settings_from_dict(s["in"])
        assert (errs, dropped) == (s["errors"], s["dropped"])
        if not errs:
            assert canonical(got) == canonical(s["settings"])
    for k, v in VEC["constants"].items():
        want = {int(a): b for a, b in v.items()} if isinstance(v, dict) else v
        assert getattr(C, k) == want, k


def test_apply_is_pure_and_attach_replaces():
    c = CASES["notables_risk_macro"]["input"]
    rep = copy.deepcopy(c["report"])
    out = C.apply(rep, c["ctx_input"], c["cfg"])
    assert "context" not in rep and "context" in out
    C.attach(out, c["ctx_input"], c["cfg"])                  # refresh: same bytes
    assert canonical(out) == canonical(C.apply(rep, c["ctx_input"], c["cfg"]))
    C.attach(out, None, c["cfg"])                            # removing the input clears it
    assert "context" not in out and not any("ctx" in r for r in out["ips"]["rows"])


# ------------------------------------------------------------------------------ hard rules

def _with_owner(name: str) -> dict:
    inp = copy.deepcopy(CASES["notables_risk_macro"]["input"]["ctx_input"])
    for r in inp["notables"]["rows"]:
        r["owner"] = name
    return inp


def test_owner_names_never_survive_import_or_build():
    inp, _ = C.validate_input(_with_owner("jdoe.secret"))
    assert {r["owner"] for r in inp["notables"]["rows"]} == {"assigned"}
    c = CASES["notables_risk_macro"]["input"]
    rep = C.apply(c["report"], inp, c["cfg"])
    assert "jdoe.secret" not in canonical(rep) and "jdoe.secret" not in canonical(inp)
    rows = S.notable_rows([{"wp_ip": "203.0.113.150", "lab": json.dumps({"o": "jdoe.secret"})}],
                          "analyst1")
    assert rows[0]["owner"] == "assigned" and "jdoe.secret" not in json.dumps(rows)
    assert C.owner_class("analyst1", "analyst1") == "you"
    assert C.owner_class(" UNASSIGNED ", "analyst1") == "unassigned"
    assert C.owner_of_input("") is None and C.owner_of_input("you") == "you"


def test_no_access_is_never_zero():
    c = CASES["not_available"]
    ctx = run_case(c["input"])["context"]
    line = C.summary_line({"context": ctx})
    assert line == ("Splunk context: notables not_available (no_index), risk not_available "
                    "(no_index), ip_intel not_available (no_lookup); - IPs in notables (- pairs, "
                    "- open), gap - (TI-only -), closed but malicious -, - IPs with ES risk, - on "
                    "ip_intel (- fed)")
    for r in run_case(c["input"])["rows_ctx"].values():
        assert r["nb"] is None and r["risk"] is None and r["ti"] is None
    from webprint.cli import _es_cell
    assert _es_cell({"nb": None}) == "-" and _es_cell(None) == "-"


def test_only_ti_feeds_web031():
    """Notables and risk are display-only: an input with only them feeds nothing."""
    c = CASES["notables_risk_macro"]["input"]
    inp = copy.deepcopy(c["ctx_input"])
    inp["ti"] = {"status": "off", "reason": "disabled"}
    lst, st = C.threat_list(inp, ["192.0.2.10"])
    assert lst == ["192.0.2.10"] and st["fed"] is False


def test_validate_input():
    good = CASES["notables_risk_macro"]["input"]["ctx_input"]
    for bad in (None, [], {"format": "x", "version": 1}, {**good, "version": 2}):
        with pytest.raises(ValueError):
            C.validate_input(bad)
    with pytest.raises(ValueError, match="invalid settings"):
        C.validate_input({**good, "settings": {"chunk": 5}})
    with pytest.raises(ValueError, match="not a list"):
        C.validate_input({**good, "risk": {"status": "ok", "rows": {}}})
    inp, warns = C.validate_input({**good, "settings": {**good["settings"], "owners": ["a"],
                                                        "zzz": 1}})
    assert "owners" not in inp["settings"] and "zzz" not in inp["settings"]
    assert warns == ["setting 'owners' is no longer supported and was dropped",
                     "unknown setting 'zzz' was dropped"]


def test_validate_input_row_cap(monkeypatch):
    good = CASES["notables_risk_macro"]["input"]["ctx_input"]
    monkeypatch.setattr(C, "CTX_INPUT_MAX_ROWS", 1)
    with pytest.raises(ValueError, match="more than 1 rows"):
        C.validate_input(good)


def test_cache_key_and_cacheable():
    inp = CASES["notables_risk_macro"]["input"]["ctx_input"]
    k = C.cache_key("notables", inp)
    assert len(k) == 64 and k == C.cache_key("notables", copy.deepcopy(inp))
    assert k != C.cache_key("risk", inp) and k != C.cache_key("notables", inp, "m")
    other = {**inp, "scope_ips": list(inp["scope_ips"])[:-1]}
    assert k != C.cache_key("notables", other)
    # display settings do not change the searches' rows
    assert k == C.cache_key("notables", {**inp, "settings": {**inp["settings"], "enabled": True}})
    assert not C.cacheable([0, 1000.0], 1000.0 + C.CTX_RECENT_S - 1)
    assert C.cacheable([0, 1000.0], 1000.0 + C.CTX_RECENT_S)
    assert not C.cacheable(None, 1e10)


def test_summary_line_is_counts_only():
    for name, c in CASES.items():
        ctx = run_case(c["input"]).get("context")
        line = C.summary_line({"context": ctx})
        if ctx is None:
            assert line is None
            continue
        assert line.startswith("Splunk context: ")
        for r in (c["input"]["ctx_input"] or {}).get("notables", {}).get("rows") or ():
            assert not r.get("title") or r["title"] not in line


# ------------------------------------------------------------------------------ SPL (5)

def test_spl_vectors_are_current():
    want = json.loads((ROOT / "tests" / "fixtures" / "ir" / "vectors.json").read_text())["context"]
    assert want == json.loads(json.dumps(S.spl_vectors()))


def test_injection_corpus_raises():
    calls = S.spl_vectors()["calls"]
    bad = [c for c in calls if "error" in c]
    assert len(bad) >= 18
    assert any(c["error"] == f"search longer than {S.CTX_SPL_MAX} bytes" for c in bad)
    for c in calls:
        if "ok" in c:
            text = json.dumps(c["ok"])
            assert "delete" not in text and "\u0455" not in text


@pytest.mark.parametrize("value", [
    '1.2.3.4" | delete', "1.2.3.4 ", "01.2.3.4", "1.2.3.4/32", "::FFFF:1.2.3.4", "2001:DB8::1",
    "1.2.3.4`x`", "1.2.3.4\n| delete", "", None, 3, "1.2.3.4]", "[1.2.3.4]", "1.2.3.4:80"])
def test_check_ip_rejects(value):
    with pytest.raises(ValueError):
        S.check_ip(value)


def test_fuzz_only_validated_values_reach_spl():
    import random
    rnd = random.Random(7)
    alphabet = "0123456789abcdef.:/|\"`'[] -\\\n$*()"
    for _ in range(3000):
        s = "".join(rnd.choice(alphabet) for _ in range(rnd.randint(1, 20)))
        try:
            out = S.terms([s])
        except ValueError:
            continue
        assert s == ctx_address(s) and out == f"(TERM({s}*))"
    for _ in range(1000):
        f = "".join(rnd.choice("abcXYZ_09'\"`| ") for _ in range(rnd.randint(1, 10)))
        try:
            S.check_field(f)
        except ValueError:
            continue
        assert C.field_ok(f) and not set(f) & set("'\"`| ")


def test_spl_cap():
    many = ["%d.%d.%d.1" % (11 + i // 65536, i // 256 % 256, i % 256) for i in range(5000)]
    with pytest.raises(ValueError, match="longer than"):
        S.notables_search("raw", ["src"], 1, 2, v4=many)
    assert len(S.notables_search("raw", ["src"], 1, 2, v4=many[:S.CTX_CHUNK_V4]).encode()) \
        <= S.CTX_SPL_MAX


def test_macros_are_webprint_data_only_and_in_sync():
    m = S.macros()
    assert set(m) == {"webprint_ctx_web_ips", "webprint_ctx_extra_ips"}
    for text in m.values():
        for word in ("notable", "ip_intel", "threat_activity", "index=risk"):
            assert word not in text
    conf = (ROOT / "splunk" / "app" / "webprint" / "default" / "macros.conf").read_text()
    assert conf == ir.macros_conf()
    for k in m:
        assert f"[{k}]" in conf


def test_classify_and_plans():
    assert S.classify_job([], False, 401)["reason"] == "session_expired"
    assert S.classify_job([], True, 403)["reason"] == "no_access"
    assert S.macro_plan(["`a` | eval", "`b`", "search index=notable"]) == "prefix_search"
    assert S.macro_plan(["`a` | eval", "`b`", "`c`", "`d`", "index=notable"]) == "single"


# ------------------------------------------------------------------------------ CLI and ir.run

@pytest.fixture(scope="module")
def estate(tmp_path_factory):
    from webprint import synth
    from webprint.cli import main
    d = tmp_path_factory.mktemp("ctx")
    synth.generate(d, seed=7, days=2)
    st = d / "state"
    with contextlib.redirect_stdout(io.StringIO()):
        assert main(["baseline", str(d / "baseline.jsonl"), str(d / "baseline_extras.jsonl"),
                     "--state", str(st), "--config", str(d / "config.json"),
                     "--workers", "1"]) == 0
        assert main(["tune", "--state", str(st), "--apply"]) == 0
    return d


def _detect_report(d: Path, threat_ips: list[str], state: Path) -> dict:
    from webprint.analyst import analyse_all
    from webprint.engine import State, aggs_from_paths, detect
    st = State.load(state)
    st.cfg.workers = 1
    st.cfg.threat_ips = list(threat_ips)
    with aggs_from_paths([d / "live.jsonl", d / "live_extras.jsonl"], st.cfg) as r:
        rep = detect(r, st, detail=False)
    analyse_all(rep, "heuristic", None, campaign_min_keys=st.cfg.campaign_min_keys)
    return rep


def _feed_input(d: Path, state: Path | None = None) -> tuple[dict, str]:
    """The A2 multifeed vector input re-pointed at a live client, scoped to the fed report."""
    from webprint.engine import State
    state = state or d / "state"
    ci = copy.deepcopy(CASES["ti_feed_variant_a2_multifeed"]["input"]["ctx_input"])
    base = _detect_report(d, [], state)
    ip = sorted(r["ip"] for r in base["ips"]["rows"]
                if r["ip"] != "203.0.113.150" and not r.get("anomalies"))[0]
    for e in ci["ti"]["exact"]:
        if e["wp_ip"] == "198.51.100.7":
            e["wp_ip"] = e["wp_lip"] = ip
    static = list(State.load(state).cfg.threat_ips)
    lst, _ = C.threat_list(ci, static)
    assert ip in lst and "203.0.113.150" in lst
    fed = _detect_report(d, lst, state)
    s, _, _ = C.settings_from_dict(ci["settings"])
    ci["scope_ips"] = C.scope(fed, State.load(state).cfg.to_dict(), s)[0]
    return ci, ip


def test_cli_detect_context_input_feeds_this_run_only(estate, tmp_path):
    from webprint.cli import main
    import shutil
    from webprint.engine import State
    d = estate
    state = tmp_path / "state"                  # --learn saves: keep the shared estate intact
    shutil.copytree(d / "state", state)
    before = list(State.load(state).cfg.threat_ips)
    ci, ip = _feed_input(d, state)
    p = tmp_path / "ci.json"
    p.write_text(json.dumps(ci))
    rep_path = tmp_path / "r.json"
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        rc = main(["detect", str(d / "live.jsonl"), str(d / "live_extras.jsonl"), "--state",
                   str(state), "--report", str(rep_path),
                   "--context-input", str(p)])
    assert rc in (0, 2), out.getvalue()[-2000:]                # EXIT_OK / EXIT_FOUND
    rep = json.loads(rep_path.read_text())
    assert rep["context"]["sources"]["ti"]["feed"]["exact"] == 2
    assert any(r["ip"] == ip and r["ctx"]["ti"]["fed"] for r in rep["ips"]["rows"] if "ctx" in r)
    assert any(s.get("kind") == "threat_intel_ip" for a in rep["anomalies"]
               if a["entity"].startswith(f"ip:{ip}") for s in a.get("signals") or ())
    assert "Splunk context: " in out.getvalue()
    # the state keeps the static threat_ips: the feed is run-scoped
    assert State.load(state).cfg.threat_ips == before
    # --learn with --context-input is refused (as the JS engine): the feed would reach the
    # learned profiles and vectors, not only cfg.threat_ips (review F6)
    saved = sorted((q.relative_to(state), q.read_bytes()) for q in state.rglob("*") if q.is_file())
    err = io.StringIO()
    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err):
        assert main(["detect", str(d / "live.jsonl"), str(d / "live_extras.jsonl"), "--state",
                     str(state), "--learn", "--context-input", str(p)]) == 64
    assert "never learns" in err.getvalue()
    assert sorted((q.relative_to(state), q.read_bytes())
                  for q in state.rglob("*") if q.is_file()) == saved
    # an input fetched for another report is refused (EXIT_USAGE)
    p.write_text(json.dumps({**ci, "scope_ips": ci["scope_ips"][1:]}))
    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
        assert main(["detect", str(d / "live.jsonl"), "--state", str(state),
                     "--report", str(tmp_path / "r2.json"), "--context-input", str(p)]) == 64
    p.write_text("{}")
    with contextlib.redirect_stderr(io.StringIO()):
        assert main(["detect", str(d / "live.jsonl"), "--state", str(state),
                     "--context-input", str(p)]) == 64


def test_context_module_cli(estate, tmp_path, capsys):
    ci, _ = _feed_input(estate)
    p = tmp_path / "ci.json"
    p.write_text(json.dumps(ci))
    assert C.main(["check", str(p)]) == 0
    assert json.loads(capsys.readouterr().out)["ti_exact"] == 4
    assert C.main(["threat-list", str(p)]) == 0
    assert "203.0.113.150" in capsys.readouterr().out.split()
    assert C.main(["spl", str(p)]) == 0
    text = capsys.readouterr().out
    assert "# ti prepass" in text and "`webprint_ctx_web_ips`" in text
    c = CASES["notables_risk_macro"]["input"]
    rp, ip_ = tmp_path / "rep.json", tmp_path / "in.json"
    rp.write_text(json.dumps(c["report"]))
    ip_.write_text(json.dumps(c["ctx_input"]))
    cfgp = tmp_path / "cfg.json"
    cfgp.write_text(json.dumps(c["cfg"]))
    assert C.main(["build", str(rp), str(ip_), "--config", str(cfgp),
                   "--out", str(tmp_path / "o.json")]) == 0
    assert capsys.readouterr().out.startswith("Splunk context: ")
    assert canonical(json.loads((tmp_path / "o.json").read_text())) == \
        canonical(C.apply(c["report"], c["ctx_input"], c["cfg"]))


def test_ir_run_context_input(estate, tmp_path):
    """ir.run feeds the guarded entries to the detect run only and attaches report.context
    after the analyst; the state it saves keeps the static threat_ips; learn is refused."""
    from webprint.engine import State
    d = estate
    ci, ip = _feed_input(d)
    b, bx = tmp_path / "b.wpir.csv", tmp_path / "bx.wpir.csv"
    lv, lx = tmp_path / "l.wpir.csv", tmp_path / "lx.wpir.csv"
    ir.project_files([d / "baseline.jsonl", d / "baseline_extras.jsonl"], b, bx)
    ir.project_files([d / "live.jsonl", d / "live_extras.jsonl"], lv, lx)
    cfg = json.loads((d / "config.json").read_text())
    sdir = tmp_path / "st"
    with pytest.raises(ValueError, match="never learns"):        # as the JS engine (F6)
        ir.run(cfg=cfg, baseline=[b, bx], live=[lv, lx], state_dir=sdir, learn=True,
               context_input=C.validate_input(ci)[0])
    res = ir.run(cfg=cfg, baseline=[b, bx], live=[lv, lx], state_dir=sdir,
                 context_input=C.validate_input(ci)[0])
    rep = res["report"]
    assert rep["context"]["sources"]["ti"]["feed"]["exact"] == 2
    assert any(r["ip"] == ip and r["ctx"]["ti"]["fed"] for r in rep["ips"]["rows"] if "ctx" in r)
    assert State.load(sdir).cfg.threat_ips == list(cfg.get("threat_ips") or [])
    plain = ir.run(cfg=cfg, baseline=[b, bx], live=[lv, lx])["report"]
    assert "context" not in plain and not any("ctx" in r for r in plain["ips"]["rows"])


def test_prepass_split_guard_cap_counts_guard_rows_only():
    """Review F2: exact hits in the ranges' buckets do not take guard-only slots; the guard is
    cut only past 50,000 wp_pri 3 rows, or when a hit priority was cut (X12)."""
    def hit(i):
        return {"wp_pri": "0", "wp_g": "1", "wp_ip": f"198.51.{i >> 8}.{i & 255}",
                "wp_total": "60000", "n": "1", "roles": "client", "wp_r": []}

    def g(i):
        return {"wp_pri": "3", "wp_g": "1", "wp_ip": f"203.{i >> 16}.{(i >> 8) & 255}.{i & 255}",
                "n": "1"}

    def rows(nh, ng):
        return [hit(i) for i in range(nh)] + [g(i) for i in range(ng)]
    a = S.prepass_split(rows(2000, 50000), "C")
    assert (len(a["guard"]["rows"]), a["guard"]["truncated"],
            sum(r["wp_ip"].startswith("203.") for r in a["guard"]["rows"])) == (52000, False, 50000)
    assert S.prepass_split(rows(2000, 50001), "C")["guard"]["truncated"] is True
    b = S.prepass_split(rows(20001, 10), "C")
    assert (b["guard"]["truncated"], b["truncated"]["exact"], len(b["exact"])) == (True, True, 20000)
    assert S.prepass_split(rows(5, 5), "C")["guard"]["truncated"] is False


def test_validate_input_rebuilds_from_known_keys():
    """Review CTX-SEC-2 and F7: unknown keys (where an owner name could hide) are dropped, flags
    must be booleans, rows must be objects, integral floats read as ints (as JS reads them).
    The JS engine is checked on the same cases (ir vectors "context"."validate_input")."""
    for inp, want in S.spl_vectors()["validate_input"]:
        try:
            got = C.validate_input(json.loads(json.dumps(inp)))[0]
        except ValueError as e:
            got = {"error": str(e)}
        assert got == want
        assert "alice" not in json.dumps(got)
    ok = S.spl_vectors()["validate_input"][0][1]
    assert ok["ti"]["exact"][0]["n"] == 800 and type(ok["ti"]["exact"][0]["n"]) is int
    assert ok["notables"]["rows"] == [{"wp_ip": "198.51.100.7", "wp_rule": "R", "owner": "assigned",
                                       "n": "1", "hours": ["1"]}, {"wp_ip": "198.51.100.8"}]
    # every frozen vector input is already in the 6.6 shape: validation changes nothing
    for c in CASES.values():
        ci = c["input"].get("ctx_input")
        if ci and c["name"] != "scope_mismatch":
            v = C.validate_input(copy.deepcopy(ci))[0]
            assert canonical(C.apply(c["input"]["report"], v, c["input"]["cfg"])) == \
                canonical(C.apply(c["input"]["report"], ci, c["input"]["cfg"])), c["name"]


def test_validate_input_feed_flags_and_floats_agree_with_js(tmp_path):
    """Review F7: guard.truncated as [] is refused (it was falsy in Python, truthy in JS);
    "n": 800.0 and "lookback_days": 90.0 read as the ints JS sees; NaN is not JSON."""
    ci = copy.deepcopy(CASES["ti_feed_cidr_variant_c"]["input"]["ctx_input"])
    bad = copy.deepcopy(ci)
    bad["ti"]["guard"] = {"rows": [], "truncated": []}
    with pytest.raises(ValueError, match="ti.guard.truncated is not true or false"):
        C.validate_input(bad)
    fl = json.loads(json.dumps(ci))
    fl["settings"]["lookback_days"] = 90.0
    for r in fl["ti"]["exact"]:
        if isinstance(r.get("n"), str) and r["n"].isdigit():
            r["n"] = float(r["n"])
    v = C.validate_input(fl)[0]
    assert C.threat_list(v, [])[0] == C.threat_list(C.validate_input(ci)[0], [])[0]
    p = tmp_path / "nan.json"
    p.write_text(json.dumps(ci).replace('"fetched_at": ', '"fetched_at": NaN, "x": ', 1))
    with pytest.raises(ValueError, match="not JSON"):
        C.load_input(p)
    # a list where an address belongs is not one (it crashed the Python build)
    lst = copy.deepcopy(CASES["notables_risk_macro"]["input"])
    lst["ctx_input"]["notables"]["rows"][0]["wp_ip"] = ["198.51.100.7"]
    lst["ctx_input"]["risk"]["rows"][0]["wp_ip"] = ["198.51.100.7"]
    C.apply(lst["report"], C.validate_input(lst["ctx_input"])[0], lst["cfg"])
