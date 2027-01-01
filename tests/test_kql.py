"""KQL hunting export (design 0.1.7 section 8; review R10, R12, R13, R43).

The validators (accept and reject tables), the string escape, the time grammar, the golden
texts of the default demo and of the synthetic AGW scenario, a minimal KQL token checker run on
every generated query, the R12 exclusions, and the hostile-report property test: every string
of a report replaced by text with newlines, quotes, '|', '//', 'let', ';' and Unicode line
separators must never change the structure of the output. Every value is synthetic.

Regenerate the golden texts after an intended change with ``python -m tests.test_kql``.
"""
from __future__ import annotations

import copy
import gzip
import json
import random
import re
import sys
from pathlib import Path

import pytest

from webprint import kql

ROOT = Path(__file__).resolve().parent.parent
GOLD = ROOT / "tests" / "fixtures" / "kql"
DEMO = ROOT / "docs" / "demo" / "data" / "report.py.json.gz"


# ------------------------------------------------------------------------- validators

@pytest.mark.parametrize("x,want", [
    ("203.0.113.7", "203.0.113.7"), ("2001:DB8::1", "2001:db8::1"),
    ("2001:0db8:0000:0000:0000:0000:0000:0001", "2001:db8::1"),
    ("::ffff:192.0.2.1", None), ("::ffff:c000:201", None),          # IPv4-mapped (R13)
    ("203.0.113.07", None),                                          # leading zero
    ("fe80::1%eth0", None),                                          # scope id
    ("203.0.113.7/32", None), ("203.0.113.0/24", None),              # a CIDR as an address
    ("203.0.113.7\n", None), ("203.0.113.7\r\n", None), ("203.0.113.7\u2028", None),
    ("203.0.113.7\u0085", None), ("\uff12\uff10\uff13.0.113.7", None), (" 203.0.113.7", None),
    ('203.0.113.7"); drop', None), (None, None), (3232235777, None),
])
def test_kql_ip(x, want):
    if want is None:
        with pytest.raises(ValueError):
            kql.kql_ip(x)
    else:
        assert kql.kql_ip(x) == want


@pytest.mark.parametrize("x,want", [
    ("203.0.113.0/24", "203.0.113.0/24"), ("2001:DB8::/48", "2001:db8::/48"),
    ("203.0.113.7/24", None), ("203.0.113.7", None), ("203.0.113.0/24\n", None),
    ("203.0.113.0/33", None),
])
def test_kql_cidr(x, want):
    if want is None:
        with pytest.raises(ValueError):
            kql.kql_cidr(x)
    else:
        assert kql.kql_cidr(x) == want


@pytest.mark.parametrize("x,ok", [
    ("i314", True), ("i12", True), ("i1234567", True), ("i1", False), ("i12345678", False),
    ("I314", False), ("i314\n", False), ("i314\r\n", False), ("i314\u2028", False),
    ("i314\u0085", False), ("i\uff13\uff11\uff14", False), ("i3\u0661\u0664", False),
    ("i386", False), ("i32", False), ("x314", False), ("", False), (None, False),
])
def test_kql_worker(x, ok):
    if ok:
        assert kql.kql_worker(x) == x
    else:
        with pytest.raises(ValueError):
            kql.kql_worker(x)


@pytest.mark.parametrize("x,ok", [
    ("artx_1a2b3c4d", True), ("artex_drop_3", True), ("artex-relay", True),
    ("pentest-canary-run", True), ("a" * 40, True), ("a" * 41, False), ("ar", False),
    ("Artex_drop", False), ("artex\n", False), ("\u017fartex", False), ("artex\u212a", False),
    ("art\u0131x", False), ("-artex", False), ("artex drop", False), ('artex"x', False),
    ("h:0a1b2c3d", False), ("~artx_<hex8>", False),
])
def test_kql_token(x, ok):
    if ok:
        assert kql.kql_token(x) == x
    else:
        with pytest.raises(ValueError):
            kql.kql_token(x)


def test_kql_str_escapes_and_refuses():
    assert kql.kql_str('a"b\\c') == '"a\\"b\\\\c"'
    assert kql.kql_str("") == '""'
    for bad in ("a\nb", "a\rb", "a\tb", "a\u2028b", "a\u0085b", "\u00e9", "\x7f", None, 3):
        with pytest.raises(ValueError):
            kql.kql_str(bad)
    assert kql.kql_list([]) == "dynamic([])"
    big = [f"i{n}" for n in range(100, 1150)]
    lit = kql.kql_list(big)
    assert lit.startswith("array_concat(dynamic([") and lit.count("dynamic([") == 3


def test_verbatim_only_takes_constants():
    assert kql.verbatim('a"b') == '@"a""b"'
    with pytest.raises(ValueError):
        kql.verbatim("a\nb")


@pytest.mark.parametrize("t,want", [
    (946684800, "datetime(2000-01-01T00:00:00Z)"), (1794687707.9, "datetime(2026-11-14T20:21:47Z)"),
    (4102444799, "datetime(2099-12-31T23:59:59Z)"), (951782400, "datetime(2000-02-29T00:00:00Z)"),
    (946684799, None), (4102444800, None), (float("nan"), None), (float("inf"), None),
    (True, None), ("1794687707", None),
])
def test_kql_time(t, want):
    if want is None:
        with pytest.raises(ValueError):
            kql.kql_time(t)
    else:
        assert kql.kql_time(t) == want


def test_iso_round_trip():
    rnd = random.Random(5)
    for _ in range(2000):
        t = rnd.randrange(kql.T_MIN, kql.T_MAX)
        assert kql.parse_iso(kql.iso(t)) == t
    for bad in ("2026-02-31T00:00:00Z", "2026-11-15T02:01:01Z\n", "2026-11-15 02:01:01Z",
                "2026-11-15T24:00:00Z", "1999-12-31T23:59:59Z", None):
        with pytest.raises(ValueError):
            kql.parse_iso(bad)


def test_options():
    assert kql.parse_what("names,hifi") == ("hifi", "names")
    assert kql.parse_what("all") == kql.WHATS
    assert kql.parse_tables("web,dns") == ("agw", "afd", "apim", "app", "dns")
    for bad in ("x", "", ",", "hifi;names"):
        with pytest.raises(ValueError):
            kql.parse_what(bad)
    with pytest.raises(ValueError):
        kql.parse_tables("web,nope")
    with pytest.raises(ValueError):
        kql.build({}, {"lookback": "1d"})
    with pytest.raises(ValueError):
        kql.build({}, {"max_ips": 0})


# ------------------------------------------------------------------------- the KQL checker

_CONST_STRINGS = None


def _const_strings() -> set:
    """Every normal string literal written by the constant templates."""
    global _CONST_STRINGS
    if _CONST_STRINGS is None:
        out: set = set()
        for t in kql.TABLES:
            for k in ("src", "txt", "by", "extra", "ip_sum", "ip_by", "ext", "pre"):
                for m in re.finditer(r'(?<!@)"((?:[^"\\]|\\.)*)"', t.get(k) or ""):
                    out.add(m.group(1))
            for x in t["ip"] or ():
                for m in re.finditer(r'(?<!@)"((?:[^"\\]|\\.)*)"', x):
                    out.add(m.group(1))
        _CONST_STRINGS = out
    return _CONST_STRINGS


_VERBATIM_OK = None


def _verbatim_ok() -> set:
    global _VERBATIM_OK
    if _VERBATIM_OK is None:
        ok = set(kql.REGEX.values()) | {r"\1\1"}
        classes = [c for c, _ in kql.CLASS_RE]
        # every non-empty selection of the fixed class table, in table order
        for mask in range(1, 1 << len(classes)):
            sel = [kql.CLASS_RE[i][1] for i in range(len(classes)) if mask >> i & 1]
            ok.add("^(?:" + "|".join(sel) + ")$")
        _VERBATIM_OK = ok
    return _VERBATIM_OK


def check_kql(text: str) -> int:
    """A minimal token checker: ASCII only; comments are whole lines; brackets and quotes
    balance per query; every verbatim string is a constant regex; every normal string literal
    is a validated value or a template constant. Returns the number of queries."""
    assert text.isascii()
    assert "\r" not in text and "\t" not in text
    n = 0
    for block in text.rstrip("\n").split("\n\n"):
        lines = block.split("\n")
        body = [ln for ln in lines if not ln.startswith("//")]
        for ln in lines:
            if ln.startswith("//"):
                assert "\n" not in ln
        if not body:
            continue
        n += 1
        q = "\n".join(body)
        assert body[0].startswith("let ") or re.match(r"[A-Za-z]+$", body[0]), body[0]
        depth = {"(": 0, "[": 0}
        i = 0
        while i < len(q):
            c = q[i]
            if q.startswith('@"', i):
                j = i + 2
                buf = []
                while True:
                    if q[j] == '"' and q[j + 1:j + 2] == '"':
                        buf.append('"')
                        j += 2
                    elif q[j] == '"':
                        break
                    else:
                        assert q[j] != "\n"
                        buf.append(q[j])
                        j += 1
                assert "".join(buf) in _verbatim_ok(), "".join(buf)
                i = j + 1
                continue
            if c == '"':
                j = i + 1
                buf = []
                while q[j] != '"':
                    assert q[j] != "\n"
                    if q[j] == "\\":
                        buf.append(q[j + 1])
                        j += 2
                    else:
                        buf.append(q[j])
                        j += 1
                s = "".join(buf)
                assert (s in _const_strings() or kql._RE_IP.fullmatch(s)
                        or kql._RE_WORKER_ID.fullmatch(s) or kql._RE_TOKEN.fullmatch(s)), s
                i = j + 1
                continue
            if c in "([":
                depth[c] += 1
            elif c == ")":
                depth["("] -= 1
                assert depth["("] >= 0
            elif c == "]":
                depth["["] -= 1
                assert depth["["] >= 0
            i += 1
        assert depth == {"(": 0, "[": 0}, q
        for ln in body[1:]:
            assert ln.startswith("| ") or ln.startswith("let ") or re.match(r"[A-Za-z]+$", ln), ln
    return n


# ------------------------------------------------------------------------- goldens

def _load(p: Path) -> dict:
    op = gzip.open if p.name.endswith(".gz") else open
    with op(p, "rt", encoding="utf-8") as fp:
        return json.load(fp)


def _scenario_report(d: Path) -> tuple[dict, Path]:
    from webprint.cli import main
    assert main(["synth", "--scenario", "agw-artex", "--out", str(d)]) == 0
    st = str(d / "state")
    assert main(["baseline", str(d / "baseline.jsonl"), "--state", st,
                 "--config", str(d / "config.json")]) == 0
    main(["detect", str(d / "live.jsonl"), str(d / "extras.jsonl"), "--state", st,
          "--report", str(d / "live.report.json"), "--detail",
          "--kql", str(d / "live.webprint.kql")])
    return json.loads((d / "live.report.json").read_text()), d / "live.webprint.kql"


@pytest.fixture(scope="module")
def scenario(tmp_path_factory):
    return _scenario_report(tmp_path_factory.mktemp("kql"))


def golden_texts(scenario_report: dict) -> dict:
    return {"demo.kql": kql.export(_load(DEMO), {"run": "report"}),
            "agw_artex.kql": kql.export(scenario_report, {"run": "live"})}


def test_golden_demo():
    want = (GOLD / "demo.kql").read_text()
    got = kql.export(_load(DEMO), {"run": "report"})
    assert got == want, "regenerate with python -m tests.test_kql"
    assert check_kql(got) == int(re.search(r"// queries: ([0-9]+);", got).group(1))
    # the default demo has no ARTEX marks (R44): no known worker or name lists
    assert "// ==== Worker IDs: 0 shown ====" in got
    assert 'let wp_names = dynamic([]);' in got


def test_golden_agw_scenario(scenario):
    report, kfile = scenario
    want = (GOLD / "agw_artex.kql").read_text()
    got = kql.export(report, {"run": "live"})
    assert got == want, "regenerate with python -m tests.test_kql"
    assert kfile.read_text() == got                              # detect --kql
    assert check_kql(got) == int(re.search(r"// queries: ([0-9]+);", got).group(1))
    exp = json.loads((kfile.parent / "expected.json").read_text())
    assert f'let wp_workers = dynamic({json.dumps(sorted(exp["workers"]))});' in got
    assert '"203.0.113.77"' in got
    names = re.search(r"^let wp_names = (.*);$", got, re.M).group(1)
    assert '"artx_' in names and '"artex_drop_' in names
    assert '"artex"' not in names                       # bare keyword (R26)
    assert "pentest" not in names                       # the authorised tester (R12)


def test_cli_kql(tmp_path, scenario, capsys):
    from webprint.cli import main
    report, kfile = scenario
    rp = kfile.parent / "live.report.json"
    out = tmp_path / "x.kql"
    assert main(["kql", "--report", str(rp), "--what", "threats,names", "--tables", "web",
                 "--lookback", "7d", "--max-ips", "2", "--out", str(out)]) == 0
    text = out.read_text()
    assert text == kql.export(report, {"run": "live", "what": "threats,names", "tables": "web",
                                       "lookback": "7d", "max_ips": 2})
    assert "(+2 over --max-ips)" in text and "DeviceProcessEvents" not in text
    assert "datetime(2026-11-08T02:01:01Z) .. datetime(2026-11-16T02:01:01Z)" in text
    err = capsys.readouterr().err
    assert re.search(r"KQL file with [0-9]+ queries written to", err)
    assert "203.0.113" not in err                              # counts only
    assert main(["kql", "--report", str(rp), "--what", "nope"]) == 64
    assert main(["kql", "--report", str(rp), "--max-ips", "0"]) == 64
    assert main(["kql", "--report", str(tmp_path / "missing.json")]) == 64


# ------------------------------------------------------------------------- R12 exclusions

def _rep(rows, artex=None):
    return {"window": {"start": "2026-11-14T20:10:00Z", "end": "2026-11-15T02:01:01Z"},
            "anomalies": [], "ips": {"rows": rows}, "artex": artex or {}}


def _row(ip, tier="high", **kw):
    return {"ip": ip, "max_risk": 8, "requests": 10, "classify": {"attack_tier_max": tier}, **kw}


def test_excluded_addresses_never_enter_an_ip_list():
    rows = [_row("203.0.113.1"), _row("203.0.113.2", cisa={"authorized": True}),
            _row("203.0.113.3", allowlist={"net": "203.0.113.3/32", "conflict": ["cisa"]}),
            _row("203.0.113.4"), _row("203.0.113.5", tier="low"), _row("2001:db8::5")]
    artex = {"names": {"tokens": [], "authorized": [
        {"class": "pentest-N", "literals": ["pentest-1"], "ips": ["203.0.113.4"],
         "authorized": "cisa"}]}}
    sel = kql.select(_rep(rows, artex), {"what": "threats"})
    assert [x[0] for x in sel["threats"]] == ["203.0.113.1", "2001:db8::5"]
    text = kql.export(_rep(rows, artex), {"what": "threats"})
    for ip in ("203.0.113.2", "203.0.113.3", "203.0.113.4", "203.0.113.5"):
        assert ip not in text
    assert 'let wp_ip6 = dynamic(["2001:db8::5"]);' in text
    assert "ipv6_is_in_any_range(wp_ip, wp_ip6)" in text


def test_threat_order_and_detection_comment():
    rows = [_row("203.0.113.9", tier="medium"), _row("203.0.113.10", max_risk=None),
            _row("203.0.113.8"), _row("203.0.113.7", max_risk=9)]
    an = [{"kind": "ip", "entity": "ip:203.0.113.7", "signals": [
        {"kind": "x", "severity": 2, "catalogue": ["WEB-010", "WAF-001", "bad id\n"]}]}]
    r = _rep(rows)
    r["anomalies"] = an
    sel = kql.select(r, {"what": "threats"})
    assert [x[0] for x in sel["threats"]] == ["203.0.113.7", "203.0.113.8", "203.0.113.10",
                                              "203.0.113.9"]
    assert sel["threats"][0][3] == ["WAF-001", "WEB-010"] and sel["stats"]["refused"] == 1
    text = kql.export(r, {"what": "threats"})
    assert "// 203.0.113.7: attack tier high, max risk 9; detections WAF-001, WEB-010" in text


def test_workers_and_names_selection():
    artex = {"workers": [{"id": "i314"}, {"id": "i322", "allowlisted": True},
                         {"id": "i329", "authorized": "cisa"}, {"id": "i386"}],
             "names": {"tokens": [
                 {"class": "artx_<hex8>", "literals": ["artx_1a2b3c4d"]},
                 {"class": "artex_drop_N", "literals": ["artex_drop_3", "artex"]},
                 {"class": "~artx_<hex8>", "literals": []},
                 {"class": "artex_N", "literals": ["h:0a1b2c3d"], "allowlisted": True}],
                 "authorized": [], "benign": []}}
    sel = kql.select(_rep([], artex))
    assert sel["workers"] == ["i314"]
    assert sel["names"] == ["artex_drop_3", "artx_1a2b3c4d"]       # no bare keyword (R26)
    assert sel["classes"] == ["artx_<hex8>"]
    assert sel["stats"]["classes_skipped"] == 2 and sel["stats"]["refused"] == 1
    text = kql.export(_rep([], artex), {"what": "names", "tables": "agw"})
    assert 'let wp_class_re = @"^(?:artx_[0-9a-f]{8})$";' in text
    assert "artex_drop_N" not in text                               # class text never written


# ------------------------------------------------------------------------- the regexes

def _kql_extract_workers(text: str) -> list:
    """The worker hunt's extraction (replace_regex doubling + extract_all), emulated."""
    low = text.lower()
    doubled = re.sub(kql.REGEX["wp_bnd_re"], r"\1\1", low)
    return [m.group(1) for m in re.finditer(kql.REGEX["wp_worker_re"], doubled)]


@pytest.mark.parametrize("text", [
    "/app/data/tasks/7/i314/out.txt", "/i314/i322/x", "x=i314&y=i322", "C:\\temp\\i329.log",
    "i314", "/item/i48213", "/a/i3141592653/b", "ri314", "/x/i31_i322-", "'i314'", "\"i322\"",
])
def test_worker_regex_matches_the_engine_grammar(text):
    from webprint import marks
    want = sorted(w for w, _, _ in marks._scan(text)[0])
    got = sorted(set(x for x in _kql_extract_workers(text) if x not in kql.EXCLUDED_IDS))
    assert got == want


@pytest.mark.parametrize("text,toks", [
    ("startexperiencesapp", []),                      # R12: no non-alphanumeric before 'artex'
    ("c:\\windows\\systemapps\\microsoft.windows.startexperiencesapp_cw5n1h2txyewy", []),
    ("/x?q=artx_1a2b3c4d", ["artx_1a2b3c4d"]), ("drop table artex_drop_3;", ["artex_drop_3"]),
    ("artx9f2e", []), ("artexpert", []), ("vps.artex-relay.test", ["artex-relay"]),
    ("pentest-canary-run", ["pentest-canary-run"]),
])
def test_name_regex(text, toks):
    assert [m.group(1) for m in re.finditer(kql.REGEX["wp_tok_re"], text)] == toks
    if toks:                                           # the prefilter is a superset
        assert re.search(kql.REGEX["wp_name_re"], text)


def test_regexes_are_ascii_re2_subset():
    """R15: ASCII only; no lookaround, backreference, \\b, \\s or \\w (RE2 has no lookaround)."""
    for src in list(kql.REGEX.values()) + [r for _, r in kql.CLASS_RE]:
        assert src.isascii()
        for bad in ("(?=", "(?!", "(?<", "\\b", "\\s", "\\w", "\\d"):
            assert bad not in src, (src, bad)


# ------------------------------------------------------------------------- hostile reports

HOSTILE = ('"\n// x', "\u2028let wp_ip4 = dynamic([]);", "|take 1", '\\"; drop', "\u0085;",
           "//", "\r\n| where 1==1", "\u00e9\x00", "') or true //")


def _poison(x, rnd: random.Random, mode: str):
    if isinstance(x, dict):
        return {k: _poison(v, rnd, mode) for k, v in x.items()}
    if isinstance(x, list):
        return [_poison(v, rnd, mode) for v in x]
    if isinstance(x, str):
        h = rnd.choice(HOSTILE)
        if mode == "suffix":
            return x + h
        if mode == "prefix":
            return h + x
        return x if rnd.random() < 0.5 else x + h        # mixed: valid values stay
    return x


@pytest.mark.parametrize("mode,seed", [("suffix", 1), ("prefix", 2), ("mixed", 3),
                                       ("mixed", 4), ("mixed", 5)])
def test_hostile_report_property(scenario, mode, seed):
    report, _ = scenario
    rnd = random.Random(seed)
    bad = _poison(copy.deepcopy(report), rnd, mode)
    text, counts = kql.build(bad, {"run": rnd.choice(HOSTILE)})
    n = check_kql(text)
    assert n == counts["queries"]
    for h in HOSTILE:
        core = h.strip()
        if len(core) > 3 and core not in ("//",):
            assert core not in text.replace("// ", ""), core
    # each comment line is a fixed header / note / title or a validated threat line
    fixed = set(kql.HEADER) | set(kql.NOTES) | set(kql.EMPTY.values())
    for ln in text.split("\n"):
        if not ln.startswith("//") or ln in fixed:
            continue
        assert re.fullmatch(
            r"// (run: [A-Za-z0-9_.:\-]+; window: .*|queries: .*|==== .* ====|---- .* ----|"
            r"[0-9a-f:.]+: attack tier (high|medium)(, max risk -?[0-9]+)?; detections "
            r"(none|[A-Z]{2,5}-[0-9]{3}(, [A-Z]{2,5}-[0-9]{3})*)( \(\+[0-9]+ more\))?)", ln), ln


def test_hostile_vectors_case():
    v = kql.vectors()
    case = next(c for c in v["exports"] if c["name"] == "hostile")
    check_kql(case["text"])
    assert "// x" not in case["text"].replace("// ", "")
    assert case["counts"]["refused"] >= 2


def test_vectors_are_current():
    p = ROOT / "splunk/ui/src/engine/generated/kql_vectors.json"
    assert json.loads(p.read_text()) == json.loads(json.dumps(kql.vectors())), \
        "regenerate with python -m webprint.jsexport"


def test_kql_is_descriptive_only():
    """KQL export reads the report; no engine module imports it (scores never depend on it)."""
    for p in (ROOT / "webprint").glob("*.py"):
        if p.name in ("kql.py", "cli.py", "jsexport.py"):
            continue
        src = p.read_text()
        assert "import kql" not in src and "from .kql" not in src, p.name


if __name__ == "__main__":          # regenerate the golden texts
    import tempfile
    with tempfile.TemporaryDirectory() as td:
        rep, _ = _scenario_report(Path(td) / "s")
        GOLD.mkdir(parents=True, exist_ok=True)
        for name, text in golden_texts(rep).items():
            (GOLD / name).write_text(text)
            print(GOLD / name, file=sys.stderr)


def test_worker_ids_option_limits_the_worker_hunt():
    """Review: "KQL for these workers" follows the Workers view's filter (worker_ids)."""
    from webprint import kql
    rep = kql._vector_report()
    assert kql.select(rep, {"what": "workers", "worker_ids": ["i314"]})["workers"] == ["i314"]
    assert kql.select(rep, {"what": "workers", "worker_ids": []})["workers"] == []
    assert kql.select(rep, {"what": "workers"})["workers"] == ["i314", "i322"]
    # an ID not shown in the report never enters, whatever the list says
    assert kql.select(rep, {"what": "workers", "worker_ids": ["i999"]})["workers"] == []
