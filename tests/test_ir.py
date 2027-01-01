"""The IR between Splunk and the engines (splunk/DESIGN.md sections 4, 5 and 16.2).

* the IR tables match the parser and the extra-source parsers;
* every record of the fixtures and of the synthetic estate parses to the same item, with the
  same counters, raw and through project → CSV → row_to_record;
* `webprint` on the raw synthetic estate and `ir.run` on its IR give byte-identical reports and
  identical saved states, with 1 and 3 workers;
* the generated files (macros.conf, ir_schema.json, the fixture IR) are current;
* `canonical` follows section 5.3.

The report-level tests share module fixtures (about a minute each); the rest are fast.
"""
from __future__ import annotations

import csv
import gzip
import io
import json
import re
from collections import Counter
from pathlib import Path

import pytest

from webprint import cisa, ir, jsonio, parser
from webprint.config import Config

ROOT = Path(__file__).resolve().parent.parent
FIX = Path(__file__).parent / "fixtures"
ODD = FIX / "ir" / "odd_records.json"
MACROS = ROOT / "splunk" / "app" / "webprint" / "default" / "macros.conf"
SCHEMA = ROOT / "splunk" / "ui" / "src" / "engine" / "ir_schema.json"
SKIPPED_ONLY = {"records", "skipped_category", "string_properties"}   # ir.KNOWN_DIFFERENCES


def _cfg(**kw) -> Config:
    c = Config(**kw)
    return c


def _roundtrip(rec: dict) -> dict | None:
    """project → one CSV line → csv reader → row_to_record."""
    row = ir.project_record(rec)
    if row is None:
        return None
    line = ir.format_row(row)
    back = next(csv.reader(io.StringIO(line, newline="")))
    assert back == row
    return ir.row_to_record(back)


def _compare_records(recs, cfg: Config, keep: bool = False) -> tuple[Counter, Counter, list]:
    sr, si = Counter(), Counter()
    diffs = []
    for rec in recs:
        a = parser.parse_record(rec, cfg, sr, keep=keep)
        r2 = _roundtrip(rec)
        b = parser.parse_record(r2, cfg, si, keep=keep) if r2 is not None else None
        if a != b:
            diffs.append((rec, a, b))
    return sr, si, diffs


def _stats_delta(sr: Counter, si: Counter) -> dict:
    return {k: sr[k] - si[k] for k in set(sr) | set(si) if sr[k] != si[k]}


# ------------------------------------------------------------------------------- tables

def test_web_fields_are_the_parsers():
    assert ir.WEB_FIELDS == parser._FIELDS
    assert all(len(f) <= ir.IOC_SLOT for f in ir.WEB_FIELDS.values())
    # f29 (IR 3) is the CISA indicator slot of every category, after the widest web row
    assert max(len(f) for f in ir.WEB_FIELDS.values()) == ir.IOC_SLOT == ir.NSLOTS - 1
    for cat, types in ir.WEB_TYPES.items():
        assert set(types) <= set(ir.WEB_FIELDS[cat])


def test_extra_slots_cover_every_key_extras_reads():
    """Every literal key extras.py reads from a record or its properties is a slot of the
    source whose parser reads it."""
    src = (ROOT / "webprint" / "extras.py").read_text(encoding="utf-8")
    funcs = {"mde_proc": "_mde", "kv": "_kv", "aad_audit": "_audit", "aad_signin": "_signin",
             "graph": "_graph"}
    time_keys = {(x.level, x.name) for x in ir.TIME_SLOTS}
    for source, fn in funcs.items():
        body = src.split(f"\ndef {fn}(", 1)[1].split("\ndef ", 1)[0]
        props = set(re.findall(r'_get\(props, low, ((?:"[^"]+"(?:, )?)+)\)', body))
        names = {n for grp in props for n in re.findall(r'"([^"]+)"', grp)}
        recs = set(re.findall(r'rec\.get\("([^"]+)"\)', body))
        have_p = {s for x in ir.EXTRA_SLOTS[source] if x.level == "p" for s in x.spellings}
        have_r = {s for x in ir.EXTRA_SLOTS[source] if x.level == "r" for s in x.spellings}
        assert names <= have_p, (source, names - have_p)
        assert recs <= have_r, (source, recs - have_r)
        assert time_keys <= {(x.level, x.name) for x in ir.EXTRA_SLOTS[source]}
        assert len(ir.EXTRA_SLOTS[source]) <= ir.NSLOTS
    # extras._time's candidates, in its order
    tsrc = src.split("\ndef _time(", 1)[1].split("\ndef ", 1)[0]
    order = re.findall(r'"([A-Za-z]+)"', tsrc)
    assert [x.name for x in ir.TIME_SLOTS] == order


def test_spl_prefilter_lists_are_the_configs():
    from webprint.config import APP_CRED_OPS, KV_READ_OPS, PRIV_OPS
    assert set(ir._KV_READ_LOWER) == {x.lower() for x in KV_READ_OPS}
    assert set(ir._AUDIT_LOWER) == ({x.lower().replace("\u2013", "-") for x in APP_CRED_OPS}
                                    | {x.lower() for x in PRIV_OPS})


def test_drop_stubs_are_rejected_with_their_counter():
    cfg = _cfg()
    for key, stub in ir.DROP_STUBS.items():
        st = Counter()
        assert parser.parse_record(dict(stub), cfg, st) is None
        assert st == Counter({"records": 1, key: 1}), (key, st)
    cfg = _cfg(extra_categories=[])
    for key, stub in ir.DROP_STUBS.items():
        st = Counter()
        parser.parse_record(dict(stub), cfg, st)
        assert st == Counter({"records": 1, "skipped_category": 1})


# -------------------------------------------------------------------------------- cells

@pytest.mark.parametrize("v,text", [
    (None, ""), ("", ""), ("a,b", "a,b"), (True, "True"), (False, "False"), (0, "0"),
    (-5, "-5"), (2.0, "2"), (-0.0, "-0"), (0.1, "0.1"), (1e-7, "0.0000001"),
    (1e21, "1000000000000000000000"), (123456789.123456789, "123456789.12345679"),
    (12345678901234567890, "12345678901234567000"), ({"a": [1, "é"]}, '{"a":[1,"é"]}'),
])
def test_cell_is_what_splunk_json_extract_writes(v, text):
    # the values were observed in Splunk 10 (json_extract through the CSV export)
    assert ir.cell(v) == text


def test_typed_slots_decode():
    assert ir._decode("bool", "True") is True and ir._decode("bool", "false") is False
    assert ir._decode("bool", "maybe") == "maybe"
    assert ir._decode("headers", '[["User-Agent","a"],["user-agent","b"],["User-Agent","c"]]') \
        == {"User-Agent": "a", "user-agent": "b"}
    assert ir._decode("matches", "[]") == {"matches": []}
    assert ir._decode("json", "{bad") == "{bad"


def test_reduced_slots_keep_only_what_the_parser_reads():
    # the four kept headers with their values; every other header by name with "1" (a value)
    # or "" (none) only (design 0.1.7 section 4.3): never a cookie or a token
    h = {"User-Agent": "u", "Cookie": "c", "Authorization": "Bearer x", "x-forwarded-for": ["1", "2"],
         "Accept": "", "X-Empty": []}
    assert json.loads(ir._reduce_headers(h)) == [
        ["User-Agent", "u"], ["Cookie", "1"], ["Authorization", "1"],
        ["x-forwarded-for", ["1", "2"]], ["Accept", ""], ["X-Empty", ""]]
    assert json.loads(ir._reduce_headers(json.dumps(h))) == json.loads(ir._reduce_headers(h))
    lst = [{"name": "Cookie", "value": "c"}, {"Name": "REFERER", "Value": "r"}, "junk"]
    assert json.loads(ir._reduce_headers(lst)) == [["Cookie", "1"], ["REFERER", "r"]]
    assert json.loads(ir._reduce_headers({"Cookie": "c"})) == [["Cookie", "1"]]
    assert ir._reduce_headers({}) == ""
    assert "Bearer" not in ir._reduce_headers(h) and '"c"' not in ir._reduce_headers(lst)
    le = {"message": "secret", "reason": "R", "Source": "S"}
    assert json.loads(ir._reduce_lasterror(le)) == {"reason": "R", "source": "S"}
    assert json.loads(ir._reduce_lasterror("text")) == {"reason": None, "source": None}
    t = [{"id": "1", "type": "User", "modifiedProperties": [{"newValue": "s"}]}, "x", {}, {},
         {"id": 5}]
    assert json.loads(ir._reduce_targets(t)) == t[:4]
    assert ir._reduce_targets({"id": 1}) == ""


# ----------------------------------------------------------------- record-level fidelity

def test_odd_records_parse_the_same_raw_and_through_the_ir():
    recs = json.loads(ODD.read_text(encoding="utf-8"))
    for keep in (False, True):
        sr, si, diffs = _compare_records(recs, _cfg(), keep=keep)
        assert not diffs, diffs[:2]
        assert _stats_delta(sr, si) == {"records": 1, "skipped_category": 1,
                                        "string_properties": 1}
    # secrets never reach the IR
    text = "".join(ir.format_row(ir.project_record(r)) for r in recs if ir.project_record(r))
    for secret in ("secret=1", "Bearer abc", "secret text", "sid=1", "LastErrorMessage",
                   "T5"):
        assert secret not in text, secret


def test_fixture_and_disabled_sources_parse_the_same():
    recs = parser.records_from_body(json.loads((FIX / "sample.json").read_text()))
    recs += json.loads(ODD.read_text(encoding="utf-8"))
    for cfg in (_cfg(extra_categories=[]), _cfg(categories=["afd", "apim"]),
                _cfg(allow_cidrs=["203.0.113.0/24"])):
        sr, si, diffs = _compare_records(recs, cfg)
        assert not diffs, diffs[:2]
        assert set(_stats_delta(sr, si)) <= SKIPPED_ONLY


@pytest.fixture(scope="module")
def synth7(tmp_path_factory):
    from webprint import synth
    d = tmp_path_factory.mktemp("synth7")
    paths = synth.generate(d, seed=7)
    return d, paths


@pytest.fixture(scope="module")
def synth3(tmp_path_factory):
    from webprint import synth
    d = tmp_path_factory.mktemp("synth3")
    paths = synth.generate(d, seed=3, days=4)
    return d, paths


def test_synthetic_estate_parses_the_same(synth3):
    d, paths = synth3
    cfg = Config.from_dict(json.loads(Path(paths["config"]).read_text()))
    recs = parser.iter_records([paths[k] for k in ("baseline", "baseline_extras", "live",
                                                   "live_extras")])
    sr, si, diffs = _compare_records(recs, cfg)
    assert not diffs, diffs[:1]
    assert _stats_delta(sr, si) == {}


# ---------------------------------------------------------------------------- files

def test_ir_file_round_trip_with_odd_characters(tmp_path):
    rows = [ir.project_record(r) for r in json.loads(ODD.read_text(encoding="utf-8"))]
    rows = [r for r in rows if r is not None]
    for name in ("x.wpir.csv", "x.wpir.csv.gz"):
        p = tmp_path / name
        assert ir.write_ir(rows, p, {"kind": "mixed"}) == len(rows)
        files: list = []
        assert list(ir.iter_rows([p], files)) == rows
        assert files[0].complete and files[0].rows == len(rows)
        tag = cisa.default().tag
        assert files[0].meta == {"ir": ir.IR_VERSION, "kind": "mixed",
                                 "cisa": {"state": "on", "tables": [tag]}}
        assert files[0].cisa == tag                 # the sentinel's f29
    # gzip output is reproducible
    a = (tmp_path / "x.wpir.csv.gz").read_bytes()
    ir.write_ir(rows, tmp_path / "y.wpir.csv.gz", {"kind": "mixed"})
    assert (tmp_path / "y.wpir.csv.gz").read_bytes() == a


def test_header_order_headerless_comments_crlf_and_multimember_gzip(tmp_path):
    rows = [r for r in (ir.project_record(x) for x in json.loads(ODD.read_text())) if r]
    # reversed column order with CRLF line ends and a second comment line
    order = list(reversed(ir.HEADER))
    idx = [ir.HEADER.index(h) for h in order]
    text = "#wp {\"ir\":1}\r\n" + ",".join(order) + "\r\n#wp ignored\r\n"
    text += "".join(ir.format_row([r[i] for i in idx]).replace("\n", "\r\n") if "\n" not in
                    "".join(r) else ir.format_row([r[i] for i in idx]) for r in rows)
    p = tmp_path / "rev.csv"
    p.write_text(text, encoding="utf-8", errors="surrogatepass", newline="")
    assert list(ir.iter_rows([p])) == rows
    # header-less, no sentinel
    p2 = tmp_path / "bare.csv"
    p2.write_text("".join(ir.format_row(r) for r in rows), encoding="utf-8",
                  errors="surrogatepass", newline="")
    files: list = []
    assert list(ir.iter_rows([p2], files)) == rows and not files[0].complete
    # two gzip members
    p3 = tmp_path / "two.csv.gz"
    body = ("cat," + ",".join(ir.SLOT_NAMES) + "\n").encode() + \
        "".join(ir.format_row(r) for r in rows[:3]).encode("utf-8", "surrogatepass")
    rest = "".join(ir.format_row(r) for r in rows[3:]).encode("utf-8", "surrogatepass")
    p3.write_bytes(gzip.compress(body) + gzip.compress(rest + b"~end\n"))
    assert list(ir.iter_rows([p3])) == rows


def test_window_on_record_time(tmp_path):
    rows = [r for r in (ir.project_record(x) for x in json.loads(ODD.read_text())) if r]
    rows.append(["afd", "not a time"] + [""] * (ir.NSLOTS - 1))
    p = tmp_path / "w.csv"
    ir.write_ir(rows, p)
    t0 = parser.parse_time("2026-12-15T10:00:05Z")
    t1 = parser.parse_time("2026-12-15T10:00:13Z")
    st = Counter()
    got = list(ir.read_ir([p], window=(t0, t1), stats=st))
    want = []
    for r in rows:
        t = ir.row_time(r)
        if t is None or t0 <= t < t1:
            want.append(ir.row_to_record(r))
    assert got == want and 3 < len(got) < len(rows)
    assert st["ir_rows"] == len(rows) and st["ir_outside_window"] == len(rows) - len(got)
    assert got[-1]["time"] == "not a time"                       # kept: its time does not parse
    # several windows (sampled baseline blocks)
    two = list(ir.read_ir([p], window=[(t0, t0 + 2), (t1 - 1, t1)]))
    assert 0 < len(two) < len(got)


# ------------------------------------------------------------------------ generated files

def test_macros_conf_is_current():
    assert MACROS.read_text(encoding="utf-8") == ir.macros_conf(), \
        "run: python -m webprint.ir macros > splunk/app/webprint/default/macros.conf"


def test_ir_schema_is_current():
    assert SCHEMA.read_text(encoding="utf-8") == ir.schema_json(), \
        "run: python -m webprint.ir schema > splunk/ui/src/engine/ir_schema.json"


def test_fixture_ir_is_current():
    """tests/fixtures/ir/odd.wpir.csv and odd.records.json are the vectors ir.js is tested on."""
    rows = [r for r in (ir.project_record(x) for x in json.loads(ODD.read_text())) if r]
    assert list(ir.iter_rows([FIX / "ir" / "odd.wpir.csv"])) == rows
    want = json.loads((FIX / "ir" / "odd.records.json").read_text(encoding="utf-8"))
    assert [ir.row_to_record(r) for r in rows] == want


def test_spl_is_well_formed():
    m = ir.spl()
    assert set(m) >= {"webprint_index", "webprint_sourcetype", "webprint_base",
                      "webprint_web_terms", "webprint_extra_terms", "webprint_records",
                      "webprint_ir_web", "webprint_ir_extras", "webprint_census",
                      "webprint_skew"}
    for name, d in m.items():
        assert "\n" not in d and d.isascii(), name
        unq = re.sub(r'"(?:[^"\\]|\\.)*"', '""', d)          # string literals out
        assert unq.count("(") == unq.count(")"), name
        assert unq.count("[") == unq.count("]"), name
        assert re.sub(r"\\.", "", d).count('"') % 2 == 0, name      # escaped quotes out
        for rx in re.findall(r'mvfind\([^,]+, "([^"]+)"\)', d):
            re.compile(rx)
    web = ir.expand_macros("`webprint_ir_web`")
    for f in ("isreceivedfromclient", "webprintquerydigest", "requestheaders"):
        assert f'"^{f}$"' in web
    tag = cisa.default().tag
    assert web.endswith(f'| append [| makeresults | eval cat="~end", f29="{tag}" | table cat f29]')
    assert ir.expand_macros("`webprint_ir_web_nocisa`").endswith(
        '| append [| makeresults | eval cat="~end", f29="off" | table cat f29]')
    assert "table cat f00" in ir.expand_macros("`webprint_ir_extras`")
    assert ir.expand_macros("`webprint_ir_web`").count("`") == 0


# ------------------------------------------------------------------------------ canonical

def test_canonical_form():
    assert ir.canonical({"b": 1.0, "a": [2, 2.5, 1e16, 1e-05, True, None]}) == \
        '{"a":[2,2.5,1e+16,1e-05,true,null],"b":1}'
    assert ir.canonical('{"x": 9007199254740993}') == '{"x":9007199254740992.0}'
    # code-point order, not UTF-16 order
    assert ir.canonical({"\U0001F600": 1, "\uffff": 2}) == '{"\uffff":2,"\U0001F600":1}'
    assert ir.canonical({"n": float("nan"), "i": float("-inf")}) == '{"i":-Infinity,"n":NaN}'
    assert ir.canonical("[\"\u00e9\"]") == '["\u00e9"]'


# --------------------------------------------------------------------- report-level parity

def _state_files(d: Path) -> dict[str, bytes]:
    """The current version's files, comparable: state.json without saved_at, .gz decompressed."""
    cur = d / (d / "CURRENT").read_text().strip()
    out = {}
    for f in sorted(cur.rglob("*")):
        if not f.is_file():
            continue
        rel = str(f.relative_to(cur))
        b = f.read_bytes()
        if f.name == "state.json":
            meta = json.loads(b)
            meta.pop("saved_at", None)
            b = json.dumps(meta, sort_keys=True).encode()
        elif f.suffix == ".gz":
            b = gzip.decompress(b)
        out[rel] = b
    return out


def _raw_flow(d: Path, paths: dict, out: Path, workers: int) -> dict:
    from webprint.cli import main
    st = out / "raw_state"
    assert main(["baseline", str(paths["baseline"]), str(paths["baseline_extras"]),
                 "--state", str(st), "--config", str(paths["config"]),
                 "--workers", str(workers)]) == 0
    assert main(["tune", "--state", str(st), "--apply"]) == 0
    rep = out / "raw.json"
    main(["detect", str(paths["live"]), str(paths["live_extras"]), "--state", str(st),
          "--report", str(rep), "--detail", "--workers", str(workers)])
    return json.loads(rep.read_text(encoding="utf-8"))


def _ir_flow(paths: dict, out: Path, workers: int) -> dict:
    b, x = out / "baseline.wpir.csv.gz", out / "baseline_extras.wpir.csv"
    ir.project_files([paths["baseline"]], b)
    ir.project_files([paths["baseline_extras"]], x)
    lv = out / "live.wpir.csv.gz"
    ir.project_files([paths["live"], paths["live_extras"]], lv)
    cfg = json.loads(Path(paths["config"]).read_text())
    return ir.run(cfg=cfg, baseline=[b, x], live=[lv], workers=workers,
                  state_dir=out / "ir_state")


def _assert_same(raw: dict, res: dict, out: Path) -> None:
    rep = res["report"]
    assert raw["sessions"] > 100 and raw["anomalies"]
    assert jsonio.dumps_compact(rep) == jsonio.dumps_compact(raw)
    a, b = _state_files(out / "raw_state"), _state_files(out / "ir_state")
    assert sorted(a) == sorted(b)
    for k in a:
        assert a[k] == b[k], k


@pytest.mark.parametrize("workers", [1, 3])
def test_report_and_state_identical_raw_and_ir_seed7(synth7, tmp_path, workers):
    d, paths = synth7
    raw = _raw_flow(d, paths, tmp_path, workers)
    res = _ir_flow(paths, tmp_path, workers)
    _assert_same(raw, res, tmp_path)
    assert res["ir"]["baseline"]["ir_rows"] > 100_000


def test_report_and_state_identical_raw_and_ir_seed3(synth3, tmp_path):
    d, paths = synth3
    raw = _raw_flow(d, paths, tmp_path, 3)
    res = _ir_flow(paths, tmp_path, 3)
    _assert_same(raw, res, tmp_path)


def test_ir_cli_run_and_records(synth3, tmp_path):
    from webprint.ir import main
    d, paths = synth3
    assert main(["project", str(paths["baseline"]), str(paths["baseline_extras"]),
                 "--out", str(tmp_path / "b.csv.gz"), "--extras-out",
                 str(tmp_path / "bx.csv")]) == 0
    assert main(["project", str(paths["live"]), str(paths["live_extras"]),
                 "--out", str(tmp_path / "l.csv")]) == 0
    assert main(["records", str(tmp_path / "l.csv"), "--out", str(tmp_path / "l.jsonl")]) == 0
    n_lines = len((tmp_path / "l.jsonl").read_text().splitlines())
    # every row, plus the slice record of the complete file (its ~end CISA tag, 26.4)
    lines = (tmp_path / "l.jsonl").read_text().splitlines()
    assert n_lines == sum(1 for _ in ir.iter_rows([tmp_path / "l.csv"])) + 1
    assert json.loads(lines[-1]) == {"category": ir.SLICE_CATEGORY,
                                     "webprintCisa": cisa.default().tag}
    rp = tmp_path / "r.json"
    assert main(["run", "--config", str(paths["config"]), "--baseline", str(tmp_path / "b.csv.gz"),
                 str(tmp_path / "bx.csv"), "--live", str(tmp_path / "l.csv"),
                 "--report", str(rp), "--tune-out", str(tmp_path / "t.json")]) == 0
    rep = json.loads(rp.read_text())
    assert rep["sessions"] > 0 and "results" in rep
    assert json.loads((tmp_path / "t.json").read_text())["suggested_outlier_threshold"] > 0
    # the canonical command
    import subprocess, sys
    out = subprocess.run([sys.executable, "-m", "webprint.ir", "canonical", str(rp)],
                         capture_output=True, text=True, check=True, cwd=ROOT).stdout
    assert out.strip() == ir.canonical(rep)


def test_js_vectors_are_current():
    want = json.loads((FIX / "ir" / "vectors.json").read_text(encoding="utf-8"))
    assert want == json.loads(json.dumps(ir.vectors()))


# ------------------------------------------------------------------- targeted runs (22.3)

# sha256 of the expansion of `webprint_ir_web` (the text before the macro was split in two,
# with the IR 2 resourceid slot: lower(...) of the whole id instead of its last segment; IR 4:
# the Application Gateway categories agw / agwf in the category case, the slots and wp_t1;
# 0.1.7 stage B: APIM header names with presence in wp_hp, the App Service cookie presence slot)
WEB_EXPANSION_SHA256 = "6803a761c544d6433ed3561636ef3ef03595abd8dd14cd4496842d891b12d528"


def test_split_web_macro_expands_to_the_same_text():
    """The _nocisa web search (app setting cisa = off) is the IR 2 search apart from f29 (in
    the projection, the table and the sentinel); the CISA search puts webprint_cisa_web
    between the two halves of the body (DESIGN.md 26.5)."""
    import hashlib
    m = ir.spl()
    web = ir.expand_macros("`webprint_ir_web_nocisa`")
    old = (web.replace(", f29=wp_ioc", "").replace(" f28 f29 ", " f28 ")
           .replace(', f29="off" | table cat f29]', " | table cat]"))
    assert hashlib.sha256(old.encode()).hexdigest() == WEB_EXPANSION_SHA256
    assert m["webprint_ir_web"] == ("`webprint_base` `webprint_web_terms` | "
                                    "`webprint_ir_web_body` `webprint_ir_tail`")
    assert m["webprint_ir_web_body"] == ("`webprint_ir_web_pre` | `webprint_cisa_web` "
                                         "| `webprint_ir_web_project`")
    assert m["webprint_ir_web_body_nocisa"] == "`webprint_ir_web_pre` | `webprint_ir_web_project`"
    assert m["webprint_ir_tail"].startswith("| table cat f00 ")
    assert m["webprint_ir_web_pre"].startswith("`webprint_records` | eval cat=")
    ext = ir.expand_macros("`webprint_ir_extras`")
    assert "`" not in ext and "wp_xipset" in ext and "f29=if(isnull(wp_drop), wp_ioc" in ext


def test_target_ips_macro_slots_come_from_web_fields():
    t = ir.spl()["webprint_target_ips"]
    assert t.startswith("rex field=f20 max_match=0 ")           # apim requestheaders
    assert 'cat=="afd", mvappend(f10, f11)' in t
    assert 'cat=="waf", mvappend(f03, f04)' in t
    assert 'cat=="apim", mvappend(f19, wp_xff)' in t
    assert 'cat=="app", f02' in t
    assert ir.WEB_FIELDS["apim"][20] == "requestheaders"


@pytest.mark.parametrize("cidrs,terms", [
    (["203.0.113.150/32"], "(TERM(203.0.113.150*))"),
    (["203.0.113.0/24"], "(TERM(203.0.113.*))"),
    (["203.0.113.192/26"], "(TERM(203.0.113.*))"),
    (["203.0.112.0/20"], "(TERM(203.0.*))"),
    (["2001:db8:5::96/128"], ""),       # review F2: no IPv6 term, a log may spell it many ways
    (["203.0.113.150/32", "2001:db8:5::96/128"], ""),
    (["2001:db8:5::/64"], ""),
    (["203.0.113.150/32", "2001:db8:5::/64"], ""),
    (["198.51.100.23/32", "192.0.2.150/32", "192.0.2.150/32"],
     "(TERM(198.51.100.23*) OR TERM(192.0.2.150*))"),
])
def test_target_terms(cidrs, terms):
    assert ir.target_terms(cidrs) == terms


def test_extras_census_macro_counts_every_extra_category():
    """Review F4: a targeted plan counts the extra-source events it fetches whole. tstats takes
    no quoted phrase (checked in docker: the quoted form counts nothing), so a hyphenated
    category is a TERM()."""
    d = ir.spl()["webprint_extras_census"]
    assert d.startswith("tstats count where `webprint_base` (") and d.endswith(") by _time span=1h")
    assert '"' not in d
    inner = d[len("tstats count where `webprint_base` ("):-len(") by _time span=1h")]
    # the marks-only sources (AKS audit, DNS) are off by default in the app (review R41)
    assert set(inner.split(" OR ")) == {f"TERM({n})" if "-" in n else n
                                        for n, src in ir.EXTRA_CATEGORY_ALIASES.items()
                                        if src not in ir.MARKS_ONLY_SOURCES}


def test_targeted_search_texts():
    c = ["203.0.113.150/32", "2001:db8:5::/64"]
    where = ('where isnotnull(mvfilter(cidrmatch("203.0.113.150/32", wp_ips) OR '
             'cidrmatch("2001:db8:5::/64", wp_ips)))')
    assert ir.target_where(c) == where
    assert ir.target_web_search(c) == (
        "`webprint_base` `webprint_web_terms` | `webprint_ir_web_body` | `webprint_target_ips` | "
        + where + " `webprint_ir_tail`")
    assert ir.target_census_search(c) == "| `webprint_census` | eval t=_time | fields t count"
    c1 = ["203.0.113.150/32"]
    assert ir.target_web_search(c1) == (
        "`webprint_base` `webprint_web_terms` (TERM(203.0.113.150*)) | `webprint_ir_web_body` | "
        "`webprint_target_ips` | where isnotnull(mvfilter(cidrmatch(\"203.0.113.150/32\", "
        "wp_ips))) `webprint_ir_tail`")
    assert ir.target_census_search(c1) == ("| tstats count where `webprint_base` "
                                           "(TERM(203.0.113.150*)) by _time span=1h "
                                           "| eval t=_time | fields t count")
    assert ir.expand_macros(ir.target_web_search(c1)).count("`") == 0


@pytest.mark.parametrize("bad", [[], ["203.0.113.150"], ["203.0.113.150/32\" OR 1=1"],
                                 ["2001:DB8::/64"], ["1.2.3.4/32 | delete"], [None]])
def test_targeted_search_refuses_unnormalised_cidrs(bad):
    with pytest.raises(ValueError):
        ir.target_web_search(bad)


def test_target_row_keep_matches_the_vectors():
    for row, cidrs, want in ir.target_vectors()["keep_row"]:
        assert ir.target_row_keep(row, cidrs) is want, (row[0], cidrs)


def test_fetch_with_a_target(tmp_path, monkeypatch):
    seen = []

    def fake(url, search, earliest, latest, **kw):
        seen.append(search)
        yield b"cat,f00\r\n~end,\r\n"

    monkeypatch.setattr(ir, "export_search", fake)
    res = ir.fetch("https://splunk:8089", 1797206400.0, 1797206400.0 + 7200, tmp_path, auth="x",
                   slice_s=3600, target=["203.0.113.150", "203.0.113.150/32"])
    assert len(res["files"]) == 4
    web = ir.target_web_search(["203.0.113.150/32"])
    assert seen == [web, "`webprint_ir_extras`", web, "`webprint_ir_extras`"]
    for p in res["files"]:
        meta = json.loads(Path(p).read_text().splitlines()[0][4:])
        assert meta["target"] == ["203.0.113.150/32"]
    seen.clear()
    ir.fetch("https://splunk:8089", 0, 3600, tmp_path / "x", auth="x", target=["2001:db8:5::96"],
             macros=ir.spl(), extras=False)
    assert seen == [ir.expand_macros(ir.target_web_search(["2001:db8:5::96/128"]))]
    from webprint.target import TargetError
    with pytest.raises(TargetError):
        ir.fetch("https://splunk:8089", 0, 3600, tmp_path / "y", auth="x", target=["10.0.0.0/8"])


def test_fetch_edge_pad_disjoint_time_slices_keep_the_whole_window(tmp_path, monkeypatch):
    # 0.1.8 (design 4.5, R3): the browser's edge-padded plan; the web _time ranges are disjoint
    # and cover [earliest - pad, latest + pad); every web file keeps the whole window
    seen = []

    def fake(url, search, earliest, latest, **kw):
        seen.append((search, earliest, latest))
        yield b"cat,f00\r\n~end,\r\n"

    monkeypatch.setattr(ir, "export_search", fake)
    e, l = 1797206400.0, 1797206400.0 + 7200
    res = ir.fetch("https://splunk:8089", e, l, tmp_path, auth="x", slice_s=3600, pad=600, edge_pad=True)
    web = [(a, b) for s, a, b in seen if s == "`webprint_ir_web`"]
    assert web == [(e - 600, e + 3000), (e + 3000, e + 6600), (e + 6600, l + 600)]
    ext = [(a, b) for s, a, b in seen if s == "`webprint_ir_extras`"]
    assert ext == [(e - 600, e + 4200), (e + 3000, l + 600)], "the extras keep the per-slice pad"
    for p in res["files"]:
        meta = json.loads(Path(p).read_text().splitlines()[0][4:])
        if meta["kind"] == "web":
            assert meta["window"] == [e, l]


def test_fetch_and_run_cli_refuse_a_bad_target(tmp_path, capsys):
    assert ir.main(["fetch", "--url", "https://x:8089", "--earliest", "0", "--latest", "1",
                    "--out", str(tmp_path), "--target-ip", "1.2.3.4:80"]) == 2
    assert "1.2.3.4:80" in capsys.readouterr().err
    assert ir.main(["run", "--baseline", "b", "--live", "l", "--report", str(tmp_path / "r"),
                    "--target-ip", "203.0.113.150", "--learn"]) == 2
    assert "never learns" in capsys.readouterr().err
