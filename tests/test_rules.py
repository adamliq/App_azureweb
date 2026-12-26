"""The vendored CISA rule and its compiler (DESIGN.md 26.1-26.2)."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

yaml = pytest.importorskip("yaml")

from webprint import rules  # noqa: E402
from webprint.rules import compile as C, egress, sigma  # noqa: E402
from webprint.rules.__main__ import _outputs, main  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
D = ROOT / "rules" / "sigma" / "cisa" / "261455"
RULE = D / "CISA_SIGMA_261455_r1v1_ARTEX_TLP_CLEAR.txt"


def _prov() -> dict:
    return json.loads((D / "provenance.json").read_text(encoding="utf-8"))


def _ovr() -> list:
    return yaml.safe_load((D / "overrides.yaml").read_text(encoding="utf-8"))


def test_vendored_file_matches_provenance_and_notice():
    assert hashlib.sha256(RULE.read_bytes()).hexdigest() == _prov()["sha256"]
    assert "CISA" in (ROOT / "NOTICE").read_text(encoding="utf-8")
    assert "rules/sigma/** -text" in (ROOT / ".gitattributes").read_text(encoding="utf-8")


def test_recompile_is_byte_identical_to_the_committed_outputs():
    t = C.compile_dir(D)
    for p, text in _outputs(t).items():
        assert p.read_text(encoding="utf-8") == text, p
    assert rules.table("c261455")["digest"] == t["digest"]
    assert main(["check"]) == 0


def test_counts_and_condition():
    t = rules.table("c261455")
    s = C.stats(t)
    assert s["indicators"] == 454
    assert s["by_category"] == {"account": 48, "banner": 8, "cmdline": 12, "commit": 3,
                                "domain": 12, "favicon": 3, "file": 12, "hash": 86,
                                "header": 2, "ip": 209, "ja4": 5, "query": 2, "repo": 6,
                                "string": 13, "token": 3, "tool": 23, "ua": 7}
    assert len(t["clauses"]) == 7
    assert ["keywords_1", "keywords_2"] in t["clauses"]
    assert [f"keywords_{i}" for i in range(3, 8)] in t["clauses"]


def test_shared_egress_agrees_with_egress_ranges():
    t = rules.table("c261455")
    for i in t["indicators"]:
        if i["category"] == "ip":
            assert i["shared_egress"] == egress.is_shared(i["value"]), i["id"]


@pytest.mark.parametrize("cond,err", [
    ("not keywords_1", "not"), ("keywords_1 and nosuch", "unknown list"),
    ("keywords_1 and", "ends early"), ("(keywords_1", "ends early"),
    ("(keywords_1 keywords_2)", "unbalanced")])
def test_condition_errors(cond, err):
    with pytest.raises(ValueError, match=err):
        sigma.parse_condition(cond, ["keywords_1", "keywords_2"])


def test_dnf_expands_and_over_or():
    e = sigma.parse_condition("keywords_1 and (keywords_2 or keywords_3)",
                              ["keywords_1", "keywords_2", "keywords_3"])
    order = {"keywords_1": 0, "keywords_2": 1, "keywords_3": 2}
    assert sigma.dnf(e, order) == [("keywords_1", "keywords_2"), ("keywords_1", "keywords_3")]


@pytest.mark.parametrize("v,mode,err", [
    ("ab\ncd", "substring", "newline"), ("ab$cd", "substring", "newline"),
    ("Ärger", "substring", "cased non-ASCII"), ("a\u200bb", "substring", "control or format"),
    ("e\u0301te", "substring", "NFC"), ("abc", "substring", "short alphanumeric")])
def test_value_errors(v, mode, err):
    with pytest.raises(ValueError, match=err):
        C.check_value("keywords_other", v, mode)


def test_field_selection_is_rejected():
    doc = {"detection": {"sel": {"CommandLine": "x"}, "condition": "sel"}}
    with pytest.raises(ValueError, match="field selections"):
        sigma.keyword_lists(doc)


def test_sha_mismatch_and_unreviewed_value_fail():
    raw = RULE.read_bytes()
    with pytest.raises(ValueError, match="sha256"):
        C.compile_rule(raw + b"\n", _prov(), _ovr())
    ovr = [e for e in _ovr() if e.get("list") != "keywords_other"]
    with pytest.raises(ValueError, match="unreviewed"):
        C.compile_rule(raw, _prov(), ovr)


def test_keep_ids_is_stable():
    t = C.compile_dir(D)
    t2 = C.compile_rule(RULE.read_bytes(), _prov(), _ovr(), keep_ids=t)
    assert [i["id"] for i in t2["indicators"]] == [i["id"] for i in t["indicators"]]


def test_cli_list_show_and_vectors(capsys):
    assert main(["list"]) == 0
    out = capsys.readouterr().out
    assert "c261455:320" in out
    assert main(["show", "320"]) == 0
    assert "artex-agent" in capsys.readouterr().out
    assert main(["vectors"]) == 0


# ---- wp-r18-v1: the browser copy is encoded (splunk/APPINSPECT.md "AV / Defender hygiene")

JS_TABLE = ROOT / "splunk" / "ui" / "src" / "engine" / "generated" / "cisa_c261455.json"


def test_r18_is_self_inverse_and_one_to_one():
    for s in ["", "Ab9.~", "1.2.3.4", "a~b", "x\ny", "\u00e9t\u00e9 \u4e2d", "\U0001f600ab", "$" + "{jndi:"]:
        assert C.r18(C.r18(s)) == s
        assert len(C.r18(s)) == len(s)
    assert C.r18("Ab9.~") == ".~4oN"


def test_encoded_table_round_trip_and_digest():
    t = rules.table("c261455")
    w = C.encode_table(t)
    assert set(w) == {"encoding", "prefix", "digest", "table"}
    assert w["encoding"] == C.R18_ENCODING and w["digest"] == t["digest"]
    d = C.decode_table(w)
    assert d == t and list(d) == sorted(t)
    body = {k: v for k, v in d.items() if k != "digest"}
    assert hashlib.sha256(C.canon(body).encode("utf-8")).hexdigest() == t["digest"]
    assert C.decode_table(json.loads(JS_TABLE.read_text(encoding="utf-8"))) == t
    with pytest.raises(ValueError, match="encoding"):
        C.decode_table({**w, "encoding": "rot13"})


def test_table_json_is_ascii_and_carries_no_indicator_plaintext():
    t = rules.table("c261455")
    text = C.table_json(t)
    assert text.isascii()
    assert text == JS_TABLE.read_text(encoding="utf-8")
    leaks = sorted({i["value"] for i in t["indicators"] if len(i["value"]) >= 6 and i["value"] in text})
    assert leaks == ["UNTRUSTED_OUTPUT"]   # a clause_strength key: keys are not encoded
    assert t["rule"]["title"] not in text and t["rule"]["description"] not in text
