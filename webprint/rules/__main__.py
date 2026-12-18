"""``python -m webprint.rules compile|check|list|show|vectors|test`` (also ``webprint rules``).

compile  recompile every vendored rule (rules/sigma/cisa/*), write webprint/rules/compiled/
         <prefix>.py, splunk/ui/src/engine/generated/cisa_<prefix>.json and the Splunk
         macros (splunk/app/webprint/default/macros.conf)
check    sha256 of the vendored file equals provenance.json; a recompile is byte-identical to
         the three committed outputs; overrides are complete; shared_egress agrees with
         egress.py (exit 1 on any difference)
list     the indicators (id, list, category, mode, confidence, value); --json for the table
show     one indicator (ID or number)
vectors  re-run the frozen vectors (tests/fixtures/cisa/vectors.json) against the compiled
         table; with --write, rewrite them with the current table tag and copy them to
         splunk/ui/test/fixtures/cisa_vectors.json
test     match raw record files and print the ids per record
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PY_OUT = ROOT / "webprint" / "rules" / "compiled"
JS_OUT = ROOT / "splunk" / "ui" / "src" / "engine" / "generated"
MACROS = ROOT / "splunk" / "app" / "webprint" / "default" / "macros.conf"
VECTORS = ROOT / "tests" / "fixtures" / "cisa" / "vectors.json"
JS_VECTORS = ROOT / "splunk" / "ui" / "test" / "fixtures" / "cisa_vectors.json"


def _dirs() -> list[Path]:
    base = ROOT / "rules" / "sigma" / "cisa"
    return sorted(p for p in base.iterdir() if p.is_dir()) if base.is_dir() else []


def _outputs(t: dict) -> dict[Path, str]:
    from . import compile as C
    from .. import ir
    return {PY_OUT / f"{t['prefix']}.py": C.table_py(t),
            JS_OUT / f"cisa_{t['prefix']}.json": C.table_json(t),
            MACROS: ir.macros_conf(table=t)}


def _compile_all(keep_ids: str | None = None) -> list[dict]:
    from . import compile as C
    return [C.compile_dir(d, Path(keep_ids) if keep_ids else None) for d in _dirs()]


def cmd_compile(a) -> int:
    from . import compile as C
    for t in _compile_all(a.keep_ids):
        for p, text in _outputs(t).items():
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8", newline="\n")
            print(f"wrote {p.relative_to(ROOT)}")
        s = C.stats(t)
        print(f"{t['prefix']}@{t['digest'][:12]}: {s['indicators']} indicators, "
              f"categories {s['by_category']}")
    return 0


def cmd_check(a) -> int:
    import hashlib
    from . import compile as C, egress
    bad = []
    for d in _dirs():
        prov = json.loads((d / "provenance.json").read_text(encoding="utf-8"))
        rule = next(p for p in d.iterdir() if p.name.startswith("CISA_SIGMA_"))
        sha = hashlib.sha256(rule.read_bytes()).hexdigest()
        if sha != prov.get("sha256"):
            bad.append(f"{rule.name}: sha256 {sha} != provenance {prov.get('sha256')}")
            continue
        try:
            t = C.compile_dir(d)
        except ValueError as e:
            bad.append(f"{d.name}: {e}")
            continue
        for p, text in _outputs(t).items():
            cur = p.read_text(encoding="utf-8") if p.exists() else None
            if cur != text:
                bad.append(f"{p.relative_to(ROOT)} is not the compiled output "
                           "(run `python -m webprint.rules compile`)")
        for i in t["indicators"]:
            if i["category"] == "ip" and i["shared_egress"] != egress.is_shared(i["value"]):
                bad.append(f"{i['id']}: shared_egress disagrees with egress.py")
    for b in bad:
        print("FAIL", b)
    if not bad:
        print("ok")
    return 1 if bad else 0


def cmd_list(a) -> int:
    from . import tables
    TABLES = tables()
    for prefix, t in sorted(TABLES.items()):
        if a.json:
            print(json.dumps(t, ensure_ascii=False, sort_keys=True, indent=1))
            continue
        print(f"# {prefix}@{t['digest'][:12]} {t['rule']['title']} ({t['rule']['incident']}, "
              f"TLP:{t['rule']['tlp']}, {len(t['indicators'])} indicators)")
        for i in t["indicators"]:
            c = i["confidence"]
            print(f"{i['id']}\t{i['list']}\t{i['category']}\t{i['mode']}\t"
                  f"{c['web']}/{c['host']}\t{'shared ' if i['shared_egress'] else ''}"
                  f"{json.dumps(i['value'], ensure_ascii=False)}")
    return 0


def cmd_show(a) -> int:
    from . import tables
    TABLES = tables()
    want = a.id if ":" in a.id else None
    for t in TABLES.values():
        for i in t["indicators"]:
            if i["id"] == want or (want is None and i["id"].split(":")[1] == a.id):
                print(json.dumps(i, ensure_ascii=False, sort_keys=True, indent=1))
                return 0
    print(f"unknown indicator {a.id}", file=sys.stderr)
    return 1


def run_vectors(doc: dict) -> tuple[list, list]:
    """Re-run every case; (cases with fresh results, [(name, {field: (expected, got)})])."""
    from .. import cisa
    m = cisa.default()
    out, bad = [], []
    for c in doc["cases"]:
        r = m.evaluate(c["record"], c["source"])
        got = {"slot": r.slot, "roles": ";".join(r.roles), "ioc": r.ioc,
               "strength": r.strength, "qualifies": r.qualifies, "clause": r.clause,
               "attributed": r.attributed, "shared_egress": r.shared_egress,
               "claimed": r.claimed}
        diff = {k: (c["expect"].get(k), got[k]) for k in got if c["expect"].get(k) != got[k]}
        if diff:
            bad.append((c["name"], diff))
        out.append(dict(c, expect=got))
    return out, bad


def cmd_vectors(a) -> int:
    from .. import cisa
    doc = json.loads(VECTORS.read_text(encoding="utf-8"))
    out, bad = run_vectors(doc)
    for name, d in bad:
        print("MISMATCH", name, d)
    if bad and not a.accept:
        return 1
    print(f"{len(out)} cases {'OK' if not bad else 'accepted with changes'}")
    if a.write:
        m = cisa.default()
        doc = dict(doc, cases=out, table=m.tag, table_digest=m.digest,
                   rule_sha256=m.t["provenance"]["sha256"])
        text = json.dumps(doc, ensure_ascii=False, indent=1, sort_keys=True) + "\n"
        for p in (VECTORS, JS_VECTORS):
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8", newline="\n")
            print(f"wrote {p.relative_to(ROOT)}")
    return 0


def cmd_test(a) -> int:
    from .. import cisa, parser
    from ..config import extra_category, web_category
    m = cisa.default()
    n = 0
    for rec in parser.iter_records(a.files):
        n += 1
        raw = parser._category(rec)
        src = web_category(raw) or extra_category(raw)
        if not src:
            continue
        r = m.evaluate(rec, src)
        if r.ioc or a.all:
            print(json.dumps({"n": n, "source": src, "slot": r.slot, "ioc": r.ioc,
                              "strength": r.strength}, ensure_ascii=False))
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="webprint rules", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("compile", help="recompile the vendored rules and write the outputs")
    p.add_argument("--keep-ids", help="a previous compiled table (JSON): keep its ids")
    p.set_defaults(fn=cmd_compile)
    sub.add_parser("check", help="verify sha256, outputs and overrides").set_defaults(fn=cmd_check)
    p = sub.add_parser("list", help="list the indicators")
    p.add_argument("--json", action="store_true", help="the whole table as JSON")
    p.set_defaults(fn=cmd_list)
    p = sub.add_parser("show", help="one indicator")
    p.add_argument("id", help="c261455:320 or 320")
    p.set_defaults(fn=cmd_show)
    p = sub.add_parser("vectors", help="re-run the frozen vectors")
    p.add_argument("--write", action="store_true", help="rewrite them with the current tag")
    p.add_argument("--accept", action="store_true", help="accept changed expectations")
    p.set_defaults(fn=cmd_vectors)
    p = sub.add_parser("test", help="match raw record files")
    p.add_argument("files", nargs="+")
    p.add_argument("--all", action="store_true", help="print records without hits too")
    p.set_defaults(fn=cmd_test)
    a = ap.parse_args(argv)
    return a.fn(a)


if __name__ == "__main__":
    sys.exit(main())
