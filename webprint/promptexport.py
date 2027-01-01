"""The analyst prompt tables for the browser port (splunk/ui/src/engine/prompt.js).

``python -m webprint.promptexport`` writes ``splunk/ui/src/engine/generated/prompt.json`` from
``webprint.analyst`` itself (never hand-copied): the system prompt, the per-type context, the
evidence keys and the redaction set that ``build_prompt`` uses, plus test vectors (the prompt of
every anomaly of a report) when ``--vectors REPORT`` is given. The browser's "Copy LLM prompt"
then gives the text the Python Claude backend would send. tests/test_splunk_e2e.py checks that
the file is current and that the JS prompt equals ``build_prompt``.

Pure addition: nothing in the engine imports this module.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from . import analyst

OUT = Path(__file__).resolve().parent.parent / "splunk" / "ui" / "src" / "engine" / "generated" / "prompt.json"


def tables() -> dict:
    return {"system": analyst.SYSTEM_PROMPT, "context": dict(analyst.CONTEXT),
            "type_order": list(analyst.TYPE_ORDER), "evidence_keys": list(analyst.EVIDENCE_KEYS),
            "campaign_keys": list(analyst._CAMPAIGN_KEYS), "chain_keys": list(analyst._CHAIN_KEYS),
            "redacted": sorted(analyst._REDACTED), "query_value": analyst._QUERY_VALUE.pattern,
            "max_list": analyst._MAX_LIST, "cisa_context": analyst.CISA_CONTEXT,
            "class_keys": list(analyst._CLASS_KEYS), "class_exec_keys": list(analyst._CLASS_EXEC_KEYS),
            "class_label_keys": list(analyst._CLASS_LABEL_KEYS),
            "react_prefix": analyst.REACT_PREFIX, "react_withheld": analyst.REACT_WITHHELD,
            "withheld_prefixes": list(analyst._WITHHELD_PREFIXES),
            "no_llm_features": list(analyst._NO_LLM_FEATURES)}


def text() -> str:
    return json.dumps(tables(), indent=1, sort_keys=True, ensure_ascii=True) + "\n"


def vectors(report: dict) -> list[dict]:
    """[{session_id, type, prompt}] for every anomaly of a report (the parity vectors)."""
    out = []
    for a in report.get("anomalies") or []:
        t = analyst.primary_type(a)
        samp = (report.get("sampling") or {}).get("baseline") if isinstance(report.get("sampling"), dict) else None
        out.append({"session_id": a.get("session_id"), "type": t, "prompt": analyst.build_prompt(a, t, samp)})
    return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="python -m webprint.promptexport")
    ap.add_argument("--out", default=str(OUT))
    ap.add_argument("--check", action="store_true", help="exit 1 when the file is not current")
    ap.add_argument("--vectors", metavar="REPORT", help="print the prompts of a report's anomalies as JSON")
    a = ap.parse_args(argv)
    if a.vectors:
        p = Path(a.vectors)
        raw = p.read_bytes()
        if raw[:2] == b"\x1f\x8b":
            import gzip
            raw = gzip.decompress(raw)
        print(json.dumps(vectors(json.loads(raw)), ensure_ascii=True))
        return 0
    out = Path(a.out)
    if a.check:
        return 0 if out.exists() and out.read_text(encoding="utf-8") == text() else 1
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(text(), encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
