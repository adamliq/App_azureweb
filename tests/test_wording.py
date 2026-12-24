"""Wording lint (DESIGN.md 13.14, classification design H.5).

Web logs can show automation; they rarely prove AI involvement. Product text, labels, prompts
and docs must not name behaviour or client-written user agents as AI attribution. The ids
(``agentic_attack``, ``agentic_tempo``, ``agent_ua``, the campaign field ``agentic``, the
``agentic_*`` config names) are kept for compatibility and are not matched: the patterns below
need a space or a capital where an id has an underscore.
"""
from __future__ import annotations

import re
from pathlib import Path

from webprint import classify_rules as CR

ROOT = Path(__file__).resolve().parents[1]

# the H.5 regex; the LLM clamp (D.5) uses the same one (webprint.classify_rules)
FORBIDDEN = re.compile(CR.WORDING_LINT)

# where product text lives
SCOPE = ("webprint", "splunk/ui/src", "splunk/app", "DESIGN.md", "docs")
TEXT = {".py", ".js", ".mjs", ".jsx", ".json", ".md", ".conf", ".xml", ".html", ".txt", ".css",
        ".csv", ".spec", ".meta"}
# vendored third-party text (the CISA rule's own description and URLs) and this test
ALLOW = ("webprint/rules/", "c261455.py", "generated/cisa_c261455.json", "tests/test_wording.py")


def _files():
    for s in SCOPE:
        p = ROOT / s
        if p.is_file():
            yield p
            continue
        for f in sorted(p.rglob("*")):
            if f.is_file() and f.suffix in TEXT and "__pycache__" not in f.parts \
                    and "node_modules" not in f.parts:
                yield f
    yield from sorted(ROOT.glob("README*"))
    yield from sorted((ROOT / "splunk").glob("README*"))


def test_no_ai_attribution_wording():
    bad = []
    for f in _files():
        rel = f.relative_to(ROOT).as_posix()
        if any(a in rel for a in ALLOW):
            continue
        try:
            text = f.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        for n, line in enumerate(text.splitlines(), 1):
            m = FORBIDDEN.search(line)
            if m:
                bad.append(f"{rel}:{n}: {m.group(0)}")
    assert not bad, "AI-attribution wording (use the adaptive-automation wording):\n" + \
        "\n".join(bad[:50])


def test_lint_catches_examples():
    for s in ("AI-agentic attack (ARTEX-style)", "AI-agent tempo", "AI-agent user agent",
              "Also consider autonomous AI attack agents", "web sessions look agentic",
              "Agentic tempo: hundreds", "Agentic operations reach", "Agentic (machine-speed)",
              "an agentic attack is one operation", "founded by an agentic attack",
              "agentic (machine-speed) operations"):
        assert FORBIDDEN.search(s), s
    for s in ("agentic_attack", "agentic_tempo", "agent_ua", "camp.agentic", "agentic_window",
              "Adaptive automated attack (ARTEX-like behaviour; AI involvement unconfirmed)",
              "Machine-speed tempo"):
        assert not FORBIDDEN.search(s), s


def test_ids_kept():
    """Stage 1 changes names and texts only: the ids saved searches, states and prototypes use
    are unchanged."""
    from webprint import patterns
    ids = {p.id for p in patterns.LIBRARY}
    assert {"agentic_attack", "cisa_artex_ioc"} <= ids
    lib = {p.id: p for p in patterns.LIBRARY}
    assert lib["agentic_attack"].name == \
        "Adaptive automated attack (ARTEX-like behaviour; AI involvement unconfirmed)"
    from webprint.campaigns import AGENTIC_BANDS  # noqa: F401  (kept)
