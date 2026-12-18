"""Detection-rule tables compiled from vendored third-party rules (DESIGN.md section 26).

``tables()`` maps a table prefix (``c261455``) to its compiled table (format 1, see
``compile.py``). The engine imports only this package and ``compiled``; the compiler
(``compile.py``, ``sigma.py``) needs PyYAML and runs in development / CI
(``python -m webprint.rules compile|check|list|show|vectors|test``)."""
from __future__ import annotations

DEFAULT_RULES = ("c261455",)


def tables() -> dict:
    """prefix -> compiled table (imported on first use, so the compiler can run before the
    compiled modules exist)."""
    from .compiled import TABLES
    return TABLES


def table(prefix: str) -> dict:
    TABLES = tables()
    t = TABLES.get(prefix)
    if t is None:
        raise KeyError(f"unknown rule table {prefix!r} (known: {', '.join(sorted(TABLES))})")
    return t


def load_tables(prefixes) -> list[dict]:
    """The tables of cfg.cisa_rules, in the given order."""
    return [table(p) for p in prefixes]


def tag(t: dict) -> str:
    """'<prefix>@<digest12>': the table tag IR cells and stored record keys carry."""
    return f"{t['prefix']}@{t['digest'][:12]}"
