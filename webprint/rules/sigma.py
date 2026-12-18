"""A loader for Sigma *keyword* rules (DESIGN.md section 26.2).

Only what CISA's keyword rules use is accepted: ``detection`` holds plain string lists and a
``condition`` built from list names, ``and``, ``or``, parentheses, ``1 of x*`` and
``all of x*``. Field selections, ``not`` and anything else are rejected with ValueError. The
rule text is data: nothing in it is executed.

PyYAML is needed here only (the compiler is a development / CI tool; the engine imports the
compiled table, never this module).
"""
from __future__ import annotations

import re


def load_rule(text: str) -> dict:
    """The rule document: the text from the first line that starts with ``title:`` (CISA's
    files carry a README header before it)."""
    import yaml
    if text.startswith("title:"):
        body = text
    else:
        i = text.find("\ntitle:")
        if i < 0:
            raise ValueError("no 'title:' line")
        body = text[i + 1:]
    doc = yaml.safe_load(body)
    if not isinstance(doc, dict):
        raise ValueError("the rule is not a YAML mapping")
    return doc


def keyword_lists(doc: dict) -> tuple[dict[str, list[str]], str]:
    """(list name -> values in file order, condition text). Field selections are rejected."""
    det = doc.get("detection")
    if not isinstance(det, dict) or "condition" not in det:
        raise ValueError("detection has no condition")
    det = dict(det)
    cond = det.pop("condition")
    if not isinstance(cond, str):
        raise ValueError("condition must be one string")
    lists: dict[str, list[str]] = {}
    for name, vals in det.items():
        if not isinstance(vals, list):
            raise ValueError(f"{name}: field selections are not supported (keyword lists only)")
        for v in vals:
            if not isinstance(v, str):
                raise ValueError(f"{name}: non-string value {v!r}")
        lists[str(name)] = list(vals)
    return lists, cond


_TOK = re.compile(r"\s*(\(|\)|\band\b|\bor\b|\bnot\b|\b1 of\b|\ball of\b|[A-Za-z0-9_*]+)")


def parse_condition(s: str, lists: list[str]):
    """The condition as a tree: ("list", name) | ("and", [..]) | ("or", [..])."""
    toks = _TOK.findall(s)
    if "".join(toks).replace(" ", "") != s.replace(" ", ""):
        raise ValueError("unsupported condition syntax")
    pos = [0]

    def peek():
        return toks[pos[0]] if pos[0] < len(toks) else None

    def take():
        if pos[0] >= len(toks):
            raise ValueError("condition ends early")
        t = toks[pos[0]]
        pos[0] += 1
        return t

    def sel(pat):
        rx = re.compile("^" + re.escape(pat).replace(r"\*", ".*") + "$")
        out = [x for x in lists if rx.match(x)]
        if not out:
            raise ValueError(f"no list matches {pat!r}")
        return out

    def atom():
        t = take()
        if t == "(":
            e = orx()
            if take() != ")":
                raise ValueError("unbalanced parentheses")
            return e
        if t == "not":
            raise ValueError("'not' is not supported")
        if t in ("1 of", "all of"):
            return ("or" if t == "1 of" else "and", [("list", n) for n in sel(take())])
        if t not in lists:
            raise ValueError(f"unknown list {t}")
        return ("list", t)

    def andx():
        xs = [atom()]
        while peek() == "and":
            take()
            xs.append(atom())
        return xs[0] if len(xs) == 1 else ("and", xs)

    def orx():
        xs = [andx()]
        while peek() == "or":
            take()
            xs.append(andx())
        return xs[0] if len(xs) == 1 else ("or", xs)

    e = orx()
    if pos[0] != len(toks):
        raise ValueError("trailing tokens in condition")
    return e


def dnf(e, order: dict[str, int]) -> list[tuple[str, ...]]:
    """Disjunctive normal form: a list of clauses (tuples of list names in file order)."""
    if e[0] == "list":
        return [(e[1],)]
    if e[0] == "or":
        out: list[tuple[str, ...]] = []
        for x in e[1]:
            for c in dnf(x, order):
                if c not in out:
                    out.append(c)
        return out
    acc: list[tuple[str, ...]] = [()]
    for x in e[1]:
        acc = [tuple(sorted(set(a + b), key=lambda n: order[n])) for a in acc for b in dnf(x, order)]
    return acc
