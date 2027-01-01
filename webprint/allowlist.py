"""The IP allow-list (DESIGN.md section 29).

Addresses the user trusts, as exact IPs or CIDRs (IPv4 and IPv6) with a reason and an optional
expiry. An allow-listed address is still analysed and shown: ``apply`` marks its Threat IPs row
and anomalies (``allowlist`` keys) and ``ipstats.finish`` leaves the suppressed ones out of the
verdict totals, the Threat IPs ranking and the CLI alerts. Scores and verdicts are never changed.
An allow-listed address with a CISA indicator, threat intelligence (WEB-031, the run's
threat_ips, Splunk TI or ES threat activity) or a full kill chain is never hidden: it is a
``conflict``.

This is a post-analysis report pass, like Splunk context: pure, deterministic (expiry is taken
against the run's window end, never the clock) and idempotent. With no list (or an empty one)
it strips every mark and the report is byte-identical to one never allow-listed.

The file formats (CSV, plain text, JSON), their limits and their error codes are shared with
``splunk/ui/src/engine/allowlist.js`` byte for byte (``ir.vectors()["allowlist"]``). Imported
files are untrusted: size, line and entry limits, a strict grammar, reasons cleaned
(``context.clean``), forbidden JSON keys refused, and CSV cells formula-escaped on export.
"""
from __future__ import annotations

import hashlib
import json
import re
from typing import Iterable, Mapping, Sequence

from .context import clean
from .target import MESSAGES as TARGET_MESSAGES, _parse_one

ALLOWLIST_VERSION = 1
MAX_BYTES = 1 << 20
MAX_LINES = 20_000
MAX_LINE_BYTES = 1024
MAX_ENTRIES = 10_000
REASON_MAX = 200
ITEM_ECHO = 64
REPORT_MAX = 200                 # errors and warnings listed (the rest counted)
CONFLICTS_MAX = 500
JSON_MAX_DEPTH = 3
MIN_PREFIX = {4: 16, 6: 48}      # narrower than this is `too_broad` (an error)
BROAD_PREFIX = {4: 24, 6: 64}    # narrower than this is `broad` (a warning)
FORMATS = ("csv", "txt", "json")
IP_KEYS = ("ip", "cidr", "address", "net")
FIELD_KEYS = ("reason", "expires", "added")
JSON_TOP_KEYS = ("version", "entries", "generator", "digest")
FORBIDDEN_KEYS = ("__proto__", "constructor", "prototype")
CONFLICTS = ("cisa", "kill_chain", "splunk_ti", "threat_intel")

MESSAGES = {
    "too_large": "the file is larger than 1 MiB",
    "encoding": "not UTF-8 text: save the file as CSV UTF-8 or plain UTF-8 text",
    "too_many_lines": "more than 20000 lines",
    "line_too_long": "the line is longer than 1024 bytes",
    "too_many": "more than 10000 entries",
    "empty": TARGET_MESSAGES["empty"],
    "too_long": TARGET_MESSAGES["too_long"],
    "chars": TARGET_MESSAGES["chars"],
    "address": TARGET_MESSAGES["address"],
    "prefix": TARGET_MESSAGES["prefix"],
    "too_broad": TARGET_MESSAGES["too_broad"],
    "mapped": TARGET_MESSAGES["mapped"],
    "host_bits": "host bits are set",
    "expires": "expires must be YYYY-MM-DD or YYYY-MM-DDTHH:MM:SSZ (UTC, year 2000-2999)",
    "header": "no ip, cidr, address or net column in the CSV header",
    "header_semicolon": "no ip, cidr, address or net column in the CSV header (the file must be "
                        "comma-separated, not semicolons)",
    "columns": "more cells than the header",
    "quote": "unterminated or misplaced quote (a quoted cell must close on its own line)",
    "token": "unexpected text: a line is ITEM [expires=DATE] [# reason]",
    "json": "not valid JSON",
    "json_depth": "JSON nested deeper than 3 levels",
    "json_top": "the top level must be an object {\"version\": 1, \"entries\": [...]}",
    "json_entries": "entries must be a list",
    "version": "version must be 1",
    "version_config": "no entries list: this looks like a webprint config file or report, "
                      "not an allow-list",
    "entry_type": "an entry must be an object",
    "field_type": "a field must be a string or null",
    "forbidden_key": "forbidden key (__proto__, constructor or prototype)",
    # warnings
    "dup": "the same address or range appears earlier; the first one is kept",
    "no_reason": "no reason given",
    "reason_truncated": "the reason is longer than 200 characters and was shortened",
    "broad": "a wide range: wider than /24 (IPv4) or /64 (IPv6)",
    "unknown_column": "unknown column, ignored",
    "unknown_key": "unknown key, ignored",
    "digest_mismatch": "the digest does not match the entries: the file was edited after export",
    "added_ignored": "added is not a valid date and was ignored",
    "expired_now": "already expired at the run's window end",
}

_WS = " \t\n\r\f\v"
_WS_RUN = re.compile(r"[ \t\n\r\f\v]+")
_DATE = re.compile(r"([0-9]{4})-([0-9]{2})-([0-9]{2})(?:T([0-9]{2}):([0-9]{2}):([0-9]{2})Z)?")
_JSON_SPECIAL = re.compile(r'["\\\[\]{}]')
_FORMULA = "=+-@\t\r"
_NUMERIC = re.compile(r"-?[0-9]+(\.[0-9]+)?([eE]-?[0-9]+)?")
_ZERO = {4: 0, 6: 0}


class AllowlistError(ValueError):
    """An allow-list that cannot be used; ``errors`` as parse_text reports them."""

    def __init__(self, errors: list[dict]) -> None:
        self.errors = list(errors)
        super().__init__("; ".join(f"line {e['line']}: {e['code']}: {e['message']}"
                                   for e in self.errors[:5]) or "invalid allow-list")


# ------------------------------------------------------------------------------ small helpers

def _lower(s: str) -> str:
    """ASCII lower case only (A-Z), so both engines fold alike."""
    return "".join(chr(ord(c) + 32) if "A" <= c <= "Z" else c for c in s)


def _trim(s: str) -> str:
    return s.strip(_WS)


def _days_from_civil(y: int, m: int, d: int) -> int:
    y -= m <= 2
    era = y // 400
    yoe = y - era * 400
    doy = (153 * (m + (-3 if m > 2 else 9)) + 2) // 5 + d - 1
    doe = yoe * 365 + yoe // 4 - yoe // 100 + doy
    return era * 146097 + doe - 719468


def _leap(y: int) -> bool:
    return y % 4 == 0 and (y % 100 != 0 or y % 400 == 0)


_DIM = (31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31)


def expires_epoch(text) -> int | None:
    """Epoch seconds of an expiry (YYYY-MM-DD is the end of that UTC day, 23:59:59), or None
    when the text is not exactly one of the two forms (years 2000-2999)."""
    if not isinstance(text, str):
        return None
    m = _DATE.fullmatch(text)
    if not m:
        return None
    y, mo, d = int(m.group(1)), int(m.group(2)), int(m.group(3))
    if not (2000 <= y <= 2999 and 1 <= mo <= 12):
        return None
    dim = 29 if mo == 2 and _leap(y) else _DIM[mo - 1]
    if not 1 <= d <= dim:
        return None
    if m.group(4) is None:
        hh, mm, ss = 23, 59, 59
    else:
        hh, mm, ss = int(m.group(4)), int(m.group(5)), int(m.group(6))
        if hh > 23 or mm > 59 or ss > 59:
            return None
    return _days_from_civil(y, mo, d) * 86400 + hh * 3600 + mm * 60 + ss


def csv_cell(v) -> str:
    """report.js csvCell: quoted when needed, formula-escaped (a leading = + - @ TAB CR gets a
    "'" unless the cell is a plain number). A cell that is already "'"s before a formula
    character gets one more, so _csv_cells reads it back unchanged."""
    s = "" if v is None else str(v)
    t = s.lstrip("'")
    if t and t[0] in _FORMULA and not _NUMERIC.fullmatch(s):
        s = "'" + s
    if any(c in s for c in '",\r\n'):
        s = '"' + s.replace('"', '""') + '"'
    return s


def display(net: str) -> str:
    """A single address without its /32 or /128."""
    if ":" in net:
        return net[:-4] if net.endswith("/128") else net
    return net[:-3] if net.endswith("/32") else net


def _key(item: str):
    """(version, int, prefix) of a canonical net or address text, or None."""
    net, code = _parse_one(item, _ZERO, True)
    if code is not None:
        return None
    return (net.version, int(net.network_address), net.prefixlen)


def parse_item(item: str):
    """(net text, version, prefix, None) or (None, None, None, code) of one trimmed item."""
    if not item:
        return None, None, None, "empty"
    net, code = _parse_one(item, MIN_PREFIX)
    if code is not None:
        return None, None, None, code
    addr = item.split("/", 1)[0]
    host, _ = _parse_one(addr, _ZERO)
    if host is not None and int(host.network_address) != int(net.network_address):
        return str(net), net.version, net.prefixlen, "host_bits"
    return str(net), net.version, net.prefixlen, None


# ------------------------------------------------------------------------------ parsing

class _Out:
    def __init__(self, fmt: str) -> None:
        self.fmt = fmt
        self.errors: list[dict] = []
        self.warnings: list[dict] = []
        self.errors_more = 0
        self.warnings_more = 0
        self.entries: list[dict] = []
        self.seen: set[str] = set()
        self.lines = 0

    def _rec(self, line: int, item, code: str, message: str | None, where: str | None) -> dict:
        e = {"line": line, "item": clean(item, ITEM_ECHO) or "" if isinstance(item, str) else "",
             "code": code, "message": message or MESSAGES[code]}
        if where is not None:
            e["where"] = where
        return e

    def error(self, line, item, code, message=None, where=None) -> None:
        if len(self.errors) < REPORT_MAX:
            self.errors.append(self._rec(line, item, code, message, where))
        else:
            self.errors_more += 1

    def warn(self, line, item, code, message=None, where=None) -> None:
        if len(self.warnings) < REPORT_MAX:
            self.warnings.append(self._rec(line, item, code, message, where))
        else:
            self.warnings_more += 1

    def fatal(self, code: str, message: str | None = None) -> "_Out":
        self.entries = []
        self.errors = [self._rec(0, "", code, message, None)]
        self.errors_more = 0
        return self

    def entry(self, line: int, raw_ip, reason, expires, added, where=None) -> None:
        """Validate one entry's fields (raw strings or None) and keep it."""
        item = _trim(raw_ip) if isinstance(raw_ip, str) else ""
        net, version, plen, code = parse_item(item)
        if code == "host_bits":
            self.error(line, item, code, f"host bits are set: did you mean {net}?", where)
            return
        if code is not None:
            self.error(line, item, code, None, where)
            return
        exp = None
        if isinstance(expires, str) and _trim(expires):
            exp = _trim(expires)
            if expires_epoch(exp) is None:
                self.error(line, exp, "expires", None, where)
                return
        if net in self.seen:
            self.warn(line, item, "dup", None, where)
            return
        full = clean(reason, 1 << 30) if isinstance(reason, str) else None
        if full is None:
            r = ""
            self.warn(line, item, "no_reason", None, where)
        elif len(full) > REASON_MAX:
            r = clean(reason, REASON_MAX)
            self.warn(line, item, "reason_truncated", None, where)
        else:
            r = full
        ad = None
        if isinstance(added, str) and _trim(added):
            ad = _trim(added)
            if expires_epoch(ad) is None:
                self.warn(line, ad, "added_ignored", None, where)
                ad = None
        if plen < BROAD_PREFIX[version]:
            self.warn(line, item, "broad", None, where)
        self.seen.add(net)
        self.entries.append({"net": net, "reason": r, "expires": exp, "added": ad})

    def result(self) -> dict:
        if len(self.entries) > MAX_ENTRIES:
            self.fatal("too_many")
        return {"format": self.fmt, "entries": canonical(self.entries), "errors": self.errors,
                "errors_more": self.errors_more, "warnings": self.warnings,
                "warnings_more": self.warnings_more, "lines": self.lines}


def _split_lines(text: str) -> list[str]:
    """Split on LF only, one trailing CR stripped per line; a final empty line dropped."""
    lines = text.split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    return [x[:-1] if x.endswith("\r") else x for x in lines]


def _csv_cells(line: str):
    """The cells of one CSV record on one line (RFC 4180 quoting), or None on a quote error.
    Cells are trimmed of ASCII whitespace; one "'" of a run of "'"s before a formula character
    is removed (csv_cell adds it)."""
    cells = []
    i, n = 0, len(line)
    while True:
        while i < n and line[i] in " \t":
            i += 1
        if i < n and line[i] == '"':
            i += 1
            buf = []
            while True:
                if i >= n:
                    return None
                c = line[i]
                if c == '"':
                    if i + 1 < n and line[i + 1] == '"':
                        buf.append('"')
                        i += 2
                        continue
                    i += 1
                    break
                if c in "\r\n":
                    return None
                buf.append(c)
                i += 1
            while i < n and line[i] in " \t":
                i += 1
            cell = "".join(buf)
            if i < n and line[i] != ",":
                return None
        else:
            j = line.find(",", i)
            j = n if j < 0 else j
            cell = line[i:j]
            if '"' in cell:
                return None
            i = j
        cell = _trim(cell)
        if cell[:1] == "'" and cell.lstrip("'")[:1] in tuple(_FORMULA):
            cell = cell[1:]
        cells.append(cell)
        if i >= n:
            return cells
        i += 1                                   # the comma


def _header_index(cells: Sequence[str]):
    """{field: column} of a CSV header (the first ip alias, then reason/expires/added), and the
    unknown columns [(index, name)]; None without an ip column."""
    idx: dict[str, int] = {}
    unknown = []
    for i, c in enumerate(cells):
        k = _lower(c)
        if k in IP_KEYS and "ip" not in idx:
            idx["ip"] = i
        elif k in FIELD_KEYS and k not in idx:
            idx[k] = i
        else:
            unknown.append((i, c))
    if "ip" not in idx:
        return None, unknown
    return idx, unknown


def _is_csv_header(line: str) -> bool:
    cells = _csv_cells(line)
    return cells is not None and any(_lower(c) in IP_KEYS for c in cells)


def _first_content_line(lines: Sequence[str]) -> str | None:
    for x in lines:
        t = _trim(x)
        if t and not t.startswith("#"):
            return x
    return None


def _too_long(line: str) -> bool:
    return len(line) > MAX_LINE_BYTES // 4 and len(line.encode("utf-8")) > MAX_LINE_BYTES


def _parse_txt(lines: Sequence[str], out: _Out) -> None:
    for ln, raw in enumerate(lines, 1):
        if _too_long(raw):
            out.error(ln, "", "too_long", MESSAGES["line_too_long"])
            continue
        line = _trim(raw)
        if not line or line.startswith("#"):
            continue
        reason = None
        for i in range(1, len(line)):
            if line[i] == "#" and line[i - 1] in _WS:
                reason = line[i + 1:]
                line = _trim(line[:i])
                break
        toks = [t for t in _WS_RUN.split(line) if t]
        item = toks[0] if toks else ""
        expires = None
        bad = None
        for t in toks[1:]:
            if _lower(t[:8]) == "expires=" and expires is None:
                expires = t[8:]
                if not expires:
                    bad = t
                    break
            else:
                bad = t
                break
        if bad is not None:
            out.error(ln, bad, "token")
            continue
        out.entry(ln, item, reason, expires, None)


def _parse_csv(lines: Sequence[str], out: _Out) -> None:
    header = None
    for ln, raw in enumerate(lines, 1):
        if _too_long(raw):
            out.error(ln, "", "too_long", MESSAGES["line_too_long"])
            continue
        t = _trim(raw)
        if header is None:
            if not t or t.startswith("#"):
                continue
            cells = _csv_cells(raw)
            idx, unknown = _header_index(cells or [])
            if cells is None or idx is None:
                out.fatal("header", MESSAGES["header_semicolon" if ";" in raw else "header"])
                return
            for _, name in unknown:
                out.warn(ln, name, "unknown_column")
            header = (idx, len(cells))
            continue
        if not t:
            continue
        cells = _csv_cells(raw)
        if cells is None:
            out.error(ln, t, "quote")
            continue
        idx, width = header
        if len(cells) > width:
            out.error(ln, t, "columns")
            continue
        cells += [""] * (width - len(cells))
        get = (lambda k: cells[idx[k]] if k in idx else None)
        out.entry(ln, get("ip"), get("reason"), get("expires"), get("added"))
    if header is None:
        out.fatal("header")


def _json_depth_ok(text: str) -> bool:
    depth, in_str, skip = 0, False, -1
    for m in _JSON_SPECIAL.finditer(text):
        i = m.start()
        if i < skip:
            continue
        c = text[i]
        if in_str:
            if c == "\\":
                skip = i + 2
            elif c == '"':
                in_str = False
            continue
        if c == '"':
            in_str = True
        elif c in "[{":
            depth += 1
            if depth > JSON_MAX_DEPTH:
                return False
        elif c in "]}":
            depth -= 1
    return True


def _no_constant(name):
    raise ValueError(f"JSON constant {name} is not allowed")


def _is_one(v) -> bool:
    return type(v) in (int, float) and v == 1


def _parse_json(text: str, out: _Out) -> None:
    if not _json_depth_ok(text):
        out.fatal("json", MESSAGES["json_depth"])
        return
    try:
        # every number a double, as JSON.parse reads it: no int digit limit (a 5000-digit
        # literal is a ValueError for int() but a number for the browser engine)
        doc = json.loads(text, parse_constant=_no_constant, parse_int=float)
    except (ValueError, RecursionError):
        out.fatal("json")
        return
    if not isinstance(doc, dict):
        out.fatal("json", MESSAGES["json_top"])
        return
    keys = sorted(doc)
    if any(k in FORBIDDEN_KEYS for k in keys):
        out.fatal("forbidden_key")
        return
    if "entries" not in doc:
        out.fatal("version", MESSAGES["version_config"])
        return
    if not _is_one(doc.get("version")):
        out.fatal("version")
        return
    ents = doc["entries"]
    if not isinstance(ents, list):
        out.fatal("json", MESSAGES["json_entries"])
        return
    if len(ents) > MAX_ENTRIES:
        out.fatal("too_many")
        return
    for k in keys:
        if k not in JSON_TOP_KEYS:
            out.warn(0, k, "unknown_key")
    out.lines = len(ents)
    for i, e in enumerate(ents):
        ln, where = i + 1, f"entries[{i}]"
        if not isinstance(e, dict):
            out.error(ln, "", "entry_type", None, where)
            continue
        ekeys = sorted(e)
        if any(k in FORBIDDEN_KEYS for k in ekeys):
            out.error(ln, "", "forbidden_key", None, where)
            continue
        if any(not (v is None or isinstance(v, str)) for v in e.values()):
            out.error(ln, "", "field_type", None, where)
            continue
        ipk = next((k for k in IP_KEYS if k in e), None)
        for k in ekeys:
            if k not in FIELD_KEYS and k != ipk:
                out.warn(ln, k, "unknown_key", None, where)
        out.entry(ln, e.get(ipk) if ipk else None, e.get("reason"), e.get("expires"),
                  e.get("added"), where)
    dg = doc.get("digest")
    if isinstance(dg, str) and dg != (digest(out.entries) or ""):
        out.warn(0, "", "digest_mismatch")


def detect_format(text: str, name: str | None = None) -> str:
    """csv, txt or json: the extension of `name`, else the content (a `{` first means JSON, a
    first line with an ip/cidr/address/net cell means CSV, anything else is text). A .txt file
    whose first line is a CSV header is CSV."""
    ext = _lower(name.rsplit(".", 1)[-1]) if isinstance(name, str) and "." in name else ""
    lines = None
    if ext in ("csv", "json"):
        return ext
    if ext != "txt" and _trim(text).startswith("{"):
        return "json"
    lines = _split_lines(text)
    first = _first_content_line(lines)
    if first is not None and _is_csv_header(first):
        return "csv"
    return "txt"


def parse_text(data, fmt: str | None = None, name: str | None = None) -> dict:
    """Parse and validate an allow-list file (bytes or text). Returns {format, entries (the
    canonical list), errors, errors_more, warnings, warnings_more, lines}; any error means the
    file must not be applied (a whole-file error leaves entries empty)."""
    if fmt is not None and fmt not in FORMATS:
        raise ValueError(f"format must be one of {', '.join(FORMATS)}")
    if isinstance(data, (bytes, bytearray, memoryview)):
        b = bytes(data)
        if len(b) > MAX_BYTES:
            return _Out(fmt or "txt").fatal("too_large").result()
        try:
            text = b.decode("utf-8")
        except UnicodeDecodeError:
            return _Out(fmt or "txt").fatal("encoding").result()
    elif isinstance(data, str):
        try:
            n = len(data.encode("utf-8"))
        except UnicodeEncodeError:
            return _Out(fmt or "txt").fatal("encoding").result()
        if n > MAX_BYTES:
            return _Out(fmt or "txt").fatal("too_large").result()
        text = data
    else:
        raise TypeError("an allow-list is bytes or text")
    if text.startswith("\ufeff"):
        text = text[1:]
    f = fmt or detect_format(text, name)
    out = _Out(f)
    if f == "json":
        _parse_json(text, out)
        return out.result()
    lines = _split_lines(text)
    out.lines = len(lines)
    if len(lines) > MAX_LINES:
        return out.fatal("too_many_lines").result()
    if f == "csv":
        _parse_csv(lines, out)
    else:
        _parse_txt(lines, out)
    return out.result()


def parse_file(path, fmt: str | None = None) -> dict:
    """parse_text of a file (read as bytes; at most MAX_BYTES + 1 are read)."""
    from pathlib import Path
    p = Path(path)
    with open(p, "rb") as fp:
        b = fp.read(MAX_BYTES + 1)
    return parse_text(b, fmt, p.name)


# ------------------------------------------------------------------------------ the list

def _entry(e: Mapping) -> dict:
    return {"net": e["net"], "reason": e.get("reason") or "", "expires": e.get("expires"),
            "added": e.get("added")}


def canonical(entries: Iterable[Mapping]) -> list[dict]:
    """Entries sorted by (version, address, prefix), one per net (the first kept), as fresh
    dicts with exactly net, reason, expires and added."""
    seen: dict[str, dict] = {}
    for e in entries or ():
        n = e.get("net")
        if isinstance(n, str) and n not in seen and _key(n) is not None:
            seen[n] = _entry(e)
    return [seen[n] for n in sorted(seen, key=_key)]


def digest(entries: Iterable[Mapping]) -> str | None:
    """sha256 of the canonical list's net, expires and reason (added is left out); None when
    the list is empty."""
    c = canonical(entries)
    if not c:
        return None
    text = "\n".join(f"{e['net']}\t{e['expires'] or ''}\t{e['reason']}" for e in c)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def merge(current: Iterable[Mapping], incoming: Iterable[Mapping], mode: str = "merge") -> dict:
    """The list after importing `incoming` into `current` (merge: the incoming reason and expiry
    win, added keeps the current date unless the incoming one is set; replace: the incoming
    list), with the diff {added, changed: [{net, before, after}], removed, unchanged}. More than
    MAX_ENTRIES entries refuses the import: entries is `current` and errors names it."""
    if mode not in ("merge", "replace"):
        raise ValueError("mode must be merge or replace")
    cur = {e["net"]: e for e in canonical(current)}
    inc = canonical(incoming)
    out: dict[str, dict] = {} if mode == "replace" else dict(cur)
    diff = {"added": [], "changed": [], "removed": [], "unchanged": []}
    for e in inc:
        old = cur.get(e["net"])
        new = dict(e)
        if old is not None and new["added"] is None:
            new["added"] = old["added"]
        if old is None:
            diff["added"].append(new)
        elif (old["reason"], old["expires"]) != (new["reason"], new["expires"]):
            diff["changed"].append({"net": e["net"],
                                    "before": {"reason": old["reason"], "expires": old["expires"]},
                                    "after": {"reason": new["reason"], "expires": new["expires"]}})
        else:
            diff["unchanged"].append(new)
        out[e["net"]] = new
    if mode == "replace":
        inc_nets = {e["net"] for e in inc}
        diff["removed"] = [e for n, e in cur.items() if n not in inc_nets]
    entries = canonical(out.values())
    if len(entries) > MAX_ENTRIES:
        return {"entries": list(cur.values()), "diff": diff,
                "errors": [{"line": 0, "item": "", "code": "too_many",
                            "message": MESSAGES["too_many"]}]}
    return {"entries": entries, "diff": diff, "errors": []}


def _generator() -> str:
    from . import __version__
    return f"webprint {__version__}"


def export(entries: Iterable[Mapping], fmt: str, generator: str | None = None) -> str:
    """The canonical file text: csv (CRLF, formula-escaped cells), txt (LF) or json."""
    c = canonical(entries)
    if fmt == "csv":
        lines = ["ip,reason,expires"]
        for e in c:
            lines.append(",".join(csv_cell(x) for x in (display(e["net"]), e["reason"],
                                                         e["expires"] or "")))
        return "\r\n".join(lines) + "\r\n"
    if fmt == "txt":
        d = digest(c)
        out = [f"# webprint IP allow-list v1 \u2014 {len(c)} entries"
               + (f" \u2014 sha256 {d}" if d else "")]
        for e in c:
            line = display(e["net"])
            if e["expires"]:
                line += f"  expires={e['expires']}"
            if e["reason"]:
                line += f"  # {e['reason']}"
            out.append(line)
        return "\n".join(out) + "\n"
    if fmt == "json":
        doc = {"version": ALLOWLIST_VERSION,
               "generator": generator if generator is not None else _generator(),
               "digest": digest(c),
               "entries": [{"ip": display(e["net"]), "reason": e["reason"],
                            "expires": e["expires"], "added": e["added"]} for e in c]}
        return json.dumps(doc, indent=1, sort_keys=True, ensure_ascii=False) + "\n"
    raise ValueError(f"format must be one of {', '.join(FORMATS)}")


# ------------------------------------------------------------------------------ the report

class Matcher:
    """Longest-prefix match over a list of entries: one table per prefix length."""

    def __init__(self, entries: Iterable[Mapping]) -> None:
        tabs: dict[int, dict[int, dict]] = {4: {}, 6: {}}
        for e in entries:
            k = _key(e["net"])
            if k is not None:
                tabs[k[0]].setdefault(k[2], {}).setdefault(k[1], e)
        bits = {4: 32, 6: 128}
        self.tables = {v: [(p, ((1 << bits[v]) - 1) ^ ((1 << (bits[v] - p)) - 1), t)
                           for p, t in sorted(tabs[v].items(), reverse=True)] for v in (4, 6)}

    def find(self, text, max_prefix: int | None = None):
        """The most specific entry containing an address (or, with a CIDR, the whole net)."""
        if not isinstance(text, str):
            return None
        k = _key(text)
        if k is None:
            return None
        v, n, p = k
        if max_prefix is None and "/" in text:
            max_prefix = p
        for plen, mask, t in self.tables[v]:
            if max_prefix is not None and plen > max_prefix:
                continue
            e = t.get(n & mask)
            if e is not None:
                return e
        return None


def _addr_of(entity: str) -> str:
    return entity[3:].split("|", 1)[0]


def _mark_key(a: Mapping):
    """The address (ip anomalies) or net text (net anomalies) an anomaly is matched on."""
    kind, ent = a.get("kind"), a.get("entity")
    if not isinstance(ent, str):
        return None
    if kind == "ip" and ent.startswith("ip:"):
        return _addr_of(ent)
    if kind == "net" and ent.startswith("net:") and "/" in ent:
        return ent[4:]
    return None


def _strip(report: dict) -> set:
    """Remove every allow-list key; returns the keys (addresses and nets) whose marks held a
    threat_intel conflict, so a re-apply without the threat list keeps them."""
    ti = set()
    for r in ((report.get("ips") or {}).get("rows") or ()):
        m = r.pop("allowlist", None)
        if isinstance(m, dict) and "threat_intel" in (m.get("conflict") or ()):
            ti.add(r.get("ip"))
    for a in report.get("anomalies") or ():
        m = a.pop("allowlist", None)
        if isinstance(m, dict) and "threat_intel" in (m.get("conflict") or ()):
            ti.add(_mark_key(a))
    for c in report.get("campaigns") or ():
        c.pop("allowlist", None)
    t = (report.get("ips") or {}).get("totals")
    if isinstance(t, dict):
        t.pop("allowlisted", None)
    for d in _artex_items(report) + _artex_rollups(report):
        d.pop("allowlisted", None)
    report.pop("allowlist", None)
    ti.discard(None)
    return ti


def _artex_items(report: dict) -> list:
    """The report.artex entries that carry addresses (workers, name tokens, generic
    prefixes; design 0.1.7 7.3)."""
    a = report.get("artex")
    if not isinstance(a, dict):
        return []
    names = a.get("names") if isinstance(a.get("names"), dict) else {}
    out = []
    for lst in (a.get("workers"), names.get("tokens"), names.get("benign"), a.get("generic")):
        if isinstance(lst, list):
            out.extend(d for d in lst if isinstance(d, dict))
    return out


def _artex_rollups(report: dict) -> list:
    """The ips.rows[].artex and campaigns[].artex roll-ups (dicts)."""
    out = []
    for r in ((report.get("ips") or {}).get("rows") or ()):
        if isinstance(r, dict) and isinstance(r.get("artex"), dict):
            out.append(r["artex"])
    for c in report.get("campaigns") or ():
        if isinstance(c, dict) and isinstance(c.get("artex"), dict):
            out.append(c["artex"])
    return out


def _artex_allow(report: dict, m: "Matcher") -> None:
    """The authorised-tester rule for the allow-list (design 0.1.7 7.3, R26): a worker ID, a
    name token or a prefix seen only from allow-listed addresses is marked allowlisted, and so
    is the artex roll-up of an allow-listed address (ips.rows[].artex) and of a campaign whose
    addresses are all allow-listed (campaigns[].artex): the UI moves them to "authorised
    testing" ("matches an authorised tester entry; check it is your test"), like a
    cisa_authorized hit, and leaves them out of the counts. The marks are reversible (a re-apply
    strips them first). Marks stay leads; nothing else changes."""
    for d in _artex_items(report):
        ips = [ip for ip in d.get("ips") or () if isinstance(ip, str) and ip]
        if ips and all(m.find(ip) is not None for ip in ips):
            d["allowlisted"] = True
    for r in ((report.get("ips") or {}).get("rows") or ()):
        if (isinstance(r, dict) and isinstance(r.get("artex"), dict)
                and isinstance(r.get("ip"), str) and m.find(r["ip"]) is not None):
            r["artex"]["allowlisted"] = True
    for c in report.get("campaigns") or ():
        if not isinstance(c, dict) or not isinstance(c.get("artex"), dict):
            continue
        ips = [ip for ip in c.get("ips") or () if isinstance(ip, str) and ip]
        if ips and all(m.find(ip) is not None for ip in ips):
            c["artex"]["allowlisted"] = True


def threat_list_digest(threat_ips: Iterable[str]) -> str:
    items = sorted({_trim(str(x)) for x in threat_ips if _trim(str(x))})
    return hashlib.sha256("\n".join(items).encode("utf-8")).hexdigest()


def apply(report: dict, entries, threat_ips: Sequence[str] | None = None) -> dict:
    """Mark the report's Threat IPs rows, ip and net anomalies and campaigns with the active
    entries (in place) and finalize. Earlier marks are removed first; an empty or missing list
    leaves the report as if never allow-listed. `threat_ips` is the run's effective threat list
    (static plus the Splunk feed): its addresses are conflicts. Without it, the threat_intel
    conflicts of earlier marks are kept."""
    old = report.get("allowlist")
    old_tld = old.get("ti_list_digest") if isinstance(old, dict) else None
    prev_ti = _strip(report)
    ents = canonical(entries or ())
    if not ents:
        from .ipstats import finish
        finish(report)
        return report
    win = report.get("window")
    wend_text = win.get("end") if isinstance(win, dict) else None
    wend = expires_epoch(wend_text)
    active, expired = [], []
    for e in ents:
        (expired if e["expires"] is not None and wend is not None
         and expires_epoch(e["expires"]) < wend else active).append(e)
    m_act, m_exp = Matcher(active), Matcher(expired)
    rows = (report.get("ips") or {}).get("rows") or []
    exp_hit: set = set()
    for r in rows:
        e = m_act.find(r.get("ip"))
        if e is not None:
            r["allowlist"] = {"net": e["net"], "conflict": []}
        elif m_exp.find(r.get("ip")) is not None:
            exp_hit.add(r.get("ip"))
    _artex_allow(report, m_act)
    for a in report.get("anomalies") or ():
        k = _mark_key(a)
        if k is None:
            continue
        e = m_act.find(k)
        if e is not None:
            a["allowlist"] = {"net": e["net"], "conflict": []}
        elif a.get("kind") == "ip" and m_exp.find(k) is not None:
            exp_hit.add(k)
    report["allowlist"] = {
        "version": ALLOWLIST_VERSION, "digest": digest(ents), "entries": len(ents),
        "active": len(active), "expired": len(expired),
        "evaluated_at": wend_text if wend is not None else None,
        "expired_hits": len(exp_hit),
        "hits": [{"net": e["net"], "reason": e["reason"], "expires": e["expires"], "ips": 0,
                  "anomalies": 0} for e in active],
        "ti_list_digest": threat_list_digest(threat_ips) if threat_ips is not None else old_tld,
    }
    return finalize(report, threat_ips, _prev_ti=prev_ti)


def finalize(report: dict, threat_ips: Sequence[str] | None = None, *, _prev_ti=None) -> dict:
    """Recompute conflicts, suppression, the campaigns' marks, report.allowlist's counts and
    ipstats.finish from the marks already on the report (after a context attach, which can
    change the Splunk TI conflicts). Needs no entries. Without `threat_ips` the threat_intel
    conflicts already on the marks are kept."""
    from .config import NetClassifier
    from .ipstats import finish
    al = report.get("allowlist")
    if not isinstance(al, dict):
        return report
    ips = report.get("ips") if isinstance(report.get("ips"), dict) else {}
    rows = ips.get("rows") or []
    anoms = report.get("anomalies") or []
    if _prev_ti is None:
        _prev_ti = set()
        for r in rows:
            m = r.get("allowlist")
            if isinstance(m, dict) and "threat_intel" in (m.get("conflict") or ()):
                _prev_ti.add(r.get("ip"))
        for a in anoms:
            m = a.get("allowlist")
            if isinstance(m, dict) and "threat_intel" in (m.get("conflict") or ()):
                _prev_ti.add(_mark_key(a))
    if threat_ips is not None:
        al["ti_list_digest"] = threat_list_digest(threat_ips)
    try:
        ti_cls = NetClassifier(list(threat_ips)) if threat_ips else None
    except ValueError:
        ti_cls = None
    ctx = report.get("context")
    ctx_ips = ctx.get("ips") if isinstance(ctx, dict) and isinstance(ctx.get("ips"), dict) else {}
    by_ip: dict[str, list] = {}
    for a in anoms:
        if a.get("kind") == "ip" and isinstance(a.get("entity"), str) and a["entity"].startswith("ip:"):
            by_ip.setdefault(_addr_of(a["entity"]), []).append(a)
    row_of = {r.get("ip"): r for r in rows}

    def own(a: Mapping, key) -> set:
        w = set()
        if a.get("cisa"):
            w.add("cisa")
        if any(isinstance(s, dict) and s.get("kind") == "threat_intel_ip"
               for s in a.get("signals") or ()):
            w.add("threat_intel")
        if threat_ips is None and key in _prev_ti:
            w.add("threat_intel")
        return w

    def why(addr) -> set:
        w = set()
        r = row_of.get(addr)
        if r is not None:
            if r.get("cisa") is not None:
                w.add("cisa")
            if r.get("full_chain") is True:
                w.add("kill_chain")
        w.update(INTEL_CONFLICT[k] for k in intel_reasons(
            addr, r, by_ip.get(addr, ()), ctx_ips, ti_cls,
            _prev_ti if threat_ips is None else None))
        for a in by_ip.get(addr, ()):
            if a.get("cisa"):
                w.add("cisa")
        return w

    memo: dict = {}

    def why_m(addr) -> set:
        if addr not in memo:
            memo[addr] = why(addr)
        return memo[addr]

    for r in rows:
        m = r.get("allowlist")
        if isinstance(m, dict):
            m["conflict"] = sorted(why_m(r.get("ip")))
    marked_rows = [r for r in rows if isinstance(r.get("allowlist"), dict)]
    row_keys = [(_key(r.get("ip")), r) for r in marked_rows]
    for a in anoms:
        m = a.get("allowlist")
        if not isinstance(m, dict):
            continue
        k = _mark_key(a)
        if a.get("kind") == "ip":
            w = set(why_m(k))
        else:
            w = own(a, k)
            nk = _key(k)
            if nk is not None:
                v, n, p = nk
                bits = 32 if v == 4 else 128
                for rk, r in row_keys:
                    if rk is not None and rk[0] == v and rk[1] >> (bits - p) == n >> (bits - p):
                        w |= why_m(r.get("ip"))
        m["conflict"] = sorted(w)
    # counts
    hits = [h for h in al.get("hits") or () if isinstance(h, dict)]
    hit_of = {h.get("net"): h for h in hits}
    for h in hits:
        h["ips"] = h["anomalies"] = 0
    sup_rows = sup_an = n_an = 0
    conf: dict = {}
    for r in marked_rows:
        m = r["allowlist"]
        h = hit_of.get(m["net"])
        if h is not None:
            h["ips"] += 1
        if m["conflict"]:
            conf[r.get("ip")] = (m["net"], m["conflict"])
        elif (r.get("anomalies") or 0) > 0:
            sup_rows += 1
    for a in anoms:
        m = a.get("allowlist")
        if not isinstance(m, dict):
            continue
        n_an += 1
        h = hit_of.get(m["net"])
        if h is not None:
            h["anomalies"] += 1
        if not m["conflict"]:
            sup_an += 1
        elif a.get("kind") == "ip":
            addr = _mark_key(a)
            if addr not in conf:
                conf[addr] = (m["net"], m["conflict"])
    n_camp = 0
    camp_rows: dict[str, list] = {}
    for r in marked_rows:
        for cid in r.get("campaigns") or ():
            camp_rows.setdefault(cid, []).append(r)
    for c in report.get("campaigns") or ():
        members = camp_rows.get(c.get("id"))
        if members:
            n_camp += 1
            c["allowlist"] = {"ips": len(members),
                              "conflict": any(bool(r["allowlist"]["conflict"]) for r in members)}
    order = sorted((k for k in conf if _key(k) is not None), key=_key)
    reason_of = {h.get("net"): h.get("reason", "") for h in hits}
    conflicts = [{"ip": k, "net": conf[k][0], "reason": reason_of.get(conf[k][0], ""),
                  "why": list(conf[k][1])} for k in order]
    al["matched"] = {"ips": len(marked_rows), "anomalies": n_an, "campaigns": n_camp}
    al["suppressed"] = {"ips": sup_rows, "anomalies": sup_an}
    al["hits"] = [h for h in hits if h["ips"] or h["anomalies"]]
    al["conflicts"] = conflicts[:CONFLICTS_MAX]
    al["conflicts_more"] = max(0, len(conflicts) - CONFLICTS_MAX)
    finish(report)
    return report


# The threat-intelligence evidence of an address (shared with the High-fidelity families,
# hifi.py, so the two features never disagree on what counts as threat intelligence): reason
# code -> the allow-list conflict it raises.
INTEL_CONFLICT = {"splunk_ip_intel": "splunk_ti", "splunk_threat_activity": "splunk_ti",
                  "splunk_context": "splunk_ti", "threat_list": "threat_intel",
                  "threat_intel_ip": "threat_intel", "threat_list_prev": "threat_intel"}
INTEL_ORDER = ("threat_list", "threat_intel_ip", "threat_list_prev", "splunk_ip_intel",
               "splunk_threat_activity", "splunk_context")


def intel_reasons(addr, row, anoms, ctx_ips, ti_cls, prev_ti=None) -> list:
    """The threat-intelligence reason codes of an address, in INTEL_ORDER: its Threat IPs row's
    Splunk context (ip_intel hit, ES threat activity), report.context.ips, the effective threat
    list (`ti_cls`), its anomalies' WEB-031 threat_intel_ip signals, and the threat_intel marks
    of an earlier apply (`prev_ti`, used when no threat list is given)."""
    got = set()
    if isinstance(row, Mapping):
        c = row.get("ctx")
        if isinstance(c, dict):
            ti = c.get("ti")
            if isinstance(ti, dict) and ti.get("hit") is True:
                got.add("splunk_ip_intel")
            tm = c.get("tm")
            if type(tm) in (int, float) and tm > 0:
                got.add("splunk_threat_activity")
    x = ctx_ips.get(addr) if isinstance(addr, str) and isinstance(ctx_ips, Mapping) else None
    if isinstance(x, dict) and (x.get("ti") or x.get("activity")):
        got.add("splunk_context")
    if ti_cls is not None and isinstance(addr, str) and ti_cls.contains(addr):
        got.add("threat_list")
    if prev_ti is not None and addr in prev_ti:
        got.add("threat_list_prev")
    for a in anoms or ():
        if any(isinstance(sg, dict) and sg.get("kind") == "threat_intel_ip"
               for sg in a.get("signals") or ()):
            got.add("threat_intel_ip")
    return [k for k in INTEL_ORDER if k in got]


def suppressed_row(row: Mapping) -> bool:
    """A Threat IPs row hidden by the allow-list: marked, with anomalies, no conflict."""
    m = row.get("allowlist")
    return isinstance(m, dict) and not m.get("conflict") and (row.get("anomalies") or 0) > 0


def suppressed_anomaly(a: Mapping) -> bool:
    """An anomaly hidden by the allow-list: marked, no conflict."""
    m = a.get("allowlist")
    return isinstance(m, dict) and not m.get("conflict")


def load(paths: Sequence, fmt: str | None = None) -> tuple[list[dict], list[str]]:
    """The merged list of allow-list files (in order). Raises AllowlistError with
    "FILE:LINE: code: message" lines on any error; returns (entries, warning lines)."""
    entries: list[dict] = []
    warns: list[str] = []
    bad: list[dict] = []
    lines: list[str] = []
    for p in paths:
        res = parse_file(p, fmt)
        for e in res["errors"]:
            bad.append(e)
            lines.append(f"{p}:{e['line']}: {e['code']}: {e['message']}"
                         + (f" ({e['item']})" if e["item"] else ""))
        if res["errors_more"]:
            lines.append(f"{p}: {res['errors_more']} more errors")
        for w in res["warnings"]:
            warns.append(f"{p}:{w['line']}: {w['code']}: {w['message']}"
                         + (f" ({w['item']})" if w["item"] else ""))
        if res["warnings_more"]:
            warns.append(f"{p}: {res['warnings_more']} more warnings")
        if not res["errors"]:
            m = merge(entries, res["entries"], "merge")
            if m["errors"]:
                bad.extend(m["errors"])
                lines.append(f"{p}:0: too_many: {MESSAGES['too_many']}")
            else:
                entries = m["entries"]
    if bad:
        err = AllowlistError(bad)
        err.lines = lines
        raise err
    return entries, warns


__all__ = ["ALLOWLIST_VERSION", "MAX_BYTES", "MAX_LINES", "MAX_LINE_BYTES", "MAX_ENTRIES",
           "REASON_MAX", "MIN_PREFIX", "BROAD_PREFIX", "MESSAGES", "AllowlistError",
           "expires_epoch", "csv_cell", "display", "parse_item", "detect_format", "parse_text",
           "parse_file", "canonical", "digest", "merge", "export", "Matcher", "apply",
           "finalize", "suppressed_row", "suppressed_anomaly", "load", "threat_list_digest"]


# ------------------------------------------------------------------------------ test vectors

# Parse cases: (input, format, name). An input is text, or ("hex", "...") for raw bytes.
_LONG = "203.0.113.9  # " + "r" * 1100
PARSE_CASES = [
    ("ip,reason,expires\n203.0.113.7,Qualys external scan CHG-1234,2027-01-31\n"
     "198.51.100.0/24,Partner NAT range,\n2001:db8:10::/48,\"Monitoring, EU\",2027-06-30T00:00:00Z\n",
     None, "allow.csv"),
    ("Reason,CIDR,Expires,Owner\r\n\"Said \"\"hi\"\"\",198.51.100.7,,ops\r\n\r\nx,198.51.100.8\r\n"
     "a,198.51.100.9,,b,c\r\n", None, "x.csv"),
    ("# exported\n\nAddress , reason\n'=1.2.3.4,y\n203.0.113.20,'=HYPERLINK(\"\"x\"\")\n"
     "203.0.113.21,\"'=SUM(A1)\"\n203.0.113.22,'-1\n203.0.113.23, \"spaced\" \n"
     "203.0.113.24,\"open\n203.0.113.25,\"a\"b\n203.0.113.26,a\"b\n", "csv", None),
    ("ip;reason\n203.0.113.7;x\n", None, "semi.csv"),
    ("reason,expires\nx,2027-01-01\n", None, "nohead.csv"),
    ("\n\n", "csv", None),
    ("ip,reason\n203.0.113.30,a\rb\n203.0.113.31,\"a\rb\"\n", None, "cr.csv"),
    ("ip,reason\n203.0.113.40,first\n203.0.113.40/32,again\n203.0.113.41,\n", None, "dup.csv"),
    ("ip,reason\n203.0.113.50,x\n", None, "list.txt"),
    ("# webprint IP allow-list v1\n203.0.113.7  expires=2027-01-31  # Qualys external scan CHG-1234\n"
     "198.51.100.0/24                  # Partner NAT range\n2001:db8:10::/48\n\n"
     "  203.0.113.8\tEXPIRES=2027-01-31T18:00:00Z\t# tabbed # with hash\r\n"
     "203.0.113.9#nospace\n203.0.113.10 expires=2027-01-01 expires=2027-01-02\n"
     "203.0.113.11 bogus\n203.0.113.12 expires=\n203.0.113.13 #\n", None, "a.txt"),
    ("203.0.113.0/15\n203.0.0.0/16\n203.0.0.0/20\n203.0.113.0/24\n1.2.3.4/24\n2001:db8::/47\n"
     "2001:db8::/48\n2001:db8::/56\n2001:db8::/64\n2001:db8::1/64\n::ffff:1.2.3.4\n::ffff:0102:0304\n"
     "::1.2.3.4\nfe80::1%eth0\n[2001:db8::1]\n1.2.3.4:80\n01.2.3.4\n1.2.3.256\n1.2.3.4/33\n"
     "1.2.3.4//32\n2001:DB8::ABCD\n2001:db8:0:0:0:0:0:1\n1.2.3.4/032\n" + "1" * 50 + "\n", "txt", None),
    ("203.0.113.1 expires=2027-02-30\n203.0.113.2 expires=2028-02-29\n203.0.113.3 expires=2100-02-29\n"
     "203.0.113.4 expires=1999-12-31\n203.0.113.5 expires=3000-01-01\n"
     "203.0.113.6 expires=2027-01-01t00:00:00z\n203.0.113.7 expires=2027-01-01T24:00:00Z\n"
     "203.0.113.8 expires=2027-1-1\n203.0.113.9 expires=2027-12-31T23:59:59Z\n"
     "203.0.113.10 expires=2027-01-01T00:00:00\n", "txt", None),
    ("203.0.113.60  # " + "long reason " * 30 + "\n203.0.113.61  # a\u2028b\u00e9\U0001F600\x07c\u202ed\n",
     "txt", None),
    (_LONG + "\n203.0.113.70  # ok\n", "txt", None),
    ("x\n" * 230, "txt", None),
    ("ip\n" + "203.0.113.80\n" * 230, "csv", None),
    ('{"version": 1, "entries": [{"ip": "203.0.113.7", "reason": "Qualys", "expires": "2027-01-31", '
     '"added": "2026-12-26"}, {"cidr": "198.51.100.0/24", "reason": null}, '
     '{"address": "2001:db8::/48", "net": "2001:db8::/49", "x": "y"}, {"net": "203.0.113.8", '
     '"added": "yesterday"}], "generator": "anything", "extra": 1}', None, "a.json"),
    ('{"version": 1.0, "entries": []}', None, "b.json"),
    ('{"version": true, "entries": []}', None, "c.json"),
    ('{"version": "1", "entries": []}', None, "d.json"),
    ('{"allow_cidrs": ["10.0.0.0/8"], "known_scanners": []}', None, "config.json"),
    ('[{"ip": "1.2.3.4"}]', None, "e.json"),
    ('{"version": 1, "entries": {"ip": "1.2.3.4"}}', None, "f.json"),
    ('{"version": 1, "entries": [1, "x", null, [], {"ip": 5}, {"ip": "203.0.113.9", "reason": true}, '
     '{"ip": "203.0.113.10", "constructor": "x"}, {"prototype": null}, {"__proto__": "x"}, '
     '{"ip": "203.0.113.11", "reason": "b", "reason": "last wins"}]}', None, "g.json"),
    ('{"__proto__": {"x": 1}, "version": 1, "entries": []}', None, "h.json"),
    ('{"version": 1, "entries": [{"ip": NaN}]}', None, "i.json"),
    ('{"version": 1, "entries": [{"ip": "1.2.3.4", "deep": {"a": [1]}}]}', None, "j.json"),
    ('{"version": 1, "entries": [{"ip": "203.0.113.5", "reason": "x [{]} \\" \\\\"}]}', None, "k.json"),
    ('{"version": 1, "entries": [{"ip": "203.0.113.5"}], "digest": "00"}', None, "l.json"),
    ('{"version": 1, "entries": [], ', None, "m.json"),
    ('  {"version": 1, "entries": [{"ip": "203.0.113.5", "reason": "\\ud800x"}]}', None, None),
    ("{not json", "txt", None),
    ("x\ud800y\n", None, "s.txt"),
    (("hex", "efbbbf69702c726561736f6e0d0a3230332e302e3131332e372c6f6b0d0a"), None, "bom.csv"),
    (("hex", "efbbbfefbbbf3230332e302e3131332e370a"), None, "bom2.txt"),
    (("hex", "3230332e302e3131332e3720ff0a"), None, "bad.txt"),
    (("hex", "1f8b0800"), None, "x.csv.gz"),
    (("hex", ""), None, "empty.txt"),
    ('{"version":1,"entries":[{"ip":"1.2.3.4","reason":"r"}],"x":' + "1" * 5000 + "}", None, "big.json"),
    ('{"version": 1, "entries": [], "x": -' + "9" * 5000 + "}", None, "big2.json"),
    ('{"version": 1' + "0" * 4400 + ', "entries": []}', None, "big3.json"),
    ("ip,reason\r\n203.0.113.7,''=SUM(A1)\r\n203.0.113.8,'=x\r\n203.0.113.9,'''-1\r\n"
     "203.0.113.10,'-1\r\n203.0.113.11,''\r\n", None, "quotes.csv"),
]

_CELLS = ["", "a", "=1+1", "+x", "-x", "@x", "\tx", "\rx", "-1", "-1.5", "1e5", "-2E-3", "+1",
          "'=x", "''=x", "'-1", "''@", "'", "''", "'a", 'a"b', "a,b", "a\nb", "a\r", "=", "-", "1.",
          "\u00e9", "=\u00e9"]
_EXPIRES = ["2027-01-31", "2027-01-31T18:00:00Z", "2000-01-01", "2999-12-31T23:59:59Z",
            "2028-02-29", "2027-02-29", "2026-12-14", "2026-12-14T23:59:56Z", "2026-12-13",
            "1970-01-01", "2027-13-01", "2027-00-10", "2027-01-00", "2027-01-31T23:60:00Z",
            " 2027-01-31", "2027-01-31Z", None, 20270131]

_T0 = 1_797_206_400.0          # 2026-12-14T00:00:00Z


def _vrow(ip: str, anomalies: int = 1, requests: int = 10, **kw) -> dict:
    r = {"ip": ip, "anomalies": anomalies, "requests": requests, "verdict": None, "max_risk": None,
         "baseline": "new", "time_to_block_s": None, "time_to_detect_s": None, "buckets": [0],
         "attacks": [], "assets": {"hosts": ["h"], "apim_apis": [], "app_sites": [], "origins": []},
         "devices": [], "cisa": None, "full_chain": False, "campaigns": [], "resources": [],
         "asn": "AS1", "country": "ZZ"}
    r.update(kw)
    return r


def _van(entity: str, risk: int, verdict: str, kind: str = "ip", **kw) -> dict:
    a = {"entity": entity, "kind": kind, "session_id": f"s-{entity}",
         "analysis": {"risk_score": risk, "verdict": verdict}, "signals": [], "cisa": None}
    a.update(kw)
    return a


def _vreport() -> dict:
    atk = [{"id": "sqli", "mitre": ["T1190"], "sessions": 1, "requests": 5, "blocked": 1,
            "failed": 0, "succeeded": 1}]
    rows = [
        _vrow("203.0.113.7", requests=50, attacks=atk, campaigns=["K1"], time_to_block_s=5.5,
              time_to_detect_s=2.25),
        _vrow("203.0.113.8", cisa={"strength": "strong"}, campaigns=["K1"]),
        _vrow("203.0.113.9", full_chain=True),
        _vrow("203.0.113.10", ctx={"ti": {"hit": True, "w": 50, "fed": False}, "tm": 0}),
        _vrow("203.0.113.11", ctx={"ti": {"hit": False}, "tm": 2}),
        _vrow("203.0.113.12", anomalies=0, requests=3),
        _vrow("203.0.113.13"),
        _vrow("198.51.100.5", attacks=atk, campaigns=["K2"]),
        _vrow("198.51.100.6", requests=7),
        _vrow("192.0.2.1", requests=99, attacks=atk, time_to_block_s=1.0),
        _vrow("2001:db8:5::96", requests=11),
        _vrow("192.0.2.2", requests=4),
    ]
    anoms = [
        _van("ip:203.0.113.7", 9, "likely_malicious"),
        _van("ip:203.0.113.7|curl", 4, "suspicious"),
        _van("ip:203.0.113.8", 8, "likely_malicious", cisa={"ids": ["c:1"]}),
        _van("ip:203.0.113.9", 10, "likely_malicious"),
        _van("ip:203.0.113.10", 6, "suspicious"),
        _van("ip:203.0.113.11", 7, "likely_malicious"),
        _van("ip:203.0.113.13", 5, "suspicious",
             signals=[{"kind": "threat_intel_ip", "pillar": "structure", "severity": 3}]),
        _van("ip:198.51.100.5", 9, "likely_malicious"),
        _van("ip:198.51.100.6", 3, "benign"),
        _van("ip:192.0.2.1", 9, "likely_malicious"),
        _van("ip:2001:db8:5::96", 8, "likely_malicious"),
        _van("ip:192.0.2.2", 2, "benign", suppressed="known scanner"),
        _van("ip:192.0.2.77", 6, "suspicious"),
        _van("net:198.51.100.0/24", 6, "suspicious", kind="net"),
        _van("net:203.0.113.0/24", 6, "suspicious", kind="net"),
        _van("net:AS64500", 6, "suspicious", kind="net"),
        _van("key:abc", 6, "suspicious", kind="key"),
    ]
    return {
        "window": {"start": "2026-12-14T00:00:06Z", "end": "2026-12-14T23:59:56Z"},
        "anomalies": anoms,
        "campaigns": [{"id": "K1"}, {"id": "K2"}, {"id": "K3"}],
        "context": {"ips": {"198.51.100.6": {"activity": {"n": 1}}}},
        "ips": {"rows": rows, "buckets": 1, "series": {"malicious": [0]},
                "compare": {"previous": {"from": 0, "to": 0, "malicious": 0},
                            "current": {"from": 0, "to": 1, "malicious": 0}},
                "totals": {"baseline": "used", "requests": 245, "ips": len(rows),
                           "resources": {"rows": [], "subscriptions": [], "resource_groups": []}},
                "attack_types": [], "assets": [],
                "geo": {"asn": [["AS1", 12, 0]], "country": [["ZZ", 12, 0]]}},
    }


_VENTRIES = [
    {"net": "203.0.113.0/24", "reason": "the /24", "expires": None, "added": None},
    {"net": "203.0.113.7/32", "reason": "scanner", "expires": "2027-01-31", "added": "2026-12-01"},
    {"net": "203.0.113.8/32", "reason": "cisa one", "expires": None, "added": None},
    {"net": "203.0.113.9/32", "reason": "chain", "expires": None, "added": None},
    {"net": "203.0.113.10/32", "reason": "splunk ti", "expires": None, "added": None},
    {"net": "203.0.113.11/32", "reason": "threat match", "expires": None, "added": None},
    {"net": "198.51.100.0/25", "reason": "half", "expires": "2026-12-14T23:59:56Z", "added": None},
    {"net": "192.0.2.1/32", "reason": "expired", "expires": "2026-12-14T23:59:55Z", "added": None},
    {"net": "192.0.2.2/32", "reason": "scanner too", "expires": "2026-12-14", "added": None},
    {"net": "192.0.2.77/32", "reason": "tlist", "expires": None, "added": None},
    {"net": "2001:db8::/48", "reason": "v6", "expires": None, "added": None},
]


def _apply_case(name: str, report: dict, entries, threat_ips, then=None) -> dict:
    from .ir import canonical as canon
    r = json.loads(json.dumps(report))
    inp = canon(r)
    apply(r, entries, threat_ips)
    if then is not None:
        then(r)
    return {"name": name, "report": inp, "entries": entries, "threat_ips": threat_ips,
            "then": then.__name__ if then is not None else None, "out": canon(r)}


def _then_ctx(r: dict) -> None:
    """A context post-pass gives a suppressed row a Splunk TI hit, then finalize."""
    for row in r["ips"]["rows"]:
        if row["ip"] == "198.51.100.5":
            row["ctx"] = {"ti": {"hit": True}}
    finalize(r)


def _then_reapply(r: dict) -> None:
    """Re-apply the same list without the threat list (an imported report)."""
    apply(r, _VENTRIES, None)


def _then_clear(r: dict) -> None:
    apply(r, [], None)


THEN = {"_then_ctx": _then_ctx, "_then_reapply": _then_reapply, "_then_clear": _then_clear}


def vectors() -> dict:
    """ir.vectors()["allowlist"]: parse, csv_cell, expires, canonical/digest, merge, export and
    apply cases; engine/allowlist.js must give the same results byte for byte."""
    from .ipstats import finish
    parse = []
    for data, fmt, name in PARSE_CASES:
        if isinstance(data, tuple):
            inp = {"hex": data[1]}
        elif any(0xD800 <= ord(c) <= 0xDFFF for c in data):
            inp = {"json": json.dumps(data)}     # a lone surrogate: JSON text, ASCII escaped
        else:
            inp = {"text": data}
        raw = bytes.fromhex(data[1]) if isinstance(data, tuple) else data
        parse.append({"input": inp, "format": fmt, "name": name,
                      "result": parse_text(raw, fmt, name)})
    lists = [[], _VENTRIES, [
        {"net": "198.51.100.7/32", "reason": "=HYPERLINK(\"x\")", "expires": None, "added": None},
        {"net": "198.51.100.8/32", "reason": "caf\u00e9 \u2014 \U0001F600, \"q\"", "expires": "2027-01-01",
         "added": "2026-12-26"},
        {"net": "2001:db8:1::1/128", "reason": "", "expires": "2027-01-01T00:00:00Z", "added": None},
        {"net": "198.51.100.7/32", "reason": "dup dropped", "expires": None, "added": None},
        {"net": "not a net", "reason": "dropped", "expires": None, "added": None},
    ]]
    merges = []
    a, b = lists[1][:6], [dict(e, reason=e["reason"] + "!") if i % 2 else dict(e, added=None)
                          for i, e in enumerate(lists[1][3:9])]
    for cur, inc in ((a, b), ([], a), (a, []), (lists[2], lists[1])):
        for mode in ("merge", "replace"):
            merges.append({"current": cur, "incoming": inc, "mode": mode,
                           "result": merge(cur, inc, mode)})
    exports = []
    for lst in lists:
        exports.append({"entries": lst, "canonical": canonical(lst), "digest": digest(lst),
                        **{f: export(lst, f, "webprint test") for f in FORMATS}})
    base = _vreport()
    finish(base)
    applies = [
        _apply_case("threat list", base, _VENTRIES, ["192.0.2.77", "10.0.0.0/8"]),
        _apply_case("no threat list", base, _VENTRIES, None),
        _apply_case("empty threat list", base, _VENTRIES, []),
        _apply_case("ctx then finalize", base, _VENTRIES, ["192.0.2.77"], _then_ctx),
        _apply_case("reapply without the list", base, _VENTRIES, ["192.0.2.77"], _then_reapply),
        _apply_case("clear", base, _VENTRIES, ["192.0.2.77"], _then_clear),
        _apply_case("empty list", base, [], None),
        _apply_case("no window", dict(base, window=None), _VENTRIES, None),
    ]
    return {"messages": MESSAGES,
            "limits": {"MAX_BYTES": MAX_BYTES, "MAX_LINES": MAX_LINES,
                       "MAX_LINE_BYTES": MAX_LINE_BYTES, "MAX_ENTRIES": MAX_ENTRIES,
                       "REASON_MAX": REASON_MAX, "REPORT_MAX": REPORT_MAX,
                       "CONFLICTS_MAX": CONFLICTS_MAX, "MIN_PREFIX": {str(k): v for k, v in MIN_PREFIX.items()},
                       "BROAD_PREFIX": {str(k): v for k, v in BROAD_PREFIX.items()}},
            "parse": parse,
            "csv_cell": [[c, csv_cell(c)] for c in _CELLS],
            "expires": [[x, expires_epoch(x)] for x in _EXPIRES],
            "merge": merges, "export": exports, "apply": applies,
            "threat_list_digest": [[x, threat_list_digest(x)] for x in
                                   ([], ["1.2.3.4", " 1.2.3.4 ", "10.0.0.0/8", ""])]}
