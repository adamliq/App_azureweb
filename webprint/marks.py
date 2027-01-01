"""ARTEX-style worker IDs and self-naming tokens ("marks"; design 0.1.7 sections 6 and 7).

Sources (cited, nothing copied; the grammar, guards and scoring below are our own):

* Renzon Cruz, "ARTEX workers leave their ID on your machines" (24 Dec 2026);
* Renzon Cruz, "ARTEX leaves its name in your logs" (25 Dec 2026);
* Wiz, "Inside Agentic Offensive Frameworks: Intent IDs" (25 Nov 2026).

What a mark is: client- or operator-written text of a fixed grammar, read from **named** fields
before redaction (URL paths and decoded query values of the web sources, WAF ``requestUri``,
Defender command lines and folder paths, Entra audit target names, Key Vault object names,
AKS object names, DNS query names). Only the token is kept, never the surrounding value:

* ``w:i314[!t7][!k]`` a worker-ID-like token (``i`` and 2-7 digits between boundaries; ``!t``
  the task number of a ``tasks/<n>/i<id>`` path; ``!k`` a self-naming token in the same value);
* ``l:i322|web01|C:\\Users_<user>\\Desktop\\notes.txt`` a decoded loot name (user-profile
  segments replaced by ``<user>``, personal segments redacted);
* ``n:artx_3f9a1c2e`` a self-naming token (lower case, at most 40 characters), or
  ``n:~artx_<hex8>`` its redacting class only (``secret_class``: the keyword and the shape of
  each part, no letter of the value) when the value came from a password-like parameter or a
  hashed extras name (review R2, R3); a loot name in a password-like value is dropped;
* ``q:artex_drop_3`` a SQL identifier of an injection value (generic odd-prefix pass, 7.6);
* ``p:zqvault`` (extras only) the odd prefix of an object name.

Marks are **leads, never attribution**: they feed no signal, score, verdict, tier, campaign key,
High-fidelity family or AI state. Absence is never "not ARTEX". This module is pure; the JS
twin (``splunk/ui/src/engine/marks.js``, stage E) reads the regex sources and tables from
``generated/config.json`` and must give byte-identical results (``marks_vectors``).

All regular expressions are ASCII-only (review R15): they run on ``_ascii_lower`` text, with
explicit character classes (no ``\\b``, ``\\s``, ``\\w``).
"""
from __future__ import annotations

import re
import sys
from functools import lru_cache
from typing import Iterable

from .route import _GUID, _JWT, _ascii_lower, _decoded, _segment, REDACT_VALUE

_intern = sys.intern

MARKS_VERSION = 1

# --- grammar (exported to JS as regex sources; re.ASCII everywhere) ----------------------

# boundary set B of a worker ID (design 6.1): / \ _ - space ' " = . and the string ends
B_CLASS = "/\\\\_ '\"=.\\-"
WORKER_SRC = r"(?<![^" + B_CLASS + r"])i([0-9]{2,7})(?![^" + B_CLASS + r"])"
TASK_SRC = (r"(?<![^/\\\\])tasks[/\\\\]([0-9]{1,6})[/\\\\]i([0-9]{2,7})(?![^" + B_CLASS + r"])")
LOOT_SRC = (r"(?<![^/\\\\ '\"=])i([0-9]{2,7})_([a-z0-9][a-z0-9.\-]{0,62})__"
            r"([^ \t\r\n\f\v'\"<>|;]{1,200})")
NAME_SRC = r"(?<![a-z0-9])(artex|artx|pentest)((?:[_\-][a-z0-9]{1,16}){0,3})(?![a-z0-9])"
SQL_SRC = (r"(?<![a-z0-9_])(?:create[ \t\r\n]+table|insert[ \t\r\n]+into|drop[ \t\r\n]+table|"
           r"delete[ \t\r\n]+from|update|from|into)[ \t\r\n]+[`\"\[]?([a-z][a-z0-9_]{3,40})"
           r"(?![a-z0-9_])")
# the cheap gate (before any decoding: raw text, any case): a worker-ID start or a keyword.
# A web value that fails it but holds a percent-encoded letter or '%25' (PCT_SRC: '%69314',
# '%61rtex_out', '%2561rtex') is decoded (at most DECODE_ROUNDS) and gated again; the
# boundaries are checked after decoding.
GATE_SRC = r"[iI][0-9]{2}|[aA][rR][tT][eE]?[xX]|[pP][eE][nN][tT][eE][sS][tT]"
PCT_SRC = r"%(?:25|[4-7][0-9A-Fa-f])"
# the SPL-side gate (review R14): boundary-aware, a superset of every record Python keeps as
# a mark (worker IDs need a non-alphanumeric character or the start before the 'i')
SPL_GATE_SRC = r"(?:^|[^A-Za-z0-9])[iI][0-9]{2}|[aA][rR][tT][eE]?[xX]|[pP][eE][nN][tT][eE][sS][tT]"
# chunks of a decoded value for the random-ID guard (review R1)
CHUNK_SRC = r"[^/\\\\ =&?.,;:'\"]+"
PREFIX_SRC = r"([a-z]{4,12})[_\-]"
EXCLUDED_IDS = ("i16", "i32", "i64", "i128", "i386", "i486", "i586", "i686", "i915")
KEYWORDS = ("artex", "artx", "pentest")
STARTEXP = "startexperience"         # Windows StartExperiencesApp: blanked before matching
# parameter names whose values never yield a name literal (review R2: the redact_match_value
# secret test plus the names R2 lists)
SECRET_PARAM_SRC = (r"pass|pwd|secret|token|key|sig|auth|code|session|cookie|credential|otp|"
                    r"pin|state|nonce|email|mail|user(?!-?agent)|login|phone|ssn|card|"
                    r"(?<![a-z])pw(?![a-z])")

_RE_WORKER = re.compile(WORKER_SRC, re.ASCII)
_RE_TASK = re.compile(TASK_SRC, re.ASCII)
_RE_LOOT = re.compile(LOOT_SRC, re.ASCII)
_RE_NAME = re.compile(NAME_SRC, re.ASCII)
_RE_SQL = re.compile(SQL_SRC, re.ASCII)
_RE_GATE = re.compile(GATE_SRC, re.ASCII)
_RE_PCT = re.compile(PCT_SRC, re.ASCII)
_RE_SPL_GATE = re.compile(SPL_GATE_SRC, re.ASCII)
_RE_CHUNK = re.compile(CHUNK_SRC, re.ASCII)
_RE_PREFIX = re.compile(PREFIX_SRC, re.ASCII)
_RE_SECRET = re.compile(SECRET_PARAM_SRC, re.ASCII)
_RE_HEX16 = re.compile(r"[0-9a-fA-F]{16,}", re.ASCII)
_RE_B64ISH = re.compile(r"[A-Za-z0-9+_\-]{16,}", re.ASCII)
_RE_UP = re.compile(r"[A-Z]", re.ASCII)
_RE_LO = re.compile(r"[a-z]", re.ASCII)
_RE_DIG = re.compile(r"[0-9]", re.ASCII)
_RE_DIGITS = re.compile(r"[0-9]+", re.ASCII)
_RE_HEX8 = re.compile(r"[0-9a-f]{8}", re.ASCII)
_RE_SQLC = re.compile(r"/\*.*?\*/", re.S | re.ASCII)
_RE_WS = re.compile(r"[ \t\r\n\f\v]+", re.ASCII)
_EXCLUDED = frozenset(EXCLUDED_IDS)

MEMO_MAX = 512                       # code points: values up to this are memoised
TEXT_MAX = 4096                      # longer values are read up to this
TOKEN_MAX = 40                       # name token characters kept
LOOT_MAX = 200                       # decoded loot path characters kept (after redaction)
REQ_MARKS_MAX = 6                    # entries per request / event
REQ_LOOT_MAX = 2
REQ_SQL_MAX = 2
QUERY_PAIRS_MAX = 64
DECODE_ROUNDS = 2                    # review R27

# common words that are never an odd prefix (7.6; exported)
PREFIX_STOP = tuple(sorted({
    "user", "users", "test", "tests", "temp", "data", "admin", "info", "table", "tables",
    "information", "config", "configs", "system", "schema", "master", "model", "sysobjects",
    "syscolumns", "dual", "account", "accounts", "order", "orders", "product", "products",
    "item", "items", "customer", "customers", "client", "clients", "session", "sessions",
    "login", "logins", "member", "members", "group", "groups", "role", "roles", "perm",
    "perms", "permission", "permissions", "file", "files", "image", "images", "page", "pages",
    "post", "posts", "comment", "comments", "message", "messages", "mail", "email", "event",
    "events", "audit", "audits", "logs", "history", "cache", "queue", "queues", "task",
    "tasks", "job", "jobs", "report", "reports", "backup", "backups", "archive", "export",
    "import", "upload", "uploads", "download", "downloads", "secret", "secrets", "keys",
    "token", "tokens", "cert", "certs", "store", "stores", "shop", "cart", "carts", "price",
    "prices", "invoice", "invoices", "payment", "payments", "card", "cards", "address",
    "addresses", "contact", "contacts", "profile", "profiles", "setting", "settings", "option",
    "options", "param", "params", "value", "values", "type", "types", "status", "state",
    "states", "default", "public", "private", "local", "global", "main", "prod",
    "production", "stage", "staging", "develop", "dev", "debug", "release", "version",
    "news", "blog", "help", "support", "search", "index", "home", "site", "sites", "web",
    "portal", "service", "services", "server", "servers", "host", "hosts", "node", "nodes",
    "pod", "pods", "deploy", "deployment", "namespace", "kube", "app", "apps", "application",
    "applications", "vault", "vaults", "storage", "blob", "blobs", "share", "shares",
    "tenant", "tenants", "contoso", "sample", "demo", "example", "tmp", "dbo", "sys",
    "mysql", "postgres", "oracle", "sqlite", "select", "where", "union", "null", "true",
    "false", "count", "name", "names", "list", "lists", "date", "time", "year", "month",
    "string", "number", "text", "json", "xml", "html", "http", "https", "query", "sql",
}))
_STOP = frozenset(PREFIX_STOP)

# source kinds (bit masks; ``web:<cat>`` bits follow WEB_KINDS)
WEB_KINDS = ("afd", "waf", "apim", "app", "agw", "agwf")
EXTRA_KINDS = ("mde_proc", "aad_audit", "kv", "aks_audit", "dns")
SRC_KINDS = tuple("web:" + c for c in WEB_KINDS) + EXTRA_KINDS
SRC_BIT = {k: 1 << i for i, k in enumerate(SRC_KINDS)}

# MAcc worker flags
F_TASK, F_KW, F_ATTACK, F_LOOT = 1, 2, 4, 8
# name flags
N_ATTACK, N_WITHHELD = 1, 2
# back-tier rows (review F2): a row a logged front tier forwarded (an origin: view with
# via_afd / via_apim / via_agw) is the same request as the front tier's own row; the flag names
# the front tier, and with that tier in the run the row's marks are not counted again
FRONT_KINDS = ("afd", "apim", "agw")
F_BACK = {"afd": 16, "apim": 32, "agw": 64}
N_BACK = {"afd": 4, "apim": 8, "agw": 16}

CAVEAT = "client-written; not attribution evidence; absence is not evidence"
WORKER_LEAD = "worker-ID-like token; lead, not attribution"
NAME_LEAD = "self-naming token (client-written; not attribution evidence)"
PENTEST_NOTE = ("could be your own penetration test; add the tester to cisa_authorized or the "
                "allow-list")
AUTHORIZED_NOTE = "matches an authorised tester entry; check it is your test"
PIVOT_NOTE = ("most of an agent's requests carry no name (Cruz, 25 Dec 2026): the requests "
              "without the name are the rest of this address's activity")
HOST_LAYOUT = ("ARTEX worker layout seen on host {device} (heuristic; not counted as AI "
               "tooling)")
GAPS = ("smb",)


# ------------------------------------------------------------------------ scanning

def gate(text: str) -> bool:
    """The cheap test before any decoding (raw text, any case)."""
    return bool(text) and _RE_GATE.search(text) is not None


def spl_gate(text: str) -> bool:
    """The SPL gate of extras rows (R14): what `match(field, SPL_GATE_SRC)` keeps."""
    return bool(text) and _RE_SPL_GATE.search(text) is not None


def _skips(orig: str) -> list:
    """Spans (start, end) of the chunks the random-ID guard skips (review R1): a GUID, hex of
    16+, a JWT, or 16+ characters of [A-Za-z0-9+_-] with an upper-case letter, a lower-case
    letter and a digit."""
    out = []
    # a loot name ('i322_web01__C__Users_...') joins path parts with '__', which random
    # base64 practically never holds: such a chunk is not skipped as random
    for m in _RE_CHUNK.finditer(orig):
        c = m.group(0)
        n = len(c)
        if n < 16:
            continue
        if (n == 36 and _GUID.fullmatch(c)) or _RE_HEX16.fullmatch(c) or (
                "__" not in c and _RE_B64ISH.fullmatch(c) and _RE_UP.search(c)
                and _RE_LO.search(c) and _RE_DIG.search(c)):
            out.append((m.start(), m.end()))
    if "." in orig:
        for m in _JWT.finditer(orig):
            out.append((m.start(), m.end()))
    return out


def _clear(spans: list, a: int, b: int) -> bool:
    for s, e in spans:
        if s < b and a < e:
            return False
    return True


def name_class(tok: str) -> str:
    """The class of a name token (design 7.1, D4): each [_-]-separated part that is all
    digits -> N, exactly 8 hex characters -> <hex8>, otherwise digit runs -> N."""
    parts = re.split(r"([_\-])", tok)
    out = []
    for p in parts:
        if p in ("_", "-") or not p:
            out.append(p)
        elif p.isdigit():
            out.append("N")
        elif len(p) == 8 and _RE_HEX8.fullmatch(p):
            out.append("<hex8>")
        else:
            out.append(_RE_DIGITS.sub("N", p))
    return "".join(out)


def secret_class(tok: str) -> str:
    """The class of a withheld (password-like parameter, R2) or hashed (R3) name: the keyword,
    then each [_-]-separated part as N (all digits), <hex8> (exactly 8 hex characters) or <a>
    (anything else), so no letter or digit of the value is kept ('artx_letmein_now' ->
    'artx_<a>_<a>', 'artx_3f9a1c2e' -> 'artx_<hex8>')."""
    parts = re.split(r"([_\-])", tok)
    out = [parts[0]]
    for p in parts[1:]:
        if p in ("_", "-") or not p:
            out.append(p)
        elif p.isdigit():
            out.append("N")
        elif len(p) == 8 and _RE_HEX8.fullmatch(p):
            out.append("<hex8>")
        else:
            out.append("<a>")
    return "".join(out)


def is_bare(tok: str) -> bool:
    return tok in KEYWORDS


def _scan(text: str) -> tuple:
    """(workers ((id, task, kw), ...), loots ((id, host, path), ...), names ((literal, class),
    ...)) of one decoded value."""
    if len(text) > TEXT_MAX:
        text = text[:TEXT_MAX]
    low = _ascii_lower(text)
    if STARTEXP in low:
        low = low.replace(STARTEXP, " " * len(STARTEXP))
    has_kw = "artex" in low or "artx" in low or "pentest" in low
    has_id = _RE_GATE.search(low) is not None
    if not has_kw and not has_id:
        return (), (), ()
    spans = _skips(text)
    names = []
    if has_kw:
        for m in _RE_NAME.finditer(low):
            if not _clear(spans, m.start(), m.end()):
                continue
            tok = m.group(0)[:TOKEN_MAX]
            if tok and tok[-1] in "_-":
                tok = tok.rstrip("_-")
            names.append((tok, name_class(tok)))
    kw = bool(names)
    workers: dict = {}
    loots = []
    if "i" in low:
        for m in _RE_WORKER.finditer(low):
            if not _clear(spans, m.start(), m.end()):
                continue
            wid = "i" + m.group(1)
            if wid in _EXCLUDED:
                continue
            workers.setdefault(wid, "")
        if "tasks" in low:
            for m in _RE_TASK.finditer(low):
                if not _clear(spans, m.start(), m.end()):
                    continue
                wid = "i" + m.group(2)
                if wid in _EXCLUDED:
                    continue
                if not workers.get(wid):
                    workers[wid] = str(int(m.group(1)))
        if "__" in low:
            for m in _RE_LOOT.finditer(low):
                if not _clear(spans, m.start(), m.end(2)):
                    continue
                wid = "i" + m.group(1)
                if wid in _EXCLUDED:
                    continue
                path = decode_loot(text[m.start(3):m.end(3)])
                loots.append((wid, m.group(2), path))
                workers.setdefault(wid, "")
                if len(loots) >= REQ_LOOT_MAX:
                    break
    ws = tuple((w, t, kw) for w, t in sorted(workers.items()))
    return ws, tuple(loots), tuple(names)


_scan_memo = lru_cache(maxsize=8192)(_scan)


def scan(text: str) -> tuple:
    """_scan, memoised for values of at most MEMO_MAX code points (review R39: the gate is
    tested before the cache; the key is the text itself)."""
    if not text or not gate(text):
        return (), (), ()
    if len(text) <= MEMO_MAX:
        return _scan_memo(text)
    return _scan(text)


def _final(v: str, plus: bool) -> str:
    d = _decoded(v, plus, DECODE_ROUNDS)
    return d[-1] if d else v


def sql_idents(v: str) -> list:
    """SQL identifiers after create table / insert into / drop table / delete from / update /
    from / into of a decoded value (7.6), at most REQ_SQL_MAX."""
    low = _ascii_lower(v[:TEXT_MAX])
    if "/*" in low:
        low = _RE_SQLC.sub(" ", low)
    out = []
    for m in _RE_SQL.finditer(low):
        x = m.group(1)
        if x not in out:
            out.append(x)
            if len(out) >= REQ_SQL_MAX:
                break
    return out


# ------------------------------------------------------------------------ loot names

_USER_PARENTS = ("users", "home", "profiles", "documents and settings")


def decode_loot(raw: str) -> str:
    """The original path of a loot name's path part (review R5): a leading '<letter>__' ->
    '<letter>:\\', every other '__' -> '\\', a single '_' stays; the segment after Users /
    home / profiles / Documents and Settings and the rest of a segment that starts 'users_'
    or 'home_' -> '<user>'; then every segment (split on / and \\) through the path
    placeholder rules ({email}, {b64}, {jwt}, {token}, and any segment with '@' -> {email});
    capped at LOOT_MAX after redaction."""
    s = raw
    if len(s) >= 3 and s[0].isascii() and s[0].isalpha() and s[1:3] == "__":
        s = s[0] + ":\\" + s[3:]
    s = s.replace("__", "\\")
    segs = re.split(r"([/\\])", s)
    out = []
    prev = ""
    for p in segs:
        if p in ("/", "\\") or not p:
            out.append(p)
            continue
        lp = _ascii_lower(p)
        if prev in _USER_PARENTS:
            p = "<user>"
        elif lp.startswith("users_"):
            p = p[:6] + "<user>"
        elif lp.startswith("home_"):
            p = p[:5] + "<user>"
        elif "@" in p:
            p = "{email}"
        else:
            ph = _segment(p)
            if ph in REDACT_VALUE:
                p = ph
        prev = lp
        out.append(p)
    return "".join(out)[:LOOT_MAX]


# --------------------------------------------------------------------- request marks

def _entries(workers: dict, loots: list, names: dict, sql: list) -> str:
    """The ;-joined, sorted marks string of one request or event (at most REQ_MARKS_MAX
    entries, by priority w, l, n, q)."""
    pri = []
    for wid in sorted(workers):
        t, kw = workers[wid]
        pri.append("w:" + wid + ("!t" + t if t else "") + ("!k" if kw else ""))
    for wid, host, path in loots[:REQ_LOOT_MAX]:
        pri.append(f"l:{wid}|{host}|{path}")
    for k in sorted(names):
        pri.append("n:" + k)
    for x in sql[:REQ_SQL_MAX]:
        pri.append("q:" + x)
    if not pri:
        return ""
    return _intern(";".join(sorted(pri[:REQ_MARKS_MAX])))


def _fold(res: tuple, workers: dict, loots: list, names: dict, withhold: bool,
          stats=None) -> None:
    ws, ls, ns = res
    for wid, t, kw in ws:
        o = workers.get(wid)
        workers[wid] = ((o[0] or t) if o else t, kw or (o[1] if o else False))
    if not withhold:
        # a loot name in a password-like value is dropped (its worker ID stays): the
        # 'decoded path' would be the secret itself
        for x in ls:
            if x not in loots:
                loots.append(x)
    for lit, cls in ns:
        if withhold:
            names["~" + secret_class(lit)] = 1
            if stats is not None:
                stats["marks_literal_withheld"] += 1
        else:
            names[lit] = 1


def web_marks(path: str, rawq: str, pre_redacted: bool, sqli: bool, stats=None,
              excl: frozenset = frozenset()) -> str:
    """The marks of one web request (design 6.2 with D2 and R27): the decoded path (one more
    round when a '%' remains, plus=False) and each decoded query value (plus=True, at most two
    rounds), never parameter names, never a pre-redacted query. A value of a password-like
    parameter gives name classes only (R2). With `sqli` (the request has a SQL injection
    marker), SQL identifiers of the values (7.6)."""
    q = rawq if rawq and rawq != "-" and not pre_redacted else ""
    gp = gate(path) or ("%" in path and _RE_PCT.search(path) is not None
                        and gate(_final(path, False)))
    gq = bool(q) and (gate(q) or ("%" in q and _RE_PCT.search(q) is not None))
    if not gp and not (q and (sqli or gq)):
        return ""
    workers: dict = {}
    loots: list = []
    names: dict = {}
    sql: list = []
    if gp:
        p = _final(path, False) if "%" in path else path
        _fold(scan(p), workers, loots, names, False, stats)
    if gq:
        for part in q.split("&")[:QUERY_PAIRS_MAX]:
            if not part:
                continue
            eq = part.find("=")
            if eq < 0:
                continue
            v = part[eq + 1:]
            if not v:
                continue
            if gate(v):
                dv = _final(v, True)
            elif "%" in v and _RE_PCT.search(v) is not None:
                dv = _final(v, True)
                if not gate(dv):
                    continue
            else:
                continue
            k = _ascii_lower(_final(part[:eq], True))
            _fold(scan(dv), workers, loots, names, _RE_SECRET.search(k) is not None, stats)
    if sqli and q:
        for part in q.split("&")[:QUERY_PAIRS_MAX]:
            eq = part.find("=")
            if eq < 0 or eq == len(part) - 1:
                continue
            for x in sql_idents(_final(part[eq + 1:], True)):
                if x not in sql:
                    sql.append(x)
            if len(sql) >= REQ_SQL_MAX:
                break
    if excl:
        for w in [w for w in workers if w in excl]:
            del workers[w]
    return _entries(workers, loots, names, sql)


def text_marks(texts: Iterable[str], *, withhold: bool = False, excl: frozenset = frozenset(),
               stats=None) -> str:
    """The marks of named extras fields (command lines, folder paths, object names, DNS
    names): each text scanned as it is (no URL decoding)."""
    workers: dict = {}
    loots: list = []
    names: dict = {}
    for t in texts:
        if t and gate(t):
            _fold(scan(t), workers, loots, names, withhold, stats)
    if excl:
        for w in [w for w in workers if w in excl]:
            del workers[w]
    return _entries(workers, loots, names, [])


def odd_prefix(name: str) -> str:
    """The leading [a-z]{4,12} of a name before '_' or '-' (7.6), '' when none or stop-listed."""
    if not name:
        return ""
    m = _RE_PREFIX.match(_ascii_lower(name))
    if m is None:
        return ""
    p = m.group(1)
    return "" if p in _STOP else p


def parse(marks: str) -> dict:
    """A marks string -> {"w": {id: (task text, kw)}, "l": [(id, host, path)], "n": [key],
    "q": [ident], "p": [prefix]}."""
    out = {"w": {}, "l": [], "n": [], "q": [], "p": []}
    if not marks:
        return out
    for e in marks.split(";"):
        k, _, v = e.partition(":")
        if k == "w":
            parts = v.split("!")
            t, kw = "", False
            for x in parts[1:]:
                if x == "k":
                    kw = True
                elif x[:1] == "t" and x[1:].isdigit():
                    t = x[1:]
            out["w"][parts[0]] = (t, kw)
        elif k == "l":
            a = v.split("|", 2)
            if len(a) == 3:
                out["l"].append((a[0], a[1], a[2]))
        elif k in ("n", "q", "p"):
            out[k].append(v)
    return out


def bare_only(marks: str) -> bool:
    """Only bare worker IDs (no task path, loot, keyword or name; review R24)."""
    d = parse(marks)
    if d["l"] or d["n"] or d["q"]:
        return False
    return all(not t and not kw for t, kw in d["w"].values())


def keep_class(marks: str) -> str:
    """What an extras record a cheap reject would drop becomes (review R24): "mark" with a
    task path, loot name, keyword-near ID or name token; "mark_id" with bare worker IDs only
    (folded into the run's bounded ID map, never an event); "" otherwise (prefixes alone)."""
    if not marks:
        return ""
    d = parse(marks)
    if d["l"] or d["n"] or any(t or kw for t, kw in d["w"].values()):
        return "mark"
    return "mark_id" if d["w"] else ""


def with_prefixes(marks: str, names: Iterable[str]) -> str:
    """`marks` plus the odd prefixes (p:) of extras object names (7.6), within the entry cap."""
    ps = []
    for n in names:
        p = odd_prefix(n)
        if p and ("p:" + p) not in ps:
            ps.append("p:" + p)
    if not ps:
        return marks
    cur = marks.split(";") if marks else []
    room = REQ_MARKS_MAX - len(cur)
    if room <= 0:
        return marks
    return _intern(";".join(sorted(cur + ps[:room])))


def hash_names(marks: str, hashfn) -> str:
    """Name literals replaced by '#<hash8>~<class>' (review R3: extras_hash_names keeps the
    class and a hash, so hashed extras names still join each other, never a web literal). The
    class is secret_class: no letter of the name is kept next to its hash."""
    if "n:" not in marks:
        return marks
    out = []
    for e in marks.split(";"):
        if e.startswith("n:") and not e.startswith("n:~") and not e.startswith("n:#"):
            lit = e[2:]
            e = "n:#" + hashfn(lit)[2:10] + "~" + secret_class(lit)
        out.append(e)
    return _intern(";".join(sorted(out)))
