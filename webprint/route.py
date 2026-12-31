"""URLs -> hosts, paths, route templates, query keys, ids and request classes.

A web session is described by the *routes* it touches, so ``/orders/1234`` and ``/orders/98``
must be the same thing (``/orders/{id}``) while the concrete ids are kept, in a bounded sample,
for the BOLA rule. Templating replaces whole path segments only, by the first rule that fits
(guid, email, jwt, date, id, hex, token, b64); a segment with a dot is a file name and is never
templated, except a signed token (three base64url parts, '{jwt}'). Hex segments longer than
MAX_HEX_ID are tokens ('{token}'), not ids. {email}, {b64}, {jwt} and {token} values are
redacted out of every stored path and URL.

Everything here runs once per request, so it is built for speed (DESIGN.md section 2.4):

* ``template`` is cached on the whole path and, below that, ``_segment`` on each segment, so a
  path with a fresh id costs one regex test on the id segment only;
* the path-only part of ``classify`` is cached; the payload part (which reads the query, and
  so rarely repeats) runs only when a cheap gate says a marker could be present;
* the sensitive-route families are one combined alternation with a named group per family, run
  only when the path contains a dot or one of the families' literal stems.

The flag vocabulary (``FLAGS``/``FLAG_BIT``) lives here because this is the lowest module that
sets flags; ``parser`` re-exports it.

Query *values* never leave this module: only sorted keys survive, and ``redact_url`` replaces
each value by "" (or, when it carries an attack marker, by a fixed exemplar of that marker, so
a redacted record still classifies the same way; no user data survives).
"""
from __future__ import annotations

import math
import re
import sys
from functools import lru_cache
from urllib.parse import quote, unquote, unquote_plus

from .config import (ASPNET_INDICATORS, ASPNET_KINDS, LOGIN_OPERATIONS, LOGIN_ROUTES, SCRIPT_EXT,
                     SENSITIVE_EXCLUDE, SENSITIVE_ROUTES, SENSITIVE_STEMS, SECRET_FAMILIES,
                     STATIC_EXT, VIEWSTATE_KEYS, WRITE_METHODS, WSDL_KEYS)

MAX_SEGMENTS = 12
MAX_ROUTE_LEN = 200
MAX_IDS = 4
MAX_QUERY_KEYS = 16
MAX_QUERY_KEY_LEN = 32
ROUTE_CACHE = 131_072
SEGMENT_CACHE = 65_536
HOST_CACHE = 16_384

_intern = sys.intern

# ------------------------------------------------------------------------------------ flags

PAYLOAD_KINDS = ("traversal", "sqli", "xss", "jndi", "cmd", "ssrf")
FLAGS: tuple[str, ...] = (
    "static", "secret", "login", "write", "script", "double_encoded",
    *(f"payload:{k}" for k in PAYLOAD_KINDS),
    *(f"aspnet:{k}" for k in ASPNET_KINDS),
    "health_probe", "edge_shield", "waf_only", "via_afd", "via_apim", "direct", "xff_spoof",
    "hostile", "sni_mismatch", "allow", "known_scanner",
    "via_proxy", "via_agw",       # 0.1.7: an Application Gateway row from a trusted proxy; an
                                  #   App Service row from agw_subnets (design 3.5)
)
FLAG_BIT: dict[str, int] = {name: 1 << i for i, name in enumerate(FLAGS)}
PAYLOAD_MASK = 0
for _k in PAYLOAD_KINDS:
    PAYLOAD_MASK |= FLAG_BIT[f"payload:{_k}"]
ASPNET_MASK = 0
for _k in ASPNET_KINDS:
    ASPNET_MASK |= FLAG_BIT[f"aspnet:{_k}"]
B_TILDE, B_AXD, B_DIAG, B_WSDL, B_BIN, B_VIEWSTATE = (FLAG_BIT[f"aspnet:{k}"] for k in ASPNET_KINDS)
B_STATIC, B_SECRET, B_LOGIN, B_WRITE, B_SCRIPT, B_DOUBLE = (
    FLAG_BIT["static"], FLAG_BIT["secret"], FLAG_BIT["login"], FLAG_BIT["write"],
    FLAG_BIT["script"], FLAG_BIT["double_encoded"])

# ------------------------------------------------------------------------------ hosts, URLs


@lru_cache(maxsize=HOST_CACHE)
def strip_port(host: str) -> str:
    """Lower-case, any port removed ('Shop.Contoso.com:443' -> 'shop.contoso.com')."""
    h = host.strip().lower()
    if not h or h in ("-", "n/a"):
        return ""
    if h[0] == "[":                                   # [v6]:port
        end = h.find("]")
        return _intern(h[1:end] if end > 0 else h[1:])
    i = h.rfind(":")
    if i >= 0 and h.count(":") == 1:
        h = h[:i]
    return _intern(h.rstrip("."))


def split_url(url: str) -> tuple[str, str, str]:
    """(host, raw path, raw query) of an absolute URL, '/path?q' or 'path'; 'N/A' -> ('', '', '').
    The host has its port stripped and is lower-cased; path and query are left raw."""
    if not url or not isinstance(url, str) or url in ("N/A", "-"):
        return "", "", ""
    s = url.strip()
    host = ""
    i = s.find("://")
    if 0 < i < 12:                                    # scheme://authority...
        rest = s[i + 3:]
        j = len(rest)
        for ch in "/?#":
            k = rest.find(ch)
            if 0 <= k < j:
                j = k
        auth = rest[:j]
        at = auth.rfind("@")                          # user:pass@host: credentials dropped
        host = strip_port(auth[at + 1:] if at >= 0 else auth)
        s = rest[j:]
    h = s.find("#")
    if h >= 0:
        s = s[:h]
    q = s.find("?")
    if q >= 0:
        return host, s[:q], s[q + 1:]
    return host, s, ""


_PCT = re.compile(r"%[0-9a-fA-F]{2}")


_CTRL = re.compile(r"[\x00-\x1f\x7f-\x9f]")


def normalise_path(raw: str) -> tuple[str, bool]:
    """(path decoded once with '//' collapsed and '' -> '/', double_encoded). Control
    characters (C0, DEL, C1: '%1b', '%07', a raw ESC) are removed: they are never part of a
    real route, and a path is shown in signal texts and terminals."""
    p = raw
    double = False
    if "%" in p:
        p = unquote(p, errors="replace")
        double = "%" in p and _PCT.search(p) is not None
    if _CTRL.search(p):
        p = _CTRL.sub("", p)
    if "//" in p:
        while "//" in p:
            p = p.replace("//", "/")
    if not p:
        p = "/"
    elif p[0] != "/":
        p = "/" + p
    return p, double


# ------------------------------------------------------------------------------- templating

_GUID = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
_EMAIL = re.compile(r"[^@]+@[^@]*\.[^@]*")
_DATE = re.compile(r"\d{4}-\d{2}-\d{2}|(?:19|20)\d{6}")
# All digits, or one leading letter and at least three digits ('u123'); 'v1' / 'v2' / 'v10' are
# API versions, not ids, so a letter-prefixed id needs three digits.
_ID = re.compile(r"\d+|[A-Za-z]\d{3,}")
_HEX = re.compile(r"[0-9a-fA-F]{16,}")
_B64 = re.compile(r"[A-Za-z0-9_\-+/=]{20,}")
# A JWT / JWS (or any token of three base64url parts joined by dots): never a file name.
_JWT = re.compile(r"[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]*")
MAX_HEX_ID = 32          # longer hex segments are tokens (reset / confirm links), not ids
_HAS_DIGIT = re.compile(r"\d")
_HAS_ALPHA = re.compile(r"[A-Za-z]")
# Placeholders whose concrete value is kept (bounded) for the BOLA rule.
KEEP_VALUE = frozenset({"{guid}", "{id}", "{hex}"})
# Placeholders whose value is personal or secret-looking: redacted out of stored paths.
REDACT_VALUE = frozenset({"{email}", "{b64}", "{jwt}", "{token}"})


@lru_cache(maxsize=SEGMENT_CACHE)
def _segment(seg: str) -> str:
    """The placeholder for one path segment, or "" when it stays as it is."""
    if not seg or len(seg) < 2 and not seg.isdigit():
        return ""
    if len(seg) == 36 and _GUID.fullmatch(seg):
        return "{guid}"
    if "@" in seg and _EMAIL.fullmatch(seg):
        return "{email}"
    if "." in seg:                                    # a file name: never templated
        if len(seg) >= 30 and seg.count(".") == 2 and _JWT.fullmatch(seg):
            return "{jwt}"                            # ... unless it is a signed token
        return ""
    if _DATE.fullmatch(seg):
        return "{date}"
    if _ID.fullmatch(seg):
        return "{id}"
    if len(seg) >= 16 and _HEX.fullmatch(seg):
        return "{hex}" if len(seg) <= MAX_HEX_ID else "{token}"
    if len(seg) >= 20 and _B64.fullmatch(seg) and _HAS_DIGIT.search(seg) and _HAS_ALPHA.search(seg):
        return "{b64}"
    return ""


@lru_cache(maxsize=ROUTE_CACHE)
def template(path: str) -> tuple[str, tuple[str, ...]]:
    """(lower-case route template, kept {guid}/{id}/{hex} values, at most MAX_IDS).

    '/Orders/1234/items/9f1c...' -> ('/orders/{id}/items/{guid}', ('1234', '9f1c...'))."""
    segs = path.split("/")
    out = []
    ids: list[str] = []
    for seg in segs:
        ph = _segment(seg) if seg else ""
        if ph:
            out.append(ph)
            if ph in KEEP_VALUE and len(ids) < MAX_IDS:
                ids.append(seg)
        else:
            out.append(seg.lower())
    # segs[0] is the empty string before the leading slash
    if len(out) > MAX_SEGMENTS + 1:
        out = out[:MAX_SEGMENTS + 1] + ["…"]
    route = "/".join(out) or "/"
    if len(route) > MAX_ROUTE_LEN:
        route = route[:MAX_ROUTE_LEN]
    return _intern(route), tuple(ids)


@lru_cache(maxsize=ROUTE_CACHE)
def route_family(route: str) -> str:
    """The family of a route template (classification metrics, C.9): the template up to its
    first placeholder segment ("/a/{id}/b" -> "/a/"), otherwise its parent directory
    ("/admin/login.php" -> "/admin/", "/" -> "/"). Pure string work, no regular expression."""
    segs = route.split("/")
    for i, s in enumerate(segs):
        if s.startswith("{"):
            return "/".join(segs[:i]) + "/"
    i = route.rfind("/")
    return route[:i + 1] if i >= 0 else route


@lru_cache(maxsize=ROUTE_CACHE)
def redacted_path(path: str) -> str:
    """The path with {email} and {b64} segments replaced by their placeholder (section 5.2)."""
    segs = path.split("/")
    changed = False
    for i, seg in enumerate(segs):
        if seg and ("@" in seg or len(seg) >= 20):
            ph = _segment(seg)
            if ph in REDACT_VALUE:
                segs[i] = ph
                changed = True
    return "/".join(segs) if changed else path


def query_keys(query: str) -> tuple[str, ...]:
    """Sorted, unique, lower-case query keys (<= 16 keys of <= 32 chars). Values are dropped."""
    if not query or query == "-":
        return ()
    keys = set()
    for k in {p.partition("=")[0] for p in query.split("&")}:
        if "%" in k or "+" in k:
            k = unquote_plus(k, errors="replace")
        k = k.strip().lower()[:MAX_QUERY_KEY_LEN]
        if k:
            keys.add(k)
    if not keys:
        return ()
    return tuple(_intern(k) for k in sorted(keys)[:MAX_QUERY_KEYS])


def api_route(api: str, operation: str) -> str:
    """'api:orders/get-order'; 'api:orders' without an operation; '' without an api."""
    if not api:
        return ""
    return _api_route(api, operation or "")


@lru_cache(maxsize=SEGMENT_CACHE)
def _api_route(api: str, operation: str) -> str:
    a = api.strip().lower()
    o = operation.strip().lower()
    return _intern(f"api:{a}/{o}" if o else f"api:{a}")


_LOGIN_OP = re.compile(LOGIN_OPERATIONS, re.I)


@lru_cache(maxsize=SEGMENT_CACHE)
def is_login_operation(operation: str) -> bool:
    return bool(operation) and _LOGIN_OP.search(operation) is not None


# --------------------------------------------------------------------------- classification


def _combined(families: list[tuple[str, str]]) -> re.Pattern:
    """One alternation with a named group per family: one search returns the family of the
    leftmost match (ties: the first family in table order)."""
    return re.compile("|".join(f"(?P<{name}>{pat})" for name, pat in families))


class _Tables:
    """Compiled classification tables for one (custom sensitive routes, custom login routes)."""

    __slots__ = ("sensitive", "exclude", "login", "gate_sensitive")

    def __init__(self, custom_sensitive: tuple[str, ...], custom_login: tuple[str, ...]) -> None:
        fams = list(SENSITIVE_ROUTES.items())
        if custom_sensitive:
            fams.append(("custom", "|".join(f"(?:{p})" for p in custom_sensitive)))
        self.sensitive = _combined(fams)
        self.exclude = re.compile("|".join(SENSITIVE_EXCLUDE))
        self.login = re.compile("|".join(f"(?:{p})" for p in (*LOGIN_ROUTES, *custom_login)))
        # Custom patterns can match anything, so the literal gate is only exact without them.
        self.gate_sensitive = not custom_sensitive


@lru_cache(maxsize=16)
def tables(custom_sensitive: tuple[str, ...] = (), custom_login: tuple[str, ...] = ()) -> _Tables:
    return _Tables(custom_sensitive, custom_login)


def _ext(last: str) -> str:
    i = last.rfind(".")
    return last[i:] if i > 0 else ""


_ASPNET = {k: re.compile(p) for k, p in ASPNET_INDICATORS.items()}
# Sensitive-family gate: a path with neither a dot nor one of these stems matches no family.
_STEMS_RE = re.compile("|".join(re.escape(x) for x in SENSITIVE_STEMS))
_WSDL_JS = ("/js", "/jsdebug")


def _aspnet_path(lp: str, gate: bool = True) -> int:
    """aspnet:tilde/axd/diag/bin bits of a lower-cased path, plus B_WSDL when the path is an
    .asmx/.svc endpoint (classify keeps it only with a WSDL_KEYS query key or a /js suffix).
    Each regex runs behind a substring test that it needs in order to match."""
    bits = 0
    if not gate or "~" in lp:
        if _ASPNET["tilde"].search(lp):
            bits |= B_TILDE
    if not gate or ".axd" in lp:
        if _ASPNET["axd"].search(lp):
            bits |= B_AXD
        if _ASPNET["diag"].search(lp):
            bits |= B_DIAG
    if not gate or ".asmx" in lp or ".svc" in lp:
        if _ASPNET["wsdl"].search(lp):
            bits |= B_WSDL
    if not gate or "/bin" in lp or "/app_" in lp or "/aspnet_client" in lp:
        if _ASPNET["bin"].search(lp):
            bits |= B_BIN
    return bits


@lru_cache(maxsize=ROUTE_CACHE)
def _path_class(path: str, tabs: _Tables, gate: bool = True) -> tuple[int, str]:
    """Flags and sensitive family from the path alone (cached): static, script, secret, login,
    double_encoded, aspnet path kinds (B_WSDL provisional), sensitive family."""
    lp = path.lower()
    bits = 0
    last = lp[lp.rfind("/") + 1:]
    ext = _ext(last) if "." in last else ""
    if ext:
        if ext in STATIC_EXT:
            bits |= B_STATIC
        elif ext in SCRIPT_EXT:
            bits |= B_SCRIPT
    if "%" in path and _PCT.search(path):
        bits |= B_DOUBLE
    family = ""
    if not gate or not tabs.gate_sensitive or "." in lp or _STEMS_RE.search(lp):
        m = tabs.sensitive.search(lp)
        if m and not tabs.exclude.search(lp):
            family = _intern(m.lastgroup)
            if family in SECRET_FAMILIES:
                bits |= B_SECRET
    if tabs.login.search(lp):
        bits |= B_LOGIN
    bits |= _aspnet_path(lp, gate)
    return bits, family


# Payload markers: on the decoded path, the raw query and the once-decoded query, lower-cased.
_PAYLOAD = re.compile("|".join((
    r"(?P<traversal>\.\./|\.\.\\|%2e%2e|\.\.%2f|\.\.%5c|etc/passwd|boot\.ini|win\.ini)",
    r"(?P<sqli>'\s*or\s|union(?:\s|/\*.*?\*/)+(?:all\s+)?select|sleep\s*\(|benchmark\s*\(|'[^\n]{0,40}?--)",
    r"(?P<xss><script|javascript:|onerror\s*=)",
    r"(?P<jndi>\$\{jndi:)",
    r"(?P<cmd>[;|]\s*(?:id\b|whoami|cat\s))",
    r"(?P<ssrf>169\.254\.169\.254|metadata\.google)",
)))
_CMD_KEY = re.compile(r"(?:^|&)(?:cmd|exec|c)=", re.I)
_GATE_CHARS = frozenset("'\"<>$;|()%\\")
_GATE_WORDS = ("..", "passwd", "win.ini", "boot.ini", "169.254.", "metadata.", "union", "select",
               "javascript:", "onerror")
# What a redacted query value becomes when it carried a marker: a fixed string that triggers the
# same payload kind, so a record read back from the sink classifies as the original did. jndi is
# joined from parts, as route.js does, so the source never carries the Log4Shell literal (an
# antivirus trigger; splunk/APPINSPECT.md "AV / Defender hygiene").
PAYLOAD_EXEMPLAR = {"traversal": "../", "sqli": "' or ", "xss": "<script", "jndi": "".join(["$", "{jndi:"]),
                    "cmd": ";id", "ssrf": "169.254.169.254"}


# The gate as one C-level search: any gate character or gate word.
_GATE_RE = re.compile("[" + re.escape("".join(sorted(_GATE_CHARS))) + "]|"
                      + "|".join(re.escape(w) for w in _GATE_WORDS))


def _gate(text: str) -> bool:
    """Cheap test: can the payload alternation possibly match `text` (lower-cased)? Every
    payload pattern needs one of the gate characters or words."""
    return _GATE_RE.search(text) is not None


MAX_DECODE = 3                       # percent-decoding rounds (double / triple encoding)
_SQL_COMMENT = re.compile(r"/\*.*?\*/", re.S)


def _decoded(s: str, plus: bool, rounds: int) -> list[str]:
    """The successive percent-decodings of `s` (at most `rounds`, stopping when stable)."""
    out: list[str] = []
    for _ in range(rounds):
        if "%" not in s and not (plus and "+" in s):
            break
        d = unquote_plus(s, errors="replace") if plus else unquote(s, errors="replace")
        if d == s:
            break
        out.append(d)
        s = d
    return out


def payload_kinds(path: str, query: str, *, gate: bool = True) -> frozenset[str]:
    """The payload marker kinds present in a decoded path and a raw query. Both are decoded
    again until stable (MAX_DECODE rounds in all), so a double-encoded marker
    ('..%252f', '%2527') is found against an application that decodes twice, and SQL comments
    used as whitespace ('/**/or/**/') are read as spaces."""
    text = path.lower()
    if "%" in text:
        text = "\n".join([text, *_decoded(text, False, MAX_DECODE - 1)])
    if query:
        rq = query.lower()
        text = f"{text}?{rq}"
        if "%" in rq or "+" in rq:
            text = "\n".join([text, *_decoded(rq, True, MAX_DECODE)])
    if "/*" in text:
        text = f"{text}\n{_SQL_COMMENT.sub(' ', text)}"
    if gate and not _gate(text):
        return frozenset()
    kinds = {m.lastgroup for m in _PAYLOAD.finditer(text)}
    return frozenset(kinds)


def classify(method: str, path: str, query: str, cfg=None, *, operation: str = "",
             qkeys: tuple[str, ...] | None = None, gate: bool = True) -> tuple[int, str]:
    """(flag bits: static, secret, login, write, script, double_encoded, payload:<kind>,
    aspnet:<kind>; sensitive family or ""). `path` is the decoded path; `query` the raw query;
    `qkeys` its query_keys() when the caller has them already. `cfg` supplies custom sensitive
    and login regexes. An APIM `operation` that looks like a login sets login. `gate=False` runs
    every regex unconditionally (tests prove the gates change nothing).

    The ASP.NET kinds that need the query: `wsdl` is kept only for an .asmx/.svc path with a
    WSDL_KEYS query key (or the /js, /jsdebug proxy suffix, which is discovery on its own);
    `viewstate` is a VIEWSTATE_KEYS query key (the WAF-variable form is set in correlate)."""
    if cfg is not None and (cfg.sensitive_routes or cfg.login_routes):
        tabs = tables(tuple(cfg.sensitive_routes), tuple(cfg.login_routes))
    else:
        tabs = tables()
    if gate:
        bits, family = _path_class(path, tabs)
    else:
        bits, family = _path_class.__wrapped__(path, tabs, False)
    if method in WRITE_METHODS:
        bits |= B_WRITE
    if operation and is_login_operation(operation):
        bits |= B_LOGIN
    if query:
        if qkeys is None:
            qkeys = query_keys(query)
        if bits & B_WSDL and not path.lower().endswith(_WSDL_JS) and WSDL_KEYS.isdisjoint(qkeys):
            bits &= ~B_WSDL
        if not VIEWSTATE_KEYS.isdisjoint(qkeys):     # a C-level test, no gate needed
            bits |= B_VIEWSTATE
    elif bits & B_WSDL and not path.lower().endswith(_WSDL_JS):
        bits &= ~B_WSDL
    kinds = payload_kinds(path, query, gate=gate)
    if query and "%25" in query and kinds:
        bits |= B_DOUBLE          # a marker hidden under a second layer of encoding
    if query and bits & B_SCRIPT and _CMD_KEY.search(query):
        kinds = kinds | {"cmd"}
    for k in kinds:
        bits |= FLAG_BIT[f"payload:{k}"]
    return bits, family


# ------------------------------------------------------------------- payload shape (30.2)
# The pre-redaction shape of a query (DESIGN.md 30, design 2.2 with review R1/R2): two 32-bit
# hashes of *class strings* (letters, digits, whitespace, punctuation, other), never of a raw
# value. pshape is the decoded, canonical form (re-encoding and parameter order do not change
# it); penc the raw form (they do). Only the two integers leave this module.
SHAPE_CACHE = 4096                   # bound of the payload_shape memo (raw queries <= 512 chars)
SHAPE_RAW_MAX = 512                  # raw query characters read
SHAPE_VALUE_MAX = 128                # decoded value characters read
SHAPE_PAIRS = 16                     # (name, value) pairs read
_WS_CHARS = " \t\n\r\f\v"
_WS_RUN_RE = re.compile(r"[ \t\n\r\f\v]+")
_RUN_RE = re.compile(r"(.)\1+", re.S)
_NON_ASCII = re.compile(r"[^\x00-\x7f]")


def _class_table(keep_case: bool) -> dict:
    t = {}
    for c in range(128):
        ch = chr(c)
        if "a" <= ch <= "z":
            t[c] = "a"
        elif "A" <= ch <= "Z":
            t[c] = "A" if keep_case else "a"
        elif "0" <= ch <= "9":
            t[c] = "9"
        elif ch in _WS_CHARS:
            t[c] = "_"
        elif 33 <= c <= 126:
            t[c] = ch
        else:
            t[c] = "u"
    return t


_CLS_LOWER = _class_table(False)
_CLS_CASE = _class_table(True)


# Tokens (review F1): a value that is one opaque token (a cache-buster, a nonce, a session or
# request id, a timestamp) changes on every request, so its exact classes would make every
# request a new shape and hide a replayed payload list. A whole value of at least 8 letters,
# digits and -._~: is one class w; inside any value, a run of letters and digits that mixes
# both is one class w too. No attack payload is such a token, and a payload's punctuation and
# whitespace (what a rephrasing changes) are kept.
TOKEN_MIN = 8
_TOKEN_RE = re.compile(r"(?=[^A-Za-z0-9]*[A-Za-z0-9])[A-Za-z0-9._~:-]{%d,}" % TOKEN_MIN)
_ALNUM_RE = re.compile(r"[A-Za-z0-9]+")
_HAS_DIGIT = re.compile(r"[0-9]")
_HAS_ALPHA = re.compile(r"[A-Za-z]")


def _classes(text: str, keep_case: bool, whole: bool) -> str:
    """The uncollapsed class string of `text` (ASCII after the non-ASCII mapping): a whole-value
    token (with `whole`) or each mixed letter-digit run becomes w, the rest goes through the
    table."""
    if not text.isascii():
        text = _NON_ASCII.sub("\x00", text)          # -> "u" through the table
    if whole and _TOKEN_RE.fullmatch(text):
        return "w"
    t = _CLS_CASE if keep_case else _CLS_LOWER
    out = []
    i = 0
    for m in _ALNUM_RE.finditer(text):
        g = m.group(0)
        if _HAS_DIGIT.search(g) and _HAS_ALPHA.search(g):
            out.append(text[i:m.start()].translate(t))
            out.append("w")
            i = m.end()
    out.append(text[i:].translate(t))
    return "".join(out)


def class_shape(text: str, keep_case: bool = False) -> str:
    """The character-class string of `text`, runs collapsed: [a-z] a ([A-Z] A with keep_case,
    else a), [0-9] 9, ASCII whitespace _, other ASCII punctuation itself, anything else u; an
    opaque token (a whole value of >= 8 letters, digits and -._~:, or a run mixing letters and
    digits) w."""
    if not text:
        return ""
    return _RUN_RE.sub(r"\1", _classes(text, keep_case, True))


_ESC_RE = re.compile(r"%[0-9A-Fa-f]{2}")
_ESC_SPLIT = re.compile(r"(%[0-9A-Fa-f]{2})")


def raw_class(text: str) -> str:
    """The raw-form class string (penc): each percent escape is %a (%A with an upper-case hex
    digit; never part of a token), the text between escapes is classed with case kept, so %27,
    %2527, %2F, %2f, '+' and '%20' all differ while two values of the same classes do not."""
    if "%" not in text or not _ESC_RE.search(text):
        return class_shape(text, True)
    out = []
    for i, part in enumerate(_ESC_SPLIT.split(text)):
        if i % 2:
            out.append("%A" if any("A" <= c <= "F" for c in part) else "%a")
        elif part:
            out.append(_classes(part, True, False))
    return _RUN_RE.sub(r"\1", "".join(out))


def _ascii_lower(s: str) -> str:
    return s.lower() if s.isascii() else "".join(
        chr(ord(c) + 32) if "A" <= c <= "Z" else c for c in s)


_EXEMPLAR_FORMS: frozenset = frozenset()


def _exemplar_forms() -> frozenset:
    """Every quote()d concatenation of PAYLOAD_EXEMPLAR values redact_query can write."""
    global _EXEMPLAR_FORMS
    if not _EXEMPLAR_FORMS:
        ks = sorted(PAYLOAD_EXEMPLAR)
        out = set()
        for m in range(1, 1 << len(ks)):
            out.add(quote("".join(PAYLOAD_EXEMPLAR[k] for i, k in enumerate(ks) if m >> i & 1),
                          safe=""))
        _EXEMPLAR_FORMS = frozenset(out)
    return _EXEMPLAR_FORMS


def query_preredacted(rawq: str) -> bool:
    """A query already redacted upstream (review R2): it has values, and every value is empty
    or exactly a fixed point of redact_query (a quote()d concatenation of the exemplars)."""
    if not rawq or rawq == "-":
        return False
    forms = _exemplar_forms()
    seen = False
    for part in rawq.split("&"):
        eq = part.find("=")
        if eq < 0:
            continue
        seen = True
        v = part[eq + 1:]
        if v and v not in forms:
            return False
    return seen


def _last_segment(path: str) -> str:
    i = path.rfind("/")
    return path[i + 1:] if i >= 0 else path


def _shape_name(k: str) -> str:
    if "%" in k or "+" in k:
        k = unquote_plus(k, errors="replace")
    return _ascii_lower(k.strip())[:MAX_QUERY_KEY_LEN]


def _shape_value(v: str) -> str:
    d = _decoded(v, True, MAX_DECODE)
    if d:
        v = d[-1]
    v = _ascii_lower(v)
    if "/*" in v:
        v = _SQL_COMMENT.sub(" ", v)
    v = _WS_RUN_RE.sub(" ", v)
    return v[:SHAPE_VALUE_MAX]


def _nz(h: int) -> int:
    return h or 1


def _shape(seg: str, rawq: str) -> tuple[int, int, bool, int]:
    from .sketch import hash32_raw
    q = rawq if rawq and rawq != "-" else ""
    mark = bool(seg) and bool(payload_kinds(seg, ""))
    if not q and not mark:
        return 0, 0, False, 0
    if q and query_preredacted(q):
        return 0, 0, True, 0
    pairs = []
    raw = []
    if q:
        for part in q[:SHAPE_RAW_MAX].split("&"):
            if not part:
                continue
            eq = part.find("=")
            k, v = (part, "") if eq < 0 else (part[:eq], part[eq + 1:])
            raw.append(k[:MAX_QUERY_KEY_LEN] + "=" + raw_class(v))
        for part in q.split("&"):
            if not part:
                continue
            eq = part.find("=")
            k, v = (part, "") if eq < 0 else (part[:eq], part[eq + 1:])
            sv = _shape_value(v)
            pairs.append((_shape_name(k), class_shape(sv), sv))
    if mark:
        sv = _ascii_lower(seg)[:SHAPE_VALUE_MAX]
        pairs.append(("~path", class_shape(sv), sv))
        raw.append("~path=" + raw_class(seg[:SHAPE_VALUE_MAX]))
    # (name, class string) decide the order; the value only breaks ties between identical
    # (name, class) pairs, which hash the same, so pshape is as before
    pairs.sort()
    pairs = pairs[:SHAPE_PAIRS]
    ps = _nz(hash32_raw("&".join(k + "=" + v for k, v, _ in pairs), 0))
    pe = _nz(hash32_raw("&".join(raw), 1))
    return ps, pe, False, _pstat(pairs)


_shape_cached = lru_cache(maxsize=SHAPE_CACHE)(_shape)


def payload_shape4(path: str, rawq: str) -> tuple[int, int, bool, int]:
    """(pshape, penc, pre-redacted, pstat) of a decoded path and a raw query; (0, 0, _, 0) is
    "no shape" (pstat: payload_stats, design 0.1.7 section 5.1)."""
    seg = _last_segment(path or "")
    if rawq and len(rawq) <= SHAPE_RAW_MAX:
        return _shape_cached(seg, rawq)
    return _shape(seg, rawq or "")


def payload_shape3(path: str, rawq: str) -> tuple[int, int, bool]:
    """(pshape, penc, pre-redacted) of a decoded path and a raw query; (0, 0, _) is "no shape"."""
    return payload_shape4(path, rawq)[:3]


# --- payload structure numbers (design 0.1.7 section 5.1, review R16) ----------------------
# Computed on the shaped values (_shape_value: decoded, ASCII-lower-cased, SQL comments and
# whitespace runs collapsed, at most SHAPE_VALUE_MAX code points), before redaction; only the
# packed integer leaves this module. No log is computed: LOG2[i] = log2(i) is a table (exported
# to the JS twin as exact doubles), and the sums run in a fixed order (ascending code point,
# the shared non-ASCII class last), so both engines get the same bits.
PV_MIN_LEN = 4                       # values shorter than this are not measured
LOG2 = (0.0,) + tuple(math.log2(i) for i in range(1, SHAPE_VALUE_MAX + 1))


def value_entropy_q(v: str) -> tuple[int, int]:
    """(q, rep_q) of one shaped value of at least PV_MIN_LEN code points: q = round(H * 32)
    (H the Shannon entropy in bits per character, ASCII characters as themselves, every
    non-ASCII code point one class; banker's rounding, at most 255) and rep_q the quantised
    repetitiveness 1 - distinct bigrams / (n - 1), integer only (R16)."""
    n = len(v)
    counts: dict = {}
    u = 0
    for ch in v:
        if ch < "\x80":
            counts[ch] = counts.get(ch, 0) + 1
        else:
            u += 1
    s = 0.0
    for ch in sorted(counts):
        c = counts[ch]
        s += c * LOG2[c]
    if u:
        s += u * LOG2[u]
    h = LOG2[n] - s / n
    q = round(h * 32)
    if q > 255:
        q = 255
    if q < 0:
        q = 0
    d = len({v[i:i + 2] for i in range(n - 1)})
    rep = (2 * 255 * (n - 1 - d) + (n - 1)) // (2 * (n - 1))
    return q, rep


def _pstat(pairs: list) -> int:
    """pstat = q | rep << 8 | q_max << 16 | min(nvals, 15) << 24 over the shaped values of at
    least PV_MIN_LEN code points: q and rep of the longest (ties: the first in (name, class)
    order), q_max over all; 0 when there is none."""
    best = -1
    bq = brep = qmax = nv = 0
    for _k, _c, v in pairs:
        n = len(v)
        if n < PV_MIN_LEN:
            continue
        q, rep = value_entropy_q(v)
        nv += 1
        if q > qmax:
            qmax = q
        if n > best:
            best, bq, brep = n, q, rep
    if not nv:
        return 0
    return bq | brep << 8 | qmax << 16 | (nv if nv < 15 else 15) << 24


# --- repeated parameter names (design 0.1.7 section 4.2, review R30) -------------------------
HPP_PAIRS_MAX = 64                   # query pairs read; more sets the truncated flag


def query_pollution(rawq: str) -> tuple[int, bool]:
    """(qpol, truncated) of a raw query, before redaction: names repeated in the query. Names
    are taken as query_keys takes them; empty names and array names ('a[]') are skipped. dup:
    names occurring twice or more; conf: those whose raw values are not all equal (compared
    here, never stored); rep: the highest occurrence count; mask: a bit per repeated name over
    the sorted query_keys tuple. qpol = min(dup, 15) | min(conf, 15) << 4 | min(rep, 255) << 8
    | mask << 16; 0 when no name repeats."""
    if not rawq or rawq == "-" or "&" not in rawq:
        return 0, False
    parts = rawq.split("&")
    trunc = len(parts) > HPP_PAIRS_MAX
    seen: dict = {}
    for part in parts[:HPP_PAIRS_MAX]:
        if not part:
            continue
        eq = part.find("=")
        k, v = (part, "") if eq < 0 else (part[:eq], part[eq + 1:])
        if "%" in k or "+" in k:
            k = unquote_plus(k, errors="replace")
        k = k.strip().lower()[:MAX_QUERY_KEY_LEN]
        if not k or k.endswith("[]"):
            continue
        e = seen.get(k)
        if e is None:
            seen[k] = [1, v, False]
        else:
            e[0] += 1
            if v != e[1]:
                e[2] = True
    dup = conf = rep = 0
    names = []
    for k, e in seen.items():
        if e[0] >= 2:
            dup += 1
            names.append(k)
            if e[2]:
                conf += 1
            if e[0] > rep:
                rep = e[0]
    if not dup:
        return 0, trunc
    mask = 0
    qk = query_keys(rawq)
    for k in names:
        try:
            mask |= 1 << qk.index(k)
        except ValueError:
            pass
    return ((dup if dup < 15 else 15) | (conf if conf < 15 else 15) << 4
            | (rep if rep < 255 else 255) << 8 | mask << 16), trunc


def qpol_names(qpol: int, qk: tuple) -> list:
    """The repeated names of a packed qpol, from the request's query_keys tuple."""
    m = qpol >> 16
    return [k for i, k in enumerate(qk) if m >> i & 1]


def payload_shape(path: str, rawq: str) -> tuple[int, int]:
    """(pshape, penc): 32-bit hashes of the query's class strings, (0, 0) for no shape or an
    already redacted query (DESIGN.md 30; design 2.2, review R1/R2)."""
    ps, pe, _ = payload_shape3(path, rawq)
    return ps, pe


# -------------------------------------------------------------------------------- redaction


def redact_query(query: str) -> str:
    """'id=123&q=%27%20or%201=1' -> 'id=&q=%27%20or%20': keys kept, values removed, except that a
    value carrying an attack marker becomes the fixed exemplar of each marker kind."""
    if not query or query == "-":
        return query
    out = []
    for part in query.split("&"):
        if not part:
            continue
        eq = part.find("=")
        if eq < 0:
            out.append(part)
            continue
        k, v = part[:eq], part[eq + 1:]
        kinds = payload_kinds("", v) if v else frozenset()
        out.append(f"{k}={quote(''.join(PAYLOAD_EXEMPLAR[x] for x in sorted(kinds)), safe='')}"
                   if kinds else f"{k}=")
    return "&".join(out)


def redact_url(url: str, *, host_only: bool = False) -> str:
    """A URL with {email}/{b64} path segments masked and query values removed (redact_query).
    host_only: 'https://example.com/dashboard?x=1' -> 'https://example.com/' (Referer)."""
    if not url or not isinstance(url, str) or url in ("N/A", "-"):
        return url
    i = url.find("://")
    prefix, rest = "", url
    if 0 < i < 12:
        j = len(url)
        for ch in "/?#":
            k = url.find(ch, i + 3)
            if 0 <= k < j:
                j = k
        prefix, rest = url[:j], url[j:]
        at = prefix.rfind("@")
        if at > i:                                     # drop user:pass@
            prefix = prefix[:i + 3] + prefix[at + 1:]
        if host_only:
            return prefix + "/"
    elif host_only:
        return ""
    h = rest.find("#")
    if h >= 0:
        rest = rest[:h]
    q = rest.find("?")
    path, query = (rest[:q], rest[q + 1:]) if q >= 0 else (rest, "")
    if path and ("@" in path or len(path) >= 20):
        path = redact_raw_path(path)
    return prefix + path + ("?" + redact_query(query) if q >= 0 else "")


def redact_raw_path(path: str) -> str:
    segs = path.split("/")
    for i, seg in enumerate(segs):
        if seg and ("@" in seg or "%40" in seg or len(seg) >= 20):
            dec = unquote(seg, errors="replace") if "%" in seg else seg
            if _segment(dec) in REDACT_VALUE:
                segs[i] = _segment(dec)
    return "/".join(segs)
