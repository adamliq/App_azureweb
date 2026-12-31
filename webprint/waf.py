"""Front Door WAF rows -> hits, and the per-request verdict.

The WAF log has one row per *matched rule*, not per request: one SQL injection against DRS 2.x
writes several AnomalyScoring rows and a final Block row, all with the request's
trackingReference. ``verdict`` folds the rows of one request into a single answer, so the
request is counted once. Two facts matter most and are easy to get wrong:

* in a **detection**-mode policy the action still reads "Block", but nothing was blocked; only
  ``mode == "prevention"`` makes ``blocked`` true;
* a request that *matched* attack rules but was not blocked "got through" (detection mode,
  below the anomaly threshold, a Log rule) - the most important web signal.

Rule names carry the rule set, version, group and id ('Microsoft_DefaultRuleSet-2.1-SQLI-942100');
custom rules are a bare user-chosen name. Both parsers are cached and return interned strings:
an estate has a few hundred rules.
"""
from __future__ import annotations

import re
import sys
from functools import lru_cache
from typing import NamedTuple, Sequence

from .route import PAYLOAD_EXEMPLAR, payload_kinds, redact_query, redact_url

WAF_CACHE = 4096
MAX_MATCH_VARS = 8
MAX_MATCH_VALUE = 64

_intern = sys.intern


class WafHit(NamedTuple):
    id: str                    # dedup key: waf|trackingReference|ruleName|action
    ts: float
    tracking_ref: str
    resource: str              # profile name
    policy: str
    mode: str                  # "prevention" | "detection" | ""
    rule: str                  # raw ruleName
    ruleset: str               # "DRS" | "BotManager" | "Custom"
    version: str               # "2.1", "1.0", "" for custom
    group: str                 # "SQLI", "XSS", ..., "BadBots", "GoodBots", "UnknownBots", "custom"
    rule_id: str               # "942100", "Bot100200", or the custom rule's name
    action: str                # normalised (normalise_action)
    host: str
    path: str                  # decoded, no query
    query_keys: tuple[str, ...]
    client_ip: str
    socket_ip: str
    match_vars: tuple[str, ...]    # matchVariableName, <= 8
    match_values: tuple[str, ...]  # redacted (section 5.2), aligned with match_vars
    resource_id: str = ""      # the whole resourceId, lower-cased (parser._resource_id)
    ioc: str = ""              # CISA rule indicator ids of the row (cisa.py; DESIGN.md 26)
    pshape: int = 0            # payload shape hashes of the requestUri query (route.payload_shape)
    penc: int = 0
    src: str = "waf"           # the source category: "waf" (Front Door) | "agwf" (Application
                               #   Gateway); a WAF-only request takes it as its category
    qpol: int = 0              # repeated parameter names / payload numbers of the requestUri
    pstat: int = 0             #   query (route.query_pollution / payload_shape4; design 0.1.7)
    marks: str = ""            # worker IDs / name tokens of the requestUri (marks.web_marks)


class WafVerdict(NamedTuple):
    rules: tuple[str, ...]     # rule ids, sorted unique
    groups: tuple[str, ...]    # groups, sorted unique
    actions: tuple[str, ...]   # normalised actions, sorted unique
    final_action: str          # by ACTION_PRECEDENCE
    mode: str                  # "prevention" wins over "detection" if rows disagree
    blocked: bool              # a block row exists AND mode == "prevention"
    matched: bool              # an attack match (_attack_row): a DRS or BadBots row, or a custom
                               #   rule that acted; never a log-only bot or custom row
    bot: str                   # "bad" | "unknown" | "good" | "" (worst seen)
    challenge: str             # "issued" | "pass" | "block" | ""
    custom: tuple[str, ...]    # names of custom rules that fired (rate-limit rules show here)
    match_vars: tuple[str, ...]  # union, sorted, <= 8


# Highest first. The final action of a request is the highest of its rows' actions.
ACTION_PRECEDENCE = ("block", "jschallengeblock", "redirect", "jschallengeissued", "jschallenge",
                     "anomalyscoring", "log", "jschallengepass", "allow")
_ACTION_RANK = {a: i for i, a in enumerate(ACTION_PRECEDENCE)}
# Actions that say the request was fine (a passed challenge, an allow rule).
BENIGN_ACTIONS = frozenset({"allow", "jschallengepass", "jschallengevalid"})

DRS_GROUPS = frozenset({
    "SQLI", "XSS", "LFI", "RFI", "RCE", "PHP", "NODEJS", "JAVA", "PROTOCOL-ENFORCEMENT",
    "PROTOCOL-ATTACK", "SCANNER-DETECTION", "METHOD-ENFORCEMENT", "SESSION-FIXATION", "GENERAL",
    "MS-ThreatIntel-WebShells", "MS-ThreatIntel-AppSec", "MS-ThreatIntel-SQLI",
    "MS-ThreatIntel-CVEs", "BLOCKING"})
# Every DRS group except the anomaly decision row and method enforcement.
ATTACK_GROUPS = DRS_GROUPS - {"BLOCKING", "METHOD-ENFORCEMENT"}
_DRS_UPPER = {g.upper(): g for g in DRS_GROUPS}
_BOT_CLASS = {"BadBots": "bad", "UnknownBots": "unknown", "GoodBots": "good"}
_BOT_RANK = {"": 0, "good": 1, "unknown": 2, "bad": 3}

_VERSION = re.compile(r"\d+(\.\d+)*")


@lru_cache(maxsize=WAF_CACHE)
def parse_rule_name(name: str) -> tuple[str, str, str, str]:
    """'Microsoft_DefaultRuleSet-2.1-SQLI-942100' -> ('DRS', '2.1', 'SQLI', '942100');
    'DefaultRuleSet-1.0-SQLI-942100' -> ('DRS', '1.0', 'SQLI', '942100');
    'Microsoft_DefaultRuleSet-2.1-MS-ThreatIntel-WebShells-99005006' -> (..., 'MS-ThreatIntel-WebShells', ...);
    'Microsoft_BotManagerRuleSet-1.1-BadBots-Bot100200' -> ('BotManager', '1.1', 'BadBots', 'Bot100200');
    anything else -> ('Custom', '', 'custom', name)."""
    name = (name or "").strip()
    parts = name.split("-")
    if len(parts) >= 4:
        head = parts[0].lower()
        ruleset = ("DRS" if head.endswith("defaultruleset")
                   else "BotManager" if head.endswith("botmanagerruleset") else "")
        if ruleset:
            # The version is the first numeric part; the id is the last part; the group (which
            # may itself contain hyphens) is everything between them.
            for vi in range(1, len(parts) - 2):
                if _VERSION.fullmatch(parts[vi]):
                    group = "-".join(parts[vi + 1:-1])
                    if group:
                        if ruleset == "DRS" and group.upper() in DRS_GROUPS and group not in DRS_GROUPS:
                            group = group.upper()             # 'sqli' -> 'SQLI'
                        return (ruleset, _intern(parts[vi]), _intern(group), _intern(parts[-1]))
                    break
    return ("Custom", "", "custom", _intern(name))


# Application Gateway firewall rows carry the rule set, its version and the rule id in separate
# columns, and the rule group only in AzureDiagnostics v1 rows: the group of a CRS / DRS rule
# id comes from its first three digits (design 0.1.7 section 3.3). Exported to the JS twin.
AGW_GROUPS = {"911": "METHOD-ENFORCEMENT", "913": "SCANNER-DETECTION",
              "920": "PROTOCOL-ENFORCEMENT", "921": "PROTOCOL-ATTACK", "930": "LFI",
              "931": "RFI", "932": "RCE", "933": "PHP", "934": "NODEJS", "941": "XSS",
              "942": "SQLI", "943": "SESSION-FIXATION", "944": "JAVA", "949": "BLOCKING",
              "980": "BLOCKING"}
AGW_MS_GROUPS = {"99001": "MS-ThreatIntel-CVEs", "99005": "MS-ThreatIntel-WebShells",
                 "99030": "MS-ThreatIntel-AppSec", "99031": "MS-ThreatIntel-SQLI"}
AGW_GENERAL = ("200002", "200003", "200004")
AGW_BOT_GROUPS = {"1": "BadBots", "2": "GoodBots", "3": "UnknownBots"}
# Application Gateway actions -> (normalised action, mode it implies). Detected is written
# only in Detection mode (the anomaly decision that would have blocked), Blocked only in
# Prevention mode.
AGW_ACTIONS = {"matched": ("anomalyscoring", ""), "detected": ("block", "detection"),
               "blocked": ("block", "prevention"), "allowed": ("allow", "")}


@lru_cache(maxsize=WAF_CACHE)
def agw_ruleset(rs: str) -> str:
    """Microsoft_DefaultRuleSet -> DRS; OWASP / OWASP_CRS -> CRS; Microsoft_BotManagerRuleSet
    -> BotManager; anything else (empty, NA, a custom rule) -> Custom."""
    k = (rs or "").strip().lower().replace(" ", "")
    if k.endswith("defaultruleset"):
        return "DRS"
    if k.startswith("owasp"):
        return "CRS"
    if k.endswith("botmanagerruleset"):
        return "BotManager"
    return "Custom"


@lru_cache(maxsize=WAF_CACHE)
def agw_rule(ruleset_type: str, version: str, rule_id: str, rule_group: str) -> tuple:
    """(ruleset, version, group, rule_id, raw rule, known) of an Application Gateway firewall
    row. The group is ruleGroup when logged (normalised as parse_rule_name does), else from the
    rule id (AGW_GROUPS, the Microsoft threat-intel prefixes, Bot Manager classes); an id no
    table knows gets GENERAL and known=False. The raw rule reads like a Front Door rule name
    ('DRS-2.1-SQLI-942100'), so catalogue texts and rule keys are shared."""
    rs = agw_ruleset(ruleset_type)
    rid = (rule_id or "").strip()
    ver = (version or "").strip()
    if rs == "Custom":
        name = rid or (rule_group or "").strip()
        return ("Custom", "", "custom", _intern(name), _intern(name), True)
    grp = (rule_group or "").strip()
    known = True
    if grp:
        g = grp.upper().replace("_", "-")
        if g.startswith("REQUEST-") and g.count("-") >= 2:
            g = "-".join(g.split("-")[2:])        # REQUEST-942-APPLICATION-ATTACK-SQLI
            g = g.replace("APPLICATION-ATTACK-", "")
        if g in _DRS_UPPER:
            grp = _DRS_UPPER[g]
        elif grp.lower() in ("badbots", "goodbots", "unknownbots"):
            grp = {"badbots": "BadBots", "goodbots": "GoodBots",
                   "unknownbots": "UnknownBots"}[grp.lower()]
        else:
            grp = ""
    if not grp:
        if rs == "BotManager":
            digits = rid[3:] if rid.lower().startswith("bot") else rid
            grp = AGW_BOT_GROUPS.get(digits[:1], "")
            if not grp:
                grp, known = "UnknownBots", False
        elif len(rid) == 8 and rid[:5] in AGW_MS_GROUPS:
            grp = AGW_MS_GROUPS[rid[:5]]
        elif rid in AGW_GENERAL:
            grp = "GENERAL"
        elif len(rid) == 6 and rid[:3] in AGW_GROUPS:
            grp = AGW_GROUPS[rid[:3]]
        else:
            grp, known = "GENERAL", False
    raw = f"{rs}-{ver}-{grp}-{rid}"
    return (rs, _intern(ver), _intern(grp), _intern(rid), _intern(raw), known)


@lru_cache(maxsize=WAF_CACHE)
def agw_action(a: str) -> tuple[str, str]:
    """(normalised action, implied mode) of an Application Gateway firewall action."""
    k = (a or "").strip().lower().replace(" ", "").replace("_", "")
    hit = AGW_ACTIONS.get(k)
    if hit is not None:
        return hit
    return normalise_action(a), ""


@lru_cache(maxsize=WAF_CACHE)
def normalise_action(a: str) -> str:
    """Lower-case, spaces removed; 'logandscore' -> 'anomalyscoring'; 'JS Challenge' ->
    'jschallenge'; 'JSChallengeIssued' etc. kept (lower-cased)."""
    s = (a or "").strip().lower().replace(" ", "").replace("_", "")
    if s == "logandscore":
        s = "anomalyscoring"
    return _intern(s)


def bot_class(group: str) -> str:
    """BadBots -> 'bad', UnknownBots -> 'unknown', GoodBots -> 'good'; else ''."""
    return _BOT_CLASS.get(group, "")


def normalise_mode(mode: str) -> str:
    m = (mode or "").strip().lower()
    return m if m in ("prevention", "detection") else ""


# matchVariableName values (or name parts) whose value is a secret or personal data.
_SECRET_VAR = re.compile(r"(?i)(pass|pwd|secret|token|key|auth|session|cookie|sig|credential|otp|"
                         r"pin|code|state|nonce|email|mail|user(?!-?agent)|login|phone|ssn|card)")
_MASKED_VARS = frozenset({"cookievalue", "requestcookienames", "requestbody", "initialbodycontents"})
# Variables whose value is a whole URI or query string: redacted like the record's requestUri.
_URI_VARS = frozenset({"requesturi", "requestline", "requestfilename", "requestbasename"})
_QUERY_VARS = frozenset({"querystring", "requestquery", "args", "argscombinedsize"})
_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_ALNUM = re.compile(r"[^\W\d_]")
_DIGIT = re.compile(r"\d")


def _shape(v: str) -> str:
    """A value's structure without its content: letters -> 'a', digits -> '9', the punctuation
    that makes an attack recognisable kept ("' OR 1=1--" -> "' aa 9=9--")."""
    return _DIGIT.sub("9", _ALNUM.sub("a", v))


def redact_match_value(var: str, value) -> str:
    """What may be stored of a WAF matchVariableValue (control characters stripped, at most
    64 characters):

    * '***' for secret-looking variable names (password, token, code, email, user, ...) and for
      body and cookie variables;
    * a whole URI or query string (RequestUri, QueryString) redacted as the record's own
      requestUri is (redact_url / redact_query: keys kept, values gone, attack exemplars);
    * any other value (QueryParamValue, PostParamValue, headers): the fixed exemplar of each
      attack marker it carries, else only its shape (_shape), never the value itself."""
    if value is None:
        return ""
    v = value if type(value) is str else str(value)
    if not v:
        return ""
    var = var if type(var) is str else str(var or "")
    if len(v) <= _CACHED_VALUE:
        return _redact_mv_cached(var, v)     # scanners repeat the same few values endlessly
    return _redact_mv(var, v)


_CACHED_VALUE = 512


def _redact_mv(var: str, v: str) -> str:
    base = var.split(":", 1)[0].strip().lower()
    if base in _MASKED_VARS or _SECRET_VAR.search(var):
        return "***"
    if _CONTROL.search(v):
        v = _CONTROL.sub("", v)
    if base in _URI_VARS or base.endswith("uri") or base.endswith("url"):
        return redact_url(v)[:MAX_MATCH_VALUE]
    if base in _QUERY_VARS or base.endswith("querystring"):
        return redact_query(v)[:MAX_MATCH_VALUE]
    kinds = payload_kinds("", v)
    if kinds:
        return "".join(PAYLOAD_EXEMPLAR[k] for k in sorted(kinds))[:MAX_MATCH_VALUE]
    return _shape(v[:MAX_MATCH_VALUE])


_redact_mv_cached = lru_cache(maxsize=WAF_CACHE)(_redact_mv)


_PASSIVE_ACTIONS = BENIGN_ACTIONS | {"log", "anomalyscoring", ""}


def _attack_row(ruleset: str, group: str, action: str) -> bool:
    """A WAF row that says 'attack': a managed (DRS) rule or a BadBots rule with any action but
    allow/pass, or any other rule (custom, UnknownBots) that acted (block, redirect, challenge).
    GoodBots rows, UnknownBots rows (Bot Manager's default action is Log) and log-only custom
    rules (geo logging, monitoring) are classification, not attack evidence: they feed the bot
    class and the custom-rule list, never `matched` (and so not hostility, the M symbol, the
    exploit stage or attack_seen)."""
    if action in BENIGN_ACTIONS:
        return False
    if ruleset == "DRS" or ruleset == "CRS" or group == "BadBots":
        return True
    if group == "GoodBots":
        return False
    return action not in _PASSIVE_ACTIONS


def verdict(hits: Sequence[WafHit]) -> WafVerdict:
    """Fold the WAF rows of one trackingReference into one verdict. A block row blocks when its
    own mode is prevention, or when it has no mode and another row says prevention; a block
    row in detection mode (Front Door's detection-mode Block, Application Gateway's Detected)
    never blocks (design 0.1.7 R32). With one policy mode per request (Front Door) this is
    `has_block and mode == "prevention"`."""
    rules: set[str] = set()
    groups: set[str] = set()
    actions: set[str] = set()
    custom: set[str] = set()
    mvars: set[str] = set()
    mode = ""
    bot = ""
    matched = False
    has_block = False
    block_modes = 0          # 1: a block row with mode "", 2: prevention, 4: detection
    challenge = {"block": False, "pass": False, "issued": False}
    for h in hits:
        rules.add(h.rule_id)
        groups.add(h.group)
        a = h.action
        actions.add(a)
        if h.ruleset == "Custom":
            custom.add(h.rule_id)
        if h.mode == "prevention" or (h.mode == "detection" and not mode):
            mode = h.mode
        b = _BOT_CLASS.get(h.group, "")
        if _BOT_RANK[b] > _BOT_RANK[bot]:
            bot = b
        if not matched and _attack_row(h.ruleset, h.group, a):
            matched = True
        if a == "block":
            has_block = True
            block_modes |= 2 if h.mode == "prevention" else 4 if h.mode == "detection" else 1
        elif a == "jschallengeblock":
            challenge["block"] = True
        elif a in ("jschallengepass", "jschallengevalid"):
            challenge["pass"] = True
        elif a in ("jschallengeissued", "jschallenge"):
            challenge["issued"] = True
        mvars.update(h.match_vars)
    final = min(actions, key=lambda x: (_ACTION_RANK.get(x, len(_ACTION_RANK)), x)) if actions else ""
    ch = ("block" if challenge["block"] else "pass" if challenge["pass"]
          else "issued" if challenge["issued"] else "")
    return WafVerdict(
        rules=tuple(sorted(rules)), groups=tuple(sorted(groups)), actions=tuple(sorted(actions)),
        final_action=final, mode=mode,
        blocked=bool(block_modes & 2 or (block_modes & 1 and mode == "prevention")),
        matched=matched,
        bot=bot, challenge=ch, custom=tuple(sorted(custom)),
        match_vars=tuple(sorted(mvars)[:MAX_MATCH_VARS]))
