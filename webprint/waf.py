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


class WafVerdict(NamedTuple):
    rules: tuple[str, ...]     # rule ids, sorted unique
    groups: tuple[str, ...]    # groups, sorted unique
    actions: tuple[str, ...]   # normalised actions, sorted unique
    final_action: str          # by ACTION_PRECEDENCE
    mode: str                  # "prevention" wins over "detection" if rows disagree
    blocked: bool              # a block row exists AND mode == "prevention"
    matched: bool              # a row that is not GoodBots and not an allow/pass action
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
_SECRET_VAR = re.compile(r"(?i)(pass|pwd|secret|token|key|auth|session|cookie|sig|credential|otp|pin)")
_MASKED_VARS = frozenset({"cookievalue", "requestcookienames", "requestbody", "initialbodycontents"})
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")


def redact_match_value(var: str, value) -> str:
    """'***' for secret-looking variables and body/cookie variables; otherwise the value with
    control characters stripped, cut to 64 characters."""
    if value is None:
        return ""
    v = str(value)
    if not v:
        return ""
    base = (var or "").split(":", 1)[0].strip().lower()
    if base in _MASKED_VARS or _SECRET_VAR.search(var or ""):
        return "***"
    if _CONTROL.search(v):
        v = _CONTROL.sub("", v)
    return v[:MAX_MATCH_VALUE]


def verdict(hits: Sequence[WafHit]) -> WafVerdict:
    """Fold the WAF rows of one trackingReference into one verdict."""
    rules: set[str] = set()
    groups: set[str] = set()
    actions: set[str] = set()
    custom: set[str] = set()
    mvars: set[str] = set()
    mode = ""
    bot = ""
    matched = False
    has_block = False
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
        if h.group != "GoodBots" and a not in BENIGN_ACTIONS:
            matched = True
        if a == "block":
            has_block = True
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
        final_action=final, mode=mode, blocked=has_block and mode == "prevention", matched=matched,
        bot=bot, challenge=ch, custom=tuple(sorted(custom)),
        match_vars=tuple(sorted(mvars)[:MAX_MATCH_VARS]))
