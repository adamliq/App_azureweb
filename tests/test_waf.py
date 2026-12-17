"""WAF rows: rule names, action normalisation, the per-request verdict and value redaction."""
from __future__ import annotations

import pytest

from webprint.waf import (ATTACK_GROUPS, WafHit, bot_class, normalise_action, parse_rule_name,
                          redact_match_value, verdict)


@pytest.mark.parametrize("name,expect", [
    ("Microsoft_DefaultRuleSet-2.1-SQLI-942100", ("DRS", "2.1", "SQLI", "942100")),
    ("DefaultRuleSet-1.0-SQLI-942100", ("DRS", "1.0", "SQLI", "942100")),
    ("Microsoft_DefaultRuleSet-2.1-MS-ThreatIntel-WebShells-99005006",
     ("DRS", "2.1", "MS-ThreatIntel-WebShells", "99005006")),
    ("Microsoft_DefaultRuleSet-2.1-PROTOCOL-ENFORCEMENT-920300",
     ("DRS", "2.1", "PROTOCOL-ENFORCEMENT", "920300")),
    ("Microsoft_DefaultRuleSet-2.1-BLOCKING-949110", ("DRS", "2.1", "BLOCKING", "949110")),
    ("Microsoft_BotManagerRuleSet-1.1-BadBots-Bot100200",
     ("BotManager", "1.1", "BadBots", "Bot100200")),
    ("RateLimitLogin", ("Custom", "", "custom", "RateLimitLogin")),
    ("Block-Geo-RU", ("Custom", "", "custom", "Block-Geo-RU")),
    ("", ("Custom", "", "custom", "")),
])
def test_parse_rule_name(name, expect):
    assert parse_rule_name(name) == expect


@pytest.mark.parametrize("raw,norm", [
    ("Block", "block"), ("logandscore", "anomalyscoring"), ("AnomalyScoring", "anomalyscoring"),
    ("JS Challenge", "jschallenge"), ("JSChallengeIssued", "jschallengeissued"),
    ("JSChallengePass", "jschallengepass"), ("Log", "log"), ("", ""),
])
def test_normalise_action(raw, norm):
    assert normalise_action(raw) == norm


def hit(rule="Microsoft_DefaultRuleSet-2.1-SQLI-942100", action="block", mode="prevention",
        mvars=()):
    rs, ver, grp, rid = parse_rule_name(rule)
    return WafHit(f"waf|t|{rule}|{action}", 1.0, "t", "p", "pol", mode, rule, rs, ver, grp, rid,
                  action, "h", "/", (), "1.2.3.4", "1.2.3.4", tuple(mvars), tuple("" for _ in mvars))


def test_detection_mode_block_is_not_blocked():
    v = verdict([hit(action="anomalyscoring", mode="detection"),
                 hit("Microsoft_DefaultRuleSet-2.1-BLOCKING-949110", "block", "detection")])
    assert not v.blocked and v.matched and v.final_action == "block" and v.mode == "detection"
    assert verdict([hit()]).blocked


def test_precedence_and_fields():
    hits = [hit(action="log"), hit(action="anomalyscoring", mvars=("QueryParamValue:q",)),
            hit("Microsoft_BotManagerRuleSet-1.1-UnknownBots-Bot300100", "jschallengeissued"),
            hit("Microsoft_BotManagerRuleSet-1.1-GoodBots-Bot200100", "allow"),
            hit("RateLimitLogin", "redirect")]
    v = verdict(hits)
    assert v.final_action == "redirect" and v.bot == "unknown" and v.challenge == "issued"
    assert v.custom == ("RateLimitLogin",) and v.match_vars == ("QueryParamValue:q",)
    assert v.rules == tuple(sorted({h.rule_id for h in hits}))
    assert v.groups == tuple(sorted({h.group for h in hits}))
    good = verdict([hit("Microsoft_BotManagerRuleSet-1.1-GoodBots-Bot200100", "allow")])
    assert not good.matched and good.bot == "good" and good.final_action == "allow"
    passed = verdict([hit("Microsoft_BotManagerRuleSet-1.1-UnknownBots-Bot300100",
                          "jschallengepass")])
    assert not passed.matched and passed.challenge == "pass"


def test_bot_class_and_attack_groups():
    assert (bot_class("BadBots"), bot_class("GoodBots"), bot_class("SQLI")) == ("bad", "good", "")
    assert "SQLI" in ATTACK_GROUPS and "BLOCKING" not in ATTACK_GROUPS
    assert "METHOD-ENFORCEMENT" not in ATTACK_GROUPS


def test_redact_match_value():
    assert redact_match_value("PostParamValue:password", "hunter2") == "***"
    assert redact_match_value("RequestHeaderValue:Authorization", "Bearer x") == "***"
    assert redact_match_value("CookieValue:x", "v") == "***"
    assert redact_match_value("RequestBody", "{}") == "***"
    assert redact_match_value("QueryParamValue:q", "a\x01b" + "c" * 100) == ("ab" + "c" * 100)[:64]
    assert redact_match_value("QueryParamValue:q", None) == ""
