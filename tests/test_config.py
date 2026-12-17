"""Configuration helpers: networks, user agents, categories, Config round trip."""
from __future__ import annotations

import pytest

from webprint import config
from webprint.config import (Config, NetClassifier, is_agent_ua, is_bogon, strip_ip_port,
                             subnet_of, ua_classes, ua_family)


def test_subnet_and_ports():
    assert subnet_of("198.51.100.23") == "198.51.100.0/24"
    assert subnet_of("198.51.100.23", 16) == "198.51.0.0/16"
    assert subnet_of("2001:db8:1:2:3::9") == "2001:db8:1:2::/64"
    assert subnet_of("not-an-ip") == "not-an-ip"
    assert strip_ip_port("1.2.3.4:443") == "1.2.3.4"
    assert strip_ip_port("[2001:db8::1]:443") == "2001:db8::1"
    assert strip_ip_port("2001:db8::1") == "2001:db8::1"
    assert strip_ip_port("N/A") == strip_ip_port("-") == strip_ip_port(None) == ""


@pytest.mark.parametrize("ip,bogon", [
    ("10.1.2.3", True), ("172.20.0.1", True), ("192.168.1.1", True), ("127.0.0.1", True),
    ("169.254.169.254", True), ("100.64.0.1", True), ("0.1.2.3", True), ("240.0.0.1", True),
    ("::1", True), ("fd00::1", True), ("fe80::1", True), ("203.0.113.5", False),
    ("198.51.100.1", False), ("8.8.8.8", False), ("2001:db8::1", False), ("junk", False),
])
def test_is_bogon(ip, bogon):
    assert is_bogon(ip) is bogon


def test_net_classifier_first_match_in_given_order():
    nc = NetClassifier(["198.51.100.0/24", "198.51.0.0/16", "# comment", "", "2001:db8::/32"])
    assert nc.match("198.51.100.7") == "198.51.100.0/24"
    assert nc.match("198.51.7.7") == "198.51.0.0/16"
    assert nc.contains("2001:db8::5") and not nc.contains("203.0.113.1")
    assert nc.match("198.51.100.7:443") == "198.51.100.0/24"
    assert not nc.contains("") and not nc.contains("garbage")
    nc2 = NetClassifier(["198.51.0.0/16", "198.51.100.0/24"])
    assert nc2.match("198.51.100.7") == "198.51.0.0/16"
    with pytest.raises(ValueError, match="bogus"):
        NetClassifier(["bogus"])


@pytest.mark.parametrize("ua,family,classes", [
    ("Mozilla/5.0 (Windows NT 10.0) AppleWebKit/537.36 Chrome/120.0 Safari/537.36 Edg/120.0",
     "Edge", {"browser"}),
    ("Mozilla/5.0 (Macintosh) AppleWebKit/605.1.15 Version/17.0 Safari/605.1.15", "Safari",
     {"browser"}),
    ("Mozilla/5.0 (X11) Gecko/20100101 Firefox/121.0", "Firefox", {"browser"}),
    ("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) "
     "HeadlessChrome/120.0.0.0 Safari/537.36", "headlesschrome", {"scripted", "headless"}),
    ("python-requests/2.31.0", "python-requests", {"scripted"}),
    ("curl/8.4.0", "curl", {"scripted"}), ("Wget/1.21", "wget", {"scripted"}),
    ("Go-http-client/1.1", "go-http-client", {"scripted"}),
    ("Mozilla/5.0 (compatible; Nmap Scripting Engine; https://nmap.org/book/nse.html)",
     "nmap scripting engine", {"scanner"}),
    ("sqlmap/1.7#stable (https://sqlmap.org)", "sqlmap", {"scanner"}),
    ("Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)", "Googlebot",
     {"goodbot"}),
    ("artex/0.9", "artex", {"scripted"}), ("norma/2.0 (agent)", "norma", {"scripted"}),
    ("Edge Health Probe", "healthprobe", {"healthprobe"}), ("AlwaysOn", "healthprobe",
                                                            {"healthprobe"}),
    ("UptimeRobot/2.0", "UptimeRobot", {"monitor"}),
    ("ContosoShop/4.12 (iPhone; iOS 17.1)", "ContosoShop", {"app"}),
    ("Mozilla/5.0+(Windows+NT+10.0)+Gecko/20100101+Firefox/121.0", "Firefox", {"browser"}),
    ("", "none", {"none"}), ("-", "none", {"none"}),
])
def test_ua_family_and_classes(ua, family, classes):
    f = ua_family(ua)
    assert f == family
    bits = ua_classes(f)
    assert {n for n, b in config.UA_CLASS_BIT.items() if bits & b} == classes


def test_agent_ua():
    agents = tuple(Config().agent_uas)
    assert is_agent_ua("ARTEX-scan/1.0", agents) and is_agent_ua("x norma/1", agents)
    assert not is_agent_ua("normal browser", agents) and not is_agent_ua("", agents)
    assert not is_agent_ua("artex", ())


def test_categories():
    assert config.web_category("FrontdoorAccessLog") == "afd"
    assert config.web_category("FrontDoorWebApplicationFirewallLog") == "waf"
    assert config.web_category("gatewaylogs") == "apim" and config.web_category("HttpLogs") == "app"
    assert config.web_category("AuditLogs") == "" and config.extra_category("AuditLogs") == "aad_audit"
    assert config.extra_category("AuditEvent") == "kv"


def test_config_round_trip_and_filters():
    cfg = Config(workers=4, kinds="ip, key", allow_cidrs=["192.0.2.0/24"], patterns="library")
    d = cfg.to_dict()
    assert not (config.EXEC_FIELDS & d.keys())
    back = Config.from_dict({**d, "unknown_future_key": 1})
    assert back.allow_cidrs == ["192.0.2.0/24"] and back.workers == 0
    assert cfg.wants("ip") and cfg.wants("key") and not cfg.wants("net")
    assert Config().wants("origin")
    assert cfg.layer("library") and not cfg.layer("motifs")
    assert Config().layer("extras") and not Config(patterns="").layer("library")
    assert Config(workers=3).n_workers() == 3 and Config().n_workers() >= 1
    assert "\u2013" in next(op for op in config.APP_CRED_OPS if op.startswith("Update"))
