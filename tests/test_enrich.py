"""Enrichment: off by default (identity), threat matches, ASN/country through a fake mmdb
reader, net keys."""
from __future__ import annotations

import sys
import types

import _parser_standins

_parser_standins.install()

from webprint.config import Config  # noqa: E402
from webprint.enrich import Enricher, net_key, threat_match  # noqa: E402
from webprint.parser import WebRequest  # noqa: E402


def req(**kw) -> WebRequest:
    base = dict(id="afd|x", category="afd", ts=1.0, socket_ip="198.51.100.7",
                client_ip="10.0.0.1")
    base.update(kw)
    return WebRequest(**base)


def test_off_is_identity():
    e = Enricher(Config())
    assert e.status == "off" and not e.active
    r = req()
    assert e.apply(r) is r


def test_threat_ips():
    cfg = Config(threat_ips=["203.0.113.0/24", "198.51.100.7"])
    assert threat_match("198.51.100.7", cfg) == "198.51.100.7"
    assert threat_match("203.0.113.99", cfg) == "203.0.113.0/24"
    assert threat_match("192.0.2.1", cfg) == "" and threat_match("", cfg) == ""
    e = Enricher(cfg)
    assert e.active and e.status == "off"
    r = e.apply(req())
    assert r.threat == "198.51.100.7" and r.asn == 0
    other = req(socket_ip="192.0.2.1")
    assert e.apply(other) is other


def test_mmdb_lookup_with_fake_reader(monkeypatch, tmp_path):
    class Reader:
        def __init__(self, path):
            self.path = path

        def get(self, ip):
            if ip == "bad":
                raise ValueError("not an ip")
            if "asn" in self.path:
                return {"autonomous_system_number": 13335} if ip.startswith("198.") else None
            return {"country": {"iso_code": "nl"}} if ip.startswith("198.") else \
                {"registered_country": {"iso_code": "US"}}

        def close(self):
            pass

    fake = types.ModuleType("maxminddb")
    fake.open_database = Reader
    monkeypatch.setitem(sys.modules, "maxminddb", fake)
    e = Enricher(Config(mmdb_asn="/x/asn.mmdb", mmdb_city="/x/city.mmdb"))
    assert e.status == "asn+geo"
    r = e.apply(req())
    assert (r.asn, r.country, r.threat) == (13335, "NL", "")
    assert e.lookup("192.0.2.1") == (0, "US", "") and e.lookup("bad") == (0, "", "")
    assert e.apply(req(socket_ip="", xff="", client_ip="")).asn == 0
    e.close()


def test_missing_package_or_file(monkeypatch):
    monkeypatch.setitem(sys.modules, "maxminddb", None)        # import fails
    e = Enricher(Config(mmdb_asn="/nowhere.mmdb"))
    assert e.status.startswith("unavailable:") and not e.active


def test_net_key():
    cfg = Config()
    assert net_key("198.51.100.7", 13335, cfg) == "AS13335"
    assert net_key("198.51.100.7", 0, cfg) == "198.51.100.0/24"
    assert net_key("2001:db8:1:2::5", 0, cfg) == "2001:db8:1:2::/64"
    assert net_key("198.51.100.7", 0, Config(net_prefix_v4=16)) == "198.51.0.0/16"
