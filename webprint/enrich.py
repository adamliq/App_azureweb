"""Optional enrichment: ASN and country from MaxMind-format files, and threat-intel matches.

None of the four web categories carries an ASN or a country. With the ``[geo]`` extra
(``maxminddb``) and GeoLite2 (or any MaxMind-format) files, the enricher adds both, so ``net:``
sessions group by provider instead of /24 and ``novel_country`` can fire. Without the package
or the files it does nothing and says so in ``status``; the pipeline gives the same answer it
gives without enrichment.

Lookups run once per request in the MAP stage (DESIGN.md section 6.2), on ``best_ip``, so they
are cached (client IPs repeat within sessions). When nothing is configured ``apply`` returns
the request untouched at the cost of one attribute test.
"""
from __future__ import annotations

import sys
from functools import lru_cache
from typing import TYPE_CHECKING

from .config import NetClassifier, subnet_of
from .parser import WebRequest
from .route import FLAG_BIT

_B_XFF = FLAG_BIT["xff_spoof"]

if TYPE_CHECKING:  # pragma: no cover
    from .config import Config

ENRICH_CACHE = 262_144
_intern = sys.intern


@lru_cache(maxsize=16)
def _threat_classifier(entries: tuple[str, ...]) -> NetClassifier:
    """Shared per threat list, so its per-IP cache survives across Enrichers and calls."""
    return NetClassifier(entries)


def threat_match(ip: str, cfg: "Config") -> str:
    """The cfg.threat_ips entry (IP or CIDR, as given) that contains `ip`, or ""."""
    if not ip or not cfg.threat_ips:
        return ""
    return _threat_classifier(tuple(cfg.threat_ips)).match(ip) or ""


def net_key(ip: str, asn: int, cfg: "Config") -> str:
    """'AS13335' when the ASN is known, else the client's /24 (IPv4) or /64 (IPv6)."""
    if asn:
        return _as_name(asn)
    return subnet_of(ip, cfg.net_prefix_v4, cfg.net_prefix_v6) if ip else ""


@lru_cache(maxsize=65_536)
def _as_name(asn: int) -> str:
    return _intern(f"AS{asn}")


def _open_reader(path: str):
    import maxminddb  # optional dependency ([geo] extra)
    return maxminddb.open_database(path)


def _asn_of(rec) -> int:
    if not isinstance(rec, dict):
        return 0
    try:
        return int(rec.get("autonomous_system_number") or 0)
    except (TypeError, ValueError):
        return 0


def _country_of(rec) -> str:
    """ISO-2 from a City or Country database record (country, else registered country)."""
    if not isinstance(rec, dict):
        return ""
    for key in ("country", "registered_country"):
        c = rec.get(key)
        if isinstance(c, dict) and c.get("iso_code"):
            return _intern(str(c["iso_code"]).upper())
    return ""


class Enricher:
    """Offline ASN / country from MaxMind-format mmdb files plus threat-intel matching.

    status: "off" (nothing configured) | "asn" | "geo" | "asn+geo" | "unavailable: <reason>"
    (a file or the maxminddb package is missing; threat matching still works)."""

    def __init__(self, cfg: "Config") -> None:
        self.cfg = cfg
        self._asn = self._city = None
        problems: list[str] = []
        if cfg.mmdb_asn or cfg.mmdb_city:
            for attr, path in (("_asn", cfg.mmdb_asn), ("_city", cfg.mmdb_city)):
                if not path:
                    continue
                try:
                    setattr(self, attr, _open_reader(path))
                except ImportError:
                    problems.append("maxminddb is not installed (pip install 'webprint[geo]')")
                    break
                except (OSError, ValueError) as e:
                    problems.append(f"{path}: {e}")
        parts = [name for name, r in (("asn", self._asn), ("geo", self._city)) if r is not None]
        if problems:
            self.status = "unavailable: " + "; ".join(problems)
        else:
            self.status = "+".join(parts) if parts else "off"
        self._threat = _threat_classifier(tuple(cfg.threat_ips)) if cfg.threat_ips else None
        # Nothing to do at all: apply() is the identity.
        self.active = bool(self._asn is not None or self._city is not None or self._threat)
        self.lookup = lru_cache(maxsize=ENRICH_CACHE)(self._lookup)

    def _lookup(self, ip: str) -> tuple[int, str, str]:
        asn, country, threat = 0, "", ""
        if self._asn is not None:
            try:
                asn = _asn_of(self._asn.get(ip))
            except ValueError:       # not an IP address
                pass
        if self._city is not None:
            try:
                country = _country_of(self._city.get(ip))
            except ValueError:
                pass
        if self._threat is not None:
            threat = self._threat.match(ip) or ""
        return asn, country, threat

    def lookup(self, ip: str) -> tuple[int, str, str]:  # replaced by the cached form in __init__
        """(asn, country ISO-2, matching threat entry) for an IP; zeros when unknown."""
        return self._lookup(ip)

    def apply(self, r: WebRequest) -> WebRequest:
        """r with asn, country and threat set from its best_ip, or r itself when the lookup
        found nothing (or nothing is configured)."""
        if not self.active:
            return r
        ip = r.socket_ip or (r.xff if not r.flags & _B_XFF else "") or r.client_ip
        if not ip:
            return r
        asn, country, threat = self.lookup(ip)
        if not (asn or country or threat):
            return r
        return r._replace(asn=asn, country=country, threat=threat)

    def close(self) -> None:
        for r in (self._asn, self._city):
            if r is not None:
                try:
                    r.close()
                except Exception:  # noqa: BLE001 - closing is best effort
                    pass
