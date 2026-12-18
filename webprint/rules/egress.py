"""Shared anycast / VPN egress ranges (DESIGN.md section 26.4).

A listed address inside one of these is used by many unrelated clients (Cloudflare's proxy and
WARP egress), so a hit on it is weighted like a claimed address: shown, never an anomaly on its
own, never a block recommendation. The compiler sets ``shared_egress`` from this list and
``webprint rules check`` fails when the compiled table disagrees with it.

104.16.0.0/12 is the AS13335 aggregate (the published proxy ranges 104.16.0.0/13 and
104.24.0.0/14 plus the WARP egress 104.28.0.0/16).
"""
from __future__ import annotations

import ipaddress

EGRESS = ("104.16.0.0/12", "172.64.0.0/13", "162.158.0.0/15", "141.101.64.0/18",
          "2606:4700::/32", "2a06:98c0::/29", "2a09:bac0::/29")

_NETS = tuple(ipaddress.ip_network(x) for x in EGRESS)


def is_shared(ip: str) -> bool:
    a = ipaddress.ip_address(ip)
    return any(a.version == n.version and a in n for n in _NETS)
