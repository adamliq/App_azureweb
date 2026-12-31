"""High-fidelity Threat IPs (DESIGN.md section 30; design 4.2-4.5 with review R15-R17).

An address is **High fidelity** when at least ``hifi_min_families`` (2) of three independent
evidence families are strong. Each piece of evidence feeds at most one family:

* ``listed``: an external listing. CISA hits in the ``ip`` category (attributed to the
  connecting address, not a shared egress, not authorized) or the ``ja4`` category (high or
  medium confidence), with the strength recomputed over those categories only; or threat
  intelligence (static threat list, WEB-031, Splunk ip_intel, ES threat activity:
  ``allowlist.intel_reasons``, the same rules as the allow-list's conflicts). Every other CISA
  category is client-written request text and is never counted here;
* ``telemetry``: one of the address's own anomalies has an outcome confirmed by host
  telemetry (``outcome.level == "confirmed"``). A full kill chain is campaign context only;
* ``web``: the address's non-claim attack signals (no CISA, threat-intel, user-agent or
  kill-chain-derived ones) reach the high tier with at least ``hifi_web_min_signals`` distinct
  kinds, its verdict is likely malicious, and one of its anomalies is likely malicious on its
  web evidence alone (``web_score``: the heuristic risk without the excluded signals, the CISA
  factors and the campaign's kill-chain and success factors), so the evidence of the other
  two families never also supplies the web verdict.

The execution axis (AI state) is never a family: it is shown next to a row as information.
This is a view and an export: nothing here changes a score, a verdict or a campaign.

Everything is a pure function of the report (and the optional threat list), so the CLI, the
browser (twin ``splunk/ui/src/engine/hifi.js``) and a report after an allow-list apply agree.
The exports are a CSV, a plain block list and a Splunk lookup file; every cell is a fixed
template whose only variables are numbers and ids.
"""
from __future__ import annotations

import ipaddress
import re
import time
from typing import Mapping, Sequence

from . import allowlist as AL
from . import analyst as A
from . import cisa as CI
from . import classify as C

HIFI_VERSION = 1
FAMILIES = ("listed", "telemetry", "web")
FAMILY_NAME = {"listed": "External listing", "telemetry": "Post-compromise telemetry",
               "web": "Web attack evidence"}
# signals that never count for the web family: their own family, client claims, and the
# kill-chain-derived progression
WEB_EXCLUDED = frozenset({"cisa_ioc", "threat_intel_ip", "agent_ua", "scanner_ua",
                          "stage_progression"})
INTEL_TEXT = {"threat_list": "static threat list", "threat_intel_ip": "threat-intel signal "
              "(WEB-031)", "threat_list_prev": "threat list of an earlier apply",
              "splunk_ip_intel": "Splunk ip_intel", "splunk_threat_activity": "ES threat activity",
              "splunk_context": "Splunk context"}
CSV_HEADER = ("ip", "families", "family_count", "reasons", "verdict", "attack_tier", "max_risk",
              "requests", "first_seen", "last_seen", "campaigns", "allowlist", "ai_state",
              "ai_signals", "blocklist")
LOOKUP_HEADER = ("ip", "webprint_hifi", "webprint_families", "webprint_family_count",
                 "webprint_reason", "webprint_verdict", "webprint_attack_tier",
                 "webprint_max_risk", "webprint_first_seen", "webprint_last_seen",
                 "webprint_run", "webprint_generated")
LOOKUP_NAME = "webprint_hifi_ips.csv"
FORMATS = ("csv", "txt", "lookup")
CELL_MAX = 512
CAVEATS = ("High fidelity combines independent evidence families; it is a prioritisation, "
           "not proof of compromise.",
           "The AI state is shown for information and is never a selection criterion.",
           "If your threat intelligence re-ingests CISA advisories, the listing family counts "
           "them once.")
_CTRL = re.compile(r"[\x00-\x1f\x7f]")
_ID = re.compile(r"[A-Za-z0-9_.:-]{1,64}")
_CGNAT = ipaddress.ip_network("100.64.0.0/10")


def _cfg(cfg, k, default):
    if cfg is None:
        return default
    if isinstance(cfg, dict):
        return cfg.get(k, default)
    return getattr(cfg, k, default)


REPORT_CFG_KEYS = ("hifi_min_families", "hifi_web_min_signals", "react_min_n", "react_ok_min",
                   "react_rephrase_min")


def report_cfg(report: Mapping) -> dict:
    """The run's own floors, as the report echoes them in classify.config (review: the CLI
    without --config selects what the app selects; twin of ui/model/hifi.js hifiCfg)."""
    cl = report.get("classify") if isinstance(report.get("classify"), dict) else {}
    c = cl.get("config") if isinstance(cl.get("config"), dict) else {}
    out: dict = {}
    for k in REPORT_CFG_KEYS[:2]:
        v = c.get(k)
        out[k] = v if isinstance(v, int) and not isinstance(v, bool) else 2
    for k in REPORT_CFG_KEYS[2:]:
        v = c.get(k)
        if isinstance(v, (int, float)) and not isinstance(v, bool):
            out[k] = v
    return out


def _ident(x) -> str:
    s = str(x)
    return s if _ID.fullmatch(s) else "-"


# --- families --------------------------------------------------------------------------------

def _cisa_listed(row: Mapping) -> tuple[str, list] | None:
    """(strength over the ip/ja4 categories, [categories]) of a row's CISA hits, or None."""
    cx = row.get("cisa")
    if not isinstance(cx, dict) or cx.get("authorized"):
        return None
    m = CI.matcher_of_ids(cx.get("ids") or ())
    if m is None:
        return None
    best: dict = {}
    for x in cx.get("ids") or ():
        ind = m.ind.get(x.split("@", 1)[0])
        if not ind:
            continue
        cat = ind["category"]
        conf = {"high": 0, "medium": 1, "low": 2}.get(ind["confidence"].get("web"), 2)
        if cat == "ip":
            if not cx.get("attributed") or cx.get("shared_egress"):
                continue
        elif cat == "ja4":
            if conf > 1:
                continue
        else:
            continue
        if cat not in best or conf < best[cat]:
            best[cat] = conf
    if not best:
        return None
    cats = tuple(sorted(best.items()))
    return CI.strength_of(cats, ""), [c for c, _ in cats]


def _claim_cats(row: Mapping) -> list:
    cx = row.get("cisa")
    if not isinstance(cx, dict):
        return []
    return sorted(c for c in (cx.get("categories") or {}) if c not in ("ip", "ja4"))


# campaign fields whose factors come from host telemetry or campaign success, never web
# evidence of this address (the telemetry family, or context only)
_CAMPAIGN_EXCLUDED = ("kill_chain", "full_chain", "full_chain_inferred", "success")


def web_score(a: Mapping, cfg=None) -> int:
    """The heuristic risk of one anomaly over its web evidence only (review F2): without the
    WEB_EXCLUDED signals, the CISA factors and the CISA pattern, and without the campaign's
    kill-chain and success factors. The web family needs it at the likely-malicious level, so
    a threat-intel hit, a CISA match or a host-telemetry join can never also supply the
    verdict the web family asks for."""
    x = {k: v for k, v in a.items() if k not in ("cisa", "campaign", "signals",
                                                 "matched_patterns")}
    x["signals"] = [sg for sg in (a.get("signals") or ()) if isinstance(sg, dict)
                    and sg.get("kind") not in WEB_EXCLUDED
                    and isinstance(sg.get("severity"), (int, float))
                    and not isinstance(sg.get("severity"), bool)]
    x["matched_patterns"] = [m for m in (a.get("matched_patterns") or ())
                             if isinstance(m, dict) and m.get("id") != "cisa_artex_ioc"]
    camp = a.get("campaign")
    if isinstance(camp, dict) and camp:
        x["campaign"] = {k: v for k, v in camp.items() if k not in _CAMPAIGN_EXCLUDED}
    return A.heuristic_risk(x, None, int(_cfg(cfg, "campaign_min_keys",
                                               A.DEFAULT_CAMPAIGN_MIN_KEYS)))


def families(row: Mapping, anoms: Sequence[Mapping], ctx_ips, ti_cls, cfg=None,
             prev_ti=None) -> dict:
    """{family: reason line} of the strong families of one row, plus "_notes"."""
    out: dict = {}
    notes: list = []
    ip = row.get("ip")
    # listed
    lst = _cisa_listed(row)
    intel = AL.intel_reasons(ip, row, anoms, ctx_ips, ti_cls, prev_ti)
    parts = []
    if lst is not None and lst[0] == "strong":
        parts.append("CISA indicator, strong, attributed to the connecting address; categories "
                     + ", ".join(lst[1]))
    if intel:
        parts.append("threat intelligence: " + ", ".join(INTEL_TEXT[k] for k in intel))
    if parts:
        out["listed"] = "External listing: " + "; ".join(parts)
    claim = _claim_cats(row)
    if claim:
        notes.append("CISA hits in client-written categories (" + ", ".join(claim)
                     + "): attack evidence, not counted as a listing")
    # telemetry
    conf = [a for a in anoms if (a.get("outcome") or {}).get("level") == "confirmed"]
    if conf:
        cids = sorted({_ident((a.get("campaign") or {}).get("id")) for a in conf
                       if isinstance(a.get("campaign"), dict) and (a.get("campaign") or {}).get("id")})
        out["telemetry"] = ("Post-compromise telemetry: outcome confirmed by host telemetry on "
                            f"{len(conf)} session{'s' if len(conf) != 1 else ''}"
                            + (f" (campaign {', '.join(cids)})" if cids else ""))
    elif row.get("full_chain_observed"):
        notes.append("Kill chain observed on a campaign of this address: context only, the "
                     "address's own sessions have no host-confirmed outcome")
    # web
    sigs = [sg for a in anoms for sg in (a.get("signals") or ())
            if isinstance(sg, dict) and sg.get("kind") not in WEB_EXCLUDED]
    kinds = sorted({sg["kind"] for sg in sigs if sg.get("kind") in C.R["attack_signals"]
                    and sg.get("kind") not in C.R["claim_attack_signals"]})
    need = int(_cfg(cfg, "hifi_web_min_signals", 2))
    if (row.get("verdict") == "likely_malicious" and C.tier_signals(sigs, None) == "high"
            and len(kinds) >= need
            and any(A.verdict_of(web_score(a, cfg)) == "likely_malicious" for a in anoms)):
        shown = ", ".join(_ident(k) for k in kinds[:5]) + (", ..." if len(kinds) > 5 else "")
        out["web"] = ("Web attack evidence: likely malicious, attack tier high; "
                      f"{len(kinds)} non-claim attack signals ({shown})")
    out["_notes"] = notes
    return out


# --- block-list eligibility ------------------------------------------------------------------

def _nets(cidrs) -> list:
    out = []
    for c in cidrs or ():
        try:
            out.append(ipaddress.ip_network(str(c), strict=False))
        except ValueError:
            continue
    return out


def blocklist_reason(row: Mapping, cfg=None) -> str:
    """"yes", or why the address stays off the plain block list (R17)."""
    ip = row.get("ip")
    if not isinstance(ip, str):
        return "not_single"
    net, code = AL._parse_one(ip, AL._ZERO)
    if code is not None or net is None or net.prefixlen != net.max_prefixlen:
        return "not_single"
    a = net.network_address
    if (a.is_loopback or a.is_link_local or a.is_multicast or a.is_unspecified
            or (a.version == 4 and (a in _CGNAT or a in ipaddress.ip_network("10.0.0.0/8")
                                    or a in ipaddress.ip_network("172.16.0.0/12")
                                    or a in ipaddress.ip_network("192.168.0.0/16")))
            or (a.version == 6 and a in ipaddress.ip_network("fc00::/7"))):
        return "non_global"
    for k in ("trusted_proxies", "allow_cidrs", "afd_backend"):
        if any(a in n for n in _nets(_cfg(cfg, k, ())) if n.version == a.version):
            return "trusted"
    if isinstance(row.get("allowlist"), dict):
        return "allowlisted"
    cx = row.get("cisa")
    if isinstance(cx, dict) and cx.get("shared_egress"):
        return "shared_egress"
    rx = (row.get("classify") or {}).get("react") if isinstance(row.get("classify"), dict) else None
    if isinstance(rx, dict) and ("multi_client" in (rx.get("missing") or ())
                                 or "shared_identity" in (rx.get("missing") or ())):
        return "multi_client"
    return "yes"


# --- evaluation ------------------------------------------------------------------------------

def _by_ip(report: Mapping) -> dict:
    out: dict = {}
    for a in report.get("anomalies") or ():
        e = a.get("entity")
        if a.get("kind") == "ip" and isinstance(e, str) and e.startswith("ip:"):
            out.setdefault(e[3:].split("|", 1)[0], []).append(a)
    return out


def _ai_info(row: Mapping) -> dict:
    cl = row.get("classify") if isinstance(row.get("classify"), dict) else {}
    rx = cl.get("react") if isinstance(cl.get("react"), dict) else {}
    fired = rx.get("fired") or {}
    sig = "+".join(x for k, x in (("think", "T"), ("rephrase", "P"), ("follow", "F"))
                   if fired.get(k))
    return {"state": cl.get("ai") or "unconfirmed", "signals": sig}


def _sort_key(r: dict):
    k = AL._key(r["ip"]) or (9, 0, 0)
    mr = r.get("max_risk")
    return (1 if r.get("_suppressed") else 0, -len(r["families"]),
            (0, -mr) if isinstance(mr, (int, float)) else (1, 0),
            -(r.get("requests") or 0), k)


def evaluate(report: Mapping, threat_ips: Sequence[str] | None = None, cfg=None, *,
             allowlisted: str = "hide") -> dict:
    """{version, rows, near, considered, truncated, caveats}: the qualifying Threat IPs rows,
    each with its families and one reason line per family, in a fixed order."""
    from .config import NetClassifier
    ips = report.get("ips") if isinstance(report.get("ips"), dict) else {}
    rows = ips.get("rows") or []
    try:
        ti_cls = NetClassifier(list(threat_ips)) if threat_ips else None
    except ValueError:
        ti_cls = None
    ctx = report.get("context")
    ctx_ips = ctx.get("ips") if isinstance(ctx, dict) and isinstance(ctx.get("ips"), dict) else {}
    prev = None
    if threat_ips is None:
        prev = {r.get("ip") for r in rows if isinstance(r.get("allowlist"), dict)
                and "threat_intel" in (r["allowlist"].get("conflict") or ())}
    by_ip = _by_ip(report)
    need = int(_cfg(cfg, "hifi_min_families", 2))
    out_rows = []
    near = 0
    for r in rows:
        ip = r.get("ip")
        fams = families(r, by_ip.get(ip, ()), ctx_ips, ti_cls, cfg, prev)
        notes = fams.pop("_notes")
        got = [f for f in FAMILIES if f in fams]
        sup = AL.suppressed_row(r)
        if sup and allowlisted != "show":
            continue
        if len(got) == 1:
            near += 1
        if len(got) < need:
            continue
        al = r.get("allowlist")
        out_rows.append({
            "ip": ip, "families": got, "reasons": [fams[f] for f in got], "notes": notes,
            "verdict": r.get("verdict"), "attack_tier": (r.get("classify") or {}).get(
                "attack_tier_max") if isinstance(r.get("classify"), dict) else None,
            "max_risk": r.get("max_risk"), "requests": r.get("requests"),
            "first_seen": r.get("first_seen"), "last_seen": r.get("last_seen"),
            "campaigns": list(r.get("campaigns") or ()),
            "allowlist": ({"net": al.get("net"), "conflict": list(al.get("conflict") or ())}
                          if isinstance(al, dict) else None),
            "ai": _ai_info(r), "blocklist": blocklist_reason(r, cfg), "_suppressed": sup})
    out_rows.sort(key=_sort_key)
    for x in out_rows:
        del x["_suppressed"]
    kept, total = ips.get("rows_kept"), ips.get("rows_total")
    trunc = isinstance(kept, int) and isinstance(total, int) and kept < total
    cav = list(CAVEATS)
    if trunc:
        cav.append(f"Only the {kept} listed addresses of {total} were evaluated.")
    return {"version": HIFI_VERSION, "rows": out_rows, "near": near, "considered": len(rows),
            "truncated": trunc, "caveats": cav}


def families_of(report: Mapping, ip: str, threat_ips=None, cfg=None) -> dict:
    """{families: [...], reasons: {family: line}, notes: [...]} of one address (any row)."""
    rows = (report.get("ips") or {}).get("rows") or []
    row = next((r for r in rows if r.get("ip") == ip), None)
    if row is None:
        return {"families": [], "reasons": {}, "notes": [], "listed": False}
    from .config import NetClassifier
    try:
        ti_cls = NetClassifier(list(threat_ips)) if threat_ips else None
    except ValueError:
        ti_cls = None
    ctx = report.get("context")
    ctx_ips = ctx.get("ips") if isinstance(ctx, dict) and isinstance(ctx.get("ips"), dict) else {}
    fams = families(row, _by_ip(report).get(ip, ()), ctx_ips, ti_cls, cfg)
    notes = fams.pop("_notes")
    got = [f for f in FAMILIES if f in fams]
    return {"families": got, "reasons": {f: fams[f] for f in got}, "notes": notes,
            "listed": True}


# --- exports ---------------------------------------------------------------------------------

def _cell(v) -> str:
    s = "" if v is None else str(v)
    s = _CTRL.sub("", s)[:CELL_MAX]
    return AL.csv_cell(s)


def _iso(t) -> str:
    if not isinstance(t, (int, float)):
        return ""
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(int(t // 1)))


def _epoch(t) -> str:
    if not isinstance(t, (int, float)):
        return ""
    return str(int(t // 1))


def _num(v) -> str:
    if v is None:
        return ""
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, float) and v == int(v):
        return str(int(v))
    return str(v)


def _line(cells) -> str:
    return ",".join(_cell(c) for c in cells) + "\r\n"


def export(rows: Sequence[Mapping], fmt: str, meta: Mapping | None = None) -> str:
    """The text of one export: "csv" (every qualifying row, with its block-list column),
    "txt" (the block list: one address a line, numeric order, LF) or "lookup" (a Splunk lookup
    file). `meta`: {run, window_end} supplied by the caller (never the clock)."""
    meta = meta or {}
    if fmt == "csv":
        out = [_line(CSV_HEADER)]
        for r in rows:
            out.append(_line([
                r["ip"], " ".join(r["families"]), len(r["families"]), " | ".join(r["reasons"]),
                r.get("verdict") or "", r.get("attack_tier") or "", _num(r.get("max_risk")),
                _num(r.get("requests")), _iso(r.get("first_seen")), _iso(r.get("last_seen")),
                " ".join(_ident(c) for c in r.get("campaigns") or ()),
                (r["allowlist"].get("net") or "") if isinstance(r.get("allowlist"), dict) else "",
                (r.get("ai") or {}).get("state", ""), (r.get("ai") or {}).get("signals", ""),
                r.get("blocklist") or ""]))
        return "".join(out)
    if fmt == "txt":
        ok = []
        for r in rows:
            if r.get("blocklist") != "yes":
                continue
            net, code = AL._parse_one(r["ip"], AL._ZERO)
            if code is None and net is not None:
                ok.append((AL._key(r["ip"]), str(net.network_address)))
        ok.sort()
        return "".join(a + "\n" for _, a in ok)
    if fmt == "lookup":
        out = [_line(LOOKUP_HEADER)]
        run = _ident(meta.get("run") or "")
        gen = meta.get("window_end") or ""
        for r in rows:
            out.append(_line([
                r["ip"], 1, " ".join(r["families"]), len(r["families"]),
                " | ".join(r["reasons"]), r.get("verdict") or "", r.get("attack_tier") or "",
                _num(r.get("max_risk")), _epoch(r.get("first_seen")), _epoch(r.get("last_seen")),
                run, gen]))
        return "".join(out)
    raise ValueError(f"unknown format {fmt!r} (one of {', '.join(FORMATS)})")


def file_name(fmt: str, run: str = "") -> str:
    if fmt == "lookup":
        return LOOKUP_NAME
    stem = _ident(run) if run else "webprint"
    return f"{stem}.hifi_ips.{'csv' if fmt == 'csv' else 'txt'}"
