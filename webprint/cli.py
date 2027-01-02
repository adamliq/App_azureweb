"""Command line (DESIGN.md section 19).

    webprint synth | consume | watch | baseline | tune | detect | show | export | graph |
             catalogue | patterns | bench | rules

`webprint rules compile|check|list|show|vectors|test` is `python -m webprint.rules` (the
vendored CISA rule, DESIGN.md section 26).

Configuration precedence: defaults < the state's config < --config FILE < individual flags.
List flags extend the list rather than replace it; file flags read one entry per line with `#`
comments. Execution flags (--workers, --partitions, ...) change speed and memory, never a
result, and are never saved.

Exit codes: 0 success (detect/watch: nothing at or above --min-risk), 1 runtime error, 2 an
unsuppressed anomaly at or above --min-risk, 64 usage error, 130 interrupted.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import threading
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from . import jsonio

EXIT_OK, EXIT_ERROR, EXIT_FOUND, EXIT_USAGE, EXIT_INTERRUPTED = 0, 1, 2, 64, 130


class UsageError(Exception):
    pass


class _Parser(argparse.ArgumentParser):
    """argparse exits with 2 on a usage error; webprint keeps 2 for 'anomalies found'."""

    def error(self, message: str) -> None:  # type: ignore[override]
        self.print_usage(sys.stderr)
        raise UsageError(f"{self.prog}: error: {message}")


def _size(s: str) -> int:
    s = s.strip().upper()
    mult = {"K": 1 << 10, "M": 1 << 20, "G": 1 << 30}.get(s[-1:], 1)
    try:
        return int(float(s[:-1] if mult > 1 else s) * mult)
    except ValueError:
        raise argparse.ArgumentTypeError(f"not a size: {s}")


def _lines(path: str) -> list[str]:
    out = []
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        line = line.split("#", 1)[0].strip()
        if line:
            out.append(line)
    return out


# ----------------------------------------------------------------------------- arguments

def _exec_flags(p: argparse.ArgumentParser) -> None:
    g = p.add_argument_group("execution (speed and memory only, never a result)")
    g.add_argument("--workers", type=int, default=None, help="processes (default: all cores)")
    g.add_argument("--partitions", type=int, default=None)
    g.add_argument("--join-shards", type=int, default=None)
    g.add_argument("--chunk-bytes", type=_size, default=None)
    g.add_argument("--spill-dir", default=None)
    g.add_argument("--spill-compress", action="store_true")
    g.add_argument("--no-orjson", action="store_true")
    g.add_argument("--progress", action="store_true",
                   help="progress lines (WEBPRINT_PROGRESS) on stderr; on by default when stderr "
                        "is a terminal")
    g.add_argument("--no-progress", action="store_true",
                   help="no progress lines, even when stderr is a terminal")


def _allowlist_flag(p: argparse.ArgumentParser) -> None:
    p.add_argument("--allowlist", action="append", default=[], metavar="FILE",
                   help="an IP allow-list (CSV, text or JSON; repeatable, merged in order; "
                        "DESIGN.md section 29): allow-listed addresses are still analysed and "
                        "shown, but their findings stay out of verdicts, the Threat IPs ranking "
                        "and the exit code, unless they hit a CISA indicator, threat intel or a "
                        "full kill chain (a conflict). Not --allow-file (allow_cidrs, never "
                        "analysed)")


def _config_flags(p: argparse.ArgumentParser, entity_alias: bool = True) -> None:
    g = p.add_argument_group("configuration")
    g.add_argument("--config", help="JSON object of Config fields")
    g.add_argument("--idle-gap", type=float)
    g.add_argument("--max-session", type=float)
    g.add_argument("--window", type=float)
    # show/export/graph use --entity for the entity filter, so there only --entity-mode works
    names = ("--entity-mode", "--entity") if entity_alias else ("--entity-mode",)
    g.add_argument(*names, dest="entity_mode", choices=("ip", "ip+ua"))
    g.add_argument("--kinds")
    g.add_argument("--category",
                   help="web categories to read, comma-separated (default afd,waf,apim,app,agw,agwf: "
                        "Front Door access and WAF, API Management, App Service, Application "
                        "Gateway access and firewall)")
    g.add_argument("--allow-cidr", action="append", default=[],
                   help="a monitor or probe range whose traffic is never analysed (allow_cidrs); "
                        "to analyse an address but hide its findings, see --allowlist")
    g.add_argument("--allow-file",
                   help="allow_cidrs from a file, one per line (never analysed); not the IP "
                        "allow-list: see --allowlist")
    g.add_argument("--trusted-proxy", action="append", default=[])
    g.add_argument("--afd-backend", action="append", default=[])
    g.add_argument("--afd-backend-file")
    g.add_argument("--apim-vip", action="append", default=[])
    g.add_argument("--apim-behind-afd", action="store_true", default=None)
    g.add_argument("--fronted-site", action="append", default=[])
    g.add_argument("--sensitive-route", action="append", default=[])
    g.add_argument("--login-route", action="append", default=[])
    g.add_argument("--known-scanner", action="append", default=[])
    g.add_argument("--threat-ips")
    g.add_argument("--mmdb-asn")
    g.add_argument("--mmdb-city")
    g.add_argument("--no-cisa", action="store_true",
                   help="do not match the vendored CISA rule indicators (cisa_rules [])")


def _pattern_flags(p: argparse.ArgumentParser) -> None:
    g = p.add_argument_group("pattern identification")
    g.add_argument("--patterns", dest="pattern_file")
    g.add_argument("--pattern-layers")
    g.add_argument("--pattern-min-score", type=float)
    g.add_argument("--pattern-flag-score", type=float)
    g.add_argument("--no-flag-patterns", action="store_true")
    g.add_argument("--no-flag-campaigns", action="store_true")
    g.add_argument("--agent-ua", action="append", default=[])
    g.add_argument("--extra-category",
                   help="extra sources to read, comma-separated, or none (default mde_proc,kv,"
                        "aad_audit,aad_signin,graph,aks_audit,dns; aks_audit and dns are "
                        "marks-only sources: ARTEX worker IDs and names, no kill-chain stage)")
    g.add_argument("--killchain-window", type=float)
    g.add_argument("--device-map")
    g.add_argument("--site-identity", action="append", default=[])


def _consume_flags(p: argparse.ArgumentParser, out_default: str = "web") -> None:
    p.add_argument("--eventhub", required=True)
    g = p.add_mutually_exclusive_group(required=True)
    g.add_argument("--namespace")
    g.add_argument("--connection-string")
    p.add_argument("--consumer-group", default="$Default")
    p.add_argument("--out", default=out_default)
    p.add_argument("--from", dest="start", choices=("latest", "earliest"), default="latest")
    c = p.add_mutually_exclusive_group()
    c.add_argument("--checkpoint-account-url")
    c.add_argument("--checkpoint-connection-string")
    p.add_argument("--checkpoint-container")
    p.add_argument("--max-seconds", type=float)
    p.add_argument("--gzip-after-hours", type=int, default=0)
    p.add_argument("--retention-hours", type=int, default=0)
    p.add_argument("--processes", type=int, default=1)
    # events, not records: a diagnostic-settings event holds up to 1 MB of records, and the
    # client buffers prefetch + batch events per partition (docs/PERFORMANCE.md section 11)
    p.add_argument("--batch", type=int, default=300)
    p.add_argument("--prefetch", type=int, default=600)
    p.add_argument("--checkpoint-events", type=int, default=10_000)
    p.add_argument("--checkpoint-seconds", type=float, default=10.0)


def build_parser() -> argparse.ArgumentParser:
    ap = _Parser(prog="webprint", description="Post-logon behaviour fingerprinting for Azure "
                 "web logs (Front Door, WAF, API Management, App Service, Application Gateway).")
    sub = ap.add_subparsers(dest="cmd", required=True, parser_class=_Parser)

    p = sub.add_parser("synth", help="write the synthetic estate")
    p.add_argument("--out", default="sample_data")
    p.add_argument("--seed", type=int, default=7)
    p.add_argument("--days", type=int, default=10)
    p.add_argument("--scale", action="store_true")
    p.add_argument("--records", type=int, default=5_000_000)
    p.add_argument("--files", type=int, default=0)
    p.add_argument("--gzip", action="store_true")
    p.add_argument("--workers", type=int, default=1)
    p.add_argument("--no-plant", action="store_true")
    # 0.1.9 (design 16.4): dataset variants for the sliced build; the defaults are unchanged
    p.add_argument("--vary-days", action="store_true",
                   help="a per-day seed and traffic scale (0.5-2x), a campaign on day 3, new clients from day 5")
    p.add_argument("--long-sessions", action="store_true",
                   help="a crawler active 02:00-10:00 each day and a probe every 60 s for 3 days")
    p.add_argument("--boundary-joins", action="store_true",
                   help="AFD/WAF, APIM/App Service and AFD/APIM pairs straddling every 6 h line")
    p.add_argument("--gap-days", default="",
                   help="comma-separated baseline day indexes (0 = first) with no records")
    p.add_argument("--scenario", choices=("estate", "agw-artex"), default="estate",
                   help="estate (default): the Front Door / APIM / App Service estate; "
                        "agw-artex: the synthetic Application Gateway scenario (0.1.7)")

    p = sub.add_parser("consume", help="Event Hub → redacted hourly JSONL files")
    _consume_flags(p)

    p = sub.add_parser("watch", help="consume and detect continuously")
    _consume_flags(p)
    p.add_argument("--state", required=True)
    p.add_argument("--every", type=float, default=300.0)
    p.add_argument("--report-dir")
    p.add_argument("--analyst", choices=("heuristic", "claude"), default="heuristic")
    p.add_argument("--model")
    p.add_argument("--learn", action="store_true")
    p.add_argument("--min-risk", type=int, default=0)
    p.add_argument("--no-replay", action="store_true",
                   help="do not re-feed the sink's last idle_gap + lateness of records on start")
    _allowlist_flag(p)
    _exec_flags(p)
    _config_flags(p)
    _pattern_flags(p)

    p = sub.add_parser("baseline", help="build (or with --append, extend) a baseline")
    p.add_argument("logs", nargs="+")
    p.add_argument("--state", required=True)
    p.add_argument("--append", action="store_true")
    p.add_argument("--baseline-days", action="store_true",
                   help="build in 6 h cells and merge them (0.1.9): the same state as without it")
    p.add_argument("--cell-s", type=int, default=None, metavar="S",
                   help="with --baseline-days: the cell length in seconds (default 21600)")
    p.add_argument("--partials", metavar="DIR",
                   help="with --baseline-days: keep the built cells in DIR so a later run reuses "
                        "the unchanged ones. The files hold entity IP addresses: choose a private "
                        "directory outside any repository")
    p.add_argument("--partials-ttl-h", type=float, default=None, metavar="H",
                   help="stored cells no run used for H hours are deleted (default 48)")
    _exec_flags(p)
    _config_flags(p)
    _pattern_flags(p)

    p = sub.add_parser("tune", help="suggest an outlier threshold (leave-one-out)")
    p.add_argument("--state", required=True)
    p.add_argument("--outlier-pct", type=float, default=0.5)
    p.add_argument("--margin", type=float, default=0.02)
    p.add_argument("--apply", action="store_true")
    _exec_flags(p)

    p = sub.add_parser("detect", help="detect anomalous sessions")
    p.add_argument("logs", nargs="+")
    p.add_argument("--state", help="the baseline state (required unless --no-baseline)")
    p.add_argument("--report")
    p.add_argument("--analyst", choices=("heuristic", "claude"), default="heuristic")
    p.add_argument("--model")
    p.add_argument("--learn", action="store_true")
    p.add_argument("--outlier-threshold", type=float)
    p.add_argument("--cluster-threshold", type=float)
    p.add_argument("--min-risk", type=int, default=0)
    p.add_argument("--detail", action="store_true")
    p.add_argument("--pattern-readonly", action="store_true")
    p.add_argument("--context-input", metavar="FILE",
                   help="a Splunk context input (ctx_input v1, DESIGN.md section 28): its "
                        "guarded ip_intel entries feed WEB-031 for this run only, and the "
                        "report gains report.context (ES notables and risk, display only)")
    p.add_argument("--target-ip", action="append", metavar="IP|CIDR",
                   help="analyse only this client address or range against the baseline, or "
                        "with --no-baseline from the window alone (repeatable, commas allowed; "
                        "IPv4 /16 or longer, IPv6 /48 or longer; never learns, never saves the "
                        "state)")
    p.add_argument("--no-baseline", action="store_true",
                   help="analyse --target-ip from the window alone: no outlier score, "
                        "seen-before or novelty; config from --config; never with --state")
    p.add_argument("--hifi", action="store_true",
                   help="embed the High-fidelity Threat IPs (report.hifi, DESIGN.md section 30)")
    p.add_argument("--kql", metavar="FILE",
                   help="also write KQL hunting queries for Microsoft Sentinel / Log Analytics "
                        "(every section and table; see 'webprint kql')")
    p.add_argument("--ai-reaction-mode", choices=("raise", "strict", "off"),
                   help="the effect of the reaction to failures (pause, rephrase, follow) on "
                        "'AI assistance suspected': raise (default) gives low from the "
                        "reaction alone (behaviour only) and raises a corroborated low to "
                        "medium; strict only raises a corroborated low; off: none. Never above "
                        "medium, never a score or verdict")
    _allowlist_flag(p)
    _exec_flags(p)
    _config_flags(p)
    _pattern_flags(p)

    for name, hlp in (("show", "print fingerprints"), ("export", "write session aggregates"),
                      ("graph", "write a Neo4j import script")):
        p = sub.add_parser(name, help=hlp)
        p.add_argument("logs", nargs="+")
        p.add_argument("--entity", dest="only_entity")
        if name == "show":
            p.add_argument("--state")
        else:
            p.add_argument("--out", required=True)
        if name == "graph":
            p.add_argument("--report")
        _exec_flags(p)
        _config_flags(p, entity_alias=False)
        if name == "show":
            _pattern_flags(p)

    p = sub.add_parser("eval-dataset",
                       help="local evaluation on Application Gateway logs you obtained "
                            "(aggregates only; nothing is copied or kept)")
    p.add_argument("--agw-access", action="append", metavar="PATH", required=True,
                   help="AGWAccessLogs / ApplicationGatewayAccessLog file (repeatable)")
    p.add_argument("--agw-firewall", action="append", metavar="PATH", default=[],
                   help="AGWFirewallLogs / ApplicationGatewayFirewallLog file (repeatable)")
    p.add_argument("--extra", action="append", metavar="PATH", default=[],
                   help="other diagnostic files of the same estate (repeatable)")
    p.add_argument("--ip", help="the address whose reaction sub-signals are printed "
                                "(default: the top one)")
    p.add_argument("--config", help="a Config overlay (JSON)")
    p.add_argument("--json", dest="json_out", action="store_true",
                   help="print the aggregates as JSON (the default output)")
    p.add_argument("--out", help="also write the aggregates here (never inside the "
                                 "repository or ~/.webprint)")

    p = sub.add_parser("catalogue", help="the detection catalogue as Markdown")
    p.add_argument("--out")

    p = sub.add_parser("patterns", help="the pattern library, archetypes and campaigns")
    p.add_argument("action", choices=("list", "show", "explain", "refit", "export"))
    p.add_argument("--json", action="store_true")
    p.add_argument("--patterns", dest="pattern_file")
    p.add_argument("--state")
    p.add_argument("--report")
    p.add_argument("--session")
    p.add_argument("--out")
    p.add_argument("--k", type=int)
    p.add_argument("--archetypes", action="store_true")
    p.add_argument("--emerging", action="store_true")
    p.add_argument("--campaigns", action="store_true")
    p.add_argument("--campaign")
    p.add_argument("--motifs", action="store_true")

    p = sub.add_parser(
        "allowlist", help="check, convert, apply or compare IP allow-lists (DESIGN.md section 29)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        description="The IP allow-list: addresses you trust, each with a reason and an optional "
                    "expiry.\nAllow-listed addresses are still analysed and shown with their "
                    "true scores; their\nfindings stay out of verdicts, the Threat IPs ranking "
                    "and the alerts. A CISA indicator,\nthreat intelligence or full kill chain "
                    "on one is never hidden: it is reported as a conflict.\nNot --allow-file "
                    "(allow_cidrs: never analysed) or --known-scanner (caps the score).",
        epilog="formats (one file works everywhere, at most 1 MiB, 20,000 lines, 10,000 entries):\n"
               "  CSV   ip,reason,expires   (cidr, address or net also name the address column)\n"
               "  text  203.0.113.7 expires=2027-01-31 # reason   (one per line, # comments)\n"
               "  JSON  {\"version\": 1, \"entries\": [{\"ip\": ..., \"reason\": ..., "
               "\"expires\": ...}]}\n"
               "  entries: exact IPv4/IPv6 addresses or CIDRs of at least /16 (IPv4) or /48 "
               "(IPv6), no host\n"
               "  bits; expiry: YYYY-MM-DD (end of that UTC day) or YYYY-MM-DDTHH:MM:SSZ, "
               "checked against\n"
               "  the run's window end, never the clock.\n\n"
               "examples:\n"
               "  webprint allowlist check allow.csv --config config.json\n"
               "  webprint allowlist export allow.txt --to csv --out allow.csv   "
               "(CSV cells are formula-escaped)\n"
               "  webprint allowlist diff allow.csv new.json --mode replace\n"
               "  webprint allowlist apply --report live.report.json --allowlist allow.csv "
               "--out marked.json\n"
               "  webprint detect ... --allowlist allow.csv")
    p.add_argument("action", choices=("check", "export", "apply", "diff"))
    p.add_argument("files", nargs="*", metavar="FILE",
                   help="check/export: allow-list files (merged in order); diff: OLD NEW")
    p.add_argument("--format", choices=("csv", "txt", "json"),
                   help="the input format (default: from the extension, else the content)")
    p.add_argument("--config", help="check: a config JSON, to warn about entries inside "
                                    "allow_cidrs or known_scanners")
    p.add_argument("--window-end", help="check: report the entries expired at this time "
                                        "(YYYY-MM-DD or YYYY-MM-DDTHH:MM:SSZ)")
    p.add_argument("--json", action="store_true", help="check/diff: JSON output")
    p.add_argument("--to", choices=("csv", "txt", "json"), help="export: the output format")
    p.add_argument("--out", help="export/apply: the output file (export: default stdout)")
    p.add_argument("--mode", choices=("merge", "replace"), default="merge",
                   help="export: merge the files, or keep only the last; diff: how NEW is "
                        "imported into OLD")
    p.add_argument("--report", help="apply: the report JSON to re-apply the list to")
    p.add_argument("--allowlist", action="append", default=[], metavar="FILE",
                   help="apply: the allow-list files (none: the marks are removed)")

    p = sub.add_parser(
        "ips", help="Threat IPs of a report: High-fidelity selection, exports, AI fidelity "
                    "(DESIGN.md section 30)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        description="The Threat IPs of a report. --high-fidelity keeps the addresses with at "
                    "least two\nindependent evidence families: listed (threat intelligence, or a strong CISA\n"
                    "address or JA4 hit, which the vendored table never gives), telemetry (an "
                    "outcome\nconfirmed by host telemetry) and web (high-tier attack signals "
                    "that are not\nclient claims, likely malicious on the web evidence alone). "
                    "The AI state is shown\nfor information and is never a selection criterion. "
                    "Without --config the run's\nown floors (report classify.config) apply. "
                    "Nothing here changes a score, a\nverdict or a campaign.",
        epilog="examples:\n"
               "  webprint ips --report live.report.json --high-fidelity\n"
               "  webprint ips --report live.report.json --high-fidelity --format txt "
               "--out block.txt\n"
               "  webprint ips --report live.report.json --high-fidelity --format lookup "
               "--out webprint_hifi_ips.csv\n"
               "  webprint ips --report live.report.json --ip 203.0.113.150 --ai-fidelity")
    p.add_argument("--report", required=True, help="the report JSON (gzip allowed)")
    p.add_argument("--high-fidelity", action="store_true",
                   help="only the addresses with two or more independent evidence families")
    p.add_argument("--format", choices=("table", "csv", "txt", "lookup", "json"),
                   default="table", help="table (default), csv, txt (a block list: one "
                   "address a line), lookup (a Splunk lookup file) or json")
    p.add_argument("--out", help="write the output to this file (default stdout)")
    p.add_argument("--threat-ips", metavar="FILE",
                   help="the effective threat list (one address or CIDR a line), as for "
                        "allowlist apply")
    p.add_argument("--allowlisted", choices=("hide", "show"), default="hide",
                   help="allow-listed addresses without a conflict: hidden (default) or shown")
    p.add_argument("--allowlist", action="append", default=[], metavar="FILE",
                   help="re-apply these allow-list files to the report first")
    p.add_argument("--ip", help="one address (with --ai-fidelity: its reason list)")
    p.add_argument("--ai-fidelity", action="store_true",
                   help="with --ip: which reaction-to-failures signals fired, which did not, "
                        "the missing data, the ceiling and what would raise it")
    p.add_argument("--limit", type=int, default=50, help="table rows (default 50)")
    p.add_argument("--config", help="a config JSON (trusted proxies, allow_cidrs, hifi_*)")

    p = sub.add_parser(
        "kql", help="KQL hunting queries of a report for Microsoft Sentinel / Log Analytics",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        description="Hunting queries for Microsoft Sentinel / Log Analytics from a report: the "
                    "High-fidelity\nIPs, the Threat IPs with an attack tier of medium or above "
                    "(their detections as\ncatalogue ids), the shown worker IDs and self-naming "
                    "tokens, and generic worker and\nname hunts. Only validated addresses, "
                    "IDs and tokens enter a query; addresses that\nare CISA-authorised, "
                    "allow-listed or an authorised tester never do. The queries read\ndata and "
                    "change nothing; the analysis stays in Splunk.",
        epilog="examples:\n"
               "  webprint kql --report live.report.json --out live.webprint.kql\n"
               "  webprint kql --report live.report.json --what hifi,threats --tables web\n"
               "  webprint kql --report live.report.json --what workers,names --tables "
               "host,identity --lookback 30d")
    p.add_argument("--report", required=True, help="the report JSON (gzip allowed)")
    p.add_argument("--what", default="all",
                   help="comma list of hifi, threats, workers, names or all (default all)")
    p.add_argument("--tables", default="all",
                   help="comma list of web, agw, afd, apim, app, host, identity, kv, aks, dns, "
                        "smb or all (default all)")
    p.add_argument("--lookback", choices=("run", "7d", "14d", "30d"), default="run",
                   help="run (default): the run window plus and minus a day; 7d/14d/30d: the "
                        "days before the run's end")
    p.add_argument("--max-ips", type=int, default=500,
                   help="addresses per IP list (default 500)")
    p.add_argument("--threat-ips", metavar="FILE",
                   help="the effective threat list (one address or CIDR a line), for the "
                        "High-fidelity listing family")
    p.add_argument("--allowlist", action="append", default=[], metavar="FILE",
                   help="re-apply these allow-list files to the report first")
    p.add_argument("--out", help="write the queries to this file (default stdout)")

    p = sub.add_parser("bench", help="measure the pipeline (section 2.8)")
    p.add_argument("--records", type=int, default=1_000_000)
    p.add_argument("--input", nargs="+")
    p.add_argument("--workers", default="1")
    p.add_argument("--json", dest="json_mode", choices=("both", "orjson", "std"), default="std")
    p.add_argument("--micro", action="store_true")
    p.add_argument("--out")
    p.add_argument("--keep", action="store_true")
    p.add_argument("--json-out")
    return ap


# ----------------------------------------------------------------------------- config

_LIST_FLAGS = (("allow_cidr", "allow_cidrs"), ("trusted_proxy", "trusted_proxies"),
               ("afd_backend", "afd_backend"), ("apim_vip", "apim_vips"),
               ("fronted_site", "fronted_sites"), ("sensitive_route", "sensitive_routes"),
               ("login_route", "login_routes"), ("known_scanner", "known_scanners"),
               ("agent_ua", "agent_uas"))
_SCALARS = ("idle_gap", "max_session", "window", "entity_mode", "kinds", "mmdb_asn",
            "mmdb_city", "pattern_file", "pattern_min_score", "pattern_flag_score",
            "killchain_window", "outlier_threshold", "cluster_threshold")
_EXEC = (("workers", "workers"), ("partitions", "partitions"), ("join_shards", "join_shards"),
         ("chunk_bytes", "chunk_bytes"), ("spill_dir", "spill_dir"))


def make_config(args, base: dict | None = None):
    """defaults < base (the state's config) < --config < flags; list flags extend."""
    from .config import Config
    d = dict(base or {})
    if getattr(args, "config", None):
        try:
            over = json.loads(Path(args.config).read_text(encoding="utf-8"))
        except (OSError, ValueError) as e:
            raise RuntimeError(f"--config {args.config}: {e}")
        if not isinstance(over, dict):
            raise RuntimeError(f"--config {args.config}: not a JSON object")
        d.update(over)
    cfg = Config.from_dict(d)
    for flag, name in _LIST_FLAGS:
        vals = getattr(args, flag, None) or []
        if vals:
            setattr(cfg, name, list(getattr(cfg, name)) + [v for v in vals
                                                           if v not in getattr(cfg, name)])
    if getattr(args, "allow_file", None):
        cfg.allow_cidrs = list(cfg.allow_cidrs) + _lines(args.allow_file)
    if getattr(args, "afd_backend_file", None):
        cfg.afd_backend = list(cfg.afd_backend) + _lines(args.afd_backend_file)
    if getattr(args, "threat_ips", None):
        cfg.threat_ips = list(cfg.threat_ips) + _lines(args.threat_ips)
    for name in _SCALARS:
        v = getattr(args, name, None)
        if v is not None:
            setattr(cfg, name, v)
    if getattr(args, "category", None):
        cfg.categories = [c.strip() for c in args.category.split(",") if c.strip()]
    if getattr(args, "apim_behind_afd", None):
        cfg.apim_behind_afd = True
    if getattr(args, "pattern_layers", None):
        cfg.patterns = "" if args.pattern_layers == "none" else args.pattern_layers
    if getattr(args, "no_flag_patterns", False):
        cfg.pattern_flag_score = 2.0            # no score reaches it: PATTERN never flagged
    if getattr(args, "no_flag_campaigns", False):
        cfg.flag_campaigns = False
    if getattr(args, "no_cisa", False):
        cfg.cisa_rules = []
    if getattr(args, "ai_reaction_mode", None):
        cfg.ai_reaction_mode = args.ai_reaction_mode
    if getattr(args, "extra_category", None):
        ec = args.extra_category
        cfg.extra_categories = [] if ec == "none" else [c.strip() for c in ec.split(",")]
    if getattr(args, "device_map", None):
        dm = dict(cfg.device_map)
        for line in _lines(args.device_map):
            parts = line.split(None, 1)
            if len(parts) == 2:
                dm[parts[0]] = parts[1].strip()
        cfg.device_map = dm
    for item in getattr(args, "site_identity", None) or []:
        site, _, ident = item.partition("=")
        if not ident:
            raise UsageError(f"--site-identity {item}: expected SITE=ID")
        si = {k: list(v) for k, v in cfg.site_identities.items()}
        si.setdefault(site, [])
        if ident not in si[site]:
            si[site].append(ident)
        cfg.site_identities = si
    apply_exec(args, cfg)
    return cfg


def apply_exec(args, cfg) -> None:
    for flag, name in _EXEC:
        v = getattr(args, flag, None)
        if v is not None:
            setattr(cfg, name, v)
    if getattr(args, "spill_compress", False):
        cfg.spill_compress = True
    if getattr(args, "no_orjson", False):
        os.environ["WEBPRINT_NO_ORJSON"] = "1"


def _stderr_tty() -> bool:
    try:
        return bool(sys.stderr.isatty())
    except (AttributeError, ValueError, OSError):
        return False


def _prog(args, op: str, target=None):
    """Progress lines on stderr with --progress, or when stderr is a terminal (not with
    --no-progress). Only stderr: stdout and every written file are the same either way."""
    from .progress import stderr
    if getattr(args, "no_progress", False):
        return None
    if not (getattr(args, "progress", False) or _stderr_tty()):
        return None
    params = {"source": "files", "files": len(getattr(args, "logs", None) or ())}
    if op == "baseline":
        params["mode"] = "append" if getattr(args, "append", False) else "replace"
    if op == "detect":
        from .target import target_params
        params["target"] = target_params(target.query) if target is not None else None
        cold = bool(getattr(args, "no_baseline", False))
        params["baseline"] = "none" if cold else ("used" if target is not None else None)
        params["learn"] = bool(getattr(args, "learn", False))
    return stderr(op, params)


def _load_state(args, with_flags: bool = True):
    from .engine import State
    st = State.load(Path(args.state))
    if with_flags:
        st.cfg = make_config(args, st.cfg.to_dict())
    else:
        apply_exec(args, st.cfg)
    st.store.block_cells = st.cfg.score_block_cells
    return st


# ----------------------------------------------------------------------------- commands

def cmd_synth(args) -> int:
    from . import synth
    if args.scenario == "agw-artex":
        from . import synth_agw
        seed = synth_agw.SEED if args.seed == 7 else args.seed
        for k, v in sorted(synth_agw.generate(args.out, seed=seed).items()):
            print(f"{k}: {v}")
        return EXIT_OK
    if args.scale:
        days = 2 if args.days == 10 else args.days      # --scale defaults to two days
        paths = synth.generate_scale(args.out, records=args.records, days=days, seed=args.seed,
                                     files=args.files, gzip=args.gzip, workers=args.workers,
                                     plant=not args.no_plant)
    else:
        gap = tuple(int(x) for x in str(args.gap_days).split(",") if x.strip())
        paths = synth.generate(args.out, seed=args.seed, days=args.days, vary_days=args.vary_days,
                               long_sessions=args.long_sessions, boundary_joins=args.boundary_joins,
                               gap_days=gap)
    for k, v in sorted(paths.items()):
        print(f"{k}: {v}")
    return EXIT_OK


def _client_kwargs(args) -> dict:
    return {"eventhub": args.eventhub, "consumer_group": args.consumer_group,
            "namespace": args.namespace, "connection_string": args.connection_string,
            "checkpoint_account_url": args.checkpoint_account_url,
            "checkpoint_container": args.checkpoint_container,
            "checkpoint_connection_string": args.checkpoint_connection_string}


def _consume_kwargs(args) -> dict:
    return {"starting_position": "earliest" if args.start == "earliest" else "@latest",
            "max_seconds": args.max_seconds, "max_batch_size": args.batch,
            "prefetch": args.prefetch, "checkpoint_events": args.checkpoint_events,
            "checkpoint_seconds": args.checkpoint_seconds}


def cmd_consume(args) -> int:
    from . import eventhub
    from .config import Config
    cfg = Config()
    sink_kw = {"out_dir": args.out, "cfg": cfg, "gzip_after_hours": args.gzip_after_hours,
               "retention_hours": args.retention_hours}
    if args.processes > 1:
        stats = eventhub.consume_processes(args.processes, _client_kwargs(args), sink_kw,
                                           **_consume_kwargs(args))
    else:
        client = eventhub.make_client(**_client_kwargs(args))
        sink = eventhub.JsonlSink(**sink_kw)
        try:
            stats = eventhub.consume(client, sink, **_consume_kwargs(args))
        finally:
            sink.close()
    print(json.dumps(dict(sorted(Counter(stats).items())), sort_keys=True))
    return EXIT_OK


def cmd_watch(args) -> int:
    from . import eventhub
    from .engine import LivePipeline
    allow = allowlist_from_args(getattr(args, "allowlist", None))
    st = _load_state(args)
    pipe = LivePipeline(st, analyst=args.analyst, model=args.model, learn=args.learn,
                        workers=st.cfg.n_workers())
    found = False
    last = time.monotonic()
    rdir = Path(args.report_dir) if args.report_dir else None
    if rdir:
        rdir.mkdir(parents=True, exist_ok=True)

    def handle(report):
        nonlocal found
        if not report:
            return
        if allow:           # against this report's window end, before it is written or counted
            from . import allowlist
            allowlist.apply(report, allow, threat_ips=list(st.cfg.threat_ips))
        if rdir:
            name = datetime.now(timezone.utc).strftime("report-%Y%m%dT%H%M%SZ.json")
            jsonio.write_pretty(rdir / name, report, end="")   # streamed (section 11)
        _print_report(report, args.min_risk)
        found = found or _exit_for(report, args.min_risk) == EXIT_FOUND
        if args.learn:
            st.save(Path(args.state))

    lock = threading.Lock()     # consume() already serialises on_records; this guards replay

    def on_records(recs):
        nonlocal last
        with lock:
            pipe.feed(recs)
            if time.monotonic() - last >= args.every:
                last = time.monotonic()
                handle(pipe.poll())

    if not args.no_replay:
        # sessions that were open in memory when the last run stopped: their earlier events
        # are in the sink files, past the Event Hub checkpoint (DESIGN.md section 16)
        n, since = eventhub.replay(args.out, st.cfg.idle_gap + st.cfg.lateness, on_records)
        if n:
            print(f"replayed {n} records from {args.out} (record time >= "
                  f"{datetime.fromtimestamp(since, timezone.utc):%Y-%m-%dT%H:%M:%SZ})")
    client = eventhub.make_client(**_client_kwargs(args))
    sink = eventhub.JsonlSink(args.out, st.cfg, gzip_after_hours=args.gzip_after_hours,
                              retention_hours=args.retention_hours)
    try:
        eventhub.consume(client, sink, on_records=on_records, **_consume_kwargs(args))
    finally:
        sink.close()
        handle(pipe.close())
        st.save(Path(args.state))
    return EXIT_FOUND if found else EXIT_OK


def cmd_baseline(args) -> int:
    from .engine import State, aggs_from_paths, build_baseline, extend_baseline
    prog = _prog(args, "baseline")
    if args.append:
        st = _load_state(args)
        if st.sampling:
            # 0.1.8 R6: the sample's fraction would describe neither part
            print("error: Append is not available for a sampled baseline; rebuild the window",
                  file=sys.stderr)
            return EXIT_USAGE
        with aggs_from_paths(args.logs, st.cfg, purpose="baseline", prog=prog) as run:
            n = extend_baseline(st, run, prog)
        v = st.save(Path(args.state))
        print(f"extended baseline: {n} sessions added, {len(st.store)} in store (v{v:04d})")
        return EXIT_OK
    cfg = make_config(args)
    sliced_flags = args.cell_s is not None or args.partials or args.partials_ttl_h is not None
    if sliced_flags and not args.baseline_days:
        print("error: --cell-s, --partials and --partials-ttl-h need --baseline-days", file=sys.stderr)
        return EXIT_USAGE
    if args.cell_s is not None and (args.cell_s < 900 or 21600 % args.cell_s or args.cell_s % 900):
        print("error: --cell-s must divide 21600 and be a multiple of 900", file=sys.stderr)
        return EXIT_USAGE
    if args.baseline_days:
        run_cm = _sliced_run(args, cfg)
    else:
        run_cm = aggs_from_paths(args.logs, cfg, purpose="baseline", prog=prog)
    with run_cm as run:
        if run.sessions == 0:
            raise RuntimeError("no sessions to build a baseline from")
        st = build_baseline(run, cfg, prog)
        stats = dict(sorted(run.parse_stats.items()))
        reqs = run.requests
    if prog:
        prog.step("save", "Saving the state")
    v = State.save(st, Path(args.state))
    if prog:
        prog.finish(outcome={"version": v, "sessions": len(st.store)})
    print(f"baseline: {len(st.store)} sessions from {reqs} requests, "
          f"{len(st.profiles.profiles)} profiles, {len(st.stop_tokens)} stop tokens (v{v:04d})")
    print("parse: " + ", ".join(f"{k}={v}" for k, v in stats.items()))
    return EXIT_OK


def _sliced_run(args, cfg):
    """`baseline --baseline-days`: the log records partitioned into 6 h cells (webprint/sliced.py),
    built cell by cell with the carry and merged into the one-shot's AggRun."""
    import shutil
    import tempfile
    from . import sliced
    tmp = Path(tempfile.mkdtemp(prefix="webprint-cells-"))
    try:
        part = sliced.partition_records(args.logs, tmp, cfg, cell_s=int(args.cell_s or sliced.CELL_S))
        ttl = None if args.partials_ttl_h is None else float(args.partials_ttl_h) * 3600
        # without --partials the cells go to the temporary directory, not to memory
        store = sliced.PartialStore(args.partials or tmp / "store", ttl_s=ttl)
        cache = sliced.cache_inputs(cfg, part, ttl_s=store.ttl_s) if args.partials else None
        run, build, fallback, built = sliced.build_sliced(cfg, part, store=store, cache=cache)
        st = build.stats
        print(f"cells: {st['cells']}, built {len(built)}, reused {st['reused']}, rebased "
              f"{st['rebased']}, restarts {st['restarts']}"
              + (f", built in one piece ({fallback})" if fallback else ""))
        return run
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def cmd_tune(args) -> int:
    from .engine import tune
    st = _load_state(args, with_flags=False)
    prog = _prog(args, "tune")
    res = tune(st, args.outlier_pct, args.margin, prog)
    if prog:
        prog.finish(outcome={"sessions": res["sessions"],
                             "threshold": res["suggested_outlier_threshold"]})
    print(json.dumps(res, indent=1, sort_keys=True))
    if args.apply:
        st.cfg.outlier_threshold = res["suggested_outlier_threshold"]
        v = st.save(Path(args.state))
        print(f"applied outlier_threshold={st.cfg.outlier_threshold} (v{v:04d})")
    return EXIT_OK


def target_from_args(values, learn: bool = False, window=None):
    """The Target of repeatable --target-ip values (None when there are none). Raises
    UsageError with one line per bad item, or when --learn is given too."""
    if not values:
        return None
    from .target import MESSAGES, Target, TargetError, split_items
    items = [x for v in values for x in split_items(v)]
    try:
        t = Target.parse(items, window)
    except TargetError as e:
        raise UsageError("\n".join(f"--target-ip {x['item']!r}: {MESSAGES[x['code']]}"
                                   for x in e.errors)) from None
    if learn:
        raise UsageError("--learn cannot be used with --target-ip: a targeted run never learns")
    return t


def allowlist_from_args(paths, fmt=None) -> list:
    """The merged entries of --allowlist files ([] when none); UsageError with one
    FILE:LINE: code: message line per error. Warnings go to stderr."""
    if not paths:
        return []
    from .allowlist import AllowlistError, load
    try:
        entries, warns = load(paths, fmt)
    except AllowlistError as e:
        raise UsageError("\n".join(getattr(e, "lines", None) or [str(e)])) from None
    except OSError as e:
        raise UsageError(f"--allowlist: {e}") from None
    for w in warns:
        print(f"warning: {terminal_safe(w)}", file=sys.stderr)
    return entries


def cmd_detect(args) -> int:
    from .analyst import analyse_all
    from .engine import State, aggs_from_paths, detect
    allow = allowlist_from_args(getattr(args, "allowlist", None))
    target = target_from_args(getattr(args, "target_ip", None), args.learn)
    cold = bool(getattr(args, "no_baseline", False))
    if cold and target is None:
        raise UsageError("--no-baseline needs --target-ip")
    if cold and args.state:
        raise UsageError("--no-baseline never reads a state")
    if not cold and not args.state:
        raise UsageError("--state is required unless --no-baseline")
    ctx_in = None
    if getattr(args, "context_input", None):
        from . import context
        if args.learn:
            # as the JS engine (design ctx X3): the run-scoped feed would reach the learned
            # profiles and vectors, not only cfg.threat_ips
            raise UsageError("--learn cannot be used with --context-input: a run with Splunk "
                             "context never learns (its ip_intel feed is for this run only)")
        try:
            ctx_in, warns = context.load_input(args.context_input)
        except (OSError, ValueError) as e:
            print(f"--context-input: {e}", file=sys.stderr)
            return EXIT_USAGE
        for w in warns:
            print(f"warning: {w}", file=sys.stderr)
    if cold:            # a fresh, empty, in-memory state: nothing is read, learned or saved
        st = State.cold(make_config(args))
        st.store.block_cells = st.cfg.score_block_cells
    else:
        st = _load_state(args)
    static = list(st.cfg.threat_ips)
    if ctx_in is not None:
        st.cfg.threat_ips, _ = context.threat_list(ctx_in, static)   # this run only
    prog = _prog(args, "detect", target)
    detail_out = None
    if (args.detail or cold) and args.report:
        detail_out = Path(args.report).with_suffix(".results.jsonl")
    with aggs_from_paths(args.logs, st.cfg, prog=prog, target=target) as run:
        report = detect(run, st, learn=args.learn, detail=args.detail or cold,
                        detail_out=detail_out,
                        pattern_readonly=args.pattern_readonly or target is not None, prog=prog,
                        baseline=not cold)
    if prog:
        prog.step("analyst", total=len(report["anomalies"]), unit="anomalies")
    analyse_all(report, args.analyst, args.model,
                campaign_min_keys=st.cfg.campaign_min_keys)
    effective = list(st.cfg.threat_ips)       # static plus the feed: allow-list conflicts
    st.cfg.threat_ips = static                # the ip_intel feed is never saved in the state
    if ctx_in is not None:
        if prog:
            prog.step("attach")
        try:
            context.attach(report, ctx_in, st.cfg.to_dict())
        except ValueError as e:
            print(f"--context-input: {e}", file=sys.stderr)
            return EXIT_USAGE
    if allow:
        from . import allowlist
        allowlist.apply(report, allow, threat_ips=effective)
    if getattr(args, "hifi", False) or st.cfg.hifi_in_report:
        from . import hifi
        report["hifi"] = hifi.evaluate(report, effective or None, st.cfg)
    if target is None and (args.learn or (st.patterns_changed and not args.pattern_readonly)):
        st.save(Path(args.state))
    if prog:
        prog.finish(outcome={"sessions": report.get("sessions"), "anomalies": len(report["anomalies"]),
                             "baseline": (report.get("target") or {}).get("baseline")})
    if getattr(args, "kql", None):
        _write_kql(report, args.kql, {"run": _run_id(args.report) if args.report else
                                      _run_id(args.kql), "threat_ips": effective or None})
    if args.report:
        # streamed item by item: the same bytes as json.dumps(indent=1, sort_keys=True), without
        # two whole-report copies (text and its UTF-8) in memory
        jsonio.write_pretty(args.report, report, ensure_ascii=False)
    _print_report(report, args.min_risk)
    return _exit_for(report, args.min_risk)


def _allow_hidden(a: dict) -> bool:
    """An anomaly the IP allow-list hides (marked, no conflict)."""
    m = a.get("allowlist")
    return isinstance(m, dict) and not m.get("conflict")


def _exit_for(report: dict, min_risk: int) -> int:
    for a in report.get("anomalies", ()):
        if a.get("suppressed") or _allow_hidden(a):
            continue
        if a.get("analysis", {}).get("risk_score", 0) >= min_risk:
            return EXIT_FOUND
    return EXIT_OK


def _fmt_ts(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")


_UNPRINTABLE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f\u2028\u2029\u202a-\u202e\u2066-\u2069]")


def terminal_safe(s: str) -> str:
    """`s` with control characters (ESC, BEL, C1, bidi overrides) shown as \\xNN / \\uNNNN:
    request paths and user agents are attacker-written, and a raw ESC in them would drive the
    analyst's terminal (clear the screen, rewrite the title, hide lines)."""
    if not _UNPRINTABLE.search(s):
        return s
    return _UNPRINTABLE.sub(lambda m: (f"\\x{ord(m.group()):02x}" if ord(m.group()) < 0x100
                                       else f"\\u{ord(m.group()):04x}"), s)


class _SafeOut:
    """A text stream that passes everything through terminal_safe."""

    def __init__(self, out) -> None:
        self.out = out

    def write(self, s: str) -> int:
        return self.out.write(terminal_safe(s))

    def flush(self) -> None:
        self.out.flush()


def _print_report(report: dict, min_risk: int = 0, out=None) -> None:
    out = _SafeOut(out or sys.stdout)
    an = report.get("anomalies", [])
    tg = report.get("target")
    if tg and tg.get("baseline") == "none":
        flagged = len([a for a in an if a.get("types")])
        print(f"Targeted (no baseline): {', '.join(tg.get('query', ()))}: "
              f"{tg.get('requests', 0)} requests, flagged {flagged} of {tg.get('sessions', 0)} "
              f"sessions (outlier, seen-before and novelty not evaluated)", file=out)
    if tg:
        print(f"Targeted: {', '.join(tg.get('cidrs', ()))}: {tg.get('requests', 0)} requests, "
              f"{tg.get('sessions', 0)} sessions ({tg.get('other_requests', 0)} other requests "
              f"read, {tg.get('claimed_requests', 0)} spoofed claims); not evaluated: "
              f"{', '.join(tg.get('not_evaluated', ()))}; partial: "
              f"{', '.join(tg.get('partial', ()))}", file=out)
    c = Counter(t for a in an for t in a.get("types", ()))
    print(f"{report.get('sessions', 0)} sessions, {report.get('requests', 0)} requests: "
          f"{c.get('OUTLIER', 0)} outliers, {len(report.get('clusters', []))} clusters "
          f"({c.get('CLUSTER', 0)} sessions), {c.get('PATTERN', 0)} pattern and "
          f"{c.get('CAMPAIGN', 0)} campaign anomalies", file=out)
    shown = [a for a in an if not a.get("suppressed") and not _allow_hidden(a)
             and a.get("analysis", {}).get("risk_score", 0) >= min_risk]
    supp = [a for a in an if a.get("suppressed")]
    allowed = [a for a in an if not a.get("suppressed") and _allow_hidden(a)]
    for a in shown:
        _print_anomaly(a, out)
    if supp:
        print("\nSuppressed:", file=out)
        for a in supp:
            _print_anomaly(a, out)
    if allowed:
        print(f"\nAllow-listed ({len(allowed)}, hidden from verdicts):", file=out)
        for a in allowed:
            _print_anomaly(a, out)
    for cl in report.get("campaigns", ()) or ():
        kc = cl.get("kill_chain")
        if kc:
            _print_kill_chain(cl, kc, out)
    em = report.get("emerging", ()) or ()
    if em:
        print("\nEmerging behaviour:", file=out)
    for e in em:
        print(f"  {e.get('id')} ({e.get('kind')}): {e.get('sessions')} sessions from "
              f"{e.get('cluster_keys')} networks, label {', '.join(e.get('label', [])[:4])}"
              + (f", top pattern {e['top_pattern']}" if e.get("top_pattern") else ""), file=out)
    van = report.get("vanished", ()) or ()
    if van:
        print("\nVanished behaviour:", file=out)
    for v in van:
        print(f"  {v.get('id')}: expected {v.get('expected')} sessions, observed "
              f"{v.get('observed')}; e.g. {', '.join(v.get('sample_entities', [])[:3])}", file=out)
    top = (report.get("drift") or {}).get("top") or ()
    if top:
        print(f"\nDrift (JSD {report['drift'].get('jsd')}): " + ", ".join(
            f"{d['id']} z={d['z']:+.1f} ({d['observed']} vs {d['expected']})" for d in top[:5]),
            file=out)
    _print_threat_ips(report.get("ips"), out, context=report.get("context"))
    _print_hifi_line(report, out)


def _fmt_secs(v) -> str:
    if v is None:
        return "never"
    v = float(v)
    return f"{v:.1f}s" if v < 120 else _fmt_offset(v)


def _printable(v, cap: int = 80) -> str:
    """Untrusted text (an Azure resource name) for the terminal: control characters -> "?"."""
    return "".join(c if c.isprintable() else "?" for c in str(v)[:cap])


def _es_cell(ctx) -> str:
    """The ES count of a Threat IPs row (counts only, UX14): notables, open, TI weight, ES
    risk; "-" for a value that was not looked up (never shown as 0)."""
    if not isinstance(ctx, dict):
        return "-"
    nb, op = ctx.get("nb"), ctx.get("open")
    parts = ["-" if nb is None else str(nb) + (f" ({op} open)" if op else "")]
    ti = ctx.get("ti")
    if isinstance(ti, dict) and ti.get("hit"):
        parts.append(f"TI {'-' if ti.get('w') is None else ti['w']}"
                     + (" fed" if ti.get("fed") else ""))
    if ctx.get("risk"):
        parts.append(f"risk {ctx['risk']:g}")
    return ", ".join(parts)


def _print_threat_ips(ips, out, n: int = 10, context=None) -> None:
    """The Threat IPs summary (DESIGN.md section 25): the totals line and the top rows."""
    if not isinstance(ips, dict) or not isinstance(ips.get("totals"), dict):
        return
    t = ips["totals"]
    rows = ips.get("rows") or []
    lm = t.get("likely_malicious")
    print(f"\nTop threat IPs ({ips.get('rows_kept', 0)} of {ips.get('rows_total', 0)} "
          f"addresses listed): {t.get('ips', 0)} client IPs ({t.get('thin_ips', 0)} with fewer "
          f"than 3 requests), {t.get('anomalous', 0)} anomalous"
          + (f", {lm} likely malicious" if lm is not None else "")
          + f"; {t.get('blocked_share', 0.0) * 100:.1f}% of {t.get('requests', 0)} requests "
          f"blocked by the WAF, {t.get('success_after_block', 0)} succeeded after a block"
          + (f"; malicious blocked {t.get('malicious_blocked')}/{lm}, median time to block "
             f"{_fmt_secs(t.get('median_time_to_block_s'))}, to detect "
             f"{_fmt_secs(t.get('median_time_to_detect_s'))}" if lm else ""), file=out)
    res = (t.get("resources") or {}).get("rows") or []
    if res:
        print("  Azure resources targeted: " + "; ".join(
            f"{_printable(e.get('name') or e.get('id', ''))} ({e.get('type', '')}"
            + (f", {_printable(e['resource_group'])}" if e.get("resource_group") else "")
            + f") {e.get('requests', 0)} req from {e.get('ips', 0)} IPs"
            + (f", {e['malicious_ips']} malicious" if e.get("malicious_ips") else "")
            + f", {e.get('blocked', 0)} blocked" for e in res[:5]), file=out)
    has_ctx = isinstance(context, dict)
    if has_ctx:
        from .context import summary_line
        print("  " + summary_line({"context": context}), file=out)
    hidden = [r for r in rows if r.get("anomalies") and _allow_mark(r) == "hidden"]
    if hidden or "allowlisted" in t:
        print(f"  {len(hidden)} allow-listed addresses hidden", file=out)
    for r in [r for r in rows if r.get("anomalies") and _allow_mark(r) != "hidden"][:n]:
        att = r.get("attacks") or []
        what = ", ".join(a["id"] + (f" ({a['mitre'][0]})" if a.get("mitre") else "")
                         for a in att[:2]) or "+".join(r.get("types", ()))
        risk = r.get("max_risk")
        ttb = r.get("time_to_block_s")
        flags = [r.get("baseline", ""), r.get("aggressiveness", "")]
        if r.get("direct_to_origin"):
            flags.append("direct to origin")
        if r.get("full_chain"):
            flags.append(_full_chain_label(r))
        print(f"  {r['ip']:<16} risk {'-' if risk is None else risk:>2} "
              f"{str(r.get('verdict') or '').upper():<16} {r.get('requests', 0):>6} req "
              f"{r.get('days_seen', 0)}d  {what}; {', '.join(f for f in flags if f)}; "
              f"detect +{_fmt_secs(r.get('time_to_detect_s'))}, "
              f"block {'never' if ttb is None else '+' + _fmt_secs(ttb)}"
              + (f"; campaigns {', '.join(r['campaigns'][:3])}" if r.get("campaigns") else "")
              + (f"; ES {_es_cell(r.get('ctx'))}" if has_ctx else "")
              + (f" [allow-listed: conflict {', '.join(r['allowlist']['conflict'])}]"
                 if _allow_mark(r) == "conflict" else
                 " [allow-listed]" if _allow_mark(r) == "marked" else ""),
              file=out)


def _print_hifi_line(report: dict, out, cfg=None) -> None:
    """One line after the Threat IPs: the High-fidelity count (DESIGN.md section 30), with the
    run's own floors (report.classify.config) unless a config is given."""
    ips = report.get("ips")
    if not isinstance(ips, dict) or not isinstance(ips.get("totals"), dict):
        return
    from . import hifi
    if cfg is None:
        cfg = hifi.report_cfg(report)
    h = (report.get("hifi") if isinstance(report.get("hifi"), dict)
         else hifi.evaluate(report, None, cfg))
    n = len(h.get("rows") or ())
    k = int(hifi._cfg(cfg, "hifi_min_families", 2))
    if n:
        print(f"  High-fidelity IPs: {n} ({'two' if k == 2 else k} or more independent "
              "families). Export: webprint ips --report R --high-fidelity --format txt",
              file=out)
    else:
        print("  High-fidelity IPs: none", file=out)
    a = report.get("artex")
    if isinstance(a, dict) and (a.get("workers") or (a.get("names") or {}).get("tokens")):
        ws = a.get("workers") or []
        nt = (a.get("names") or {}).get("tokens") or []
        print(f"  ARTEX-like marks (leads, not attribution): {len(ws)} worker ID(s) "
              f"({sum(1 for w in ws if w.get('conf') == 'strong')} strong), {len(nt)} "
              "self-naming token class(es); never a score input", file=out)


def _allow_mark(r: dict) -> str | None:
    """A Threat IPs row's allow-list state: None, "hidden" (marked, with anomalies, no
    conflict), "conflict", or "marked" (no anomalies: never hidden)."""
    m = r.get("allowlist")
    if not isinstance(m, dict):
        return None
    if m.get("conflict"):
        return "conflict"
    return "hidden" if r.get("anomalies") else "marked"


def _full_chain_label(kc: dict) -> str:
    """FULL CHAIN with its basis: observed (a joined host foothold) or web-inferred (the web
    stages rest on status codes); plain for a report older than the basis."""
    if kc.get("full_chain_observed"):
        return "FULL CHAIN (observed)"
    if kc.get("full_chain_inferred"):
        return "FULL CHAIN (web-inferred)"
    return "FULL CHAIN"


_BASIS_MARK = {"corroborated": "corroborated", "inferred": "status-inferred", "attempt": "attempt"}


_CAMPAIGN_AI = {"unconfirmed": "AI unconfirmed", "suspected": "AI suspected",
                "confirmed": "AI tooling recorded"}


def _print_kill_chain(cl: dict, kc: dict, out) -> None:
    """One line per stage, in order of its offset from the campaign's first hostile request,
    with the joined extra-source evidence for the stages beyond the web logs and the basis of
    each stage (attempt, status-inferred or corroborated by a backend source)."""
    flags = [_full_chain_label(kc) if kc.get("full_chain") else "partial chain"]
    if kc.get("machine_speed"):
        flags.append("machine speed")
    if cl.get("agentic"):
        # the campaign's AI state (a summary of its member sessions' labels), never stronger
        ai = (cl.get("classification") or {}).get("ai") or "unconfirmed"
        flags.append("adaptive automation, " + _CAMPAIGN_AI.get(ai, "AI unconfirmed"))
    print(f"\nCampaign {cl['id']} kill chain ({', '.join(flags)}; "
          f"{kc.get('elapsed_s', 0) / 60:.0f} min end to end; "
          f"{', '.join(cl.get('sample_entities', [])[:3])}):", file=out)
    evidence: dict[str, list[str]] = {}
    for ev in kc.get("events", ()) or ():
        evidence.setdefault(ev.get("stage", ""), []).append(
            f"{ev.get('what', '')} [{ev.get('source')}, joined by {ev.get('join')}]")
    tts = kc.get("time_to_stage") or {}
    basis = kc.get("stage_basis") or {}
    for st, off in sorted(tts.items(), key=lambda kv: (kv[1], kv[0])):
        ev = evidence.get(st) or ["web logs"]
        b = _BASIS_MARK.get(basis.get(st, ""), "")
        print(f"  +{_fmt_offset(off):>7}  {st:<18} {ev[0]}" + (f" ({b})" if b and st not in evidence
                                                                 else ""), file=out)
        for more in ev[1:3]:
            print(f"  {'':>8}  {'':<18} {more}", file=out)
    if kc.get("missing_stages"):
        print(f"  not seen: {', '.join(kc['missing_stages'])}", file=out)
    if kc.get("missing_sources"):
        print(f"  sources not connected: {', '.join(kc['missing_sources'])}", file=out)


def _fmt_offset(s) -> str:
    s = int(s or 0)
    return f"{s // 3600}h{s % 3600 // 60:02d}m" if s >= 3600 else f"{s // 60}m{s % 60:02d}s"


def _print_anomaly(a: dict, out) -> None:
    an = a.get("analysis", {})
    line = (f"\n[{'+'.join(a.get('types', []))}] {a.get('display')} [{a.get('entity')}] "
            f"@{_fmt_ts(a.get('start', 0))}Z nn={a.get('nn_score')}")
    cl = a.get("cluster")
    if cl:
        line += f" cluster={cl['id']}({cl.get('cluster_keys')} networks)"
    mp = a.get("matched_patterns") or []
    if mp:
        line += f" pattern={mp[0]['id']} ({mp[0].get('score')}, {mp[0].get('confidence')})"
    cp = a.get("campaign")
    if cp:
        line += f" campaign={cp['id']}({cp.get('days')}d/{cp.get('networks')} nets)"
    if an:
        line += f" risk={an.get('risk_score')}/10 {str(an.get('verdict', '')).upper()}"
    am = a.get("allowlist")
    if isinstance(am, dict):
        line += (f" [allow-listed: conflict {', '.join(am['conflict'])}]" if am.get("conflict")
                 else f" [allow-listed by {am.get('net')}]")
    print(line, file=out)
    for s in a.get("signals", [])[:5]:
        print(f"  - [{s['pillar']}/{s['severity']}] {s['text']}", file=out)
    if an.get("summary"):
        print(f"  {an['summary']}", file=out)
    cat = an.get("catalogue") or sorted({c for s in a.get("signals", ()) for c in s.get("catalogue", ())})
    if cat:
        print(f"  catalogue: {', '.join(cat)}", file=out)


def _iter_selected(run, only: str | None):
    for a in run:
        if only is None or a.entity == only:
            yield a


def cmd_show(args) -> int:
    from .baseline import ProfileStore
    from .engine import aggs_from_paths
    from .fingerprint import fingerprint_agg
    if args.state:
        st = _load_state(args)
        cfg, profiles = st.cfg, st.profiles
    else:
        cfg = make_config(args)
        profiles = ProfileStore(cfg)
    with aggs_from_paths(args.logs, cfg, prog=_prog(args, "show")) as run:
        for a in _iter_selected(run, args.only_entity):
            fp = fingerprint_agg(a, profiles, cfg, run.batch)
            print(terminal_safe(f"{fp.session_id}\n  {fp.text}\n"))
    return EXIT_OK


def cmd_export(args) -> int:
    from .aggregate import write_aggs
    from .engine import aggs_from_paths
    cfg = make_config(args)
    with aggs_from_paths(args.logs, cfg, prog=_prog(args, "export")) as run:
        n = write_aggs(Path(args.out), _iter_selected(run, args.only_entity), cfg)
    print(f"{n} sessions written to {args.out}")
    return EXIT_OK


def cmd_graph(args) -> int:
    from .engine import aggs_from_paths
    from .graph import iter_cypher
    cfg = make_config(args)
    report = json.loads(Path(args.report).read_text()) if args.report else None
    extra = None
    if report:
        extra = {a["session_id"]: {"types": "+".join(a.get("types", [])),
                                   "risk": a.get("analysis", {}).get("risk_score")}
                 for a in report.get("anomalies", ())}
    n = 0
    with aggs_from_paths(args.logs, cfg, prog=_prog(args, "graph")) as run, \
            open(args.out, "w", encoding="utf-8") as fp:
        for line in iter_cypher(_iter_selected(run, args.only_entity), extra, report):
            fp.write(line + "\n")
            n += 1
    print(f"{n} statements written to {args.out}")
    return EXIT_OK


def cmd_catalogue(args) -> int:
    from .catalogue import coverage_markdown
    md = coverage_markdown()
    if args.out:
        Path(args.out).write_text(md, encoding="utf-8")
        print(f"written {args.out}")
    else:
        sys.stdout.write(md)
    return EXIT_OK


def cmd_patterns(args) -> int:
    try:
        from . import patterns
    except ImportError:
        raise RuntimeError("the pattern library (webprint.patterns) is not available in this "
                           "build")
    handler = getattr(patterns, "cli_" + args.action, None)
    if handler is None:
        raise RuntimeError(f"patterns {args.action} is not available in this build")
    return int(handler(args) or 0)


def cmd_allowlist(args) -> int:
    """webprint allowlist check|export|apply|diff (DESIGN.md section 29)."""
    from . import allowlist as AL
    out = _SafeOut(sys.stdout)

    def need(n_min: int, n_max: int | None, what: str) -> None:
        n = len(args.files)
        if n < n_min or (n_max is not None and n > n_max):
            raise UsageError(f"allowlist {args.action}: {what}")

    if args.action == "check":
        need(1, None, "give one or more FILEs")
        wend = None
        if args.window_end is not None:
            wend = AL.expires_epoch(args.window_end)
            if wend is None:
                raise UsageError(f"--window-end {args.window_end!r}: {AL.MESSAGES['expires']}")
        cfg = make_config(args) if args.config else None
        files, entries, n_err = [], [], 0
        for f in args.files:
            res = AL.parse_file(f, args.format)
            n_err += len(res["errors"]) + res["errors_more"]
            if not res["errors"]:
                m = AL.merge(entries, res["entries"])
                if m["errors"]:
                    res["errors"] = m["errors"]
                    n_err += 1
                else:
                    entries = m["entries"]
            files.append({"file": f, **res})
        extra = _check_warnings(entries, cfg, wend)
        doc = {"files": [{"file": x["file"], "format": x["format"], "entries": len(x["entries"]),
                          "errors": x["errors"], "errors_more": x["errors_more"],
                          "warnings": x["warnings"], "warnings_more": x["warnings_more"]}
                         for x in files],
               "warnings": extra, "entries": len(entries), "digest": AL.digest(entries),
               "ok": n_err == 0}
        if args.json:
            print(json.dumps(doc, indent=1, sort_keys=True, ensure_ascii=False), file=out)
        else:
            for x in doc["files"]:
                print(f"{x['file']}: {x['format']}, {x['entries']} entries, "
                      f"{len(x['errors']) + x['errors_more']} errors, "
                      f"{len(x['warnings']) + x['warnings_more']} warnings", file=out)
                for kind, lst in (("error", x["errors"]), ("warning", x["warnings"])):
                    for e in lst:
                        print(f"  {x['file']}:{e['line']}: {kind}: {e['code']}: {e['message']}"
                              + (f" ({e['item']})" if e["item"] else ""), file=out)
            for w in extra:
                print(f"  warning: {w['code']}: {w['net']}: {w['message']}", file=out)
            print(f"{len(entries)} entries" + (f", sha256 {doc['digest']}" if doc["digest"] else "")
                  + ("" if doc["ok"] else f"; {n_err} errors"), file=out)
        return EXIT_OK if doc["ok"] else EXIT_USAGE
    if args.action == "export":
        need(1, None, "give one or more FILEs")
        if not args.to:
            raise UsageError("allowlist export: --to csv|txt|json is required")
        paths = args.files[-1:] if args.mode == "replace" else args.files
        entries = allowlist_from_args(paths, args.format)
        text = AL.export(entries, args.to)
        if args.out:
            with open(args.out, "w", encoding="utf-8", newline="") as fp:
                fp.write(text)
            print(f"{len(entries)} entries written to {args.out}", file=sys.stderr)
        else:
            sys.stdout.write(text)
        return EXIT_OK
    if args.action == "apply":
        need(0, 0, "use --report, --allowlist and --out")
        if not args.report or not args.out:
            raise UsageError("allowlist apply: --report and --out are required")
        entries = allowlist_from_args(args.allowlist, args.format)
        report = json.loads(Path(args.report).read_text(encoding="utf-8"))
        if not isinstance(report, dict) or not isinstance(report.get("anomalies"), list):
            raise UsageError(f"--report {args.report}: not a webprint report")
        AL.apply(report, entries)
        jsonio.write_pretty(args.out, report, ensure_ascii=False)
        al = report.get("allowlist")
        if al:
            print(f"{al['entries']} entries ({al['active']} active): "
                  f"{al['suppressed']['anomalies']} anomalies and {al['suppressed']['ips']} "
                  f"addresses hidden, {len(al['conflicts']) + al['conflicts_more']} conflicts; "
                  f"report {args.out}", file=out)
        else:
            print(f"no allow-list: marks removed; report {args.out}", file=out)
        return EXIT_OK
    if args.action == "diff":
        need(2, 2, "give OLD and NEW")
        old = allowlist_from_args(args.files[:1], args.format)
        new = allowlist_from_args(args.files[1:], args.format)
        res = AL.merge(old, new, args.mode)
        d = res["diff"]
        if args.json:
            print(json.dumps({"diff": d, "entries": len(res["entries"]),
                              "digest": AL.digest(res["entries"]), "errors": res["errors"]},
                             indent=1, sort_keys=True, ensure_ascii=False), file=out)
        else:
            print(f"added {len(d['added'])}, changed {len(d['changed'])}, removed "
                  f"{len(d['removed'])}, unchanged {len(d['unchanged'])}", file=out)
            for e in d["added"]:
                print(f"+ {AL.display(e['net'])}" + (f"  # {e['reason']}" if e["reason"] else ""),
                      file=out)
            for c in d["changed"]:
                print(f"~ {AL.display(c['net'])}: {c['before']} -> {c['after']}", file=out)
            for e in d["removed"]:
                print(f"- {AL.display(e['net'])}", file=out)
        return EXIT_USAGE if res["errors"] else EXIT_OK
    raise UsageError(f"allowlist: unknown action {args.action}")


def cmd_ips(args) -> int:
    """webprint ips: Threat IPs, the High-fidelity selection and exports, the AI-fidelity
    reason list of one address (DESIGN.md section 30)."""
    import gzip
    from . import aifid, hifi
    from . import allowlist as AL
    out = _SafeOut(sys.stdout)
    try:
        raw = Path(args.report).read_bytes()
        if raw[:2] == b"\x1f\x8b":
            raw = gzip.decompress(raw)
        report = json.loads(raw.decode("utf-8"))
    except (OSError, ValueError) as e:
        raise UsageError(f"--report {args.report}: {e}") from None
    if not isinstance(report, dict) or not isinstance(report.get("anomalies"), list):
        raise UsageError(f"--report {args.report}: not a webprint report")
    # without --config, the run's own floors as the report echoes them (what the app uses)
    cfg = make_config(args) if args.config else hifi.report_cfg(report)
    min_fam = int(hifi._cfg(cfg, "hifi_min_families", 2))
    threat = _lines(args.threat_ips) if args.threat_ips else None
    if args.allowlist:
        AL.apply(report, allowlist_from_args(args.allowlist), threat_ips=threat)
    if args.limit is not None and args.limit < 1:
        raise UsageError("--limit must be 1 or more")

    def emit(text: str) -> None:
        if args.out:
            with open(args.out, "w", encoding="utf-8", newline="") as fp:
                fp.write(text)
        else:
            sys.stdout.write(text)

    if args.ai_fidelity:
        if not args.ip:
            raise UsageError("--ai-fidelity needs --ip")
        rows = (report.get("ips") or {}).get("rows") or []
        if not any(r.get("ip") == args.ip for r in rows):
            raise UsageError(f"--ip {args.ip}: not in the report's Threat IPs")
        res = aifid.reasons(report, args.ip, cfg)
        fam = hifi.families_of(report, args.ip, threat, cfg)
        if args.format == "json":
            emit(json.dumps({"ai_fidelity": res, "high_fidelity": fam}, indent=1,
                            sort_keys=True, ensure_ascii=True) + "\n")
            return EXIT_OK
        if args.format != "table":
            raise UsageError("--ai-fidelity prints a table or json")
        def cap(t: str) -> str:
            """A sentence start in capitals, as the app's card shows it (R-c)."""
            return t[:1].upper() + t[1:] if t else t

        ai_txt = {"confirmed": "AI tooling confirmed", "suspected": "AI assistance suspected",
                  "unconfirmed": "AI involvement unconfirmed"}.get(res["ai"], res["ai"])
        detail = [res["confidence"]] if res["confidence"] else []
        if res.get("effect") == "behaviour_only":
            detail.append("behaviour only")
        lines = [f"AI fidelity of {args.ip}: {ai_txt}"
                 + (f" ({', '.join(detail)})" if detail else "")
                 + f"; ceiling {res['ceiling']} with these data."]
        for k, title in (("fired", "Fired"), ("not_fired", "Not fired"),
                         ("contra", "Contradicted"), ("missing", "Missing data")):
            for x in res[k]:
                lines.append(f"  {title}: {x['id']}: {cap(x['text'])}.")
        c = res["corroborators"]
        lines.append(f"  Corroborators: {', '.join(c['present']) or 'none'} "
                     f"(absent: {', '.join(c['absent']) or 'none'}).")
        pre = res["precondition"]
        lines.append(f"  Adaptive automation: {pre['adaptive'] or 'not assessed'}"
                     + ("" if pre["met"] else " (an AI tier needs medium or above)") + ".")
        lines.append(f"  Next: {cap(res['next'])}.")
        lines.append("  High fidelity: " + ("qualifies: " + ", ".join(fam["families"])
                                             if len(fam["families"]) >= min_fam
                                             else "does not qualify: "
                                             f"{len(fam['families'])} of "
                                             f"{min_fam} families"
                                             + (f" ({', '.join(fam['families'])})"
                                                if fam["families"] else "")) + ".")
        for f in fam["families"]:
            lines.append(f"    {cap(fam['reasons'][f])}")
        for nt in fam["notes"]:
            lines.append(f"    Note: {cap(nt)}")
        lines.append(f"  {cap(res['note'])}.")
        text = "\n".join(lines) + "\n"
        if args.out:
            emit(text)
        else:
            out.write(text)
        return EXIT_OK
    if args.high_fidelity or args.format in ("csv", "txt", "lookup"):
        h = hifi.evaluate(report, threat, cfg, allowlisted=args.allowlisted)
        rows = h["rows"]
        if args.ip:
            rows = [r for r in rows if r["ip"] == args.ip]
        if args.format in ("csv", "txt", "lookup"):
            run = Path(args.report).name.split(".", 1)[0]
            meta = {"run": run, "window_end": _iso_end(report)}
            emit(hifi.export(rows, args.format, meta))
            if args.out:
                print(f"{len(rows)} High-fidelity addresses written to {args.out}",
                      file=sys.stderr)
            return EXIT_OK
        if args.format == "json":
            emit(json.dumps({**h, "rows": rows}, indent=1, sort_keys=True,
                            ensure_ascii=True) + "\n")
            return EXIT_OK
        lines = [f"High-fidelity IPs: {len(rows)} of {h['considered']} listed addresses "
                 f"(two or more independent families); {h['near']} with one family"]
        for r in rows[:args.limit]:
            risk = r.get("max_risk")
            lines.append(f"  {r['ip']:<16} risk {'-' if risk is None else risk:>2} "
                         f"{str(r.get('verdict') or '').upper():<16} "
                         f"{' + '.join(r['families'])}; block list: {r['blocklist']}"
                         + (f"; AI {r['ai']['state']}" + (f" ({r['ai']['signals']})"
                                                          if r['ai']['signals'] else "")))
            for why in r["reasons"]:
                lines.append(f"      {why}")
        for c in h["caveats"]:
            lines.append(f"  note: {c}")
        text = "\n".join(lines) + "\n"
        if args.out:
            emit(text)
        else:
            out.write(text)
        return EXIT_OK
    if args.format == "json":
        emit(json.dumps(report.get("ips"), indent=1, sort_keys=True, ensure_ascii=True) + "\n")
        return EXIT_OK
    _print_threat_ips(report.get("ips"), out, n=args.limit, context=report.get("context"))
    _print_hifi_line(report, out, cfg)
    return EXIT_OK


def _read_report(path: str) -> dict:
    import gzip
    try:
        raw = Path(path).read_bytes()
        if raw[:2] == b"\x1f\x8b":
            raw = gzip.decompress(raw)
        report = json.loads(raw.decode("utf-8"))
    except (OSError, ValueError) as e:
        raise UsageError(f"--report {path}: {e}") from None
    if not isinstance(report, dict) or not isinstance(report.get("anomalies"), list):
        raise UsageError(f"--report {path}: not a webprint report")
    return report


def _run_id(path) -> str:
    return Path(path).name.split(".", 1)[0] if path else "webprint"


def _write_kql(report: dict, out: str, opts: dict) -> int:
    from . import kql
    text, counts = kql.build(report, opts)
    if out:
        with open(out, "w", encoding="utf-8", newline="") as fp:
            fp.write(text)
        print(f"KQL file with {counts['queries']} queries written to {out}", file=sys.stderr)
    else:
        sys.stdout.write(text)
    return counts["queries"]


def cmd_kql(args) -> int:
    """webprint kql: KQL hunting queries of a report (design 0.1.7 section 8)."""
    from . import allowlist as AL
    from . import kql
    report = _read_report(args.report)
    threat = _lines(args.threat_ips) if args.threat_ips else None
    if args.allowlist:
        AL.apply(report, allowlist_from_args(args.allowlist), threat_ips=threat)
    if args.max_ips < 1:
        raise UsageError("--max-ips must be 1 or more")
    try:
        opts = {"what": kql.parse_what(args.what), "tables": kql.parse_tables(args.tables),
                "lookback": args.lookback, "max_ips": args.max_ips,
                "run": _run_id(args.report), "threat_ips": threat}
    except ValueError as e:
        raise UsageError(str(e)) from None
    _write_kql(report, args.out, opts)
    return EXIT_OK


def _iso_end(report: dict) -> str:
    w = report.get("window") if isinstance(report.get("window"), dict) else {}
    end = w.get("end")
    if isinstance(end, str) and re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", end):
        return end
    if not isinstance(end, (int, float)):
        ends = [a.get("end") for a in report.get("anomalies") or ()
                if isinstance(a.get("end"), (int, float))]
        end = max(ends) if ends else None
    if not isinstance(end, (int, float)):
        return ""
    return datetime.fromtimestamp(int(end // 1), tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _check_warnings(entries: list, cfg, wend) -> list:
    """`allowlist check` warnings: entries inside allow_cidrs (no effect: never analysed),
    overlapping known_scanners, or expired at --window-end."""
    import ipaddress
    from . import allowlist as AL
    out = []

    def nets(lst):
        res = []
        for x in lst or ():
            try:
                res.append(ipaddress.ip_network(str(x).strip(), strict=False))
            except ValueError:
                continue
        return res

    allow = nets(cfg.allow_cidrs) if cfg is not None else []
    scan = nets(cfg.known_scanners) if cfg is not None else []
    for e in entries:
        n = ipaddress.ip_network(e["net"])
        if any(n.version == a.version and n.subnet_of(a) for a in allow):
            out.append({"net": e["net"], "code": "in_allow_cidrs",
                        "message": "inside allow_cidrs: these addresses are never analysed, so "
                                   "the entry has no effect"})
        if any(n.version == a.version and n.overlaps(a) for a in scan):
            out.append({"net": e["net"], "code": "known_scanner_overlap",
                        "message": "overlaps known_scanners: those findings are already "
                                   "suppressed (score capped)"})
        if wend is not None and e["expires"] and AL.expires_epoch(e["expires"]) < wend:
            out.append({"net": e["net"], "code": "expired_now",
                        "message": AL.MESSAGES["expired_now"]})
    return out


def cmd_bench(args) -> int:
    from .bench import run_bench
    try:
        workers = [int(x) for x in str(args.workers).split(",") if x.strip()]
    except ValueError:
        raise UsageError(f"--workers {args.workers}: expected a comma list of integers")
    res = run_bench(records=args.records, inputs=args.input, workers=workers,
                    json_mode=args.json_mode, micro_bench=args.micro, out=args.out, keep=args.keep,
                    json_out=args.json_out)
    return EXIT_OK if res.get("digests_equal", True) else EXIT_ERROR


def cmd_eval_dataset(args) -> int:
    from . import evaldataset
    try:
        return evaldataset.main(args)
    except ValueError as e:
        raise UsageError(str(e)) from None


COMMANDS = {"synth": cmd_synth, "eval-dataset": cmd_eval_dataset, "consume": cmd_consume, "watch": cmd_watch,
            "baseline": cmd_baseline, "tune": cmd_tune, "detect": cmd_detect, "show": cmd_show,
            "export": cmd_export, "graph": cmd_graph, "catalogue": cmd_catalogue,
            "patterns": cmd_patterns, "bench": cmd_bench, "allowlist": cmd_allowlist,
            "ips": cmd_ips, "kql": cmd_kql}


def main(argv: list[str] | None = None) -> int:
    av = sys.argv[1:] if argv is None else list(argv)
    if av and av[0] == "rules":
        from .rules.__main__ import main as rules_main
        return rules_main(av[1:])
    ap = build_parser()
    try:
        args = ap.parse_args(argv)
        return COMMANDS[args.cmd](args)
    except UsageError as e:
        print(str(e), file=sys.stderr)
        return EXIT_USAGE
    except KeyboardInterrupt:
        print("interrupted", file=sys.stderr)
        return EXIT_INTERRUPTED
    except (OSError, ValueError, RuntimeError, ImportError, KeyError) as e:
        print(f"webprint: error: {e}", file=sys.stderr)
        return EXIT_ERROR
