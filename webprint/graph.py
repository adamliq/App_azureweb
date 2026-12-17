"""Graph view of sessions.

    (:Client)-[:STARTED]->(:Session)-[:REQUESTED {method, ...}]->(:Route)-[:ON]->(:Host)
    (:Session)-[:TRIGGERED {count}]->(:WafRule)
    (:Session)-[:MATCHES]->(:Pattern) ; (:Session)-[:IN]->(:Archetype)
    (:Session)-[:PART_OF]->(:Campaign)-[:STAGE]->(:Event)

In PLoB the graph (Neo4j) is the source of truth analysts and the AI pull context from. Here
the same shape gives the analyst a compact edge table (the most telling edges first, so a
session with 3 000 edges still fits in a prompt) and can be exported as Cypher for Neo4j.

Escaping. Every value is written as a JSON literal, which is also a valid Cypher literal for
strings, numbers, booleans, null and lists of those (JSON escapes quotes, backslashes and
control characters; ensure_ascii keeps the script 7-bit). Cypher properties cannot hold maps,
so dicts and lists of dicts are stored as JSON strings, and NaN/infinity become null.
Property *keys* from `extra` are interpolated into the query text, so any key that is not a
plain identifier is dropped: both siblings wrote them unchecked, which allowed injection.
Labels and relationship types are constants in this file.
"""
from __future__ import annotations

import heapq
import json
import math
import re
from typing import TYPE_CHECKING, Iterable, Iterator

if TYPE_CHECKING:  # graph ← aggregate (section 3); only for the type, so tests can use stand-ins
    from .aggregate import Edge, SessionAgg

_IDENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


def _edge_key(e: "Edge") -> tuple:
    # Most informative first: WAF-blocked, WAF-matched but let through, 5xx, 401/403, sensitive,
    # then bytes out descending, then first seen; host/method/route make the order total.
    return (not e.waf_blocked, not (e.waf_matched > e.waf_blocked), not e.s5xx, not e.s401_403,
            not e.sensitive, -e.bytes_out, e.first, e.host, e.method, e.route)


def edge_table(agg: "SessionAgg", limit: int = 40) -> list[dict]:
    """Most informative edges first: WAF-blocked, then WAF-matched but not blocked ("got
    through"), then 5xx, then 401/403, then sensitive, then bytes_out descending, then first.
    A final {"note": "N more edges omitted"} row when cut."""
    edges = agg.edges
    # nsmallest is O(n log limit): a session with tens of thousands of edges is not fully sorted.
    top = heapq.nsmallest(limit, edges, key=_edge_key) if len(edges) > limit else sorted(edges, key=_edge_key)
    start = agg.start
    out = [{
        "host": e.host, "method": e.method, "route": e.route, "api": e.api, "operation": e.operation,
        "requests": e.requests, "ok": e.ok, "s4xx": e.s4xx, "s404": e.s404, "s401_403": e.s401_403,
        "s429": e.s429, "s5xx": e.s5xx, "waf_matched": e.waf_matched, "waf_blocked": e.waf_blocked,
        "waf_through": e.waf_through, "bytes_in": e.bytes_in, "bytes_out": e.bytes_out,
        "latency_ms_avg": round(e.lat_sum / e.requests, 1) if e.requests else 0.0,
        "distinct_ids": e.distinct_ids, "ids_sample": list(e.ids_sample),
        "query_keys": list(e.query_keys), "errors": dict(sorted(e.errors.items())),
        "offset_s": round(e.first - start, 1),
    } for e in top]
    if len(edges) > limit:
        out.append({"note": f"{len(edges) - limit} more edges omitted"})
    return out


# --- Cypher ---------------------------------------------------------------------------------

def _clean(v):
    """A value Cypher can hold as a property: scalars, lists of scalars; maps become JSON text."""
    if v is None or isinstance(v, (bool, int, str)):
        return v
    if isinstance(v, float):
        return v if math.isfinite(v) else None
    if isinstance(v, (list, tuple)):
        if all(x is None or isinstance(x, (bool, int, float, str)) for x in v):
            # Cypher lists may not hold null; keep them homogeneous and finite.
            return [x if not isinstance(x, float) or math.isfinite(x) else 0.0 for x in v if x is not None]
        return json.dumps(v, sort_keys=True, default=str)
    if isinstance(v, dict):
        return json.dumps(v, sort_keys=True, default=str)
    return str(v)


def lit(v) -> str:
    """A Cypher literal for `v` (JSON syntax; see the module docstring)."""
    return json.dumps(_clean(v), ensure_ascii=True, allow_nan=False)


def _props(var: str, props: dict) -> str:
    """`var.k = v, ...` for identifier keys only, in a stable order."""
    return ", ".join(f"{var}.{k} = {lit(v)}" for k, v in sorted(props.items()) if _IDENT.match(str(k)))


CONSTRAINTS = (
    "CREATE CONSTRAINT client_id IF NOT EXISTS FOR (c:Client) REQUIRE c.id IS UNIQUE;",
    "CREATE CONSTRAINT session_id IF NOT EXISTS FOR (s:Session) REQUIRE s.id IS UNIQUE;",
    "CREATE CONSTRAINT route_id IF NOT EXISTS FOR (r:Route) REQUIRE r.id IS UNIQUE;",
    "CREATE CONSTRAINT host_name IF NOT EXISTS FOR (h:Host) REQUIRE h.name IS UNIQUE;",
    "CREATE CONSTRAINT wafrule_id IF NOT EXISTS FOR (w:WafRule) REQUIRE w.id IS UNIQUE;",
    "CREATE CONSTRAINT pattern_id IF NOT EXISTS FOR (p:Pattern) REQUIRE p.id IS UNIQUE;",
    "CREATE CONSTRAINT archetype_id IF NOT EXISTS FOR (a:Archetype) REQUIRE a.id IS UNIQUE;",
    "CREATE CONSTRAINT campaign_id IF NOT EXISTS FOR (k:Campaign) REQUIRE k.id IS UNIQUE;",
    "CREATE CONSTRAINT event_id IF NOT EXISTS FOR (e:Event) REQUIRE e.id IS UNIQUE;",
)


def _report_index(report: dict | None) -> tuple[dict[str, dict], list[dict]]:
    """session_id -> {matched_patterns, archetype, campaign id} from anomalies (and `results`
    when the report was made with --detail), plus the report's campaigns."""
    by_sid: dict[str, dict] = {}
    if not report:
        return by_sid, []
    for row in list(report.get("results") or ()) + list(report.get("anomalies") or ()):
        sid = row.get("session_id")
        if not sid:
            continue
        camp = row.get("campaign")
        by_sid[sid] = {"matched_patterns": row.get("matched_patterns") or [],
                       "archetype": row.get("archetype"),
                       "campaign": camp.get("id") if isinstance(camp, dict) else camp}
    return by_sid, list(report.get("campaigns") or ())


def iter_cypher(aggs: Iterable["SessionAgg"], extra: dict[str, dict] | None = None,
                report: dict | None = None) -> Iterator[str]:
    """Statements one by one (constraints first), so a large export streams to a file."""
    yield from CONSTRAINTS
    extra = extra or {}
    by_sid, campaigns = _report_index(report)
    for s in aggs:
        sid = lit(s.session_id)
        props = {"start": s.start, "end": s.end, "requests": s.requests}
        props.update(extra.get(s.session_id, {}))
        yield (f"MERGE (c:Client {{id: {lit(s.entity)}}}) SET c.kind = {lit(s.kind)}, c.name = {lit(s.display)} "
               f"MERGE (s:Session {{id: {sid}}}) SET {_props('s', props)} "
               f"MERGE (c)-[:STARTED]->(s);")
        for e in s.edges:
            rid = lit(f"{e.host} {e.route}")
            yield (f"MATCH (s:Session {{id: {sid}}}) "
                   f"MERGE (h:Host {{name: {lit(e.host)}}}) "
                   f"MERGE (r:Route {{id: {rid}}}) SET r.template = {lit(e.route)} "
                   f"MERGE (r)-[:ON]->(h) "
                   f"MERGE (s)-[q:REQUESTED {{method: {lit(e.method)}}}]->(r) "
                   f"SET q.requests = {lit(e.requests)}, q.ok = {lit(e.ok)}, q.s4xx = {lit(e.s4xx)}, "
                   f"q.s5xx = {lit(e.s5xx)}, q.waf_matched = {lit(e.waf_matched)}, "
                   f"q.waf_blocked = {lit(e.waf_blocked)};")
        for rule, count in sorted(s.waf_rules.items()):
            group = rule.split("/", 1)[0] if "/" in rule else ""
            yield (f"MATCH (s:Session {{id: {sid}}}) "
                   f"MERGE (w:WafRule {{id: {lit(rule)}}}) SET w.group = {lit(group)} "
                   f"MERGE (s)-[t:TRIGGERED]->(w) SET t.count = {lit(count)};")
        info = by_sid.get(s.session_id)
        if not info:
            continue
        for m in info["matched_patterns"]:
            yield (f"MATCH (s:Session {{id: {sid}}}) "
                   f"MERGE (p:Pattern {{id: {lit(m.get('id'))}}}) SET p.family = {lit(m.get('family'))} "
                   f"MERGE (s)-[m:MATCHES]->(p) SET m.score = {lit(m.get('score'))}, "
                   f"m.confidence = {lit(m.get('confidence'))};")
        arch = info["archetype"]
        if isinstance(arch, dict) and arch.get("id"):
            yield (f"MATCH (s:Session {{id: {sid}}}) MERGE (a:Archetype {{id: {lit(arch['id'])}}}) "
                   f"MERGE (s)-[:IN]->(a);")
        if info["campaign"]:
            yield (f"MATCH (s:Session {{id: {sid}}}) MERGE (k:Campaign {{id: {lit(info['campaign'])}}}) "
                   f"MERGE (s)-[:PART_OF]->(k);")
    for camp in campaigns:
        kid = lit(camp.get("id"))
        yield f"MERGE (k:Campaign {{id: {kid}}}) SET k.first_seen = {lit(camp.get('first_seen'))};"
        chain = camp.get("kill_chain") or {}
        for i, ev in enumerate(chain.get("events") or ()):
            # Events have no id of their own in the report: campaign, position and time make one.
            eid = lit(f"{camp.get('id')}#{i}@{ev.get('ts')}")
            yield (f"MATCH (k:Campaign {{id: {kid}}}) "
                   f"MERGE (e:Event {{id: {eid}}}) SET e.source = {lit(ev.get('source'))}, "
                   f"e.stage = {lit(ev.get('stage'))}, e.what = {lit(ev.get('what'))} "
                   f"MERGE (k)-[g:STAGE]->(e) SET g.ts = {lit(ev.get('ts'))}, g.join = {lit(ev.get('join'))}, "
                   f"g.confidence = {lit(ev.get('confidence'))};")


def to_cypher(aggs: Iterable["SessionAgg"], extra: dict[str, dict] | None = None,
              report: dict | None = None) -> str:
    """Neo4j import script. `extra` maps session_id -> properties (e.g. anomaly info); the
    Pattern, Archetype, Campaign and Event nodes come from `report` (webprint graph --report)."""
    return "\n".join(iter_cypher(aggs, extra, report)) + "\n"
