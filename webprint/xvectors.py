"""Metric-stream vectors for the execution-metric twins (DESIGN.md 13.14, classification H.1).

``metric_streams(seed)`` gives hand-built request streams for every edge case of xmetrics.XAcc
and seeded random ones; ``expected(stream)`` runs one through ``SessionAcc`` and returns the
aggregate's ``xm`` and ``xmetrics.metrics``. jsexport writes both into
generated/classify_vectors.json ("metric_streams"), and splunk/ui/test/classify.test.mjs feeds
the same requests through the JS SessionAcc. Requests are compact rows over ``FIELDS``.
"""
from __future__ import annotations

import random

from .aggregate import SessionAcc
from .config import Config
from .parser import WebRequest
from .route import FLAG_BIT
from .sessionize import View
from .waf import WafVerdict
from .xmetrics import metrics

FIELDS = ("ts", "host", "method", "route", "status", "latency_ms", "referer_host", "ja4",
          "query_keys", "flags", "waf", "ua_family", "category")
T0 = 1_765_670_400.0
_DBL = FLAG_BIT["double_encoded"]
_STATIC = FLAG_BIT["static"]
_WAF_ONLY = FLAG_BIT["waf_only"]
ROUTE_FAMILY_CASES = ("/", "/a/{id}/b", "/admin/login.php", "/{id}", "/api/v1/users/{guid}",
                      "/a/b/c/", "noslash", "/x/{hex}/{id}", "/static/app.js", "")


def waf(blocked=False, matched=False, challenge="", bot="") -> dict:
    hit = blocked or matched
    return {"rules": ["942100"] if hit else [], "groups": ["SQLI"] if hit else [],
            "actions": ["block"] if blocked else (["log"] if matched else []),
            "final_action": "block" if blocked else ("log" if matched else ""),
            "mode": "prevention", "blocked": blocked, "matched": hit, "bot": bot,
            "challenge": challenge, "custom": [], "match_vars": []}


def req(ts, route="/", status=200, host="www.contoso.test", method="GET", lat=0.0, ref="",
        ja4="", qk=(), flags=0, w=None, ua="Chrome", cat="afd") -> list:
    return [ts, host, method, route, status, lat, ref, ja4, list(qk), flags, w, ua, cat]


def _hand() -> list[dict]:
    S = []

    def add(name, rows, cfg=None, kind="ip", peers=()):
        S.append({"name": name, "cfg": cfg or {}, "view": [kind, f"{kind}:203.0.113.9", "203.0.113.9",
                                                         list(peers)], "requests": rows})

    t = T0
    add("out_of_order", [req(t), req(t + 5), req(t + 3), req(t + 9), req(t + 8.5), req(t + 20)])
    add("equal_second_1s", [req(t + i // 3, f"/p{i}") for i in range(12)])
    add("latency_zero", [req(t + i, "/a", lat=0.0) for i in range(12)])
    add("heap_end_equals_ts", [req(t + i, "/a", lat=1000.0) for i in range(12)])
    # a latency above LAT_MAX_MS is not measured and never holds an in-flight slot
    add("latency_above_max", [req(t, "/a", lat=1e12)]
        + [req(t + 10 * i, f"/p{i}", lat=50.0) for i in range(1, 40)])
    add("heap_at_cap", [req(t + i * 0.01, f"/r{i}", lat=5000.0) for i in range(12)],
        cfg={"conc_cap": 4})
    add("deque_at_cap", [req(t + i * 0.1, f"/r{i}") for i in range(20)],
        cfg={"rate_deque_cap": 8})
    add("gap_at_pause_and_idle", [req(t), req(t + 30.0), req(t + 330.0), req(t + 331.0),
                                  req(t + 631.0)])
    cum = [sum(1 + j % 3 for j in range(i)) for i in range(11)]
    add("nine_gaps_cv_null", [req(t + c) for c in cum[:10]])
    add("ten_gaps_cv", [req(t + c) for c in cum])
    add("mean_zero", [req(t, f"/z{i}") for i in range(12)])
    ws, x = [], t
    for i in range(14):
        x += 1e6 if i % 2 else 1e-3
        ws.append(req(x, "/w"))
    add("welford_mixed_scales", ws)
    # TV with 4 reactions to a 403 (below rca_min) against 5
    for n in (4, 5):
        rows, x = [], t
        for i in range(n):
            rows += [req(x, "/ok"), req(x + 1, "/ok2"), req(x + 2, "/deny", 403)]
            x += 3
        add(f"tv_n{n}", rows)
    add("rca_fixed_tie", [req(t + i, "/d" if i % 2 else "/e", 403 if i % 2 else 500) for i in range(24)])
    add("pause_beats_retry", [req(t, "/a", 403), req(t + 40, "/a", 403), req(t + 41, "/a", 403),
                              req(t + 100, "/a", 403)])
    add("retry_mutate_sibling_jump", [
        req(t, "/a/{id}/b", 403, qk=("q",)), req(t + 1, "/a/{id}/b", 403, qk=("q",)),
        req(t + 2, "/a/{id}/b", 403, qk=("q", "x")), req(t + 3, "/a/{id}/b", 403, method="POST"),
        req(t + 4, "/a/{id}/b", 403, flags=_DBL), req(t + 5, "/a/{id}/c", 404),
        req(t + 6, "/z", 404), req(t + 7, "/z", 404, host="api.contoso.test")])
    rows = [req(t + i, f"/f{i}/x", 404) for i in range(8)]
    rows += [req(t + 8 + i, f"/f{i}/y", 200) for i in range(8)]
    add("recovery_ring_overflow", rows)
    add("recovery_two_classes", [req(t, "/app/a", 403), req(t + 1, "/app/b", 200),
                                 req(t + 2, "/app/c", 500), req(t + 3, "/app/c", 200),
                                 req(t + 4, "/x/y", 404), req(t + 30, "/x/z", 200),
                                 req(t + 31, "/q", 403)])
    add("limit_abandon", [req(t + i) for i in range(5)] + [req(t + 5, "/a", 429)])
    add("limit_pause", [req(t + i) for i in range(5)] + [req(t + 5, "/a", 429), req(t + 90, "/a"),
                                                        req(t + 91, "/b")])
    add("limit_slow", [req(t + i * 0.5) for i in range(20)] + [req(t + 10, "/a", 429)]
        + [req(t + 30 + i * 20.0, f"/s{i}") for i in range(6)])
    add("limit_persist", [req(t + i) for i in range(5)]
        + [req(t + 5 + i, "/a", 429, qk=("k",) if i % 2 else ()) for i in range(8)])
    add("limit_challenge_pass", [req(t + i) for i in range(5)]
        + [req(t + 5, "/a", 200, w=waf(challenge="issued")), req(t + 6, "/a", 200, w=waf(challenge="pass")),
           req(t + 7, "/b")])
    add("limit_block_continue", [req(t + i, f"/c{i}") for i in range(5)]
        + [req(t + 5, "/a", 403, w=waf(blocked=True))] + [req(t + 6 + i, f"/n{i}") for i in range(6)])
    add("bursts", [req(t + i * 0.2) for i in range(8)] + [req(t + 10 + i * 0.5) for i in range(4)]
        + [req(t + 20 + i * 0.1) for i in range(7)])
    add("statics_skipped", [req(t + i, "/s.css", flags=_STATIC) if i % 2 else req(t + i, f"/p{i}")
                            for i in range(14)])
    add("waf_only_status_unknown", [req(t + i, "/w", 0, flags=_WAF_ONLY, w=waf(matched=True))
                                    for i in range(12)])
    add("referer_and_ja4", [req(t + i, f"/r{i}", ref="WWW.contoso.test" if i % 3 else "evil.test",
                                ja4="t13d1516h2_8daaf6152771" if i % 2 else "") for i in range(12)])
    add("params_cap", [req(t + i, f"/p{i % 3}", qk=tuple(f"k{i}_{j}" for j in range(4)))
                       for i in range(80)])
    add("browser_inconsistent", [req(t + i, f"/b{i}", ua="Chrome") for i in range(22)],
        peers=("key:sub1", "user:alice", "ip:1.2.3.4"))
    add("empty_static_only", [req(t + i, "/s.css", flags=_STATIC) for i in range(4)])
    add("new_routes_window", [req(t + i * 2, f"/n{i}") for i in range(40)], cfg={"rate_deque_cap": 16})
    return S


def _random(rnd: random.Random, n: int) -> list[dict]:
    S = []
    routes = ("/", "/a/{id}/b", "/a/{id}/c", "/admin/login.php", "/admin/x.php", "/api/v1/{guid}",
              "/api/v1/list", "/.env", "/s.css", "/z")
    for i in range(n):
        cfg = {}
        if rnd.random() < 0.3:
            cfg["rate_deque_cap"] = rnd.choice((2, 4, 8, 4096))
        if rnd.random() < 0.3:
            cfg["conc_cap"] = rnd.choice((1, 2, 3, 64))
        if rnd.random() < 0.3:
            cfg["recover_k"] = rnd.choice((1, 2, 5))
        if rnd.random() < 0.3:
            cfg["rca_min"] = rnd.choice((1, 2, 5))
        if rnd.random() < 0.2:
            cfg["burst_min"] = rnd.choice((1, 2, 5))
        if rnd.random() < 0.2:
            cfg["pause_s"] = rnd.choice((2.0, 30.0))
        coarse = rnd.random() < 0.3
        t = T0 + rnd.randint(0, 3600)
        rows = []
        for _ in range(rnd.randint(1, 45)):
            g = rnd.choice((0.0, 0.05, 0.3, 1.0, 2.5, 7.0, 31.0, 400.0))
            if coarse:
                g = float(int(g))
            t2 = t + g
            if rnd.random() < 0.05:
                t2 = t - rnd.choice((1.0, 0.5))           # out of order
            else:
                t = t2
            st = rnd.choice((200, 200, 200, 302, 401, 403, 404, 404, 429, 500, 0))
            w = None
            u = rnd.random()
            if u < 0.08:
                w = waf(blocked=True)
                st = 403
            elif u < 0.12:
                w = waf(matched=True)
            elif u < 0.15:
                w = waf(challenge=rnd.choice(("issued", "pass")))
            route = rnd.choice(routes)
            flags = 0
            if route == "/s.css":
                flags |= _STATIC
            if rnd.random() < 0.05:
                flags |= _DBL
            rows.append(req(t2, route, st, host=rnd.choice(("www.contoso.test", "api.contoso.test")),
                            method=rnd.choice(("GET", "GET", "POST")),
                            lat=rnd.choice((0.0, 12.0, 250.0, 3000.0)) if rnd.random() < 0.8 else 0.0,
                            ref=rnd.choice(("", "", "www.contoso.test", "x.test")),
                            ja4=rnd.choice(("", "t13d1516h2_8daaf6152771")),
                            qk=rnd.choice(((), ("q",), ("q", "id"), ("id",))), flags=flags, w=w,
                            ua=rnd.choice(("Chrome", "python-requests", "curl"))))
        S.append({"name": f"random_{i}", "cfg": cfg,
                  "view": ["ip", f"ip:198.51.100.{i % 250}", f"198.51.100.{i % 250}", []],
                  "requests": rows})
    return S


def metric_streams(seed: int = 31, n_random: int = 200) -> list[dict]:
    return _hand() + _random(random.Random(seed), n_random)


def web_request(row: list, i: int) -> WebRequest:
    d = dict(zip(FIELDS, row))
    d["query_keys"] = tuple(d["query_keys"])
    w = d["waf"]
    if w is not None:
        d["waf"] = WafVerdict(**{k: tuple(v) if isinstance(v, list) else v for k, v in w.items()})
    d["path"] = d["route"]
    d["id"] = f"v{i}"
    return WebRequest(**d)


def run_stream(s: dict):
    cfg = Config(**s["cfg"])
    kind, entity, display, peers = s["view"]
    v = View(kind, entity, display, peers=tuple(peers))
    rows = s["requests"]
    acc = SessionAcc(v, rows[0][0], cfg)
    for i, row in enumerate(rows):
        acc.add(web_request(row, i), v)
    return acc.finish(), cfg


def expected(s: dict) -> dict:
    agg, cfg = run_stream(s)
    return {**s, "xm": agg.xm, "metrics": metrics(agg, cfg)}
