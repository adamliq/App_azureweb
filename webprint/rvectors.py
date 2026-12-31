"""Reaction-to-failures vectors (DESIGN.md 30; design 7.1-7.2): hand-built request streams for
every behaviour scenario of xmetrics' reaction state and react.evaluate, plus seeded random
ones. Requests are compact rows over ``FIELDS``; payloads appear only as shape hashes
(``pshape``, ``penc``) and payload flag bits, never as text.

``expected(stream)`` runs one through ``SessionAcc`` and returns the aggregate's
``xm["react"]`` and the session's ``react`` block. jsexport writes them into
generated/react_vectors.json for the JS twin (splunk/ui/test/react.test.mjs, stage B);
tests/test_react.py asserts the behaviour on the same streams.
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

FIELDS = ("ts", "host", "method", "route", "status", "latency_ms", "query_keys", "flags", "waf",
          "ua_family", "ja4", "category", "pshape", "penc", "error_source")
T0 = 1_765_670_400.0
SQLI = FLAG_BIT["payload:sqli"]
XSS = FLAG_BIT["payload:xss"]
TRAV = FLAG_BIT["payload:traversal"]
WRITE = FLAG_BIT["write"]
WAF_ONLY = FLAG_BIT["waf_only"]
HOST = "www.contoso.test"


def waf(blocked=True, rule="942100", group="SQLI") -> dict:
    return {"rules": [rule], "groups": [group], "actions": ["block" if blocked else "log"],
            "final_action": "block" if blocked else "log", "mode": "prevention",
            "blocked": blocked, "matched": True, "bot": "", "challenge": "", "custom": [],
            "match_vars": []}


def req(ts, route="/", status=200, *, method="GET", lat=40.0, qk=(), flags=0, w=None,
        ua="python-requests", ja4="", cat="afd", ps=0, pe=0, es="", host=HOST) -> list:
    return [ts, host, method, route, status, lat, list(qk), flags, w, ua, ja4, cat, ps, pe, es]


def blocked(ts, route, ps, pe, *, flags=SQLI, rule="942100", group="SQLI", lat=4.0, qk=("id",),
            method="GET", **kw) -> list:
    return req(ts, route, 403, flags=flags, w=waf(True, rule, group), lat=lat, qk=qk, ps=ps,
               pe=pe, method=method, **kw)


def web_request(row: list, i: int) -> WebRequest:
    d = dict(zip(FIELDS, row))
    d["query_keys"] = tuple(d["query_keys"])
    w = d["waf"]
    if w is not None:
        d["waf"] = WafVerdict(**{k: tuple(v) if isinstance(v, list) else v for k, v in w.items()})
    d["path"] = d["route"]
    d["id"] = f"v{i}"
    d["latency_ms"] = d.pop("latency_ms")
    d["error_source"] = d.pop("error_source")
    return WebRequest(**d)


def _gamma_pause(rng: random.Random) -> float:
    return min(9.6, 1.1 + rng.gammavariate(2.0, 1.3))


def planner(seed: int = 1, *, think=None, identical=False, ua="python-requests",
            ok_gap=(0.3, 0.9), routes=3, follows=True) -> list:
    """A planner loop: sub-second successes, a pause after each block, a new shape on each
    attempt (every third a re-encoding), 400s followed by an added parameter."""
    rng = random.Random(seed)
    think = think or _gamma_pause
    rows, t = [], T0
    for i in range(12):                                  # recon: fast, mostly 2xx
        rows.append(req(t, f"/r{i}", 200, ua=ua))
        t += rng.uniform(*ok_gap)
    shape = 1000 * seed
    for k in range(routes):
        route = f"/app/page{k}.aspx"
        ps, pe = shape + 10 * k, 50000 + 10 * k
        for a in range(5):
            rows.append(blocked(t, route, ps, pe, ua=ua))
            t += 0.004 + think(rng)
            if identical:
                continue
            if a % 3 == 2:
                pe += 1                                  # a re-encoding of the same shape
            else:
                ps, pe = ps + 1, pe + 7                  # a new shape
        rows.append(req(t, route, 200, qk=("id",), ua=ua, flags=SQLI, ps=ps + 99, pe=pe + 99))
        t += rng.uniform(*ok_gap)
        rows.append(req(t, f"/ok{k}", 200, ua=ua))
        t += rng.uniform(*ok_gap)
    if follows:
        for k in range(3):
            route = f"/api/export{k}"
            rows.append(req(t, route, 400, qk=("q",), ua=ua))
            t += 0.05 + think(rng)
            rows.append(req(t, route, 200, qk=("format", "q"), ua=ua))
            t += rng.uniform(*ok_gap)
            rows.append(req(t, f"/fine{k}", 200, ua=ua))
            t += rng.uniform(*ok_gap)
    return rows


def every_request_sleep(sleep, seed=3, n=40) -> list:
    """A tool that sleeps the same way after every request (blocked or not), on a fixed
    payload list on one route."""
    rng = random.Random(seed)
    rows, t = [], T0
    for i in range(n):
        if i % 2:
            rows.append(blocked(t, "/search", 7000 + i, 9000 + i))
        else:
            rows.append(req(t, f"/p{i}", 200))
        t += 0.004 + sleep(rng)
    return rows


def outcome_blind_cadence(fail=(0.65, 1.65), ok=(0.45, 1.45), seed=11, n=80) -> list:
    """A flood-like tool with a ~1 s cadence that ignores the outcome (R-a): most successes
    are followed in under a second and the failures only slightly slower, so the old
    sub-second-share test alone saw a contrast; the gap between the two sub-second shares is
    small, so the pause signal must not fire."""
    rng = random.Random(seed)
    rows, t = [], T0
    for i in range(n):
        if i % 2:
            rows.append(blocked(t, "/search", 7100 + i, 9100 + i))
            t += 0.004 + rng.uniform(*fail)
        else:
            rows.append(req(t, f"/q{i}", 200))
            t += 0.04 + rng.uniform(*ok)
    return rows


def crawl_then_sleep(sleep, seed=1, recon=20, attack=40, ok_share=0.2) -> list:
    """A fast crawl of 2xx at machine speed, then an attack phase with the same outcome-blind
    sleep after every request, blocked or not: the fast successes come from the crawl, the
    attack phase pauses alike after both outcomes, so the pause signal must not fire."""
    rng = random.Random(seed)
    rows, t = [], T0
    for i in range(recon):
        rows.append(req(t, f"/r{i}", 200))
        t += rng.uniform(0.1, 0.6)
    for i in range(attack):
        if rng.random() < ok_share:
            rows.append(req(t, f"/a{i}", 200))
        else:
            rows.append(blocked(t, f"/app/p{i % 4}.aspx", 7000 + i, 9000 + i))
        t += 0.004 + sleep(rng)
    return rows


def subresource_crawler(seed=1, n=50, block_p=0.5) -> list:
    """A crawler that sleeps uniform(1, 3) s per page and fetches one sub-resource right after
    each 200 page (not after a blocked one): half the successes are answered fast for a reason
    that has nothing to do with failures, so the pause signal must not fire."""
    rng = random.Random(seed)
    rows, t = [], T0
    for i in range(n):
        if rng.random() < block_p:
            rows.append(blocked(t, f"/app/p{i % 5}.aspx", 7000 + i, 9000 + i))
            t += 0.004
        else:
            rows.append(req(t, f"/page{i}", 200))
            t += 0.04 + rng.uniform(0.05, 0.3)
            rows.append(req(t, f"/static/a{i}.js", 200))
            t += 0.04
        t += rng.uniform(1, 3)
    return rows


def _payload_list() -> list[str]:
    """Six SQL-injection-like values of distinct shapes, built from fragments at run time."""
    q = chr(39)
    return ["1" + q + " o" + "r 1=1", "1" + q + ") an" + "d x(5)", "1" + q + ";" + "-" + "-",
            "1" + q + " un" + "ion se" + "lect 1,2", "(" + q + "a" + q + ")=" + q + "a",
            "1 an" + "d 1=2"]


def cachebuster_replay(pause=None, seed=8) -> list:
    """A script replaying one payload list on four routes, every request carrying a random
    8-character cache-buster; with `pause`, a uniform sleep after each block (its successes
    stay fast). Shapes come from route.payload_shape3 over the real (runtime-built) query."""
    from urllib.parse import quote

    from .route import payload_shape3
    rng = random.Random(seed)
    alnum = "abcdefghijklmnopqrstuvwxyz0123456789"
    rows, t = [], T0
    for i in range(12):
        rows.append(req(t, f"/r{i}", 200))
        t += rng.uniform(0.2, 0.6)
    for rt in range(4):
        route = f"/app/page{rt}.aspx"
        for p in _payload_list():
            cb = "".join(rng.choice(alnum) for _ in range(8))
            ps, pe, _ = payload_shape3(route, "id=" + quote(p, safe="") + "&cb=" + cb)
            rows.append(blocked(t, route, ps, pe, qk=("cb", "id")))
            t += 0.004 + (rng.uniform(*pause) if pause else 0.3)
        for k in range(2):
            rows.append(req(t, f"/ok{rt}{k}", 200))
            t += rng.uniform(0.2, 0.6)
    return rows


def _hand() -> list[dict]:
    S = []

    def add(name, rows, cfg=None, kind="ip", peers=(), expect=None):
        S.append({"name": name, "cfg": cfg or {},
                  "view": [kind, f"{kind}:203.0.113.9", "203.0.113.9", list(peers)],
                  "requests": rows, "expect": expect or {}})

    t = T0
    add("planner", planner(1), expect={"family": "fired", "think": "fired",
                                       "rephrase": "fired", "follow": "fired"})
    add("planner_human_pauses", planner(2, think=lambda r: r.uniform(25, 70)),
        expect={"think": "contra", "family": "contra"})
    add("planner_identical_retries", planner(4, identical=True),
        expect={"rephrase": "not_fired", "retries_excluded": True})
    add("fixed_sleep", every_request_sleep(lambda r: 3.0), expect={"think": "contra:fixed"})
    add("jittered_sleep_every_request", every_request_sleep(lambda r: r.uniform(1, 10)),
        expect={"think": "band"})
    add("outcome_blind_cadence", outcome_blind_cadence(),
        expect={"think": "band:pauses_after_successes"})
    add("crawl_then_sleep_1_3", crawl_then_sleep(lambda r: r.uniform(1, 3)),
        expect={"think": "band:pauses_after_successes"})
    add("crawl_then_sleep_2_8", crawl_then_sleep(lambda r: r.uniform(2, 8), seed=2),
        expect={"think": "band"})
    add("subresource_crawler", subresource_crawler(),
        expect={"think": "band:pauses_after_successes"})
    add("sub_second", every_request_sleep(lambda r: r.uniform(0.05, 0.6)),
        expect={"think": "contra:script"})
    add("human", every_request_sleep(lambda r: r.uniform(15, 90)),
        expect={"think": "contra:human"})
    # backoff: identical retries 1, 2, 4, 8, 16 s (+-20%), so no samples at all
    rng = random.Random(5)
    rows, x = [req(t + i * 0.5, f"/w{i}") for i in range(10)], t + 6
    for run in range(3):
        g = 1.0
        for k in range(6):
            rows.append(req(x, "/api/v2/orders/sync", 403, qk=("ts",), ps=11, pe=12))
            x += g * rng.uniform(0.8, 1.2)
            g *= 2
        x += 30
    add("backoff_identical", rows, expect={"think": "missing", "retries_excluded": True})
    # backoff with a changing value (a new shape each time): samples, but backoff vetoes
    rows, x = [req(t + i * 0.5, f"/w{i}") for i in range(10)], t + 6
    for run in range(3):
        g = 1.0
        for k in range(6):
            rows.append(req(x, "/api/v2/orders/sync", 403, qk=("ts",), ps=100 + run * 10 + k,
                            pe=500 + run * 10 + k))
            x += g * rng.uniform(0.92, 1.08)
            g *= 2
        x += 30
    add("backoff_mutated", rows, expect={"think": "contra:backoff"})
    # 6 requests in flight at once
    rows = []
    for i in range(30):
        rows.append(req(t + i * 0.1, f"/c{i}", 403 if i % 2 else 200, lat=900.0))
    add("concurrent", rows, expect={"think": "missing:concurrent"})
    # 1 s timestamps
    rows = [req(t + 3 * i, f"/s{i}", 403 if i % 2 else 200) for i in range(30)]
    add("coarse_1s", rows, expect={"think": "missing:coarse_ts"})
    # no latency on the failures: noted, still assessed
    rows, x = [], t + 0.123
    for i in range(30):
        rows.append(req(x, f"/n{i}", 403 if i % 2 else 200, lat=0.0))
        x += 3.0 + (i % 4) * 0.9 if i % 2 else 0.3
    add("no_latency", rows, expect={"no_latency": True})
    # 2 s latency on the failures
    rows, x = [], t + 0.123
    for i in range(30):
        rows.append(req(x, f"/l{i}", 404 if i % 2 else 200, lat=2000.0 if i % 2 else 40.0))
        x += 5.0 if i % 2 else 0.3
    add("latency_ambiguous", rows, expect={"think": "missing:latency_ambiguous"})
    # a fuzzer: one payload list replayed over routes
    rows, x = [], t + 0.5
    for rt in range(4):
        for p in range(6):
            rows.append(blocked(x, f"/f{rt}", 3000 + p, 4000 + p))
            x += 0.3
    add("fuzzer_replay", rows, expect={"rephrase": "contra:replay"})
    # the same payload list with a random cache-buster on every request (review F1), and a
    # pause after each block: real shapes, so the nonce must not make each request new
    for name, pause in (("fuzzer_replay_cachebuster", None),
                        ("fuzzer_replay_cachebuster_pauses", (1.5, 5.0))):
        add(name, cachebuster_replay(pause), expect={"rephrase": "contra:replay"}
            if pause is None else {"rephrase": "contra:replay", "family": "contra"})
    # re-encodings only (same shape, new raw form)
    rows, x = [], t + 0.5
    for rt in range(3):
        for p in range(5):
            rows.append(blocked(x, f"/e{rt}", 5000 + rt, 6000 + rt * 10 + p))
            x += 3.0
    add("reencoding_only", rows, expect={"rephrase": "not_fired", "reencoded": True})
    # redacted before ingestion: query keys, no shape; with and without a WAF rule shift
    rows, x = [], t + 0.5
    for rt in range(3):
        for p in range(5):
            rows.append(blocked(x, f"/r{rt}", 0, 0))
            x += 3.0
    add("pre_redacted", rows, expect={"rephrase": "missing:pre_redacted"})
    rows, x = [], t + 0.5
    for rt in range(3):
        for p in range(5):
            rows.append(blocked(x, f"/r{rt}", 0, 0, rule=f"9421{rt}{p}"))
            x += 3.0
    add("pre_redacted_rule_shift", rows, expect={"rephrase": "fired", "basis": "waf_rule_shift"})
    # parameter mining after successes
    rows, x = [], t + 0.5
    for i in range(16):
        rows.append(req(x, "/api/items", 200, qk=tuple(f"n{i}_{j}" for j in range(5))))
        x += 0.4
    rows.append(req(x, "/api/items", 400, qk=("a",)))
    rows.append(req(x + 3, "/api/items", 200, qk=("a", "b")))
    add("param_mining", rows, expect={"follow": "contra:mining"})
    # 400s on writes without a query (body fields are redacted)
    rows, x = [], t + 0.5
    for i in range(6):
        rows.append(req(x, "/api/orders", 400, method="POST", flags=WRITE))
        rows.append(req(x + 3, "/api/orders", 201, method="POST", flags=WRITE))
        x += 6
    rows += [req(x + i, f"/z{i}") for i in range(6)]
    add("body_only", rows, expect={"follow": "missing:body_only"})
    rows = [req(t + i * 2, f"/nf{i}", 404) for i in range(20)]
    add("only_404", rows, expect={"follow": "missing:no_shape_errors"})
    # superset rule: names replaced, not added
    rows, x = [], t + 0.5
    for k in range(4):
        rows.append(req(x, f"/x{k}", 400, qk=("a",)))
        rows.append(req(x + 3, f"/x{k}", 200, qk=("b",)))
        x += 6
    rows += [req(x + i, f"/y{i}") for i in range(4)]
    add("follow_not_superset", rows, expect={"follow": "not_fired"})
    # 401 and failed logins are not pooled
    rows, x = [], t + 0.5
    for i in range(20):
        rows.append(req(x, "/secure", 401))
        x += 3.0
        rows.append(req(x, f"/o{i}", 200))
        x += 0.3
    add("only_401", rows, expect={"think": "missing:few_failures"})
    # several browsers behind one address
    pl = planner(6)
    for i, r in enumerate(pl):
        r[9] = ("Chrome", "Firefox", "Safari")[i % 3]
    add("multi_client", pl, expect={"family": "not_fired", "reason": "multi_client"})
    add("origin_session", planner(7), kind="origin",
        expect={"family": "not_assessed", "reason": "shared_identity"})
    add("too_short", [req(t + i, f"/s{i}") for i in range(5)],
        expect={"family": "not_assessed", "reason": "not_assessable"})
    # a WAF false positive on a name (no attack marker), retyped on two forms: not counted
    rows, x = [], t + 0.5
    for k in range(6):
        rows.append(req(x, f"/form{k % 2}", 403, method="POST", flags=WRITE, qk=("name",),
                        w=waf(True, "942110", "SQLI"), ps=20 + k, pe=40 + k))
        x += 4.0
        rows.append(req(x, f"/form{k % 2}", 200, method="POST", flags=WRITE, qk=("name",),
                        ps=60 + k, pe=80 + k))
        x += 0.5
    add("waf_false_positive_name", rows, expect={"after_block": 0})
    return S


def _seeded(seed: int, n: int) -> list[dict]:
    rng = random.Random(seed)
    out = []
    for i in range(n):
        rows, t = [], T0
        for k in range(rng.randint(12, 60)):
            st = rng.choice((200, 200, 200, 403, 404, 400, 401, 500, 429))
            fl = rng.choice((0, 0, SQLI, XSS, TRAV | WAF_ONLY))
            w = waf(rng.random() < 0.7, rng.choice(("942100", "941100", "930100")),
                    rng.choice(("SQLI", "XSS", "LFI"))) if st == 403 and rng.random() < 0.6 else None
            rows.append(req(t, rng.choice(("/a", "/b", "/c/{id}", "/d")), st,
                            method=rng.choice(("GET", "POST")),
                            lat=rng.choice((0.0, 3.0, 40.0, 700.0)),
                            qk=tuple(sorted(rng.sample(("a", "b", "c", "d", "e"), rng.randint(0, 3)))),
                            flags=fl, w=w, ps=rng.choice((0, 1, 2, 3, 4, 5)),
                            pe=rng.choice((0, 7, 8, 9)),
                            es=rng.choice(("", "", "validate-parameters"))))
            t += rng.choice((0.0, 0.2, 0.9, 2.5, 6.0, 15.0, 70.0, -1.0))
        out.append({"name": f"seeded_{seed}_{i}", "cfg": {},
                    "view": ["ip", "ip:198.51.100.9", "198.51.100.9", []],
                    "requests": rows, "expect": {}})
    return out


def streams() -> list[dict]:
    return _hand() + _seeded(29, 24)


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
    met = metrics(agg, cfg)
    return {**s, "xm_react": (agg.xm or {}).get("react"),
            "react": met.get("react") if met else None}


def shape_cases() -> list[dict]:
    """route.payload_shape parity inputs (design 7.2): re-encodings, parameter order, '+' and
    %20, %25 double encoding, invalid escapes, non-ASCII, the 32 / 128 / 512 truncation edges,
    SQL comments, path markers and already redacted values. Built from fragments at run time
    (no literal attack payload in the source)."""
    from urllib.parse import quote

    from .route import PAYLOAD_EXEMPLAR
    q1 = chr(39)
    cases = [("/p", ""), ("/p", "-"), ("/p", "a=1&b=2"), ("/p", "b=2&a=1"), ("/p", "id=1" + q1),
             ("/p", "id=1%27"), ("/p", "id=1%2527"), ("/p", "q=a+b"), ("/p", "q=a%20b"),
             ("/p", "q=A%2fB"), ("/p", "q=A%2FB"), ("/p", "q=%zz%2"), ("/p", "q=caf\u00e9"),
             ("/p", "q=\U0001F600x"), ("/p", "Q%20K=v&q+k=w"), ("/p", "q=x/" + "**/y"),
             ("/p", "q=x/" + "*a*/y/" + "*"), ("/p", "a&b"), ("/p", "a=&=b"), ("/p", "&&"),
             ("/p", "k\u00c9y=1"), ("/p", "k" * 40 + "=1"), ("/p", "x=\t\n\v z"),
             ("/p", "q=1" + q1 + " OR 2=2"), ("", "a=1"), ("/a/" + "..%2f" * 3 + "x", ""),
             ("/a/" + "..%2f" * 3 + "x", "a=1"), ("/p", "q=" + "9" * 127 + "Z" + "z"),
             ("/p", "q=" + "a" * 128 + "%41"), ("/p", "q=" + "b" * 505 + "&r=" + "c" * 20),
             ("/p", "q=" + "d" * 600), ("/p", "&".join(f"k{i:02d}=v{i}" for i in range(20))),
             ("/p", "&".join(f"k{19 - i:02d}=v" + q1 * i for i in range(20))),
             ("/p", "q=%F0%9F%98%80"), ("/p", "q=%C3%28"), ("/p", "q=\ud800x")]
    for k in sorted(PAYLOAD_EXEMPLAR):
        cases.append(("/p", "q=" + quote(PAYLOAD_EXEMPLAR[k], safe="")))
    ex = "".join(PAYLOAD_EXEMPLAR[k] for k in sorted(PAYLOAD_EXEMPLAR)[:2])
    cases.append(("/p", "q=" + quote(ex, safe="") + "&r="))
    cases.append(("/p", "q=" + quote(ex, safe="") + "&r=1"))
    # opaque tokens (review F1): cache-busters, ids, timestamps, mixed runs inside a value
    for v in ("x7k2m9pq", "abcdefgh", "12345678", "1699999999123", "3f2a-9c1d-11ee-8b4f",
              "2026-01-01T10:00:00", "Ab12", "abc", "1234567", "a.b", "........", "x7k2m9p%71",
              "0x41" + q1 + "z", "%41b1", "ab%2712", "a\x01b\x02c\x03"):
        cases.append(("/p", "id=1%27&cb=" + v))
    return [{"path": p, "rawq": q} for p, q in cases]
    return [{"path": p, "rawq": q} for p, q in cases]
