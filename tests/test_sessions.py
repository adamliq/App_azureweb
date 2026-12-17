"""correlate.py, sessionize.py, aggregate.py and baseline.py (DESIGN.md sections 6.1, 7, 8, 9).

Unit tests per join, entity rule, window, cap and profile rule; equivalence tests that prove
the fast forms (streaming Correlator, Sessionizer/StreamingSessionizer, SessionAcc's deque
windows and Welford statistics, the scale forms of the cross-session marks, the compact
Profile, FirstUse) give the reference answer on synthetic data; and an end-to-end run of
parser + correlate + sessionize + aggregate over a slice of the synthetic estate and over the
user's sample. `WEBPRINT_BENCH=1 pytest -s -k bench` prints the SessionAcc.add throughput.
"""
from __future__ import annotations

import json
import math
import os
import random
import statistics
import sys
import time
from collections import Counter
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent))
import _parser_standins

_parser_standins.install()

from webprint.aggregate import (
    OTHER,
    BlockIndex,
    NetGroupFilter,
    SessionAgg,
    acc_factory,
    agg_group,
    aggregate,
    distributed_marks,
    drop_benign_nets,
    interval_timing,
    iter_aggs,
    mark_distributed,
    mark_waf_then_success,
    max_count_in_window,
    max_distinct_in_window,
    projections,
    thin_net,
    to_aggs,
    waf_blocks,
    write_aggs,
)
from webprint.baseline import FirstUse, ProfileStore
from webprint.config import Config
from webprint.correlate import (
    BFact,
    Correlator,
    Patch,
    b_fact,
    correlate,
    join_b_group,
    join_key,
    premark,
)
from webprint.parser import WebRequest, items_from_records, iter_records
from webprint.route import FLAG_BIT
from webprint.sessionize import (
    Session,
    Sessionizer,
    StreamingSessionizer,
    session_id,
    sessionize,
    views,
)
from webprint.waf import WafHit

FIXTURES = Path(__file__).parent / "fixtures"
T0 = 1_765_670_400.0          # 2025-12-14T00:00:00Z
AFD_EGRESS = "147.243.10.20"
VIP = "20.50.10.10"


def cfg_(**kw) -> Config:
    base = dict(apim_vips=[VIP + "/32"], min_events_ip=1)
    base.update(kw)
    return Config(**base)


def req(**kw) -> WebRequest:
    d = dict(id=f"afd|ref{kw.get('ts', T0)}", category="afd", ts=T0, resource="contoso-fd",
             host="www.contoso.test", method="GET", path="/", route="/", status=200,
             ua="Mozilla/5.0", ua_family="Chrome", client_ip="198.51.100.7",
             socket_ip="198.51.100.7")
    d.update(kw)
    return WebRequest(**d)


def hit(**kw) -> WafHit:
    d = dict(id="waf|r1|Microsoft_DefaultRuleSet-2.1-SQLI-942100|block", ts=T0, tracking_ref="r1",
             resource="contoso-fd", policy="shop-waf", mode="prevention",
             rule="Microsoft_DefaultRuleSet-2.1-SQLI-942100", ruleset="DRS", version="2.1",
             group="SQLI", rule_id="942100", action="block", host="www.contoso.test",
             path="/search", query_keys=("q",), client_ip="198.51.100.7",
             socket_ip="198.51.100.7", match_vars=("QueryParamValue:q",), match_values=("x",))
    d.update(kw)
    return WafHit(**d)


def B(name: str) -> int:
    return FLAG_BIT[name]


# ------------------------------------------------------------------------------ synthetic data

@pytest.fixture(scope="module")
def synth_dir(tmp_path_factory):
    from webprint import synth
    d = tmp_path_factory.mktemp("synth")
    synth.generate(d)
    return d


@pytest.fixture(scope="module")
def synth_cfg(synth_dir):
    return Config.from_dict(json.loads((synth_dir / "config.json").read_text()))


@pytest.fixture(scope="module")
def synth_items(synth_dir, synth_cfg):
    """A slice of the live day: the first 700 Event Hub bodies (several thousand records)."""
    lines = (synth_dir / "live.jsonl").read_text().splitlines()[:700]
    p = synth_dir / "slice.jsonl"
    p.write_text("\n".join(lines) + "\n")
    st = Counter()
    return list(items_from_records(iter_records([p], st), synth_cfg, st))


@pytest.fixture(scope="module")
def synth_reqs(synth_items, synth_cfg):
    return correlate(synth_items, synth_cfg, Counter())


@pytest.fixture(scope="module")
def synth_sessions(synth_reqs, synth_cfg):
    return sessionize(synth_reqs, synth_cfg, Session)


# ============================================================================== correlate

class TestJoins:
    def test_join1_waf_within_ttl_even_after_access_row(self):
        cfg = cfg_()
        a = req(id="afd|r1", tracking_ref="r1", path="/search", route="/search", status=403)
        h1 = hit(ts=T0 + 30)                                      # arrives later, within TTL
        h2 = hit(id="waf|r1|BLOCKING|block", ts=T0 + 31, rule="x-BLOCKING-949110", group="BLOCKING",
                 rule_id="949110")
        out = correlate([h1, a, h2], cfg)
        assert len(out) == 1
        r = out[0]
        assert r.waf is not None and r.waf.blocked and r.waf.rules == ("942100", "949110")
        assert r.hostile and not r.has("waf_only")

    def test_waf_beyond_ttl_and_waf_without_access_become_waf_only(self):
        cfg = cfg_(join_ttl=60)
        a = req(id="afd|r1", tracking_ref="r1")
        late = hit(ts=T0 + 600)
        lonely = hit(id="waf|r2|x|block", tracking_ref="r2", ts=T0 + 5)
        st = Counter()
        out = correlate([a, late, lonely], cfg, st)
        cats = sorted((r.category, r.id) for r in out)
        assert cats == [("afd", "afd|r1"), ("waf", "wafonly|r1"), ("waf", "wafonly|r2")]
        w = [r for r in out if r.category == "waf"][0]
        assert w.method == "-" and w.status == 403 and w.has("waf_only") and w.hostile
        assert w.route == "/search" and w.socket_ip == "198.51.100.7"
        assert out[0].waf is None or out[0].category != "afd" or out[0].waf is None
        assert st["waf_only"] == 2

    def test_viewstate_from_waf_match_variable(self):
        a = req(id="afd|r1", tracking_ref="r1", path="/default.aspx", route="/default.aspx",
                method="POST")
        h = hit(match_vars=("PostParamValue:__VIEWSTATE",), action="anomalyscoring", mode="detection")
        r = correlate([a, h], cfg_())[0]
        assert r.has("aspnet:viewstate")

    def test_join2_exact_x_azure_ref(self):
        a = req(id="afd|r9", tracking_ref="r9", host="api.contoso.test", socket_ip="203.0.113.5",
                client_ip="203.0.113.5", origin_forwarded=True, backend_host="contoso-apim.azure-api.net")
        m = req(id="apim|c1", category="apim", ts=T0 + 0.2, tracking_ref="r9", client_ip=AFD_EGRESS,
                socket_ip="", subscription="partner", resource="contoso-apim", status=201,
                api="orders", operation="create", route="api:orders/create")
        out = {r.id: r for r in correlate([m, a], cfg_())}
        assert out["apim|c1"].ref == "r9" and out["apim|c1"].corr == "exact"
        assert out["apim|c1"].xff == "203.0.113.5" and out["apim|c1"].has("via_afd")
        assert out["afd|r9"].origin_status == 201

    def test_join3_strong_weak_nearest_one_to_one(self):
        cfg = cfg_()
        def afd(i, ts, fam="Chrome"):
            return req(id=f"afd|f{i}", tracking_ref=f"f{i}", ts=ts, ua_family=fam, path="/a",
                       route="/a", origin_forwarded=True, backend_host="shop-web.azurewebsites.net",
                       backend_path="/a", latency_ms=500.0)
        def app(i, ts, fam="Chrome", status=200):
            return req(id=f"app|{i}", category="app", ts=ts, host="shop-web.azurewebsites.net",
                       path="/a", route="/a", client_ip=AFD_EGRESS, socket_ip="", ua_family=fam,
                       resource="shop-web", status=status, sub_status="14" if status == 500 else "")
        items = [afd(1, T0 + 10), afd(2, T0 + 10.4, "python-requests"),
                 app(1, T0 + 9.8), app(2, T0 + 10.3, "python-requests", 500), app(3, T0 + 100)]
        st = Counter()
        out = {r.id: r for r in correlate(items, cfg, st)}
        assert out["app|1"].ref == "f1" and out["app|1"].corr == "strong"
        assert out["app|2"].ref == "f2" and out["app|2"].corr == "strong"
        assert out["app|3"].ref == "" and out["app|3"].corr == ""
        assert out["afd|f1"].origin_status == 200
        assert out["afd|f2"].origin_status == 500 and out["afd|f2"].sub_status == "14"
        assert all(out[k].has("via_afd") for k in ("app|1", "app|2", "app|3"))
        # different UA: weak
        items2 = [afd(1, T0 + 10, "Firefox"), app(1, T0 + 9.9)]
        o2 = {r.id: r for r in correlate(items2, cfg)}
        assert o2["app|1"].corr == "weak"

    def test_join5_apim_to_app_service(self):
        cfg = cfg_()
        m = req(id="apim|c2", category="apim", ts=T0, client_ip="198.51.100.40", socket_ip="",
                backend_host="orders-api.azurewebsites.net", backend_path="/orders/{id}",
                latency_ms=80.0, resource="contoso-apim", subscription="acme")
        a = req(id="app|x", category="app", ts=T0 - 0.05, host="orders-api.azurewebsites.net",
                path="/orders/{id}", client_ip=VIP, socket_ip="", status=503, resource="orders-api")
        out = {r.id: r for r in correlate([a, m], cfg)}
        assert out["app|x"].has("via_apim") and out["app|x"].ref == "apim|c2"
        assert out["app|x"].corr == "weak" and out["apim|c2"].origin_status == 503

    def test_join4_origin_direct_flags(self):
        cfg = cfg_(trusted_proxies=["10.9.0.0/16"], apim_behind_afd=True)
        mk = lambda ip, cat="app", **kw: premark(req(category=cat, client_ip=ip, socket_ip="", **kw), cfg)
        assert mk(AFD_EGRESS).has("via_afd")
        assert mk(VIP).has("via_apim")
        assert mk("192.0.2.150").has("direct")
        assert not mk("10.9.1.1").has("direct")                     # trusted proxy
        assert mk("192.0.2.150", "apim").has("direct")             # apim_behind_afd, no ref
        assert not mk("192.0.2.150", "apim", tracking_ref="zz").has("direct")   # decided in join 2
        out = correlate([mk("192.0.2.150", "apim", tracking_ref="zz", id="apim|q")], cfg)
        assert out[0].has("direct")                                 # no AFD row: direct after all

    def test_xff_spoof_and_known_scanner(self):
        cfg = cfg_(known_scanners=["192.0.2.10/32"], trusted_proxies=["203.0.113.0/24"])
        assert premark(req(client_ip="10.0.0.1"), cfg).has("xff_spoof")
        assert not premark(req(client_ip="10.0.0.1", socket_ip="203.0.113.9"), cfg).has("xff_spoof")
        assert premark(req(socket_ip="192.0.2.10", client_ip="192.0.2.10"), cfg).has("known_scanner")

    @pytest.mark.parametrize("kw,hostile", [
        (dict(status=200), False), (dict(status=401), True), (dict(status=429), True),
        (dict(status=404), True), (dict(status=404, flags=FLAG_BIT["static"]), False),
        (dict(status=200, flags=FLAG_BIT["payload:sqli"]), True),
        (dict(status=404, flags=FLAG_BIT["aspnet:tilde"]), True),
        (dict(status=200, flags=FLAG_BIT["aspnet:tilde"]), False),
        (dict(status=200, error="SubscriptionKeyInvalid"), True),
    ])
    def test_hostile(self, kw, hostile):
        assert premark(req(tracking_ref="", **kw), cfg_()).hostile is hostile

    def test_join_keys_and_facts(self):
        cfg = cfg_()
        assert join_key(req(tracking_ref="t1")) == "t:t1"
        assert join_key(hit(tracking_ref="")).startswith("w:")
        app = premark(req(category="app", client_ip=AFD_EGRESS, socket_ip="", host="X.net", path="/A"), cfg)
        assert join_key(app) == "b:x.net|/a"
        f = b_fact(req(origin_forwarded=True, backend_host="x.net", backend_path="/A",
                       tracking_ref="t1", id="afd|t1"), cfg, "g", "ip:e")
        assert f.key == "b:x.net|/a" and f.ref == "t1" and f.entity == "ip:e"

    def test_join_b_group_patches_carry_target(self):
        f = BFact("b:x|/a", T0, "afd|t1", 100.0, "Chrome", "afd", "198.51.100.0/24", "ip:198.51.100.7")
        a = premark(req(id="app|1", category="app", ts=T0 - 0.05, client_ip=AFD_EGRESS, socket_ip="",
                        host="x", path="/a", status=502), cfg_())
        out = list(join_b_group([a, f], cfg_(), Counter()))
        p = [x for x in out if type(x) is Patch][0]
        assert (p.group, p.entity, p.id, p.origin_status) == ("198.51.100.0/24", "ip:198.51.100.7",
                                                              "afd|t1", 502)

    def test_hot_route_matching_is_exact(self):
        """Many facts on one route: the outward search equals a brute-force nearest match."""
        rng = random.Random(3)
        cfg = cfg_()
        items, apps = [], []
        for i in range(400):
            t = T0 + rng.uniform(0, 600)
            items.append(BFact("b:x|/", t, f"afd|{i:04d}", rng.uniform(1, 3000), "Chrome", "afd"))
        for i in range(300):
            a = premark(req(id=f"app|{i:04d}", category="app", ts=T0 + rng.uniform(0, 600),
                            client_ip=AFD_EGRESS, socket_ip="", host="x", path="/"), cfg)
            apps.append(a)
        allx = sorted(items + apps, key=lambda x: (x.ts, x.id))
        got = {x.id: x.ref for x in join_b_group(allx, cfg, Counter()) if type(x) is WebRequest}
        used: set = set()
        facts = sorted(items, key=lambda f: (f.ts, f.id))
        for a in sorted(apps, key=lambda a: (a.ts, a.id)):
            best = None
            for f in facts:
                lat = min(f.latency_ms / 1000, 240)
                if f.id in used or not (f.ts - lat - 5 <= a.ts <= f.ts + 2):
                    continue
                k = (abs(f.ts - a.ts), f.id)
                if best is None or k < best[0]:
                    best = (k, f)
            if best:
                used.add(best[1].id)
                assert got[a.id] == best[1].ref
            else:
                assert got[a.id] == ""


class TestCorrelator:
    def _arrival(self, items, seed=11, jitter=120.0):
        rng = random.Random(seed)
        return [x for _, _, x in sorted((x.ts + rng.uniform(0, jitter), i, x) for i, x in enumerate(items))]

    def test_streaming_equals_batch_and_releases_in_order(self, synth_items, synth_cfg):
        ref = correlate(synth_items, synth_cfg, Counter())
        c = Correlator(synth_cfg)
        out = []
        for it in self._arrival(synth_items):
            out.extend(c.push(it))
        out.extend(c.flush())
        assert sorted(out, key=lambda r: (r.ts, r.id)) == ref
        keys = [(r.ts, r.id) for r in out]
        assert keys == sorted(keys)
        assert c.stats["join_forced"] == 0 and len(c) == 0

    def test_buffer_cap_forces_early_release(self, synth_items, synth_cfg):
        cfg = Config.from_dict({**synth_cfg.to_dict(), "join_buffer_max": 50})
        c = Correlator(cfg)
        n = 0
        peak = 0
        for it in self._arrival(synth_items[:3000]):
            n += len(c.push(it))
            peak = max(peak, len(c))
        n += len(c.flush())
        assert c.stats["join_forced"] > 0 and peak <= 51 + 40      # one t: group may overshoot
        assert n > 0

    def _front_and_app(self):
        f = req(id="afd|t1", tracking_ref="t1", origin_forwarded=True, backend_host="x",
                backend_path="/a", latency_ms=200)
        a = req(id="app|1", category="app", ts=T0 + 1, host="x", path="/a", client_ip=AFD_EGRESS,
                socket_ip="")
        return f, a

    def test_patch_reaches_front_with_short_ttl(self):
        c = Correlator(cfg_(join_ttl=60, lateness=0))
        f, a = self._front_and_app()
        out = c.push(f) + c.push(a) + c.push(req(id="afd|z", tracking_ref="z", ts=T0 + 100))
        out += c.flush()
        front = [r for r in out if r.id == "afd|t1"][0]
        assert front.origin_status == 200 and c.stats["patch_orphans"] == 0

    def test_patch_orphans_counted_when_front_forced_out(self):
        c = Correlator(cfg_(join_buffer_max=1))
        f, a = self._front_and_app()
        out = c.push(f) + c.push(a) + c.flush()
        assert c.stats["join_forced"] >= 1 and c.stats["patch_orphans"] == 1
        assert [r.id for r in out][0] == "afd|t1"


# ============================================================================== sessionize

class TestViews:
    def test_entity_table(self):
        cfg = cfg_(trusted_proxies=["203.0.113.0/24"])
        ents = lambda r: [v.entity for v in views(premark(r, cfg), cfg)]
        assert ents(req()) == ["ip:198.51.100.7"]
        assert ents(req(socket_ip="203.0.113.9", client_ip="198.51.100.9")) == ["ip:198.51.100.9"]
        apim = dict(category="apim", resource="contoso-apim", socket_ip="", id="apim|1")
        assert ents(req(**apim, subscription="acme", client_ip="198.51.100.8")) == [
            "key:contoso-apim/acme", "ip:198.51.100.8"]
        assert ents(req(**apim, subscription="master", user="bob", client_ip="")) == [
            "user:contoso-apim/bob"]
        assert ents(req(**apim, subscription="unlimited", client_ip="198.51.100.8")) == ["ip:198.51.100.8"]
        assert ents(req(**apim, client_ip=AFD_EGRESS)) == ["origin:apim/contoso-apim"]
        assert ents(req(**apim, client_ip="")) == ["origin:apim/contoso-apim"]
        app = dict(category="app", resource="shop-web", socket_ip="", id="app|1")
        assert ents(req(**app, client_ip=AFD_EGRESS)) == ["origin:app/shop-web"]
        assert ents(req(**app, client_ip="192.0.2.150")) == ["ip:192.0.2.150"]
        assert ents(req(**app, client_ip="192.0.2.150", user="alice")) == [
            "ip:192.0.2.150", "user:app/shop-web/alice"]
        assert ents(req(**app, client_ip="192.0.2.1", flags=FLAG_BIT["allow"])) == ["origin:app/shop-web"]

    def test_ip_copy_only_without_exact_join(self):
        cfg = cfg_()
        r = premark(req(category="apim", resource="s", subscription="k", client_ip="198.51.100.8",
                        socket_ip="", id="apim|1"), cfg)
        assert [v.kind for v in views(r, cfg)] == ["key", "ip"]
        assert [v.kind for v in views(r._replace(corr="exact"), cfg)] == ["key"]
        vs = views(r, cfg)
        assert vs[0].peers == ("ip:198.51.100.8",) and vs[1].peers == ("key:s/k",)

    def test_net_copies_only_for_hostile(self):
        cfg = cfg_()
        ok = premark(req(tracking_ref=""), cfg)
        bad = premark(req(tracking_ref="", status=404), cfg)
        assert [v.kind for v in views(ok, cfg)] == ["ip"]
        vs = views(bad, cfg)
        assert [v.entity for v in vs] == ["ip:198.51.100.7", "net:198.51.100.0/24"]
        assert vs[1].target == "/" and vs[1].group == "198.51.100.0/24" == vs[0].group
        keyerr = premark(req(category="apim", resource="s", socket_ip="", client_ip="198.51.100.8",
                             status=401, error="SubscriptionKeyInvalid", id="apim|e"), cfg)
        assert views(keyerr, cfg)[-1].target == "key:s"
        assert [v.kind for v in views(bad, cfg_(net_view=False))] == ["ip"]

    def test_kinds_filter_and_ip_ua_mode(self):
        cfg = cfg_(kinds="net", entity_mode="ip+ua")
        bad = premark(req(tracking_ref="", status=404, ua_family="curl"), cfg)
        assert [v.entity for v in views(bad, cfg)] == ["net:198.51.100.0/24"]
        cfg2 = cfg_(entity_mode="ip+ua")
        v = views(premark(req(ua_family="curl"), cfg2), cfg2)[0]
        assert v.entity == "ip:198.51.100.7|curl" and v.display == "198.51.100.7 (curl)"

    def test_session_id(self):
        assert session_id("ip:1.2.3.4", T0) == "ip:1.2.3.4@20251214T000000Z"


def _sess(cfg, times, entity="198.51.100.7"):
    return sessionize([req(id=f"a|{i}", ts=T0 + t, socket_ip=entity, client_ip=entity)
                       for i, t in enumerate(times)], cfg)


class TestSessions:
    def test_idle_gap_and_max_session(self):
        cfg = cfg_(idle_gap=100, max_session=1000)
        s = _sess(cfg, [0, 50, 149, 250, 260])
        assert [(x.start - T0, x.n) for x in s] == [(0, 3), (250, 2)]
        s = _sess(cfg, [i * 90 for i in range(20)])
        assert [x.n for x in s] == [12, 8]

    def test_window_and_min_events(self):
        s = _sess(cfg_(window=60), [0, 30, 59, 61, 90])
        assert s[0].n == 3 and s[0].truncated_events == 2
        assert _sess(cfg_(min_events_ip=3), [0, 1]) == []
        apim = [req(id=f"m|{i}", category="apim", resource="s", subscription="k", socket_ip="",
                    client_ip="", ts=T0 + i) for i in range(2)]
        assert [x.entity for x in sessionize(apim, cfg_(min_events_ip=5, min_events=2))] == ["key:s/k"]

    def test_drivers_agree(self, synth_reqs, synth_cfg):
        ref = sessionize(synth_reqs, synth_cfg, Session)
        sig = lambda ss: sorted((s.entity, s.start, tuple(r.id for r in s.events), s.truncated_events)
                                for s in ss)
        # Sessionizer fed by (entity, ts, id)
        keyed = sorted(((v.entity, r.ts, r.id, v, r) for r in synth_reqs for v in views(r, synth_cfg)),
                       key=lambda x: x[:3])
        sz = Sessionizer(synth_cfg, Session)
        got = []
        for _, _, _, v, r in keyed:
            got.extend(sz.feed(v, r))
        got.extend(sz.close())
        assert sig(got) == sig(ref)
        # StreamingSessionizer fed in time order with a watermark
        st = StreamingSessionizer(synth_cfg, Session)
        got2 = []
        for i, r in enumerate(synth_reqs):
            for v in views(r, synth_cfg):
                got2.extend(st.push(v, r))
            if i % 50 == 0:
                got2.extend(st.advance(r.ts))
        got2.extend(st.flush())
        assert sig(got2) == sig(ref)
        assert st.stats["late"] == 0

    def test_streaming_cap_forces_longest_idle_close(self):
        cfg = cfg_(max_open_sessions=10)
        st = StreamingSessionizer(cfg, Session)
        closed = []
        for i in range(30):
            r = req(id=f"a|{i}", ts=T0 + i, socket_ip=f"198.51.100.{i}", client_ip=f"198.51.100.{i}")
            closed.extend(st.push(views(r, cfg)[0], r))
        assert len(st) <= 10 and st.stats["forced_close"] >= 20
        assert closed[0].entity == "ip:198.51.100.0"

    def test_streaming_late_request_starts_new_session(self):
        cfg = cfg_(idle_gap=100)
        st = StreamingSessionizer(cfg, Session)
        r = req(id="a", ts=T0)
        st.push(views(r, cfg)[0], r)
        assert len(st.advance(T0 + 500)) == 1
        r2 = req(id="b", ts=T0 + 10)
        st.push(views(r2, cfg)[0], r2)
        assert st.stats["late"] == 1


# ============================================================================== aggregate

class TestAggregate:
    def test_accumulator_equals_reference(self, synth_sessions, synth_cfg):
        """SessionAcc's deque windows and Welford statistics against the list-based reference,
        on every session of the synthetic slice."""
        cfg = synth_cfg
        checked = 0
        for s in synth_sessions:
            a = aggregate(s, cfg)
            # an origin session counts App Service requests joined to their front request only
            # towards site_via; every other field describes the unjoined requests
            joined = [r for r in s.events if s.kind == "origin" and r.category == "app" and r.corr]
            ev = [r for r in s.events if not (s.kind == "origin" and r.category == "app" and r.corr)]
            assert a.joined == len(joined)
            assert a.requests == len(ev) and a.start == s.start
            assert a.end == max(r.ts for r in s.events)
            if not ev:
                continue
            ts = [r.ts for r in ev]
            assert a.tempo == max_count_in_window(ts, cfg.burst_window)
            ns = [(r.ts, r.route) for r in ev if not r.static]
            assert a.burst_routes == max_distinct_in_window(ns, cfg.burst_window)
            assert a.routes_window == max_distinct_in_window(ns, cfg.agentic_window)
            assert a.fail_burst == max_count_in_window([r.ts for r in ev if r.status in (401, 403)],
                                                       cfg.failure_window)
            assert a.distinct_routes == len({r.route for r in ev if not r.static})
            assert a.bytes_out == sum(r.bytes_out for r in ev)
            by_edge: dict = {}
            for r in ev:
                by_edge.setdefault((r.host, r.method, r.route), []).append(r.ts)
            for e in a.edges:
                t = by_edge[(e.host, e.method, e.route)]
                assert e.requests == len(t)
                if len(t) >= 2:
                    iv = [y - x for x, y in zip(t, t[1:])]
                    assert math.isclose(e.iv_mean, statistics.fmean(iv), rel_tol=1e-9, abs_tol=1e-9)
                    if len(t) >= 3 and e.iv_mean > 0:
                        assert math.isclose(e.iv_cv, statistics.pstdev(iv) / statistics.fmean(iv),
                                            rel_tol=1e-6, abs_tol=1e-9)
                else:
                    assert e.iv_mean == 0.0 and e.iv_cv is None
            checked += 1
        assert checked > 100

    def test_ids_monotonic_login_and_waf_through(self):
        cfg = cfg_()
        evs = [req(id=f"a|{i}", ts=T0 + i, route="/orders/{id}", path=f"/orders/{100 + i}",
                   ids=(str(100 + i),), status=200 if i % 3 else 404) for i in range(30)]
        logins = [req(id=f"l|{i}", ts=T0 + 100 + i, method="POST", route="/account/login",
                      path="/account/login", flags=FLAG_BIT["login"], status=200,
                      bytes_out=500 if i < 8 else 9000) for i in range(10)]
        from webprint.waf import WafVerdict
        v = WafVerdict(("942100",), ("SQLI",), ("anomalyscoring",), "anomalyscoring", "detection",
                       False, True, "", "", (), ("QueryParamValue:q",))
        through = [req(id="w|1", ts=T0 + 300, path="/search", route="/search", status=200, waf=v),
                   req(id="w|2", ts=T0 + 301, path="/search", route="/search", status=500, waf=v)]
        s = Session("ip:198.51.100.7", "ip", "x", T0, evs + logins + through)
        a = aggregate(s, cfg)
        e = {x.route: x for x in a.edges}
        assert e["/orders/{id}"].distinct_ids == 30 and e["/orders/{id}"].ids_monotonic
        assert e["/orders/{id}"].ids_sample == [str(100 + i) for i in range(8)]
        assert e["/account/login"].login_failed == 8 and e["/account/login"].login_ok == 2
        assert a.waf_through == 2 and a.waf_through_ok == 1 and e["/search"].waf_through == 2
        assert a.waf_rules == {"SQLI/942100": 2} and a.s5xx_after_attack == 1

    def test_round_trip_and_version(self, synth_sessions, synth_cfg):
        a = aggregate(max(synth_sessions, key=lambda s: s.n), synth_cfg)
        d = json.loads(json.dumps(a.to_dict()))
        assert SessionAgg.from_dict(d) == a
        d["v"] = 99
        with pytest.raises(ValueError):
            SessionAgg.from_dict(d)

    def test_caps_produce_other(self):
        cfg = cfg_(edge_cap=3)
        evs = [req(id=f"a|{i}", ts=T0 + i, host=f"h{i}.test", route=f"/r{i}", path=f"/r{i}")
               for i in range(100)]
        a = aggregate(Session("ip:x", "ip", "x", T0, evs), cfg)
        assert len(a.edges) == 4 and a.edges[0].host == OTHER and a.edges[0].requests == 97
        assert len(a.hosts) == 65 and a.hosts[OTHER] == 36 and a.requests == 100

    def test_files_stream_both_formats(self, synth_sessions, synth_cfg, tmp_path):
        aggs = [aggregate(s, synth_cfg) for s in synth_sessions[:40]]
        p = tmp_path / "a.jsonl.gz"
        assert write_aggs(p, aggs, synth_cfg) == 40
        assert list(iter_aggs(p)) == aggs
        old = tmp_path / "old.json"
        old.write_text(json.dumps({"webprint_aggs": 1, "config": {},
                                   "sessions": [a.to_dict() for a in aggs[:3]]}))
        assert list(iter_aggs(old)) == aggs[:3]

    def test_interval_timing_periodic_and_poisson(self):
        rng = random.Random(5)
        def edge_of(gaps):
            t = T0
            evs = []
            for i, g in enumerate([0] + gaps):
                t += g
                evs.append(req(id=f"b|{i:04d}", ts=t, route="/beacon", path="/beacon"))
            return aggregate(Session("ip:x", "ip", "x", T0, evs), cfg_()).edges[0]
        e = edge_of([60 + rng.uniform(-1, 1) for _ in range(60)])
        assert abs(e.period_s - 60) < 1.5 and e.jitter_s < 1.5 and e.periodic_share > 0.9
        missed = [60 + rng.uniform(-1, 1) for _ in range(50)] + [120 + rng.uniform(-1, 1)] * 5
        assert edge_of(missed).periodic_share > 0.9
        e3 = edge_of([rng.expovariate(1 / 60) for _ in range(60)])
        assert e3.periodic_share < 0.6
        assert interval_timing({}, 0) == (0.0, 0.0, 0.0)


def _net_agg(entity, start, target="/x", requests=3, s404=3, waf=0, login=0, sid=None):
    from webprint.aggregate import Edge
    e = Edge(host="h", method="GET", route=target, requests=requests, s404=s404, waf_matched=waf,
             login_failed=login)
    return SessionAgg(sid or f"{entity}@{start}", entity, entity, "net", start, start + 1, requests, 0,
                      edges=[e], targets={target: requests})


class TestAcrossSessions:
    def test_drop_benign_nets_and_filter_agree(self):
        cfg = cfg_()
        ip = SessionAgg("ip:198.51.100.7@1", "ip:198.51.100.7", "", "ip", T0, T0 + 50, 5, 0,
                        last_ok=T0 + 40, nets={"198.51.100.0/24": 5})
        typo = _net_agg("net:198.51.100.0/24", T0 + 10)
        attack = _net_agg("net:198.51.100.0/24", T0 + 20, waf=1, sid="w")
        later = _net_agg("net:198.51.100.0/24", T0 + 45, sid="later")       # after the last ok
        other = _net_agg("net:203.0.113.0/24", T0 + 10)
        aggs = [ip, typo, attack, later, other]
        kept = drop_benign_nets(aggs, cfg)
        assert [a.session_id for a in kept] == [ip.session_id, "w", "later", other.session_id]
        # scale form, groups in (entity, start) order
        out = []
        for g in sorted({agg_group(a, cfg) for a in aggs}):
            f = NetGroupFilter(cfg)
            for a in sorted([a for a in aggs if agg_group(a, cfg) == g], key=lambda a: (a.entity, a.start)):
                r = f.feed(a)
                if r is not None:
                    out.append(r)
            out.extend(f.end_group())
        assert sorted(a.session_id for a in out) == sorted(a.session_id for a in kept)

    def test_mark_distributed_threshold(self):
        cfg = cfg_(distributed_networks=6)
        below = [_net_agg(f"net:10.{i}.0.0/24", T0 + i * 600, "/login", login=3) for i in range(5)]
        mark_distributed(below, cfg)
        assert not any(a.distributed for a in below)
        at = below + [_net_agg("net:10.99.0.0/24", T0 + 3600, "/login", login=3)]
        mark_distributed(at, cfg)
        assert all(a.distributed == {"mode": "stuffing", "networks": 6, "target": "/login"} for a in at)
        far = _net_agg("net:10.200.0.0/24", T0 + 5 * 86400, "/login", login=3)
        mark_distributed(at + [far], cfg)
        assert not far.distributed

    def test_distributed_marks_equal_brute_force(self):
        rng = random.Random(9)
        cfg = cfg_(distributed_networks=4, distributed_window=3600)
        thins = []
        for i in range(300):
            a = _net_agg(f"net:10.{rng.randrange(40)}.0.0/24", T0 + rng.uniform(0, 20000),
                         rng.choice(["/a", "/b", "/c"]), sid=f"s{i:03d}")
            thins.append(thin_net(a, cfg))
        got = distributed_marks(thins, cfg)
        want: dict = {}
        for target in ("/a", "/b", "/c"):
            lst = sorted([t for t in thins if target in t.targets], key=lambda t: (t.start, t.session_id))
            wins = []
            for hi in range(len(lst)):
                lo = min(j for j in range(hi + 1) if lst[hi].start - lst[j].start <= 3600)
                d = len({t.ckey for t in lst[lo:hi + 1]})
                if d >= 4:
                    wins.append((lo, hi, d))
            for i, t in enumerate(lst):
                ds = [d for lo, hi, d in wins if lo <= i <= hi]
                if ds:
                    cand = (-max(ds), target)
                    if t.session_id not in want or cand < want[t.session_id]:
                        want[t.session_id] = cand
        assert {k: (-v["networks"], v["target"]) for k, v in got.items()} == want

    def test_waf_then_success_and_block_index(self):
        from webprint.aggregate import Edge
        cfg = cfg_()
        blocked = SessionAgg("b", "ip:198.51.100.7", "", "ip", T0, T0 + 10, 3, 0, edges=[
            Edge(host="www.contoso.test", method="GET", route="/admin", requests=3, waf_blocked=3,
                 first=T0, last=T0 + 10)])
        ok = SessionAgg("o", "ip:198.51.100.9", "", "ip", T0 + 600, T0 + 700, 2, 0, edges=[
            Edge(host="legacy.azurewebsites.net", method="GET", route="/admin", requests=2, ok=2,
                 category="app", first=T0 + 600, last=T0 + 700)])
        late = SessionAgg("l", "ip:198.51.100.7", "", "ip", T0 + 9000, T0 + 9100, 2, 0, edges=[
            Edge(host="legacy.azurewebsites.net", method="GET", route="/admin", requests=2, ok=2,
                 first=T0 + 9000, last=T0 + 9100)])
        aggs = [blocked, ok, late]
        mark_waf_then_success(aggs, cfg)
        assert ok.waf_then_success == [{"route": "/admin", "blocked_on": "www.contoso.test",
                                        "ok_on": "legacy.azurewebsites.net", "after_s": 600.0}]
        assert not late.waf_then_success and not blocked.waf_then_success
        idx = BlockIndex(cap=0)
        for b in waf_blocks(blocked, cfg):
            idx.add(b)
        assert idx.check(ok, cfg) == [] and idx.truncated == 1

    def test_to_aggs_and_projections_on_synth(self, synth_sessions, synth_cfg):
        aggs = to_aggs(synth_sessions, synth_cfg)
        assert [(a.start, a.entity) for a in aggs] == sorted((a.start, a.entity) for a in aggs)
        kinds = Counter(a.kind for a in aggs)
        assert kinds["ip"] and kinds["net"] and kinds["origin"]
        pr = [projections(a, synth_cfg) for a in aggs]
        assert any(p.site_via for p in pr) and any(p.first_use for p in pr)
        assert all(p.thin is None for a, p in zip(aggs, pr) if a.kind != "net")


# ============================================================================== baseline

def _agg(entity, start, *, kind="ip", ok_routes=(), ua=("Chrome",), last_ok=None, requests=5,
         nets=("198.51.100.0/24",)):
    return SessionAgg(f"{entity}@{start}", entity, entity, kind, start, start + 60, requests, 0,
                      last_ok=start + 30 if last_ok is None else last_ok,
                      ok_routes=sorted(ok_routes), ok_hosts=["www"], ok_methods=["GET"],
                      ok_ua_families=list(ua), ok_nets=list(nets), ok_status_classes=["2xx"],
                      nets={n: 1 for n in nets})


class TestProfiles:
    def test_learns_ok_only_and_kinds(self):
        ps = ProfileStore(cfg_())
        ps.update(_agg("ip:a", T0, ok_routes=["www|GET /x"]))
        ps.update(_agg("ip:a", T0 + 100, ok_routes=["www|GET /y"], last_ok=0.0))   # nothing ok
        ps.update(_agg("net:n", T0, kind="net", ok_routes=["www|GET /z"]))
        p = ps.get("ip:a")
        assert p.sessions == 2 and p.set("routes") == {"www|GET /x"}
        assert p.has("routes", "www|GET /x") and not p.has("routes", "www|GET /y")
        assert p.has("hours", "00") and p.has("status_classes", "2xx")
        assert ps.get("net:n").size("routes") == 0 and ps.get("net:n").sessions == 1
        assert ps.popularity("route", "GET /x") == 1 and ps.popularity("route", "GET /x", "ip:a") == 0
        assert ps.popularity("route", "GET /z") == 0

    def test_set_cap_marks_full(self):
        ps = ProfileStore(cfg_(profile_set_cap=4))
        ps.update(_agg("ip:a", T0, ok_routes=[f"www|GET /{i}" for i in range(10)]))
        p = ps.get("ip:a")
        assert p.size("routes") == 4 and p.is_full("routes") and not p.is_full("hosts")

    def test_popularity_cap_and_overflow(self):
        ps = ProfileStore(cfg_(popularity_cap=3, popularity_keys=2))
        for i in range(5):
            ps.update(_agg(f"ip:{i}", T0 + i, ok_routes=["w|GET /a", "w|GET /b", "w|GET /c"]))
        assert ps.popularity("route", "GET /a", "ip:0") == 3                 # saturated: >= 3
        assert ps.popularity("route", "GET /c") >= 3                         # count-min: over-counts only
        assert ps.popularity("route", "GET /never") == 0

    def test_established_warmup_and_fronted(self):
        ps = ProfileStore(cfg_(warmup_days=2, fronted_min_requests=10, fronted_share=0.9,
                               fronted_sites=["pinned"]))
        ps.update(_agg("ip:a", T0))
        assert not ps.established(T0 + 86400) and ps.established(T0 + 2 * 86400)
        o = SessionAgg("o", "origin:app/site", "", "origin", T0, T0 + 1, 95, 0, categories={"app": 95})
        d = SessionAgg("d", "ip:x", "", "ip", T0, T0 + 1, 5, 0, direct={"site": 5})
        ps.update(o)
        ps.update(d)
        assert ps.site_via["site"] == [95, 100] and ps.fronted("site") and ps.fronted("pinned")
        assert not ps.fronted("other")

    def test_evict_ttl_and_max_entities(self):
        ps = ProfileStore(cfg_(profile_ttl_days=1, profile_max_entities=2))
        for i, t in enumerate([0, 50_000, 90_000, 100_000]):
            ps.update(_agg(f"ip:{i}", T0 + t, ok_routes=[f"w|GET /{i}"]))
        assert ps.evict(T0 + 100_100) == 2
        assert sorted(ps.profiles) == ["ip:2", "ip:3"]

    def test_save_load_round_trip_deterministic_and_partitioned(self, tmp_path, synth_sessions, synth_cfg):
        aggs = sorted((aggregate(s, synth_cfg) for s in synth_sessions), key=lambda a: (a.start, a.entity))
        ps = ProfileStore(synth_cfg)
        for a in aggs:
            ps.update(a)
        ps.save(tmp_path / "a")
        ps.save(tmp_path / "b")
        for f in sorted((tmp_path / "a").iterdir()):
            assert f.read_bytes() == (tmp_path / "b" / f.name).read_bytes(), f.name
        q = ProfileStore.load(tmp_path / "a", synth_cfg)
        assert sorted(q.profiles) == sorted(ps.profiles)
        for e in ps.profiles:
            for name in ("routes", "hosts", "methods", "ua_families", "nets", "hours", "status_classes"):
                assert q.get(e).set(name) == ps.get(e).set(name)
        assert q.window_start == ps.window_start and q.site_via == ps.site_via
        k = next(iter(ps.route_entities.table))
        assert q.popularity("route", k) == ps.popularity("route", k)
        parts = [ProfileStore.load(tmp_path / "a", synth_cfg, partition=(i, 7)) for i in range(7)]
        assert sorted(e for p in parts for e in p.profiles) == sorted(ps.profiles)
        merged = ProfileStore(synth_cfg)
        for p in parts:
            merged.merge(p)
        for e in ps.profiles:
            assert merged.get(e).set("routes") == ps.get(e).set("routes")

    def test_compact_profile_equals_sets_and_first_use_equals_sequential(self, synth_sessions, synth_cfg):
        aggs = sorted((aggregate(s, synth_cfg) for s in synth_sessions), key=lambda a: (a.start, a.entity))
        cfg = Config.from_dict({**synth_cfg.to_dict(), "popularity_cap": 4})
        ps = ProfileStore(cfg)
        ref: dict = {}
        fu = FirstUse.from_aggs(aggs, cfg)
        for a in aggs:
            if a.kind in ("ip", "key", "user"):
                for t, k in [("route", r.split("|", 1)[1]) for r in a.ok_routes] + [
                        ("ua", u) for u in a.ok_ua_families]:
                    assert fu.count(t, k, (a.start, a.entity), a.entity) == ps.popularity(t, k, a.entity)
            ps.update(a)
            if a.kind in ("ip", "key", "user") and a.last_ok:
                ref.setdefault(a.entity, set()).update(a.ok_routes)
        for e, routes in ref.items():
            assert ps.get(e).set("routes") == frozenset(routes)


# ============================================================================== end to end

def test_sample_fixture_end_to_end():
    from webprint.parser import read_items
    cfg = Config(min_events_ip=1)
    st = Counter()
    reqs = correlate(read_items([FIXTURES / "sample.json"], cfg, st), cfg, st)
    assert Counter(r.category for r in reqs) == {"afd": 1, "apim": 1, "app": 1}
    afd = [r for r in reqs if r.category == "afd"][0]
    assert afd.waf.blocked and afd.hostile and afd.waf.groups == ("SQLI",)
    app = [r for r in reqs if r.category == "app"][0]
    assert app.has("direct")
    aggs = to_aggs(sessionize(reqs, cfg, acc_factory(cfg)), cfg)
    by = {a.entity: a for a in aggs}
    assert set(by) == {"ip:203.0.113.45", "net:203.0.113.0/24", "origin:apim/myapiminstance",
                       "ip:203.0.113.67"}
    assert by["ip:203.0.113.45"].waf_groups == {"SQLI": 1}
    assert by["ip:203.0.113.45"].peers == {"net:203.0.113.0/24": 1}
    assert by["ip:203.0.113.67"].direct == {"myappservice": 1}
    blob = json.dumps([a.to_dict() for a in aggs])
    assert "Ocp-Apim" not in blob and "cookie" not in blob.lower()


def test_synth_slice_end_to_end(synth_reqs, synth_cfg):
    cats = Counter(r.category for r in synth_reqs)
    assert cats["afd"] and cats["app"] and cats["apim"]
    corr = Counter(r.corr for r in synth_reqs)
    assert corr["strong"] and corr["exact"]
    accs = sessionize(synth_reqs, synth_cfg, acc_factory(synth_cfg))
    lists = sessionize(synth_reqs, synth_cfg, Session)
    a1 = [s.finish(synth_cfg) for s in accs]
    a2 = [aggregate(s, synth_cfg) for s in lists]
    assert [a.to_dict() for a in a1] == [a.to_dict() for a in a2]
    ps = ProfileStore(synth_cfg)
    for a in to_aggs(accs, synth_cfg):
        ps.update(a)
    assert len(ps) > 10


# ============================================================================== benchmark

@pytest.mark.skipif(os.environ.get("WEBPRINT_BENCH") != "1", reason="set WEBPRINT_BENCH=1")
def test_bench_session_acc_add(synth_items, synth_reqs, synth_cfg):
    pairs = [(v, r) for r in synth_reqs for v in views(r, synth_cfg)]
    pairs.sort(key=lambda x: (x[0].entity, x[1].ts, x[1].id))
    reps = max(1, 200_000 // len(pairs))
    t = time.perf_counter()
    n = 0
    for _ in range(reps):
        sz = Sessionizer(synth_cfg, acc_factory(synth_cfg))
        for v, r in pairs:
            for s in sz.feed(v, r):
                s.finish(synth_cfg)
            n += 1
        for s in sz.close():
            s.finish(synth_cfg)
    dt = time.perf_counter() - t
    print(f"\nSessionizer + SessionAcc.add + finish: {n / dt:,.0f} views/s ({n} views, {dt:.2f} s)")
    t = time.perf_counter()
    out = correlate(synth_items, synth_cfg, Counter())
    dt = time.perf_counter() - t
    print(f"correlate(): {len(synth_items) / dt:,.0f} items/s")
    assert out
