"""Engine, state, store, fingerprint, parallel plan and CLI tests over small hand-built
aggregates (DESIGN.md section 20, test_engine row, plus the parts of test_fingerprint /
test_store / test_parallel / test_cli this assignment owns).

Run the micro-benchmarks with `WEBPRINT_BENCH=1 pytest -s -k bench tests/test_engine.py`.
"""
from __future__ import annotations

import json
import math
import os
import random
import subprocess
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent))

from webprint import engine  # noqa: E402
from webprint.aggregate import Edge, SessionAgg, write_aggs  # noqa: E402
from webprint.baseline import ProfileStore  # noqa: E402
from webprint.config import Config, subnet_of  # noqa: E402
from webprint.fingerprint import (SIGNAL_KINDS, BatchStats, STOP_TOKENS, fingerprint_agg,  # noqa: E402
                                  learn_stop_tokens, qn, tokens_of)
from webprint.sessionize import session_id  # noqa: E402
from webprint.store import SparseStore  # noqa: E402
from webprint.vectors import dot, normalise  # noqa: E402

T0 = 1765411200.0          # 2025-12-11T00:00:00Z
DAY = 86400.0
HOST = "www.contoso-shop.test"
BENCH = os.environ.get("WEBPRINT_BENCH") == "1"


# ------------------------------------------------------------------------------- helpers

def edge(route: str, n: int = 5, status: int = 200, method: str = "GET", host: str = HOST,
         first: float = 0.0, **kw) -> Edge:
    s = {"s2xx": n if 200 <= status < 300 else 0, "s3xx": n if 300 <= status < 400 else 0,
         "s4xx": n if 400 <= status < 500 else 0, "s5xx": n if status >= 500 else 0,
         "s404": n if status == 404 else 0, "s401_403": n if status in (401, 403) else 0}
    return Edge(host, method, route, category="afd", requests=n, ok=n if status < 400 else 0,
                first=first, last=first + n, **s, **kw)


def agg(entity: str, start: float, edges: list[Edge] | None = None, *, ua: str = "Chrome",
        kind: str | None = None, n404: int = 0, peers: dict | None = None,
        known_scanner: bool = False, **kw) -> SessionAgg:
    kind = kind or entity.split(":", 1)[0]
    edges = edges if edges is not None else [edge("/"), edge("/products/{id}", 8)]
    n = sum(e.requests for e in edges)
    ok = [e for e in edges if e.ok]
    ip = entity[3:].split("|", 1)[0] if kind == "ip" else "198.51.100.1"
    sc: dict[str, int] = {}
    for e in edges:
        for c, v in (("2xx", e.s2xx), ("3xx", e.s3xx), ("4xx", e.s4xx), ("5xx", e.s5xx)):
            if v:
                sc[c] = sc.get(c, 0) + v
    a = SessionAgg(session_id(entity, start), entity, entity, kind, start, start + 600.0, n, 0,
                   edges=edges, categories={"afd": n}, hosts={HOST: n}, methods={"GET": n},
                   status_classes=sc, ua_families={ua: n}, ips={ip: n},
                   nets={subnet_of(ip): n},
                   ok_routes=[f"{e.host}|{e.method} {e.route}" for e in ok if not e.static],
                   ok_hosts=[HOST] if ok else [], ok_methods=["GET"] if ok else [],
                   ok_ua_families=[ua] if ok else [], ok_nets=[subnet_of(ip)] if ok else [],
                   ok_status_classes=sorted(sc), distinct_routes=len(edges),
                   distinct_404_routes=n404, peers=dict(peers or {}),
                   known_scanner=known_scanner, last_ok=start + 300 if ok else 0.0)
    for k, v in kw.items():
        setattr(a, k, v)
    return a


def scan(entity: str, start: float, **kw) -> SessionAgg:
    """A forced-browsing scanner: 30 distinct 404 routes, scanner UA."""
    es = [edge(f"/probe{i}.php", 2, 404) for i in range(30)]
    return agg(entity, start, es, ua="nuclei", n404=30, **kw)


def baseline_aggs(n_clients: int = 12, days: int = 5) -> list[SessionAgg]:
    rng = random.Random(3)
    out = []
    for d in range(days):
        for c in range(n_clients):
            routes = [edge("/"), edge("/products/{id}", rng.randint(3, 9)),
                      edge("/cart", rng.randint(1, 4))]
            if c % 3 == 0:
                routes.append(edge("/account", 2))
            out.append(agg(f"ip:203.0.113.{c + 1}", T0 + d * DAY + c * 900.0, routes))
    return out


def cfg_small(**kw) -> Config:
    c = Config(workers=1, partitions=4, join_shards=4, min_history=2, warmup_days=1.0,
               stop_min_sessions=10_000, outlier_threshold=0.8)
    for k, v in kw.items():
        setattr(c, k, v)
    return c


def build_state(tmp_path: Path, aggs: list[SessionAgg] | None = None, **kw) -> engine.State:
    cfg = cfg_small(**kw)
    tmp_path.mkdir(parents=True, exist_ok=True)
    f = tmp_path / "base.jsonl"
    write_aggs(f, aggs or baseline_aggs(), cfg)
    with engine.aggs_from_paths([f], cfg, purpose="baseline") as run:
        return engine.build_baseline(run, cfg)


# ------------------------------------------------------------------------------- state

def test_state_save_atomic_and_keeps_three_versions(tmp_path, monkeypatch):
    st = build_state(tmp_path)
    d = tmp_path / "state"
    for _ in range(4):
        v = st.save(d)
    assert v == 4
    assert (d / "CURRENT").read_text().strip() == "v0004"
    assert sorted(p.name for p in d.iterdir() if p.is_dir()) == ["v0002", "v0003", "v0004"]

    def boom(*a, **k):
        raise RuntimeError("disk full")
    monkeypatch.setattr(st.store, "save", boom)
    with pytest.raises(RuntimeError):
        st.save(d)
    assert (d / "CURRENT").read_text().strip() == "v0004"
    back = engine.State.load(d)
    assert len(back.store) == len(st.store) and back.version == 4


def test_state_load_missing_current_names_directory(tmp_path):
    with pytest.raises(FileNotFoundError, match=str(tmp_path)):
        engine.State.load(tmp_path)


def test_state_round_trip_gives_same_detection(tmp_path):
    st = build_state(tmp_path)
    live = [scan("ip:192.0.2.9", T0 + 6 * DAY), agg("ip:203.0.113.2", T0 + 6 * DAY)]
    r1 = engine.detect(live, st)
    st.save(tmp_path / "s")
    r2 = engine.detect(live, engine.State.load(tmp_path / "s"))
    assert json.dumps(r1, sort_keys=True) == json.dumps(r2, sort_keys=True)


# ------------------------------------------------------------------------------- detect

def test_detect_excludes_its_own_session_id(tmp_path):
    base = baseline_aggs()
    odd = agg("ip:203.0.113.200", T0 + 2 * DAY, [edge("/odd-a"), edge("/odd-b", 3)], ua="Firefox")
    st = build_state(tmp_path, base + [odd])
    rep = engine.detect([odd], st, detail=True)
    res = rep["results"][0]
    assert res["nn_session"] != odd.session_id
    assert res["nn_score"] < 1.0
    # without the exclusion the session would match itself perfectly
    hits = st.store.search(st.embedder.embed_one(fingerprint_agg(odd, st.profiles, st.cfg).tokens), 1)
    assert hits[0][1]["session_id"] in (odd.session_id, res["nn_session"])


def test_cluster_key():
    cfg = Config()
    assert engine.cluster_key("ip:198.51.100.7", cfg) == "198.51.100.0/24"
    assert engine.cluster_key("ip:198.51.100.7|curl", cfg) == "198.51.100.0/24"
    assert engine.cluster_key("key:apim/partner", cfg) == "key:apim/partner"


def test_one_24_with_five_ips_is_not_a_cluster(tmp_path):
    st = build_state(tmp_path)
    live = [scan(f"ip:192.0.2.{i}", T0 + 6 * DAY + i) for i in range(1, 6)]
    rep = engine.detect(live, st)
    assert rep["clusters"] == []
    live = [scan(f"ip:192.0.{i}.9", T0 + 6 * DAY + i) for i in range(1, 6)]
    rep = engine.detect(live, st)
    assert len(rep["clusters"]) == 1
    c = rep["clusters"][0]
    assert c["id"] == "C1" and c["size"] == 5 and c["cluster_keys"] == 5


def test_star_statistics(tmp_path):
    st = build_state(tmp_path)
    live = [scan(f"ip:192.0.{i}.9", T0 + 6 * DAY + i) for i in range(1, 5)]
    # a slightly different member: one extra route
    odd = scan("ip:192.0.9.9", T0 + 6 * DAY + 9)
    odd.edges.append(edge("/extra", 1, 404))
    rep = engine.detect(live + [odd], st)
    c = rep["clusters"][0]
    members = {a["session_id"]: a for a in rep["anomalies"] if a["cluster"]}
    assert c["centre"] in members
    assert 0 < c["min_similarity"] <= c["max_similarity"] <= 1.0
    for a in members.values():
        assert "CLUSTER" in a["types"] and a["cluster_score"] >= st.cfg.cluster_threshold - 1e-6


def test_suppression_and_exit_code(tmp_path):
    from webprint.analyst import analyse_all
    from webprint.cli import _exit_for
    st = build_state(tmp_path)
    rep = engine.detect([scan("ip:192.0.2.9", T0 + 6 * DAY, known_scanner=True)], st)
    a = rep["anomalies"][0]
    assert a["suppressed"] == "known scanner"
    analyse_all(rep)
    assert _exit_for(rep, 0) == 0


def test_related_sessions(tmp_path):
    st = build_state(tmp_path)
    ip = scan("ip:192.0.2.9", T0 + 6 * DAY, peers={"key:apim/leaked": 10})
    key = scan("key:apim/leaked", T0 + 6 * DAY + 1, peers={"ip:192.0.2.9": 10})
    rep = engine.detect([ip, key], st)
    by = {a["entity"]: a for a in rep["anomalies"]}
    assert by["ip:192.0.2.9"]["related"] == [key.session_id]
    assert by["key:apim/leaked"]["related"] == [ip.session_id]


def test_learn_adds_only_unflagged_sessions(tmp_path):
    st = build_state(tmp_path)
    before = len(st.store)
    ok = agg("ip:203.0.113.3", T0 + 6 * DAY)
    bad = scan("ip:192.0.2.9", T0 + 6 * DAY)
    rep = engine.detect([ok, bad], st, learn=True)
    flagged = {a["session_id"] for a in rep["anomalies"]}
    assert bad.session_id in flagged and ok.session_id not in flagged
    assert rep["learned"] == 1 and len(st.store) == before + 1
    idx = st.store.sid_index()
    assert ok.session_id in idx and bad.session_id not in idx


def test_detect_never_changes_state_without_learn(tmp_path):
    st = build_state(tmp_path)
    n, prof = len(st.store), len(st.profiles.profiles)
    engine.detect([agg("ip:192.0.2.77", T0 + 6 * DAY)], st)
    assert len(st.store) == n and len(st.profiles.profiles) == prof


def test_tune_sampled_and_full_agree(tmp_path):
    st = build_state(tmp_path)
    full = engine.tune(st)
    st.cfg.tune_max_queries = len(st.store) - 5
    samp = engine.tune(st)
    assert not full["sampled"] and samp["sampled"]
    assert samp["queries"] == len(st.store) - 5
    assert abs(full["suggested_outlier_threshold"] - samp["suggested_outlier_threshold"]) < 0.05
    assert engine.tune(st) == samp          # seeded
    small = build_state(tmp_path / "x", baseline_aggs(3, 2))
    with pytest.raises(ValueError):
        engine.tune(small)


def test_same_input_gives_byte_identical_report(tmp_path):
    live = [scan(f"ip:192.0.{i}.9", T0 + 6 * DAY + i) for i in range(1, 5)]
    live += [agg("ip:203.0.113.4", T0 + 6 * DAY + 50)]
    a = engine.detect(live, build_state(tmp_path / "a"), detail=True)
    b = engine.detect(list(reversed(live)), build_state(tmp_path / "b"), detail=True)
    assert json.dumps(a, sort_keys=True) == json.dumps(b, sort_keys=True)


def test_detect_on_empty_store_scores_minus_one(tmp_path):
    cfg = cfg_small()
    st = engine.State(cfg, ProfileStore(cfg), SparseStore())
    rep = engine.detect([agg("ip:192.0.2.1", T0)], st)
    assert rep["anomalies"][0]["nn_score"] == -1.0 and rep["anomalies"][0]["types"] == ["OUTLIER"]


def test_detect_without_a_baseline_guards_and_runs():
    """detect(baseline=False) (splunk/DESIGN.md 22.12): a target and an empty state only; no
    OUTLIER, null nn scores and thresholds.outlier, with the pattern layers on."""
    from webprint.target import Target
    cfg = cfg_small()
    assert cfg.patterns
    live = [agg("ip:192.0.2.1", T0)]
    tg = Target.parse(["192.0.2.1"])
    with pytest.raises(ValueError, match="needs a target"):
        engine.detect(live, engine.State.cold(cfg), baseline=False)
    with pytest.raises(ValueError, match="never learns"):
        engine.detect(live, engine.State.cold(cfg), target=tg, baseline=False, learn=True)
    st = engine.State.cold(cfg)
    st.version = 1
    with pytest.raises(ValueError, match="empty state"):
        engine.detect(live, st, target=tg, baseline=False)
    st = engine.State.cold(cfg)
    rep = engine.detect(live, st, target=tg, baseline=False)
    assert rep["anomalies"] == [] and len(rep["results"]) == 1
    r = rep["results"][0]
    assert r["types"] == [] and r["nn_score"] is None and r["nn_session"] is None
    assert not [s for s in r["signals"] if s["pillar"] == "novelty"]
    assert rep["thresholds"]["outlier"] is None and rep["score_distribution"] == {}
    assert rep["target"]["baseline"] == "none"
    assert len(st.store) == 0 and st.version == 0 and st.patterns is None


def test_workers_do_not_change_report_or_state(tmp_path):
    base = baseline_aggs()
    live = [scan(f"ip:192.0.{i}.9", T0 + 6 * DAY + i) for i in range(1, 5)]
    outs = []
    for w, parts in ((1, 4), (3, 7), (2, 1)):
        cfg = cfg_small(workers=w, partitions=parts)
        d = tmp_path / f"w{w}p{parts}"
        d.mkdir()
        write_aggs(d / "b.jsonl", base, cfg)
        write_aggs(d / "l.jsonl", live, cfg)
        with engine.aggs_from_paths([d / "b.jsonl"], cfg, purpose="baseline") as run:
            st = engine.build_baseline(run, cfg)
        with engine.aggs_from_paths([d / "l.jsonl"], cfg) as run:
            rep = engine.detect(run, st)
        st.save(d / "state")
        files = {}
        for f in sorted((d / "state" / "v0001").rglob("*")):
            if f.is_file() and f.name != "state.json":
                import gzip
                b = f.read_bytes()
                files[str(f.relative_to(d / "state"))] = gzip.decompress(b) if f.suffix == ".gz" else b
        outs.append((json.dumps(rep, sort_keys=True), files))
    assert outs[0][0] == outs[1][0] == outs[2][0]
    assert outs[0][1] == outs[1][1] == outs[2][1]


# ------------------------------------------------------------------------------- fingerprint

def _signals(a: SessionAgg, profiles=None, cfg=None) -> set[str]:
    cfg = cfg or cfg_small()
    return {s.kind for s in fingerprint_agg(a, profiles or ProfileStore(cfg), cfg).signals}


def test_signal_kinds_are_unique_and_in_table_order():
    assert len(SIGNAL_KINDS) == len(set(SIGNAL_KINDS)) == 54
    assert SIGNAL_KINDS[0] == "new_client" and SIGNAL_KINDS[-2:] == ("agent_ua", "cisa_ioc")


@pytest.mark.parametrize("build,kind,near", [
    (lambda: scan("ip:192.0.2.1", T0), "path_enumeration",
     lambda: agg("ip:192.0.2.1", T0, [edge(f"/p{i}", 1, 404) for i in range(14)], n404=14)),
    (lambda: agg("ip:192.0.2.1", T0, ua="sqlmap"), "scanner_ua",
     lambda: agg("ip:192.0.2.1", T0, ua="Chrome")),
    (lambda: agg("ip:192.0.2.1", T0, [edge("/login", 12, 401, "POST", login=True,
                                            login_failed=12)]), "credential_stuffing",
     lambda: agg("ip:192.0.2.1", T0, [edge("/login", 9, 401, "POST", login=True,
                                           login_failed=9)])),
    (lambda: agg("ip:192.0.2.1", T0, burst_routes=25), "machine_speed_crawl",
     lambda: agg("ip:192.0.2.1", T0, burst_routes=19)),
    (lambda: agg("ip:192.0.2.1", T0, agent_ua=["artex"]), "agent_ua",
     lambda: agg("ip:192.0.2.1", T0)),
    (lambda: agg("ip:192.0.2.1", T0, routes_window=150, think_p50=0.3, static_requests=0),
     "agentic_tempo",
     lambda: agg("ip:192.0.2.1", T0, routes_window=150, think_p50=1.5, static_requests=0)),
    (lambda: agg("ip:192.0.2.1", T0, [edge("/api/orders/{id}", 30, distinct_ids=30,
                                            ids_monotonic=True)]), "id_enumeration",
     lambda: agg("ip:192.0.2.1", T0, [edge("/api/orders/{id}", 30, distinct_ids=20,
                                           ids_monotonic=True)])),
    (lambda: agg("ip:192.0.2.1", T0, aspnet={"tilde": 6}), "aspnet_probe",
     lambda: agg("ip:192.0.2.1", T0, aspnet={"tilde": 4})),
    # a sustained crawl: 100 distinct paths in agentic_window, however slow each second is
    (lambda: agg("ip:192.0.2.1", T0, burst_routes=8, routes_window=120), "machine_speed_crawl",
     lambda: agg("ip:192.0.2.1", T0, burst_routes=8, routes_window=90)),
    # cache busting is judged on the requests the cache saw: WAF-blocked (N/A) ones do not count
    (lambda: agg("ip:192.0.2.1", T0, [edge("/search", 300, qkey_sets=300)],
                 cache={"MISS": 108, "N/A": 192}), "cache_bust",
     lambda: agg("ip:192.0.2.1", T0, [edge("/search", 300, qkey_sets=300)],
                 cache={"MISS": 108, "HIT": 192})),
    # a few 500s right after attack requests are evidence at any share
    (lambda: agg("ip:192.0.2.1", T0, [edge("/admin/users", 22), edge("/admin/users", 8, 500)],
                 s5xx_after_attack=8), "backend_errors",
     lambda: agg("ip:192.0.2.1", T0, [edge("/admin/users", 22), edge("/admin/users", 8, 500)])),
])
def test_signal_fires_and_near_miss_does_not(build, kind, near):
    assert kind in _signals(build())
    assert kind not in _signals(near())


def test_novelty_needs_history_and_skips_net_and_origin():
    cfg = cfg_small()
    ps = ProfileStore(cfg)
    for d in range(3):
        ps.update(agg("ip:203.0.113.1", T0 + d * DAY))
    new = agg("ip:203.0.113.1", T0 + 4 * DAY, [edge("/"), edge("/admin/export", 3)])
    sig = _signals(new, ps, cfg)
    assert "novel_route" in sig and "new_client" not in sig
    assert "new_client" in _signals(agg("ip:203.0.113.99", T0), ps, cfg)
    net = scan("net:192.0.2.0/24", T0, kind="net")
    assert not {s for s in _signals(net, ps, cfg) if s.startswith(("novel_", "new_", "rare_"))}


def test_batch_popularity_suppresses_rare_route():
    cfg = cfg_small(warmup_days=0.0)
    ps = ProfileStore(cfg)
    ps.update(agg("ip:203.0.113.1", T0))
    ps.window_start = T0 - 10 * DAY
    a = agg("ip:203.0.113.50", T0 + DAY, [edge("/new-page", 5)])
    assert "rare_route" in {s.kind for s in fingerprint_agg(a, ps, cfg).signals}
    others = [agg(f"ip:203.0.113.{60 + i}", T0 + DAY, [edge("/new-page", 5)]) for i in range(3)]
    batch = BatchStats.from_aggs([a] + others, cfg.popularity_cap)
    assert batch.route_entities["GET /new-page"] == 4
    assert "rare_route" not in {s.kind for s in fingerprint_agg(a, ps, cfg, batch).signals}


def test_rare_route_skips_the_entitys_own_routes():
    """A route only this entity uses (its own API operations) is its habit, not a rarity."""
    cfg = cfg_small(warmup_days=0.0)
    ps = ProfileStore(cfg)
    for d in range(3):
        ps.update(agg("key:apim/app", T0 + d * DAY, [edge("/own-op", 5)]))
    ps.window_start = T0 - 10 * DAY
    again = agg("key:apim/app", T0 + 4 * DAY, [edge("/own-op", 5)])
    assert "rare_route" not in _signals(again, ps, cfg)
    other = agg("ip:203.0.113.77", T0 + 4 * DAY, [edge("/own-op", 5)])
    assert "rare_route" in _signals(other, ps, cfg)


def test_shared_key_leaves_per_client_signals_to_the_ip_sessions():
    """A key used from many networks (a public app's key) mixes clients like an origin session:
    with client IPs on every request, enumeration is the clients' ip: sessions' finding."""
    cfg = cfg_small()
    ps = ProfileStore(cfg)
    for d in range(12):
        ps.update(agg("key:apim/mobile", T0 + d * DAY, [edge("/api/orders/{id}", 5)],
                      nets={f"10.{d}.0.0/24": 5}, ok_nets=[f"198.18.{d}.0/24"]))
    enum = [edge("/api/orders/{id}", 600, distinct_ids=600, ids_monotonic=True)]
    shared = agg("key:apim/mobile", T0 + 13 * DAY, enum)
    assert "id_enumeration" not in _signals(shared, ps, cfg)
    # without client IPs (APIM without CallerIpAddress) the key session is the only witness
    blind = agg("key:apim/mobile", T0 + 13 * DAY, enum, ips={})
    assert "id_enumeration" in _signals(blind, ps, cfg)
    # a key with a stable network keeps every signal
    ps2 = ProfileStore(cfg)
    for d in range(12):
        ps2.update(agg("key:apim/partner", T0 + d * DAY, [edge("/api/orders/{id}", 5)]))
    assert "id_enumeration" in _signals(agg("key:apim/partner", T0 + 13 * DAY, enum), ps2, cfg)


def test_profile_merge_keeps_the_members_of_a_full_set():
    """ProfileStore.merge (the partitions of a baseline into one store): a set that reached
    profile_set_cap keeps its members and its full bit (0.1.9: the merge copied the full bit
    first, so _merge skipped the set and the merged profile lost every member of it; the JS
    engine, which builds one store, kept them: the 1M fixture's state digests differed)."""
    cfg = cfg_small(profile_set_cap=4)
    part = ProfileStore(cfg)
    for d in range(6):
        part.update(agg("key:apim/mobile", T0 + d * DAY, ok_nets=[f"198.18.{d}.0/24"]))
    p = part.profiles["key:apim/mobile"]
    assert p.is_full("nets") and p.size("nets") == 4
    merged = ProfileStore(cfg)
    merged.merge(part)
    q = merged.profiles["key:apim/mobile"]
    assert q.is_full("nets") and q.set("nets") == p.set("nets") and q.full == p.full


def test_fingerprint_is_pure_and_deterministic():
    cfg = cfg_small()
    a = scan("ip:192.0.2.1", T0)
    before = json.dumps(a.to_dict(), sort_keys=True)
    f1 = fingerprint_agg(a, ProfileStore(cfg), cfg)
    f2 = fingerprint_agg(a, ProfileStore(cfg), cfg)
    assert json.dumps(a.to_dict(), sort_keys=True) == before
    assert f1.tokens == f2.tokens and f1.text == f2.text
    assert f1.text.startswith("Key Signals: ") and "Session Summary: Client" in f1.text
    sev = [s.severity for s in f1.signals]
    assert sev == sorted(sev, reverse=True)


def test_quantised_weights_and_stop_list():
    assert [qn(x) for x in (0, 1, 2, 3, 10, 100)] == [0, 1, 1, 3, 7, 63]
    cfg = cfg_small()
    a = agg("ip:192.0.2.1", T0, [edge("/x", 40)])
    b = agg("ip:192.0.2.1", T0, [edge("/x", 45)])
    assert tokens_of(a, []) == tokens_of(b, [])        # 40 and 45 quantise to 31
    df = {"route:GET /x": 90, "sig:path_enumeration": 99, "ua:Chrome": 40}
    cfg.stop_min_sessions = 100
    assert learn_stop_tokens(df, 100, cfg) == ["route:GET /x"]
    assert learn_stop_tokens(df, 50, cfg) == []
    assert "status:2xx" in STOP_TOKENS


# ------------------------------------------------------------------------------- store

def _rand_rows(n: int, dim: int = 64, seed: int = 1) -> list[dict]:
    rng = random.Random(seed)
    return [normalise({rng.randrange(dim): rng.choice([1.0, 2.0, -1.0, 0.5])
                       for _ in range(rng.randint(1, 6))}) for _ in range(n)]


def _brute(rows, q, k, skip=(), only=None, metas=None):
    c = [(dot(q, r), i) for i, r in enumerate(rows) if i not in skip
         and (only is None or metas[i]["entity"] == only)]
    return sorted(c, key=lambda t: (-t[0], t[1]))[:k]


def _metas(n: int) -> list[dict]:
    return [{"session_id": f"s{i}", "entity": f"ip:e{i % 13}", "kind": "ip",
             "start": float(i), "signals": ["path_enumeration"] if i % 4 == 0 else []}
            for i in range(n)]


@pytest.mark.parametrize("seg_rows,cells", [(7, 64), (50, 1 << 20), (10_000, 300)])
def test_store_search_equals_brute_force(seg_rows, cells):
    rows = _rand_rows(200)
    rows += rows[:15]                 # exact duplicates collapse but still score 1.0
    metas = _metas(len(rows))
    st = SparseStore(64, segment_rows=seg_rows, block_cells=cells)
    st.add(rows, metas)
    for j in range(0, len(rows), 7):
        hits, own = st.search_with_own(rows[j], 5, metas[j]["entity"],
                                       exclude_ids=frozenset({f"s{j}"}))
        assert [(s, m["row"]) for s, m in hits] == _brute(rows, rows[j], 5, {j})
        ob = _brute(rows, rows[j], 1, {j}, metas[j]["entity"], metas)
        assert (own[0], own[1]["row"]) == ob[0]
        h2 = st.search(rows[j], 3, only_entity="ip:e3")
        assert [(s, m["row"]) for s, m in h2] == _brute(rows, rows[j], 3, (), "ip:e3", metas)
    assert st.search_with_own(rows[200], 1, "x", exclude_ids=frozenset({"s200"}))[0][0][0] == 1.0
    q = st._query_csr(rows)
    bh = st.search_many(q, 3, [m["entity"] for m in metas], list(range(len(rows))))
    for j in range(len(rows)):
        assert bh.top_rows[j] == [i for _, i in _brute(rows, rows[j], 3, {j})]
    rng = st.range(rows[3], 0.5)
    assert [m["row"] for _, m in rng] == [i for s, i in _brute(rows, rows[3], 999) if s >= 0.5]
    pairs = st.range_many(st._query_csr(rows[:10]), 0.6)
    assert pairs == sorted((a, b, dot(rows[a], rows[b])) for a in range(10)
                           for b in range(len(rows)) if dot(rows[a], rows[b]) >= 0.6)


def test_store_ties_go_to_older_row_and_zero_overlap_fills_k():
    st = SparseStore(16)
    r = normalise({1: 1.0})
    st.add([r, r, r, normalise({5: 1.0})], _metas(4))
    hits = st.search(normalise({9: 1.0}), 3)
    assert [m["row"] for _, m in hits] == [0, 1, 2] and all(s == 0.0 for s, _ in hits)
    hits = st.search(r, 2, exclude_ids=frozenset({"s0"}))
    assert [m["row"] for _, m in hits] == [1, 2]


def test_store_upsert_remove_compact_save_load(tmp_path):
    rows = _rand_rows(60)
    metas = _metas(60)
    st = SparseStore(64, segment_rows=16)
    st.add(rows, metas)
    st.add([rows[0]], [dict(metas[1])])           # upsert s1
    assert len(st) == 60 and st.n_rows == 61
    assert st.remove(["s2", "s3", "nope"]) == 2
    q = rows[10]
    before = [(s, m["session_id"]) for s, m in st.search(q, 5)]
    st.save(tmp_path / "v")
    back = SparseStore.load(tmp_path / "v")
    assert [(s, m["session_id"]) for s, m in back.search(q, 5)] == before
    back.compact()
    assert [(s, m["session_id"]) for s, m in back.search(q, 5)] == before
    assert back.n_rows == len(back) == 58
    # extend appends without touching sealed segments; a later save hard-links them
    back.add([rows[5]], [{"session_id": "new", "entity": "ip:z", "kind": "ip", "start": 99.0}])
    back.save(tmp_path / "v2")
    back.save(tmp_path / "v3")
    a, b = tmp_path / "v2" / "seg0000" / "data.npy", tmp_path / "v3" / "seg0000" / "data.npy"
    assert a.read_bytes() == b.read_bytes()
    st2 = SparseStore.load(tmp_path / "v3")
    assert st2.stats()["alive"] == 59 and st2.stats()["longest_postings"]


def test_store_loo():
    rows = _rand_rows(30)
    st = SparseStore(64)
    st.add(rows, _metas(30))
    loo = st.loo([0, 5, 9])
    for j, v in zip([0, 5, 9], loo):
        assert v == _brute(rows, rows[j], 1, {j})[0][0]
    one = SparseStore(64)
    one.add(rows[:1], _metas(1))
    assert one.loo([0]) == [float("-inf")]


def test_store_pure_path_matches_numpy(tmp_path):
    code = ("import json,sys;sys.path.insert(0,'tests');from test_engine import _rand_rows,_metas;"
            "from webprint.store import SparseStore;rows=_rand_rows(80);rows+=rows[:5];"
            "st=SparseStore(64,segment_rows=20);st.add(rows,_metas(len(rows)));"
            "print(json.dumps([[(s,m['row']) for s,m in st.search_with_own(r,4,'ip:e1',"
            "exclude_ids=frozenset({'s%d'%j}))[0]] for j,r in enumerate(rows)]))")
    root = Path(__file__).parent.parent
    outs = []
    for pure in ("0", "1"):
        env = dict(os.environ, WEBPRINT_PURE=pure)
        p = subprocess.run([sys.executable, "-c", code], cwd=root, env=env, capture_output=True,
                           text=True, check=True)
        outs.append(p.stdout)
    assert outs[0] == outs[1]


# ------------------------------------------------------------------------------- parallel

def test_spill_runs_and_merges_equal_sorting(tmp_path):
    from webprint import parallel
    rng = random.Random(5)
    recs = [(rng.choice("abc"), rng.random(), i) for i in range(5000)]
    for n, i in enumerate(range(0, 5000, 400)):
        parallel.write_run(tmp_path / f"r{n:03d}.run", sorted(recs[i:i + 400]), n % 2 == 0)
    merged = list(parallel.merge_runs(tmp_path, fanin=3))
    assert merged == sorted(recs)


def test_plan_from_records_equals_reference():
    """The parallel plan on the user's sample equals parse → correlate → sessionize."""
    from webprint.aggregate import acc_factory, to_aggs
    from webprint.sessionize import sessionize
    recs = json.loads((Path(__file__).parent / "fixtures" / "sample.json").read_text())
    cfg = cfg_small(min_events_ip=1)
    with engine.aggs_from_records(recs + recs, cfg) as run:      # duplicates removed exactly
        got = [a.to_dict() for a in run]
        assert run.parse_stats["duplicates"] >= len(recs) - 1
    reqs = engine.requests_from_records(recs, cfg)
    ref = [a.to_dict() for a in to_aggs(sessionize(reqs, cfg, acc_factory(cfg)), cfg)]
    assert got == ref and got


# ------------------------------------------------------------------------------- CLI

def test_cli_usage_and_missing_state(tmp_path, capsys):
    from webprint.cli import main
    assert main(["detect"]) == 64
    assert main(["nosuch"]) == 64
    f = tmp_path / "x.jsonl"
    f.write_text("")
    assert main(["detect", str(f), "--state", str(tmp_path / "none")]) == 1
    assert main(["tune", "--state", str(tmp_path / "none")]) == 1


def test_cli_baseline_tune_detect_exit_codes(tmp_path, capsys):
    from webprint.cli import main
    cfg = cfg_small()
    write_aggs(tmp_path / "b.jsonl", baseline_aggs(), cfg)
    write_aggs(tmp_path / "l.jsonl", [scan("ip:192.0.2.9", T0 + 6 * DAY)], cfg)
    (tmp_path / "c.json").write_text(json.dumps({"min_history": 2, "warmup_days": 1.0}))
    st = str(tmp_path / "st")
    assert main(["baseline", str(tmp_path / "b.jsonl"), "--state", st, "--config",
                 str(tmp_path / "c.json"), "--workers", "1"]) == 0
    assert main(["tune", "--state", st, "--apply"]) == 0
    rep = tmp_path / "r.json"
    assert main(["detect", str(tmp_path / "l.jsonl"), "--state", st, "--report", str(rep)]) == 2
    out = capsys.readouterr().out
    assert "[OUTLIER" in out and "ip:192.0.2.9" in out
    assert json.loads(rep.read_text())["anomalies"][0]["analysis"]["risk_score"] >= 1
    assert main(["detect", str(tmp_path / "l.jsonl"), "--state", st, "--min-risk", "11"]) == 0
    assert main(["export", str(tmp_path / "l.jsonl"), "--out", str(tmp_path / "e.jsonl")]) == 0
    assert main(["catalogue", "--out", str(tmp_path / "cat.md")]) == 0


# ------------------------------------------------------------------------------- benchmarks

@pytest.mark.skipif(not BENCH, reason="set WEBPRINT_BENCH=1 to run micro-benchmarks")
def test_bench_fingerprint_agg():
    cfg = cfg_small()
    ps = ProfileStore(cfg)
    for a in baseline_aggs():
        ps.update(a)
    aggs = baseline_aggs(40, 3) + [scan(f"ip:192.0.{i}.9", T0 + i) for i in range(40)]
    n, t0 = 0, time.perf_counter()
    while time.perf_counter() - t0 < 1.0:
        for a in aggs:
            fingerprint_agg(a, ps, cfg)
        n += len(aggs)
    rate = n / (time.perf_counter() - t0)
    print(f"\nfingerprint_agg: {rate:,.0f} sessions/s")
    assert rate > 0


@pytest.mark.skipif(not BENCH, reason="set WEBPRINT_BENCH=1 to run micro-benchmarks")
def test_bench_store_scoring_block():
    rows = _rand_rows(100_000, 2048, seed=2)
    st = SparseStore(2048)
    st.add(rows, _metas(len(rows)))
    q = st._query_csr(rows[:256])
    st.search_many(q, 3, [None] * 256, [None] * 256)
    t0 = time.perf_counter()
    st.search_many(q, 3, [None] * 256, [None] * 256)
    dt = time.perf_counter() - t0
    print(f"\nsearch_many: {256 / dt:,.0f} queries/s against {len(rows):,} rows "
          f"({256 * len(rows) / dt / 1e6:,.0f} M row-scores/s)")
    assert math.isfinite(dt)
