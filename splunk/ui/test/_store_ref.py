"""Reference results of webprint.store for vdb.test.mjs (builder C).

Usage: python3 _store_ref.py <out_dir> [seed]
Writes <out_dir>/input.json (rows, metas, queries: the JS test replays them), <out_dir>/ref.json
(results of every operation) and the saved store under <out_dir>/vectors/.
"""
import json
import math
import random
import sys
from array import array
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT))

from webprint import engine  # noqa: E402
from webprint.store import SparseStore  # noqa: E402
from webprint.vectors import f32  # noqa: E402

DIM = 64


def enc(x):
    if isinstance(x, float):
        if math.isnan(x):
            return "nan"
        if math.isinf(x):
            return "inf" if x > 0 else "-inf"
        return x
    if isinstance(x, (list, tuple)):
        return [enc(v) for v in x]
    if isinstance(x, dict):
        return {k: enc(v) for k, v in x.items()}
    return x


def make_rows(rng, n, protos):
    rows = []
    for _ in range(n):
        if protos and rng.random() < 0.35:
            rows.append(dict(rng.choice(protos)))          # exact duplicates
            continue
        nnz = rng.randint(1, 12)
        cols = sorted({min(DIM - 1, int(rng.paretovariate(1.2)) - 1 + rng.randint(0, 3))
                       for _ in range(nnz)})
        vals = [rng.choice([1.0, 2.0, 3.0, rng.random()]) for _ in cols]
        nrm = math.sqrt(sum(v * v for v in vals))
        r = {c: f32(v / nrm) for c, v in zip(cols, vals)}
        rows.append(r)
        if rng.random() < 0.3:
            protos.append(r)
    return rows


def csr(rows):
    ptr, ind, dat = array("q", [0]), array("i"), array("f")
    for r in rows:
        for j in sorted(r):
            ind.append(j)
            dat.append(r[j])
        ptr.append(len(ind))
    return ptr, ind, dat


def main():
    out = Path(sys.argv[1])
    seed = int(sys.argv[2]) if len(sys.argv) > 2 else 7
    rng = random.Random(seed)
    out.mkdir(parents=True, exist_ok=True)
    protos = []
    ents = [f"10.0.{i // 4}.{i}" for i in range(23)] + ["k\u00e9y-\u4e2d", "user@example.org"]
    kinds = ["ip", "key", "user", "net", "origin", "weird"]
    sigs = ["sqli", "xss", "scan", "burst", "\u00fcml"]
    batches, t = [], 1_700_000_000.0
    all_sids = []
    for b in range(4):
        rows = make_rows(rng, 70, protos)
        metas = []
        for r in rows:
            e = rng.choice(ents)
            t += rng.choice([0.0, 1.5, 30.0, 0.9999996, 600.25])
            if all_sids and rng.random() < 0.08:
                sid = rng.choice(all_sids)                    # upsert
            elif rng.random() < 0.1:
                sid = f"custom-{len(all_sids)}"
            else:
                sid = None
            m = {"entity": e, "start": t, "kind": rng.choice(kinds),
                 "signals": rng.sample(sigs, rng.randint(0, 2)),
                 "max_severity": rng.randint(0, 3)}
            if rng.random() < 0.2:
                m["display"] = e.upper()
            if sid is None:
                from webprint.store import derived_sid
                sid = derived_sid(e, t)
            m["session_id"] = sid
            all_sids.append(sid)
            metas.append(m)
        batches.append({"rows": [[list(r.keys()), list(r.values())] for r in rows], "metas": metas})
    removes = rng.sample(all_sids, 15)
    queries = make_rows(rng, 40, protos[:])
    q_ents = [rng.choice(ents + [None, "absent"]) for _ in queries]
    inp = {"dim": DIM, "segment_rows": 50, "batches": batches, "removes": removes,
           "queries": [[list(q.keys()), list(q.values())] for q in queries], "q_ents": q_ents}

    st = SparseStore(DIM, 50, 1 << 12)
    ref = {}
    for i, b in enumerate(batches):
        rows = [dict(zip(c, v)) for c, v in b["rows"]]
        p, ind, dat = csr(rows)
        st.add_csr(p, ind, dat, b["metas"])
        if i == 1:
            ref["removed"] = st.remove(removes)
    n = st.n_rows
    own_ids = [rng.randrange(-1, n) for _ in queries]
    own_ids = [o if o >= 0 else None for o in own_ids]
    inp["own_ids"] = own_ids
    Q = csr(queries)
    for k in (1, 3, 5):
        bh = st.search_many(Q, k, q_ents, own_ids)
        ref[f"search_many_{k}"] = {name: [enc(x if not isinstance(x, list) else list(x))
                                          for x in getattr(bh, name)]
                                   for name in ("nn_score", "nn_row", "own_score", "own_row",
                                                "top_rows", "top_scores")}
    ref["search"] = []
    for q, e in zip(queries[:12], q_ents):
        a = [(s, m["row"]) for s, m in st.search(q, 4)]
        b2 = [(s, m["row"]) for s, m in st.search(q, 4, exclude_entity=e)] if e else []
        c = [(s, m["row"]) for s, m in st.search(q, 4, only_entity=e)] if e else []
        hits, own = st.search_with_own(q, 3, e or "none", exclude_ids=frozenset(removes[:3] + all_sids[:5]))
        ref["search"].append(enc({"a": a, "b": b2, "c": c, "w": [(s, m["row"]) for s, m in hits],
                                  "own": [own[0], own[1]["row"]] if own else None}))
    ref["range"] = [enc([(s, m["row"]) for s, m in st.range(q, 0.3)]) for q in queries[:10]]
    ref["range_many"] = enc([list(x) for x in st.range_many(csr(queries[:10]), 0.9)])
    loo_rows = list(range(0, n, 7))
    inp["loo_rows"] = loo_rows
    ref["loo"] = enc(st.loo(loo_rows))
    ref["metas"] = enc([st.meta(i) for i in range(0, n, 11)])
    ref["stats_before"] = st.stats()
    # cluster links over the queries plus duplicates (engine._links_np)
    lq = queries + queries[:15]
    le = [rng.choice(ents[:6]) for _ in lq]
    inp["link_rows"] = [[list(q.keys()), list(q.values())] for q in lq]
    inp["link_ents"] = le
    tmp = SparseStore(DIM, len(lq), 1 << 10)
    sub = csr(lq)
    tmp.add_csr(*sub, [{"session_id": f"q{i}", "entity": e, "start": 0.0} for i, e in enumerate(le)])
    ref["links"] = {}
    for thr in (0.5, 0.9, 0.97):
        deg, best, roots = engine._links_np(tmp, sub, le, len(lq), thr)
        ref["links"][str(thr)] = enc({"deg": deg, "best": best, "roots": roots})
    st.save(out / "vectors")
    ref["stats_after"] = st.stats()
    ref["n_rows_after"] = st.n_rows
    more = rng.sample(sorted(st.sid_index()), 70)
    inp["removes2"] = more
    ref["removed2"] = st.remove(more)
    st.save(out / "vectors_c")              # dead > 20%: compacts first
    ref["n_rows_compacted"] = st.n_rows
    bh = st.search_many(Q, 3, q_ents, [None] * len(queries))
    ref["search_many_c"] = {name: [enc(x if not isinstance(x, list) else list(x)) for x in getattr(bh, name)]
                            for name in ("nn_score", "nn_row", "own_score", "own_row", "top_rows", "top_scores")}
    (out / "input.json").write_text(json.dumps(inp))
    (out / "ref.json").write_text(json.dumps(ref))


if __name__ == "__main__":
    main()
