"""Cross-session classification rollups (DESIGN.md 13.14, classification sections C.4, C.7,
C.11, F.4 and F.5): campaigns, Threat IPs rows and the report.classify time series.

Every rollup is a pure function of the member sessions' packed classifications
(``classify.pack``, the ``_Live.cls`` column) and a few per-session columns the parent keeps
(start, end, requests, entity, the sequence signature, the first limit event, the top host).
Labels stay per session: a campaign or an address gets a summary of its sessions, never a
new verdict, and nothing here changes a score, a verdict, the ranking or a campaign id.

Comparisons, integer sums and one square root (``sched_period_s``) only, in a fixed order, so
the JS twin ``splunk/ui/src/engine/rollup.js`` gives the same bytes.
"""
from __future__ import annotations

import math
from bisect import bisect_right

from . import classify as C
from . import classify_rules as CR

R = C.R
ROLLUP_VERSION = 1
ROTATE_SCAN = 1024        # member starts scanned after one limit event (rotate_after_limit)
RESUME_SCAN = 64          # earlier sessions of one address scanned for a resumption
ACCOUNTS_CAP = 64         # distinct key: / user: peers counted per address
SCHED_MIN = 4             # sessions needed for a schedule period
SCHED_CV = 0.1            # inter-start gap CV at most this: a schedule
POST_ORDER = ("abandon", "pass", "pause", "slow", "persist", "continue")
SERIES_SCALES = (60, 900, 86400)
SERIES_SPAN = {60: 86400, 900: 14 * 86400}       # the 1 min series covers the last 24 h, etc.
CLAIM_SIGNALS = ("agent_ua", "scanner_ua", "scripted_client")
TOOLING_MAX = 8


def _rank(cell: dict, label: str) -> int:
    for x in cell["l"]:
        lab, _, c = x.partition(":")
        if lab == label:
            return {"l": 1, "m": 2, "h": 3}[c]
    return 0


def _tier_max(tiers: dict) -> str:
    return next((t for t in R["tiers"] if tiers.get(t)), "none")


def _outcome_max(a, b):
    order = (None,) + CR.OUTCOMES
    return a if order.index(a) >= order.index(b) else b


# --- coordination of a campaign's member sessions (C.3, C.7, C.11) ---------------------------

def coordination(ms: list, cfg) -> dict:
    """`ms`: member dicts (start, end, entity, net, seq, lim, host) in (start, entity) order."""
    n = len(ms)
    ents = {m["entity"] for m in ms}
    nets = {m["net"] for m in ms}
    cnt: dict = {}
    for m in ms:
        s = m.get("seq")
        if s is not None:
            cnt[s] = cnt.get(s, 0) + 1
    share = rep_nets = None
    rep = 0
    if cnt:
        modal = min(cnt, key=lambda s: (-cnt[s], s))
        rep = cnt[modal]
        share = round(rep / n, 3)
        rep_nets = len({m["net"] for m in ms if m.get("seq") == modal})
    # most member sessions active at once ([start, end] closed: a start before an end)
    ev = sorted([(m["start"], 0) for m in ms] + [(m["end"], 1) for m in ms])
    cur = best = 0
    for _t, k in ev:
        if k == 0:
            cur += 1
            if cur > best:
                best = cur
        else:
            cur -= 1
    # limit events followed within rotate_s by a session start of another member entity on the
    # same host
    starts = [m["start"] for m in ms]
    rot = 0
    rs = float(cfg.rotate_s)
    for m in ms:
        lim = m.get("lim")
        if lim is None:
            continue
        i = bisect_right(starts, lim)
        end = min(n, i + ROTATE_SCAN)
        while i < end and starts[i] <= lim + rs:
            o = ms[i]
            if o["entity"] != m["entity"] and o.get("host") == m.get("host"):
                rot += 1
                break
            i += 1
    return {"sessions": n, "entities": len(ents), "networks": len(nets),
            "seq_repeat": rep, "seq_repeat_share": share, "seq_rep_networks": rep_nets,
            "sess_overlap_max": best, "rotate_after_limit": rot}


# --- campaign classification (F.5) ----------------------------------------------------------

def tooling_of_event(e: dict, cx: dict | None) -> dict | None:
    """A campaign.tooling entry of a joined host episode whose CISA hits name the tool on the
    host (hash, command line, artefact path); None otherwise."""
    if not isinstance(cx, dict) or e.get("source") not in CR.TOOLING_SOURCES:
        return None
    cats = sorted(c for c in (cx.get("categories") or {})
                  if c in R["tooling_high"] or c in R["tooling_medium"])
    if not cats:
        return None
    return {"ids": list((cx.get("ids") or [])[:3]), "cats": cats, "source": e["source"],
            "host": e.get("device", "") or "", "ts": e["ts"],
            "join": "high" if e.get("confidence") == "strong" else "low"}


def tooling_union(cur: list, add) -> list:
    """Campaign.tooling: at most TOOLING_MAX entries by (ts, ids), no duplicates."""
    out: dict = {}
    for t in list(cur or ()) + list(add or ()):
        out.setdefault((t["ts"], ",".join(t["ids"]), t["source"], t["host"]), t)
    return [dict(out[k]) for k in sorted(out)][:TOOLING_MAX]


def _lab(label: str, conf: str, score: int, because: list, against=(), missing=()) -> dict:
    return {"label": label, "confidence": conf, "score": score, "because": list(because),
            "against": list(against), "missing": list(missing), "caveat": R["caveat"][label]}


def campaign(ms: list, cfg, *, tooling=(), kill_chain: dict | None = None,
             cisa: dict | None = None) -> dict:
    """campaigns[].classification from this run's member sessions (`ms`: dicts with cls,
    start, end, entity, net, requests, seq, lim, host, sigs) in (start, entity) order."""
    n = len(ms)
    cells = [C.unpack(m["cls"]) for m in ms]
    mix = {p: 0 for p in R["primaries"]}
    tiers = {t: 0 for t in R["tiers"]}
    outcome = None
    for c in cells:
        mix[c["p"]] += 1
        tiers[c["a"]] += 1
        outcome = _outcome_max(outcome, c["o"])
    if isinstance(kill_chain, dict) and kill_chain.get("confirmed_by"):
        outcome = "confirmed"
    co = coordination(ms, cfg)
    labels: dict = {}
    # adaptive: at least two members adaptive >= medium, one and a rotation after a limit, or
    # every member (a one-session campaign reads as its session)
    ad = sum(1 for c in cells if _rank(c, "adaptive") >= 2)
    if ad >= 2 or (ad >= 1 and (co["rotate_after_limit"] >= 1 or ad == n)):
        because = [f"{ad} member session(s) with adaptive automation (at least medium)"]
        if co["rotate_after_limit"]:
            because.append(f"{co['rotate_after_limit']} limit event(s) followed by another "
                           f"member starting on the same host within {C.num(cfg.rotate_s)} s")
        labels["adaptive"] = _lab("adaptive", "high" if ad >= 3 else "medium", ad, because)
    # scripted: most requests from scripted sessions; a repeated sequence across networks;
    # several members at once
    req = sum(m["requests"] for m in ms)
    req_s = sum(m["requests"] for m, c in zip(ms, cells) if _rank(c, "scripted") >= 1)
    pts = 0
    because = []
    if req and 2 * req_s >= req:
        pts += 2
        because.append(f"{req_s} of {req} requests from scripted member sessions")
    if (co["seq_repeat_share"] is not None and co["seq_repeat_share"] >= 0.5
            and co["seq_rep_networks"] >= 2):
        pts += 1
        because.append(f"{co['seq_repeat']} member sessions repeat one request sequence from "
                       f"{co['seq_rep_networks']} networks")
    if co["sess_overlap_max"] >= 4:
        pts += 1
        because.append(f"up to {co['sess_overlap_max']} member sessions active at once")
    if pts:
        labels["scripted"] = _lab("scripted", RANK3[min(pts, 3)], pts, because)
    # interactive: at least half the members interactive and none scripted at high
    it = sum(1 for c in cells if _rank(c, "interactive") >= 1)
    if n and 2 * it >= n and not any(_rank(c, "scripted") == 3 for c in cells):
        labels["interactive"] = _lab("interactive", "medium" if 5 * it >= 4 * n else "low", it,
                                     [f"{it} of {n} member sessions with human-like pacing"])
    # AI tiers: tooling recorded by host telemetry on the campaign; suspected from members
    tl = [t for t in tooling or () if t.get("join") == "high"]
    tconf = C.tooling_confidence(tl)
    if tconf:
        labels["ai_confirmed"] = _lab(
            "ai_confirmed", tconf, len(tl),
            [f"{t['source']} on {t['host'] or '?'}: {', '.join(t['ids'])} (campaign join)"
             for t in tl[:R["because_max"]]])
    # a behaviour-only member (react effect behaviour_only, no external corroborator) counts
    # toward low only: medium needs two members that each have an external corroborator
    sus = sum(1 for c in cells if c["ai"] == "s")
    if sus and "ai_confirmed" not in labels:
        bo = sum(1 for m, c in zip(ms, cells) if c["ai"] == "s" and _behaviour_only(m))
        because = [f"{sus} member session(s) with suspected AI assistance"]
        if bo:
            because.append(f"{bo} of them behaviour only (no external corroborator)")
        labels["ai_suspected"] = _lab("ai_suspected", "medium" if sus - bo >= 2 else "low",
                                      sus, because)
    reason = None
    i, s = labels.get("interactive"), labels.get("scripted")
    if (i is not None and s is not None and C.CONF_RANK[i["confidence"]] >= 2
            and C.CONF_RANK[s["confidence"]] >= 2):
        reason = "conflicting"
    elif not any(lab in labels for lab in CR.BEHAVIOUR):
        reason = "no_label"
    primary = ("mixed" if reason == "conflicting"
               else next((lab for lab in R["primary_order"] if lab in labels), "unknown"))
    ai = ("confirmed" if "ai_confirmed" in labels
          else "suspected" if "ai_suspected" in labels else "unconfirmed")
    claims = []
    for k in CLAIM_SIGNALS:
        ns = sum(1 for m in ms if k in (m.get("sigs") or ()))
        if ns:
            claims.append({"kind": k, "value": f"{ns} session(s)", "note": R["claim_note"]})
    if isinstance(cisa, dict):
        for cat in sorted(cisa.get("categories") or {}):
            if cat in R["cisa_claim_categories"]:
                claims.append({"kind": "cisa_" + cat, "value": cat, "note": R["claim_note"]})
    tier = _tier_max(tiers)
    ex = {"primary": primary, "labels": [labels[lab] for lab in R["labels"] if lab in labels],
          "unknown_reason": reason, "ai": ai,
          "tooling": [{"ids": list(t["ids"]), "source": t["source"], "host": t["host"],
                       "ts": t["ts"], "join": t["join"]} for t in tl]}
    out = {"version": ROLLUP_VERSION, "primary": primary,
           "attack": {"tier": tier, "tiers": tiers, "outcome": outcome},
           "exec_mix": {p: k for p, k in mix.items() if k},
           "labels": ex["labels"], "unknown_reason": reason,
           "unknown_share": round(mix["unknown"] / n, 3) if n else None,
           "coordination": co, "tooling": ex["tooling"], "claims": claims, "ai": ai}
    out["statement"] = statement(out)
    return out


RANK3 = (None, "low", "medium", "high")


def _behaviour_only(m: dict) -> bool:
    """A member whose ai_suspected rests on reaction signals alone (react.pack effect)."""
    from . import react as RX
    c = RX.unpack(m.get("rx") or 0)
    return c is not None and c["eff"] == "behaviour_only"


def statement(c: dict) -> str:
    """The statement of a campaign or address rollup (the session templates)."""
    return C.statement(c["attack"]["tier"], {"primary": c["primary"], "labels": c["labels"],
                                            "unknown_reason": c["unknown_reason"],
                                            "tooling": c.get("tooling") or []})


def retier(c: dict, old: str, new: str) -> None:
    """A member's attack tier changed (analyse_all): the tier counts, the max and the
    statement follow."""
    t = c["attack"]["tiers"]
    t[old] -= 1
    t[new] += 1
    c["attack"]["tier"] = _tier_max(t)
    if "statement" in c:
        c["statement"] = statement(c)


# --- Threat IPs rows (F.5) ------------------------------------------------------------------

def address(ss: list, cfg) -> dict:
    """ips.rows[].classify from the address's sessions (`ss`: dicts with cls, start, end,
    requests, entity, seq, post, camp, peers) in (start, entity) order."""
    n = len(ss)
    cells = [C.unpack(s["cls"]) for s in ss]
    mix = {p: 0 for p in R["primaries"]}
    tiers = {t: 0 for t in R["tiers"]}
    for c in cells:
        mix[c["p"]] += 1
        tiers[c["a"]] += 1
    primary = next((p for p in R["primary_order"] if mix[p]),
                   "mixed" if mix["mixed"] else "unknown")
    # accounts: distinct key: / user: entities sharing a request address with the sessions
    acc: set = set()
    capped = False
    for s in ss:
        for p in s.get("peers") or ():
            if p.startswith("key:") or p.startswith("user:"):
                if p not in acc:
                    if len(acc) >= ACCOUNTS_CAP:
                        capped = True
                        continue
                    acc.add(p)
    # the most requests started within any 24 h (by session start)
    best = cur = lo = 0
    for hi, s in enumerate(ss):
        cur += s["requests"]
        while ss[lo]["start"] <= s["start"] - 86400.0:
            cur -= ss[lo]["requests"]
            lo += 1
        if cur > best:
            best = cur
    # resumed: sessions starting within resume_gap of the end of an earlier one with the same
    # sequence signature or campaign
    rg = float(cfg.resume_gap)
    resumed = 0
    for k in range(1, n):
        s = ss[k]
        for i in range(k - 1, max(-1, k - 1 - RESUME_SCAN), -1):
            o = ss[i]
            if o["end"] <= s["start"] <= o["end"] + rg and (
                    (s.get("seq") is not None and s.get("seq") == o.get("seq"))
                    or (s.get("camp") is not None and s.get("camp") == o.get("camp"))):
                resumed += 1
                break
    # a schedule: the median inter-start gap when their CV is at most SCHED_CV
    period = None
    if n >= SCHED_MIN:
        gaps = [ss[k]["start"] - ss[k - 1]["start"] for k in range(1, n)]
        tot = 0.0
        for g in gaps:
            tot += g
        mean = tot / len(gaps)
        if mean > 0.0:
            sq = 0.0
            for g in gaps:
                sq += (g - mean) * (g - mean)
            cv = math.sqrt(sq / len(gaps)) / mean
            if cv <= SCHED_CV:
                srt = sorted(gaps)
                m = len(srt)
                med = srt[m // 2] if m % 2 else (srt[m // 2 - 1] + srt[m // 2]) / 2
                period = round(med, 1)
    pl: dict = {}
    for s in ss:
        p = s.get("post")
        if p is not None:
            pl[p] = pl.get(p, 0) + 1
    mode = min(pl, key=lambda p: (-pl[p], POST_ORDER.index(p) if p in POST_ORDER else 99, p)) \
        if pl else None
    return {"version": ROLLUP_VERSION, "primary": primary,
            "exec": {p: k for p, k in mix.items() if k},
            "attack_tier_max": _tier_max(tiers), "attack_tiers": tiers,
            "unknown_sessions": mix["unknown"], "sessions": n,
            "ai": ("confirmed" if mix["ai_confirmed"] else "suspected" if mix["ai_suspected"]
                   else "unconfirmed"),
            "accounts_targeted": len(acc), "accounts_capped": capped, "r24h_max": best,
            "resumed": resumed, "sched_period_s": period, "post_limit_mode": mode,
            "react": address_react(ss)}


REACT_MISSING_MAX = 8


def address_react(ss: list) -> dict:
    """ips.rows[].classify.react (IPS v5; DESIGN.md 30) from the sessions' packed reaction
    results (`rx`, react.pack), in (start, entity) order: counts of the family and its
    sub-signals, contras, the best session (most sub-signals fired, then the earliest) and the
    missing-data codes. Counts only; no value."""
    from . import react as RX
    out = {"sessions": 0, "not_assessed": 0, "family": 0, "partial": 0,
           "fired": {"think": 0, "rephrase": 0, "follow": 0},
           "contra": {c: 0 for c in RX.CONTRAS}, "best": None, "missing": [], "raised": 0,
           "behaviour_only": 0}
    miss: set = set()
    best_n = 0
    for s in ss:
        c = RX.unpack(s.get("rx") or 0)
        if c is None or c["st"] is None:
            continue
        if c["st"] == "not_assessed":
            out["not_assessed"] += 1
            miss.update(c["miss"])
            continue
        out["sessions"] += 1
        if c["st"] == "fired":
            out["family"] += 1
        elif c["st"] == "partial":
            out["partial"] += 1
        n = 0
        for k, x in (("think", "T"), ("rephrase", "P"), ("follow", "F")):
            if c[x] == "fired":
                out["fired"][k] += 1
                n += 1
        for k in RX.contra_of(c):
            out["contra"][k] += 1
        if c["eff"] == "raised":
            out["raised"] += 1
        elif c["eff"] == "behaviour_only":
            out["behaviour_only"] += 1
        miss.update(c["miss"])
        if n > best_n:
            best_n = n
            out["best"] = {"sid": s.get("sid"), "think_median_s": c["tm"],
                           "think_n": c["tn"], "rephrased": c["rp"], "follows": c["fo"],
                           "fired": n}
    out["missing"] = [c for c in RX.MISSING_CODES if c in miss][:REACT_MISSING_MAX]
    return out


def retier_address(c: dict, old: str, new: str) -> None:
    t = c["attack_tiers"]
    t[old] -= 1
    t[new] += 1
    c["attack_tier_max"] = _tier_max(t)


# --- report.classify.series (F.4; K.8) ------------------------------------------------------

def series_new(window) -> dict:
    """The empty series of a window (first, last): per scale (60 / 900 / 86400 s), the first
    bucket index counted (the 1 min series covers the last 24 h, the 15 min one the last 14
    days)."""
    S: dict = {}
    if not window:
        return S
    a, b = float(window[0]), float(window[1])
    for s in SERIES_SCALES:
        lo = a
        span = SERIES_SPAN.get(s)
        if span is not None and b - a > span:
            lo = b - span
        S[s] = [math.floor(lo / s), {}]
    return S


def series_add(S: dict, start: float, requests: int, v: int, k: int = 1) -> None:
    """Adds (k=1) or removes (k=-1) one session by its start."""
    c = C.unpack(v)
    cell = 1 + R["tiers"].index(c["a"]) * len(R["matrix_cols"]) + R["matrix_cols"].index(c["p"])
    width = 1 + len(R["tiers"]) * len(R["matrix_cols"]) + 1
    for s, (b0, rows) in S.items():
        b = math.floor(start / s)
        if b < b0:
            continue
        row = rows.get(b - b0)
        if row is None:
            row = rows[b - b0] = [b - b0] + [0] * (width - 1)
        row[cell] += k
        row[-1] += k * requests


def series_out(S: dict) -> dict:
    """report.classify.series: sparse rows [bucket index, the 4 x 7 attack tier x execution
    primary session counts (tiers and cols as listed), requests] per scale."""
    return {"tiers": list(R["tiers"]), "cols": list(R["matrix_cols"]),
            "scales": {str(s): {"t0": b0 * s, "rows": [rows[i] for i in sorted(rows)]}
                       for s, (b0, rows) in S.items()}}


def series_of(block: dict) -> dict:
    """The series back from a report block (analyse_all adjusts it)."""
    S: dict = {}
    for k, v in (block.get("scales") or {}).items():
        s = int(k)
        S[s] = [v["t0"] // s, {r[0]: list(r) for r in v["rows"]}]
    return S


# --- analyse_all ----------------------------------------------------------------------------

def adjust(report: dict, moves) -> None:
    """The rollups follow the anomalies whose packed classification changed in analyse_all
    (`moves`: (anomaly, old, new)): the series cells, and the attack tiers of their campaign
    and address."""
    if not moves:
        return
    from .ipstats import address_of
    block = report.get("classify")
    ser = block.get("series") if isinstance(block, dict) else None
    S = series_of(ser) if isinstance(ser, dict) else None
    camps = {c.get("id"): c for c in report.get("campaigns") or () if isinstance(c, dict)}
    ips = report.get("ips")
    rows = {r.get("ip"): r for r in (ips.get("rows") or ())} if isinstance(ips, dict) else {}
    for a, old, new in moves:
        if S is not None:
            series_add(S, a.get("start", 0.0), a.get("requests", 0), old, -1)
            series_add(S, a.get("start", 0.0), a.get("requests", 0), new, 1)
        ot, nt = C.unpack(old)["a"], C.unpack(new)["a"]
        if ot == nt:
            continue
        camp = a.get("campaign")
        cc = ((camps.get(camp.get("id")) or {}).get("classification")
              if isinstance(camp, dict) else None)
        if isinstance(cc, dict) and "attack" in cc:
            retier(cc, ot, nt)
        if a.get("kind") == "ip":
            rc = (rows.get(address_of(a.get("entity", ""))) or {}).get("classify")
            if isinstance(rc, dict) and "attack_tiers" in rc:
                retier_address(rc, ot, nt)
    if S is not None:
        ser["scales"] = series_out(S)["scales"]
