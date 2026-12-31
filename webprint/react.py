"""Reaction to failures: the evaluation of a session's failure-conditioned reaction pattern
(DESIGN.md section 30; the design's sections 2.5 and 3 with review corrections R3-R14).

Three sub-signals, each with a state from ``fired | band | not_fired | contra | missing``:

* **think** (T): the pause after a WAF block or 403 (else after 404 / other 4xx and APIM key
  errors) falls in the 1-10 s band with moderate variation, *and* the client reacts faster
  after successes (the failure contrast: most successes answered under 1 s, the failures'
  median in a higher bin and their sub-second share at least ``react_fast_gap`` lower; or the
  failure median at least ``react_contrast`` x the success median; and, when at least
  ``react_slow_share`` of the reactions to successes take 1 s or more, the failures slower
  than those too, a rank contrast of at least ``react_slow_delta``; reactions to successes
  count only after the session's first failure): a planner that pauses because something
  failed, not a tool that sleeps the same way after every request;
* **rephrase** (P): after a WAF block the next attack on the route family has a new shape
  (not a re-encoding, not a payload seen on another route, not another attack class);
* **follow** (F): after a request-shape error (400, 405, 411, 412, 415, 422 or an APIM
  validation error) the next request on the route adds 1-3 new parameter names, keeping the
  old ones.

The family fires on two of three with no contra (backoff, script, fixed sleep, human pauses,
payload replay, parameter mining, an interactive primary). It is observed client behaviour,
never proof: alone (on an adaptive session) it gives ``ai_suspected`` at low ("behaviour only"),
and it raises a corroborated low to medium (``classify.execution``, ``ai_reaction_mode``
"raise"; "strict" only raises); it never changes a score, verdict or campaign.

Everything is a pure function of the session's ``xm["react"]`` and a few metrics, with
comparisons, integer sums, +, -, *, / and ``sqrt`` only, then ``round``: the JS twin is
``splunk/ui/src/engine/react.js``. Texts carry counts, seconds and shares only: no address and
nothing derived from a query value.
"""
from __future__ import annotations

import math

from .config import BROWSERS

REACT_VERSION = 1
SUBS = ("think", "rephrase", "follow")
LETTER = {"think": "T", "rephrase": "P", "follow": "F"}
FAMILY_STATES = ("not_assessed", "not_fired", "partial", "fired", "contra")
CONTRAS = ("script", "fixed", "human", "backoff", "replay", "mining", "interactive")
# the closed list of missing-data codes (design 4.4 with R8): session ones first
SESSION_MISSING = ("coarse_ts", "concurrent", "few_failures", "few_successes",
                   "latency_ambiguous", "no_latency", "pre_redacted", "no_payload", "few_blocks",
                   "no_shape_errors", "body_only", "older_aggregate", "not_assessable",
                   "multi_client", "shared_identity", "good_bot")
MISSING_CODES = SESSION_MISSING + ("no_waf", "no_host_telemetry", "no_external_corroborator")
# per-IP texts ({n}, {k}: counts; no address, no value)
MISSING_TEXT = {
    "coarse_ts": "timestamps have 1-second resolution: the under-1 s and 1-2 s bands cannot "
                 "be told apart",
    "concurrent": "many requests in flight at once: the next request need not be a reaction",
    "few_failures": "{n} reactions to failures (needs {k})",
    "few_successes": "{n} reactions to successes (needs {k}) for the failure contrast",
    "latency_ambiguous": "most failing requests took over 0.5 s: start and end times are "
                         "ambiguous",
    "no_latency": "no timeTaken on {n} failures: pauses measured from request start",
    "pre_redacted": "the input was redacted before ingestion: rephrasing cannot be compared",
    "no_payload": "blocked requests carried no query or path payload",
    "few_blocks": "{n} blocked attack retries (needs {k})",
    "no_shape_errors": "no request-shape errors (400, 405, 411, 412, 415, 422) to follow",
    "body_only": "the failing requests were writes without a query: body field names are "
                 "redacted",
    "older_aggregate": "aggregate from an older engine",
    "not_assessable": "execution not assessable",
    "multi_client": "several browsers or TLS stacks share the address (NAT, proxy)",
    "shared_identity": "a shared identity (origin or network view): every client mixed",
    "good_bot": "a verified good bot",
    "no_waf": "no WAF log for this address's requests: blocks are seen as 403 only, no rule ids",
    "no_host_telemetry": "AI tooling recorded needs Defender process telemetry (mde_proc) "
                         "joined to the campaign; none joined for this address",
    "no_external_corroborator": "reaction signals fired, but no external corroborator: "
                                "behaviour alone supports AI assistance suspected at low "
                                "at most",
}
NOTE = "observed client behaviour; not proof of AI involvement"
# the packed per-session form (two uint32 words in JS; one int here): bit offsets
PACK = {"st": 0, "T": 3, "P": 6, "F": 8, "inter": 10, "eff": 11, "tm": 13, "tn": 25,
        "rp": 32, "fo": 39, "miss": 46}
_ST = {None: 0, "not_assessed": 1, "not_fired": 2, "partial": 3, "fired": 4, "contra": 5}
_ST_OF = {v: k for k, v in _ST.items()}
_T = {"missing": 0, "not_fired": 1, "band": 2, "fired": 3, "script": 4, "fixed": 5,
      "human": 6, "backoff": 7}
_T_OF = {v: k for k, v in _T.items()}
_PF = {"missing": 0, "not_fired": 1, "fired": 2, "contra": 3}
_PF_OF = {v: k for k, v in _PF.items()}
_EFF = {"none": 0, "raised": 1, "capped": 2, "behaviour_only": 3}
_EFF_OF = {v: k for k, v in _EFF.items()}
BIN_EDGES = (0.25, 0.5, 1.0, 2.0, 4.0, 7.0, 10.0, 20.0, 60.0)
SAMPLES = 32             # reactions sampled per pool (xmetrics.REACT_SAMPLES): median_s, p10, p90


def _r(x: float, nd: int) -> float:
    return round(x, nd)


def _cfg(cfg, k):
    return cfg[k] if isinstance(cfg, dict) else getattr(cfg, k)


def multi_client(ua_families: dict, ja4s: dict, n: int) -> bool:
    """Several clients behind one identity (R8): at least two browser user-agent families, or
    two TLS fingerprints (JA4) while the most used family is a browser, each with >= 10% of
    the session's requests. Non-browser tool chains that switch clients (one actor) stay
    assessed; a user agent is a claim, so it only ever withholds the assessment."""
    if n <= 0:
        return False
    big = [f for f, c in sorted(ua_families.items()) if f in BROWSERS and c * 10 >= n]
    if len(big) >= 2:
        return True
    best, bn = "", -1
    for f, c in sorted(ua_families.items()):
        if c > bn:
            best, bn = f, c
    if best in BROWSERS:
        j = [x for x, c in ja4s.items() if x != "(other)" and c * 10 >= n]
        if len(j) >= 2:
            return True
    return False


def _merge(a: dict, b: dict) -> dict:
    """Two pools as one (histograms summed, Welford merged)."""
    n = a["n"] + b["n"]
    hist = [x + y for x, y in zip(a["hist"], b["hist"])]
    if a["n"] == 0:
        mean, m2 = b["wmean"], b["wm2"]
    elif b["n"] == 0:
        mean, m2 = a["wmean"], a["wm2"]
    else:
        d = b["wmean"] - a["wmean"]
        mean = a["wmean"] + d * b["n"] / n
        m2 = a["wm2"] + b["wm2"] + d * d * a["n"] * b["n"] / n
    out = {"n": n, "hist": hist, "wmean": mean, "wm2": m2}
    for k in ("overlap", "retry_x", "no_lat", "lat_ambig", "coarse"):
        out[k] = a[k] + b[k]
    return out


def _median_bin(hist: list, n: int) -> int:
    need = (n + 1) // 2
    c = 0
    for i, v in enumerate(hist):
        c += v
        if c >= need:
            return i
    return len(hist) - 1


def _cv(p: dict) -> float | None:
    n = p["n"]
    if n <= 0 or p["wmean"] <= 0.0:
        return None
    return math.sqrt(p["wm2"] / n) / p["wmean"]


def _pool_contra(p: dict, cv, cfg) -> str | None:
    n = p["n"]
    h = p["hist"]
    if (h[0] + h[1] + h[2]) * 2 > n:
        return "script"
    if cv is not None and cv < _cfg(cfg, "react_cv_min"):
        return "fixed"
    hum = h[7] + h[8] + h[9]
    if hum * 2 >= n or (cv is not None and cv > _cfg(cfg, "react_cv_max") and hum * 10 >= 3 * n):
        return "human"
    return None


def _slow_rank(h: list, okh: list) -> int:
    """Pairs (failure, success reaction of 1 s or more) with the failure in a higher bin minus
    those with it in a lower bin; 0 when no success reaction took 1 s or more."""
    d = 0
    for j in range(3, len(okh)):
        if okh[j]:
            d += okh[j] * (sum(h[j + 1:]) - sum(h[:j]))
    return d


def _think(rx: dict, feats: dict, cfg) -> dict:
    pools = rx.get("pools") or {}
    blk, err = pools.get("block"), pools.get("error")
    mn = int(_cfg(cfg, "react_min_n"))
    out = {"state": "missing", "reason": None, "pool": None, "n": 0, "median_s": None,
           "p10_s": None, "p90_s": None, "median_lo_s": None, "median_hi_s": None, "cv": None,
           "llm_share": None, "fail_fast_share": None, "ok_n": 0,
           "ok_fast_share": None, "overlap": 0, "retries_excluded": 0, "no_latency": 0,
           "missing": []}
    if blk is None and err is None:
        out["reason"] = "few_failures"
        return out
    if blk is not None and blk["n"] >= mn:
        p, name, disp = blk, "block", blk
    elif blk is None or err is None:
        p = blk if blk is not None else err
        name, disp = ("block" if blk is not None else "error"), p
    else:
        p, name, disp = _merge(blk, err), "both", (rx.get("both") or {})
    n = p["n"]
    out.update({"pool": name, "n": n, "overlap": p["overlap"], "retries_excluded": p["retry_x"],
                "no_latency": p["no_lat"]})
    for k in ("median_s", "p10_s", "p90_s"):
        v = disp.get(k)
        out[k] = _r(v, 2) if v is not None else None
    okh = rx.get("ok_hist") or [0] * (len(BIN_EDGES) + 1)
    ok_n = sum(okh)
    out["ok_n"] = ok_n
    if ok_n:
        out["ok_fast_share"] = _r((okh[0] + okh[1] + okh[2]) / ok_n, 3)
    if p["no_lat"]:
        out["missing"].append("no_latency")

    def miss(code):
        out["state"] = "missing"
        out["reason"] = code
        if code not in out["missing"]:
            out["missing"].append(code)
        return out

    if feats.get("res") == "1s":
        return miss("coarse_ts")
    cm, cs = feats.get("conc_max"), feats.get("conc_share")
    if (cm is not None and cs is not None and cm >= int(_cfg(cfg, "thr_conc"))
            and cs >= 0.3):
        return miss("concurrent")
    if n < mn:
        return miss("few_failures")
    if p["lat_ambig"] * 10 > 3 * n:
        return miss("latency_ambiguous")
    if p["coarse"] * 10 > 3 * n:
        return miss("coarse_ts")
    cv = _cv(p)
    out["cv"] = _r(cv, 3) if cv is not None else None
    h = p["hist"]
    llm = h[3] + h[4] + h[5] + h[6]
    out["llm_share"] = _r(llm / n, 3)
    out["fail_fast_share"] = _r((h[0] + h[1] + h[2]) / n, 3)
    # the median over all reactions, as a histogram bin (the sampled median_s covers the
    # first REACT_SAMPLES per pool only)
    fb = _median_bin(h, n)
    out["median_lo_s"] = 0.0 if fb == 0 else BIN_EDGES[fb - 1]
    out["median_hi_s"] = BIN_EDGES[fb] if fb < len(BIN_EDGES) else None
    # a contra in any pool with enough reactions vetoes (R10), except the error pool's
    # machine-speed answer to 404s and other 4xx when the block pool is the one evaluated:
    # every scan tool, a planner's included, walks through 404s at machine speed
    contra = "backoff" if rx.get("backoff") else None
    if contra is None:
        for q in (blk, err):
            if q is not None and q["n"] >= mn:
                c = _pool_contra(q, _cv(q), cfg)
                if c == "script" and q is err and name == "block":
                    c = None
                if c:
                    contra = c
                    break
    if contra is None and name == "both":
        contra = _pool_contra(p, cv, cfg)
    if contra is not None:
        out["state"] = "contra"
        out["reason"] = contra
        return out
    if (llm >= _cfg(cfg, "react_llm_share") * n and cv is not None
            and _cfg(cfg, "react_cv_min") <= cv <= _cfg(cfg, "react_cv_max")):
        if ok_n < int(_cfg(cfg, "react_ok_min")):
            out["state"] = "band"
            out["missing"].append("few_successes")
            return out
        fast = okh[0] + okh[1] + okh[2]
        ffast = h[0] + h[1] + h[2]
        okb = _median_bin(okh, ok_n)
        lo_fail = 0.0 if fb == 0 else BIN_EDGES[fb - 1]
        hi_ok = BIN_EDGES[okb] if okb < len(BIN_EDGES) else None
        # the contrast: successes answered under 1 s while the failures are slower (their
        # median in a higher bin, and a clear gap between the two sub-second shares), or the
        # failure median at least react_contrast x the success median. A tool that sleeps the
        # same way after every request, whatever the outcome, shows no contrast (R-a)
        # And when at least react_slow_share of the reactions to successes take 1 s or more:
        # the failures are slower than those too (a rank contrast over the bins, ties
        # neutral). A tool whose fast successes come from elsewhere (a sub-resource fetched
        # after each page) but that pauses alike after both outcomes shows none; a fast crawl
        # before the first failure is not counted at all (xmetrics)
        if (((fast >= _cfg(cfg, "react_ok_fast_share") * ok_n and fb > okb
              and fast * n - ffast * ok_n >= _cfg(cfg, "react_fast_gap") * ok_n * n)
                or (hi_ok is not None and lo_fail >= _cfg(cfg, "react_contrast") * hi_ok))
                and (ok_n - fast < _cfg(cfg, "react_slow_share") * ok_n
                     or _slow_rank(h, okh)
                     >= _cfg(cfg, "react_slow_delta") * n * (ok_n - fast))):
            out["state"] = "fired"
        else:
            out["state"] = "band"
            out["reason"] = "pauses_after_successes"
        return out
    out["state"] = "not_fired"
    return out


def _rephrase(rx: dict, cfg) -> dict:
    rp = rx.get("rp") or {}
    g = rp.get
    out = {"state": "missing", "reason": None, "basis": "shape",
           "after_block": g("after_block", 0), "rephrased": g("rephrased", 0),
           "routes": g("routes", 0), "reencoded": g("reencoded", 0),
           "identical": g("identical", 0), "repeated": g("repeated", 0),
           "replayed": g("replayed", 0), "switched": g("switched", 0),
           "noshape": g("noshape", 0), "rule_shift": g("rule_shift", 0), "missing": []}
    ab, ns = out["after_block"], out["noshape"]
    mn = int(_cfg(cfg, "react_rephrase_min"))

    def miss(code):
        out["reason"] = code
        out["missing"].append(code)
        return out

    if ab == 0:
        return miss("few_blocks")
    rep = out["replayed"]
    if rep > 0 and rep * 2 >= ab - ns:
        out["state"] = "contra"
        out["reason"] = "replay"
        return out
    if ns * 5 >= ab * 4:
        if out["rule_shift"] >= mn and g("rule_shift_routes", 0) >= 2:
            out["state"] = "fired"
            out["basis"] = "waf_rule_shift"
            return out
        return miss("pre_redacted" if rx.get("prered") else "no_payload")
    if ab < mn:
        return miss("few_blocks")
    den = out["rephrased"] + out["reencoded"] + out["identical"] + out["repeated"] + rep
    if (out["rephrased"] >= mn and out["routes"] >= 2 and den
            and out["rephrased"] >= _cfg(cfg, "react_rephrase_share") * den):
        out["state"] = "fired"
        return out
    out["state"] = "not_fired"
    return out


def _follow(rx: dict, cfg) -> dict:
    fw = rx.get("fw") or {}
    g = fw.get
    out = {"state": "missing", "reason": None, "shape_errors": g("shape_errors", 0),
           "revisited": g("revisited", 0), "follows": g("follows", 0),
           "new_max": g("new_max", 0), "mining": False, "missing": []}
    okn = rx.get("ok_newnames", 0)
    out["mining"] = (okn >= int(_cfg(cfg, "react_mining_min"))
                     and okn >= 2 * out["follows"])

    def miss(code):
        out["reason"] = code
        out["missing"].append(code)
        return out

    if out["mining"]:
        out["state"] = "contra"
        out["reason"] = "mining"
        return out
    if out["shape_errors"] == 0:
        return miss("no_shape_errors")
    bo = g("body_only", 0)
    if bo > 0 and bo >= out["revisited"] and out["follows"] == 0:
        return miss("body_only")
    fo = out["follows"]
    if fo >= int(_cfg(cfg, "react_follow_min")) and fo >= _cfg(cfg, "react_follow_share") * out["revisited"]:
        out["state"] = "fired"
        return out
    out["state"] = "not_fired"
    return out


# --- S, varied payload structure (design 0.1.7 section 5.3 with review R16, R20, R21, R31) -----
# S counts only attack requests (payload kinds) and fires only when the variety is focused (one
# or two route families), is not one payload list swept over routes, and follows error
# responses the client saw (a non-404 4xx or a 5xx on the same family, then a shape not seen
# before; pairs in the same whole second are ties and do not count). Its contras (template,
# random, sweep) stop S from filling the family's payload slot; they never veto the family.
PV_STATES = ("missing", "band", "fired", "template", "random", "sweep")
PV_MISSING = ("few_payloads", "pre_redacted")
PV_CONTRAS = ("template", "random", "sweep")
PV_MISSING_TEXT = {
    "few_payloads": "{n} attack requests with a payload shape (needs {k})",
    "pre_redacted": "the input was redacted before ingestion: payload structure not measured",
}


def payload_variation(pv: dict | None, prered: int, cfg, *, older: bool = False) -> dict:
    """The S block of one session from xm.traffic.pv (xmetrics.SAcc.out)."""
    out = {"state": "missing", "reason": None, "n": 0, "distinct": 0, "top": 0,
           "struct_share": None, "high_share": None, "cv": None, "focus_share": None,
           "sweep_share": None, "react": 0, "tied": 0, "slot": False, "missing": []}
    if older:
        out["reason"] = "older_aggregate"
        return out
    if not pv or not pv.get("n"):
        code = "pre_redacted" if prered else "few_payloads"
        out["reason"] = code
        out["missing"].append(code)
        return out
    n = int(pv["n"])
    # distinct shapes: exact below the session table's size, else its KMV estimate
    d = int(pv.get("distinct_est", pv["distinct"]))
    out.update({"n": n, "distinct": d, "top": int(pv["top"]), "react": int(pv.get("react", 0)),
                "tied": int(pv.get("tied", 0))})
    hq = pv.get("hq") or [0] * 10
    nq = int(pv.get("nq") or 0)
    lo = int(math.floor(_cfg(cfg, "pv_h_lo")))
    hi = int(math.floor(_cfg(cfg, "pv_h_hi")))
    rb = int(_cfg(cfg, "pv_random_bits"))
    struct = sum(hq[lo:hi])
    high = sum(hq[rb:])
    if nq:
        out["struct_share"] = _r(struct / nq, 3)
        out["high_share"] = _r(high / nq, 3)
        qs, qq = int(pv["q_sum"]), int(pv["q_sq"])
        if qs > 0:
            # cv = sqrt(n * sum q^2 - (sum q)^2) / sum q (integers under the root, R16)
            out["cv"] = _r(math.sqrt(nq * qq - qs * qs) / qs, 3)
    out["focus_share"] = _r(int(pv.get("focus", 0)) / n, 3)
    out["sweep_share"] = _r(int(pv.get("sweep", 0)) / d, 3) if d else None
    if n < int(_cfg(cfg, "pv_min_n")):
        out["reason"] = "few_payloads"
        out["missing"].append("few_payloads")
        return out
    if d and int(pv.get("sweep", 0)) >= _cfg(cfg, "pv_sweep_share") * d \
            and int(pv.get("routes", 0)) >= 2:
        out["state"] = "sweep"
        return out
    if out["top"] >= _cfg(cfg, "pv_template_top") * n or d < _cfg(cfg, "pv_distinct_lo") * n:
        out["state"] = "template"
        return out
    if nq and high >= _cfg(cfg, "pv_random_share") * nq and out["cv"] is not None \
            and out["cv"] < _cfg(cfg, "pv_random_cv"):
        out["state"] = "random"
        return out
    if d < _cfg(cfg, "pv_distinct_min") * n:
        out["state"], out["reason"] = "band", "low_variety"
    elif not nq or struct < _cfg(cfg, "pv_struct_share") * nq:
        out["state"], out["reason"] = "band", "unstructured"
    elif int(pv.get("focus", 0)) < _cfg(cfg, "pv_focus_share") * n:
        out["state"], out["reason"] = "band", "unfocused"
    elif out["react"] < int(_cfg(cfg, "pv_react_min")):
        out["state"], out["reason"] = "band", "no_reaction"
    else:
        out["state"] = "fired"
    return out


def pv_state(block: dict | None) -> str | None:
    """The S state as the rule table reads it: "fired", "band", "contra:<code>",
    "missing:<code>"; None without an S block."""
    if not isinstance(block, dict):
        return None
    st = block.get("state")
    if st in PV_CONTRAS:
        return "contra:" + st
    if st == "missing":
        return "missing:" + str(block.get("reason") or "few_payloads")
    return st


def not_assessed(reason: str) -> dict:
    return {"v": REACT_VERSION, "family": "not_assessed", "reason": reason, "think": None,
            "rephrase": None, "follow": None, "payload": None, "effect": "none", "note": NOTE}


def family_of(subs: dict) -> tuple[str, str | None]:
    """(family state, contra code) from the sub-signals: two of {T, F, P or S} (design 0.1.7
    5.3: P and S share the payload slot). A contra of T, P or F vetoes; S's contras do not
    (R21): they only keep S out of the slot."""
    contra = next((subs[k]["reason"] for k in SUBS if subs[k]["state"] == "contra"), None)
    fired = sum(1 for k in SUBS if subs[k]["state"] == "fired")
    pv = subs.get("payload")
    if (isinstance(pv, dict) and pv.get("state") == "fired"
            and subs["rephrase"]["state"] != "fired"):
        fired += 1
    if contra is not None:
        return "contra", contra
    if fired >= 2:
        return "fired", None
    if fired == 1:
        return "partial", None
    return "not_fired", None


def evaluate(xm: dict | None, feats: dict, cfg, *, kind: str = "ip", shared: bool = False,
             good_bot: bool = False, ua_families: dict | None = None,
             ja4s: dict | None = None, requests: int = 0) -> dict:
    """features["react"] of one session (design 2.5 with R4, R5, R8-R11)."""
    if xm is None or int(xm.get("v") or 1) < 2:
        return not_assessed("older_aggregate")
    if kind in ("origin", "net") or (kind in ("key", "user") and shared):
        return not_assessed("shared_identity")
    if good_bot:
        return not_assessed("good_bot")
    if ((feats.get("active_requests") or 0) < int(_cfg(cfg, "exec_min_req"))
            or (feats.get("status_unknown_share") or 0) > 0.5):
        return not_assessed("not_assessable")
    rx = xm.get("react") or {"pools": None, "rp": None, "fw": None, "ok_hist": None,
                              "backoff": False, "ok_newnames": 0}
    if multi_client(ua_families or {}, ja4s or {}, requests):
        subs = {}
        for k in SUBS:
            subs[k] = {"state": "missing", "reason": "multi_client", "missing": ["multi_client"]}
        pvm = payload_variation(None, 0, cfg)
        pvm["reason"], pvm["missing"] = "multi_client", ["multi_client"]
        return {"v": REACT_VERSION, "family": "not_fired", "reason": "multi_client",
                **subs, "payload": pvm, "effect": "none", "note": NOTE}
    tr = xm.get("traffic")
    subs = {"think": _think(rx, feats, cfg), "rephrase": _rephrase(rx, cfg),
            "follow": _follow(rx, cfg),
            "payload": payload_variation((tr or {}).get("pv"), int((tr or {}).get("prered") or 0),
                                         cfg, older=tr is None)}
    fam, contra = family_of(subs)
    subs["payload"]["slot"] = (subs["payload"]["state"] == "fired"
                               and subs["rephrase"]["state"] != "fired")
    return {"v": REACT_VERSION, "family": fam, "reason": contra, **subs, "effect": "none",
            "note": NOTE}


def fired_subs(block: dict | None) -> list:
    if not isinstance(block, dict):
        return []
    return [k for k in SUBS if isinstance(block.get(k), dict) and block[k].get("state") == "fired"]


def slot_s(block: dict | None) -> bool:
    """S filled the payload slot (it fired and P did not)."""
    if not isinstance(block, dict):
        return False
    pv = block.get("payload")
    return isinstance(pv, dict) and bool(pv.get("slot"))


def letters(block: dict | None) -> str:
    """"T+P+F" style evidence; "S" in P's place when S filled the payload slot."""
    fs = fired_subs(block)
    out = []
    for k in SUBS:
        if k in fs:
            out.append(LETTER[k])
        elif k == "rephrase" and slot_s(block):
            out.append("S")
    return "+".join(out)


def missing_codes(block: dict | None) -> list:
    """The missing-data codes of a session block, closed-list order."""
    if not isinstance(block, dict):
        return []
    got = set()
    if block.get("family") == "not_assessed" and block.get("reason") in SESSION_MISSING:
        got.add(block["reason"])
    for k in SUBS:
        x = block.get(k)
        if isinstance(x, dict):
            got.update(c for c in x.get("missing") or () if c in SESSION_MISSING)
    return [c for c in SESSION_MISSING if c in got]


# --- packed form (engine _Live.rx; rollup.address) ------------------------------------------

def pack(block: dict | None) -> int:
    """The per-session packed form: family, sub-signal states, interactive veto, effect, the
    think median (0.1 s) and n, rephrased and follow counts, and the missing-code bits."""
    if not isinstance(block, dict):
        return 0
    P = PACK
    v = _ST.get(block.get("family"), 0) << P["st"]
    th, rp, fo = block.get("think"), block.get("rephrase"), block.get("follow")
    if isinstance(th, dict):
        s = th.get("state")
        v |= (_T[th["reason"]] if s == "contra" else _T.get(s, 0)) << P["T"]
        m = th.get("median_s")
        if m is not None:
            v |= (min(int(round(m * 10)), 4094) + 1) << P["tm"]
        v |= min(int(th.get("n") or 0), 127) << P["tn"]
    if isinstance(rp, dict):
        v |= _PF.get(rp.get("state"), 0) << P["P"]
        v |= min(int(rp.get("rephrased") or 0), 127) << P["rp"]
    if isinstance(fo, dict):
        v |= _PF.get(fo.get("state"), 0) << P["F"]
        v |= min(int(fo.get("follows") or 0), 127) << P["fo"]
    if block.get("reason") == "interactive":
        v |= 1 << P["inter"]
    v |= _EFF.get(block.get("effect"), 0) << P["eff"]
    bits = 0
    for c in missing_codes(block):
        bits |= 1 << SESSION_MISSING.index(c)
    v |= bits << P["miss"]
    return v


def unpack(v: int) -> dict | None:
    if not v:
        return None
    P = PACK
    st = _ST_OF[(v >> P["st"]) & 7]
    t = _T_OF[(v >> P["T"]) & 7]
    tm = (v >> P["tm"]) & 4095
    miss = (v >> P["miss"]) & ((1 << len(SESSION_MISSING)) - 1)
    return {"st": st,
            "T": "contra" if t in CONTRAS else t, "Tc": t if t in CONTRAS else None,
            "P": _PF_OF[(v >> P["P"]) & 3], "F": _PF_OF[(v >> P["F"]) & 3],
            "inter": bool((v >> P["inter"]) & 1), "eff": _EFF_OF[(v >> P["eff"]) & 3],
            "tm": None if tm == 0 else (tm - 1) / 10, "tn": (v >> P["tn"]) & 127,
            "rp": (v >> P["rp"]) & 127, "fo": (v >> P["fo"]) & 127,
            "miss": [c for i, c in enumerate(SESSION_MISSING) if miss >> i & 1]}


def contra_of(c: dict) -> list:
    """The contra codes of an unpacked session."""
    out = []
    if c["Tc"]:
        out.append(c["Tc"])
    if c["P"] == "contra":
        out.append("replay")
    if c["F"] == "contra":
        out.append("mining")
    if c["inter"]:
        out.append("interactive")
    return out


# --- the packed S form (sx; review R20: react.PACK has no room left) ---------------------------
SX = {"st": 0, "n": 3, "d": 10, "slot": 17, "miss": 18}
_SX_ST = {None: 0, "missing": 1, "band": 2, "fired": 3, "template": 4, "random": 5,
          "sweep": 6}
_SX_ST_OF = {v: k for k, v in _SX_ST.items()}


def pack_s(block: dict | None) -> int:
    """S of a session block as 20 bits: state, n (<= 127), distinct (<= 127), slot, missing."""
    if not isinstance(block, dict):
        return 0
    pv = block.get("payload")
    if not isinstance(pv, dict) or not _SX_ST.get(pv.get("state")):
        return 0
    v = _SX_ST[pv["state"]]
    v |= min(int(pv.get("n") or 0), 127) << SX["n"]
    v |= min(int(pv.get("distinct") or 0), 127) << SX["d"]
    if pv.get("slot"):
        v |= 1 << SX["slot"]
    bits = 0
    for c in pv.get("missing") or ():
        if c in PV_MISSING:
            bits |= 1 << PV_MISSING.index(c)
    return v | bits << SX["miss"]


def unpack_s(v: int) -> dict | None:
    if not v:
        return None
    m = (v >> SX["miss"]) & 3
    return {"S": _SX_ST_OF[v & 7], "n": (v >> SX["n"]) & 127, "d": (v >> SX["d"]) & 127,
            "slot": bool((v >> SX["slot"]) & 1),
            "miss": [c for i, c in enumerate(PV_MISSING) if m >> i & 1]}


# --- report.classify.counts.react -----------------------------------------------------------

def tally_new() -> dict:
    return {"assessed": 0, "family": 0, "partial": 0, "think": 0, "rephrase": 0, "follow": 0,
            "raised": 0, "behaviour_only": 0, "contra": {c: 0 for c in CONTRAS},
            "s_fired": 0, "s_contra": {c: 0 for c in PV_CONTRAS}, "slot_s": 0}


def tally_add(t: dict, v: int, sx: int = 0) -> None:
    c = unpack(v)
    if c is None or c["st"] in (None, "not_assessed"):
        return
    s = unpack_s(sx)
    if s is not None:
        if s["S"] == "fired":
            t["s_fired"] += 1
        elif s["S"] in PV_CONTRAS:
            t["s_contra"][s["S"]] += 1
        if s["slot"]:
            t["slot_s"] += 1
    t["assessed"] += 1
    if c["st"] == "fired":
        t["family"] += 1
    elif c["st"] == "partial":
        t["partial"] += 1
    if c["T"] == "fired":
        t["think"] += 1
    if c["P"] == "fired":
        t["rephrase"] += 1
    if c["F"] == "fired":
        t["follow"] += 1
    if c["eff"] == "raised":
        t["raised"] += 1
    elif c["eff"] == "behaviour_only":
        t["behaviour_only"] += 1
    for k in contra_of(c):
        t["contra"][k] += 1


def config_echo(cfg) -> dict:
    keys = ("react_min_n", "react_script_s", "react_llm_max_s", "react_llm_share",
            "react_cv_min", "react_cv_max", "react_ok_min", "react_ok_fast_share",
            "react_fast_gap", "react_contrast", "react_slow_share", "react_slow_delta",
            "react_lat_ambig_s",
            "react_backoff_lo",
            "react_backoff_hi",
            "react_rephrase_window_s", "react_rephrase_min", "react_rephrase_share",
            "react_follow_window_s", "react_follow_new_max", "react_follow_min",
            "react_follow_share", "react_mining_min", "react_apim_validation",
            "ai_reaction_mode", "hifi_min_families", "hifi_web_min_signals",
            "pv_min_n", "pv_template_top", "pv_distinct_lo", "pv_distinct_min",
            "pv_struct_share", "pv_h_lo", "pv_h_hi", "pv_random_bits", "pv_random_share",
            "pv_random_cv", "pv_focus_share", "pv_sweep_share", "pv_react_min")
    out = {}
    for k in keys:
        v = _cfg(cfg, k)
        out[k] = list(v) if isinstance(v, (list, tuple)) else v
    from .route import PV_MIN_LEN
    out["pv_min_len"] = PV_MIN_LEN
    return out
