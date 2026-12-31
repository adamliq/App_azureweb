"""The per-IP AI-fidelity reason list (DESIGN.md section 30; design 4.4 with review R7, R8).

``reasons(report, ip)`` says, for one Threat IPs address, where its AI assessment stands and
why: the AI state and its confidence, the highest tier the run's data could reach, which
reaction-to-failures signals fired (with their measured values), which did not or were
contradicted, which corroborators are present, the adaptive precondition, the data that was
missing (a closed list of codes, react.MISSING_CODES), and what would raise it.

Pure: it reads the report only (ips.rows[].classify, the address's anomalies, report.sources,
parse_stats). Texts are templates with counts, seconds and shares: no address, no host, no
route and nothing derived from a query value. Twin: ``splunk/ui/src/engine/aifid.js``.
"""
from __future__ import annotations

from typing import Mapping

from . import classify as C
from . import react as RX

AIFID_VERSION = 1
CORROBORATORS = ("intel", "campaign", "analyst", "ja4")
NOTE = RX.NOTE


def _one_of(ids) -> str:
    return "; ".join(C.R["corroborator"][c] for c in ids)


# the corroborators in the order the texts list them (the closest to the address first)
_COR_LIST = _one_of(("intel", "campaign", "analyst", "ja4"))
NEXT = {
    "confirmed": "the highest tier: host telemetry recorded the tool; it does not prove the "
                 "whole activity was autonomous",
    "no_adaptive": "an AI tier needs adaptive automation at medium or above on observed "
                   "evidence first",
    "k0": "low needs one external corroborator, one of: " + _COR_LIST,
    "k0_rf": "low needs one external corroborator; with the reaction pattern it would then be "
             "medium. One of: " + _COR_LIST,
    "k0_alone": "medium needs one external corroborator, one of: " + _COR_LIST,
    "k1": "medium needs a second corroborator, or the reaction pattern (pause, rephrase, "
          "follow) on the same session",
    "capped": "telemetry completeness caps the confidence; more complete logs (millisecond "
              "times, status, latency, WAF) would lift the cap",
    "medium": "medium is the most web logs support; AI tooling recorded needs Defender process "
              "telemetry joined to the campaign",
}
EFFECTS = ("none", "raised", "capped", "behaviour_only")
# no_external_corroborator when the reaction pattern gave no label (ai_reaction_mode strict,
# or a completeness cap): the shared text's "low at most" would read as reachable
NO_COR_NO_LABEL = ("reaction signals fired, but no external corroborator: behaviour alone gave "
                   "no AI tier here (strict reaction mode or a telemetry cap)")


def _pct(x) -> str:
    return f"{int(round(x * 100))}%" if isinstance(x, (int, float)) else "n/a"


def _s(x) -> str:
    return C.num(x) + " s" if x is not None else "n/a"


def _think_text(t: dict) -> str:
    pool = {"block": "WAF blocks or 403s", "error": "404s and other request errors",
            "both": "failures"}.get(t.get("pool"), "failures")
    n = t.get("n") or 0
    # the median over all reactions: exact while every reaction was sampled, else the
    # histogram bin it falls in (consistent with the 1-10 s share beside it)
    lo, hi = t.get("median_lo_s"), t.get("median_hi_s")
    if n <= RX.SAMPLES or lo is None:
        med = _s(t.get("median_s"))
    elif hi is None:
        med = f"over {C.num(lo)} s"
    else:
        med = f"{C.num(lo)}-{C.num(hi)} s"
    txt = (f"median pause {med} after {C.num(n)} {pool}; "
           f"{_pct(t.get('llm_share'))} in 1-10 s; CV {C.num(t.get('cv'))}")
    if t.get("ok_n"):
        txt += (f"; under 1 s: {_pct(t.get('ok_fast_share'))} of reactions to successes, "
                f"{_pct(t.get('fail_fast_share'))} after failures")
    return txt


def _rephrase_text(p: dict) -> str:
    if p.get("basis") == "waf_rule_shift":
        return (f"the WAF rule changed within the rule group on {C.num(p.get('rule_shift'))} "
                f"of {C.num(p.get('after_block'))} blocked retries")
    return (f"rephrased {C.num(p.get('rephrased'))} of {C.num(p.get('after_block'))} blocked "
            f"attempts on {C.num(p.get('routes'))} routes ({C.num(p.get('reencoded'))} "
            f"re-encodings, {C.num(p.get('replayed'))} replays)")


def _follow_text(f: dict) -> str:
    return (f"added a new parameter after {C.num(f.get('follows'))} of "
            f"{C.num(f.get('revisited'))} revisited request-shape errors "
            f"({C.num(f.get('shape_errors'))} errors)")


_TEXT = {"think": _think_text, "rephrase": _rephrase_text, "follow": _follow_text}
_CONTRA_TEXT = {
    "script": "reactions under 1 s: a script's pace", "fixed": "a fixed sleep between "
    "requests (low variation)", "human": "long, irregular pauses: a person's pace",
    "backoff": "exponential backoff: a retry library", "replay": "the same payloads replayed "
    "across routes: a payload list", "mining": "many new parameter names after successes: "
    "parameter mining", "interactive": "the session's timing is interactive (human-like)"}
_PV_CONTRA = {
    "template": "attack payloads follow one template: a payload list",
    "random": "high-entropy values of near-constant randomness: fuzz strings",
    "sweep": "the same payloads across many routes: a scanner sweep",
}
_PV_BAND = {
    "low_variety": "attack payloads varied little",
    "unstructured": "attack payloads were not mostly structured text (2-5 bits per character)",
    "unfocused": "attack payloads spread over many route families",
    "no_reaction": "new payload shapes did not follow error responses",
}


def _pv_text(x: dict) -> str:
    return (f"varied payload structure: {C.num(x.get('distinct') or 0)} shapes over "
            f"{C.num(x.get('n') or 0)} attack requests; "
            f"{C.num(round((x.get('struct_share') or 0) * 100))}% of values 2-5 bits per "
            f"character; {C.num(x.get('react') or 0)} new shapes right after error responses")


_NOT_FIRED = {
    "think": "pauses after failures outside the 1-10 s band or without a contrast",
    "rephrase": "blocked attempts were re-encoded, repeated or switched, not rephrased",
    "follow": "request-shape errors were not followed by an added parameter",
}


def _missing_text(code: str, ctx: dict) -> str:
    t = RX.MISSING_TEXT[code]
    return t.replace("{n}", C.num(ctx.get(code, (0, 0))[0])).replace(
        "{k}", C.num(ctx.get(code, (0, 0))[1]))


def _anoms(report: Mapping, ip: str) -> list:
    out = []
    for a in report.get("anomalies") or ():
        e = a.get("entity")
        if a.get("kind") == "ip" and isinstance(e, str) and e[3:].split("|", 1)[0] == ip \
                and e.startswith("ip:"):
            out.append(a)
    return out


def _best(anoms: list):
    best, bn = None, -1
    for a in sorted(anoms, key=lambda a: (a.get("start") or 0, a.get("entity") or "")):
        rx = ((a.get("classification") or {}).get("execution") or {}).get("react")
        if not isinstance(rx, dict):
            continue
        n = len(RX.fired_subs(rx))
        if n > bn:
            best, bn = rx, n
    return best


def _cfg_int(cfg, k: str, default: int) -> int:
    """A floor from a Config, a dict (hifi.report_cfg, the app's hifiCfg) or the default."""
    if cfg is None:
        return default
    v = cfg.get(k, default) if isinstance(cfg, dict) else getattr(cfg, k, default)
    return int(v)


def reasons(report: Mapping, ip: str, cfg=None) -> dict:
    """The AI-fidelity reason list of one address (design 4.4)."""
    rows = (report.get("ips") or {}).get("rows") or []
    row = next((r for r in rows if r.get("ip") == ip), None)
    cl = (row or {}).get("classify") if isinstance((row or {}).get("classify"), dict) else {}
    anoms = _anoms(report, ip)
    ai = cl.get("ai") or "unconfirmed"
    conf = None
    present: list = []
    adaptive = None
    raised = capped = alone = False
    for a in anoms:
        ex = (a.get("classification") or {}).get("execution") or {}
        for lab in ex.get("labels") or ():
            if lab.get("label") == "ai_suspected":
                if C.CONF_RANK[lab.get("confidence")] > C.CONF_RANK[conf]:
                    conf = lab.get("confidence")
                for ev in lab.get("evidence") or ():
                    if ev.get("k") == "corroborator" and ev.get("v") not in present:
                        present.append(ev.get("v"))
            if lab.get("label") == "ai_confirmed" and ai == "confirmed":
                if C.CONF_RANK[lab.get("confidence")] > C.CONF_RANK[conf]:
                    conf = lab.get("confidence")
            if lab.get("label") == "adaptive":
                if C.CONF_RANK[lab.get("confidence")] > C.CONF_RANK[adaptive]:
                    adaptive = lab.get("confidence")
        rx = ex.get("react")
        if isinstance(rx, dict):
            raised = raised or rx.get("effect") == "raised"
            capped = capped or rx.get("effect") == "capped"
            alone = alone or rx.get("effect") == "behaviour_only"
    best = _best(anoms)
    rxr = cl.get("react") if isinstance(cl.get("react"), dict) else None
    fired, not_fired, contra = [], [], []
    for k in RX.SUBS:
        x = best.get(k) if isinstance(best, dict) else None
        if not isinstance(x, dict):
            continue
        st = x.get("state")
        if st == "fired":
            fired.append({"id": k, "text": _TEXT[k](x)})
        elif st == "contra":
            contra.append({"id": k, "text": _CONTRA_TEXT.get(x.get("reason"), "contradicted")})
        elif st in ("not_fired", "band"):
            txt = _NOT_FIRED[k]
            if st == "band":
                txt = ("pauses in the 1-10 s band, but also after successes" if
                       x.get("reason") == "pauses_after_successes" else
                       "pauses in the 1-10 s band; too few successes to compare")
            not_fired.append({"id": k, "text": txt})
    # S, varied payload structure (design 0.1.7 section 5.3): it fills the payload slot only
    # where P did not fire; its contras never veto the family (R21)
    pvx = best.get("payload") if isinstance(best, dict) else None
    pv_missing: list = []
    if isinstance(pvx, dict):
        st = pvx.get("state")
        if st == "fired":
            fired.append({"id": "payload", "text": _pv_text(pvx)})
        elif st in RX.PV_CONTRAS:
            contra.append({"id": "payload", "text": _PV_CONTRA[st]})
        elif st == "band":
            not_fired.append({"id": "payload", "text": _PV_BAND.get(pvx.get("reason"),
                                                                    _PV_BAND["low_variety"])})
        elif st == "missing":
            for c in pvx.get("missing") or ():
                if c in RX.PV_MISSING:
                    pv_missing.append({"id": c, "text": RX.PV_MISSING_TEXT[c].replace(
                        "{n}", C.num(pvx.get("n") or 0)).replace(
                        "{k}", C.num(_cfg_int(cfg, "pv_min_n", 8)))})
    if isinstance(best, dict) and best.get("reason") == "interactive":
        contra.append({"id": "family", "text": _CONTRA_TEXT["interactive"]})
    # missing data
    codes: list = []
    ctx: dict = {}
    if isinstance(best, dict):
        codes += RX.missing_codes(best)
        t = best.get("think") if isinstance(best.get("think"), dict) else {}
        ctx["few_failures"] = (t.get("n") or 0, _cfg_int(cfg, "react_min_n", 6))
        ctx["few_successes"] = (t.get("ok_n") or 0, _cfg_int(cfg, "react_ok_min", 5))
        ctx["no_latency"] = (t.get("no_latency") or 0, 0)
        p = best.get("rephrase") if isinstance(best.get("rephrase"), dict) else {}
        ctx["few_blocks"] = (p.get("after_block") or 0,
                             _cfg_int(cfg, "react_rephrase_min", 4))
    elif rxr is not None:
        codes += list(rxr.get("missing") or ())
    ps = report.get("parse_stats") or {}
    srcs = report.get("sources") or {}
    waf_rows = (int(ps.get("waf") or 0) + int(srcs.get("waf") or 0) + int(ps.get("agwf") or 0)
                + int(srcs.get("agwf") or 0))
    waf = (row or {}).get("waf") if isinstance((row or {}).get("waf"), dict) else {}
    st = (row or {}).get("status") if isinstance((row or {}).get("status"), dict) else {}
    if not waf_rows or (not any(v for v in waf.values() if isinstance(v, (int, float)))
                        and (st.get("4xx") or 0) > 0):
        codes.append("no_waf")
    host = any(a.get("tooling") or any(
        isinstance(ev, dict) and ev.get("source") == "mde_proc"
        for ev in (((a.get("campaign") or {}).get("kill_chain") or {}).get("events") or ()))
        for a in anoms if isinstance(a.get("campaign") or {}, dict))
    if ai != "confirmed" and not host:
        codes.append("no_host_telemetry")
    rf_any = any(isinstance(((a.get("classification") or {}).get("execution") or {})
                            .get("react"), dict)
                 and a["classification"]["execution"]["react"].get("family") == "fired"
                 for a in anoms)
    met = C.CONF_RANK[adaptive] >= 2
    # only when the precondition holds: below it the blocker is the adaptive label (`next`)
    if rf_any and not present and ai != "confirmed" and met:
        codes.append("no_external_corroborator")
    seen = set()
    missing = []
    for c in RX.MISSING_CODES:
        if c in codes and c not in seen:
            seen.add(c)
            txt = (NO_COR_NO_LABEL if c == "no_external_corroborator" and not alone
                   else _missing_text(c, ctx))
            missing.append({"id": c, "text": txt})
    missing.extend(m for m in pv_missing if m["id"] not in seen)
    if ai == "confirmed":
        nxt = NEXT["confirmed"]
    elif not met:
        nxt = NEXT["no_adaptive"]
    elif not present:
        nxt = (NEXT["k0_alone"] if conf is not None else
               NEXT["k0_rf"] if rf_any else NEXT["k0"])
    elif capped:
        nxt = NEXT["capped"]
    elif conf == "medium":
        nxt = NEXT["medium"]
    else:
        nxt = NEXT["k1"]
    return {"version": AIFID_VERSION, "ip": ip, "ai": ai, "confidence": conf,
            "ceiling": "high" if ai == "confirmed" else "medium",
            "fired": fired, "not_fired": not_fired, "contra": contra,
            "corroborators": {"present": [c for c in CORROBORATORS if c in present],
                              "absent": [c for c in CORROBORATORS if c not in present]},
            "precondition": {"adaptive": adaptive, "met": met},
            "raised": raised,
            # behaviour only when no session of the address has an external corroborator: a
            # corroborated label (possibly medium) is never described as behaviour only
            "effect": ("raised" if raised else "capped" if capped else
                       "behaviour_only" if alone and not present else "none"),
            "missing": missing, "next": nxt, "note": NOTE,
            "sessions": {"assessed": (rxr or {}).get("sessions", 0),
                         "family": (rxr or {}).get("family", 0)}}
