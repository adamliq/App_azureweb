"""The execution classifier and the two-axis classification of a session (DESIGN.md 13.14,
classification sections D, E.1 and F).

Two separate assessments per session; neither feeds the other, and in this version neither
changes a risk score, a verdict, the ranking or a campaign:

* **attack** (is it malicious?): a tier from the analyst verdict for anomalies (basis
  ``analyst``) or from the attack signals and pattern matches for every other session (basis
  ``signals``), with the outcome of ``analyst.attack_outcome``;
* **execution** (how did it run?): labels ``interactive``, ``scripted``, ``adaptive``,
  ``ai_suspected`` and ``ai_confirmed``, each with a confidence, the evidence for and against
  it and what is missing, from the rule table ``webprint.classify_rules`` (data, exported to
  ``generated/classify_rules.json`` for the JS twin ``splunk/ui/src/engine/classify.js``).

Client-written evidence (user agents, the referer, CISA user-agent / string / tool hits, payload
text) is listed in ``claims`` and is never AI evidence. AI tiers need host telemetry
(``ai_confirmed``) or indirect, non-claim corroboration (``ai_suspected``, never high).

Everything here is a pure function of its inputs: comparisons and integer sums only (no float
arithmetic), so both engines give the same bytes.
"""
from __future__ import annotations

import copy
import math
import re

from . import classify_rules as CR
from .react import fired_subs, letters, pv_state, slot_s

R = CR.table()
CONF_RANK = {None: 0, "low": 1, "medium": 2, "high": 3}
RANK_CONF = (None, "low", "medium", "high")
# ASCII word boundaries and case folding: the JS twin uses the "i" flag without "u"
_LLM_RE = re.compile(CR.LLM_ATTRIBUTION, re.IGNORECASE | re.ASCII)
_PH = re.compile(r"\{(=?)([a-z0-9_]+)\}")
_ITEMS_BY_LABEL = {lab: [it for it in R["items"] if it["label"] == lab] for lab in CR.BEHAVIOUR}


def num(x) -> str:
    """A value in a text: integers without a fraction, floats as Python repr, null as n/a."""
    if x is None:
        return "n/a"
    if isinstance(x, bool):
        return "true" if x else "false"
    if isinstance(x, (int, float)):
        # integral values below 1e16 without a fraction; anything else (large, inf, nan) as
        # the Python float repr, which the JS twin gives with pyfmt.reprFloat
        if isinstance(x, int) and abs(x) < 10 ** 16:
            return str(x)
        try:
            f = float(x)
        except OverflowError:
            return "inf" if x > 0 else "-inf"
        if math.isfinite(f) and abs(f) < 1e16 and f == int(f):
            return str(int(f))
        return repr(f)
    return str(x)


def _cfgv(cfg, name):
    return getattr(cfg, name) if not isinstance(cfg, dict) else cfg[name]


def fmt(text: str, F: dict, cfg) -> str:
    def rep(m):
        if m.group(1):
            return num(_cfgv(cfg, m.group(2)))
        return num(F.get(m.group(2)))
    return _PH.sub(rep, text)


# --- inputs ---------------------------------------------------------------------------------

def sig_index(signals) -> dict:
    """{kind: [tags]} of a session's signals (dicts with kind and tags)."""
    out: dict = {}
    for s in signals or ():
        out.setdefault(s["kind"], []).extend(s.get("tags") or ())
    return out


def inputs(features: dict, referer_logged: bool, cluster_nets: int = 0) -> dict:
    """The input view F of the rule table: the features plus derived keys. The referer shares
    are null when the run's sources do not log a referer."""
    F = dict(features)
    if not referer_logged:
        F["ref_self_share"] = None
        F["ref_none_share"] = None
    fixed = features.get("rca_fixed")
    if isinstance(fixed, dict):
        F["rca_fixed_all"] = bool(fixed) and all(v >= 0.9 for v in fixed.values())
    else:
        F["rca_fixed_all"] = None
    F["cluster_nets"] = int(cluster_nets or 0)
    # S, varied payload structure (design 0.1.7 section 5.3): the rule table's view
    rb = features.get("react")
    pv = rb.get("payload") if isinstance(rb, dict) else None
    F["pv_state"] = pv_state(pv)
    F["pv_n"] = pv.get("n") if isinstance(pv, dict) else None
    F["pv_distinct"] = pv.get("distinct") if isinstance(pv, dict) else None
    return F


def _cmp(x, op: str, v) -> bool:
    if op == "==":
        if isinstance(v, bool) or isinstance(x, bool):
            return x is v
        return x == v
    if op == "in":
        return x in v
    if isinstance(x, bool) or not isinstance(x, (int, float)):
        return False
    if op == ">=":
        return x >= v
    if op == "<=":
        return x <= v
    if op == ">":
        return x > v
    return x < v


def evaluate(t: dict, F: dict, sigs: dict, cfg, nulls: list):
    """True, False or None (not measured); the null fields are appended to `nulls`."""
    if "all" in t:
        res = True
        for s in t["all"]:
            r = evaluate(s, F, sigs, cfg, nulls)
            if r is False:
                return False
            if r is None:
                res = None
        return res
    if "any" in t:
        res = False
        for s in t["any"]:
            r = evaluate(s, F, sigs, cfg, nulls)
            if r is True:
                return True
            if r is None:
                res = None
        return res
    if "sig" in t:
        tags = sigs.get(t["sig"])
        if tags is None:
            return False
        return "tag" not in t or t["tag"] in tags
    if "sigs" in t:
        return any(k in sigs for k in t["sigs"])
    x = F.get(t["f"])
    if x is None:
        nulls.append(t["f"])
        return None
    v = _cfgv(cfg, t["cfg"]) if "cfg" in t else t["v"]
    return _cmp(x, t["op"], v)


def _fields(t: dict, out: list) -> None:
    if "all" in t or "any" in t:
        for s in t.get("all") or t.get("any"):
            _fields(s, out)
    elif "sig" in t:
        out.append(("signal", t["sig"]))
    elif "sigs" in t:
        out.append(("signals", t["sigs"]))
    else:
        out.append(("f", t["f"]))


# --- behaviour labels -----------------------------------------------------------------------

def _score(label: str, F: dict, sigs: dict, cfg) -> dict:
    coarse = F.get("res") == "1s"
    pos: dict = {}
    obs: dict = {}            # positive weights of observed (non-claim) items only
    con: dict = {}
    because: list = []
    against: list = []
    missing: list = []
    seen_missing: set = set()
    evidence: list = []
    seen_ev: set = set()
    for it in _ITEMS_BY_LABEL[label]:
        nulls: list = []
        r = evaluate(it["test"], F, sigs, cfg, nulls)
        if r is None:
            if it["null"] == "missing" and nulls:
                f = nulls[0]
                if f not in seen_missing:
                    seen_missing.add(f)
                    missing.append({"field": f, "reason": R["missing_reason"].get(
                        f, R["missing_default"])})
            continue
        if not r:
            continue
        w = it["w"]
        g = it["group"]
        if coarse and g in R["coarse_groups"] and w > R["coarse_max_w"]:
            w = R["coarse_max_w"]
        text = fmt(it["text"], F, cfg)
        if it["contra"]:
            if w > con.get(g, 0):
                con[g] = w
            against.append(text)
            continue
        if w > pos.get(g, 0):
            pos[g] = w
        if it["src"] != "claim" and w > obs.get(g, 0):
            obs[g] = w
        because.append(text)
        fl: list = []
        _fields(it["test"], fl)
        for kind, f in fl:
            if kind == "f":
                key = ("f", f)
                if key not in seen_ev and f in F:
                    seen_ev.add(key)
                    evidence.append({"k": f, "v": F[f]})
            else:
                for k in ([f] if kind == "signal" else f):
                    if k in sigs and ("signal", k) not in seen_ev:
                        seen_ev.add(("signal", k))
                        evidence.append({"k": "signal", "v": k})
    P = sum(pos.values())
    C = sum(con.values())
    groups = [g for g in R["groups"] if g in pos]
    return {"P": P, "C": C, "S": P - C, "g": len(groups), "groups": groups, "pos": pos,
            "obs": {"S": sum(obs.values()) - C, "g": len(obs)},
            "because": because[:R["because_max"]], "against": against[:R["because_max"]],
            "missing": missing, "evidence": evidence[:R["evidence_max"]]}


def _level(label: str, sc: dict) -> str | None:
    best = None
    for conf, smin, gmin in R["levels"][label]:
        if sc["S"] >= smin and sc["g"] >= gmin:
            best = conf
    return best


def _cap(conf: str | None, cap: str | None) -> str | None:
    if conf is None or cap is None:
        return conf
    return conf if CONF_RANK[conf] <= CONF_RANK[cap] else cap


def _label(label: str, conf: str, sc: dict) -> dict:
    return {"label": label, "confidence": conf, "score": sc["S"], "groups": sc["groups"],
            "because": sc["because"], "against": sc["against"], "missing": sc["missing"],
            "caveat": R["caveat"][label], "evidence": sc["evidence"]}


def claims(signals, cx: dict | None) -> list:
    """Client-written evidence: listed, never attribution (D.3)."""
    out: list = []
    seen: set = set()

    def add(kind: str, value) -> None:
        key = (kind, value)
        if key in seen or len(out) >= R["claims_max"]:
            return
        seen.add(key)
        out.append({"kind": kind, "value": value, "note": R["claim_note"]})

    for s in signals or ():
        k = s["kind"]
        tags = s.get("tags") or ()
        if k == "agent_ua":
            for t in tags:
                add("agent_ua", t)
        elif k in ("scripted_client", "scanner_ua"):
            for t in tags:
                add("ua_family", t)
        elif k == "payload_pattern":
            for t in tags:
                add("payload_text", t)
    if isinstance(cx, dict):
        for cat in sorted(cx.get("categories") or {}):
            if cat in R["cisa_claim_categories"]:
                add("cisa_" + cat, cat)
        if cx.get("clause"):
            add("cisa_clause", cx["clause"])
    return out


def corroborators(cx: dict | None, ja4_common, campaign_ai: str | None,
                  analyst: str | None, direct_tooling: bool) -> list:
    """The non-claim AI corroborators of ai_suspected (D.3), in a fixed order; a JA4 hit
    counts only as a second item, and only when the run says the JA4 is not common."""
    out: list = []
    if isinstance(cx, dict) and not cx.get("authorized"):
        if cx.get("ip") == "attributed":
            out.append("intel")
    if campaign_ai == "confirmed" and not direct_tooling:
        out.append("campaign")
    if analyst == "ai_tooling_suspected":
        out.append("analyst")
    # the JA4 hits' own confidence, never the session strength (client-written hits raise it)
    if (out and isinstance(cx, dict) and not cx.get("authorized")
            and "ja4" in (cx.get("categories") or {})
            and cx.get("ja4_confidence") in ("high", "medium") and ja4_common is False):
        out.append("ja4")
    return out


def tooling_confidence(tooling) -> str | None:
    """ai_confirmed from host evidence: high for a direct join or a hash / command-line hit,
    medium for an artefact path alone; only strong (high-confidence) joins count."""
    best = None
    for t in tooling or ():
        if t.get("join") != "high":
            continue
        cats = t.get("cats") or ()
        if t.get("direct") or any(c in R["tooling_high"] for c in cats):
            return "high"
        if any(c in R["tooling_medium"] for c in cats):
            best = "medium"
    return best


def execution(features: dict, signals, cfg, *, completeness: dict | None = None,
              cx: dict | None = None, referer_logged: bool = True, cluster_nets: int = 0,
              tooling=None, campaign_ai: str | None = None, analyst: str | None = None,
              ja4_common=None) -> dict:
    """classification.execution of one session (D.1-D.4)."""
    sigs = sig_index(signals)
    comp = completeness or {}
    cap = comp.get("cap")
    tc = comp.get("tc")
    labels: dict = {}
    reason = None
    if "res" not in features:
        reason = "older_aggregate"
    elif (features.get("active_requests") or 0) < int(_cfgv(cfg, "exec_min_req")):
        reason = "insufficient_requests"
    elif (features.get("status_unknown_share") or 0) > 0.5:
        reason = "status_unknown"
    scores: dict = {}
    if reason is None:
        F = inputs(features, referer_logged, cluster_nets)
        for lab in CR.BEHAVIOUR:
            scores[lab] = _score(lab, F, sigs, cfg)
        # scripted: a non-claim group must be positive
        s = scores["scripted"]
        if any(g not in R["claim_groups"] for g in s["groups"]):
            c = _cap(_level("scripted", s), cap)
            if c:
                labels["scripted"] = _label("scripted", c, s)
        # interactive: interactive timing, and no scripted timing item at weight 3
        i = scores["interactive"]
        if "timing" in i["pos"] and s["pos"].get("timing", 0) < 3:
            c = _cap(_cap(_level("interactive", i), R["max_confidence"]["interactive"]), cap)
            if c:
                labels["interactive"] = _label("interactive", c, i)
        # adaptive: scripted >= medium on observed evidence alone (a client claim never
        # enables it), adaptation, and recovery / progression / challenge
        a = scores["adaptive"]
        sc = labels.get("scripted")
        if (sc is not None and CONF_RANK[sc["confidence"]] >= 2
                and CONF_RANK[_cap(_level("scripted", s["obs"]), cap)] >= 2
                and "adaptation" in a["pos"]
                and any(g in a["pos"] for g in R["adaptive_groups"])):
            c = _level("adaptive", a)
            if c == "high" and not all((F.get(k) or 0) >= v
                                       for k, v in R["adaptive_high"].items()):
                c = "medium"
            c = _cap(c, cap)
            if c:
                labels["adaptive"] = _label("adaptive", c, a)
    # AI tiers: host evidence (no behaviour needed) and indirect corroboration
    direct = any(t.get("direct") and t.get("join") == "high" for t in tooling or ())
    tconf = tooling_confidence(tooling)
    if tconf:
        items = [t for t in tooling if t.get("join") == "high"]
        labels["ai_confirmed"] = {
            "label": "ai_confirmed", "confidence": tconf, "score": len(items), "groups": [],
            "because": [f"{t.get('source')}: {', '.join((t.get('ids') or [])[:3])} "
                        f"({'session' if t.get('direct') else 'campaign'} join)"
                        for t in items[:R["because_max"]]],
            "against": [], "missing": [], "caveat": R["caveat"]["ai_confirmed"],
            "evidence": [{"k": "tooling", "v": t.get("source")} for t in items][:R["evidence_max"]]}
    # the reaction-to-failures family (DESIGN.md 30): vetoed by an interactive or mixed
    # behaviour primary; never a corroborator (not counted in k). Mode "raise": alone it
    # gives a behaviour-only low, with one corroborator it raises low to medium; "strict":
    # only the raise; "off": no effect
    rb = features.get("react")
    react = copy.deepcopy(rb) if isinstance(rb, dict) else None
    if react is not None and reason is None and react.get("family") not in ("not_assessed",):
        bprim = ("mixed" if _conflicting(labels) else
                 next((lab for lab in R["primary_order"] if lab in labels), "unknown"))
        if bprim in ("interactive", "mixed"):
            react["family"] = "contra"
            react["reason"] = "interactive"
    mode = _cfgv(cfg, "ai_reaction_mode")
    rf = (react is not None and react.get("family") == "fired"
          and mode in ("raise", "strict"))
    ad = labels.get("adaptive")
    if ad is not None and CONF_RANK[ad["confidence"]] >= 2:
        cor = corroborators(cx, ja4_common, campaign_ai, analyst, direct)
        alone = rf and not cor and mode == "raise"
        if cor or alone:
            # behaviour only: never above react_alone_max (low)
            conf = (R["react_alone_max"] if alone else "medium" if len(cor) >= 2 else "low")
            raised = rf and len(cor) == 1
            if raised:
                conf = "medium"
            conf = _cap(_cap(conf, R["max_confidence"]["ai_suspected"]), cap)
            if raised and react is not None:
                react["effect"] = "raised" if conf == "medium" else "capped"
            if alone and react is not None:
                react["effect"] = "behaviour_only"
            because = [R["corroborator"][c] for c in cor]
            evidence = [{"k": "corroborator", "v": c} for c in cor]
            if rf:
                because.append((R["react_alone_text"] if alone else R["react_text"]).replace(
                    "{signals}", ", ".join(R["react_names"][k] for k in
                                           fired_subs(react)
                                           + (["payload"] if slot_s(react) else []))))
                evidence.append({"k": "reaction", "v": letters(react)})
            labels["ai_suspected"] = {
                "label": "ai_suspected", "confidence": conf, "score": len(cor), "groups": [],
                "because": because, "against": [],
                "missing": [], "caveat": R["caveat"]["ai_suspected"],
                "evidence": evidence}
    behaviour = [lab for lab in CR.BEHAVIOUR if lab in labels]
    if reason is None:
        it, sc = labels.get("interactive"), labels.get("scripted")
        if (it is not None and sc is not None and CONF_RANK[it["confidence"]] >= 2
                and CONF_RANK[sc["confidence"]] >= 2):
            reason = "conflicting"
        elif not behaviour:
            reason = ("insufficient_telemetry" if tc is not None and tc < 0.4
                      else "no_label")
    if reason == "conflicting":
        primary = "mixed"
    else:
        primary = next((lab for lab in R["primary_order"] if lab in labels), "unknown")
    ai = ("confirmed" if "ai_confirmed" in labels
          else "suspected" if "ai_suspected" in labels else "unconfirmed")
    out = {"primary": primary,
           "labels": [labels[lab] for lab in R["labels"] if lab in labels],
           "unknown_reason": reason,
           "claims": claims(signals, cx), "ai": ai,
           "tooling": [{"ids": list((t.get("ids") or [])[:3]), "source": t.get("source"),
                        "join": t.get("join"), "direct": bool(t.get("direct"))}
                       for t in tooling or () if t.get("join") == "high"][:8]}
    if react is not None:
        out["react"] = react
    return out


def _conflicting(labels: dict) -> bool:
    it, sc = labels.get("interactive"), labels.get("scripted")
    return (it is not None and sc is not None and CONF_RANK[it["confidence"]] >= 2
            and CONF_RANK[sc["confidence"]] >= 2)


# --- attack axis ----------------------------------------------------------------------------

def _attack_sig(signals) -> int:
    """The highest severity of an attack-axis signal (0 for none); a client-written
    user-agent claim counts as severity 1 at most."""
    best = 0
    for s in signals or ():
        if s["kind"] in R["attack_signals"]:
            v = min(s["severity"], 1) if s["kind"] in R["claim_attack_signals"] else s["severity"]
            if v > best:
                best = v
    return best


def tier_signals(signals, att) -> str:
    """E.1, basis "signals": from the attack signals and the best attack/abuse pattern match
    (att: (id, score, confidence) or a matched-pattern dict, or None)."""
    sev = _attack_sig(signals)
    conf = None
    if att is not None:
        conf = att.get("confidence") if isinstance(att, dict) else att[2]
    if conf == "high" or sev >= 3:
        return "high"
    if att is not None or sev >= 2:
        return "medium"
    if sev >= 1:
        return "low"
    return "none"


def tier_verdict(verdict: str | None, signals) -> str:
    """E.1, basis "analyst": likely_malicious high, suspicious medium, benign low (none
    without an attack signal)."""
    t = R["verdict_tier"].get(verdict or "", "low")
    if t == "low" and _attack_sig(signals) == 0:
        return "none"
    return t


def attack_block(tier: str, basis: str, outcome: dict | None) -> dict:
    o = outcome or {}
    return {"tier": tier, "basis": basis, "outcome": o.get("level"),
            "because": list(o.get("because") or ()), "missing": list(o.get("missing") or ())}


# --- statement ------------------------------------------------------------------------------

def statement(tier: str, ex: dict) -> str:
    T = R["templates"]
    labs = {x["label"]: x for x in ex.get("labels") or ()}
    if ex.get("primary") == "mixed":
        beh = "mixed"
    else:
        beh = next((lab for lab in R["behaviour"] if lab in labs), "unknown")
    if beh == "unknown":
        reason = ex.get("unknown_reason") or "no_label"
        ep = T["exec"]["unknown"].replace("{reason}", R["unknown_text"].get(reason, reason))
    else:
        ep = T["exec"][beh]
    special = T["special"].get(f"{tier}|{beh}")
    head = special if special else f"{T['attack'][tier]} {ep}"
    if "ai_confirmed" in labs:
        tl = (ex.get("tooling") or [{}])[0]
        ai = (T["ai"]["ai_confirmed"].replace("{source}", str(tl.get("source") or "host telemetry"))
              .replace("{ids}", ", ".join(tl.get("ids") or ())))
    elif "ai_suspected" in labs:
        x = labs["ai_suspected"]
        ai = (T["ai"]["ai_suspected"].replace("{confidence}", x["confidence"])
              .replace("{corroborators}", "; ".join(x["because"])))
    else:
        ai = T["ai"]["none"]
    return f"{head}; {ai}."


# --- whole classification -------------------------------------------------------------------

def classify(features: dict, signals, cfg, *, tier: str, basis: str, outcome: dict | None,
             completeness: dict | None, cx: dict | None = None, referer_logged: bool = True,
             cluster_nets: int = 0, tooling=None, campaign_ai: str | None = None,
             analyst: str | None = None, ja4_common=None) -> dict:
    """{attack, execution, statement} of one session."""
    ex = execution(features, signals, cfg, completeness=completeness, cx=cx,
                   referer_logged=referer_logged, cluster_nets=cluster_nets, tooling=tooling,
                   campaign_ai=campaign_ai, analyst=analyst, ja4_common=ja4_common)
    at = attack_block(tier, basis, outcome)
    return {"attack": at, "execution": ex, "statement": statement(tier, ex)}


def anomaly_inputs(a: dict) -> dict:
    """The cross-session inputs of an anomaly: the cluster's networks, and AI tooling recorded
    by host telemetry on its campaign (the ``campaign`` corroborator of ai_suspected)."""
    cl = a.get("cluster")
    nets = 0
    if isinstance(cl, dict) and "CLUSTER" in (a.get("types") or ()):
        nets = int(cl.get("cluster_keys") or len(cl.get("entities") or ()))
    camp = a.get("campaign")
    tl = camp.get("tooling") if isinstance(camp, dict) else None
    return {"cluster_nets": nets,
            "campaign_ai": "confirmed" if tooling_confidence(tl) else None}


def classify_anomaly(a: dict, cfg, ctx: dict, verdict: str | None) -> dict:
    """anomalies[].classification: the metrics and completeness block (xmetrics) plus the
    attack and execution assessments and the statement."""
    from .xmetrics import classification_block
    block = classification_block(a.get("features") or {}, ctx)
    c = classify(a.get("features") or {}, a.get("signals") or (), cfg,
                 tier=tier_verdict(verdict, a.get("signals")), basis="analyst",
                 outcome=a.get("outcome"), completeness=block["completeness"],
                 cx=a.get("cisa"), referer_logged=bool(ctx.get("referer")),
                 cluster_nets=anomaly_inputs(a)["cluster_nets"],
                 tooling=a.get("tooling"), campaign_ai=anomaly_inputs(a)["campaign_ai"])
    block.update(c)
    return block


def set_attack(c: dict, verdict: str | None, signals) -> None:
    """The final attack tier of an anomaly once its analysis is known (analyse_all), and the
    statement that depends on it."""
    t = tier_verdict(verdict, signals)
    c["attack"]["tier"] = t
    c["statement"] = statement(t, c["execution"])


def llm_clamp(c: dict, summary: str | None) -> None:
    """D.5: the model may not attribute AI beyond the classification; the summary is kept and
    a note is added. A behaviour-only "AI assistance suspected" (low from the reaction signals
    alone, no corroborator) supports no attribution either."""
    ex = c.get("execution") or {}
    weak = ex.get("ai") == "unconfirmed" or (
        ex.get("ai") == "suspected"
        and (ex.get("react") or {}).get("effect") == "behaviour_only")
    if weak and summary and _LLM_RE.search(summary):
        c["llm_note"] = R["llm_note"]
    else:
        c.pop("llm_note", None)


# --- packed form and compact cell -----------------------------------------------------------

_PRIM = {p: i for i, p in enumerate(("unknown", "interactive", "scripted", "adaptive",
                                     "ai_suspected", "ai_confirmed", "mixed"))}
_PRIM_OF = {i: p for p, i in _PRIM.items()}
_TIER = {"none": 0, "low": 1, "medium": 2, "high": 3}
_TIER_OF = {i: t for t, i in _TIER.items()}
_OUT = {None: 0, "attempted": 1, "indicated": 2, "confirmed": 3}
_OUT_OF = {i: t for t, i in _OUT.items()}
_AI = {"unconfirmed": 0, "suspected": 1, "confirmed": 2}
_AI_OF = {i: t for t, i in _AI.items()}
_REASON = {None: 0, **{r: i + 1 for i, r in enumerate(CR.UNKNOWN_REASONS)}}
_REASON_OF = {i: r for r, i in _REASON.items()}


def pack(c: dict, tc) -> int:
    """The 32-bit packed form of a classification (_Live.cls; K.5)."""
    P = R["pack"]
    ex = c["execution"]
    v = 0
    for x in ex["labels"]:
        v |= CONF_RANK[x["confidence"]] << (P["conf"] + 2 * CR.LABELS.index(x["label"]))
    v |= _PRIM[ex["primary"]] << P["primary"]
    v |= _TIER[c["attack"]["tier"]] << P["tier"]
    v |= (1 if c["attack"]["basis"] == "analyst" else 0) << P["basis"]
    v |= _OUT[c["attack"]["outcome"]] << P["outcome"]
    v |= _AI[ex["ai"]] << P["ai"]
    v |= _REASON[ex["unknown_reason"]] << P["reason"]
    t = R["tc_null"] if tc is None else int(round(tc * 100))
    v |= t << P["tc"]
    return v


def unpack(v: int) -> dict:
    """The compact cell of results[] (F.3): p primary, l labels as label:confidence initial,
    a attack tier, ab basis (a analyst, s signals), o outcome, ai (u, s, c), u unknown
    reason, tc."""
    P = R["pack"]
    labs = []
    for i, lab in enumerate(CR.LABELS):
        c = (v >> (P["conf"] + 2 * i)) & 3
        if c:
            labs.append(f"{lab}:{RANK_CONF[c][0]}")
    t = (v >> P["tc"]) & 127
    return {"p": _PRIM_OF[(v >> P["primary"]) & 7], "l": labs,
            "a": _TIER_OF[(v >> P["tier"]) & 3], "ab": "a" if (v >> P["basis"]) & 1 else "s",
            "o": _OUT_OF[(v >> P["outcome"]) & 3], "ai": _AI_OF[(v >> P["ai"]) & 3][0],
            "u": _REASON_OF[(v >> P["reason"]) & 7], "tc": None if t == R["tc_null"] else t / 100}


# --- report.classify counts -----------------------------------------------------------------

def tally_new() -> dict:
    n = len(R["matrix_cols"])
    return {"sessions": 0, "assessable": 0,
            "cells": {"analyst": [[0] * n for _ in R["tiers"]],
                      "signals": [[0] * n for _ in R["tiers"]]},
            "any": {lab: 0 for lab in CR.LABELS},
            "outcome": {o: 0 for o in CR.OUTCOMES},
            "reasons": {r: 0 for r in CR.UNKNOWN_REASONS},
            "tc_bands": {"lt_0_4": 0, "0_4_to_0_7": 0, "ge_0_7": 0, "null": 0}}


def tally_add(t: dict, v: int, k: int = 1) -> None:
    """Adds (k=1) or removes (k=-1) one packed session."""
    c = unpack(v)
    t["sessions"] += k
    if c["u"] not in ("insufficient_requests", "older_aggregate"):
        t["assessable"] += k
    basis = "analyst" if c["ab"] == "a" else "signals"
    t["cells"][basis][R["tiers"].index(c["a"])][R["matrix_cols"].index(c["p"])] += k
    for x in c["l"]:
        t["any"][x.split(":", 1)[0]] += k
    if c["o"] is not None:
        t["outcome"][c["o"]] += k
    if c["u"] is not None:
        t["reasons"][c["u"]] += k
    tc = c["tc"]
    band = ("null" if tc is None else "lt_0_4" if tc < 0.4 else "0_4_to_0_7" if tc < 0.7
            else "ge_0_7")
    t["tc_bands"][band] += k


def _pct(n: int, d: int) -> float:
    return round(100.0 * n / d, 1) if d else 0.0


def counts(t: dict) -> dict:
    """report.classify.counts and .unknown from a tally (integers; the percentages derived)."""
    cols = R["matrix_cols"]
    tiers = R["tiers"]
    cells = [[t["cells"]["analyst"][i][j] + t["cells"]["signals"][i][j]
              for j in range(len(cols))] for i in range(len(tiers))]
    prim = {p: 0 for p in R["primaries"]}
    for j, p in enumerate(cols):
        prim[p] = sum(cells[i][j] for i in range(len(tiers)))
    by_basis = {b: {tr: sum(t["cells"][b][i]) for i, tr in enumerate(tiers)}
                for b in ("analyst", "signals")}
    uj = cols.index("unknown")
    unk = prim["unknown"]
    not_assess = t["reasons"]["insufficient_requests"] + t["reasons"]["older_aggregate"]
    ge_med = sum(sum(cells[i]) for i in (0, 1))
    unk_med = cells[0][uj] + cells[1][uj]
    return {
        "counts": {"sessions": t["sessions"], "assessable": t["assessable"],
                   "execution_primary": prim, "execution_any": dict(t["any"]),
                   "attack": {"by_basis": by_basis},
                   "matrix": {"rows": list(tiers), "cols": list(cols), "cells": cells,
                              "by_basis": {b: [list(r) for r in t["cells"][b]]
                                           for b in ("analyst", "signals")}},
                   "outcome": dict(t["outcome"]),
                   "ai": {"suspected": t["any"]["ai_suspected"],
                          "confirmed": t["any"]["ai_confirmed"]}},
        "unknown": {"all": {"n": unk, "pct": _pct(unk, t["sessions"])},
                    "assessable": {"n": unk - not_assess, "pct": _pct(unk - not_assess,
                                                                      t["assessable"])},
                    "attack_ge_medium": {"n": unk_med, "pct": _pct(unk_med, ge_med)},
                    "by_reason": {r: n for r, n in t["reasons"].items() if n}},
        "tc_bands": dict(t["tc_bands"]),
    }


def tally_of(block: dict) -> dict:
    """The tally back from a report.classify block (analyse_all adjusts it)."""
    t = tally_new()
    c = block["counts"]
    t["sessions"] = c["sessions"]
    t["assessable"] = c["assessable"]
    t["cells"] = copy.deepcopy(c["matrix"]["by_basis"])
    t["any"] = dict(c["execution_any"])
    t["outcome"] = dict(c["outcome"])
    for r in CR.UNKNOWN_REASONS:
        t["reasons"][r] = block["unknown"]["by_reason"].get(r, 0)
    t["tc_bands"] = dict(block["telemetry"]["tc_bands"])
    return t


def config_echo(cfg) -> dict:
    """report.classify.config: the thresholds used and their basis (floors before baselines)."""
    keys = ("exec_min_req", "cv_min_gaps", "cv_machine", "cv_human", "thr_r60", "thr_conc",
            "thr_disc", "pause_s", "idle_s", "burst_gap", "burst_min", "rca_min", "rca_dep_min",
            "recover_k", "rotate_s", "resume_gap")
    out = {k: _cfgv(cfg, k) for k in keys}
    from .react import config_echo as react_echo
    out.update(react_echo(cfg))
    out["thresholds_basis"] = "floors"
    out["rules_version"] = R["version"]
    return out


def finish_report(block: dict, t: dict, cfg) -> None:
    """Fills report.classify (F.4) from the tally of every session."""
    block["config"] = config_echo(cfg)
    block["labels"] = list(R["primaries"])
    cu = counts(t)
    block["counts"] = cu["counts"]
    block["unknown"] = cu["unknown"]
    block.setdefault("telemetry", {})["tc_bands"] = cu["tc_bands"]
    block["caveats"] = ["Web logs can show automation; they rarely prove AI involvement.",
                        "A WAF match, 403 or 500 is not proof of exploitation.",
                        "Labels are per session; an IP can carry several."]
