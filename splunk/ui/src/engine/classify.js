// classify.py: the execution classifier and the two-axis classification of a session
// (DESIGN.md 13.14, classification sections D, E.1 and F). The rule table is data:
// generated/classify_rules.json, written by `python -m webprint.jsexport` from
// webprint/classify_rules.py. Comparisons and integer sums only, so both engines give the same
// bytes. Client-written evidence goes to `claims` and is never AI evidence.
import R from "./generated/classify_rules.json" with { type: "json" };
import { reprFloat, pyRound } from "./pyfmt.js";
import { classificationBlock } from "./xmetrics.js";
import { firedSubs, letters, pvState, slotS, configEcho as reactEcho } from "./react.js";

export const RULES = R;
const CONF_RANK = { low: 1, medium: 2, high: 3 };
const rank = (c) => (c ? CONF_RANK[c] : 0);
const RANK_CONF = [null, "low", "medium", "high"];
// no "u" flag: ASCII word boundaries and case folding, as Python's re.ASCII
const LLM_RE = new RegExp(R.llm_attribution, "i");
const PH = /\{(=?)([a-z0-9_]+)\}/g;
const ITEMS_BY_LABEL = Object.fromEntries(R.behaviour.map((l) => [l, R.items.filter((it) => it.label === l)]));
const get = (m, k) => (m instanceof Map ? m.get(k) : m == null ? undefined : m[k]);
const plain = (m) => (m instanceof Map ? Object.fromEntries(m) : { ...(m || {}) });

/** classify.num: integers without a fraction, floats as Python repr, null as n/a */
export function num(x) {
  if (x === null || x === undefined) return "n/a";
  if (typeof x === "boolean") return x ? "true" : "false";
  // integral values below 1e16 without a fraction; anything else as the Python float repr
  if (typeof x === "number") return Number.isInteger(x) && Math.abs(x) < 1e16 ? String(x) : reprFloat(x);
  return String(x);
}

export function fmt(text, F, cfg) {
  return text.replace(PH, (_m, eq, k) => (eq ? num(cfg[k]) : num(F[k])));
}

/** {kind: [tags]} of a session's signals */
export function sigIndex(signals) {
  const out = new Map();
  for (const s of signals || []) {
    if (!out.has(s.kind)) out.set(s.kind, []);
    out.get(s.kind).push(...(s.tags || []));
  }
  return out;
}

/** classify.inputs */
export function inputs(features, refererLogged, clusterNets = 0) {
  const F = plain(features);
  if (!refererLogged) { F.ref_self_share = null; F.ref_none_share = null; }
  const fixed = get(features, "rca_fixed");
  if (fixed !== null && fixed !== undefined && typeof fixed === "object") {
    const vals = fixed instanceof Map ? [...fixed.values()] : Object.values(fixed);
    F.rca_fixed_all = vals.length > 0 && vals.every((v) => v >= 0.9);
  } else F.rca_fixed_all = null;
  F.cluster_nets = Math.trunc(clusterNets || 0);
  // S, varied payload structure (design 0.1.7 section 5.3): the rule table's view
  const rb = get(features, "react");
  const pv = rb && typeof rb === "object" && !Array.isArray(rb) ? get(rb, "payload") : null;
  const isPv = !!pv && typeof pv === "object" && !Array.isArray(pv);
  F.pv_state = pvState(isPv ? pv : null);
  F.pv_n = isPv ? (get(pv, "n") ?? null) : null;
  F.pv_distinct = isPv ? (get(pv, "distinct") ?? null) : null;
  return F;
}

function cmp(x, op, v) {
  if (op === "==") return x === v;
  if (op === "in") return v.includes(x);
  if (typeof x !== "number") return false;
  if (op === ">=") return x >= v;
  if (op === "<=") return x <= v;
  if (op === ">") return x > v;
  return x < v;
}

/** classify.evaluate: true, false or null (not measured) */
export function evaluate(t, F, sigs, cfg, nulls) {
  if (t.all) {
    let res = true;
    for (const s of t.all) {
      const r = evaluate(s, F, sigs, cfg, nulls);
      if (r === false) return false;
      if (r === null) res = null;
    }
    return res;
  }
  if (t.any) {
    let res = false;
    for (const s of t.any) {
      const r = evaluate(s, F, sigs, cfg, nulls);
      if (r === true) return true;
      if (r === null) res = null;
    }
    return res;
  }
  if (t.sig !== undefined) {
    const tags = sigs.get(t.sig);
    if (tags === undefined) return false;
    return t.tag === undefined || tags.includes(t.tag);
  }
  if (t.sigs) return t.sigs.some((k) => sigs.has(k));
  const x = F[t.f];
  if (x === null || x === undefined) { nulls.push(t.f); return null; }
  const v = t.cfg !== undefined ? cfg[t.cfg] : t.v;
  return cmp(x, t.op, v);
}

function fields(t, out) {
  if (t.all || t.any) for (const s of t.all || t.any) fields(s, out);
  else if (t.sig !== undefined) out.push(["signal", t.sig]);
  else if (t.sigs) out.push(["signals", t.sigs]);
  else out.push(["f", t.f]);
}

function score(label, F, sigs, cfg) {
  const coarse = F.res === "1s";
  const pos = new Map(), obs = new Map(), con = new Map();
  const because = [], against = [], missing = [], evidence = [];
  const seenMissing = new Set(), seenEv = new Set();
  for (const it of ITEMS_BY_LABEL[label]) {
    const nulls = [];
    const r = evaluate(it.test, F, sigs, cfg, nulls);
    if (r === null) {
      if (it.null === "missing" && nulls.length) {
        const f = nulls[0];
        if (!seenMissing.has(f)) {
          seenMissing.add(f);
          missing.push({ field: f, reason: Object.hasOwn(R.missing_reason, f) ? R.missing_reason[f] : R.missing_default });
        }
      }
      continue;
    }
    if (!r) continue;
    let w = it.w;
    const g = it.group;
    if (coarse && R.coarse_groups.includes(g) && w > R.coarse_max_w) w = R.coarse_max_w;
    const text = fmt(it.text, F, cfg);
    if (it.contra) {
      if (w > (con.get(g) || 0)) con.set(g, w);
      against.push(text);
      continue;
    }
    if (w > (pos.get(g) || 0)) pos.set(g, w);
    if (it.src !== "claim" && w > (obs.get(g) || 0)) obs.set(g, w);
    because.push(text);
    const fl = [];
    fields(it.test, fl);
    for (const [kind, f] of fl) {
      if (kind === "f") {
        const key = "f\u0000" + f;
        if (!seenEv.has(key) && Object.hasOwn(F, f)) { seenEv.add(key); evidence.push({ k: f, v: F[f] }); }
      } else {
        for (const k of kind === "signal" ? [f] : f) {
          const key = "s\u0000" + k;
          if (sigs.has(k) && !seenEv.has(key)) { seenEv.add(key); evidence.push({ k: "signal", v: k }); }
        }
      }
    }
  }
  let P = 0, C = 0;
  for (const v of pos.values()) P += v;
  for (const v of con.values()) C += v;
  const groups = R.groups.filter((g) => pos.has(g));
  let O = 0;
  for (const v of obs.values()) O += v;
  return { P, C, S: P - C, g: groups.length, groups, pos, obs: { S: O - C, g: obs.size },
    because: because.slice(0, R.because_max), against: against.slice(0, R.because_max), missing,
    evidence: evidence.slice(0, R.evidence_max) };
}

function level(label, sc) {
  let best = null;
  for (const [conf, smin, gmin] of R.levels[label]) if (sc.S >= smin && sc.g >= gmin) best = conf;
  return best;
}

function cap(conf, c) {
  if (conf === null || conf === undefined || c === null || c === undefined) return conf ?? null;
  return rank(conf) <= rank(c) ? conf : c;
}

const labelOut = (label, conf, sc) => ({ label, confidence: conf, score: sc.S, groups: sc.groups,
  because: sc.because, against: sc.against, missing: sc.missing, caveat: R.caveat[label], evidence: sc.evidence });

/** classify.claims: client-written evidence, never attribution */
export function claims(signals, cx) {
  const out = [];
  const seen = new Set();
  const add = (kind, value) => {
    const key = kind + "\u0000" + value;
    if (seen.has(key) || out.length >= R.claims_max) return;
    seen.add(key);
    out.push({ kind, value, note: R.claim_note });
  };
  for (const s of signals || []) {
    const tags = s.tags || [];
    if (s.kind === "agent_ua") for (const t of tags) add("agent_ua", t);
    else if (s.kind === "scripted_client" || s.kind === "scanner_ua") for (const t of tags) add("ua_family", t);
    else if (s.kind === "payload_pattern") for (const t of tags) add("payload_text", t);
  }
  if (cx && typeof cx === "object") {
    const cats = Object.keys(plain(cx.categories)).sort();
    for (const cat of cats) if (R.cisa_claim_categories.includes(cat)) add("cisa_" + cat, cat);
    if (cx.clause) add("cisa_clause", cx.clause);
  }
  return out;
}

/** classify.corroborators */
export function corroborators(cx, ja4Common, campaignAi, analyst, directTooling) {
  const out = [];
  const ok = cx && typeof cx === "object" && !cx.authorized;
  if (ok && cx.ip === "attributed") out.push("intel");
  if (campaignAi === "confirmed" && !directTooling) out.push("campaign");
  if (analyst === "ai_tooling_suspected") out.push("analyst");
  if (out.length && ok && Object.hasOwn(plain(cx.categories), "ja4")
      && (cx.ja4_confidence === "high" || cx.ja4_confidence === "medium") && ja4Common === false) out.push("ja4");
  return out;
}

/** classify.tooling_confidence */
export function toolingConfidence(tooling) {
  let best = null;
  for (const t of tooling || []) {
    if (t.join !== "high") continue;
    const cats = t.cats || [];
    if (t.direct || cats.some((c) => R.tooling_high.includes(c))) return "high";
    if (cats.some((c) => R.tooling_medium.includes(c))) best = "medium";
  }
  return best;
}

/** classify.execution */
export function execution(features, signals, cfg, { completeness = null, cx = null, refererLogged = true,
  clusterNets = 0, tooling = null, campaignAi = null, analyst = null, ja4Common = null } = {}) {
  const sigs = sigIndex(signals);
  const comp = completeness ? plain(completeness) : {};
  const c0 = comp.cap ?? null;
  const tc = comp.tc ?? null;
  const labels = new Map();
  let reason = null;
  if (get(features, "res") === undefined) reason = "older_aggregate";
  else if ((get(features, "active_requests") || 0) < Math.trunc(cfg.exec_min_req)) reason = "insufficient_requests";
  else if ((get(features, "status_unknown_share") || 0) > 0.5) reason = "status_unknown";
  let F = null;
  if (reason === null) {
    F = inputs(features, refererLogged, clusterNets);
    const sc = {};
    for (const lab of R.behaviour) sc[lab] = score(lab, F, sigs, cfg);
    const s = sc.scripted;
    if (s.groups.some((g) => !R.claim_groups.includes(g))) {
      const c = cap(level("scripted", s), c0);
      if (c) labels.set("scripted", labelOut("scripted", c, s));
    }
    const i = sc.interactive;
    if (i.pos.has("timing") && (s.pos.get("timing") || 0) < 3) {
      const c = cap(cap(level("interactive", i), R.max_confidence.interactive), c0);
      if (c) labels.set("interactive", labelOut("interactive", c, i));
    }
    const a = sc.adaptive;
    const sl = labels.get("scripted");
    if (sl && rank(sl.confidence) >= 2 && rank(cap(level("scripted", s.obs), c0)) >= 2 && a.pos.has("adaptation") && R.adaptive_groups.some((g) => a.pos.has(g))) {
      let c = level("adaptive", a);
      if (c === "high" && !Object.entries(R.adaptive_high).every(([k, v]) => (F[k] || 0) >= v)) c = "medium";
      c = cap(c, c0);
      if (c) labels.set("adaptive", labelOut("adaptive", c, a));
    }
  }
  const tl = tooling || [];
  const direct = tl.some((t) => t.direct && t.join === "high");
  const tconf = toolingConfidence(tl);
  if (tconf) {
    const items = tl.filter((t) => t.join === "high");
    labels.set("ai_confirmed", { label: "ai_confirmed", confidence: tconf, score: items.length, groups: [],
      because: items.slice(0, R.because_max).map((t) => `${t.source}: ${(t.ids || []).slice(0, 3).join(", ")} (${t.direct ? "session" : "campaign"} join)`),
      against: [], missing: [], caveat: R.caveat.ai_confirmed,
      evidence: items.map((t) => ({ k: "tooling", v: t.source })).slice(0, R.evidence_max) });
  }
  // the reaction-to-failures family (DESIGN.md 30): vetoed by an interactive or mixed behaviour
  // primary; never a corroborator (not counted in k). Mode "raise": alone it gives a
  // behaviour-only low, with one corroborator it raises low to medium; "strict": only the raise;
  // "off": no effect
  const rb = get(features, "react");
  const react = rb !== null && typeof rb === "object" && !Array.isArray(rb) ? clone(rb) : null;
  if (react !== null && reason === null && react.family !== "not_assessed") {
    const bprim = conflicting(labels) ? "mixed" : (R.primary_order.find((l) => labels.has(l)) || "unknown");
    if (bprim === "interactive" || bprim === "mixed") {
      react.family = "contra";
      react.reason = "interactive";
    }
  }
  const mode = cfg.ai_reaction_mode;
  const rf = react !== null && react.family === "fired" && (mode === "raise" || mode === "strict");
  const ad = labels.get("adaptive");
  if (ad && rank(ad.confidence) >= 2) {
    const cor = corroborators(cx, ja4Common, campaignAi, analyst, direct);
    const alone = rf && !cor.length && mode === "raise";
    if (cor.length || alone) {
      // behaviour only: never above react_alone_max (low)
      let conf = alone ? R.react_alone_max : cor.length >= 2 ? "medium" : "low";
      const raised = rf && cor.length === 1;
      if (raised) conf = "medium";
      conf = cap(cap(conf, R.max_confidence.ai_suspected), c0);
      if (raised && react !== null) react.effect = conf === "medium" ? "raised" : "capped";
      if (alone && react !== null) react.effect = "behaviour_only";
      const because = cor.map((c) => R.corroborator[c]);
      const evidence = cor.map((c) => ({ k: "corroborator", v: c }));
      if (rf) {
        because.push((alone ? R.react_alone_text : R.react_text).replaceAll("{signals}", [...firedSubs(react), ...(slotS(react) ? ["payload"] : [])].map((k) => R.react_names[k]).join(", ")));
        evidence.push({ k: "reaction", v: letters(react) });
      }
      labels.set("ai_suspected", { label: "ai_suspected", confidence: conf, score: cor.length, groups: [],
        because, against: [], missing: [], caveat: R.caveat.ai_suspected, evidence });
    }
  }
  const behaviour = R.behaviour.filter((l) => labels.has(l));
  if (reason === null) {
    const it = labels.get("interactive"), sc = labels.get("scripted");
    if (it && sc && rank(it.confidence) >= 2 && rank(sc.confidence) >= 2) reason = "conflicting";
    else if (!behaviour.length) reason = tc !== null && tc < 0.4 ? "insufficient_telemetry" : "no_label";
  }
  const primary = reason === "conflicting" ? "mixed" : (R.primary_order.find((l) => labels.has(l)) || "unknown");
  const ai = labels.has("ai_confirmed") ? "confirmed" : labels.has("ai_suspected") ? "suspected" : "unconfirmed";
  const out = { primary, labels: R.labels.filter((l) => labels.has(l)).map((l) => labels.get(l)),
    unknown_reason: reason, claims: claims(signals, cx), ai,
    tooling: tl.filter((t) => t.join === "high").map((t) => ({ ids: (t.ids || []).slice(0, 3), source: t.source,
      join: t.join, direct: !!t.direct })).slice(0, 8) };
  if (react !== null) out.react = react;
  return out;
}

function conflicting(labels) {
  const it = labels.get("interactive"), sc = labels.get("scripted");
  return !!(it && sc && rank(it.confidence) >= 2 && rank(sc.confidence) >= 2);
}

/** copy.deepcopy of a plain JSON-like value (Maps become objects) */
function clone(v) {
  if (v === null || typeof v !== "object") return v;
  if (Array.isArray(v)) return v.map(clone);
  if (v instanceof Map) return Object.fromEntries([...v].map(([k, x]) => [k, clone(x)]));
  const o = {};
  for (const k of Object.keys(v)) o[k] = clone(v[k]);
  return o;
}

function attackSig(signals) {
  let best = 0;
  for (const s of signals || []) {
    if (!R.attack_signals.includes(s.kind)) continue;
    // a client-written user-agent claim counts as severity 1 at most
    const v = R.claim_attack_signals.includes(s.kind) ? Math.min(s.severity, 1) : s.severity;
    if (v > best) best = v;
  }
  return best;
}

/** classify.tier_signals (att: [id, score, confidence], a matched-pattern object, or null) */
export function tierSignals(signals, att) {
  const sev = attackSig(signals);
  let conf = null;
  if (att !== null && att !== undefined) conf = Array.isArray(att) ? att[2] : att.confidence;
  if (conf === "high" || sev >= 3) return "high";
  if ((att !== null && att !== undefined) || sev >= 2) return "medium";
  if (sev >= 1) return "low";
  return "none";
}

/** classify.tier_verdict */
export function tierVerdict(verdict, signals) {
  const t = Object.hasOwn(R.verdict_tier, verdict || "") ? R.verdict_tier[verdict] : "low";
  if (t === "low" && attackSig(signals) === 0) return "none";
  return t;
}

export function attackBlock(tier, basis, outcome) {
  const o = outcome ? plain(outcome) : {};
  return { tier, basis, outcome: o.level ?? null, because: [...(o.because || [])], missing: [...(o.missing || [])] };
}

/** classify.statement */
export function statement(tier, ex) {
  const T = R.templates;
  const labs = new Map((ex.labels || []).map((x) => [x.label, x]));
  const beh = ex.primary === "mixed" ? "mixed" : (R.behaviour.find((l) => labs.has(l)) || "unknown");
  let ep;
  if (beh === "unknown") {
    const reason = ex.unknown_reason || "no_label";
    ep = T.exec.unknown.replaceAll("{reason}", Object.hasOwn(R.unknown_text, reason) ? R.unknown_text[reason] : reason);
  } else ep = T.exec[beh];
  const special = T.special[`${tier}|${beh}`];
  const head = special || `${T.attack[tier]} ${ep}`;
  let ai;
  if (labs.has("ai_confirmed")) {
    const tl = (ex.tooling || [{}])[0] || {};
    ai = T.ai.ai_confirmed.replaceAll("{source}", String(tl.source || "host telemetry")).replaceAll("{ids}", (tl.ids || []).join(", "));
  } else if (labs.has("ai_suspected")) {
    const x = labs.get("ai_suspected");
    ai = T.ai.ai_suspected.replaceAll("{confidence}", x.confidence).replaceAll("{corroborators}", x.because.join("; "));
  } else ai = T.ai.none;
  return `${head}; ${ai}.`;
}

/** classify.classify */
export function classify(features, signals, cfg, { tier, basis, outcome, completeness, cx = null, refererLogged = true,
  clusterNets = 0, tooling = null, campaignAi = null, analyst = null, ja4Common = null }) {
  const ex = execution(features, signals, cfg, { completeness, cx, refererLogged, clusterNets, tooling, campaignAi, analyst, ja4Common });
  return { attack: attackBlock(tier, basis, outcome), execution: ex, statement: statement(tier, ex) };
}

/** classify.anomaly_inputs */
export function anomalyInputs(a) {
  const cl = a.cluster;
  let nets = 0;
  if (cl && typeof cl === "object" && (a.types || []).includes("CLUSTER")) nets = Math.trunc(cl.cluster_keys || (cl.entities || []).length);
  const camp = a.campaign;
  const tl = camp && typeof camp === "object" ? camp.tooling : null;
  return { cluster_nets: nets, campaign_ai: toolingConfidence(tl) ? "confirmed" : null };
}

/** Maps (nested) as plain objects: the report's classification blocks are plain JSON objects,
 * so the views read them the same in an imported Python report and an in-browser run. */
export function deepPlain(v) {
  if (v instanceof Map) return Object.fromEntries([...v].map(([k, x]) => [k, deepPlain(x)]));
  if (Array.isArray(v)) return v.map(deepPlain);
  if (v !== null && typeof v === "object" && Object.getPrototypeOf(v) === Object.prototype) {
    return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, deepPlain(x)]));
  }
  return v;
}

/** classify.classify_anomaly: the xmetrics block plus attack, execution and statement */
export function classifyAnomaly(a, cfg, ctx, verdict) {
  const feats = a.features || {};
  const block = deepPlain(classificationBlock(feats, ctx));
  const c = classify(feats, a.signals || [], cfg, { tier: tierVerdict(verdict, a.signals), basis: "analyst",
    outcome: a.outcome, completeness: block.completeness, cx: a.cisa || null, refererLogged: !!ctx.referer,
    clusterNets: anomalyInputs(a).cluster_nets, tooling: a.tooling || null, campaignAi: anomalyInputs(a).campaign_ai });
  block.attack = c.attack;
  block.execution = c.execution;
  block.statement = c.statement;
  return block;
}

const cget = (c, k) => (c instanceof Map ? c.get(k) : c[k]);
const cset = (c, k, v) => (c instanceof Map ? c.set(k, v) : (c[k] = v));

/** classify.set_attack */
export function setAttack(c, verdict, signals) {
  const t = tierVerdict(verdict, signals);
  cget(c, "attack").tier = t;
  cset(c, "statement", statement(t, cget(c, "execution")));
}

/** classify.llm_clamp: a behaviour-only "AI assistance suspected" (low from the reaction signals
 * alone, no corroborator) supports no attribution either */
export function llmClamp(c, summary) {
  const ex = cget(c, "execution") || {};
  const weak = ex.ai === "unconfirmed" || (ex.ai === "suspected" && (ex.react || {}).effect === "behaviour_only");
  if (weak && summary && LLM_RE.test(summary)) cset(c, "llm_note", R.llm_note);
  else if (c instanceof Map) c.delete("llm_note");
  else delete c.llm_note;
}

// --- packed form and compact cell
const PRIM = ["unknown", "interactive", "scripted", "adaptive", "ai_suspected", "ai_confirmed", "mixed"];
const TIER = ["none", "low", "medium", "high"];
const OUT = [null, "attempted", "indicated", "confirmed"];
const AI = ["unconfirmed", "suspected", "confirmed"];
const REASON = [null, ...R.unknown_reasons];

/** classify.pack (a 32-bit int; >>> 0 keeps it unsigned) */
export function pack(c, tc) {
  const P = R.pack;
  const ex = cget(c, "execution"), at = cget(c, "attack");
  let v = 0;
  for (const x of ex.labels) v += rank(x.confidence) * 2 ** (P.conf + 2 * R.labels.indexOf(x.label));
  v += PRIM.indexOf(ex.primary) * 2 ** P.primary;
  v += TIER.indexOf(at.tier) * 2 ** P.tier;
  v += (at.basis === "analyst" ? 1 : 0) * 2 ** P.basis;
  v += OUT.indexOf(at.outcome ?? null) * 2 ** P.outcome;
  v += AI.indexOf(ex.ai) * 2 ** P.ai;
  v += REASON.indexOf(ex.unknown_reason ?? null) * 2 ** P.reason;
  v += (tc === null || tc === undefined ? R.tc_null : pyRound(tc * 100)) * 2 ** P.tc;
  return v;
}

const field = (v, off, bits) => Math.floor(v / 2 ** off) % 2 ** bits;

/** classify.unpack: the compact cell of results[] */
export function unpack(v) {
  const P = R.pack;
  const l = [];
  R.labels.forEach((lab, i) => {
    const c = field(v, P.conf + 2 * i, 2);
    if (c) l.push(`${lab}:${RANK_CONF[c][0]}`);
  });
  const t = field(v, P.tc, 7);
  return { p: PRIM[field(v, P.primary, 3)], l, a: TIER[field(v, P.tier, 2)], ab: field(v, P.basis, 1) ? "a" : "s",
    o: OUT[field(v, P.outcome, 2)], ai: AI[field(v, P.ai, 2)][0], u: REASON[field(v, P.reason, 3)],
    tc: t === R.tc_null ? null : t / 100 };
}

// --- report.classify counts
export function tallyNew() {
  const n = R.matrix_cols.length;
  const z = () => R.tiers.map(() => new Array(n).fill(0));
  return { sessions: 0, assessable: 0, cells: { analyst: z(), signals: z() },
    any: Object.fromEntries(R.labels.map((l) => [l, 0])), outcome: Object.fromEntries(R.outcomes.map((o) => [o, 0])),
    reasons: Object.fromEntries(R.unknown_reasons.map((r) => [r, 0])),
    tc_bands: { lt_0_4: 0, "0_4_to_0_7": 0, ge_0_7: 0, null: 0 } };
}

export function tallyAdd(t, v, k = 1) {
  const c = unpack(v);
  t.sessions += k;
  if (c.u !== "insufficient_requests" && c.u !== "older_aggregate") t.assessable += k;
  t.cells[c.ab === "a" ? "analyst" : "signals"][R.tiers.indexOf(c.a)][R.matrix_cols.indexOf(c.p)] += k;
  for (const x of c.l) t.any[x.split(":")[0]] += k;
  if (c.o !== null) t.outcome[c.o] += k;
  if (c.u !== null) t.reasons[c.u] += k;
  const tc = c.tc;
  t.tc_bands[tc === null ? "null" : tc < 0.4 ? "lt_0_4" : tc < 0.7 ? "0_4_to_0_7" : "ge_0_7"] += k;
}

const pct = (n, d) => (d ? pyRound(100.0 * n / d, 1) : 0.0);

/** classify.counts */
export function counts(t) {
  const cols = R.matrix_cols, tiers = R.tiers;
  const cells = tiers.map((_, i) => cols.map((_c, j) => t.cells.analyst[i][j] + t.cells.signals[i][j]));
  const prim = Object.fromEntries(R.primaries.map((p) => [p, 0]));
  cols.forEach((p, j) => { prim[p] = cells.reduce((s, r) => s + r[j], 0); });
  const sum = (r) => r.reduce((s, x) => s + x, 0);
  const byBasis = Object.fromEntries(["analyst", "signals"].map((b) => [b, Object.fromEntries(tiers.map((tr, i) => [tr, sum(t.cells[b][i])]))]));
  const uj = cols.indexOf("unknown");
  const unk = prim.unknown;
  const notAssess = t.reasons.insufficient_requests + t.reasons.older_aggregate;
  const geMed = sum(cells[0]) + sum(cells[1]);
  const unkMed = cells[0][uj] + cells[1][uj];
  return {
    counts: { sessions: t.sessions, assessable: t.assessable, execution_primary: prim, execution_any: { ...t.any },
      attack: { by_basis: byBasis },
      matrix: { rows: [...tiers], cols: [...cols], cells,
        by_basis: { analyst: t.cells.analyst.map((r) => [...r]), signals: t.cells.signals.map((r) => [...r]) } },
      outcome: { ...t.outcome }, ai: { suspected: t.any.ai_suspected, confirmed: t.any.ai_confirmed } },
    unknown: { all: { n: unk, pct: pct(unk, t.sessions) },
      assessable: { n: unk - notAssess, pct: pct(unk - notAssess, t.assessable) },
      attack_ge_medium: { n: unkMed, pct: pct(unkMed, geMed) },
      by_reason: Object.fromEntries(Object.entries(t.reasons).filter(([, n]) => n)) },
    tc_bands: { ...t.tc_bands },
  };
}

/** classify.tally_of */
export function tallyOf(block) {
  const t = tallyNew();
  const c = cget(block, "counts");
  t.sessions = c.sessions;
  t.assessable = c.assessable;
  t.cells = { analyst: c.matrix.by_basis.analyst.map((r) => [...r]), signals: c.matrix.by_basis.signals.map((r) => [...r]) };
  t.any = { ...c.execution_any };
  t.outcome = { ...c.outcome };
  const br = cget(block, "unknown").by_reason;
  for (const r of R.unknown_reasons) t.reasons[r] = br[r] || 0;
  t.tc_bands = { ...cget(cget(block, "telemetry"), "tc_bands") };
  return t;
}

export function configEcho(cfg) {
  const keys = ["exec_min_req", "cv_min_gaps", "cv_machine", "cv_human", "thr_r60", "thr_conc", "thr_disc", "pause_s",
    "idle_s", "burst_gap", "burst_min", "rca_min", "rca_dep_min", "recover_k", "rotate_s", "resume_gap"];
  const out = Object.fromEntries(keys.map((k) => [k, cfg[k]]));
  Object.assign(out, reactEcho(cfg));
  out.thresholds_basis = "floors";
  out.rules_version = R.version;
  return out;
}

export const CAVEATS = ["Web logs can show automation; they rarely prove AI involvement.",
  "A WAF match, 403 or 500 is not proof of exploitation.",
  "Labels are per session; an IP can carry several."];

/** classify.finish_report (block: the Map of xmetrics.reportBlock) */
export function finishReport(block, t, cfg) {
  const cu = counts(t);
  cset(block, "config", configEcho(cfg));
  cset(block, "labels", [...R.primaries]);
  cset(block, "counts", cu.counts);
  cset(block, "unknown", cu.unknown);
  const tel = cget(block, "telemetry");
  cset(tel, "tc_bands", cu.tc_bands);
  cset(block, "caveats", [...CAVEATS]);
}

/** analyst._finish_classification: attack tier from the final verdict, report.classify and results[].cls adjusted;
 * returns the [anomaly, old, new] moves for rollup.adjust */
export function finishClassification(report, anomalies) {
  const block = report.classify;
  const tally = block && cget(block, "counts") !== undefined ? tallyOf(block) : null;
  const changed = new Map();
  const moves = [];
  for (const a of anomalies) {
    const c = a.classification;
    if (!c || cget(c, "execution") === undefined) continue;
    const an = a.analysis || {};
    const tc = (plain(cget(c, "completeness"))).tc ?? null;
    const old = pack(c, tc);
    setAttack(c, an.verdict, a.signals);
    if (an.backend === "claude") llmClamp(c, an.summary);
    const nw = pack(c, tc);
    if (nw !== old) {
      changed.set(a.session_id, nw);
      moves.push([a, old, nw]);
      if (tally) { tallyAdd(tally, old, -1); tallyAdd(tally, nw, 1); }
    }
  }
  if (!changed.size) return moves;
  if (tally) {
    const cu = counts(tally);
    const rc = cget(block, "counts");
    const rv = rc instanceof Map ? rc.get("react") : rc ? rc.react : undefined;
    if (rv !== undefined) cu.counts.react = rv;
    cset(block, "counts", cu.counts);
    cset(block, "unknown", cu.unknown);
    cset(cget(block, "telemetry"), "tc_bands", cu.tc_bands);
  }
  for (const r of report.results || []) {
    const v = changed.get(r.session_id);
    if (v !== undefined && r.cls !== undefined) r.cls = unpack(v);
  }
  return moves;
}
