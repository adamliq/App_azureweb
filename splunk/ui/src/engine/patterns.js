// patterns.py: the known-pattern library and its matcher (DESIGN.md section 13.4), the
// per-session pattern summary the engine carries and the pattern state (13.10).
//
// The library is data: generated/library.json is LIBRARY's PatternDef.to_dict() list, exported
// by webprint/jsexport.py, so the browser evaluates the very definitions Python evaluates.
// Matching follows patterns.py step by step: one flat PatternView per session, predicates
// compiled to small tuples with gates, score = 0.75 * rule + 0.25 * prototype similarity, a
// confidence from coverage and the margin over other families.

import LIBRARY_DICTS from "./generated/library.json" with { type: "json" };
import { APIM_KEY_ERRORS, APIM_TOKEN_ERRORS, HEALTH_ROUTES, STAGES, UA_CLASS_BIT, UA_CLASSES,
  WRITE_METHODS, isBrowser, uaClasses } from "./config.js";
import { SIGNAL_KINDS } from "./fingerprint.js";
import { timingShape, timingToken } from "./motifs.js";
import { cmpStr, sorted } from "./pystr.js";
import { fixed, pyRound, reprFloat } from "./pyfmt.js";
import { pyre } from "./pyre.js";
import { dumps, pyFloat } from "./pyjson.js";
import { sha1Str } from "./hash.js";
import { strftime } from "./pytime.js";
import { normalise } from "./embed.js";
import { rint } from "./sketch.js";
import { Segment } from "../vdb/segment.js";

export const FAMILIES = ["attack", "abuse", "benign"];
export const FAMILY_ORDER = Object.fromEntries(FAMILIES.map((f, i) => [f, i]));
export const CONFIDENCES = ["low", "medium", "high"];
export const OTHER = "(other)";

export const PATTERN_FEATURES = [
  "requests", "duration_s", "requests_per_min", "distinct_routes", "distinct_hosts",
  "ok_ratio", "r404", "r4xx", "r401_403", "r429", "r5xx", "static_share", "write_share",
  "api_share", "health_share", "waf_matched", "waf_blocked", "waf_rules", "bot_good",
  "burst_routes", "tempo", "routes_window", "think_p50", "subsecond_share", "periodic_share",
  "period_s", "jitter_ratio", "login_attempts", "login_fail_ratio", "login_ok", "key_errors",
  "token_errors", "ids_max", "ids_monotonic", "bytes_in", "bytes_out", "nets", "ips",
  "ua_families", "mutation_routes", "mutation_max", "moved_on", "mutation_through", "stages",
  "stage_order_ok", "recon_to_exploit_s", "aspnet_routes", "viewstate_500",
  "sensitive_routes", "sensitive_ok", "xff_spoofed", "direct", "history"];
export const FIDX = Object.fromEntries(PATTERN_FEATURES.map((n, i) => [n, i]));
export const SIG_IDX = Object.fromEntries(SIGNAL_KINDS.map((k, i) => [k, i]));

// observable inputs (coverage, 13.4.3)
export const OBS_WAF = 1, OBS_LOGIN = 2, OBS_APIM = 4, OBS_JA4 = 8;
const WAF_FEATURES = new Set(["waf_matched", "waf_blocked", "waf_rules", "bot_good"]);
const WAF_SIGNALS = new Set(["waf_attack", "waf_bypass_success", "waf_rule_family_spread",
  "bot_manager", "waf_then_success"]);
const LOGIN_FEATURES = new Set(["login_attempts", "login_fail_ratio", "login_ok"]);
const LOGIN_SIGNALS = new Set(["credential_stuffing"]);
const APIM_FEATURES = new Set(["key_errors", "token_errors", "api_share"]);
const APIM_SIGNALS = new Set(["api_key_guessing", "token_abuse", "quota_exhaustion",
  "novel_api_operation", "ip_churn_key"]);

function needs(what, arg) {
  if (what === "f") {
    if (WAF_FEATURES.has(arg)) return OBS_WAF;
    if (LOGIN_FEATURES.has(arg)) return OBS_LOGIN;
    if (APIM_FEATURES.has(arg)) return OBS_APIM;
  } else if (what === "sig") {
    const k = arg.split(":", 1)[0];
    if (WAF_SIGNALS.has(k)) return OBS_WAF;
    if (LOGIN_SIGNALS.has(k)) return OBS_LOGIN;
    if (APIM_SIGNALS.has(k)) return OBS_APIM;
    if (k === "novel_ja4" || k === "rare_ja4") return OBS_JA4;
  }
  return 0;
}

// ============================================================================ definitions

export const CISA_PATTERN = "cisa_artex_ioc";   // ranks behind the best behavioural attack (Matcher.match)

/** The attack / abuse match a campaign signature's P names: the best one that is not the CISA
 * indicator pattern (an indicator match alone never links campaigns, DESIGN.md 26.5) */
export function sigAttack(matches) {
  return matches.find((m) => (m.family === "attack" || m.family === "abuse") && m.id !== CISA_PATTERN) || null;
}

/** A predicate as Pred.from_dict reads it (defaults filled in) */
function predOf(d) {
  return { what: String(d.what ?? ""), arg: String(d.arg ?? ""), op: String(d.op ?? ">="),
    value: Number(d.value ?? 1.0), weight: Number(d.weight ?? 1.0), text: String(d.text ?? "") };
}

/** PatternDef.from_dict (no validation beyond the shape: the library is Python's) */
export function patternDef(d) {
  return { id: String(d.id), name: String(d.name), family: String(d.family),
    kinds: (d.kinds || []).map(String),
    require: (d.require || []).map(predOf), any_of: (d.any_of || []).map(predOf),
    support: (d.support || []).map(predOf), against: (d.against || []).map(predOf),
    motifs: (d.motifs || []).map(String), timing: String(d.timing ?? "any"),
    prototype: (d.prototype || []).map(([t, w]) => [String(t), Number(w)]),
    mitre: (d.mitre || []).map(String), catalogue: (d.catalogue || []).map(String),
    max_confidence: String(d.max_confidence ?? "high"), note: String(d.note ?? "") };
}

const jnum = (x) => x;           // 2 and 2.0 serialise alike in the canonical JSON below

function predDict(p) {
  const d = { what: p.what, arg: p.arg };
  if (p.op !== ">=") d.op = p.op;
  if (p.value !== 1.0) d.value = jnum(p.value);
  if (p.weight !== 1.0) d.weight = jnum(p.weight);
  if (p.text) d.text = p.text;
  return d;
}

/** PatternDef.to_dict */
export function defDict(d) {
  return { id: d.id, name: d.name, family: d.family, kinds: [...d.kinds],
    require: d.require.map(predDict), any_of: d.any_of.map(predDict),
    support: d.support.map(predDict), against: d.against.map(predDict),
    motifs: [...d.motifs], timing: d.timing, prototype: d.prototype.map(([t, w]) => [t, pyFloat(w)]),
    mitre: [...d.mitre], catalogue: [...d.catalogue], max_confidence: d.max_confidence, note: d.note };
}

export const LIBRARY = Object.freeze(LIBRARY_DICTS.map(patternDef));

/** canonical_json: json.dumps(sort_keys, compact, ensure_ascii=False). Predicate numbers are
 * written as ints when integral (_jnum), prototype weights always as floats ("2.0"). */
export function canonicalJson(defs) {
  return dumps(defs.map(defDict), { sortKeys: true });
}

export function libraryVersion(defs) {
  return sha1Str(canonicalJson(defs)).slice(0, 12);
}

export const LIBRARY_VERSION = libraryVersion(LIBRARY);

/** load_library: LIBRARY plus extra pattern dicts (cfg.pattern_file's content, read by the
 * caller: a JSON list, or {"patterns": [...]}); an id already in the library is replaced in
 * place, a new id is appended. */
export function loadLibrary(cfg, extra = null) {
  const defs = [...LIBRARY];
  let raw = extra ?? cfg._pattern_defs ?? null;
  if (raw === null && cfg.pattern_file) {
    throw new Error("pattern_file: pass the file's patterns to the engine (cfg._pattern_defs)");
  }
  if (raw !== null) {
    if (!Array.isArray(raw)) raw = raw.patterns || [];
    const pos = new Map(defs.map((d, i) => [d.id, i]));
    for (const x of raw) {
      const p = patternDef(x);
      if (pos.has(p.id)) defs[pos.get(p.id)] = p;
      else { pos.set(p.id, defs.length); defs.push(p); }
    }
  }
  return Object.freeze(defs);
}

// =================================================================================== view

/** _num: an int when integral (below 1e15), else rounded to 6 places */
export function num(x) {
  return Number.isInteger(x) && Math.abs(x) < 1e15 ? x : pyRound(x, 6);
}

/** str(_num(x)) */
function numStr(x) {
  if (Number.isInteger(x) && Math.abs(x) < 1e15) return String(x === 0 ? 0 : x);
  return reprFloat(pyRound(x, 6));
}

const HEALTH = pyre(HEALTH_ROUTES);
const healthCache = new Map();
function isHealth(route) {
  let v = healthCache.get(route);
  if (v === undefined) {
    v = HEALTH.test(route);
    if (healthCache.size > 65536) healthCache.clear();
    healthCache.set(route, v);
  }
  return v;
}

const mapGet = (m, k, d = 0) => (m instanceof Map ? (m.has(k) ? m.get(k) : d) : (m && k in m ? m[k] : d));
const sizeOf = (x) => (x instanceof Map || x instanceof Set ? x.size : Array.isArray(x) ? x.length : x ? Object.keys(x).length : 0);
const featGet = (fp, k, d) => mapGet(fp.features || new Map(), k, d);

/** The flat view a pattern is evaluated against (section 13.4.2) */
export class PatternView {
  constructor(feats, has, sev, tags, uabits, motifs, timing, stages, kind, obs) {
    this.feats = feats; this.has = has; this.sev = sev; this.tags = tags;
    this.uabits = uabits; this.motifs = motifs; this.timing = timing; this.stages = stages;
    this.kind = kind; this.obs = obs;
  }

  /** {feature: value} (results[].pattern_view) */
  features() {
    const d = {};
    PATTERN_FEATURES.forEach((n, i) => { d[n] = num(this.feats[i]); });
    d._obs = this.obs;
    d._ua = this.uabits;
    return d;
  }
}

/** build_view: one pass over the aggregate's counters and one over its edges */
export function buildView(a, fp, cfg) {
  const n = Math.max(a.requests, 1);
  let s404 = 0, s4xx = 0, s4013 = 0, s429 = 0, s5xx = 0, ok = 0, wm = 0, wb = 0, writes = 0, health = 0;
  let idsMax = 0, mono = 0, lfail = 0, lok = 0;
  for (const e of a.edges) {
    s404 += e.s404; s4xx += e.s4xx; s4013 += e.s401_403; s429 += e.s429; s5xx += e.s5xx;
    ok += e.ok; wm += e.waf_matched; wb += e.waf_blocked; lfail += e.login_failed; lok += e.login_ok;
    if (WRITE_METHODS.has(e.method)) writes += e.requests;
    if (e.host !== OTHER && isHealth(e.route)) health += e.requests;
    if (e.distinct_ids > idsMax) idsMax = e.distinct_ids;
    if (e.ids_monotonic) mono = 1;
  }
  const dur = Math.max(a.end - a.start, 0.0);
  let gaps = 0;
  for (const g of a.gap_hist || []) gaps += g;
  const st = a.stages || new Map();
  let r2e = -1.0;
  if (st.has("exploit")) {
    const t0 = st.has("recon") ? Number(st.get("recon")[0]) : a.start;
    r2e = Math.max(0.0, Number(st.get("exploit")[0]) - t0);
  }
  let keyErr = 0, tokErr = 0;
  for (const [k, v] of a.errors) {
    if (APIM_KEY_ERRORS.has(k)) keyErr += v;
    if (APIM_TOKEN_ERRORS.has(k)) tokErr += v;
  }
  let hostsN = 0;
  for (const h of a.hosts.keys()) if (h !== OTHER) hostsN++;
  let sensN = 0;
  for (const v of a.sensitive.values()) sensN += sizeOf(v);
  let directN = 0;
  for (const v of a.direct.values()) directN += v;
  const attempts = lfail + lok;
  const feats = Float64Array.from([
    a.requests, dur, a.requests / Math.max(dur / 60.0, 1.0), a.distinct_routes,
    hostsN, ok / n, s404 / n, s4xx / n, s4013 / n, s429 / n,
    s5xx / n, a.static_requests / n, writes / n, mapGet(a.categories, "apim") / n, health / n,
    wm, wb, a.waf_rules.size, mapGet(a.bots, "good"), a.burst_routes, a.tempo,
    a.routes_window, a.think_p50, gaps ? a.subsecond / gaps : 0.0, a.periodic_share,
    a.period_s, a.period_s ? a.jitter_s / a.period_s : 0.0, attempts,
    attempts ? lfail / attempts : 0.0, lok, keyErr, tokErr, idsMax, mono,
    a.bytes_in, a.bytes_out, a.nets.size, a.ips.size, a.ua_families.size,
    a.mutation_routes, a.mutation_max, a.moved_on, a.mutation_through, st.size,
    a.stage_order_ok ? 1.0 : 0.0, r2e, a.aspnet_routes, a.viewstate_500,
    sensN, sizeOf(a.sensitive_ok), mapGet(a.xff || new Map(), "spoofed"), directN,
    featGet(fp, "history_sessions", 0)]);
  const has = new Uint8Array(SIGNAL_KINDS.length), sev = new Uint8Array(SIGNAL_KINDS.length);
  const tags = new Set();
  for (const s of fp.signals) {
    const i = SIG_IDX[s.kind];
    if (i === undefined) continue;
    has[i] = 1;
    if (s.severity > sev[i]) sev[i] = s.severity;
    for (const t of s.tags || []) tags.add(`${s.kind}:${t}`);
  }
  let uab = 0;
  for (const fam of a.ua_families.keys()) if (fam !== OTHER) uab |= uaClasses(fam);
  if (sizeOf(a.agent_ua)) uab |= UA_CLASS_BIT.agent;
  let obs = 0;
  if (a.waf_groups.size || a.waf_modes.size || a.bots.size || mapGet(a.categories, "waf") ||
      mapGet(a.categories, "agwf")) obs |= OBS_WAF;
  if (mapGet(a.categories, "afd") || mapGet(a.categories, "app") || mapGet(a.categories, "agw")) obs |= OBS_LOGIN;
  if (mapGet(a.categories, "apim")) obs |= OBS_APIM;
  if (a.ja4s.size) obs |= OBS_JA4;
  const timing = featGet(fp, "timing", "") || timingShape(a, cfg);
  return new PatternView(feats, has, sev, tags, uab, a.motifs.map((m) => m[0]), timing,
    STAGES.map((s) => (st.has(s) ? Math.trunc(st.get(s)[1]) : 0)), a.kind, obs);
}

// =============================================================================== matching

const SIG = 0, F = 1, UA = 2, KIND = 3, CAT = 4, MOTIF = 5, TIMING = 6, STAGE = 7;
const OPC = { sig: SIG, f: F, ua: UA, kind: KIND, cat: CAT, motif: MOTIF, timing: TIMING, stage: STAGE };
const CAT_FEATURE = { apim: "api_share" };

/** _cpred: {op, arg, cmp, value, weight, text, needs, label} */
function cpred(p) {
  const op = OPC[p.what];
  let arg;
  if (op === SIG) {
    const i = p.arg.indexOf(":");
    const k = i < 0 ? p.arg : p.arg.slice(0, i), tag = i < 0 ? "" : p.arg.slice(i + 1);
    arg = [SIG_IDX[k], tag ? `${k}:${tag}` : ""];
  } else if (op === F) arg = FIDX[p.arg];
  else if (op === UA) arg = UA_CLASS_BIT[p.arg];
  else if (op === KIND) arg = new Set(p.arg.split(","));
  else if (op === CAT) arg = CAT_FEATURE[p.arg] !== undefined ? FIDX[CAT_FEATURE[p.arg]] ?? -1 : -1;
  else if (op === MOTIF) arg = pyre(p.arg);
  else if (op === STAGE) arg = STAGES.indexOf(p.arg);
  else arg = p.arg;
  return { op, arg, cmp: p.op, value: p.value, weight: p.weight, text: p.text,
    needs: needs(p.what, p.arg), label: p.arg };
}

export function compileLibrary(defs) {
  return defs.map((d, i) => {
    const c = { d, idx: i, fam: FAMILY_ORDER[d.family], kinds: new Set(d.kinds) };
    c.req = d.require.map(cpred);
    c.anyof = d.any_of.map(cpred);
    c.sup = d.support.map(cpred).map((p, j) => [p, j]).sort((x, y) => (y[0].weight - x[0].weight) || (x[1] - y[1])).map((x) => x[0]);
    c.against = d.against.map(cpred);
    c.motifs = d.motifs.map((m) => pyre(m));
    c.timing = d.timing;
    c.gateAll = []; c.gateUaAll = 0;
    for (const p of c.req) {
      if (p.op === SIG) c.gateAll.push(p.arg[0]);
      else if (p.op === UA) c.gateUaAll |= p.arg;
    }
    c.gateAny = []; c.gateUaAny = 0;
    if (c.anyof.length && c.anyof.every((p) => p.op === SIG || p.op === UA)) {
      for (const p of c.anyof) {
        if (p.op === SIG) c.gateAny.push(p.arg[0]);
        else c.gateUaAny |= p.arg;
      }
    }
    // Python: 1.0 + sum(sup weights) + motifs + timing, left to right (sum() starts at 0, so
    // the weights are added among themselves first: 1.0 + 0.2 is not 1.0 + 0.06 + ... + 0.01)
    let sup = 0;
    for (const p of c.sup) sup += p.weight;
    c.T = 1.0 + sup + (c.motifs.length ? 1.0 : 0.0) + (c.timing !== "any" ? 1.0 : 0.0);
    return c;
  });
}

/** _test: [holds, observed value] */
function test(p, v) {
  switch (p.op) {
    case F: {
      const x = v.feats[p.arg], t = p.value;
      return [p.cmp === ">=" ? x >= t : p.cmp === "<=" ? x <= t : x === t, x];
    }
    case SIG: {
      const [i, tag] = p.arg;
      if (!v.has[i]) return [false, 0.0];
      const s = v.sev[i];
      if (s < p.value) return [false, s];
      return [tag ? v.tags.has(tag) : true, s];
    }
    case UA: return [!!(v.uabits & p.arg), 0.0];
    case KIND: return [p.arg.has(v.kind), 0.0];
    case CAT: return [p.arg >= 0 && v.feats[p.arg] > 0, 0.0];
    case MOTIF: return [v.motifs.some((m) => p.arg.test(m)), 0.0];
    case TIMING: return [v.timing === p.arg, 0.0];
    case STAGE: {
      const x = v.stages[p.arg];
      return [x >= p.value, x];
    }
    default: return [false, 0.0];
  }
}

const FMT = /\{v(?::([^{}]*))?\}/g;

/** str.format(v=x) for the specs the library uses ("", ".Nf", ".N%"); null when the text
 * has a field Python would reject (the caller then keeps the text as is). */
function formatV(t, x) {
  let bad = false;
  const out = t.replace(FMT, (_m, spec) => {
    if (!spec) return reprFloat(x);
    let m = /^\.(\d+)f$/.exec(spec);
    if (m) return fixed(x, Number(m[1]));
    m = /^\.(\d+)%$/.exec(spec);
    if (m) return fixed(x * 100, Number(m[1])) + "%";
    bad = true;
    return "";
  });
  if (bad || /[{}]/.test(t.replace(FMT, ""))) return null;
  return out;
}

/** _text: the explanation of a predicate with its observed value */
function text(p, x) {
  const t = p.text;
  if (!t) {
    if (p.op === F) return `${p.label} ${p.cmp} ${numStr(p.value)} (observed ${numStr(x)})`;
    return `${p.op === SIG ? "signal " : ""}${p.label}`;
  }
  if (t.includes("{v")) {
    const s = formatV(t, x);
    return s === null ? t : s;
  }
  return t;
}

/** Compiled library + prototypes. match() is pure and deterministic. */
export class Matcher {
  constructor(defs, cfg, minScore = null) {
    this.defs = defs;
    this.cfg = cfg;
    this.minScore = minScore === null ? cfg.pattern_min_score : minScore;
    this.comp = compileLibrary(defs);
    this.ids = defs.map((d) => d.id);
  }

  view(a, fp) { return buildView(a, fp, this.cfg); }

  /** [rule, score, proto, coverage, because, against, missing] or null */
  evaluate(c, v, proto, gated = true) {
    if (!c.kinds.has(v.kind)) return null;
    if (gated) {
      for (const i of c.gateAll) if (!v.has[i]) return null;
      if ((v.uabits & c.gateUaAll) !== c.gateUaAll) return null;
      if (c.gateAny.length || c.gateUaAny) {
        if (!(c.gateAny.some((i) => v.has[i]) || (v.uabits & c.gateUaAny))) return null;
      }
    }
    const because = [];
    for (const p of c.req) {
      const [ok, x] = test(p, v);
      if (!ok) return null;
      because.push([p.weight + 100.0, text(p, x)]);
    }
    if (c.anyof.length) {
      let hit = null;
      for (const p of c.anyof) {
        const [ok, x] = test(p, v);
        if (ok) { hit = [p, x]; break; }
      }
      if (hit === null) return null;
      because.push([99.0, text(hit[0], hit[1])]);
    }
    const obs = v.obs;
    let S = 1.0, covW = 0.0, covOk = 0.0;
    for (const p of [...c.req, ...c.anyof]) {
      covW += p.weight;
      if (!p.needs || obs & p.needs) covOk += p.weight;
    }
    const missing = [];
    for (const p of c.sup) {
      const [ok, x] = test(p, v);
      covW += p.weight;
      const observable = !p.needs || !!(obs & p.needs);
      if (observable) covOk += p.weight;
      if (ok) {
        S += p.weight;
        because.push([p.weight, text(p, x)]);
      } else if (observable && missing.length < 3) {
        missing.push(p.op !== F ? "no " + text(p, x) : "not " + text(p, x));
      }
    }
    if (c.motifs.length) {
      const m = v.motifs.find((mm) => c.motifs.some((rx) => rx.test(mm)));
      if (m !== undefined) {
        S += 1.0;
        because.push([0.5, "sequence " + m]);
      }
    }
    if (c.timing !== "any" && v.timing === c.timing) {
      S += 1.0;
      because.push([0.5, `${v.timing} timing`]);
    }
    let A = 0.0;
    const against = [];
    for (const p of c.against) {
      const [ok, x] = test(p, v);
      if (ok) { A += p.weight; against.push(text(p, x)); }
    }
    const rule = Math.max(0.0, S - A) / c.T;
    const pr = proto === null || proto === undefined ? 0.0 : Math.min(1.0, Math.max(0.0, proto));
    const score = proto !== null && proto !== undefined ? pyRound(0.75 * rule + 0.25 * pr, 3) : pyRound(rule, 3);
    const cov = covW ? covOk / covW : 1.0;
    const order = because.map((b, i) => [b, i]).sort((x, y) => (y[0][0] - x[0][0]) || (x[1] - y[1]));
    return [pyRound(rule, 3), score, pyRound(pr, 3), pyRound(cov, 3),
      order.slice(0, 6).map((x) => x[0][1]), against, missing];
  }

  /** The top pattern_top_k matches with score >= the minimum score, by (-score, family, id) */
  match(view, protoScores = null, { gated = true, keepAll = false } = {}) {
    const cfg = this.cfg;
    const res = [];
    for (const c of this.comp) {
      const pr = protoScores !== null ? protoScores[c.idx] : null;
      const r = this.evaluate(c, view, pr, gated);
      if (r === null) continue;
      if (!keepAll && r[1] < this.minScore) continue;
      res.push([c, r]);
    }
    if (!res.length) return [];
    const bestByFam = new Map();
    for (const [c, r] of res) if (r[1] > (bestByFam.has(c.fam) ? bestByFam.get(c.fam) : -1.0)) bestByFam.set(c.fam, r[1]);
    // the CISA indicator pattern ranks behind the best other attack/abuse match: an indicator
    // hit adds to the verdict without replacing the behavioural attribution (top pattern, the
    // session's attack, campaign keys; DESIGN.md 26.5)
    let beh = null;
    for (const [c, r] of res) {
      if ((c.d.family === "attack" || c.d.family === "abuse") && c.d.id !== CISA_PATTERN && (beh === null || r[1] > beh)) beh = r[1];
    }
    const sk = (t) => (t[0].d.id === CISA_PATTERN && beh !== null ? [-Math.min(t[1][1], beh), 1] : [-t[1][1], 0]);
    res.sort((x, y) => {
      const a = sk(x), b = sk(y);
      return (a[0] - b[0]) || (a[1] - b[1]) || (x[0].fam - y[0].fam) || cmpStr(x[0].d.id, y[0].d.id);
    });
    const out = [];
    for (const [c, r] of keepAll ? res : res.slice(0, cfg.pattern_top_k)) {
      const [rule, score, pr, cov, because, against, missing] = r;
      let other = 0.0, any = false;
      for (const [f, s] of bestByFam) if (f !== c.fam) { other = any ? Math.max(other, s) : s; any = true; }
      const margin = pyRound(score - other, 3);
      let conf;
      if (score >= 0.75 && cov >= 0.8 && margin >= 0.1) conf = "high";
      else if (score >= 0.6 && cov >= 0.5) conf = "medium";
      else conf = "low";
      const cap = c.d.max_confidence;
      if (CONFIDENCES.indexOf(conf) > CONFIDENCES.indexOf(cap)) conf = cap;
      const d = c.d;
      out.push({ id: d.id, name: d.name, family: d.family, score, rule, proto: pr, confidence: conf,
        coverage: cov, margin, because, against, missing, mitre: [...d.mitre], catalogue: [...d.catalogue] });
    }
    return out;
  }

  /** [pattern id, rule] of every applicable pattern */
  rulesOf(view) {
    const out = [];
    for (const c of this.comp) {
      const r = this.evaluate(c, view, null);
      if (r !== null) out.push([c.d.id, r[0]]);
    }
    return out;
  }
}

// ============================================================================ prototypes

/** declared_tokens: the declared prototype's token bag (a Map, Python insertion order) */
export function declaredTokens(d) {
  const t = new Map();
  const add = (k, w) => t.set(k, (t.get(k) || 0.0) + w);
  for (const p of [...d.require, ...d.any_of]) if (p.what === "sig") add("sig:" + p.arg.split(":", 1)[0], 6.0);
  for (const p of d.support) if (p.what === "sig") add("sig:" + p.arg.split(":", 1)[0], 4.0 * p.weight);
  for (const p of [...d.require, ...d.any_of, ...d.support]) {
    if (p.what === "ua" && !UA_CLASSES.includes(p.arg)) add("ua:" + p.arg, 1.0);
  }
  if (d.timing !== "any") add("timing:" + d.timing, 1.0);
  for (const [tok, w] of d.prototype) add(tok, w);
  return t;
}

export const PROTO_FULL = 0.5;

/** Pattern prototypes as a tiny segment (rows = patterns); rows are {cols, vals} */
export class ProtoSet {
  constructor(ids, rows, learned, dim) {
    this.ids = [...ids];
    this.learned = [...learned];
    this.dim = dim;
    this.rows = rows;
    this._seg = null;
  }

  static declared(defs, embedder) {
    return new ProtoSet(defs.map((d) => d.id), defs.map((d) => embedder.embedOne(declaredTokens(d))),
      defs.map(() => false), embedder.dim);
  }

  segment() {
    if (this._seg === null) {
      const ptr = new Int32Array(this.rows.length + 1);
      let n = 0;
      this.rows.forEach((r, i) => { n += r.cols.length; ptr[i + 1] = n; });
      const ind = new Int32Array(n), dat = new Float32Array(n);
      this.rows.forEach((r, i) => { ind.set(r.cols, ptr[i]); dat.set(r.vals, ptr[i]); });
      this._seg = Segment.build(ptr, ind, dat, this.dim);
    }
    return this._seg;
  }

  /** Prototype similarities in [0, 1] of one query row: min(1, cosine / PROTO_FULL) in float32 */
  score(row) {
    const seg = this.segment();
    const S = seg.scoreQuery(row.cols, row.vals, 0, row.cols.length);
    const out = new Float32Array(this.ids.length);
    const full = Math.fround(PROTO_FULL);
    for (let i = 0; i < out.length; i++) {
      const s = Math.fround(S[seg.rowUniq[i]] / full);
      out[i] = s < 1.0 ? s : 1.0;
    }
    return out;
  }
}

/** learn_prototypes: rows of patterns with >= proto_min_members strong baseline matches are
 * the normalised means of their members (sums are fixed-point integers in `sums`). */
export function learnPrototypes(ps, sums, counts, cfg) {
  const rows = [], learned = [];
  ps.ids.forEach((pid, i) => {
    const n = counts.get(pid) || 0;
    if (n >= cfg.proto_min_members && sums.has(pid)) {
      const v = sums.get(pid);
      const m = new Map();
      for (let c = 0; c < v.length; c++) if (v[c] !== 0) m.set(c, v[c] / 16777216.0);
      rows.push(normalise(m));
      learned.push(true);
    } else {
      rows.push(ps.rows[i]);
      learned.push(ps.learned[i]);
    }
  });
  return new ProtoSet(ps.ids, rows, learned, ps.dim);
}

/** np.rint(value * 2^24) of a float32 row value */
export const fixedPoint = (x) => rint(x * 16777216.0);

// ======================================================================= session summary

export const SUCCESS_KINDS = ["sensitive_ok", "waf_through_ok", "login_ok", "s5xx_after_attack",
  "large_response", "upload_ok", "shell_calls", "id_enum_ok", "mutation_through"];

export function successFlags(agg, fp) {
  const kinds = new Set(fp.signals.map((s) => s.kind));
  let lok = 0;
  for (const e of agg.edges) if (e.login) lok += e.login_ok;
  const checks = [
    ["sensitive_ok", sizeOf(agg.sensitive_ok) > 0],
    ["waf_through_ok", agg.waf_through_ok > 0],
    ["login_ok", lok > 0 && (kinds.has("credential_stuffing") || kinds.has("failure_burst"))],
    ["s5xx_after_attack", agg.s5xx_after_attack > 0],
    ["large_response", kinds.has("large_response")],
    ["upload_ok", sizeOf(agg.uploads) > 0],
    ["shell_calls", agg.shell_calls > 0],
    ["id_enum_ok", kinds.has("id_enumeration") && agg.edges.some((e) => e.distinct_ids >= 25 && e.ok)],
    ["mutation_through", agg.mutation_through > 0]];
  return checks.filter((c) => c[1]).map((c) => c[0]);
}

/** web_stages: first time of each kill-chain web stage of a session (a Map) */
export function webStages(agg, fp) {
  const out = new Map();
  const st = agg.stages || new Map();
  for (const s of ["recon", "probe", "exploit"]) if (st.has(s)) out.set(s, Number(st.get(s)[0]));
  if (st.has("post")) {
    const p = Number(st.get("post")[0]);
    if (!out.has("exploit") || p < out.get("exploit")) out.set("exploit", Math.min(out.has("exploit") ? out.get("exploit") : p, p));
  }
  const kinds = new Set(fp.signals.map((s) => s.kind));
  if (kinds.has("failure_burst") || kinds.has("credential_stuffing") || kinds.has("password_spray")) {
    out.set("credential_attack", Number(st.has("probe") ? st.get("probe")[0] : agg.start));
  }
  return out;
}

const byCountThenKey = (m) => [...m].filter(([k]) => k !== OTHER).sort((x, y) => (y[1] - x[1]) || cmpStr(x[0], y[0]));

/** summary: what the parent needs about one candidate session (campaigns, the report) */
export function summary(agg, fp, matches, cfg, common = new Set()) {
  const top = matches.length ? matches[0] : null;
  const topAttack = matches.find((m) => m.family === "attack" || m.family === "abuse") || null;
  const sigs = [...fp.signals].sort((x, y) => (y.severity - x.severity) || cmpStr(x.kind, y.kind));
  // the campaign signature's P never comes from a CISA indicator match (sigAttack, DESIGN.md 26.5)
  const strongK = sigs.find((s) => s.severity >= 2 && s.kind !== "cisa_ioc");
  const strongest = strongK ? strongK.kind : "";
  const sigAtt = sigAttack(matches);
  const shape = featGet(fp, "timing", "") || timingShape(agg, cfg);
  const mm = agg.motifs.find((m) => !common.has(m[0]));
  const motif = mm ? mm[0] : "-";
  const uas = byCountThenKey(agg.ua_families);
  let ua = uas.length ? uas[0][0] : "-";
  ua = isBrowser(ua) ? "browser" : ua;
  const ja4s = byCountThenKey(agg.ja4s);
  const ja4 = ja4s.length ? ja4s[0][0] : "-";
  const hosts = byCountThenKey(agg.hosts);
  let host = hosts.length ? hosts[0][0] : "-";
  if (agg.kind === "net" && agg.targets.size) host = [...agg.targets].sort((x, y) => (y[1] - x[1]) || cmpStr(x[0], y[0]))[0][0];
  const sig = { P: sigAtt && sigAtt.score >= cfg.campaign_min_score ? sigAtt.id
    : (strongest ? `anom:${strongest}` : "-"),
  M: motif, U: ua, J: ja4, T: timingToken(agg, shape), H: host };
  const ips = [...agg.ips].sort((x, y) => (y[1] - x[1]) || cmpStr(x[0], y[0])).map((x) => x[0]);
  let maxsev = 0;
  for (const s of fp.signals) if (s.severity > maxsev) maxsev = s.severity;
  return {
    top: top ? [top.id, top.family, top.score, top.confidence] : null,
    attack: topAttack ? [topAttack.id, topAttack.score, topAttack.confidence] : null,
    sig, maxsev, strongest,
    success: successFlags(agg, fp), hosts: hosts.slice(0, 5).map((h) => h[0]),
    categories: new Map([...agg.categories].sort((x, y) => cmpStr(x[0], y[0]))),
    ips: ips.filter((i) => i !== OTHER).slice(0, 8),
    nets: sorted([...agg.nets.keys()].filter((n) => n !== OTHER)).slice(0, 8),
    stages: webStages(agg, fp), requests: agg.requests,
    origins: [...(agg.origins || [])],
    kinds: sorted([...new Set(fp.signals.map((s) => s.kind))]),
    ...(agg.cisa ? { cisa: agg.cisa } : {}),
  };
}

/** day_of: the UTC day of a timestamp */
export const dayOf = (ts) => strftime(ts, "%Y-%m-%d");

// ============================================================================ pattern state

/** PatternState in memory. prototypes are rows ({cols, vals}), centres a k x dim
 * Float32Array, campaigns a Map id -> campaign, campaign_hll a Map name -> registers. */
export class PatternState {
  constructor() {
    this.library_version = LIBRARY_VERSION;
    this.prototypes = null;
    this.proto_ids = [];
    this.proto_learned = [];
    this.archetypes = [];
    this.centres = null;
    this.k = 0;
    this.days = [];
    this.arch_hll = null;
    this.arch_keys_hll = null;
    this.motif_cms = null;
    this.motif_common = new Set();
    this.campaigns = new Map();
    this.campaign_keys = new Map();
    this.campaign_hll = new Map();
    this.extras_profile = {};
    this.library = [];
  }

  /** Stored prototypes for the library's ids; declared ones for ids not stored */
  protoset(defs, embedder) {
    const decl = ProtoSet.declared(defs, embedder);
    if (this.prototypes === null || !this.proto_ids.length) return decl;
    const pos = new Map(this.proto_ids.map((p, i) => [p, i]));
    const rows = [], learned = [];
    decl.ids.forEach((pid, i) => {
      const j = pos.get(pid);
      if (j !== undefined && this.proto_learned[j]) { rows.push(this.prototypes[j]); learned.push(true); }
      else { rows.push(decl.rows[i]); learned.push(false); }
    });
    return new ProtoSet(decl.ids, rows, learned, decl.dim);
  }

  /** What PatternState.save followed by load changes in memory: campaigns lose nothing (every
   * field round-trips through JSON); campaign dicts come back with sorted keys, which no
   * computation reads. A deep copy keeps a later readonly run from sharing objects. */
  clone() {
    const ps = new PatternState();
    Object.assign(ps, this);
    ps.archetypes = this.archetypes.map((a) => ({ ...a, label: [...a.label], exemplars: [...a.exemplars],
      sample_entities: [...a.sample_entities] }));
    ps.days = [...this.days];
    ps.arch_hll = this.arch_hll ? this.arch_hll.map((d) => d.map((r) => r.slice())) : null;
    ps.arch_keys_hll = this.arch_keys_hll ? this.arch_keys_hll.map((d) => d.map((r) => r.slice())) : null;
    ps.motif_common = new Set(this.motif_common);
    ps.campaigns = new Map([...this.campaigns].map(([k, c]) => [k, structuredClone(c)]));
    ps.campaign_keys = new Map(this.campaign_keys);
    ps.campaign_hll = new Map([...this.campaign_hll].map(([k, r]) => [k, r.slice()]));
    ps.extras_profile = structuredClone(this.extras_profile);
    return ps;
  }

  settle() {}
}
