// react.py: the evaluation of a session's failure-conditioned reaction pattern (DESIGN.md 30;
// the design's sections 2.5 and 3 with review corrections R3-R14).
//
// Three sub-signals, each with a state from fired | band | not_fired | contra | missing:
// think (T, the pause after a WAF block or 403, else after 404 / other 4xx and APIM key errors,
// in the 1-10 s band with moderate variation and a faster reaction to successes while failures
// are slower: the failure contrast), rephrase (P, a new payload shape on the route family after a
// WAF block) and follow (F, 1-3 new parameter names after a request-shape error). The family
// fires on two of three with no contra. It is observed client behaviour, never proof: alone (on
// an adaptive session) it gives ai_suspected at low ("behaviour only"), and it raises a
// corroborated low to medium (classify.execution, ai_reaction_mode "raise"; "strict" only
// raises); it never changes a score, verdict or campaign.
//
// Pure functions of xm.react and a few metrics; comparisons, integer sums, + - * / and sqrt, then
// pyRound, as xmetrics.js. The packed per-session form is two uint32 words [lo, hi] here (one
// Python int of up to 62 bits).

import { BROWSERS } from "./config.js";
import { pyRound, pyRoundInt } from "./pyfmt.js";
import { cmpStr } from "./pystr.js";
import { PV_MIN_LEN } from "./route.js";

export const REACT_VERSION = 1;
export const SUBS = ["think", "rephrase", "follow"];
export const LETTER = { think: "T", rephrase: "P", follow: "F" };
export const FAMILY_STATES = ["not_assessed", "not_fired", "partial", "fired", "contra"];
export const CONTRAS = ["script", "fixed", "human", "backoff", "replay", "mining", "interactive"];
export const SESSION_MISSING = ["coarse_ts", "concurrent", "few_failures", "few_successes",
  "latency_ambiguous", "no_latency", "pre_redacted", "no_payload", "few_blocks",
  "no_shape_errors", "body_only", "older_aggregate", "not_assessable",
  "multi_client", "shared_identity", "good_bot"];
export const MISSING_CODES = [...SESSION_MISSING, "no_waf", "no_host_telemetry", "no_external_corroborator"];
export const MISSING_TEXT = {
  coarse_ts: "timestamps have 1-second resolution: the under-1 s and 1-2 s bands cannot be told apart",
  concurrent: "many requests in flight at once: the next request need not be a reaction",
  few_failures: "{n} reactions to failures (needs {k})",
  few_successes: "{n} reactions to successes (needs {k}) for the failure contrast",
  latency_ambiguous: "most failing requests took over 0.5 s: start and end times are ambiguous",
  no_latency: "no timeTaken on {n} failures: pauses measured from request start",
  pre_redacted: "the input was redacted before ingestion: rephrasing cannot be compared",
  no_payload: "blocked requests carried no query or path payload",
  few_blocks: "{n} blocked attack retries (needs {k})",
  no_shape_errors: "no request-shape errors (400, 405, 411, 412, 415, 422) to follow",
  body_only: "the failing requests were writes without a query: body field names are redacted",
  older_aggregate: "aggregate from an older engine",
  not_assessable: "execution not assessable",
  multi_client: "several browsers or TLS stacks share the address (NAT, proxy)",
  shared_identity: "a shared identity (origin or network view): every client mixed",
  good_bot: "a verified good bot",
  no_waf: "no WAF log for this address's requests: blocks are seen as 403 only, no rule ids",
  no_host_telemetry: "AI tooling recorded needs Defender process telemetry (mde_proc) joined to the campaign; none joined for this address",
  no_external_corroborator: "reaction signals fired, but no external corroborator: behaviour alone supports AI assistance suspected at low at most",
};
export const NOTE = "observed client behaviour; not proof of AI involvement";
// bit offsets of the packed form (react.PACK): st..tn in the low word, rp, fo, miss in the high word
export const PACK = { st: 0, T: 3, P: 6, F: 8, inter: 10, eff: 11, tm: 13, tn: 25, rp: 32, fo: 39, miss: 46 };
const ST = new Map([[null, 0], ["not_assessed", 1], ["not_fired", 2], ["partial", 3], ["fired", 4], ["contra", 5]]);
const ST_OF = [null, "not_assessed", "not_fired", "partial", "fired", "contra"];
const TS = { missing: 0, not_fired: 1, band: 2, fired: 3, script: 4, fixed: 5, human: 6, backoff: 7 };
const T_OF = ["missing", "not_fired", "band", "fired", "script", "fixed", "human", "backoff"];
const PF = { missing: 0, not_fired: 1, fired: 2, contra: 3 };
const PF_OF = ["missing", "not_fired", "fired", "contra"];
const EFF = { none: 0, raised: 1, capped: 2, behaviour_only: 3 };
const EFF_OF = ["none", "raised", "capped", "behaviour_only"];
export const BIN_EDGES = [0.25, 0.5, 1.0, 2.0, 4.0, 7.0, 10.0, 20.0, 60.0];
export const SAMPLES = 32; // reactions sampled per pool (xmetrics REACT_SAMPLES): median_s, p10, p90

const r_ = (x, n) => pyRound(x, n);
const fget = (m, k) => (m instanceof Map ? m.get(k) : m == null ? undefined : m[k]);
const nn = (v) => (v === undefined ? null : v);
const entries = (m) => (m instanceof Map ? [...m] : Object.entries(m || {}));
const isObj = (v) => v !== null && typeof v === "object" && !Array.isArray(v);

/** react.multi_client (R8): two browser UA families, or two JA4s behind a browser, each >= 10% */
export function multiClient(uaFamilies, ja4s, n) {
  if (n <= 0) return false;
  const ua = entries(uaFamilies).sort((a, b) => cmpStr(a[0], b[0]) || a[1] - b[1]);
  const big = ua.filter(([f, c]) => BROWSERS.has(f) && c * 10 >= n);
  if (big.length >= 2) return true;
  let best = "", bn = -1;
  for (const [f, c] of ua) if (c > bn) { best = f; bn = c; }
  if (BROWSERS.has(best)) {
    const j = entries(ja4s).filter(([x, c]) => x !== "(other)" && c * 10 >= n);
    if (j.length >= 2) return true;
  }
  return false;
}

function merge(a, b) {
  const n = a.n + b.n;
  const hist = a.hist.map((x, i) => x + b.hist[i]);
  let mean, m2;
  if (a.n === 0) { mean = b.wmean; m2 = b.wm2; }
  else if (b.n === 0) { mean = a.wmean; m2 = a.wm2; }
  else {
    const d = b.wmean - a.wmean;
    mean = a.wmean + d * b.n / n;
    m2 = a.wm2 + b.wm2 + d * d * a.n * b.n / n;
  }
  const out = { n, hist, wmean: mean, wm2: m2 };
  for (const k of ["overlap", "retry_x", "no_lat", "lat_ambig", "coarse"]) out[k] = a[k] + b[k];
  return out;
}

function medianBin(hist, n) {
  const need = Math.floor((n + 1) / 2);
  let c = 0;
  for (let i = 0; i < hist.length; i++) {
    c += hist[i];
    if (c >= need) return i;
  }
  return hist.length - 1;
}

function cvOf(p) {
  if (p.n <= 0 || p.wmean <= 0.0) return null;
  return Math.sqrt(p.wm2 / p.n) / p.wmean;
}

function poolContra(p, cv, cfg) {
  const n = p.n, h = p.hist;
  if ((h[0] + h[1] + h[2]) * 2 > n) return "script";
  if (cv !== null && cv < cfg.react_cv_min) return "fixed";
  const hum = h[7] + h[8] + h[9];
  if (hum * 2 >= n || (cv !== null && cv > cfg.react_cv_max && hum * 10 >= 3 * n)) return "human";
  return null;
}

/** react._slow_rank: pairs (failure, success reaction of 1 s or more) with the failure in a
 * higher bin minus those with it in a lower bin; 0 when no success reaction took 1 s or more */
function slowRank(h, okh) {
  let d = 0;
  for (let j = 3; j < okh.length; j++) {
    if (!okh[j]) continue;
    let hi = 0, lo = 0;
    for (let i = j + 1; i < h.length; i++) hi += h[i];
    for (let i = 0; i < j; i++) lo += h[i];
    d += okh[j] * (hi - lo);
  }
  return d;
}

function think(rx, feats, cfg) {
  const pools = rx.pools || {};
  const blk = nn(pools.block), err = nn(pools.error);
  const mn = Math.trunc(cfg.react_min_n);
  const out = { state: "missing", reason: null, pool: null, n: 0, median_s: null, p10_s: null, p90_s: null,
    median_lo_s: null, median_hi_s: null, cv: null, llm_share: null, fail_fast_share: null, ok_n: 0, ok_fast_share: null, overlap: 0, retries_excluded: 0, no_latency: 0,
    missing: [] };
  if (blk === null && err === null) {
    out.reason = "few_failures";
    return out;
  }
  let p, name, disp;
  if (blk !== null && blk.n >= mn) { p = blk; name = "block"; disp = blk; }
  else if (blk === null || err === null) {
    p = blk !== null ? blk : err;
    name = blk !== null ? "block" : "error";
    disp = p;
  } else { p = merge(blk, err); name = "both"; disp = rx.both || {}; }
  const n = p.n;
  out.pool = name; out.n = n; out.overlap = p.overlap; out.retries_excluded = p.retry_x; out.no_latency = p.no_lat;
  for (const k of ["median_s", "p10_s", "p90_s"]) {
    const v = nn(disp[k]);
    out[k] = v !== null ? r_(v, 2) : null;
  }
  const okh = rx.ok_hist && rx.ok_hist.length ? rx.ok_hist : new Array(BIN_EDGES.length + 1).fill(0);
  let okN = 0;
  for (const x of okh) okN += x;
  out.ok_n = okN;
  if (okN) out.ok_fast_share = r_((okh[0] + okh[1] + okh[2]) / okN, 3);
  if (p.no_lat) out.missing.push("no_latency");
  const miss = (code) => {
    out.state = "missing";
    out.reason = code;
    if (!out.missing.includes(code)) out.missing.push(code);
    return out;
  };
  if (fget(feats, "res") === "1s") return miss("coarse_ts");
  const cm = nn(fget(feats, "conc_max")), cs = nn(fget(feats, "conc_share"));
  if (cm !== null && cs !== null && cm >= Math.trunc(cfg.thr_conc) && cs >= 0.3) return miss("concurrent");
  if (n < mn) return miss("few_failures");
  if (p.lat_ambig * 10 > 3 * n) return miss("latency_ambiguous");
  if (p.coarse * 10 > 3 * n) return miss("coarse_ts");
  const cv = cvOf(p);
  out.cv = cv !== null ? r_(cv, 3) : null;
  const h = p.hist;
  const llm = h[3] + h[4] + h[5] + h[6];
  out.llm_share = r_(llm / n, 3);
  out.fail_fast_share = r_((h[0] + h[1] + h[2]) / n, 3);
  // the median over all reactions, as a histogram bin (the sampled median_s covers the
  // first SAMPLES per pool only)
  const fb = medianBin(h, n);
  out.median_lo_s = fb === 0 ? 0.0 : BIN_EDGES[fb - 1];
  out.median_hi_s = fb < BIN_EDGES.length ? BIN_EDGES[fb] : null;
  // a contra in any pool with enough reactions vetoes (R10), except the error pool's
  // machine-speed answer to 404s and other 4xx when the block pool is the one evaluated
  let contra = rx.backoff ? "backoff" : null;
  if (contra === null) {
    for (const q of [blk, err]) {
      if (q !== null && q.n >= mn) {
        let c = poolContra(q, cvOf(q), cfg);
        if (c === "script" && q === err && name === "block") c = null;
        if (c) { contra = c; break; }
      }
    }
  }
  if (contra === null && name === "both") contra = poolContra(p, cv, cfg);
  if (contra !== null) {
    out.state = "contra";
    out.reason = contra;
    return out;
  }
  if (llm >= cfg.react_llm_share * n && cv !== null && cfg.react_cv_min <= cv && cv <= cfg.react_cv_max) {
    if (okN < Math.trunc(cfg.react_ok_min)) {
      out.state = "band";
      out.missing.push("few_successes");
      return out;
    }
    const fast = okh[0] + okh[1] + okh[2];
    const ffast = h[0] + h[1] + h[2];
    const okb = medianBin(okh, okN);
    const loFail = fb === 0 ? 0.0 : BIN_EDGES[fb - 1];
    const hiOk = okb < BIN_EDGES.length ? BIN_EDGES[okb] : null;
    // the contrast: successes answered under 1 s while the failures are slower (their median in
    // a higher bin, and a clear gap between the two sub-second shares), or the failure median at
    // least react_contrast x the success median. A tool that sleeps the same way after every
    // request, whatever the outcome, shows no contrast (R-a)
    // And when at least react_slow_share of the reactions to successes take 1 s or more: the
    // failures are slower than those too (a rank contrast over the bins, ties neutral). A tool
    // whose fast successes come from elsewhere (a sub-resource fetched after each page) but that
    // pauses alike after both outcomes shows none; a fast crawl before the first failure is not
    // counted at all (xmetrics)
    if (((fast >= cfg.react_ok_fast_share * okN && fb > okb
          && fast * n - ffast * okN >= cfg.react_fast_gap * okN * n)
         || (hiOk !== null && loFail >= cfg.react_contrast * hiOk))
        && (okN - fast < cfg.react_slow_share * okN
            || slowRank(h, okh) >= cfg.react_slow_delta * n * (okN - fast))) out.state = "fired";
    else {
      out.state = "band";
      out.reason = "pauses_after_successes";
    }
    return out;
  }
  out.state = "not_fired";
  return out;
}

function rephrase(rx, cfg) {
  const rp = rx.rp || {};
  const g = (k) => (rp[k] === undefined || rp[k] === null ? 0 : rp[k]);
  const out = { state: "missing", reason: null, basis: "shape", after_block: g("after_block"), rephrased: g("rephrased"),
    routes: g("routes"), reencoded: g("reencoded"), identical: g("identical"), repeated: g("repeated"),
    replayed: g("replayed"), switched: g("switched"), noshape: g("noshape"), rule_shift: g("rule_shift"), missing: [] };
  const ab = out.after_block, ns = out.noshape;
  const mn = Math.trunc(cfg.react_rephrase_min);
  const miss = (code) => { out.reason = code; out.missing.push(code); return out; };
  if (ab === 0) return miss("few_blocks");
  const rep = out.replayed;
  if (rep > 0 && rep * 2 >= ab - ns) {
    out.state = "contra";
    out.reason = "replay";
    return out;
  }
  if (ns * 5 >= ab * 4) {
    if (out.rule_shift >= mn && g("rule_shift_routes") >= 2) {
      out.state = "fired";
      out.basis = "waf_rule_shift";
      return out;
    }
    return miss(rx.prered ? "pre_redacted" : "no_payload");
  }
  if (ab < mn) return miss("few_blocks");
  const den = out.rephrased + out.reencoded + out.identical + out.repeated + rep;
  if (out.rephrased >= mn && out.routes >= 2 && den && out.rephrased >= cfg.react_rephrase_share * den) {
    out.state = "fired";
    return out;
  }
  out.state = "not_fired";
  return out;
}

function follow(rx, cfg) {
  const fw = rx.fw || {};
  const g = (k) => (fw[k] === undefined || fw[k] === null ? 0 : fw[k]);
  const out = { state: "missing", reason: null, shape_errors: g("shape_errors"), revisited: g("revisited"),
    follows: g("follows"), new_max: g("new_max"), mining: false, missing: [] };
  const okn = rx.ok_newnames || 0;
  out.mining = okn >= Math.trunc(cfg.react_mining_min) && okn >= 2 * out.follows;
  const miss = (code) => { out.reason = code; out.missing.push(code); return out; };
  if (out.mining) {
    out.state = "contra";
    out.reason = "mining";
    return out;
  }
  if (out.shape_errors === 0) return miss("no_shape_errors");
  const bo = g("body_only");
  if (bo > 0 && bo >= out.revisited && out.follows === 0) return miss("body_only");
  const fo = out.follows;
  if (fo >= Math.trunc(cfg.react_follow_min) && fo >= cfg.react_follow_share * out.revisited) {
    out.state = "fired";
    return out;
  }
  out.state = "not_fired";
  return out;
}

// --- S, varied payload structure (design 0.1.7 section 5.3 with review R16, R20, R21, R31) -----
export const PV_STATES = ["missing", "band", "fired", "template", "random", "sweep"];
export const PV_MISSING = ["few_payloads", "pre_redacted"];
export const PV_CONTRAS = ["template", "random", "sweep"];
export const PV_MISSING_TEXT = {
  few_payloads: "{n} attack requests with a payload shape (needs {k})",
  pre_redacted: "the input was redacted before ingestion: payload structure not measured",
};
const sumSlice = (a, lo, hi) => { let s = 0; for (const x of a.slice(lo, hi)) s += x; return s; };

/** react.payload_variation: the S block of one session from xm.traffic.pv */
export function payloadVariation(pv, prered, cfg, { older = false } = {}) {
  const out = { state: "missing", reason: null, n: 0, distinct: 0, top: 0, struct_share: null, high_share: null,
    cv: null, focus_share: null, sweep_share: null, react: 0, tied: 0, slot: false, missing: [] };
  if (older) { out.reason = "older_aggregate"; return out; }
  if (!pv || !fget(pv, "n")) {
    const code = prered ? "pre_redacted" : "few_payloads";
    out.reason = code;
    out.missing.push(code);
    return out;
  }
  const n = Math.trunc(fget(pv, "n"));
  const de = fget(pv, "distinct_est");
  const d = Math.trunc(de !== undefined ? de : fget(pv, "distinct"));
  Object.assign(out, { n, distinct: d, top: Math.trunc(fget(pv, "top")), react: Math.trunc(fget(pv, "react") || 0),
    tied: Math.trunc(fget(pv, "tied") || 0) });
  const hq = fget(pv, "hq") || new Array(10).fill(0);
  const nq = Math.trunc(fget(pv, "nq") || 0);
  const lo = Math.floor(cfg.pv_h_lo), hi = Math.floor(cfg.pv_h_hi), rb = Math.trunc(cfg.pv_random_bits);
  const struct = sumSlice(hq, lo, hi);
  const high = sumSlice(hq, rb, hq.length);
  if (nq) {
    out.struct_share = r_(struct / nq, 3);
    out.high_share = r_(high / nq, 3);
    const qs = Math.trunc(fget(pv, "q_sum")), qq = Math.trunc(fget(pv, "q_sq"));
    if (qs > 0) out.cv = r_(Math.sqrt(nq * qq - qs * qs) / qs, 3);
  }
  const focus = Math.trunc(fget(pv, "focus") || 0), sweep = Math.trunc(fget(pv, "sweep") || 0);
  out.focus_share = r_(focus / n, 3);
  out.sweep_share = d ? r_(sweep / d, 3) : null;
  if (n < Math.trunc(cfg.pv_min_n)) {
    out.reason = "few_payloads";
    out.missing.push("few_payloads");
    return out;
  }
  if (d && sweep >= cfg.pv_sweep_share * d && Math.trunc(fget(pv, "routes") || 0) >= 2) { out.state = "sweep"; return out; }
  if (out.top >= cfg.pv_template_top * n || d < cfg.pv_distinct_lo * n) { out.state = "template"; return out; }
  if (nq && high >= cfg.pv_random_share * nq && out.cv !== null && out.cv < cfg.pv_random_cv) {
    out.state = "random";
    return out;
  }
  if (d < cfg.pv_distinct_min * n) { out.state = "band"; out.reason = "low_variety"; }
  else if (!nq || struct < cfg.pv_struct_share * nq) { out.state = "band"; out.reason = "unstructured"; }
  else if (focus < cfg.pv_focus_share * n) { out.state = "band"; out.reason = "unfocused"; }
  else if (out.react < Math.trunc(cfg.pv_react_min)) { out.state = "band"; out.reason = "no_reaction"; }
  else out.state = "fired";
  return out;
}

/** react.pv_state: "fired", "band", "contra:<code>", "missing:<code>"; null without a block */
export function pvState(block) {
  if (!isObj(block)) return null;
  const st = block.state;
  if (PV_CONTRAS.includes(st)) return "contra:" + st;
  if (st === "missing") return "missing:" + String(block.reason || "few_payloads");
  return st === undefined ? null : st;
}

/** react.not_assessed */
export function notAssessed(reason) {
  return { v: REACT_VERSION, family: "not_assessed", reason, think: null, rephrase: null, follow: null,
    payload: null, effect: "none", note: NOTE };
}

/** react.family_of: [family state, contra code] */
export function familyOf(subs) {
  let contra = null, fired = 0;
  for (const k of SUBS) {
    if (contra === null && subs[k].state === "contra") contra = subs[k].reason;
    if (subs[k].state === "fired") fired++;
  }
  const pv = subs.payload;
  if (isObj(pv) && pv.state === "fired" && subs.rephrase.state !== "fired") fired++;
  if (contra !== null) return ["contra", contra];
  if (fired >= 2) return ["fired", null];
  if (fired === 1) return ["partial", null];
  return ["not_fired", null];
}

/** react.evaluate: features.react of one session */
export function evaluate(xm, feats, cfg, { kind = "ip", shared = false, goodBot = false, uaFamilies = null,
  ja4s = null, requests = 0 } = {}) {
  if (xm === null || xm === undefined || Math.trunc(xm.v || 1) < 2) return notAssessed("older_aggregate");
  if (kind === "origin" || kind === "net" || ((kind === "key" || kind === "user") && shared)) return notAssessed("shared_identity");
  if (goodBot) return notAssessed("good_bot");
  if ((fget(feats, "active_requests") || 0) < Math.trunc(cfg.exec_min_req) || (fget(feats, "status_unknown_share") || 0) > 0.5) {
    return notAssessed("not_assessable");
  }
  const rx = xm.react || { pools: null, rp: null, fw: null, ok_hist: null, backoff: false, ok_newnames: 0 };
  if (multiClient(uaFamilies || {}, ja4s || {}, requests)) {
    const sub = () => ({ state: "missing", reason: "multi_client", missing: ["multi_client"] });
    const pvm = payloadVariation(null, 0, cfg);
    pvm.reason = "multi_client";
    pvm.missing = ["multi_client"];
    return { v: REACT_VERSION, family: "not_fired", reason: "multi_client", think: sub(), rephrase: sub(),
      follow: sub(), payload: pvm, effect: "none", note: NOTE };
  }
  const tr = xm.traffic;
  const subs = { think: think(rx, feats, cfg), rephrase: rephrase(rx, cfg), follow: follow(rx, cfg),
    payload: payloadVariation(tr ? tr.pv : null, Math.trunc((tr && tr.prered) || 0), cfg,
      { older: tr === undefined || tr === null }) };
  const [fam, contra] = familyOf(subs);
  subs.payload.slot = subs.payload.state === "fired" && subs.rephrase.state !== "fired";
  return { v: REACT_VERSION, family: fam, reason: contra, ...subs, effect: "none", note: NOTE };
}

/** react.fired_subs */
export function firedSubs(block) {
  if (!isObj(block)) return [];
  return SUBS.filter((k) => isObj(block[k]) && block[k].state === "fired");
}

/** react.slot_s: S filled the payload slot (it fired and P did not) */
export function slotS(block) {
  if (!isObj(block)) return false;
  const pv = block.payload;
  return isObj(pv) && !!pv.slot;
}

/** react.letters: "T+P+F" style; "S" in P's place when S filled the payload slot */
export function letters(block) {
  const fs = firedSubs(block);
  const out = [];
  for (const k of SUBS) {
    if (fs.includes(k)) out.push(LETTER[k]);
    else if (k === "rephrase" && slotS(block)) out.push("S");
  }
  return out.join("+");
}

/** react.missing_codes: the missing-data codes of a session block, closed-list order */
export function missingCodes(block) {
  if (!isObj(block)) return [];
  const got = new Set();
  if (block.family === "not_assessed" && SESSION_MISSING.includes(block.reason)) got.add(block.reason);
  for (const k of SUBS) {
    const x = block[k];
    if (isObj(x)) for (const c of x.missing || []) if (SESSION_MISSING.includes(c)) got.add(c);
  }
  return SESSION_MISSING.filter((c) => got.has(c));
}

// --- packed form (lives[].rxl / rxh; rollup.address) -------------------------------------------

/** react.pack: [lo, hi] uint32 words of the per-session packed form */
export function pack(block) {
  if (!isObj(block)) return [0, 0];
  let lo = ST.get(block.family ?? null) ?? 0;
  let hi = 0;
  const th = block.think, rp = block.rephrase, fo = block.follow;
  if (isObj(th)) {
    const s = th.state;
    lo |= (s === "contra" ? TS[th.reason] : TS[s] ?? 0) << PACK.T;
    const m = th.median_s;
    if (m !== null && m !== undefined) lo |= (Math.min(pyRoundInt(m * 10), 4094) + 1) << PACK.tm;
    lo |= Math.min(Math.trunc(th.n || 0), 127) << PACK.tn;
  }
  if (isObj(rp)) {
    lo |= (PF[rp.state] ?? 0) << PACK.P;
    hi |= Math.min(Math.trunc(rp.rephrased || 0), 127) << (PACK.rp - 32);
  }
  if (isObj(fo)) {
    lo |= (PF[fo.state] ?? 0) << PACK.F;
    hi |= Math.min(Math.trunc(fo.follows || 0), 127) << (PACK.fo - 32);
  }
  if (block.reason === "interactive") lo |= 1 << PACK.inter;
  lo |= (EFF[block.effect] ?? 0) << PACK.eff;
  let bits = 0;
  for (const c of missingCodes(block)) bits |= 1 << SESSION_MISSING.indexOf(c);
  hi |= bits << (PACK.miss - 32);
  return [lo >>> 0, hi >>> 0];
}

/** react.unpack (lo, hi: the two words) */
export function unpack(lo, hi = 0) {
  lo >>>= 0; hi >>>= 0;
  if (!lo && !hi) return null;
  const st = ST_OF[(lo >>> PACK.st) & 7] ?? null;
  const t = T_OF[(lo >>> PACK.T) & 7];
  const tm = (lo >>> PACK.tm) & 4095;
  const miss = (hi >>> (PACK.miss - 32)) & ((1 << SESSION_MISSING.length) - 1);
  const contra = CONTRAS.includes(t);
  return { st, T: contra ? "contra" : t, Tc: contra ? t : null, P: PF_OF[(lo >>> PACK.P) & 3], F: PF_OF[(lo >>> PACK.F) & 3],
    inter: !!((lo >>> PACK.inter) & 1), eff: EFF_OF[(lo >>> PACK.eff) & 3],
    tm: tm === 0 ? null : (tm - 1) / 10, tn: (lo >>> PACK.tn) & 127,
    rp: (hi >>> (PACK.rp - 32)) & 127, fo: (hi >>> (PACK.fo - 32)) & 127,
    miss: SESSION_MISSING.filter((_, i) => (miss >>> i) & 1) };
}

/** react.contra_of: the contra codes of an unpacked session */
export function contraOf(c) {
  const out = [];
  if (c.Tc) out.push(c.Tc);
  if (c.P === "contra") out.push("replay");
  if (c.F === "contra") out.push("mining");
  if (c.inter) out.push("interactive");
  return out;
}

// --- the packed S form (sx; review R20: PACK has no room left) -----------------------------------
export const SX = { st: 0, n: 3, d: 10, slot: 17, miss: 18 };
const SX_ST = new Map([[null, 0], ["missing", 1], ["band", 2], ["fired", 3], ["template", 4], ["random", 5], ["sweep", 6]]);
const SX_ST_OF = [null, "missing", "band", "fired", "template", "random", "sweep"];

/** react.pack_s: S as 20 bits (state, n, distinct, slot, missing) */
export function packS(block) {
  if (!isObj(block)) return 0;
  const pv = block.payload;
  if (!isObj(pv) || !SX_ST.get(pv.state ?? null)) return 0;
  let v = SX_ST.get(pv.state);
  v |= Math.min(Math.trunc(pv.n || 0), 127) << SX.n;
  v |= Math.min(Math.trunc(pv.distinct || 0), 127) << SX.d;
  if (pv.slot) v |= 1 << SX.slot;
  let bits = 0;
  for (const c of pv.missing || []) if (PV_MISSING.includes(c)) bits |= 1 << PV_MISSING.indexOf(c);
  return v | (bits << SX.miss);
}

/** react.unpack_s */
export function unpackS(v) {
  if (!v) return null;
  const m = (v >> SX.miss) & 3;
  return { S: SX_ST_OF[v & 7], n: (v >> SX.n) & 127, d: (v >> SX.d) & 127, slot: !!((v >> SX.slot) & 1),
    miss: PV_MISSING.filter((_, i) => (m >> i) & 1) };
}

// --- report.classify.counts.react -------------------------------------------------------------

export function tallyNew() {
  return { assessed: 0, family: 0, partial: 0, think: 0, rephrase: 0, follow: 0, raised: 0, behaviour_only: 0,
    contra: Object.fromEntries(CONTRAS.map((c) => [c, 0])),
    s_fired: 0, s_contra: Object.fromEntries(PV_CONTRAS.map((c) => [c, 0])), slot_s: 0 };
}

export function tallyAdd(t, lo, hi, sx = 0) {
  const c = unpack(lo, hi);
  if (c === null || c.st === null || c.st === "not_assessed") return;
  const s = unpackS(sx);
  if (s !== null) {
    if (s.S === "fired") t.s_fired++;
    else if (PV_CONTRAS.includes(s.S)) t.s_contra[s.S]++;
    if (s.slot) t.slot_s++;
  }
  t.assessed++;
  if (c.st === "fired") t.family++;
  else if (c.st === "partial") t.partial++;
  if (c.T === "fired") t.think++;
  if (c.P === "fired") t.rephrase++;
  if (c.F === "fired") t.follow++;
  if (c.eff === "raised") t.raised++;
  else if (c.eff === "behaviour_only") t.behaviour_only++;
  for (const k of contraOf(c)) t.contra[k]++;
}

export const ECHO_KEYS = ["react_min_n", "react_script_s", "react_llm_max_s", "react_llm_share",
  "react_cv_min", "react_cv_max", "react_ok_min", "react_ok_fast_share",
  "react_fast_gap", "react_contrast", "react_slow_share", "react_slow_delta", "react_lat_ambig_s", "react_backoff_lo", "react_backoff_hi",
  "react_rephrase_window_s", "react_rephrase_min", "react_rephrase_share",
  "react_follow_window_s", "react_follow_new_max", "react_follow_min",
  "react_follow_share", "react_mining_min", "react_apim_validation",
  "ai_reaction_mode", "hifi_min_families", "hifi_web_min_signals",
  "pv_min_n", "pv_template_top", "pv_distinct_lo", "pv_distinct_min",
  "pv_struct_share", "pv_h_lo", "pv_h_hi", "pv_random_bits", "pv_random_share",
  "pv_random_cv", "pv_focus_share", "pv_sweep_share", "pv_react_min"];

/** react.config_echo */
export function configEcho(cfg) {
  const out = {};
  for (const k of ECHO_KEYS) {
    const v = cfg[k];
    out[k] = Array.isArray(v) ? [...v] : v;
  }
  out.pv_min_len = PV_MIN_LEN;
  return out;
}
