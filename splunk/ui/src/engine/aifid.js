// aifid.py: the per-IP AI-fidelity reason list (DESIGN.md 30; design 4.4 with review R7, R8).
//
// reasons(report, ip) says, for one Threat IPs address, where its AI assessment stands and why:
// the AI state and its confidence, the highest tier the data could reach, which reaction-to-
// failures signals fired (with their measured values), which did not or were contradicted, the
// corroborators present, the adaptive precondition, the missing data (react.MISSING_CODES) and
// what would raise it. Pure: it reads the report only. Texts carry counts, seconds and shares: no
// address, host, route or anything derived from a query value.

import R from "./generated/classify_rules.json" with { type: "json" };
import { num } from "./classify.js";
import * as RX from "./react.js";
import { pyRoundInt } from "./pyfmt.js";
import { cmpStr } from "./pystr.js";

export const AIFID_VERSION = 1;
export const CORROBORATORS = ["intel", "campaign", "analyst", "ja4"];
export const NOTE = RX.NOTE;
const oneOf = (ids) => ids.map((c) => R.corroborator[c]).join("; ");
// the corroborators in the order the texts list them (the closest to the address first)
const COR_LIST = oneOf(["intel", "campaign", "analyst", "ja4"]);
export const NEXT = {
  confirmed: "the highest tier: host telemetry recorded the tool; it does not prove the whole activity was autonomous",
  no_adaptive: "an AI tier needs adaptive automation at medium or above on observed evidence first",
  k0: "low needs one external corroborator, one of: " + COR_LIST,
  k0_rf: "low needs one external corroborator; with the reaction pattern it would then be medium. One of: " + COR_LIST,
  k0_alone: "medium needs one external corroborator, one of: " + COR_LIST,
  k1: "medium needs a second corroborator, or the reaction pattern (pause, rephrase, follow) on the same session",
  capped: "telemetry completeness caps the confidence; more complete logs (millisecond times, status, latency, WAF) would lift the cap",
  medium: "medium is the most web logs support; AI tooling recorded needs Defender process telemetry joined to the campaign",
};
export const EFFECTS = ["none", "raised", "capped", "behaviour_only"];
// no_external_corroborator when the reaction pattern gave no label (ai_reaction_mode strict, or
// a completeness cap): the shared text's "low at most" would read as reachable
export const NO_COR_NO_LABEL = "reaction signals fired, but no external corroborator: behaviour alone gave no AI tier "
  + "here (strict reaction mode or a telemetry cap)";
const CONF_RANK = { low: 1, medium: 2, high: 3 };
const rank = (c) => (c ? CONF_RANK[c] || 0 : 0);
const isObj = (v) => v !== null && typeof v === "object" && !Array.isArray(v);
const isNum = (v) => typeof v === "number";
/** Python truthiness of a JSON value */
const truthy = (v) => !(v === null || v === undefined || v === false || v === 0 || v === "" ||
  (Array.isArray(v) && v.length === 0) || (isObj(v) && Object.keys(v).length === 0));

const pct = (x) => (isNum(x) ? `${pyRoundInt(x * 100)}%` : "n/a");
const secs = (x) => (x !== null && x !== undefined ? num(x) + " s" : "n/a");

function thinkText(t) {
  const pool = { block: "WAF blocks or 403s", error: "404s and other request errors", both: "failures" }[t.pool] || "failures";
  const n = t.n || 0;
  // the median over all reactions: exact while every reaction was sampled, else the histogram
  // bin it falls in (consistent with the 1-10 s share beside it)
  const lo = t.median_lo_s ?? null, hi = t.median_hi_s ?? null;
  let med;
  if (n <= RX.SAMPLES || lo === null) med = secs(t.median_s);
  else if (hi === null) med = `over ${num(lo)} s`;
  else med = `${num(lo)}-${num(hi)} s`;
  let txt = `median pause ${med} after ${num(n)} ${pool}; ${pct(t.llm_share)} in 1-10 s; CV ${num(t.cv ?? null)}`;
  if (t.ok_n) txt += `; under 1 s: ${pct(t.ok_fast_share)} of reactions to successes, ${pct(t.fail_fast_share ?? null)} after failures`;
  return txt;
}

function rephraseText(p) {
  const g = (k) => num(p[k] ?? null);
  if (p.basis === "waf_rule_shift") return `the WAF rule changed within the rule group on ${g("rule_shift")} of ${g("after_block")} blocked retries`;
  return `rephrased ${g("rephrased")} of ${g("after_block")} blocked attempts on ${g("routes")} routes (${g("reencoded")} re-encodings, ${g("replayed")} replays)`;
}

function followText(f) {
  const g = (k) => num(f[k] ?? null);
  return `added a new parameter after ${g("follows")} of ${g("revisited")} revisited request-shape errors (${g("shape_errors")} errors)`;
}

const TEXT = { think: thinkText, rephrase: rephraseText, follow: followText };
export const CONTRA_TEXT = {
  script: "reactions under 1 s: a script's pace", fixed: "a fixed sleep between requests (low variation)",
  human: "long, irregular pauses: a person's pace", backoff: "exponential backoff: a retry library",
  replay: "the same payloads replayed across routes: a payload list",
  mining: "many new parameter names after successes: parameter mining",
  interactive: "the session's timing is interactive (human-like)" };
const NOT_FIRED = {
  think: "pauses after failures outside the 1-10 s band or without a contrast",
  rephrase: "blocked attempts were re-encoded, repeated or switched, not rephrased",
  follow: "request-shape errors were not followed by an added parameter",
};

function missingText(code, ctx) {
  const [n, k] = ctx[code] || [0, 0];
  return RX.MISSING_TEXT[code].replaceAll("{n}", num(n)).replaceAll("{k}", num(k));
}

function anomsOf(report, ip) {
  return (report.anomalies || []).filter((a) => a.kind === "ip" && typeof a.entity === "string"
    && a.entity.startsWith("ip:") && a.entity.slice(3).split("|")[0] === ip);
}

const reactOf = (a) => {
  const ex = isObj(a.classification) && isObj(a.classification.execution) ? a.classification.execution : {};
  return isObj(ex.react) ? ex.react : null;
};

function bestOf(anoms) {
  let best = null, bn = -1;
  const srt = anoms.map((a, i) => [a, i]).sort((x, y) => ((x[0].start || 0) - (y[0].start || 0))
    || cmpStr(x[0].entity || "", y[0].entity || "") || (x[1] - y[1]));
  for (const [a] of srt) {
    const rx = reactOf(a);
    if (rx === null) continue;
    const n = RX.firedSubs(rx).length;
    if (n > bn) { best = rx; bn = n; }
  }
  return best;
}

const PV_CONTRA = {
  template: "attack payloads follow one template: a payload list",
  random: "high-entropy values of near-constant randomness: fuzz strings",
  sweep: "the same payloads across many routes: a scanner sweep",
};
const PV_BAND = {
  low_variety: "attack payloads varied little",
  unstructured: "attack payloads were not mostly structured text (2-5 bits per character)",
  unfocused: "attack payloads spread over many route families",
  no_reaction: "new payload shapes did not follow error responses",
};
const pvText = (x) => `varied payload structure: ${num(x.distinct || 0)} shapes over ` +
  `${num(x.n || 0)} attack requests; ` +
  `${num(pyRoundInt((x.struct_share || 0) * 100))}% of values 2-5 bits per ` +
  `character; ${num(x.react || 0)} new shapes right after error responses`;

const cfgInt = (cfg, k, d) => Math.trunc(cfg && cfg[k] !== undefined ? cfg[k] : d);

/** aifid.reasons: the AI-fidelity reason list of one address */
export function reasons(report, ip, cfg = null) {
  const rows = (isObj(report.ips) ? report.ips.rows : null) || [];
  const row = rows.find((r) => r.ip === ip) || null;
  const cl = row !== null && isObj(row.classify) ? row.classify : {};
  const anoms = anomsOf(report, ip);
  const ai = cl.ai || "unconfirmed";
  let conf = null, adaptive = null, raised = false, capped = false, alone = false;
  const present = [];
  for (const a of anoms) {
    const ex = isObj(a.classification) && isObj(a.classification.execution) ? a.classification.execution : {};
    for (const lab of ex.labels || []) {
      if (lab.label === "ai_suspected") {
        if (rank(lab.confidence) > rank(conf)) conf = lab.confidence;
        for (const ev of lab.evidence || []) if (ev.k === "corroborator" && !present.includes(ev.v)) present.push(ev.v);
      }
      if (lab.label === "ai_confirmed" && ai === "confirmed" && rank(lab.confidence) > rank(conf)) conf = lab.confidence;
      if (lab.label === "adaptive" && rank(lab.confidence) > rank(adaptive)) adaptive = lab.confidence;
    }
    const rx = isObj(ex.react) ? ex.react : null;
    if (rx !== null) {
      raised = raised || rx.effect === "raised";
      capped = capped || rx.effect === "capped";
      alone = alone || rx.effect === "behaviour_only";
    }
  }
  const best = bestOf(anoms);
  const rxr = isObj(cl.react) ? cl.react : null;
  const fired = [], notFired = [], contra = [];
  for (const k of RX.SUBS) {
    const x = best !== null ? best[k] : null;
    if (!isObj(x)) continue;
    const st = x.state;
    if (st === "fired") fired.push({ id: k, text: TEXT[k](x) });
    else if (st === "contra") contra.push({ id: k, text: CONTRA_TEXT[x.reason] || "contradicted" });
    else if (st === "not_fired" || st === "band") {
      let txt = NOT_FIRED[k];
      if (st === "band") {
        txt = x.reason === "pauses_after_successes" ? "pauses in the 1-10 s band, but also after successes"
          : "pauses in the 1-10 s band; too few successes to compare";
      }
      notFired.push({ id: k, text: txt });
    }
  }
  // S, varied payload structure (design 0.1.7 section 5.3): it fills the payload slot only where P
  // did not fire; its contras never veto the family (R21)
  const pvx = best !== null ? best.payload : null;
  const pvMissing = [];
  if (isObj(pvx)) {
    const st = pvx.state;
    if (st === "fired") fired.push({ id: "payload", text: pvText(pvx) });
    else if (RX.PV_CONTRAS.includes(st)) contra.push({ id: "payload", text: PV_CONTRA[st] });
    else if (st === "band") notFired.push({ id: "payload", text: PV_BAND[pvx.reason] || PV_BAND.low_variety });
    else if (st === "missing") {
      for (const c of pvx.missing || []) {
        if (RX.PV_MISSING.includes(c)) {
          pvMissing.push({ id: c, text: RX.PV_MISSING_TEXT[c].replaceAll("{n}", num(pvx.n || 0))
            .replaceAll("{k}", num(cfgInt(cfg, "pv_min_n", 8))) });
        }
      }
    }
  }
  if (best !== null && best.reason === "interactive") contra.push({ id: "family", text: CONTRA_TEXT.interactive });
  const codes = [];
  const ctx = {};
  if (best !== null) {
    codes.push(...RX.missingCodes(best));
    const t = isObj(best.think) ? best.think : {};
    ctx.few_failures = [t.n || 0, cfgInt(cfg, "react_min_n", 6)];
    ctx.few_successes = [t.ok_n || 0, cfgInt(cfg, "react_ok_min", 5)];
    ctx.no_latency = [t.no_latency || 0, 0];
    const p = isObj(best.rephrase) ? best.rephrase : {};
    ctx.few_blocks = [p.after_block || 0, cfgInt(cfg, "react_rephrase_min", 4)];
  } else if (rxr !== null) codes.push(...(rxr.missing || []));
  const plainOf = (m) => (m instanceof Map ? Object.fromEntries(m) : isObj(m) ? m : {});
  const ps = plainOf(report.parse_stats);
  const src = plainOf(report.sources);
  const wafRows = Math.trunc(Number(ps.waf || 0)) + Math.trunc(Number(src.waf || 0)) +
    Math.trunc(Number(ps.agwf || 0)) + Math.trunc(Number(src.agwf || 0));
  const waf = row !== null && isObj(row.waf) ? row.waf : {};
  const st = row !== null && isObj(row.status) ? row.status : {};
  if (!wafRows || (!Object.values(waf).some((v) => isNum(v) && v) && (st["4xx"] || 0) > 0)) codes.push("no_waf");
  const host = anoms.some((a) => {
    const cp = a.campaign || {};
    if (!isObj(cp)) return false;
    if (truthy(a.tooling)) return true;
    const kc = isObj(cp.kill_chain) ? cp.kill_chain : {};
    return (kc.events || []).some((ev) => isObj(ev) && ev.source === "mde_proc");
  });
  if (ai !== "confirmed" && !host) codes.push("no_host_telemetry");
  const rfAny = anoms.some((a) => { const r = reactOf(a); return r !== null && r.family === "fired"; });
  const met = rank(adaptive) >= 2;
  // only when the precondition holds: below it the blocker is the adaptive label (`next`)
  if (rfAny && !present.length && ai !== "confirmed" && met) codes.push("no_external_corroborator");
  const missing = RX.MISSING_CODES.filter((c) => codes.includes(c)).map((c) => ({ id: c,
    text: c === "no_external_corroborator" && !alone ? NO_COR_NO_LABEL : missingText(c, ctx) }));
  const seenM = new Set(missing.map((m) => m.id));
  for (const m of pvMissing) if (!seenM.has(m.id)) missing.push(m);
  let nxt;
  if (ai === "confirmed") nxt = NEXT.confirmed;
  else if (!met) nxt = NEXT.no_adaptive;
  else if (!present.length) nxt = conf !== null ? NEXT.k0_alone : rfAny ? NEXT.k0_rf : NEXT.k0;
  else if (capped) nxt = NEXT.capped;
  else if (conf === "medium") nxt = NEXT.medium;
  else nxt = NEXT.k1;
  return { version: AIFID_VERSION, ip, ai, confidence: conf, ceiling: ai === "confirmed" ? "high" : "medium",
    fired, not_fired: notFired, contra,
    corroborators: { present: CORROBORATORS.filter((c) => present.includes(c)), absent: CORROBORATORS.filter((c) => !present.includes(c)) },
    precondition: { adaptive, met }, raised,
    effect: raised ? "raised" : capped ? "capped" : alone && !present.length ? "behaviour_only" : "none", missing, next: nxt, note: NOTE,
    sessions: { assessed: rxr !== null ? (rxr.sessions ?? 0) : 0, family: rxr !== null ? (rxr.family ?? 0) : 0 } };
}
