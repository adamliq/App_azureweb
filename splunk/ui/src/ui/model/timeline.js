// The per-IP time lapse page model (time lapse design 1.2.1): bucket arithmetic, labels, rebinning
// of a stored timeline (report.ips.rows[].timeline, IPS_VERSION 4) and the lower-bound fallback
// built from sessions for a report without one. Pure and deterministic (no DOM, no clock), so the
// engine worker and the page's ReportModel answer the same.
//
// A session counts in the bucket its start falls in (basis "session_start"), the same basis as
// the Threat IPs series. Every step divides every larger one, so a rebinned bucket is an exact
// union of base buckets: counts are summed, `active` becomes the peak of sessions active, and the
// maxima (severity, attack tier) and the execution bits are folded.

import { timelineStep, TL_STEPS, TL_BUCKETS_MAX, TL_COLS } from "../../engine/ipstats.js";
import { parseQuery } from "../../engine/lookup.js";
import { csvCell } from "./report.js";
import { EXEC_SHORT, AI_SHORT } from "../labels.js";

export { TL_STEPS, TL_BUCKETS_MAX, TL_COLS };
/** ipstats.timeline_step: [step, t0, nb] of a span */
export const stepFor = timelineStep;

/** The execution bits of exec_mask, in classify_rules.MATRIX_COLS order (report.ips.timeline.exec_bits). */
export const EXEC_BITS = Object.freeze(["adaptive", "scripted", "interactive", "mixed", "unknown", "ai_suspected", "ai_confirmed"]);
export const TIERS = Object.freeze(["none", "low", "medium", "high"]);
export const OUTCOMES = Object.freeze(["attempted", "indicated", "confirmed"]);
const OUTCOME_RANK = { attempted: 1, indicated: 2, confirmed: 3 };
/** Counts summed by a rebin */
const SUM_COLS = ["started", "anomalous", "requests", "blocked", "s2xx", "s3xx", "s4xx", "s5xx", "s_none",
  "waf_detect", "waf_challenge", "waf_log", "waf_allow"];
/** Every dense column (TL_COLS without the index) */
export const DENSE_COLS = Object.freeze(TL_COLS.slice(1));
/** Caps of one answer (design 1.2.2): buckets, sessions, markers, resource lanes */
export const TL_CAPS = Object.freeze({ buckets: TL_BUCKETS_MAX, sessions: 2000, markers: 200, lanes: 64 });
const MAX_IP_TEXT = 45;

const num = (x) => (typeof x === "number" && Number.isFinite(x) ? x : null);
const cmpStr = (a, b) => (a < b ? -1 : a > b ? 1 : 0);
const pad2 = (n) => String(n).padStart(2, "0");
const MON = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

/**
 * One exact IP address (no range, no prefix, no entity prefix) in canonical text, or null. The only
 * form a time lapse query, a URL hash value or a Graph label may pass on as an address.
 */
export function strictIp(text) {
  if (typeof text !== "string") return null;
  const t = text.trim();
  if (!t || t.length > MAX_IP_TEXT || /[^0-9A-Fa-f.:]/.test(t)) return null;
  const q = parseQuery(t);
  if (q.error || q.kind !== "ip" || q.cidrs.length !== 1) return null;
  const c = q.cidrs[0];
  const p = c.lastIndexOf("/");
  if (p < 0 || !(c.endsWith("/32") || c.endsWith("/128"))) return null;
  return c.slice(0, p);
}

/** "1 minute", "15 minutes", "1 hour", "1 day", "4 days" */
export function stepText(step) {
  const s = Number(step);
  if (s % 86400 === 0) return s === 86400 ? "1 day" : `${s / 86400} days`;
  if (s % 3600 === 0) return s === 3600 ? "1 hour" : `${s / 3600} hours`;
  if (s % 60 === 0) return s === 60 ? "1 minute" : `${s / 60} minutes`;
  return `${s} seconds`;
}
/** "15-minute", "1-hour", "2-day" (before "buckets") */
export function stepAdj(step) {
  const s = Number(step);
  if (s % 86400 === 0) return `${s / 86400}-day`;
  if (s % 3600 === 0) return `${s / 3600}-hour`;
  if (s % 60 === 0) return `${s / 60}-minute`;
  return `${s}-second`;
}
/** The step labels of the bucket-size choice: {60: "1 minute", ...} */
export const STEP_LABEL = Object.freeze(Object.fromEntries(TL_STEPS.map((s) => [s, stepText(s)])));

const day = (d) => `${MON[d.getUTCMonth()]} ${d.getUTCDate()}`;
const hm = (d) => `${pad2(d.getUTCHours())}:${pad2(d.getUTCMinutes())}`;
/**
 * The UTC label of the bucket starting at t: "Dec 24 14:00\u201314:15" below a day, "Dec 24" for a day,
 * "Dec 24\u2013Dec 27" for a folded step (2^k days).
 */
export function stepLabel(t, step) {
  const a = new Date(Number(t) * 1000);
  if (!Number.isFinite(a.getTime())) return String(t);
  const s = Number(step);
  if (s >= 86400) {
    if (s === 86400) return day(a);
    return `${day(a)}\u2013${day(new Date((Number(t) + s - 86400) * 1000))}`;
  }
  return `${day(a)} ${hm(a)}\u2013${hm(new Date((Number(t) + s) * 1000))}`;
}
/** The time part only ("14:00\u201314:15", or the day label for steps of a day or more) */
export function stepRange(t, step) {
  const s = Number(step);
  if (s >= 86400) return stepLabel(t, s);
  const a = new Date(Number(t) * 1000);
  return `${hm(a)}\u2013${hm(new Date((Number(t) + s) * 1000))}`;
}

/**
 * The steps a view of base step `base` can be rebinned to: multiples of base (TL_STEPS, then 1 d x 2^k)
 * that give at most TL_BUCKETS_MAX buckets over [first, last]; base itself always, then while there
 * are at least 2 buckets.
 */
export function allowedSteps(base, first, last) {
  const b = Number(base);
  if (!(b > 0)) return [];
  const out = [b];
  const cands = [...TL_STEPS];
  for (let s = 172800; s <= 86400 * 2 ** 12; s *= 2) cands.push(s);
  for (const s of cands) {
    if (s <= b || s % b !== 0) continue;
    const nb = Math.floor(last / s) - Math.floor(first / s) + 1;
    if (nb < 2) break;
    if (nb <= TL_BUCKETS_MAX) out.push(s);
  }
  return out;
}

/** An empty dense timeline of nb buckets */
export function emptyDense(step, t0, nb) {
  const cols = {};
  for (const k of DENSE_COLS) cols[k] = new Array(nb).fill(k === "tier_max" ? -1 : 0);
  return { step, t0, nb, cols, outcome: new Array(nb).fill(null), thin: [] };
}

/**
 * The dense form of a stored row timeline: {step, t0, nb, cols: {started, ...}, outcome, thin}, or
 * null when the row has none. `colsOrder` is report.ips.timeline.cols (TL_COLS when absent).
 */
export function fromEngine(row, colsOrder = TL_COLS) {
  const tl = row && row.timeline;
  if (!tl || typeof tl !== "object") return null;
  const step = num(tl.step), t0 = num(tl.t0), nb = num(tl.nb);
  if (!(step > 0) || t0 === null || !(nb > 0) || nb > TL_BUCKETS_MAX) return null;
  const d = emptyDense(step, t0, nb);
  const order = Array.isArray(colsOrder) && colsOrder[0] === "i" ? colsOrder : TL_COLS;
  for (const r of Array.isArray(tl.rows) ? tl.rows : []) {
    if (!Array.isArray(r)) continue;
    const i = r[0];
    if (!Number.isInteger(i) || i < 0 || i >= nb) continue;
    for (let j = 1; j < order.length && j < r.length; j++) {
      const k = order[j];
      if (d.cols[k] && typeof r[j] === "number" && Number.isFinite(r[j])) d.cols[k][i] = r[j];
    }
  }
  d.thin = (Array.isArray(tl.thin) ? tl.thin : []).filter((x) => Array.isArray(x) && x.length >= 3 && x.every((v) => typeof v === "number" && Number.isFinite(v)))
    .map((x) => [x[0], x[1], x[2]]);
  d.tally_missing = tl.tally_missing ? 1 : 0;
  return d;
}

/** Bucket index of time t in a dense timeline, clamped to [0, nb - 1] */
const bucketOf = (t, step, t0, nb) => Math.min(nb - 1, Math.max(0, Math.floor(t / step) - Math.floor(t0 / step)));

/**
 * The lower-bound dense timeline from session items (a report without a stored timeline):
 * items [{start, end, requests, anomalous, blocked, s2xx, s3xx, s4xx, s5xx, s_none, max_sev, tier, exec, outcome}].
 * WAF actions other than blocks are not in a session row: they stay 0. `lower_bound` is set.
 */
export function fromSessions(items, step, t0, nb) {
  const d = emptyDense(step, t0, nb);
  const c = d.cols;
  const diff = new Array(nb + 1).fill(0);
  for (const x of items) {
    const i = bucketOf(x.start, step, t0, nb);
    const ie = Math.max(i, bucketOf(num(x.end) ?? x.start, step, t0, nb));
    c.started[i] += 1;
    c.requests[i] += x.requests || 0;
    c.anomalous[i] += x.anomalous ? 1 : 0;
    c.blocked[i] += x.blocked || 0;
    for (const k of ["s2xx", "s3xx", "s4xx", "s5xx", "s_none"]) c[k][i] += x[k] || 0;
    c.max_sev[i] = Math.max(c.max_sev[i], x.max_sev || 0);
    const ti = TIERS.indexOf(x.tier);
    if (ti > c.tier_max[i]) c.tier_max[i] = ti;
    const eb = EXEC_BITS.indexOf(x.exec);
    if (eb >= 0) c.exec_mask[i] |= 1 << eb;
    diff[i] += 1; diff[ie + 1] -= 1;
  }
  let a = 0;
  for (let i = 0; i < nb; i++) { a += diff[i]; c.active[i] = a; }
  d.outcome = outcomeByBucket(items, step, t0, nb);
  d.lower_bound = true;
  return d;
}

/**
 * The strongest attack outcome (attempted < indicated < confirmed) of the sessions starting in each
 * bucket, or null. Outcomes come from flagged sessions only.
 */
export function outcomeByBucket(rows, step, t0, nb) {
  const out = new Array(nb).fill(null);
  for (const x of rows) {
    const r = OUTCOME_RANK[x.outcome];
    if (!r) continue;
    const i = bucketOf(x.start, step, t0, nb);
    if (!out[i] || OUTCOME_RANK[out[i]] < r) out[i] = x.outcome;
  }
  return out;
}

/** A dense timeline at a larger step (a multiple of its own): exact, because the steps nest. */
export function rebin(d, step) {
  if (!d || step === d.step) return d;
  if (!(step > d.step) || step % d.step !== 0) throw new Error(`step ${step} is not a multiple of ${d.step}`);
  const f = Math.floor(d.t0 / step);
  const last = d.t0 + (d.nb - 1) * d.step;
  const nb = Math.floor(last / step) - f + 1;
  const o = emptyDense(step, f * step, nb);
  const c = d.cols, n = o.cols;
  for (let i = 0; i < d.nb; i++) {
    const j = Math.floor((d.t0 + i * d.step) / step) - f;
    for (const k of SUM_COLS) n[k][j] += c[k][i];
    n.active[j] = Math.max(n.active[j], c.active[i]);
    n.max_sev[j] = Math.max(n.max_sev[j], c.max_sev[i]);
    n.tier_max[j] = Math.max(n.tier_max[j], c.tier_max[i]);
    n.exec_mask[j] |= c.exec_mask[i];
    const oc = d.outcome?.[i];
    if (oc && (!o.outcome[j] || OUTCOME_RANK[o.outcome[j]] < OUTCOME_RANK[oc])) o.outcome[j] = oc;
  }
  o.thin = d.thin;
  o.lower_bound = !!d.lower_bound;
  o.tally_missing = d.tally_missing || 0;
  o.rebinned = true;
  return o;
}

/**
 * The thin sessions' requests ([start, unit, requests] triples, hours or days): placed in buckets
 * only when every triple's unit divides the step and falls inside the range; otherwise a note only.
 */
export function thinOf(d) {
  const th = d?.thin || [];
  let requests = 0;
  for (const x of th) requests += x[2];
  const end = d ? d.t0 + d.nb * d.step : 0;
  const fits = !!d && th.length > 0 && th.every(([t, u]) => u > 0 && d.step % u === 0 && t >= d.t0 && t < end);
  let buckets = null;
  if (fits) {
    buckets = new Array(d.nb).fill(0);
    for (const [t, , r] of th) buckets[Math.floor(t / d.step) - Math.floor(d.t0 / d.step)] += r;
  }
  return { rows: th.length, requests, shown_in_buckets: fits, buckets };
}

/** The execution names of a mask, Unknown always listed when its bit is set; the AI bits apart. */
export function execNames(mask) {
  const m = Number(mask) || 0;
  const names = [];
  for (const k of ["adaptive", "scripted", "interactive", "mixed", "unknown"]) {
    if (m & (1 << EXEC_BITS.indexOf(k))) names.push(EXEC_SHORT[k].charAt(0).toUpperCase() + EXEC_SHORT[k].slice(1));
  }
  const ai = m & (1 << EXEC_BITS.indexOf("ai_confirmed")) ? "confirmed" : m & (1 << EXEC_BITS.indexOf("ai_suspected")) ? "suspected" : null;
  return { names, ai };
}
/** "AI tooling: suspected (not attribution)" | "AI tooling: confirmed (host telemetry)" */
export const TL_AI_TEXT = Object.freeze({ suspected: `AI tooling: ${AI_SHORT.suspected} (not attribution)`, confirmed: "AI tooling: confirmed (host telemetry)" });
/** One session's execution label as text, AI labels with their qualifier (never the enum, never
 * attribution): "Execution: Scripted" | "AI tooling: suspected (not attribution)" | ... */
export function sessionExecText(e) {
  if (e === "ai_suspected") return TL_AI_TEXT.suspected;
  if (e === "ai_confirmed") return TL_AI_TEXT.confirmed;
  const w = EXEC_SHORT[e];
  return `Execution: ${w ? w.charAt(0).toUpperCase() + w.slice(1) : "Unknown"}`;
}
export const TIER_WORD = Object.freeze({ none: "None", low: "Low", medium: "Medium", high: "High" });

/** "Attack tier (signals): High \u00b7 Execution: Scripted, Unknown \u00b7 AI tooling: suspected (not attribution)", or "" */
export function classText(tierMax, mask) {
  const parts = [];
  if (tierMax >= 0 && tierMax < TIERS.length) parts.push(`Attack tier (signals): ${TIER_WORD[TIERS[tierMax]]}`);
  const { names, ai } = execNames(mask);
  if (names.length) parts.push(`Execution: ${names.join(", ")}`);
  if (ai) parts.push(TL_AI_TEXT[ai]);
  return parts.join(" \u00b7 ");
}

/** Outcome words of a bucket: "attempted" | "indicated" | "confirmed" | "\u2014" */
export const outcomeText = (o) => (OUTCOME_RANK[o] ? o : "\u2014");

const fmtInt = (n) => Number(n || 0).toLocaleString("en-US");
/** WAF actions of bucket i as text: "detect 2 \u00b7 log 680" (blocks have their own column) */
export function wafText(b, i) {
  const parts = [["detect", b.waf_detect], ["challenge", b.waf_challenge], ["log", b.waf_log], ["allow", b.waf_allow]]
    .filter(([, a]) => a && a[i]).map(([k, a]) => `${k} ${fmtInt(a[i])}`);
  return parts.join(" \u00b7 ");
}

/** The table columns of the time lapse: [key, label, default shown]. Every column is in the CSV. */
export const TL_TABLE_COLS = Object.freeze([
  ["time", "Time (UTC)", true], ["requests", "Requests", true], ["blocked", "Blocked", true], ["s2xx", "2xx (status-inferred)", true],
  ["s4xx", "4xx", true], ["s5xx", "5xx", true], ["waf", "WAF actions", true], ["active", "Sessions active", true],
  ["class", "Classification", true], ["outcome", "Outcome", true], ["notes", "Notes", true],
  ["s3xx", "3xx", false], ["s_none", "No status", false], ["started", "Sessions started", false], ["new_resources", "New resources", false],
]);

/**
 * The table rows of a view (ReportModel.ipTimeline's answer): one per bucket with any started,
 * active or requests, in time order, as plain text and numbers. Requests carry the "\u2265" prefix
 * when the counts are lower bounds.
 */
export function tableRows(v) {
  if (!v?.available || !v.buckets) return [];
  const b = v.buckets, out = [];
  const ge = v.lower_bound ? "\u2265" : "";
  for (let i = 0; i < v.nb; i++) {
    if (!b.started[i] && !b.active[i] && !b.requests[i] && !(b.notes[i]?.length) && !b.new_resources[i]) continue;
    const t = v.t0 + i * v.step;
    out.push({
      i, t, time: stepLabel(t, v.step), requests: b.requests[i], requestsText: `${ge}${fmtInt(b.requests[i])}`,
      blocked: b.blocked[i], s2xx: b.s2xx[i], s3xx: b.s3xx[i], s4xx: b.s4xx[i], s5xx: b.s5xx[i], s_none: b.s_none[i],
      waf: wafText(b, i), active: b.active[i], started: b.started[i], class: classText(b.tier_max[i], b.exec_mask[i]),
      outcome: outcomeText(b.outcome[i]), notes: (b.notes[i] || []).join("; "), new_resources: b.new_resources[i],
    });
  }
  return out;
}

/** The CSV of a view: every column, formula-escaped cells (csvCell), CRLF lines. */
export function toCsv(v) {
  const head = TL_TABLE_COLS.map(([, label]) => label);
  head.splice(1, 0, "Bucket start (epoch s)");
  const lines = [head.map(csvCell).join(",")];
  for (const r of tableRows(v)) {
    const vals = TL_TABLE_COLS.map(([k]) => (k === "requests" ? r.requestsText : r[k]));
    vals.splice(1, 0, r.t);
    lines.push(vals.map(csvCell).join(","));
  }
  return lines.join("\r\n") + "\r\n";
}

/** The CSV file name: "<runId>.<ip with : as _>.timelapse.csv" (only [A-Za-z0-9._-] kept) */
export function csvName(runId, ip) {
  const safe = (s) => String(s ?? "").replace(/:/g, "_").replace(/[^A-Za-z0-9._-]/g, "");
  return `${safe(runId) || "run"}.${safe(ip) || "ip"}.timelapse.csv`;
}

/** The scrubber's aria-valuetext of bucket i: "14:00\u201314:15 UTC: 318 requests, 41 blocked, 2 sessions active" */
export function cursorText(v, i) {
  if (!v?.available || !(i >= 0 && i < v.nb)) return "";
  const b = v.buckets, ge = v.lower_bound ? "\u2265" : "";
  const a = b.active[i];
  return `${stepRange(v.t0 + i * v.step, v.step)} UTC: ${ge}${fmtInt(b.requests[i])} requests, ${ge}${fmtInt(b.blocked[i])} blocked, ${fmtInt(a)} ${a === 1 ? "session" : "sessions"} ${v.rebinned ? "active at the peak" : "active"}`;
}

export { cmpStr as tlCmpStr, num as tlNum };
