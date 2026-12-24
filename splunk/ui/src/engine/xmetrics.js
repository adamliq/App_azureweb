// xmetrics.py: execution metrics of a session (DESIGN.md 13.14, classification metrics C.1-C.13).
// XAcc rides in every SessionAcc next to MotifAcc and sees each active (non-static) request once,
// in sessionizer order: two sliding rate windows and a new-route window (deques capped at
// rate_deque_cap, then saturated), a min-heap of in-flight end times (capped at conc_cap),
// Welford's mean/M2 of the gaps, the 9 x 6 reaction matrix (failure rows allocated on the first
// failure), a recovery ring, the first limit event, and small capped sets. finish() writes
// SessionAgg.xm; metrics() derives the public values; completeness() gives tc.
// Integer counters first; floats only with + - * / and sqrt, in the Python order, rounded with
// pyRound. No log, exp or fractional pow.

import { BROWSERS, STEP_SYMBOLS } from "./config.js";
import { FLAG_BIT, routeFamily } from "./route.js";
import { hash32 } from "./hash.js";
import { pyRound } from "./pyfmt.js";
import { cmpStr, lower } from "./pystr.js";

export const XM_VERSION = 1;
export const CLASSIFY_VERSION = 1;
export const TRIGGERS = ["ok", "D", "B", "N", "Q", "E", "K", "l", "CH"];
export const [T_OK, T_D, T_B, T_N, T_Q, T_E, T_K, T_L, T_CH] = TRIGGERS.map((_, i) => i);
export const TRIGGER_NAMES = { ok: "2xx/3xx", D: "401/403", B: "WAF block", N: "404 / other 4xx",
  Q: "429 / rate limit", E: "5xx / no answer", K: "APIM key or token error", l: "failed login",
  CH: "Bot Manager challenge" };
export const REACTIONS = ["stop", "pause", "retry", "mutate", "sibling", "jump"];
export const [R_STOP, R_PAUSE, R_RETRY, R_MUTATE, R_SIBLING, R_JUMP] = REACTIONS.map((_, i) => i);
const NR = REACTIONS.length;
const NT = TRIGGERS.length;
const LIMIT_KIND = { [T_Q]: "rate", [T_CH]: "challenge", [T_B]: "block" };
export const POST_LIMIT = ["abandon", "pass", "pause", "slow", "persist", "continue"];

const SYM_TRIG = new Array(STEP_SYMBOLS.length).fill(-1);
for (const [s, t] of [["D", T_D], ["B", T_B], ["N", T_N], ["Q", T_Q], ["E", T_E], ["K", T_K],
  ["l", T_L], ["R", T_OK], ["I", T_OK], ["W", T_OK], ["L", T_OK], ["X", T_OK], ["U", T_OK]]) {
  SYM_TRIG[STEP_SYMBOLS.indexOf(s)] = t;
}
const B_DOUBLE = FLAG_BIT.double_encoded;
const B_WAF_ONLY = FLAG_BIT.waf_only;
export const PARAMS_CAP = 256, HOSTS_CAP = 64, ROUTES_HEAD = 8, SEQ_MIN = 10;
const WIN_60 = 60.0, WIN_900 = 900.0;

export const NOT_MEASURABLE = [
  ["payload_contents", "bodies and query values redacted at parse time"],
  ["state_handling", "cookies and tokens stripped; no app session id"],
  ["js_execution", "no browser telemetry"],
  ["link_following", "no HTML or link graph; referer is a client claim"],
  ["app_authz", "no application logs"],
  ["mfa_outcome", "Entra MFA result not parsed"],
  ["field_names", "bodies redacted"],
];
export const NOT_MEASURABLE_YET = [["objective_similarity", "route-set sketch not built (later stage)"]];
// xmetrics.LAT_MAX_MS: a longer, infinite or NaN latency is not a measured latency
export const LAT_MAX_MS = 600000.0;
export const TC_INPUTS = [["ms_ts", 2], ["status", 2], ["latency", 1], ["referer", 1], ["waf", 2],
  ["bot_manager", 1], ["ja4", 1], ["baseline", 1]];
const TC_FRONT = new Set(["waf", "bot_manager", "ja4"]);
export const FIELD_COUNTERS = [["ms_ts", "f_ms_ts"], ["latency", "f_latency"], ["referer", "f_referer"],
  ["ja4", "f_ja4"], ["ua", "f_ua"], ["status", "f_status0"], ["bot", "f_bot"]];

/** xmetrics.trigger_of */
export function triggerOf(sym, r) {
  const w = r.waf;
  if (w && w.challenge === "issued") return T_CH;
  return SYM_TRIG[sym];
}

/** xmetrics.count_fields: the telemetry field counters of one web request; inc(stats, key) */
export function countFields(inc, stats, r) {
  inc(stats, "f_requests");
  if (r.ts !== Math.trunc(r.ts)) inc(stats, "f_ms_ts");
  if (r.latency_ms > 0 && r.latency_ms <= LAT_MAX_MS) inc(stats, "f_latency");
  if (r.referer_host) inc(stats, "f_referer");
  if (r.ja4) inc(stats, "f_ja4");
  if (r.ua) inc(stats, "f_ua");
  if (r.status === 0 && !(r.flags & B_WAF_ONLY)) inc(stats, "f_status0");
  if (r.waf && r.waf.bot) inc(stats, "f_bot");
}

const COMPACT = 1024;   // a window list drops its expired head once it is this long

/** A binary min-heap of numbers (heapq; only sizes and the minimum are read) */
class MinHeap {
  constructor() { this.a = []; }
  get size() { return this.a.length; }
  peek() { return this.a[0]; }
  push(x) {
    const a = this.a;
    a.push(x);
    let i = a.length - 1;
    while (i > 0) {
      const p = (i - 1) >> 1;
      if (a[p] <= x) break;
      a[i] = a[p];
      i = p;
    }
    a[i] = x;
  }
  pop() {
    const a = this.a;
    const top = a[0];
    const last = a.pop();
    if (a.length) {
      let i = 0;
      const n = a.length;
      for (;;) {
        const l = 2 * i + 1;
        if (l >= n) break;
        const r = l + 1;
        const c = r < n && a[r] < a[l] ? r : l;
        if (a[c] >= last) break;
        a[i] = a[c];
        i = c;
      }
      a[i] = last;
    }
    return top;
  }
}

const sameKeys = (a, b) => {
  if (a === b) return true;
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
};

/** Per-session execution-metric state (xmetrics.XAcc) */
export class XAcc {
  constructor(cfg) {
    this.pause_s = Number(cfg.pause_s);
    this.idle_s = Number(cfg.idle_s);
    this.bgap = Number(cfg.burst_gap);
    this.bmin = Math.max(1, Math.trunc(cfg.burst_min));
    this.cap = Math.max(1, Math.trunc(cfg.rate_deque_cap));
    this.ccap = Math.max(1, Math.trunc(cfg.conc_cap));
    this.rk = Math.max(1, Math.trunc(cfg.recover_k));
    this.m = 0;
    this.ms = false;
    this.last = null;
    this.gn = this.zero = this.pn = this.idle = 0;
    this.gmean = this.gm2 = this.psum = this.act = this.gmax = 0.0;
    this.brun = this.bursts = this.breq = this.blen = 0;
    this.bt0 = this.bdur = 0.0;
    this.tw = []; this.h60 = 0; this.h900 = 0;
    this.nw = null; this.hn = 0;
    this.r60 = this.r900 = this.nr60 = 0;
    this.s60 = this.s900 = this.snr = false;
    this.latn = this.cmax = this.cn = 0;
    this.heap = null;
    this.csat = false;
    this.params = null;
    this.psat = false;
    this.hosts = new Set();
    this.refn = this.refself = this.stu = this.ja4n = 0;
    this.okrow = new Array(NR).fill(0);
    this.rm = null;
    this.prev = null;
    this.ring = [];
    this.recov = this.recn = 0;
    this.lim = -1;
    this.lts = 0.0;
    this.pa = null;
    this.r60b = this.r60a = this.nafter = 0;
    this.passed = this.awaitGap = false;
    this.routes = [];
  }

  row(t) {
    if (t === T_OK) return this.okrow;
    if (this.rm === null) {
      this.rm = [];
      for (let i = 1; i < NT; i++) this.rm.push(new Array(NR).fill(0));
    }
    return this.rm[t - 1];
  }

  closeBurst(end) {
    const n = this.brun;
    if (n >= this.bmin) {
      this.bursts++;
      this.breq += n + 1;
      if (n + 1 > this.blen) this.blen = n + 1;
      const d = end - this.bt0;
      if (d > this.bdur) this.bdur = d;
    }
    this.brun = 0;
  }

  add(r, sym, ts, newEdge) {
    this.m++;
    const k = this.m;
    const f = r.flags, st = r.status, w = r.waf, host = r.host, route = r.route;
    if (!this.ms && ts !== Math.trunc(ts)) this.ms = true;
    if (st === 0 || f & B_WAF_ONLY) this.stu++;
    if (r.ja4) this.ja4n++;
    const hs = this.hosts;
    if (hs.size < HOSTS_CAP) hs.add(host);
    const ref = r.referer_host;
    if (ref) {
      this.refn++;
      if (hs.has(lower(ref))) this.refself++;
    }
    if (this.routes.length < ROUTES_HEAD) this.routes.push(route);
    if (!this.psat && r.query_keys.length) {
      if (this.params === null) this.params = new Set();
      const ps = this.params;
      for (const q of r.query_keys) {
        const pk = route + "\u0000" + q;
        if (!ps.has(pk)) {
          if (ps.size < PARAMS_CAP) ps.add(pk);
          else { this.psat = true; break; }
        }
      }
    }
    const last = this.last;
    const late = last !== null && ts < last;
    let g = null;
    if (!late) {
      if (last !== null) {
        g = ts - last;
        const n = ++this.gn;
        const d = g - this.gmean;
        this.gmean += d / n;
        this.gm2 += d * (g - this.gmean);
        if (g === 0.0) this.zero++;
        if (g >= this.pause_s) {
          this.pn++;
          this.psum += g;
          this.act += this.pause_s;
        } else this.act += g;
        if (g >= this.idle_s) this.idle++;
        if (g > this.gmax) this.gmax = g;
        if (g < this.bgap) {
          if (this.brun === 0) this.bt0 = last;
          this.brun++;
        } else this.closeBurst(last);
      }
      this.last = ts;
      let tw = this.tw;
      tw.push(ts);
      let n = tw.length;
      const cap = this.cap;
      let h = this.h900;
      while (ts - tw[h] >= WIN_900) h++;
      let h6 = this.h60;
      if (h6 < h) h6 = h;
      while (ts - tw[h6] >= WIN_60) h6++;
      if (n - h > cap) { h = n - cap; this.s900 = true; }
      if (n - h6 > cap) { h6 = n - cap; this.s60 = true; }
      if (n - h > this.r900) this.r900 = n - h;
      if (n - h6 > this.r60) this.r60 = n - h6;
      if (h > COMPACT && h * 2 > n) {
        this.tw = tw = tw.slice(h);
        h6 -= h;
        h = 0;
      }
      this.h900 = h; this.h60 = h6;
      if (newEdge) {
        if (this.nw === null) this.nw = [];
        let nw = this.nw;
        nw.push(ts);
        n = nw.length;
        h = this.hn;
        while (ts - nw[h] >= WIN_60) h++;
        if (n - h > cap) { h = n - cap; this.snr = true; }
        if (n - h > this.nr60) this.nr60 = n - h;
        if (h > COMPACT && h * 2 > n) { this.nw = nw = nw.slice(h); h = 0; }
        this.hn = h;
      }
    }
    const lat = r.latency_ms;
    if (lat > 0 && lat <= LAT_MAX_MS) {
      this.latn++;
      if (!late) {
        if (this.heap === null) this.heap = new MinHeap();
        const h = this.heap;
        while (h.size && h.peek() <= ts) h.pop();
        if (h.size) this.cn++;
        if (h.size < this.ccap) h.push(ts + lat / 1000.0);
        else this.csat = true;
        if (h.size > this.cmax) this.cmax = h.size;
      }
    }
    const trig = triggerOf(sym, r);
    const fam = routeFamily(route);
    const dbl = !!(f & B_DOUBLE);
    const method = r.method, qk = r.query_keys;
    const pv = this.prev;
    if (pv !== null && pv[0] >= 0) {
      let rx;
      if (g !== null && g >= this.pause_s) rx = R_PAUSE;
      else if (host === pv[1] && route === pv[2]) {
        rx = method === pv[3] && sameKeys(qk, pv[4]) && dbl === pv[5] ? R_RETRY : R_MUTATE;
      } else if (host === pv[1] && fam === pv[6]) rx = R_SIBLING;
      else rx = R_JUMP;
      this.row(pv[0])[rx]++;
    }
    this.prev = [trig, host, route, method, qk, dbl, fam];
    let ring = this.ring;
    while (ring.length && k - ring[0][3] > this.rk) ring.shift();
    if (trig === T_OK) {
      if (ring.length) {
        const keep = [];
        for (const e of ring) {
          if (e[1] === host && e[2] === fam) {
            this.recov |= 1 << (e[0] - 1);
            this.recn++;
          } else keep.push(e);
        }
        this.ring = ring = keep;
      }
    } else if (trig > 0) {
      ring.push([trig, host, fam, k]);
      if (ring.length > this.rk) ring.shift();
    }
    if (this.lim < 0) {
      if (!late && (trig === T_Q || trig === T_CH || trig === T_B)) {
        this.lim = trig;
        this.lts = ts;
        this.r60b = this.tw.length - this.h60 - 1;
        this.awaitGap = true;
      }
    } else {
      this.nafter++;
      if (w && w.challenge === "pass") this.passed = true;
      if (!late) {
        if (this.awaitGap) {
          this.pa = g;
          this.awaitGap = false;
        }
        if (ts < this.lts + WIN_60) this.r60a++;
      }
    }
  }

  finish(stepHead) {
    if (this.last !== null) this.closeBurst(this.last);
    const pv = this.prev;
    if (pv !== null && pv[0] >= 0) this.row(pv[0])[R_STOP]++;
    let rm = null;
    if (this.rm !== null) {
      rm = [...this.okrow];
      for (const row of this.rm) rm.push(...row);
    }
    let lim = null;
    if (this.lim >= 0) {
      lim = { kind: LIMIT_KIND[this.lim], ts: this.lts, pause_after_s: this.pa, r60_before: this.r60b,
        r60_after: this.r60a, n_after: this.nafter, passed: this.passed };
    }
    let sig = null;
    if (this.m >= SEQ_MIN) {
      const txt = stepHead + "\n" + this.routes.join("\n");
      sig = hash32(txt, 0).toString(16).padStart(8, "0") + hash32(txt, 1).toString(16).padStart(8, "0");
    }
    return {
      v: XM_VERSION, m: this.m, res: this.ms ? "ms" : "1s",
      r60_max: this.r60, r60_sat: this.s60, r900_max: this.r900, r900_sat: this.s900,
      bursts: this.bursts, burst_req: this.breq, burst_len_max: this.blen, burst_dur_max: this.bdur,
      gap_n: this.gn, gap_mean: this.gmean, gap_m2: this.gm2, zero_gaps: this.zero, pauses: this.pn,
      pause_sum: this.psum, active_s: this.act, idle_n: this.idle, gap_max: this.gmax,
      lat_n: this.latn, conc_max: this.cmax, conc_n: this.cn, conc_sat: this.csat,
      new_routes_60_max: this.nr60, new_routes_sat: this.snr,
      params_n: this.params !== null ? this.params.size : 0, params_sat: this.psat,
      ref_n: this.refn, ref_self: this.refself, status_unknown: this.stu, ja4_n: this.ja4n,
      rm, recovered: this.recov, recover_n: this.recn, abandon: pv !== null && pv[0] > 0,
      limit: lim, seq_sig: sig,
    };
  }
}

// ------------------------------------------------------------------------------ derived

const r_ = (x, n) => pyRound(x, n);
const popcount = (x) => { let n = 0; while (x) { n += x & 1; x >>>= 1; } return n; };
const sumArr = (a) => { let s = 0; for (const x of a) s += x; return s; };

/** xmetrics.reaction_stats: rca_* from the 54-int matrix */
export function reactionStats(rm, cfg) {
  const out = { rca_n: 0, rca_dep: new Map(), rca_fixed: new Map(), rca_dep_max: null, rca_classes: 0, rca_branching: 0 };
  if (rm === null || rm === undefined) return out;
  const rows = [];
  for (let i = 0; i < NT; i++) rows.push(rm.slice(i * NR, (i + 1) * NR));
  const ok = rows[T_OK];
  const nOk = sumArr(ok);
  const mn = Math.max(1, Math.trunc(cfg.rca_min));
  const dmin = Number(cfg.rca_dep_min);
  const dom = new Set();
  let best = null, classes = 0, rcaN = 0;
  for (let t = 1; t < NT; t++) {
    const row = rows[t];
    const nT = sumArr(row);
    rcaN += nT;
    if (nT < mn) continue;
    const mx = Math.max(...row);
    out.rca_fixed.set(TRIGGERS[t], r_(mx / nT, 3));
    if (nOk < mn) continue;
    let num = 0;
    for (let r = 0; r < NR; r++) num += Math.abs(row[r] * nOk - ok[r] * nT);
    const v = num / (2 * nT * nOk);
    out.rca_dep.set(TRIGGERS[t], r_(v, 3));
    if (best === null || v > best) best = v;
    if (v >= dmin) {
      classes++;
      dom.add(row.indexOf(mx));
    }
  }
  out.rca_n = rcaN;
  out.rca_dep_max = best !== null ? r_(best, 3) : null;
  out.rca_classes = classes;
  out.rca_branching = dom.size;
  return out;
}

/** xmetrics.post_limit */
export function postLimit(lim, rm) {
  if (lim === null || lim === undefined) return null;
  if (lim.n_after <= 1) return "abandon";
  if (lim.passed) return "pass";
  const pa = lim.pause_after_s;
  if (pa !== null && pa !== undefined && pa >= 60.0) return "pause";
  if (lim.n_after >= 5 && lim.r60_after * 2 <= lim.r60_before) return "slow";
  if (rm !== null && rm !== undefined) {
    const tot = new Array(NR).fill(0);
    for (const t of [T_Q, T_CH, T_B]) for (let r = 0; r < NR; r++) tot[r] += rm[t * NR + r];
    const mx = Math.max(...tot);
    const i = tot.indexOf(mx);
    if (mx > 0 && (i === R_RETRY || i === R_MUTATE)) return "persist";
  }
  return "continue";
}

const entries = (m) => (m instanceof Map ? [...m] : Object.entries(m || {}));
const keysOf = (m) => (m instanceof Map ? [...m.keys()] : Object.keys(m || {}));

function uaBrowser(agg) {
  let best = "", bn = -1;
  for (const [f, n] of entries(agg.ua_families).sort((a, b) => cmpStr(a[0], b[0]))) {
    if (n > bn) { best = f; bn = n; }
  }
  return BROWSERS.has(best);
}

/** xmetrics.metrics: the public C.* values (a Map in Python's key order), or null */
export function metrics(agg, cfg) {
  const x = agg.xm;
  if (!x) return null;
  const m = x.m;
  const dur = agg.end - agg.start;
  const o = new Map();
  o.set("res", x.res);
  o.set("active_requests", m);
  o.set("r60_max", x.r60_max);
  o.set("r60_sat", x.r60_sat);
  o.set("r900_max", x.r900_max);
  o.set("r900_sat", x.r900_sat);
  const rpm = 60.0 * m / (dur > 60.0 ? dur : 60.0);
  o.set("rpm_mean", r_(rpm, 2));
  o.set("peak_avg", dur >= 300.0 ? r_(x.r60_max / (rpm > 1.0 ? rpm : 1.0), 2) : null);
  o.set("bursts", x.bursts);
  o.set("burst_len_max", x.burst_len_max);
  o.set("burst_dur_max", r_(x.burst_dur_max, 3));
  o.set("burst_share", m ? r_(x.burst_req / m, 3) : null);
  const gn = x.gap_n, mean = x.gap_mean;
  o.set("gap_n", gn);
  o.set("gap_mean", gn ? r_(mean, 3) : null);
  o.set("gap_cv", gn >= Math.trunc(cfg.cv_min_gaps) && mean > 0.0 ? r_(Math.sqrt(x.gap_m2 / gn) / mean, 3) : null);
  o.set("zero_gap_share", gn ? r_(x.zero_gaps / gn, 3) : null);
  o.set("pauses", x.pauses);
  o.set("pause_share", dur > 0.0 ? r_(x.pause_sum / dur, 3) : null);
  const latCov = m ? r_(x.lat_n / m, 3) : 0.0;
  o.set("lat_cov", latCov);
  const measured = latCov >= 0.8;
  o.set("conc_max", measured ? x.conc_max : null);
  o.set("conc_share", measured && x.lat_n ? r_(x.conc_n / x.lat_n, 3) : null);
  o.set("conc_sat", measured ? x.conc_sat : null);
  o.set("conc_coarse", measured && x.res === "1s");
  const act = x.active_s;
  o.set("active_s", r_(act, 3));
  o.set("idle_n", x.idle_n);
  o.set("idle_max_s", gn ? r_(x.gap_max, 3) : null);
  let perMin = act / 60.0;
  if (perMin < 1.0) perMin = 1.0;
  const dr = agg.distinct_routes;
  o.set("new_routes_60_max", x.new_routes_60_max);
  o.set("new_routes_sat", x.new_routes_sat);
  o.set("disc_rate", r_(dr / perMin, 2));
  o.set("params_n", x.params_n);
  o.set("params_sat", x.params_sat);
  o.set("params_rate", r_(x.params_n / perMin, 2));
  o.set("selectivity", m ? r_(dr / m, 3) : null);
  o.set("ref_self_share", m ? r_(x.ref_self / m, 3) : null);
  o.set("ref_none_share", m ? r_((m - x.ref_n) / m, 3) : null);
  o.set("seq_sig", x.seq_sig);
  o.set("payload_kinds", keysOf(agg.payloads).filter((k) => k !== "(other)").length);
  const rules = keysOf(agg.waf_rules).filter((k) => k !== "(other)");
  o.set("waf_rule_n", rules.length);
  o.set("waf_family_n", new Set(rules.map((r) => { const i = r.indexOf("/"); return i >= 0 ? r.slice(0, i) : r; })).size);
  const rs = reactionStats(x.rm, cfg);
  o.set("rca_n", rs.rca_n);
  o.set("rca_dep_max", rs.rca_dep_max);
  o.set("rca_classes", rs.rca_classes);
  o.set("rca_branching", rs.rca_branching);
  o.set("rca_dep", rs.rca_dep);
  o.set("rca_fixed", rs.rca_fixed);
  o.set("rca_matrix", x.rm !== null && x.rm !== undefined ? [...x.rm] : null);
  o.set("recover_n", x.recover_n);
  o.set("recover_classes", popcount(x.recovered));
  const rec = [];
  for (let t = 0; t < NT - 1; t++) if ((x.recovered >> t) & 1) rec.push(TRIGGERS[t + 1]);
  o.set("recovered", rec);
  o.set("abandon_after_fail", x.abandon);
  const lim = x.limit;
  o.set("limit_kind", lim ? lim.kind : null);
  o.set("pause_after_s", lim && lim.pause_after_s !== null && lim.pause_after_s !== undefined ? r_(lim.pause_after_s, 3) : null);
  o.set("r60_before", lim ? lim.r60_before : null);
  o.set("r60_after", lim ? lim.r60_after : null);
  o.set("post_limit", postLimit(lim, x.rm));
  const d404 = agg.distinct_404_routes;
  o.set("nf_share", dr ? r_(d404 / dr, 3) : null);
  const n = agg.requests;
  o.set("static_share", n ? r_(agg.static_requests / n, 3) : null);
  const browser = uaBrowser(agg);
  o.set("ua_browser", browser);
  o.set("browser_inconsistent", browser && n >= 20 && (agg.static_requests === 0 ||
    (m > 0 && (m - x.ref_n) * 10 >= 9 * m) || agg.http10_browser > 0 || agg.old_tls > 0));
  o.set("accounts_n", keysOf(agg.peers).filter((p) => p.startsWith("key:") || p.startsWith("user:")).length);
  o.set("status_unknown_share", m ? r_(x.status_unknown / m, 3) : null);
  o.set("ja4_share", m ? r_(x.ja4_n / m, 3) : null);
  return o;
}

export const METRIC_SUMMARY_KEYS = ["res", "r60_max", "r900_max", "peak_avg", "bursts", "gap_cv", "conc_max",
  "conc_share", "disc_rate", "params_n", "rca_dep_max", "rca_classes", "rca_branching", "recover_classes",
  "post_limit", "ref_self_share", "known_route_share", "targeting", "rca_matrix"];

/** xmetrics.targeting */
export function targeting(known, distinct, nfShare) {
  if (known === null || known === undefined || distinct <= 0) return null;
  const ks = known / distinct;
  const nf = nfShare !== null && nfShare !== undefined ? nfShare : 0.0;
  if (ks >= 0.6 && nf <= 0.2 && distinct >= 10) return "app_specific";
  if (nf >= 0.5 && ks <= 0.2) return "generic";
  return "mixed";
}

const get = (m, k) => (m instanceof Map ? m.get(k) : m[k]);

/** xmetrics.completeness: tc, res, missing, cap of one session (met: metrics() or features) */
export function completeness(met, front, ctx) {
  if (met === null || met === undefined) return new Map([["tc", null], ["res", null], ["missing", ["older_aggregate"]], ["cap", null]]);
  const su = get(met, "status_unknown_share"), js = get(met, "ja4_share");
  const avail = {
    ms_ts: get(met, "res") === "ms",
    status: su !== null && su !== undefined && su <= 0.5,
    latency: get(met, "lat_cov") >= 0.8,
    referer: !!ctx.referer, waf: !!ctx.waf, bot_manager: !!ctx.bot,
    ja4: js !== null && js !== undefined && js >= 0.5,
    baseline: !!get(met, "baseline_ready"),
  };
  let tot = 0, got = 0;
  const missing = [];
  for (const [name, w] of TC_INPUTS) {
    if (!front && TC_FRONT.has(name)) continue;
    tot += w;
    if (avail[name]) got += w;
    else missing.push(name);
  }
  const tc = tot ? r_(got / tot, 2) : 0.0;
  const cap = tc < 0.4 ? "low" : tc < 0.7 ? "medium" : null;
  return new Map([["tc", tc], ["res", get(met, "res")], ["missing", missing], ["cap", cap]]);
}

const has = (m, k) => (m instanceof Map ? m.has(k) : Object.hasOwn(m, k));

/** xmetrics.is_front */
export function isFront(features) {
  const cats = get(features, "categories") || {};
  return has(cats, "afd") || has(cats, "waf");
}

/** xmetrics.run_context (parseStats and sources: Maps or objects) */
export function runContext(parseStats, sources) {
  // WAF records joined to Front Door requests count under afd in sources: read the parse counter too
  return { referer: !!get(parseStats, "f_referer"), waf: !!(get(parseStats, "waf") || get(sources, "waf")),
           bot: !!get(parseStats, "f_bot") };
}

/** xmetrics.classification_block */
export function classificationBlock(features, ctx) {
  const met = has(features, "res") ? features : null;
  let mets = null;
  if (met !== null) {
    mets = new Map();
    for (const k of METRIC_SUMMARY_KEYS) if (has(features, k)) mets.set(k, get(features, k));
  }
  return new Map([["version", CLASSIFY_VERSION], ["metrics", mets], ["completeness", completeness(met, isFront(features), ctx)]]);
}

/** xmetrics.report_block */
export function reportBlock(parseStats) {
  return new Map([["version", CLASSIFY_VERSION], ["telemetry", telemetry(parseStats)]]);
}

/** xmetrics.telemetry: report.classify.telemetry from parse_stats (a Map or object) */
export function telemetry(parseStats) {
  const g = (k) => Number(get(parseStats, k) || 0);
  const n = g("f_requests");
  const fields = new Map();
  for (const [name, key] of FIELD_COUNTERS) {
    const c = g(key);
    if (name === "status") fields.set(name, n ? r_((n - c) / n, 3) : null);
    else fields.set(name, n ? r_(c / n, 3) : null);
  }
  const rec = [];
  if (n && !g("f_ja4")) rec.push("enable JA4 logging on Front Door Premium");
  rec.push("log a pseudonymous app session id");
  return new Map([["requests", n], ["fields", fields],
    ["not_measurable", NOT_MEASURABLE.map(([id, why]) => new Map([["id", id], ["why", why]]))],
    ["not_measurable_yet", NOT_MEASURABLE_YET.map(([id, why]) => new Map([["id", id], ["why", why]]))],
    ["recommend", rec]]);
}
