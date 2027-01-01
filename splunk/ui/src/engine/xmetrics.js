// xmetrics.py: execution metrics of a session (DESIGN.md 13.14, classification metrics C.1-C.13).
// XAcc rides in every SessionAcc next to MotifAcc and sees each active (non-static) request once,
// in sessionizer order: two sliding rate windows and a new-route window (deques capped at
// rate_deque_cap, then saturated), a min-heap of in-flight end times (capped at conc_cap),
// Welford's mean/M2 of the gaps, the 9 x 6 reaction matrix (failure rows allocated on the first
// failure), a recovery ring, the first limit event, and small capped sets. finish() writes
// SessionAgg.xm; metrics() derives the public values; completeness() gives tc.
// Integer counters first; floats only with + - * / and sqrt, in the Python order, rounded with
// pyRound. No log, exp or fractional pow.

import { BROWSERS, FRONT_CATS, STEP_SYMBOLS } from "./config.js";
import { FLAG_BIT, PAYLOAD_MASK, routeFamily, qpolNames } from "./route.js";
import { hash32, hash32Raw } from "./hash.js";
import { ATTACK_GROUPS } from "./waf.js";
import { evaluate as reactEvaluate } from "./react.js";
import { sessionBlock } from "./traffic.js";
import { pyRound } from "./pyfmt.js";
import { cmpStr, lower } from "./pystr.js";
import GEN_TABLES from "./generated/tables.json" with { type: "json" };
const TRAFFIC = GEN_TABLES.traffic;

export const XM_VERSION = 3;          // 3: xm.traffic (design 0.1.7 sections 4, 5); 2 still reads
export const CLASSIFY_VERSION = 2;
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
const B_WRITE = FLAG_BIT.write;
export const PARAMS_CAP = 256, HOSTS_CAP = 64, ROUTES_HEAD = 8, SEQ_MIN = 10;
const WIN_60 = 60.0, WIN_900 = 900.0;

export const NOT_MEASURABLE = [
  ["payload_contents", "bodies and query values redacted at parse time; only a "
    + "non-reversible shape hash of the query is kept for comparison"],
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
  ["ja4", "f_ja4"], ["ua", "f_ua"], ["status", "f_status0"], ["bot", "f_bot"],
  ["payload_shape", "f_pshape"], ["preredacted", "f_q_preredacted"]];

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
  if (r.pshape) inc(stats, "f_pshape");
  const cat = r.category;
  if (cat === "agw" || cat === "agwf") {
    // Application Gateway logs whole seconds (design 0.1.7 section 3.7)
    inc(stats, "f_agw");
    if (r.ts !== Math.trunc(r.ts)) inc(stats, "f_ms_ts_agw");
  }
}

const COMPACT = 1024;   // a window list drops its expired head once it is this long

// ---------------------------------------------------------------- reaction to failures (30)
// xmetrics.RAcc (DESIGN.md 30; design 2.3-2.4 with review R3, R5, R9-R13): the pause after a
// failure, the rephrasing after a WAF block and the request that follows a request-shape error,
// in fixed, bounded state allocated on the first failure. Only integers, the parser's class-string
// hashes (pshape, penc), route and host strings and query-key arrays by reference: never a value.
export const REACT_SAMPLES = 32, REACT_SHAPES = 32, REACT_ROUTES = 8, REACT_FOLLOW_RING = 8;
export const REACT_BINS = [0.25, 0.5, 1.0, 2.0, 4.0, 7.0, 10.0, 20.0, 60.0];
export const NBINS = REACT_BINS.length + 1;
export const REACT_SHAPE_ERR = new Set([400, 405, 411, 412, 415, 422]);
export const POOLS = ["block", "error"];
const SHAPE_SAT = 255;

/** xmetrics.react_bin */
export function reactBin(x) {
  if (x < 0.25) return 0;
  if (x < 0.5) return 1;
  if (x < 1.0) return 2;
  if (x < 2.0) return 3;
  if (x < 4.0) return 4;
  if (x < 7.0) return 5;
  if (x <= 10.0) return 6;
  if (x < 20.0) return 7;
  if (x < 60.0) return 8;
  return 9;
}

function quantiles(samp, m) {
  const srt = Float64Array.from(samp.subarray ? samp.subarray(0, m) : samp).sort();
  if (!m) return { median_s: null, p10_s: null, p90_s: null };
  return { median_s: m % 2 ? srt[m >> 1] : (srt[(m >> 1) - 1] + srt[m >> 1]) / 2,
    p10_s: srt[Math.floor(0.1 * (m - 1))], p90_s: srt[Math.ceil(0.9 * (m - 1))] };
}

/** xmetrics._Pool: reactions to one failure pool */
class Pool {
  constructor() {
    this.n = this.overlap = this.retry_x = this.no_lat = this.lat_ambig = this.coarse = 0;
    this.hist = new Uint32Array(NBINS);
    this.wmean = this.wm2 = 0.0;
    this.samp = new Float64Array(REACT_SAMPLES);
    this.ns = 0;
  }

  add(x, nolat, ambig, coarse) {
    const n = ++this.n;
    this.hist[reactBin(x)]++;
    const d = x - this.wmean;
    this.wmean += d / n;
    this.wm2 += d * (x - this.wmean);
    if (this.ns < REACT_SAMPLES) this.samp[this.ns++] = x;
    if (nolat) this.no_lat++;
    if (ambig) this.lat_ambig++;
    if (coarse) this.coarse++;
  }

  out() {
    const q = quantiles(this.samp, this.ns);
    return { n: this.n, hist: [...this.hist], wmean: this.wmean, wm2: this.wm2, median_s: q.median_s,
      p10_s: q.p10_s, p90_s: q.p90_s, overlap: this.overlap, retry_x: this.retry_x, no_lat: this.no_lat,
      lat_ambig: this.lat_ambig, coarse: this.coarse };
  }
}

/** xmetrics.RAcc: bounded reaction state of one session (allocated on its first failure) */
export class RAcc {
  constructor() {
    this.pools = [new Pool(), new Pool()];
    // backoff chain: [host, route, failures, last ts, first gap, prev gap, ratio run,
    // non-decreasing, shape of the first, same shape]
    this.bk = null;
    this.backoff = false;
    this.sh = new Uint32Array(REACT_SHAPES);
    this.shr = new Uint8Array(REACT_SHAPES);
    this.ring = new Uint32Array(REACT_ROUTES);
    this.nring = 0;
    this.rp_routes = [];
    this.rs_routes = [];
    this.shapes_sat = false;
    this.after_block = this.rephrased = this.reencoded = this.identical = 0;
    this.repeated = this.replayed = this.switched = this.noshape = 0;
    this.rule_shift = this.waf_pairs = 0;
    // follow ring: [route, query keys (the request's own array), method, ts, write-no-query]
    this.fr = [];
    this.shape_errors = this.revisited = this.follows = this.new_max = 0;
    this.body_only = this.follow_unknown = 0;
    this.tied = 0;
  }

  routeSlot(rh) {
    const ring = this.ring;
    for (let i = 0; i < this.nring; i++) if (ring[i] === rh) return i;
    if (this.nring < REACT_ROUTES) {
      ring[this.nring++] = rh;
      return this.nring - 1;
    }
    return SHAPE_SAT;
  }

  /** the route slot a shape (or rule-set) hash was first seen on; -1 when unseen */
  seen(h) {
    const sh = this.sh;
    let i = h & (REACT_SHAPES - 1);
    for (let k = 0; k < REACT_SHAPES; k++) {
      const v = sh[i];
      if (v === 0) return -1;
      if (v === h) return this.shr[i];
      i = (i + 1) & (REACT_SHAPES - 1);
    }
    return -1;
  }

  remember(h, slot) {
    const sh = this.sh;
    let i = h & (REACT_SHAPES - 1);
    for (let k = 0; k < REACT_SHAPES; k++) {
      const v = sh[i];
      if (v === h) return;
      if (v === 0) {
        sh[i] = h;
        this.shr[i] = slot;
        return;
      }
      i = (i + 1) & (REACT_SHAPES - 1);
    }
    this.shapes_sat = true;
  }

  out() {
    const [a, b] = this.pools;
    const both = new Float64Array(a.ns + b.ns);
    both.set(a.samp.subarray(0, a.ns), 0);
    both.set(b.samp.subarray(0, b.ns), a.ns);
    return {
      pools: { block: a.out(), error: b.out() }, both: quantiles(both, both.length),
      backoff: this.backoff,
      rp: { after_block: this.after_block, rephrased: this.rephrased, routes: this.rp_routes.length,
        reencoded: this.reencoded, identical: this.identical, repeated: this.repeated,
        replayed: this.replayed, switched: this.switched, noshape: this.noshape,
        rule_shift: this.rule_shift, rule_shift_routes: this.rs_routes.length, waf_pairs: this.waf_pairs,
        shapes_sat: this.shapes_sat },
      fw: { shape_errors: this.shape_errors, revisited: this.revisited, follows: this.follows,
        new_max: this.new_max, body_only: this.body_only, follow_unknown: this.follow_unknown },
      tied: this.tied,
    };
  }
}

// ------------------------------------------------- traffic features (design 0.1.7 sections 4-5)
// Descriptive per-session state, fixed-size and lazily allocated (review R38): TAcc on the first
// of a second distinct user agent, a repeated parameter name or an APIM header set; SAcc on the
// first attack request with a payload shape (R21). Integers, hashes and parameter names only.
export const UA_SLOTS = TRAFFIC.ua_slots, UA_RING = TRAFFIC.ua_ring, HPP_NAMES = TRAFFIC.hpp_names;
export const HSETS = TRAFFIC.hsets, PV_SHAPES = TRAFFIC.pv_shapes, PV_FAMS = TRAFFIC.pv_fams;
export const PV_BINS = TRAFFIC.pv_bins, PV_KMV = TRAFFIC.pv_kmv;
const U16 = 65535;
const HP_LOGGED = 1 << 15, HP_AL = 1 << 1, HP_SF = 1 << 5;

/** xmetrics.ua_hash: hash32(ua, 7), the empty UA 1 */
export const uaHash = (ua) => (ua ? hash32(ua, 7) || 1 : 1);

/** Two requests in the same whole second (review R31) */
export const tiedTs = (a, b) => a === b && a === Math.trunc(a);

export class TAcc {
  constructor() {
    this.uh = new Uint32Array(UA_SLOTS);
    this.uc = new Uint16Array(UA_SLOTS);
    this.uf = new Uint32Array(UA_SLOTS);
    this.un = 0;
    this.over = 0;
    this.rt = new Float64Array(UA_RING);
    this.rh = new Uint32Array(UA_RING);
    this.ri = this.rn = 0;
    this.win = 1;
    this.sw = 0;
    this.hpp = this.hconf = this.hrep = 0;
    this.hnames = null;
    this.hs = [];
    this.hsc = [];
    this.hs_over = 0;
  }

  uaAdd(h, ts, n = 1) {
    const uh = this.uh;
    for (let i = 0; i < this.un; i++) {
      if (uh[i] === h) {
        const c = this.uc[i] + n;
        this.uc[i] = c < U16 ? c : U16;
        return false;
      }
    }
    if (this.un < UA_SLOTS) {
      const i = this.un;
      uh[i] = h;
      this.uc[i] = n < U16 ? n : U16;
      this.uf[i] = ts > 0 ? Math.trunc(ts) : 0;
      this.un++;
    } else this.over = this.over + n < U16 ? this.over + n : U16;
    return true;
  }

  ring(h, ts, changed, window) {
    const i = this.ri;
    this.rt[i] = ts;
    this.rh[i] = h;
    this.ri = (i + 1) % UA_RING;
    if (this.rn < UA_RING) this.rn++;
    if (changed) {
      const seen = new Set();
      const rt = this.rt, rh = this.rh;
      for (let j = 0; j < this.rn; j++) if (ts - rt[j] < window && rt[j] <= ts) seen.add(rh[j]);
      if (seen.size > this.win) this.win = seen.size;
    }
  }

  out() {
    const tab = [];
    for (let i = 0; i < this.un; i++) tab.push([this.uh[i], this.uc[i], this.uf[i]]);
    const hn = this.hnames || new Map();
    return { tab, over: this.over, win: this.win, sw: this.sw, hpp: [this.hpp, this.hconf, this.hrep],
      hpp_names: [...hn.entries()].sort((a, b) => cmpStr(a[0], b[0]) || a[1] - b[1]),
      hs: this.hs.map((h, i) => [h, this.hsc[i]]), hs_over: this.hs_over };
  }
}

function bisectLeft(a, x) {
  let lo = 0, hi = a.length;
  while (lo < hi) {
    const m = (lo + hi) >> 1;
    if (a[m] < x) lo = m + 1; else hi = m;
  }
  return lo;
}

export class SAcc {
  constructor() {
    this.n = 0;
    this.sh = new Uint32Array(PV_SHAPES);
    this.shc = new Uint16Array(PV_SHAPES);
    this.shf = new Uint8Array(PV_SHAPES);
    this.ns = 0;
    this.over = 0;
    this.fams = [];
    this.famc = new Uint32Array(PV_FAMS);
    this.fam_over = 0;
    this.hq = new Uint32Array(PV_BINS);
    this.nq = this.qs = this.qq = this.rs = 0;
    this.react = this.tied = 0;
    this.kmv = [];
  }

  famSlot(fam) {
    const fl = this.fams;
    for (let i = 0; i < fl.length; i++) if (fl[i] === fam) return i;
    if (fl.length < PV_FAMS) { fl.push(fam); return fl.length - 1; }
    return -1;
  }

  seen(h) {
    const sh = this.sh;
    for (let i = 0; i < this.ns; i++) if (sh[i] === h) return i;
    return -1;
  }

  add(ps, pst, fam, afterFail, tied) {
    this.n++;
    const fi = this.famSlot(fam);
    if (fi >= 0) this.famc[fi]++;
    else this.fam_over++;
    const km = this.kmv;
    const j = bisectLeft(km, ps);
    if (j === km.length || km[j] !== ps) {
      if (km.length < PV_KMV) km.splice(j, 0, ps);
      else if (ps < km[km.length - 1]) { km.splice(j, 0, ps); km.pop(); }
    }
    let i = this.seen(ps);
    if (afterFail) {
      if (tied) this.tied++;
      else if (i < 0) this.react++;
    }
    if (i < 0) {
      if (this.ns < PV_SHAPES) {
        i = this.ns;
        this.sh[i] = ps;
        this.ns++;
      } else this.over++;
    }
    if (i >= 0) {
      const c = this.shc[i] + 1;
      this.shc[i] = c < U16 ? c : U16;
      if (fi >= 0) this.shf[i] |= 1 << fi;
    }
    if (pst) {
      const q = pst & 255;
      const b = q >> 5;
      this.hq[b < PV_BINS ? b : PV_BINS - 1]++;
      this.nq++;
      this.qs += q;
      this.qq += q * q;
      this.rs += (pst >> 8) & 255;
    }
  }

  out() {
    let top = 0;
    for (let i = 0; i < this.ns; i++) if (this.shc[i] > top) top = this.shc[i];
    const fc = Array.from(this.famc.subarray(0, this.fams.length)).sort((a, b) => b - a);
    let sweep = 0;
    for (let i = 0; i < this.ns; i++) {
      const m = this.shf[i];
      if (m & (m - 1)) sweep++;
    }
    let d = this.ns;
    if (this.over && this.kmv.length >= PV_KMV) {
      const est = Math.floor((PV_KMV - 1) * 4294967296.0 / this.kmv[this.kmv.length - 1]);
      d = est > d ? est : d + 1;
    } else if (this.over) d = this.kmv.length;
    return { n: this.n, distinct: this.ns, distinct_est: d, top, over: this.over,
      hq: Array.from(this.hq), nq: this.nq, q_sum: this.qs, q_sq: this.qq, rep_sum: this.rs,
      routes: this.fams.length + (this.fam_over ? 1 : 0), focus: (fc[0] || 0) + (fc[1] || 0),
      sweep, react: this.react, tied: this.tied };
  }
}

const attackGroups = (w) => (w && w.groups && w.groups.length ? w.groups.filter((g) => ATTACK_GROUPS.has(g)) : []);
const rulesHash = (w) => (w && w.rules && w.rules.length ? hash32Raw(w.rules.join("|"), 2) || 1 : 0);
const disjointArr = (a, b) => !a.some((x) => b.includes(x));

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
    // reaction to failures (DESIGN.md 30): the RAcc on the first failure or attack request, the
    // histogram of reactions to 2xx/3xx, parameter additions after a 2xx/3xx, and the previous
    // request's end time, latency, start, shape hashes, status, flags and WAF view
    this.rx = null;
    this.okh = null;
    this.okev = this.oknn = this.prered = 0;
    this.pend = this.pts = this.plat = 0.0;
    this.ppe = this.pps = this.pst = this.pfl = this.pwr = 0;
    this.pwm = false;
    this.pag = [];
    this.rkLat = Number(cfg.react_lat_ambig_s) * 1000.0;
    this.rkWin = Number(cfg.react_rephrase_window_s);
    this.rkFwin = Number(cfg.react_follow_window_s);
    this.rkNew = Math.trunc(cfg.react_follow_new_max);
    this.rkLo = Number(cfg.react_backoff_lo);
    this.rkHi = Number(cfg.react_backoff_hi);
    this.rkApim = new Set((cfg.react_apim_validation || []).map((x) => lower(x)));
    // traffic features (design 0.1.7): the first UA (hash, requests, first second), the previous
    // request's UA and time, header presence OR / AND, browser requests without logged
    // accept-language / sec-fetch-site, the lazy TAcc and SAcc, the UA window
    this.u0 = this.u0n = this.uph = this.tn = this.bal = this.bsf = 0;
    this.u0t = this.upt = 0.0;
    this.hpo = 0;
    this.hpa = -1;
    this.tr = null;
    this.sa = null;
    this.uwin = Number(cfg.ua_window_s);
  }

  tacc() {
    let t = this.tr;
    if (t === null) {
      t = this.tr = new TAcc();
      if (this.u0n) {
        t.uaAdd(this.u0, this.u0t, this.u0n);
        t.ring(this.u0, this.upt, false, this.uwin);
      }
    }
    return t;
  }

  /** xmetrics.XAcc.tadd: the traffic features of one request (every request, static too) */
  tadd(r, ts) {
    this.tn++;
    const h = uaHash(r.ua);
    let t = this.tr;
    let changed = false;
    if (t === null) {
      if (this.u0n === 0) { this.u0 = h; this.u0n = 1; this.u0t = ts; }
      else if (h === this.u0) this.u0n++;
      else t = this.tacc();
    }
    if (t !== null) {
      changed = h !== this.uph && this.tn > 1;
      t.uaAdd(h, ts);
      t.ring(h, ts, changed, this.uwin);
      if (changed && !tiedTs(ts, this.upt)) t.sw++;
    }
    this.uph = h;
    this.upt = ts;
    const hp = r.hpres;
    this.hpo |= hp;
    this.hpa = this.hpa < 0 ? hp : this.hpa & hp;
    if (hp & HP_LOGGED && BROWSERS.has(r.ua_family)) {
      if (!(hp & HP_AL)) this.bal++;
      if (!(hp & HP_SF)) this.bsf++;
    }
    const qp = r.qpol;
    if (qp) {
      t = this.tacc();
      t.hpp++;
      if ((qp >> 4) & 15) t.hconf++;
      const rp = (qp >> 8) & 255;
      if (rp > t.hrep) t.hrep = rp;
      let hn = t.hnames;
      if (hn === null) hn = t.hnames = new Map();
      for (const k of qpolNames(qp, r.query_keys)) {
        if (hn.has(k)) hn.set(k, hn.get(k) + 1);
        else if (hn.size < HPP_NAMES) hn.set(k, 1);
      }
    }
    const hs = r.hset;
    if (hs) {
      t = this.tacc();
      const i = t.hs.indexOf(hs);
      if (i >= 0) t.hsc[i]++;
      else if (t.hs.length < HSETS) { t.hs.push(hs); t.hsc.push(1); }
      else t.hs_over++;
    }
  }

  trafficOut() {
    const t = this.tr;
    let out;
    if (t !== null) out = t.out();
    else {
      out = { tab: this.u0n ? [[this.u0, Math.min(this.u0n, U16), Math.trunc(this.u0t)]] : [],
        over: 0, win: this.u0n ? 1 : 0, sw: 0, hpp: [0, 0, 0], hpp_names: [], hs: [], hs_over: 0 };
    }
    out.n = this.tn;
    out.hp_or = this.hpo;
    out.hp_and = this.hpa >= 0 ? this.hpa : 0;
    out.bcm = [this.bal, this.bsf];
    out.pv = this.sa !== null ? this.sa.out() : null;
    out.prered = this.prered;
    return out;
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
    let newn = 0;               // query-key names new on this route (-1: unknown, saturated)
    if (r.query_keys.length) {
      if (this.psat) newn = -1;
      else {
        if (this.params === null) this.params = new Set();
        const ps = this.params;
        for (const q of r.query_keys) {
          const pk = route + "\u0000" + q;
          if (!ps.has(pk)) {
            if (ps.size < PARAMS_CAP) { ps.add(pk); newn++; }
            else { this.psat = true; newn = -1; break; }
          }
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
    // reaction to failures (DESIGN.md 30)
    const t0 = pv !== null ? pv[0] : -2;
    if (qk.length && !r.pshape) this.prered++;     // a query without a shape: redacted before ingestion
    const latJ = lat > 0 && lat <= LAT_MAX_MS ? lat : 0.0;
    if (t0 === T_OK && !late) {
      const d = ts - this.pend;
      // an identical repeat after a success is polling, not a reaction; reactions to successes
      // count only once a failure has been reacted to (this.rm): the contrast compares the same
      // phase, not a fast crawl before the first failure
      if (d >= 0.0 && this.rm !== null && !(host === pv[1] && route === pv[2] && method === pv[3] && sameKeys(qk, pv[4])
          && dbl === pv[5] && r.pshape === this.pps)) {
        if (this.okh === null) this.okh = new Uint32Array(NBINS);
        this.okh[reactBin(d)]++;
      }
      if (newn > 0 && route === pv[2]) {
        this.okev++;
        if (newn >= 4 || this.okev >= 3) this.oknn++;
      }
    }
    let rxa = this.rx;
    if (rxa === null && (trig > 0 || f & PAYLOAD_MASK || (w && w.matched))) rxa = this.rx = new RAcc();
    if (rxa !== null) this.react(rxa, r, pv, t0, trig, ts, late, host, route, fam, method, qk, dbl, f, w, latJ, newn);
    // payload structure (S; design 0.1.7 section 5.2 with R21, R31): attack requests only
    if (f & PAYLOAD_MASK && r.pshape) {
      let sa = this.sa;
      if (sa === null) sa = this.sa = new SAcc();
      const ps_ = this.pst;
      sa.add(r.pshape, r.pstat, fam,
        t0 > -2 && !late && fam === pv[6] && ((ps_ >= 400 && ps_ < 500 && ps_ !== 404) || ps_ >= 500),
        tiedTs(ts, this.pts));
    }
    this.pts = ts;
    this.plat = latJ;
    this.pend = latJ ? ts + latJ / 1000.0 : ts;
    this.ppe = r.penc;
    this.pps = r.pshape;
    this.pst = r.status;
    this.pfl = f;
    this.pwm = !!(w && w.matched);
    this.pag = attackGroups(w);
    this.pwr = rulesHash(w);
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

  /** xmetrics.XAcc._react: the per-request reaction work (design 2.3 with review R3, R9-R12) */
  react(rx, r, pv, t0, trig, ts, late, host, route, fam, method, qk, dbl, f, w, latJ, newn) {
    const sameReq = pv !== null && host === pv[1] && route === pv[2] && method === pv[3]
      && sameKeys(qk, pv[4]) && dbl === pv[5];
    // (T) the pause after a failure of the block (WAF block, 403) or error (404 / other 4xx,
    // APIM key) pool; 401, failed logins, 429, 5xx and challenges are not pooled
    const pool = t0 === T_B || (t0 === T_D && this.pst === 403) ? 0 : t0 === T_N || t0 === T_K ? 1 : -1;
    if (pool >= 0 && !late) {
      const pl = rx.pools[pool];
      const d = ts - this.pend;
      if (d < 0.0) pl.overlap++;
      else if (sameReq && r.pshape === this.pps) pl.retry_x++;
      else {
        const lmax = latJ > this.plat ? latJ : this.plat;
        pl.add(d, this.plat === 0.0, lmax > this.rkLat, ts === Math.trunc(ts) && this.pts === Math.trunc(this.pts));
      }
    }
    // backoff: consecutive failures on one (host, route) with nothing in between
    const bk = rx.bk;
    if (trig > 0 && !late) {
      if (bk !== null && bk[0] === host && bk[1] === route) {
        const g = ts - bk[3];
        const n = ++bk[2];
        bk[3] = ts;
        if (n === 2) bk[4] = bk[5] = g;
        else {
          const gp = bk[5];
          if (gp > 0.0 && gp * this.rkLo <= g && g <= gp * this.rkHi) {
            bk[6]++;
            if (bk[6] >= 3) rx.backoff = true;
          } else bk[6] = 0;
          bk[7] = bk[7] && g >= gp;
          bk[9] = bk[9] && r.pshape === bk[8];
          if (bk[9] && bk[7] && bk[4] > 0.0 && g >= 4.0 * bk[4]) rx.backoff = true;
          bk[5] = g;
        }
      } else rx.bk = [host, route, 1, ts, 0.0, 0.0, 0, true, r.pshape, true];
    } else if (bk !== null) rx.bk = null;
    // (P) rephrasing after a WAF block: attack-to-attack pairs on the route family
    const ag = attackGroups(w);
    const attJ = !!(f & PAYLOAD_MASK) || (!!(f & B_WAF_ONLY) && ag.length > 0);
    let slot = -1, rh = 0;
    const tie = tiedTs(ts, this.pts);
    if (tie && (t0 === T_B || (t0 === T_D && this.pwm))) rx.tied++;     // review R31
    if ((t0 === T_B || (t0 === T_D && this.pwm)) && !late && !tie && host === pv[1] && fam === pv[6]
        && ts - this.pts <= this.rkWin) {
      const pf = this.pfl, pag = this.pag;
      const attI = !!(pf & PAYLOAD_MASK) || (!!(pf & B_WAF_ONLY) && pag.length > 0);
      const wrJ = rulesHash(w);
      if (pag.length && ag.length) {
        rx.waf_pairs++;
        if (wrJ !== this.pwr && !disjointArr(pag, ag)) {
          rx.rule_shift++;
          const h = hash32(route, 4);
          if (!rx.rs_routes.includes(h) && rx.rs_routes.length < REACT_ROUTES) rx.rs_routes.push(h);
        }
      }
      if (attI && attJ) {
        rx.after_block++;
        rh = hash32(route, 4);
        slot = rx.routeSlot(rh);
        const psi = this.pps, psj = r.pshape;
        if (psi === 0 || psj === 0) {
          // a rule set seen on another route, reached by a rule change: a replayed list
          const sl = wrJ && pag.length && ag.length && wrJ !== this.pwr ? rx.seen(wrJ) : -1;
          if (sl >= 0 && sl !== slot && sl !== SHAPE_SAT && slot !== SHAPE_SAT) rx.replayed++;
          else rx.noshape++;
        } else if (r.penc === this.ppe && psj === psi) rx.identical++;
        else if (psj === psi) rx.reencoded++;
        else {
          const ki = pf & PAYLOAD_MASK, kj = f & PAYLOAD_MASK;
          if (!((ki && kj) || (pag.length && ag.length))) rx.noshape++;
          else if (!(ki & kj) && disjointArr(pag, ag)) rx.switched++;
          else {
            const sl = rx.seen(psj);
            if (sl < 0) {
              if (rx.shapes_sat) rx.repeated++;
              else {
                rx.rephrased++;
                if (!rx.rp_routes.includes(rh) && rx.rp_routes.length < REACT_ROUTES) rx.rp_routes.push(rh);
              }
            } else if (sl !== slot && sl !== SHAPE_SAT && slot !== SHAPE_SAT) rx.replayed++;
            else rx.repeated++;
          }
        }
      }
    }
    if (attJ) {
      if (slot < 0) slot = rx.routeSlot(hash32(route, 4));
      if (r.pshape) rx.remember(r.pshape, slot);
      if (ag.length && w.rules && w.rules.length) rx.remember(hash32Raw(w.rules.join("|"), 2) || 1, slot);
    }
    // (F) the request after a request-shape error on the same route
    const fr = rx.fr;
    if (fr.length) {
      const win = this.rkFwin;
      while (fr.length && ts - fr[0][3] > win) fr.shift();
      for (let i = fr.length - 1; i >= 0; i--) {
        const e = fr[i];
        if (e[0] === route && tiedTs(ts, e[3])) {
          rx.tied++;        // review R31: a same-second pair is no reaction
          continue;
        }
        if (e[0] === route) {
          fr.splice(i, 1);
          rx.revisited++;
          const iq = e[1];
          const sup = !sameKeys(qk, iq) && iq.every((x) => qk.includes(x)) && method === e[2];
          if (sup && newn < 0) rx.follow_unknown++;
          else if (sup && newn >= 1 && newn <= this.rkNew) {
            rx.follows++;
            if (newn > rx.new_max) rx.new_max = newn;
          } else if (e[4]) rx.body_only++;
          break;
        }
      }
    }
    if (!(f & B_WAF_ONLY) && (REACT_SHAPE_ERR.has(r.status) || (r.error_source && this.rkApim.has(lower(r.error_source))))) {
      rx.shape_errors++;
      fr.push([route, qk, method, ts, !!(f & B_WRITE) && !qk.length]);
      if (fr.length > REACT_FOLLOW_RING) fr.shift();
    }
  }

  reactOut() {
    const rx = this.rx, okh = this.okh;
    if (rx === null && okh === null) return null;
    const out = rx !== null ? rx.out() : { pools: null, both: null, backoff: false, rp: null, fw: null };
    out.ok_hist = okh !== null ? [...okh] : new Array(NBINS).fill(0);
    out.ok_newnames = this.oknn;
    out.prered = this.prered;
    return out;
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
      limit: lim, seq_sig: sig, react: this.reactOut(), traffic: this.trafficOut(),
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

/** xmetrics.metrics: the public C.* values (a Map in Python's key order), or null. `react` is the
 * reaction-to-failures block (react.evaluate; DESIGN.md 30); `shared` marks a key / user identity
 * mixing many clients, `goodBot` a verified good bot (fingerprint). */
export function metrics(agg, cfg, { shared = false, goodBot = false } = {}) {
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
  // reaction to failures (DESIGN.md 30): the derived block only (no samples, no hashes)
  o.set("react", reactEvaluate(x, o, cfg, { kind: agg.kind, shared, goodBot, uaFamilies: agg.ua_families,
    ja4s: agg.ja4s, requests: agg.requests }));
  // traffic features (design 0.1.7 section 4): descriptive only, read by nothing that scores
  o.set("traffic", sessionBlock(x, cfg, { kind: agg.kind, goodBot, ja4s: agg.ja4s, ja4Share: o.get("ja4_share"),
    uaFamilies: agg.ua_families }));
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
  return FRONT_CATS.some((c) => has(cats, c));
}

/** xmetrics.run_context (parseStats and sources: Maps or objects) */
export function runContext(parseStats, sources) {
  // WAF records joined to Front Door requests count under afd in sources: read the parse counter too
  return { referer: !!get(parseStats, "f_referer"), waf: !!(get(parseStats, "waf") || get(sources, "waf") ||
    get(parseStats, "agwf") || get(sources, "agwf")),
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
    else if (name === "preredacted") fields.set(name, n ? r_(Math.min(c, n) / n, 3) : null);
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
