// motifs.py: sequences, timing, retries and stages of a session (DESIGN.md section 13.2).
// A MotifAcc rides in every SessionAcc: step symbols, collapsed runs, n-gram motifs in a
// Space-Saving summary (packed integers: (length, 13-bit elements); n <= 3 stays below 2^53),
// a gap histogram, adaptive retries per route, stage times, uploads and ASP.NET indicators.

import { APIM_KEY_ERRORS, APIM_TOKEN_ERRORS, STAGES, STEP_SYMBOLS } from "./config.js";
import { ASPNET_MASK, FLAG_BIT, PAYLOAD_MASK } from "./route.js";
import { SpaceSaving } from "./sketch.js";
import { lower, cmpStr, pyCmp, sortedBy } from "./pystr.js";
import { pyRound } from "./pyfmt.js";

export const SYM = Object.fromEntries(STEP_SYMBOLS.map((s, i) => [s, i]));
const [S_X, S_U, S_C, S_B, S_M, S_P, S_A, S_S, S_l, S_L, S_K, S_Q, S_E, S_N, S_D, S_W, S_I, S_R, S_F] =
  [..."XUCBMPASlLKQENDWIRF"].map((s) => SYM[s]);
export { S_F };
export const N_SYM = STEP_SYMBOLS.length;
const B_STATIC = FLAG_BIT.static, B_SECRET = FLAG_BIT.secret, B_LOGIN = FLAG_BIT.login;
const B_SCRIPT = FLAG_BIT.script, B_DOUBLE = FLAG_BIT.double_encoded, B_WAF_ONLY = FLAG_BIT.waf_only;
const B_VIEWSTATE = FLAG_BIT["aspnet:viewstate"];
const ASPNET_BITS = Object.keys(FLAG_BIT).filter((x) => x.startsWith("aspnet:")).map((f) => [FLAG_BIT[f], f.split(":")[1]]);
const READS = new Set(["GET", "HEAD", "OPTIONS"]);
const UPLOAD_METHODS = new Set(["POST", "PUT", "PATCH", "MKCOL"]);
const APIM_ERR = new Set([...APIM_KEY_ERRORS, ...APIM_TOKEN_ERRORS]);
const LOGIN_FAIL = new Set([400, 401, 403, 429]);
const LOGIN_OK = new Set([301, 302, 303]);
const FAILED = new Set([400, 401, 403, 405, 406, 415, 422, 429]);
const SHELL_KEYS = new Set(["cmd", "exec", "command", "c"]);
const METHODS = ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "PROPFIND", "MKCOL", "TRACE", "OTHER"];
const METHOD_BIT = Object.fromEntries(METHODS.map((m, i) => [m, 1 << i]));
export const STAGE_IDX = Object.fromEntries(STAGES.map((s, i) => [s, i]));
const R_RECON = 0, R_PROBE = 1, R_EXPLOIT = 2, R_POST = 3;
const STAGE = new Array(N_SYM).fill(-1);
for (const [s, st] of [["X", R_EXPLOIT], ["U", R_EXPLOIT], ["C", R_POST], ["B", R_PROBE], ["M", R_PROBE],
  ["P", R_PROBE], ["S", R_RECON], ["l", R_PROBE], ["K", R_PROBE], ["N", R_RECON], ["D", R_RECON]]) STAGE[SYM[s]] = st;
export const GAP_EDGES = [0.125, 0.25, 0.5, 1.0, 2.0, 4.0, 8.0, 15.0, 30.0, 60.0, 120.0, 300.0, 600.0, 1800.0, 7200.0];
export const GAP_BUCKETS = GAP_EDGES.length + 1;
export const HEAD_LEN = 24, UPLOADS_MAX = 8, VARIANTS_MAX = 64, ROUTE_MOTIF_TOP = 4;
export const ASPNET_ROUTES_CAP = 4096, ORIGINS_MAX = 8;
const ELEM = 8192;   // 1 << 13

/** bisect.bisect_right over a sorted number array */
export function bisectRight(a, x) {
  let lo = 0, hi = a.length;
  while (lo < hi) {
    const m = (lo + hi) >> 1;
    if (x < a[m]) hi = m; else lo = m + 1;
  }
  return lo;
}

const hasAny = (set, arr) => arr.some((x) => set.has(x));

/** Index into STEP_SYMBOLS for one request */
export function stepSymbol(r) {
  const f = r.flags, s = r.status, w = r.waf;
  const matched = !!(w && w.matched);
  if (f & B_STATIC && !matched && !(f & PAYLOAD_MASK)) return S_F;
  const ok = s >= 200 && s < 300;
  const m = r.method;
  if (ok && f & B_SECRET) return S_X;
  if (f & B_SCRIPT) {
    if (ok && UPLOAD_METHODS.has(m)) return S_U;
    if (r.query_keys.length && hasAny(SHELL_KEYS, r.query_keys) && !(w && w.blocked)) return S_C;
  }
  if (w) {
    if (w.blocked) return S_B;
    if (matched) return S_M;
  }
  if (f & PAYLOAD_MASK) return S_P;
  if (f & ASPNET_MASK) return S_A;
  if (r.sensitive && !ok) return S_S;
  if (f & B_LOGIN && !READS.has(m)) {
    const bo = r.bytes_out;
    if (LOGIN_FAIL.has(s) || (s === 200 && bo < 2048)) return S_l;
    if (LOGIN_OK.has(s) || s === 200) return S_L;
  }
  if (r.error && APIM_ERR.has(r.error)) return S_K;
  if (s === 429) return S_Q;
  if (s >= 500 || (s === 0 && !(f & B_WAF_ONLY))) return S_E;
  if (s === 401 || s === 403) return S_D;
  if (s >= 400) return S_N;
  if (ok && !READS.has(m)) return S_W;
  if (ok && r.ids.length) return S_I;
  return S_R;
}

function elemText(e, steps) {
  const v = Math.floor(e / 2), run = e % 2;
  const t = steps !== null ? steps[v] : STEP_SYMBOLS[v];
  return run ? t + "+" : t;
}

/** The text of a packed n-gram ("N+>S>X", or "GET /a>POST /b+" with steps) */
export function motifText(packed, n, kind, steps = null) {
  let elems = [];
  let x = packed;
  while (x >= ELEM) {
    elems.push(x % ELEM);
    x = Math.floor(x / ELEM);
  }
  const ln = x;
  elems = elems.slice(0, ln).reverse();
  return elems.map((e) => elemText(e, kind === "route" ? steps : null)).join(">");
}

function pack(elems) {
  let p = elems.length;
  for (const e of elems) p = p * ELEM + e;
  return p;
}

class Seq {
  constructor(n, cap, head) {
    this.n = n; this.cur = -1; this.run = 0; this.win = []; this.closed = 0;
    this.ss = new SpaceSaving(cap);
    this.head = head ? [] : null;
  }
  push(v) {
    if (v === this.cur) { this.run = 1; return; }
    if (this.cur >= 0) this.close();
    this.cur = v; this.run = 0;
  }
  close() {
    const e = this.cur * 2 + this.run;
    const win = this.win;
    win.push(e);
    this.closed++;
    if (win.length > this.n) win.shift();
    if (win.length === this.n) this.ss.add(pack(win));
    if (this.head !== null && this.head.length < HEAD_LEN) this.head.push(e);
  }
  finish() {
    if (this.cur >= 0) {
      this.close();
      this.cur = -1;
    }
    if (this.closed > 0 && this.closed < this.n) this.ss.add(pack(this.win));
  }
}

const bitLength = (n) => {
  n = Math.abs(n);
  return n === 0 ? 0 : n < 2 ** 31 ? 32 - Math.clz32(n) : n.toString(2).length;
};
const popcount = (n) => { let c = 0; while (n) { c += n & 1; n >>>= 1; } return c; };
const hr = (host, route) => host + "\u0000" + route;

/** Per-session sequence state; add() is integer work only, finish() fills the SessionAgg. */
export class MotifAcc {
  constructor(cfg) {
    this.cfg = cfg;
    this.cm = new Seq(Math.max(1, Math.trunc(cfg.motif_n)), Math.max(1, Math.trunc(cfg.motif_session_cap)), true);
    this.rm = new Seq(Math.max(1, Math.trunc(cfg.route_motif_n)), Math.max(1, Math.trunc(cfg.motif_session_cap)), false);
    this.gaps = new Array(GAP_BUCKETS).fill(0);
    this.sub = 0;
    this.lastTs = null;
    this.routes = new Map();
    this.uploads = new Map();
    this.stg = new Array(STAGES.length).fill(null);
    this.chain = new Array(STAGES.length).fill(null);
    this.aspnet = new Map();
    this.aspRoutes = new Set();
    this.aspOver = 0;
    this.vs500 = 0;
    this.vsRoutes = new Set();
    this.vsOk = 0;
    this.shell = 0;
    this.nreq = 0;
    this.lastRoute = null;
    this.probed = false;
    this.ecap = Math.max(1, Math.trunc(cfg.edge_cap));
    this.origins = new Set();
  }

  add(r, edgeNo, sym, ts) {
    const f = r.flags;
    if (sym === S_F) return;
    if (this.origins.size < ORIGINS_MAX) {
      if (r.backend_host) this.origins.add(lower(r.backend_host));
      if (r.computer) this.origins.add(lower(r.computer));
    }
    const s = r.status, m = r.method;
    const hrk = hr(r.host, r.route);
    if (sym !== S_U && !READS.has(m) && this.uploads.size && this.uploads.has(hrk)) sym = S_C;
    if (sym === S_C) this.shell++;
    else if (sym === S_U && this.uploads.size < UPLOADS_MAX) {
      if (!this.uploads.has(hrk)) this.uploads.set(hrk, `${m} ${r.route}`);
    }
    this.cm.push(sym);
    this.rm.push(edgeNo < 4096 ? edgeNo : 4095);
    const lt = this.lastTs;
    if (lt !== null && ts >= lt) {
      const g = ts - lt;
      this.gaps[bisectRight(GAP_EDGES, g)]++;
      if (g < 1.0) this.sub++;
    }
    if (lt === null || ts >= lt) this.lastTs = ts;
    let st = STAGE[sym];
    if (sym === S_M && ((s >= 200 && s < 300) || s >= 500)) st = R_EXPLOIT;
    else if (sym === S_A) st = READS.has(m) ? R_RECON : R_PROBE;
    else if (sym === S_E) st = this.probed ? R_EXPLOIT : -1;
    if (st >= 0) {
      const x = this.stg[st];
      if (x === null) this.stg[st] = [ts, 1];
      else {
        x[1]++;
        if (ts < x[0]) x[0] = ts;
      }
      if (st === R_PROBE) this.probed = true;
      this.chainStep(st, ts);
    }
    if (f & ASPNET_MASK) {
      for (const [bit, kind] of ASPNET_BITS) if (f & bit) this.aspnet.set(kind, (this.aspnet.get(kind) || 0) + 1);
      if (this.aspRoutes.size < ASPNET_ROUTES_CAP) this.aspRoutes.add(hrk);
      else if (!this.aspRoutes.has(hrk)) this.aspOver++;
    }
    if (m === "POST" && s === 500 && r.route.endsWith(".aspx") && MotifAcc.viewstate(r)) {
      this.vs500++;
      this.vsRoutes.add(hrk);
    } else if (s >= 200 && s < 300 && this.vsRoutes.size && this.vsRoutes.has(hrk)) this.vsOk++;
    this.nreq++;
    const w = r.waf;
    const blocked = !!(w && w.blocked);
    const failed = blocked || FAILED.has(s) || s >= 500 || (s === 0 && !(f & B_WAF_ONLY));
    const double = !!(f & B_DOUBLE);
    const variant = JSON.stringify([r.query_keys, f & PAYLOAD_MASK, double, Math.floor(bitLength(r.bytes_in) / 2)]);
    const mb = Object.hasOwn(METHOD_BIT, m) ? METHOD_BIT[m] : METHOD_BIT.OTHER;
    const rs = this.routes.get(hrk);
    if (rs === undefined) {
      if (this.routes.size >= this.ecap) {
        this.lastRoute = null;
        return;
      }
      this.routes.set(hrk, [mb, null, failed, variant, mb, 0, blocked, s, this.nreq, variant, double ? 1 : 0, r.host, r.route]);
    } else {
      rs[0] |= mb;
      let vs = rs[1];
      if (vs === null) vs = rs[1] = new Set([rs[9]]);
      if (!vs.has(variant) && vs.size < VARIANTS_MAX) {
        vs.add(variant);
        if (double) rs[10]++;
      }
      if (rs[2] && (variant !== rs[3] || mb !== rs[4])) rs[5]++;
      rs[2] = failed; rs[3] = variant; rs[4] = mb;
      if (blocked) rs[6] = true;
      rs[7] = s; rs[8] = this.nreq;
    }
    this.lastRoute = hrk;
  }

  chainStep(st, ts) {
    const ch = this.chain;
    if (ch[st] !== null) return;
    const slack = this.cfg.stage_slack;
    const stg = this.stg;
    for (let j = 0; j < st; j++) {
      if (stg[j] !== null && (ch[j] === null || ch[j] > ts + slack)) return;
    }
    ch[st] = ts;
    for (let k = st + 1; k < ch.length; k++) if (ch[k] !== null && ch[k] < ts - slack) ch[k] = null;
  }

  static viewstate(r) {
    if (r.flags & B_VIEWSTATE) return true;
    const w = r.waf;
    return !!w && w.match_vars.some((v) => lower(v).includes("__viewstate"));
  }

  finish(agg, edges, cfg) {
    const cm = this.cm, rm = this.rm;
    cm.finish();
    rm.finish();
    agg.motifs = cm.ss.top(cfg.motif_top_k).map(([k, n]) => [motifText(k, cm.n, "class"), n]);
    const steps = rm.ss.counts.size ? edges.map((e) => `${e.method} ${e.route}`) : [];
    agg.route_motifs = rm.ss.top(ROUTE_MOTIF_TOP).map(([k, n]) => [motifText(k, rm.n, "route", steps), n]);
    agg.step_head = (cm.head || []).map((e) => elemText(e, null)).join(">");
    agg.steps = cm.closed;
    agg.gap_hist = [...this.gaps];
    agg.subsecond = this.sub;
    agg.think_p50 = pyRound(gapMedian(this.gaps), 3);
    const mv = cfg.mutation_variants, mr = cfg.mutation_retries;
    const mut = [];
    for (const rs of this.routes.values()) {
      const nv = rs[1] !== null ? rs[1].size : 1;
      if (nv >= mv && rs[5] >= mr) mut.push([rs, nv]);
    }
    agg.mutation_routes = mut.length;
    agg.mutation_max = mut.reduce((a, [, nv]) => Math.max(a, nv), 0);
    agg.moved_on = mut.filter(([rs]) => rs[8] < this.nreq).length;
    agg.mutation_through = mut.filter(([rs]) => rs[6] && ((rs[7] >= 200 && rs[7] < 300) || rs[7] >= 500)).length;
    agg.mutation_methods = mut.filter(([rs]) => popcount(rs[0]) >= 2).length;
    agg.mutation_encoded = mut.reduce((a, [rs]) => a + rs[10], 0);
    const ex = sortedBy(mut, ([rs, nv]) => [-nv, rs[12], rs[11]]).slice(0, 5);
    agg.mutation_examples = ex.map(([rs, nv]) =>
      `${METHODS.filter((x) => rs[0] & METHOD_BIT[x]).join("|")} ${rs[12]} (${nv} variants)`);
    const stages = new Map();
    this.stg.forEach((x, i) => { if (x !== null) stages.set(STAGES[i], [x[0], x[1]]); });
    agg.stages = stages;
    agg.stage_order_ok = this.stg.some((x) => x !== null) && this.stg.every((x, i) => x === null || this.chain[i] !== null);
    agg.uploads = [...this.uploads.values()].sort(cmpStr);
    agg.shell_calls = this.shell;
    agg.aspnet = new Map([...this.aspnet].sort((a, b) => cmpStr(a[0], b[0])));
    agg.aspnet_routes = this.aspRoutes.size + this.aspOver;
    agg.viewstate_500 = this.vs500;
    agg.viewstate_ok_after_500 = this.vsOk;
    agg.origins = [...this.origins].sort(cmpStr);
  }
}

/** The median gap from the histogram, interpolated inside its bucket */
export function gapMedian(hist) {
  let total = 0;
  for (const c of hist) total += c;
  if (total <= 0) return 0.0;
  const rank = total / 2.0;
  let cum = 0;
  for (let b = 0; b < hist.length; b++) {
    const c = hist[b];
    if (c && cum + c >= rank) {
      const lo = b > 0 ? GAP_EDGES[b - 1] : 0.0;
      const hi = b < GAP_EDGES.length ? GAP_EDGES[b] : GAP_EDGES[GAP_EDGES.length - 1] * 2;
      return lo + (hi - lo) * (rank - cum) / c;
    }
    cum += c;
  }
  return GAP_EDGES[GAP_EDGES.length - 1];
}

/** The session timing shape: periodic, machine, burst, sparse, interactive, steady */
export function timingShape(agg, cfg) {
  if (agg.periodic_share >= cfg.period_min_share && agg.period_s > 0 &&
      agg.jitter_s / agg.period_s <= cfg.period_max_jitter && agg.period_edge) return "periodic";
  if (agg.think_p50 < cfg.agentic_think_s && agg.requests >= 20 && agg.steps) return "machine";
  if (agg.tempo >= 30 || agg.burst_routes >= 10) return "burst";
  const dur = Math.max(agg.end - agg.start, 1.0);
  if (agg.requests > 1 && agg.requests / (dur / 300.0) < 1.0) return "sparse";
  if (agg.think_p50 >= 2.0 && agg.think_p50 <= 300.0) return "interactive";
  return "steady";
}

/** The campaign-signature timing component */
export function timingToken(agg, shape) {
  if (shape === "periodic" && agg.period_s > 0) return `p${pyRound(Math.log2(agg.period_s))}`;
  if (shape === "machine") return "m";
  if (shape === "burst") return `b${Math.trunc(Math.log2(agg.tempo + 1))}`;
  return shape;
}
