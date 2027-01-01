// ipstats.py: report.ips, the per-IP metrics of the Threat IPs tab (splunk/DESIGN.md section
// 23; DESIGN.md section 25 is the Python half).
//
// Every number comes from the run's own data: the ip: sessions (the row key is the resolved
// client address of the ip: entity, I1/I2), the thin tallies of ip: sessions dropped under
// min_events_ip (plan.js, I7), the sign-in tally of the extras reduce, the pattern run
// (attack matches, campaign membership, the Defender devices joined to a campaign) and the
// baseline state only for "seen before". Nothing per request is kept.
//
// The Python engine folds the per-IP partials in each partition's FPRINT pass and spills
// them; the browser engine holds every fingerprint anyway, so IpFold keeps the partials in one
// Map. The folds run in the same order ((start, entity) within a partition, and an address's
// sessions all sit in one partition), so the sums are the same.
//
//   detect():      const f = new IpFold(windowUnit(window));  f.add(agg, att, known) ...
//                  report.ips = build({...})           (verdict fields null)
//   analyseAll():  finish(report)                      (idempotent)

import * as RU from "./rollup.js";
import { cmpStr } from "./pystr.js";
import { pyRound } from "./pyfmt.js";
import { subnetOf } from "./net.js";
import { AFD_ONLY_CATS, KILL_CHAIN } from "./config.js";
import { resourceEntry } from "./azres.js";
import * as cisa from "./cisa.js";
import * as assets from "./assets.js";
import { RULES as CR, unpack } from "./classify.js";

export const IPS_VERSION = 6;               // 6: rows[].traffic, rows[].artex (design 0.1.7); 2: rows[].cisa, totals.cisa, caps.cisa, other.cisa_ips, data.cisa
                                            // 3: rows[].classify (two-axis rollup, DESIGN.md 13.14 F.5)
                                            // 4: rows[].timeline, timeline, caps.timeline (per-IP time lapse)
                                            // 5: rows[].classify.react (reaction to failures, DESIGN.md 30)
export const IPS_TOP = 500;                // non-anomalous IPs kept, by requests
export const IPS_CISA_MAX = 2000;          // CISA-qualifying IPs kept, by (strength, requests, address)
export const IPS_ANOMALOUS_MAX = 2000;     // anomalous IPs kept, by (max severity, anomalies, requests)
export const LIST_CAP = 16;                // names per list in a row
export const HOSTS_COUNT_CAP = 256;        // assets.n_hosts counts distinct Host values up to this
export const THIN_HOURS_CAP = 64;          // hours per thin tally (the smallest; every hour of a <= 2-day window)
export const THIN_DAYS_CAP = 400;          // UTC days per thin tally (the smallest)
export const SIGNIN_IPS_MAX = 200_000;
export const ASSETS_TOP = 25;
export const GEO_TOP = 10;
export const DUR_EDGES = Object.freeze([60, 600, 3600, 14400, 86400]);
export const REQ_EDGES = Object.freeze([10, 100, 1000, 10000]);
export const SPRAY_MIN_PATHS = 50, SPRAY_MIN_PPM = 10.0, SPRAY_MIN_HOSTS = 3;
// Azure resources (DESIGN.md 25.5): per row, and the totals' table with its rollups
export const RES_ROW_CAP = 16;             // resources listed per row (the rest counted in resources_more)
export const RES_TOTAL_CAP = 100;          // totals.resources.rows
export const RES_SUB_CAP = 50;             // totals.resources.subscriptions
export const RES_RG_CAP = 100;             // totals.resources.resource_groups
export const BASELINE_CLASSES = Object.freeze(["returning", "new_in_known_net", "new"]);
// per-IP time lapse (rows[].timeline, IPS_VERSION 4; ipstats.py TL_*): a session counts in the
// bucket of its start; the step comes from the address's own span and every step divides every
// larger one
export const TL_STEPS = Object.freeze([60, 300, 900, 3600, 86400]);
export const TL_BUCKETS_MAX = 400;         // buckets per row (a span over 400 days folds 1 d x 2^k)
export const TL_POINTS_MAX = 40_000;       // stored points (sparse rows + thin triples) over all rows
export const TL_COLS = Object.freeze(["i", "started", "active", "anomalous", "requests", "blocked", "s2xx", "s3xx",
  "s4xx", "s5xx", "s_none", "waf_detect", "waf_challenge", "waf_log", "waf_allow", "max_sev", "tier_max", "exec_mask"]);
export const TL_TIERS = Object.freeze(["none", "low", "medium", "high"]);
const TL_N = 10;                           // sessionTally values per key
const TL_W = TL_N + 1;                     // ints per key in the packed buffer (the key, its values)
const TYPE_ORDER = ["OUTLIER", "CLUSTER", "PATTERN", "CAMPAIGN"];
const VERDICT_RANK = { benign: 0, suspicious: 1, likely_malicious: 2 };
const MAL_STAGES = ["probe", "exploit", "post"];
const ENRICHED = new Set(["asn", "geo", "asn+geo"]);
const OTHER = "(other)";

const AZ_SITE = ".azurewebsites.net";
const sortedNames = (s, cap = LIST_CAP) => [...s].sort(cmpStr).slice(0, cap);
const mget = (m, k, d = 0) => (m instanceof Map ? (m.has(k) ? m.get(k) : d) : m && Object.hasOwn(m, k) ? m[k] : d);
const entries = (m) => (m instanceof Map ? [...m] : Object.entries(m || {}));

/** ipstats._add_small: keep the `cap` smallest values (code point order) of everything added,
 * whatever the order of the additions; bounds each name set of an IpAcc (splunk/PERFORMANCE.md) */
export function addSmall(s, v, cap = LIST_CAP) {
  if (s.has(v)) return;
  if (s.size < cap) { s.add(v); return; }
  let m = null;
  for (const x of s) if (m === null || cmpStr(x, m) > 0) m = x;
  if (cmpStr(v, m) < 0) { s.delete(m); s.add(v); }
}

/** ipstats.site_name: an App Service host as its site name ("x.azurewebsites.net",
 * "x.scm.azurewebsites.net" -> "x"); any other host as it is */
export function siteName(h) {
  if (h.endsWith(AZ_SITE) && h.length > AZ_SITE.length) return h.slice(0, -AZ_SITE.length).split(".", 1)[0];
  return h;
}

/** ipstats.session_tally: [s2xx, s3xx, s4xx, s5xx, s0, blocked, waf_detect, waf_challenge,
 * waf_log, waf_allow] of one session, what IpAcc.add adds to status and waf (status + waf order) */
export function sessionTally(a) {
  let s2 = 0, s3 = 0, s4 = 0, s5 = 0, s0 = 0, blk = 0;
  for (const e of a.edges) { s2 += e.s2xx; s3 += e.s3xx; s4 += e.s4xx; s5 += e.s5xx; s0 += e.s0; blk += e.waf_blocked; }
  const wa = a.waf_actions;
  return [s2, s3, s4, s5, s0, blk, Math.max(0, mget(wa, "block") - blk),
    mget(wa, "jschallengeblock") + mget(wa, "jschallengeissued") + mget(wa, "jschallenge") + mget(wa, "redirect"),
    mget(wa, "log") + mget(wa, "anomalyscoring"),
    mget(wa, "allow") + mget(wa, "jschallengepass") + mget(wa, "jschallengevalid")];
}

/** ipstats.timeline_step: [step, t0, nb] of an address's time lapse over [first, last]: 1 m /
 * 5 m / 15 m / 1 h / 1 d by span, then 1 d x 2^k so that there are at most TL_BUCKETS_MAX
 * buckets. Monotone in the span; every step divides every larger one. */
export function timelineStep(first, last) {
  const span = last - first;
  let step = span <= 7200 ? 60 : span <= 28800 ? 300 : span <= 172800 ? 900 : span <= 1209600 ? 3600 : 86400;
  let f = Math.floor(first / step), g = Math.floor(last / step);
  while (g - f + 1 > TL_BUCKETS_MAX) {
    step *= 2;
    f = Math.floor(first / step); g = Math.floor(last / step);
  }
  return [step, f * step, g - f + 1];
}

/** bisect.bisect_right */
function bisectRight(a, x) {
  let lo = 0, hi = a.length;
  while (lo < hi) {
    const mid = (lo + hi) >> 1;
    if (x < a[mid]) hi = mid; else lo = mid + 1;
  }
  return lo;
}

/** The median of 23.5: the middle value, or (a+b)/2, rounded to 3; null for no values */
export function median(xs) {
  if (!xs.length) return null;
  const s = [...xs].sort((a, b) => a - b);
  const n = s.length, h = n >> 1;
  return pyRound(n % 2 ? s[h] : (s[h - 1] + s[h]) / 2, 3);
}

/** "ip:a|ua" -> "a" */
export const addressOf = (entity) => entity.slice(3).split("|", 1)[0];

const day = (t) => Math.floor(t / 86400);

/** (unit, t0, buckets) of a window [a, b] (23.5), plus u and n_days */
export function windowUnit(window) {
  if (!window) return { unit: "day", u: 86400, t0: 0.0, buckets: 0, nDays: 0 };
  const [a, b] = window;
  const nDays = day(b) - day(a) + 1;
  const unit = nDays <= 2 ? "hour" : "day";
  const u = unit === "hour" ? 3600 : 86400;
  return { unit, u, t0: Math.floor(a / u) * u, buckets: Math.floor(b / u) - Math.floor(a / u) + 1, nDays };
}

/** bucket(t): floor(t/u) - floor(t0/u), clamped to [0, buckets-1] */
function bucketOf(t, W) {
  const b = Math.floor(t / W.u) - Math.floor(W.t0 / W.u);
  return b < 0 ? 0 : b > W.buckets - 1 ? W.buckets - 1 : b;
}

// ------------------------------------------------------------------------------ thin tallies

/** Keys a..b into the flat [key, count, key, count, ...] array m (a thin tally holds one to a
 * few keys: an array costs a fraction of a Map), the n requests on a; trimmed to the `cap`
 * smallest keys when it holds 4 x cap. A trimmed key had `cap` smaller keys, so it is never
 * among the final `cap` smallest: thinSorted's result equals Python's exact _cap_put. */
function spanPut(m, a, b, n, cap) {
  if (m === null) {
    if (a === b) return [a, n];              // the usual thin session: an exact-size array
    m = [];
  }
  for (let k = a; k <= b; k++) {
    let i = 0;
    while (i < m.length && m[i] !== k) i += 2;
    if (i < m.length) m[i + 1] += k === a ? n : 0;
    else m.push(k, k === a ? n : 0);
  }
  if (m.length > 8 * cap) {
    const kept = pairsOf(m, cap);
    m.length = 0;
    for (const [k, v] of kept) m.push(k, v);
  }
  return m;
}

/** ThinIp(addr) = [sessions, requests, first, last, bytes_in, bytes_out, blocked, forwarded,
 * active, hours, days, cisa] (Python's T_SES .. T_CISA): fold one dropped ip: SessionAcc (plan.js
 * REDUCE, purpose "detect"). `active` sums last - start of the thin sessions; hours and days map
 * each hour (UTC day) a thin session covers to the requests of the sessions that started in it. */
export function thinAdd(map, acc) {
  const ip = acc.addr || addressOf(acc.entity);
  if (!ip) return;
  let t = map.get(ip);
  if (t === undefined) map.set(ip, t = [0, 0, acc.start, acc.last, 0, 0, 0, 0, 0.0, null, null, null, null]);
  const n = acc.n - acc.joined;
  t[0] += 1;
  t[1] += n;
  if (acc.start < t[2]) t[2] = acc.start;
  if (acc.last > t[3]) t[3] = acc.last;
  t[4] += acc.bytes_in;
  t[5] += acc.bytes_out;
  t[6] += acc.nblk;
  t[7] += acc.fwd;
  t[8] += acc.last - acc.start;
  t[9] = spanPut(t[9], Math.floor(acc.start / 3600), Math.floor(acc.last / 3600), n, THIN_HOURS_CAP);
  t[10] = spanPut(t[10], day(acc.start), day(acc.last), n, THIN_DAYS_CAP);
  // T_CISA: the cisa.ipNew() tally of the thin sessions with indicator hits (weak only:
  // qualifying ones are kept by the Sessionizer)
  if (acc.cx) {
    if (t[11] === null) t[11] = cisa.ipNew();
    cisa.ipAdd(t[11], acc.cx.toDict());
  }
  // T_RID (DESIGN.md 27): {key: [requests, blocked]} of the 4 smallest rid keys, the rest under
  // "(other)"; feeds the asset population only
  if (acc.rids && acc.rids.size) t[12] = assets.thinRidPut(t[12], acc.rids);
}

/** The flat [key, count, ...] array as sorted [key, count] pairs, the `cap` smallest keys */
function pairsOf(m, cap) {
  const out = [];
  for (let i = 0; i < m.length; i += 2) out.push([m[i], m[i + 1]]);
  return out.sort((x, y) => x[0] - y[0]).slice(0, cap);
}

/** The tallies by address (code point order); hours and days as sorted [key, requests] pairs,
 * the THIN_HOURS_CAP / THIN_DAYS_CAP smallest (ipstats.thin_records) */
export function thinSorted(map) {
  const out = new Map();
  for (const ip of [...map.keys()].sort(cmpStr)) {
    const t = map.get(ip);
    out.set(ip, [...t.slice(0, 9), pairsOf(t[9], THIN_HOURS_CAP), pairsOf(t[10], THIN_DAYS_CAP), t[11] ?? null,
      assets.thinRidPairs(t[12])]);
  }
  return out;
}

/** The thin tally's [key, requests] pairs in the window's unit and the key length (s) */
const thinKeys = (t, W) => (W.u === 3600 ? [t[9], 3600] : [t[10], 86400]);

/** ipstats._thin_requests: [bucket, requests] of a thin tally; requests of keys past the cap
 * go to the last kept key's bucket */
function thinRequests(t, W) {
  const [pairs, ku] = thinKeys(t, W);
  const out = [];
  let rest = t[1];
  for (const [k, n] of pairs) if (n) { out.push([bucketOf(k * ku, W), n]); rest -= n; }
  if (rest > 0) out.push([bucketOf((pairs.length ? pairs[pairs.length - 1][0] : Math.floor(t[2] / ku)) * ku, W), rest]);
  return out;
}

/** The sign-in tally capped at SIGNIN_IPS_MAX by (-(fail+ok), ip): [Map, number cut] */
export function signinsCapped(signins, max = SIGNIN_IPS_MAX) {
  if (signins.size <= max) return [signins, 0];
  const keep = [...signins].sort((x, y) => ((y[1][0] + y[1][1]) - (x[1][0] + x[1][1])) || cmpStr(x[0], y[0])).slice(0, max);
  return [new Map(keep), signins.size - max];
}

// ------------------------------------------------------------------------------ the fold

/** The shared empty map of an IpAcc field nothing was added to (never written) */
const EMPTY = Object.freeze(new Map());
/** The shared empty name set (never written: IpAcc.put makes a set on first use) */
const NONE = Object.freeze(new Set());
/** The shared empty time lapse buffer (never written: tlAdd makes the buffer on the second key) */
const TL_EMPTY = new Int32Array(0);

/** One address's partial: sums, sets and stream state of 23.4 that come from aggregates */
export class IpAcc {
  constructor(ip) {
    this.ip = ip;
    this.first = null; this.last = null; this.active = 0.0;
    this.days = new Set(); this.bkts = new Set(); this.reqByBucket = new Map();
    this.known = false;
    this.requests = 0; this.sessions = 0; this.bytes_in = 0; this.bytes_out = 0;
    this.status = [0, 0, 0, 0, 0];
    this.waf = [0, 0, 0, 0, 0];          // block, detect, challenge, log, allow
    this.sab = 0; this.sfb = 0.0;        // success_after_block and its stream's first block
    this.fbIp = 0.0;                     // min first_block > 0
    this.stg = null;                     // first probe / exploit / post stage time
    // name sets hold the LIST_CAP smallest (addSmall), `hosts` counts up to HOSTS_COUNT_CAP; the
    // maps that most addresses never fill start as the shared EMPTY and are made on first use
    this.attacks = EMPTY;                // id -> [sessions, requests, blocked, succeeded]
    this.okHosts = NONE; this.hosts = new Set(); this.afd = NONE; this.apis = NONE;
    this.apps = NONE; this.origins = NONE;
    this.direct = false;
    this.paths = 0; this.fwd = 0; this.spoofed = 0;
    this.asns = EMPTY; this.countries = EMPTY;
    this.rids = EMPTY;                   // "<cat>|<resourceId>" -> [requests, blocked]
    this.cisa = null;                    // cisa.ipNew() tally of the sessions with hits
    this.cells = EMPTY;                  // asset engagement cells (assets.cellAdd), made on first use
    // the time lapse fold (ipstats.py IpAcc tlg/k1/tl): the step (0 = no session) and, while
    // tlN is 0, the only key k1 (its tally is status + waf); else tlN sorted keys packed in one
    // growable buffer tl (TL_W ints per key: the key, then its 10 values), made on the second key
    // with room for 2 keys and doubled when full (one typed array per address: memmodel MEM.ipTl*)
    this.tlg = 0; this.k1 = 0;
    this.tl = TL_EMPTY; this.tlN = 0;
  }

  /** One session's tally under the key of its start, after first/last took it in */
  tlAdd(s, tal, had) {
    const g = timelineStep(this.first, this.last)[0];
    if (g > this.tlg) this.tlRekey(g);
    const k = Math.floor(s / g);
    if (this.tlN === 0) {
      if (!had) { this.k1 = k; return; }
      if (k === this.k1) return;
      const B = this.tl = new Int32Array(2 * TL_W);
      B[0] = this.k1;
      for (let c = 0; c < 5; c++) { B[1 + c] = this.status[c]; B[6 + c] = this.waf[c]; }
      this.tlN = 1; this.k1 = 0;
    }
    this.tlPut(k, tal);
  }

  /** tal under key k: append, bump the last key, or (an earlier start) insert in place */
  tlPut(k, tal) {
    const n = this.tlN;
    let B = this.tl;
    let i;
    if (n && B[(n - 1) * TL_W] === k) i = n - 1;
    else {
      if (n && k < B[(n - 1) * TL_W]) {
        let lo = 0, hi = n;
        while (lo < hi) { const m = (lo + hi) >> 1; if (B[m * TL_W] < k) lo = m + 1; else hi = m; }
        if (B[lo * TL_W] === k) i = lo;
        else i = -1 - lo;
      } else i = -1 - n;
      if (i < 0) {
        const at = -1 - i;
        if (n * TL_W === B.length) {
          const B2 = new Int32Array(B.length * 2);
          B2.set(B);
          this.tl = B = B2;
        }
        B.copyWithin((at + 1) * TL_W, at * TL_W, n * TL_W);
        const o = at * TL_W;
        B[o] = k;
        for (let c = 0; c < TL_N; c++) B[o + 1 + c] = tal[c];
        this.tlN = n + 1;
        return;
      }
    }
    const o = i * TL_W + 1;
    for (let c = 0; c < TL_N; c++) B[o + c] += tal[c];
  }

  /** Every key to the larger step g (a multiple of tlg), equal neighbours merged; one key left
   * goes back to the single-key form */
  tlRekey(g) {
    const old = this.tlg;
    this.tlg = g;
    if (!old) return;
    if (this.tlN === 0) { this.k1 = Math.floor(this.k1 * old / g); return; }
    const B = this.tl;
    let w = 0;
    for (let i = 0; i < this.tlN; i++) {
      const k2 = Math.floor(B[i * TL_W] * old / g);
      if (w > 0 && B[(w - 1) * TL_W] === k2) {
        for (let c = 1; c <= TL_N; c++) B[(w - 1) * TL_W + c] += B[i * TL_W + c];
      } else {
        B[w * TL_W] = k2;
        if (w !== i) for (let c = 1; c <= TL_N; c++) B[w * TL_W + c] = B[i * TL_W + c];
        w++;
      }
    }
    if (w === 1) { this.k1 = B[0]; this.tl = TL_EMPTY; this.tlN = 0; }
    else this.tlN = w;
  }

  /** [keys, vals] at the fold's own step (the single-key form as one key with status + waf) */
  tlPairs() {
    if (this.tlN === 0) return [[this.k1], [[...this.status, ...this.waf]]];
    const keys = [], vals = [];
    for (let i = 0; i < this.tlN; i++) {
      keys.push(this.tl[i * TL_W]);
      vals.push(Array.from(this.tl.subarray(i * TL_W + 1, (i + 1) * TL_W)));
    }
    return [keys, vals];
  }

  /** ipstats.IpAcc.tl_json (the "ipstats_timeline" vectors) */
  tlJson() {
    if (!this.tlg) return { step: 0, keys: [], vals: [] };
    const [keys, vals] = this.tlPairs();
    return { step: this.tlg, keys, vals };
  }

  /** addSmall into the name set `k`, made on first use */
  put(k, v) {
    if (this[k] === NONE) this[k] = new Set();
    addSmall(this[k], v);
  }

  /** one ip: session, in (start, entity) order; `att`: [id, score, confidence] or null;
   * `cells`: keep the asset engagement cells (Config.assets_enabled) */
  add(a, att, known, W, cells = true) {
    const fbs0 = this.sfb;
    const had = this.sessions > 0;
    this.first = this.first === null ? a.start : Math.min(this.first, a.start);
    this.last = this.last === null ? a.end : Math.max(this.last, a.end);
    const tal = sessionTally(a);
    this.tlAdd(a.start, tal, had);
    this.active += a.end - a.start;
    for (let d = day(a.start); d <= day(a.end); d++) this.days.add(d);
    if (W.buckets) {
      const b0 = bucketOf(a.start, W), b1 = bucketOf(a.end, W);
      for (let b = b0; b <= b1; b++) this.bkts.add(b);
      this.reqByBucket.set(b0, (this.reqByBucket.get(b0) || 0) + a.requests);
    }
    if (known) this.known = true;
    this.requests += a.requests; this.sessions += 1;
    this.bytes_in += a.bytes_in; this.bytes_out += a.bytes_out;
    const st = this.status, w = this.waf;
    for (let c = 0; c < 5; c++) { st[c] += tal[c]; w[c] += tal[5 + c]; }
    const blocked = tal[5];
    let ok = 0;
    for (const e of a.edges) {
      ok += e.ok;
      if (e.host === OTHER) continue;          // the capped edge: not a name (Python too)
      if (AFD_ONLY_CATS.includes(e.category) && e.ok > 0) this.put("afd", e.host);   // Front Door hosts only
      else if (e.category === "app" && e.ok > 0) this.put("apps", siteName(e.host));
      else if (e.category === "apim" && e.api) this.put("apis", e.api);
    }
    const fb = a.first_block || 0.0;
    if (this.sfb === 0.0) {
      if (fb > 0) { this.sfb = fb; this.sab += a.ok_after_block || 0; }
    } else {
      this.sab += a.start > this.sfb ? ok : fb > 0 ? (a.ok_after_block || 0) : 0;
      if (fb > 0 && fb < this.sfb) this.sfb = fb;
    }
    if (fb > 0 && (this.fbIp === 0.0 || fb < this.fbIp)) this.fbIp = fb;
    for (const s of MAL_STAGES) {
      const v = mget(a.stages, s, null);
      if (v && v.length) {
        const t = v[0];
        if (this.stg === null || t < this.stg) this.stg = t;
      }
    }
    if (att) {
      if (this.attacks === EMPTY) this.attacks = new Map();
      let c = this.attacks.get(att[0]);
      if (c === undefined) this.attacks.set(att[0], c = [0, 0, 0, 0]);
      c[0] += 1; c[1] += a.requests; c[2] += blocked; c[3] += ok;
    }
    for (const h of a.ok_hosts) this.put("okHosts", h);
    if (this.hosts.size < HOSTS_COUNT_CAP) {
      for (const [h] of entries(a.hosts)) if (h && h !== OTHER && this.hosts.size < HOSTS_COUNT_CAP) this.hosts.add(h);
    }
    for (const [site] of entries(a.direct)) {
      if (site && site !== OTHER) { this.put("apps", site); this.direct = true; }
    }
    for (const o of a.origins || []) this.put("origins", o);
    this.paths += a.distinct_routes;
    this.fwd += a.forwarded || 0;
    this.spoofed += mget(a.xff, "spoofed");
    for (const [k, n] of entries(a.asns)) {
      if (this.asns === EMPTY) this.asns = new Map();
      this.asns.set(k, (this.asns.get(k) || 0) + n);
    }
    for (const [k, n] of entries(a.countries)) {
      if (this.countries === EMPTY) this.countries = new Map();
      this.countries.set(k, (this.countries.get(k) || 0) + n);
    }
    for (const [k, v] of entries(a.resource_ids)) {
      if (k === OTHER) continue;
      if (this.rids === EMPTY) this.rids = new Map();
      const c = this.rids.get(k);
      if (c === undefined) this.rids.set(k, [v[0], v[1]]);
      else { c[0] += v[0]; c[1] += v[1]; }
    }
    if (a.cisa) {
      if (this.cisa === null) this.cisa = cisa.ipNew();
      cisa.ipAdd(this.cisa, a.cisa);
    }
    if (cells) {
      const rv = a.resource_ids;
      if (rv && (rv instanceof Map ? rv.size : Object.keys(rv).length)) {
        if (this.cells === EMPTY) this.cells = new Map();
        assets.cellAdd(this.cells, a, att ? att[0] : null, fbs0, W.buckets ? bucketOf(a.start, W) : -1);
      }
    }
  }
}

/** The address's whole CISA tally: its sessions' and its thin sessions' (ipstats.ip_cisa) */
export function ipCisa(p, t) {
  const tc = t && t.length > 11 ? t[11] : null;
  const pc = p ? p.cisa : null;
  if (pc === null) return tc;
  if (tc === null) return pc;
  return cisa.ipMerge(cisa.ipMerge(null, pc), tc);
}

/** totals.cisa and report.cisa.hits from every address's CISA tally (11.5, 11.6) */
class CisaTotals {
  constructor() {
    this.matching = this.qualifying = this.thin = this.req = this.authIps = 0;
    this.bySt = [0, 0, 0]; this.roles = [0, 0, 0]; this.ses = [0, 0, 0];
    this.authSes = 0;
    this.catIps = new Map(); this.catReq = new Map(); this.catSes = new Map();
    this.ids = new Map();                // base id -> [sessions, ips, first, last]
  }
  add(x, reg) {
    const s = x.sum;
    if (!s) return;
    this.matching++;
    if (!reg) this.thin++;
    if (cisa.qualifies(s)) this.qualifying++;
    const k = cisa.STRENGTHS.indexOf(cisa.summaryStrength(s));
    if (k >= 0) this.bySt[k]++;
    for (let i = 0; i < 3; i++) {
      if (s.roles[i]) this.roles[i]++;
      this.ses[i] += x.ses[i];
    }
    if (s.authorized) this.authIps++;
    this.authSes += x.auth;
    this.req += s.req;
    for (const [c, v] of Object.entries(s.cats)) {
      this.catIps.set(c, (this.catIps.get(c) || 0) + 1);
      this.catReq.set(c, (this.catReq.get(c) || 0) + v[0] + v[1] + v[2]);
    }
    for (const [c, n] of Object.entries(x.cats)) this.catSes.set(c, (this.catSes.get(c) || 0) + n);
    for (const [b, v] of Object.entries(x.ids)) {
      const w = this.ids.get(b);
      if (w === undefined) this.ids.set(b, [v[0], 1, v[1], v[2]]);
      else { w[0] += v[0]; w[1] += 1; w[2] = Math.min(w[2], v[1]); w[3] = Math.max(w[3], v[2]); }
    }
  }
  totals(m, status) {
    return { tables: [m.tag], status, ips_matching: this.matching, ips_qualifying: this.qualifying,
      ips_strong: this.bySt[0], ips_medium: this.bySt[1], ips_weak: this.bySt[2],
      ips_attributed: this.roles[0], ips_shared_egress: this.roles[1], ips_claimed: this.roles[2],
      ips_authorized: this.authIps, thin_ips: this.thin, requests: this.req,
      by_category: Object.fromEntries([...this.catIps.keys()].sort(cmpStr).map((c) => [c, this.catIps.get(c)])) };
  }
  /** report.cisa.hits (the session and address fields) and the indicators' sessions, ips,
   * first and last */
  fillHits(rc, m) {
    const h = rc.hits;
    h.requests = this.req;
    h.by_category = Object.fromEntries([...this.catIps.keys()].sort(cmpStr).map((c) =>
      [c, { requests: this.catReq.get(c), sessions: this.catSes.get(c) || 0, ips: this.catIps.get(c) }]));
    h.by_strength = { strong: this.ses[0], medium: this.ses[1], weak: this.ses[2] };
    h.sessions = this.ses[0] + this.ses[1] + this.ses[2];
    h.ips = this.matching;
    h.ips_attributed = this.roles[0];
    h.ips_shared_egress = this.roles[1];
    h.ips_claimed = this.roles[2];
    h.weak_only_sessions = this.ses[2];
    h.authorized_sessions = this.authSes;
    cisa.fillIndicators(rc, m, this.ids);
  }
}

/** The fold of one detect run's ip: sessions (IpPart of every partition at once) */
export class IpFold {
  /** `cells`: keep the asset engagement cells (Config.assets_enabled, DESIGN.md 27) */
  constructor(W, { cells = true } = {}) { this.W = W; this.accs = new Map(); this.cells = cells; }
  add(a, att, known) {
    if (a.kind !== "ip") return;
    const ip = addressOf(a.entity);
    let p = this.accs.get(ip);
    if (p === undefined) this.accs.set(ip, p = new IpAcc(ip));
    p.add(a, att, known, this.W, this.cells);
  }
}

// ------------------------------------------------------------------------------ known nets

/** The /24 (/64) of every ip: profile address of the baseline, built afresh on each call (once
 * per detect run): a live pipeline learns and evicts profiles between polls, so a cache keyed
 * on the store could keep an evicted network or miss a learned one (ipstats.known_nets) */
export function knownNets(profiles, cfg) {
  if (!profiles || !profiles.profiles) return new Set();
  const nets = new Set();
  for (const e of profiles.profiles.keys()) {
    if (e.startsWith("ip:")) nets.add(subnetOf(addressOf(e), cfg.net_prefix_v4, cfg.net_prefix_v6));
  }
  return nets;
}

// ------------------------------------------------------------------------------ build

/** The technique id of a MITRE string ("T1190 Exploit ..." -> "T1190") and its name */
function mitreSplit(s) {
  const t = String(s).trim();
  const m = /^(\S+)\s*(.*)$/s.exec(t);
  return m ? [m[1], m[2].trim()] : [t, ""];
}

const libMitre = (defs) => {
  const out = new Map();
  for (const d of defs || []) out.set(d.id, [...new Set((d.mitre || []).map((s) => mitreSplit(s)[0]))].sort(cmpStr));
  return out;
};

/** The numbers of one address both the population and its row need */
function derive(ip, p, t, nets, cfg, W) {
  const net = subnetOf(ip, cfg.net_prefix_v4, cfg.net_prefix_v6);
  const regular = p !== null;
  let first = regular ? p.first : t[2], last = regular ? p.last : t[3];
  if (regular && t) { if (t[2] < first) first = t[2]; if (t[3] > last) last = t[3]; }
  const active = (regular ? p.active : 0.0) + (t ? t[8] : 0.0);
  const bkts = new Set(regular ? p.bkts : []);
  const days = new Set(regular ? p.days : []);
  if (t) {
    for (const [d] of t[10]) days.add(d);
    if (W.buckets) {
      const [pairs, ku] = thinKeys(t, W);
      for (const [k] of pairs) bkts.add(bucketOf(k * ku, W));
    }
  }
  const buckets = [...bkts].sort((a, b) => a - b);
  const baseline = regular && p.known ? "returning" : nets.has(net) ? "new_in_known_net" : "new";
  const requests = (regular ? p.requests : 0) + (t ? t[1] : 0);
  const forwarded = (regular ? p.fwd : 0) + (t ? t[7] : 0);
  const d = { ip, net, first, last, active, buckets, days: days.size, baseline, requests,
    sessions: (regular ? p.sessions : 0) + (t ? t[0] : 0),
    bytes_in: (regular ? p.bytes_in : 0) + (t ? t[4] : 0),
    bytes_out: (regular ? p.bytes_out : 0) + (t ? t[5] : 0),
    block: (regular ? p.waf[0] : 0) + (t ? t[6] : 0), detect: regular ? p.waf[1] : 0,
    sab: regular ? p.sab : 0, forwarded, spoofed: regular ? p.spoofed : 0,
    direct: regular ? p.direct : false, regular };
  if (regular) {
    d.paths = p.paths;
    d.ppm = pyRound(p.paths / Math.max(active / 60, 1), 2);
    d.nHosts = p.hosts.size;
    d.aggr = p.paths >= SPRAY_MIN_PATHS && (d.ppm >= SPRAY_MIN_PPM || d.nHosts >= SPRAY_MIN_HOSTS) ? "spray" : "focused";
  }
  return d;
}

/** The key with the largest count ("" and "(other)" never), ties by code point; "" when none */
const topKey = (m) => {
  let best = "", bn = 0;
  for (const [k, n] of m) {
    if (!k || k === "(other)") continue;
    if (n > bn || (n === bn && cmpStr(k, best) < 0)) { best = k; bn = n; }
  }
  return best;
};

/**
 * report.ips at the end of detect (after prun.finish and the anomaly cut). `fold`: the
 * IpFold; `lives`/`types`: detect's sessions and flags; `prun`: the PatternRun or null;
 * `run`: the AggRun (thin, signins); `state`: the engine state (profiles); `report`: the
 * report so far (sources, anomalies, campaigns, enrichment, anomalies_truncated).
 * compared=false (a targeted run without a baseline, splunk/DESIGN.md 22.12): seen-before is
 * not answered, so every row's baseline, totals.baseline, totals.new_malicious, series.new and
 * compare.*.new are null.
 */
export function build({ fold, lives, types, prun = null, run = null, state, report, window, targeted = false,
  top = IPS_TOP, anomalousMax = IPS_ANOMALOUS_MAX, cisaMax = IPS_CISA_MAX, defs = null, assetsCase = null, log = null,
  compared = true, tlPointsMax = TL_POINTS_MAX }) {
  const cfg = state.cfg;
  const W = fold ? fold.W : windowUnit(window);
  const accs = fold ? fold.accs : new Map();
  const thin = (run && run.thin instanceof Map) ? run.thin : new Map();
  const signins = (run && run.signins instanceof Map) ? run.signins : new Map();
  const nets = compared ? knownNets(state.profiles, cfg) : new Set();
  const src = report.sources || {};
  // the extras counts, from the parse stats when the pattern layers did not fill the sources
  const nSignin = Math.trunc(src.aad_signin || 0) || Math.trunc(mget(report.parse_stats, "extras_aad_signin"));
  const nMde = Math.trunc(src.mde_proc || 0) || Math.trunc(mget(report.parse_stats, "extras_mde_proc"));
  const hasSignin = nSignin > 0;
  const enriched = ENRICHED.has(report.enrichment);

  // the lives of each address (lives order: (start, entity))
  const L = new Map();
  lives.forEach((x, j) => {
    if (x.kind !== "ip") return;
    const ip = addressOf(x.entity);
    let l = L.get(ip);
    if (l === undefined) L.set(ip, l = { js: [], anomalies: 0, types: new Set(), maxsev: 0, req: 0, fstart: null, fatt: new Set() });
    l.js.push(j);
    l.req += x.requests;
    if (x.maxsev > l.maxsev) l.maxsev = x.maxsev;
    if (types[j].length) {
      l.anomalies++;
      for (const t of types[j]) l.types.add(t);
      if (l.fstart === null || x.start < l.fstart) l.fstart = x.start;
      const att = x.pat ? x.pat[1] : null;
      if (att) l.fatt.add(att[0]);
    }
  });

  // ---- population (every address, thin-only ones included)
  const T = { ips: 0, thin_ips: 0, thin_requests: 0, sessions: 0, requests: 0, bytes_in: 0, bytes_out: 0,
    anomalous: 0, base: { returning: 0, new_in_known_net: 0, new: 0 }, blocked: 0, detect: 0, sab: 0, ipsSab: 0,
    spray: 0, focused: 0, forwarded: 0, spoofed: 0, ipsFwd: 0, dto: 0 };
  const series = { ips: new Array(W.buckets).fill(0), new: new Array(W.buckets).fill(0), requests: new Array(W.buckets).fill(0) };
  const hist = { duration: new Array(DUR_EDGES.length + 1).fill(0), requests: new Array(REQ_EDGES.length + 1).fill(0) };
  const geoA = new Map(), geoC = new Map();
  const RES = new Resources();
  // Memory: nothing per address outlives its iteration but the [ip, requests] pair of a
  // non-anomalous address (row selection); the compare sides are summed here, and the kept
  // rows derive their numbers again below (splunk/PERFORMANCE.md, Threat IPs).
  const ranges = compareRanges(W);
  const sides = ranges ? [ranges.previous, ranges.current].map(([from, to]) => ({ from, to, ips: 0, nw: 0 })) : [];
  let nRegular = 0;
  const others = [];            // [ip, requests] of the regular addresses without an anomaly
  const addPop = (d, t) => {
    T.ips++;
    T.sessions += d.sessions; T.requests += d.requests; T.bytes_in += d.bytes_in; T.bytes_out += d.bytes_out;
    T.blocked += d.block; T.detect += d.detect;
    T.sab += d.sab; if (d.sab > 0) T.ipsSab++;
    T.forwarded += d.forwarded; T.spoofed += d.spoofed; if (d.forwarded > 0) T.ipsFwd++;
    if (d.direct) T.dto++;
    for (const b of d.buckets) series.ips[b]++;
    if (t && W.buckets) for (const [b, n] of thinRequests(t, W)) series.requests[b] += n;
    for (const x of sides) {
      if (d.buckets.some((b) => b >= x.from && b < x.to)) x.ips++;
      if (d.baseline === "new" && d.regular && d.buckets.length && d.buckets[0] >= x.from && d.buckets[0] < x.to) x.nw++;
    }
  };
  const cm = cisa.forCfg(cfg);
  const ct = cm !== null ? new CisaTotals() : null;
  const pstats = report.parse_stats instanceof Map ? Object.fromEntries(report.parse_stats) : (report.parse_stats || {});
  const rc0 = report.cisa;
  const cst = cm !== null
    ? ((rc0 && typeof rc0 === "object" && rc0.status) || cisa.status(cm, pstats)) : "off";
  const cisaOn = cst === "on" || cst.startsWith("partial");
  // Front Door WAF or Application Gateway firewall records (agwf), as xmetrics.run_context
  const dataWaf = (src.waf || 0) > 0 || mget(report.parse_stats, "waf") > 0 || (src.agwf || 0) > 0 || mget(report.parse_stats, "agwf") > 0;
  // asset engagement (DESIGN.md 27): null when Config.assets_enabled is off
  const assetsOn = cfg.assets_enabled !== false && (!fold || fold.cells !== false);
  const apop = assetsOn ? new assets.AssetPop(W.buckets, cisaOn, dataWaf) : null;
  const ccand = [];             // [-strength rank, -requests, ip] of the qualifying regular addresses
  for (const ip of [...accs.keys()].sort(cmpStr)) {
    const p = accs.get(ip), t = thin.get(ip) || null;
    const d = derive(ip, p, t, nets, cfg, W);
    const cx = ct !== null ? ipCisa(p, t) : null;
    if (cx !== null) ct.add(cx, true);
    nRegular++;
    addPop(d, t);
    // baseline classes and "new" cover the addresses with a regular session (as Python)
    if (compared) {
      T.base[d.baseline]++;
      if (d.baseline === "new" && d.buckets.length) series.new[d.buckets[0]]++;
    }
    for (const [b, n] of p.reqByBucket) series.requests[b] += n;
    if (d.aggr === "spray") T.spray++; else T.focused++;
    hist.duration[bisectRight(DUR_EDGES, pyRound(d.last - d.first, 3))]++;
    hist.requests[bisectRight(REQ_EDGES, d.requests)]++;
    RES.add(p);
    const l = L.get(ip);
    if (l && l.anomalies) T.anomalous++;
    else if (cx !== null && cisa.qualifies(cx.sum)) ccand.push([-cisa.RANK[cisa.summaryStrength(cx.sum)], -d.requests, ip]);
    else others.push([ip, d.requests]);
    if (enriched) {
      const ka = topKey(p.asns), kc = topKey(p.countries);
      if (ka) geoA.set(ka, (geoA.get(ka) || 0) + 1);
      if (kc) geoC.set(kc, (geoC.get(kc) || 0) + 1);
    }
  }
  for (const [ip, t] of thin) {
    if (accs.has(ip)) continue;
    const d = derive(ip, null, t, nets, cfg, W);
    const cx = ct !== null ? ipCisa(null, t) : null;
    if (cx !== null) ct.add(cx, false);
    T.thin_ips++; T.thin_requests += t[1];
    addPop(d, t);
  }

  // ---- row selection (23.5)
  const anomalous = [...L.entries()].filter(([ip, l]) => l.anomalies > 0 && accs.has(ip))
    .map(([ip, l]) => [ip, l]);
  anomalous.sort((x, y) => (y[1].maxsev - x[1].maxsev) || (y[1].anomalies - x[1].anomalies) ||
    (y[1].req - x[1].req) || cmpStr(x[0], y[0]));
  const cutAnom = Math.max(0, anomalous.length - anomalousMax);
  const keep = new Set(anomalous.slice(0, anomalousMax).map((x) => x[0]));
  ccand.sort((x, y) => (x[0] - y[0]) || (x[1] - y[1]) || cmpStr(x[2], y[2]));
  for (const [, , ip] of ccand.slice(0, cisaMax)) keep.add(ip);
  // a qualifying address beyond the CISA cap still competes for the top by requests
  for (const [, nreq, ip] of ccand.slice(cisaMax)) others.push([ip, -nreq]);
  others.sort((x, y) => (y[1] - x[1]) || cmpStr(x[0], y[0]));
  for (const [ip] of others.slice(0, top)) keep.add(ip);

  // ---- rows
  // the library definitions behind attacks[].mitre: the run's, or `defs` (Python's build(defs=))
  if (defs === null) defs = prun && prun.ctx && prun.ctx.lib ? prun.ctx.defs || [] : [];
  const lm = libMitre(defs);
  defs = new Map(defs.map((d) => [d.id, d]));
  const campOf = (cid) => (prun && prun.ps && prun.ps.campaigns ? prun.ps.campaigns.get(cid) || null : null);
  const kcOf = (cid) => {
    const c = campOf(cid);
    return c ? c.kill_chain || null : null;
  };
  // the web stages of the reported anomalies, by address
  const anStages = new Map();
  for (const a of report.anomalies || []) {
    if (a.kind !== "ip" || typeof a.entity !== "string") continue;
    const ip = addressOf(a.entity);
    if (!keep.has(ip)) continue;
    if (!anStages.has(ip)) anStages.set(ip, new Set());
    for (const [st] of entries(a.stages)) if (KILL_CHAIN.includes(st)) anStages.get(ip).add(st);
  }
  // MITRE names from the strings that gave a row its technique ids (23.5)
  const names = new Map();
  const offerName = (str) => {
    const [tid, nm] = mitreSplit(str);
    if (!tid) return null;
    if (!names.has(tid)) names.set(tid, new Set());
    names.get(tid).add(nm);
    return tid;
  };
  const rows = [];
  for (const ip of keep) {
    const p = accs.get(ip), t = thin.get(ip) || null, d = derive(ip, p, t, nets, cfg, W), l = L.get(ip) || { js: [], anomalies: 0, types: new Set(), maxsev: 0, fstart: null, fatt: new Set() };
    const attacks = [];
    for (const [id, [ns, nr, nb, nok]] of p.attacks) {
      if (!l.fatt.has(id)) continue;
      const def = defs.get(id);
      if (def) for (const m of def.mitre || []) offerName(m);
      attacks.push({ id, sessions: ns, requests: nr, blocked: nb, failed: Math.max(0, nr - nb - nok), succeeded: nok,
        succeeded_basis: "status_2xx", corroborated: 0, mitre: [...(lm.get(id) || [])] });
    }
    attacks.sort((x, y) => (y.requests - x.requests) || cmpStr(x.id, y.id));
    const cids = new Set();
    if (prun) for (const j of l.js) { const c = prun.memberOf.get(j); if (c) cids.add(c); }
    const campaigns = [...cids].sort(cmpStr);
    const devices = new Set();
    let fullChain = false, fullObs = false, fullInf = false;
    const mitre = new Set();
    for (const a of attacks) for (const m of a.mitre) mitre.add(m);
    const stg = new Set(anStages.get(ip) || []);
    for (const cid of campaigns) {
      for (const dv of (prun && prun.devicesOf && prun.devicesOf.get(cid)) || []) devices.add(dv);
      const kc = kcOf(cid);
      if (kc) {
        if (kc.full_chain) fullChain = true;
        if (kc.full_chain_observed) fullObs = true;
        if (kc.full_chain_inferred) fullInf = true;
        if (kc.confirmed_by) {
          // ipstats.py: each campaign holding the pattern with a strong-join post-exploit episode
          const pats = campOf(cid).patterns || {};
          for (const a of attacks) if (Object.hasOwn(pats, a.id)) a.corroborated++;
        }
        for (const [st] of entries(kc.stages)) if (KILL_CHAIN.includes(st)) stg.add(st);
        for (const m of kc.mitre || []) { const tid = offerName(m); if (tid) mitre.add(tid); }
      }
    }
    let fm = null;
    if (l.anomalies > 0) {
      const c = [];
      if (p.stg !== null) c.push(p.stg);
      if (p.fbIp > 0) c.push(p.fbIp);
      fm = c.length ? Math.min(...c) : l.fstart;
    }
    const row = {
      ip, net: d.net, first_seen: d.first, last_seen: d.last,
      duration_s: pyRound(d.last - d.first, 3), active_s: pyRound(d.active, 3), days_seen: d.days, buckets: d.buckets,
      baseline: compared ? d.baseline : null,
      requests: d.requests, sessions: d.sessions, bytes_in: d.bytes_in, bytes_out: d.bytes_out,
      status: { "2xx": p.status[0], "3xx": p.status[1], "4xx": p.status[2], "5xx": p.status[3], none: p.status[4] },
      waf: { block: d.block, detect: p.waf[1], challenge: p.waf[2], log: p.waf[3], allow: p.waf[4] },
      success_after_block: p.sab,
      signins: hasSignin ? { failed: (signins.get(ip) || [0, 0])[0], ok: (signins.get(ip) || [0, 0])[1] } : null,
      anomalies: l.anomalies, types: TYPE_ORDER.filter((x) => l.types.has(x)), max_severity: l.maxsev,
      verdict: null, max_risk: null,
      attacks, stages: KILL_CHAIN.filter((x) => stg.has(x)), mitre: [...mitre].sort(cmpStr),
      assets: { hosts: sortedNames(p.okHosts), n_hosts: p.hosts.size, afd: sortedNames(p.afd), apim_apis: sortedNames(p.apis),
        app_sites: sortedNames(p.apps), origins: sortedNames(p.origins) },
      direct_to_origin: p.direct,
      devices: sortedNames(devices), campaigns: campaigns.slice(0, LIST_CAP), full_chain: fullChain,
      full_chain_observed: fullObs, full_chain_inferred: fullInf && !fullObs,
      paths: d.paths, paths_per_min: d.ppm, aggressiveness: d.aggr,
      first_malicious: fm, time_to_detect_s: fm === null ? null : pyRound(fm - d.first, 3),
      time_to_block_s: fm === null || !(p.fbIp > 0) ? null : pyRound(Math.max(0.0, p.fbIp - fm), 3),
      attribution: { direct: d.requests - d.forwarded, forwarded: d.forwarded, spoofed_claims: d.spoofed,
        direct_share: d.requests ? pyRound((d.requests - d.forwarded) / d.requests, 4) : 0.0 },
      ...rowResources(p, RES),
      cisa: ct !== null ? cisa.ipRow(ipCisa(p, t)) : null,
      classify: RU.address(l.js.map((j) => {
        const x = lives[j];
        const xr = x.xr || [null, null, null, null];
        return { cls: x.cls ?? 0, start: x.start, end: x.end ?? x.start, requests: x.requests, entity: x.entity,
          seq: xr[0], post: xr[2], camp: prun ? (prun.memberOf.get(j) ?? null) : null, peers: x.peers || [],
          rxl: x.rxl || 0, rxh: x.rxh || 0, sid: x.sid ?? null };
      }), cfg),
      // no window: no time lapse (ips.timeline.rows_with = 0)
      timeline: W.buckets ? rowTimeline(p, t, l.js, lives, types, W) : null,
    };
    if (enriched) { row.asn = topKey(p.asns); row.country = topKey(p.countries); }
    rows.push(row);
  }
  rows.sort((x, y) => (y.anomalies - x.anomalies) || (y.requests - x.requests) || cmpStr(x.ip, y.ip));
  const tlBlock = timelineCap(rows, tlPointsMax);

  // ---- other, totals
  const other = { ips: T.ips - rows.length, sessions: T.sessions, requests: T.requests, bytes_in: T.bytes_in,
    bytes_out: T.bytes_out, blocked_requests: T.blocked, anomalous: cutAnom,
    cisa_ips: ct !== null ? ct.matching - rows.filter((r) => r.cisa !== null).length : 0 };
  for (const r of rows) {
    other.sessions -= r.sessions; other.requests -= r.requests; other.bytes_in -= r.bytes_in;
    other.bytes_out -= r.bytes_out; other.blocked_requests -= r.waf.block;
  }
  let signinTotals = null;
  if (hasSignin) {
    let f = 0, o = 0, nw = 0;
    for (const [ip, [a, b]] of signins) { f += a; o += b; if (!accs.has(ip) && !thin.has(ip)) nw++; }
    signinTotals = { failed: f, ok: o, ips: signins.size, ips_without_web: targeted ? null : nw };
  }
  const totals = {
    ips: T.ips, thin_ips: T.thin_ips, thin_requests: T.thin_requests,
    sessions: T.sessions, requests: T.requests, bytes_in: T.bytes_in, bytes_out: T.bytes_out,
    anomalous: T.anomalous, likely_malicious: null, suspicious: null, benign_anomalous: null,
    verdicts_complete: cutAnom === 0 && !report.anomalies_truncated,
    baseline: compared ? { ...T.base } : null, new_malicious: null,
    blocked_requests: T.blocked, blocked_share: T.requests ? pyRound(T.blocked / T.requests, 4) : 0.0, waf_detect: T.detect,
    success_after_block: T.sab, ips_success_after_block: T.ipsSab,
    malicious_blocked: null, median_time_to_block_s: null, median_time_to_detect_s: null,
    aggressiveness: { spray: T.spray, focused: T.focused },
    attribution: { direct: T.requests - T.forwarded, forwarded: T.forwarded, spoofed_claims: T.spoofed, ips_forwarded: T.ipsFwd },
    direct_to_origin: T.dto,
    signins: signinTotals,
    resources: RES.totals(),
    cisa: null,
  };
  if (ct !== null) {
    totals.cisa = ct.totals(cm, cst);
    const rc = report.cisa;
    if (rc && typeof rc === "object" && rc.hits !== null && rc.hits !== undefined) ct.fillHits(rc, cm);
  }
  let compare = null;
  if (ranges) {
    const side = ({ from, to, ips, nw }) => {
      let req = 0;
      for (let b = Math.max(0, from); b < Math.min(to, W.buckets); b++) req += series.requests[b];
      return { from, to, ips, new: compared ? nw : null, requests: req, malicious: null };
    };
    compare = { basis: ranges.basis, previous: side(sides[0]), current: side(sides[1]) };
  }
  const out = {
    version: IPS_VERSION, unit: W.unit, t0: W.t0, buckets: W.buckets,
    data: { waf: dataWaf, signin: hasSignin, defender: nMde > 0, cisa: cisaOn },
    caps: { anomalous: anomalousMax, top, cisa: cisaMax, timeline: { buckets_per_row: TL_BUCKETS_MAX, points: tlPointsMax } },
    rows_total: nRegular, rows_kept: rows.length,
    totals,
    series: { ...series, new: compared ? series.new : null, malicious: null },
    compare,
    hist: { duration_edges_s: [...DUR_EDGES], duration: hist.duration, requests_edges: [...REQ_EDGES], requests: hist.requests },
    other,
    attack_types: null, assets: null, mitre: mitreNames(names),
    timeline: tlBlock,
    rows,
  };
  if (enriched) {
    const g = (m) => [...m].sort((x, y) => (y[1] - x[1]) || cmpStr(x[0], y[0])).slice(0, GEO_TOP).map(([k, n]) => [k, n, null]);
    out.geo = { asn: g(geoA), country: g(geoC) };
  }
  report.assets = apop === null ? null : buildAssets({ apop, accs, thin, L, keep, prun, lives, defs, W, dataWaf,
    cisaOn, targeted, cutAnom, nIps: T.ips, assetsCase, log });
  return out;
}

const MATRIX_COLS = CR.matrix_cols;

/** ipstats._row_timeline: rows[].timeline of a kept address. The sparse buckets of its ip:
 * sessions (`js`, lives order) at the step of its own span, by the bucket each session started
 * in; `active` counts the sessions running in a bucket; status and WAF from the IpAcc fold; the
 * thin sessions as [start, unit, requests] triples. Dense arrays of nb <= 400, per row only. */
function rowTimeline(p, t, js, lives, types, W) {
  const [step, t0, nb] = timelineStep(p.first, p.last);
  const b0 = Math.floor(p.first / step), hi = nb - 1;
  const clamp = (i) => (i < 0 ? 0 : i > hi ? hi : i);
  const started = new Array(nb).fill(0), anom = new Array(nb).fill(0), req = new Array(nb).fill(0);
  const msev = new Array(nb).fill(0), tier = new Array(nb).fill(-1), exm = new Array(nb).fill(0);
  const diff = new Array(nb + 1).fill(0);
  for (const j of js) {
    const x = lives[j];
    const i = clamp(Math.floor(x.start / step) - b0), ie = clamp(Math.floor((x.end ?? x.start) / step) - b0);
    started[i]++;
    req[i] += x.requests;
    if (types[j].length) anom[i]++;
    if (x.maxsev > msev[i]) msev[i] = x.maxsev;
    const c = unpack(x.cls ?? 0);
    const tr = TL_TIERS.indexOf(c.a);
    if (tr > tier[i]) tier[i] = tr;
    exm[i] |= 1 << MATRIX_COLS.indexOf(c.p);
    diff[i]++;
    diff[ie + 1]--;
  }
  const [keys, vals] = p.tlPairs();
  const tal = new Map();
  let missing = js.length !== p.sessions;
  keys.forEach((k, n) => {
    let i = k - b0;
    if (!(i >= 0 && i < nb)) { missing = true; i = clamp(i); }
    const w = tal.get(i);
    tal.set(i, w === undefined ? [...vals[n]] : w.map((v, c) => v + vals[n][c]));
  });
  const out = [];
  const zero = new Array(TL_N).fill(0);
  let act = 0;
  for (let i = 0; i < nb; i++) {
    act += diff[i];
    let v = tal.get(i);
    if (started[i] || act > 0 || req[i] || v !== undefined) {
      v = v || zero;
      out.push([i, started[i], act, anom[i], req[i], v[5], v[0], v[1], v[2], v[3], v[4], v[6], v[7], v[8], v[9],
        msev[i], tier[i], exm[i]]);
    }
  }
  return { step, t0, nb, rows: out, thin: rowThin(t, W), tally_missing: missing ? 1 : 0 };
}

/** ipstats._row_thin: [start_s, unit_s, requests] of a thin tally in the window's unit, the
 * requests of keys past the cap on the last kept key */
function rowThin(t, W) {
  if (!t) return [];
  const [pairs, ku] = thinKeys(t, W);
  const d = new Map();
  let rest = t[1];
  for (const [k, n] of pairs) if (n) { d.set(k, (d.get(k) || 0) + n); rest -= n; }
  if (rest > 0) {
    const last = pairs.length ? pairs[pairs.length - 1][0] : Math.floor(t[2] / ku);
    d.set(last, (d.get(last) || 0) + rest);
  }
  return [...d.keys()].sort((x, y) => x - y).map((k) => [k * ku, ku, d.get(k)]);
}

/** ipstats._timeline_cap: the points cap in build order (finish never touches a timeline); the
 * ips.timeline block */
function timelineCap(rows, max) {
  let pts = 0, withTl = 0, omitted = 0;
  for (const r of rows) {
    const tl = r.timeline;
    if (tl === null) continue;
    const n = tl.rows.length + tl.thin.length;
    if (pts + n > max) { r.timeline = null; r.timeline_omitted = true; omitted++; }
    else { pts += n; withTl++; }
  }
  return { version: 1, basis: "session_start", steps: [...TL_STEPS], cols: [...TL_COLS], exec_bits: [...MATRIX_COLS],
    tiers: [...TL_TIERS], tier_basis: "signals", buckets_max: TL_BUCKETS_MAX, points_max: max, rows_with: withTl,
    rows_total: rows.length, points: pts, omitted_rows: omitted };
}

/** report.assets (DESIGN.md 27): the asset population over every address in code point order
 * (Python's spill stream), then assets.build over the kept rows */
function buildAssets({ apop, accs, thin, L, keep, prun, lives, defs, W, dataWaf, cisaOn, targeted, cutAnom, nIps,
  assetsCase, log }) {
  const regs = [...accs.keys()].sort(cmpStr);
  const thins = [];
  for (const ip of thin.keys()) if (!accs.has(ip)) thins.push(ip);
  thins.sort(cmpStr);
  const infoOf = (ip) => {
    const l = L.get(ip);
    return l && l.anomalies > 0 ? { anomalies: l.anomalies, flagged: l.fatt } : null;
  };
  const NOCELLS = new Map();
  for (let i = 0, j = 0; i < regs.length || j < thins.length;) {
    let ip, p;
    if (j >= thins.length || (i < regs.length && cmpStr(regs[i], thins[j]) < 0)) { ip = regs[i++]; p = accs.get(ip); }
    else { ip = thins[j++]; p = null; }
    const t = thin.get(ip) || null;
    apop.add(ip, p !== null && p.cells.size ? p.cells : NOCELLS, t, infoOf(ip), p !== null);
  }
  const kept = new Map(), an = new Map(), sev = new Map();
  for (const ip of keep) {
    const p = accs.get(ip), t = thin.get(ip) || null;
    kept.set(ip, { cells: p.cells, rids: p.rids, req: p.requests, sab: p.sab, cx: cisaOn ? ipCisa(p, t) : null });
    const l = L.get(ip);
    sev.set(ip, l ? l.maxsev : 0);
  }
  for (const ip of L.keys()) { const x = infoOf(ip); if (x !== null) an.set(ip, x); }
  let camps = new Map(), merged = new Map();
  if (prun) {
    if (prun.memberOf) {
      for (const [j, cid] of prun.memberOf) {
        const x = lives[j];
        if (!x || x.kind !== "ip") continue;
        const ip = addressOf(x.entity);
        if (!kept.has(ip)) continue;
        if (!camps.has(ip)) camps.set(ip, new Set());
        camps.get(ip).add(cid);
      }
    }
    const cs = prun.ps && prun.ps.campaigns;
    if (cs) for (const [cid, c] of cs) if (c && c.merged_into) merged.set(cid, c.merged_into);
  } else if (assetsCase && assetsCase.campaigns && Object.keys(assetsCase.campaigns).length) {
    // run_case's campaigns / merged (the vectors)
    camps = new Map(Object.entries(assetsCase.campaigns).filter(([ip]) => kept.has(ip)).map(([ip, v]) => [ip, new Set(v)]));
    merged = new Map(Object.entries(assetsCase.merged || {}));
  }
  return assets.build(apop, { kept, an, sev, camps, merged, defs, unit: W.unit, t0: W.t0, nb: W.buckets, dataWaf,
    dataCisa: cisaOn, targeted, rowsNotKept: cutAnom, nAddresses: nIps, log });
}

// ------------------------------------------------------------------------------ Azure resources

const nkey = (x) => (x === null ? "" : x);       // a null part sorts as "" (Python: x or "")
const resSort = (x, y) => (y.requests - x.requests) || cmpStr(x.id, y.id) || cmpStr(x.type, y.type);

/** The population sums of ipstats.build: per "<cat>|<id>" key [requests, ips, blocked], and
 * the addresses per subscription and per (subscription, resource group); every address with a
 * regular session (thin tallies carry no resource) */
class Resources {
  constructor() {
    this.res = new Map();
    this.sub = new Map();      // nkey(subscription) -> ips
    this.rg = new Map();       // nkey(subscription) \u0000 nkey(rg) -> ips
    this.parsed = new Map();   // key -> resourceEntry(key)
  }
  entry(k) {
    let e = this.parsed.get(k);
    if (e === undefined) this.parsed.set(k, e = resourceEntry(k));
    return e;
  }
  add(p) {
    if (!p.rids.size) return;
    const subs = new Set(), rgs = new Set();
    for (const [k, c] of p.rids) {
      let r = this.res.get(k);
      if (r === undefined) this.res.set(k, r = [0, 0, 0]);
      r[0] += c[0]; r[1] += 1; r[2] += c[1];
      const e = this.entry(k);
      subs.add(nkey(e.subscription));
      rgs.add(nkey(e.subscription) + "\u0000" + nkey(e.resource_group));
    }
    for (const x of subs) this.sub.set(x, (this.sub.get(x) || 0) + 1);
    for (const x of rgs) this.rg.set(x, (this.rg.get(x) || 0) + 1);
  }
  /** ipstats._resource_totals */
  totals() {
    const ents = [];
    const subT = new Map(), rgT = new Map();
    for (const [k, [rq, n, bk]] of this.res) {
      const e = { ...this.entry(k), requests: rq, ips: n, malicious_ips: null, blocked: bk };
      ents.push(e);
      const sk = nkey(e.subscription), rk = sk + "\u0000" + nkey(e.resource_group);
      for (const [key, tab, base] of [[sk, subT, { subscription: e.subscription }],
        [rk, rgT, { subscription: e.subscription, resource_group: e.resource_group }]]) {
        let t = tab.get(key);
        if (t === undefined) tab.set(key, t = { ...base, t: [0, 0, 0] });
        t.t[0] += rq; t.t[1] += bk; t.t[2] += 1;
      }
    }
    ents.sort(resSort);
    const subs = [...subT].map(([k, x]) => ({ subscription: x.subscription, requests: x.t[0], ips: this.sub.get(k) || 0,
      malicious_ips: null, blocked: x.t[1], resources: x.t[2] }))
      .sort((x, y) => (y.requests - x.requests) || cmpStr(nkey(x.subscription), nkey(y.subscription)));
    const rgs = [...rgT].map(([k, x]) => ({ subscription: x.subscription, resource_group: x.resource_group,
      requests: x.t[0], ips: this.rg.get(k) || 0, malicious_ips: null, blocked: x.t[1], resources: x.t[2] }))
      .sort((x, y) => (y.requests - x.requests) || cmpStr(nkey(x.subscription), nkey(y.subscription)) ||
        cmpStr(nkey(x.resource_group), nkey(y.resource_group)));
    return { total: ents.length, rows: ents.slice(0, RES_TOTAL_CAP), subscriptions: subs.slice(0, RES_SUB_CAP),
      resource_groups: rgs.slice(0, RES_RG_CAP) };
  }
}

/** ipstats._row_resources: a row's resources (RES_ROW_CAP, by requests) and how many more */
function rowResources(p, RES) {
  const ents = [...p.rids].map(([k, [rq, bk]]) => ({ ...RES.entry(k), requests: rq, blocked: bk })).sort(resSort);
  return { resources: ents.slice(0, RES_ROW_CAP), resources_more: Math.max(0, ents.length - RES_ROW_CAP) };
}

/** {id: name}: the shortest non-empty name offered for each id, then code point order */
function mitreNames(names) {
  const out = {};
  for (const tid of [...names.keys()].sort(cmpStr)) {
    const c = [...names.get(tid)].filter((n) => n);
    c.sort((x, y) => (x.length - y.length) || cmpStr(x, y));
    out[tid] = c.length ? c[0] : "";
  }
  return out;
}

/** The compare sides of 23.5 as half-open bucket ranges, or null */
export function compareRanges(W) {
  if (!W.buckets) return null;
  const off = ((Math.floor(W.t0 / 3600) % 24) + 24) % 24;
  if (W.nDays === 1) {
    // the window's own first and second half (ipstats._compare_sides): both sides hold data
    const h = W.buckets >> 1;
    if (!h) return null;
    return { basis: "half", previous: [0, h], current: [W.buckets - h, W.buckets] };
  }
  if (W.nDays === 2) {
    const mid = Math.min(24 - off, W.buckets);
    return { basis: "day", previous: [0, mid], current: [mid, W.buckets] };
  }
  return { basis: "day", previous: [W.buckets - 2, W.buckets - 1], current: [W.buckets - 1, W.buckets] };
}

// ------------------------------------------------------------------------------ finish

/** analyse_all's tail: the verdict-dependent fields (23.2) and the final row order.
 * Idempotent. */
export function finish(report) {
  const ips = report && report.ips;
  if (!ips || !Array.isArray(ips.rows)) return report;
  const byIp = new Map();
  for (const a of report.anomalies || []) {
    if (a.kind !== "ip" || typeof a.entity !== "string") continue;
    const ip = addressOf(a.entity);
    let v = byIp.get(ip);
    if (v === undefined) byIp.set(ip, v = { verdict: null, risk: null });
    const an = a.analysis || {};
    if (an.verdict !== undefined && an.verdict !== null &&
        (v.verdict === null || (VERDICT_RANK[an.verdict] ?? -1) > (VERDICT_RANK[v.verdict] ?? -1))) v.verdict = an.verdict;
    if (typeof an.risk_score === "number" && (v.risk === null || an.risk_score > v.risk)) v.risk = an.risk_score;
  }
  for (const r of ips.rows) {
    const v = byIp.get(r.ip);
    r.verdict = v ? v.verdict : null;
    r.max_risk = v ? v.risk : null;
  }
  // the IP allow-list (DESIGN.md 29): suppressed rows (marked, with anomalies, no conflict) keep
  // their verdict and risk but leave the totals and rankings and sort last. Without
  // report.allowlist the set is empty and everything below is exactly as before.
  const allow = Object.prototype.hasOwnProperty.call(report, "allowlist");
  const sup = new Set();
  if (allow) {
    for (const r of ips.rows) {
      const m = r.allowlist;
      if (m && typeof m === "object" && !Array.isArray(m) && !(m.conflict && m.conflict.length) && r.anomalies > 0) sup.add(r.ip);
    }
  }
  const kept = sup.size ? ips.rows.filter((r) => !sup.has(r.ip)) : ips.rows;
  const LM = kept.filter((r) => r.verdict === "likely_malicious");
  const t = ips.totals;
  t.likely_malicious = LM.length;
  t.suspicious = kept.filter((r) => r.verdict === "suspicious").length;
  t.benign_anomalous = kept.filter((r) => r.verdict === "benign").length;
  if (allow) t.allowlisted = sup.size;
  // null when seen-before was not compared (a targeted run without a baseline)
  t.new_malicious = t.baseline === null || t.baseline === undefined ? null : LM.filter((r) => r.baseline === "new").length;
  const blocked = LM.filter((r) => r.time_to_block_s !== null);
  t.malicious_blocked = blocked.length;
  t.median_time_to_block_s = median(blocked.map((r) => r.time_to_block_s));
  t.median_time_to_detect_s = median(LM.filter((r) => r.time_to_detect_s !== null).map((r) => r.time_to_detect_s));
  const mal = new Array(ips.buckets).fill(0);
  for (const r of LM) for (const b of r.buckets) if (b >= 0 && b < mal.length) mal[b]++;
  ips.series.malicious = mal;
  if (ips.compare) {
    for (const k of ["previous", "current"]) {
      const s = ips.compare[k];
      s.malicious = LM.filter((r) => r.buckets.some((b) => b >= s.from && b < s.to)).length;
    }
  }
  // attack types
  const at = new Map();
  for (const r of kept) {
    for (const a of r.attacks) {
      let c = at.get(a.id);
      if (c === undefined) at.set(a.id, c = { id: a.id, ips: 0, likely_malicious: 0, sessions: 0, requests: 0, blocked: 0,
        failed: 0, succeeded: 0, succeeded_basis: "status_2xx", corroborated: 0, mitre: new Set() });
      c.ips++;
      if (r.verdict === "likely_malicious") c.likely_malicious++;
      c.sessions += a.sessions; c.requests += a.requests; c.blocked += a.blocked; c.failed += a.failed;
      c.succeeded += a.succeeded;
      c.corroborated += a.corroborated || 0;
      for (const m of a.mitre) c.mitre.add(m);
    }
  }
  ips.attack_types = [...at.values()].map((c) => ({ ...c, mitre: [...c.mitre].sort(cmpStr) }))
    .sort((x, y) => (y.ips - x.ips) || (y.requests - x.requests) || cmpStr(x.id, y.id));
  // assets of the anomalous rows
  const as = new Map();
  const put = (kind, name, r) => {
    const k = kind + "\u0000" + name;
    let c = as.get(k);
    if (c === undefined) as.set(k, c = { kind, name, ips: 0, likely_malicious: 0 });
    c.ips++;
    if (r.verdict === "likely_malicious") c.likely_malicious++;
  };
  for (const r of kept) {
    if (!(r.anomalies > 0)) continue;
    for (const n of r.assets.hosts) put("host", n, r);
    for (const n of r.assets.apim_apis) put("api", n, r);
    for (const n of r.assets.app_sites) put("app", n, r);
    for (const n of r.assets.origins) put("origin", n, r);
    for (const n of r.devices) put("device", n, r);
  }
  ips.assets = [...as.values()].sort((x, y) => (y.likely_malicious - x.likely_malicious) || (y.ips - x.ips) ||
    cmpStr(x.kind, y.kind) || cmpStr(x.name, y.name)).slice(0, ASSETS_TOP);
  const R = ips.totals && ips.totals.resources;
  if (R && typeof R === "object") {
    const mRes = new Map(), mSub = new Map(), mRg = new Map();
    const bump = (m, k) => m.set(k, (m.get(k) || 0) + 1);
    for (const r of LM) {
      const subs = new Set(), rgs = new Set();
      for (const e of r.resources || []) {
        bump(mRes, e.id + "\u0000" + e.type);
        subs.add(nkey(e.subscription));
        rgs.add(nkey(e.subscription) + "\u0000" + nkey(e.resource_group));
      }
      for (const k of subs) bump(mSub, k);
      for (const k of rgs) bump(mRg, k);
    }
    for (const e of R.rows || []) e.malicious_ips = mRes.get(e.id + "\u0000" + e.type) || 0;
    for (const e of R.subscriptions || []) e.malicious_ips = mSub.get(nkey(e.subscription)) || 0;
    for (const e of R.resource_groups || []) e.malicious_ips = mRg.get(nkey(e.subscription) + "\u0000" + nkey(e.resource_group)) || 0;
  }
  if (ips.geo) {
    for (const [k, list] of [["asn", "asn"], ["country", "country"]]) {
      for (const e of ips.geo[list]) e[2] = LM.filter((r) => r[k] === e[0]).length;
    }
  }
  ips.rows.sort((x, y) => (sup.has(x.ip) - sup.has(y.ip)) || ((y.max_risk ?? -1) - (x.max_risk ?? -1)) || (y.anomalies - x.anomalies) ||
    (y.requests - x.requests) || cmpStr(x.ip, y.ip));
  return report;
}
