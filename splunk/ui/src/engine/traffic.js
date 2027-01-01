// traffic.py: user-agent rotation and site-wide spikes, repeated parameter names and request-
// header sets (design 0.1.7 section 4 with review R17, R18, R29, R30, R38). Descriptive only:
// no signal, score, verdict, execution label, campaign or High-fidelity family reads them.
// Integers and comparisons first; shares with / and pyRound; the KMV estimate is
// floor((k - 1) * 2^32 / kth) in doubles (R17); medians are the lower median.

import { BROWSERS } from "./config.js";
import { EXPECTED_HEADERS, HP_AFD, HP_APP, HP_LOGGED } from "./parser.js";
import { hash32 } from "./hash.js";
import { pyRound, reprFloat } from "./pyfmt.js";
import { cmpStr } from "./pystr.js";
import GEN_TABLES from "./generated/tables.json" with { type: "json" };

const T = GEN_TABLES.traffic;
export const TRAFFIC_VERSION = T.version;
export const SET_CAP = T.set_cap, SET_TOP = T.set_top, IP_UA_SLOTS = T.ip_ua_slots;
export const IP_NAMES = T.ip_names, SPIKE_TOP = T.spike_top, MAX_BUCKETS = T.max_buckets;
export const HPP_TEXT = "repeated parameter names (common in multi-select forms; can also be HTTP parameter " +
  "pollution)";
export const CAPS_NOTE = "user agents are client-written; header names and parameter names only, no values";

const get = (m, k) => (m instanceof Map ? m.get(k) : m == null ? undefined : m[k]);
const entries = (m) => (m instanceof Map ? [...m] : Object.entries(m || {}));
const r_ = (x, n) => pyRound(x, n);
const num = (a, b) => (a < b ? -1 : a > b ? 1 : 0);

/** traffic.lower_median */
export function lowerMedian(xs) {
  const s = [...xs].sort((a, b) => a - b);
  return s.length ? s[Math.floor((s.length - 1) / 2)] : 0;
}

const hex = (h) => "hs:" + (h >>> 0).toString(16).padStart(8, "0");
const names = (mask) => EXPECTED_HEADERS.filter((_, i) => (mask >> i) & 1);

// ------------------------------------------------------------------------------ per session

/** traffic.ua_rotation */
export function uaRotation(tr, cfg, { kind = "ip", goodBot = false, ja4s = null, ja4Share = null, uaFamilies = null } = {}) {
  const tab = get(tr, "tab") || [];
  const n = Math.trunc(get(tr, "n") || 0);
  const distinct = tab.length;
  const capped = !!get(tr, "over");
  const med = lowerMedian(tab.map((x) => x[1]));
  const sw = Math.trunc(get(tr, "sw") || 0);
  let nb = 0, tot = 0;
  for (const [f, c] of entries(uaFamilies)) {
    tot += c;
    if (BROWSERS.has(f)) nb += c;
  }
  const out = { distinct, capped, window_max: Math.trunc(get(tr, "win") || 0), switches: sw,
    switch_share: n > 1 ? r_(sw / (n - 1), 3) : null, per_ua_median: med,
    browser_share: tot ? r_(nb / tot, 3) : null, state: null, missing: [] };
  if (kind !== "ip") { out.missing.push("not_ip"); return out; }
  if (goodBot) { out.missing.push("good_bot"); return out; }
  if (n < Math.trunc(cfg.ua_rot_min_req)) { out.missing.push("few_requests"); return out; }
  if (distinct === 1 && tab[0][0] === 1) { out.missing.push("no_ua"); return out; }
  const many = distinct >= Math.trunc(cfg.ua_rot_min_distinct);
  const rot = many && out.window_max >= Math.trunc(cfg.ua_rot_min_window) && sw >= cfg.ua_rot_switch_share * (n - 1);
  const light = med <= Math.trunc(cfg.ua_rot_med_max);
  if (many && !light) out.state = "contra:stable_clients";
  else if (rot) {
    const j = entries(ja4s).filter(([x, c]) => x !== "(other)" && c > 0);
    const logged = ja4Share !== null && ja4Share !== undefined && ja4Share >= 0.5;
    out.state = logged && j.length <= 2 && !capped ? "rotating" : "rotating_or_shared";
  } else out.state = "not_rotating";
  return out;
}

/** traffic.hpp_block */
export function hppBlock(tr) {
  const h = get(tr, "hpp") || [0, 0, 0];
  const nm = [...(get(tr, "hpp_names") || [])].sort((a, b) => (b[1] - a[1]) || cmpStr(a[0], b[0]));
  const out = { requests: h[0], conflicting: h[1], max_repeat: h[2], names: nm.slice(0, 8).map((x) => x[0]),
    missing: [] };
  if (!h[0] && get(tr, "prered")) out.missing.push("pre_redacted");
  return out;
}

/** traffic.headers_block */
export function headersBlock(tr) {
  const hor = Math.trunc(get(tr, "hp_or") || 0), hand = Math.trunc(get(tr, "hp_and") || 0);
  const out = { sources: [], sets: [], sets_over: Math.trunc(get(tr, "hs_over") || 0), always: [],
    sometimes: [], browser_claim_missing: {}, missing: [] };
  if (!hor) { out.missing.push("no_headers"); return out; }
  if (hor & HP_LOGGED) out.sources.push("apim");
  if (hor & HP_APP) out.sources.push("app");
  if (hor & HP_AFD) out.sources.push("afd");
  out.sets = [...(get(tr, "hs") || [])].sort((a, b) => (b[1] - a[1]) || num(a[0], b[0])).map((x) => hex(x[0]));
  out.always = names(hand);
  out.sometimes = names(hor & ~hand);
  const bcm0 = get(tr, "bcm") || [0, 0];
  const [bal, bsf] = bcm0;
  if (hor & HP_LOGGED) {
    const bcm = {};
    if (hor & (1 << EXPECTED_HEADERS.indexOf("accept-language"))) bcm["accept-language"] = bal;
    if (hor & (1 << EXPECTED_HEADERS.indexOf("sec-fetch-site"))) bcm["sec-fetch-site"] = bsf;
    out.browser_claim_missing = bcm;
  }
  return out;
}

/** traffic.session_block: features["traffic"] of one session */
export function sessionBlock(xm, cfg, { kind, goodBot, ja4s, ja4Share, uaFamilies }) {
  const tr = xm ? get(xm, "traffic") : null;
  if (!tr) return { v: TRAFFIC_VERSION, missing: ["older_aggregate"] };
  return { v: TRAFFIC_VERSION,
    ua: uaRotation(tr, cfg, { kind, goodBot, ja4s, ja4Share, uaFamilies }),
    hpp: hppBlock(tr), headers: headersBlock(tr), missing: [] };
}

/** traffic.compact: results[].traffic */
export function compact(block, pvState) {
  if (!block || typeof block !== "object" || get(block, "ua") === undefined) return null;
  const ua = get(block, "ua"), hp = get(block, "hpp"), hd = get(block, "headers");
  return { ua: [get(ua, "distinct"), get(ua, "state")], hpp: [get(hp, "requests"), get(hp, "conflicting")],
    hs: get(hd, "sets").length, pv: pvState };
}

// ------------------------------------------------------------------------------ per run

/** traffic.bucket_unit: [unit, first bucket number, buckets] */
export function bucketUnit(window) {
  if (!window) return ["hour", 0, 0];
  const a = Number(window[0]), b = Number(window[1]);
  const u = b - a <= 14 * 86400 ? 3600 : 86400;
  const b0 = Math.floor(a / u);
  const nb = Math.min(MAX_BUCKETS, Math.floor(b / u) - b0 + 1);
  return [u === 3600 ? "hour" : "day", b0, nb];
}

function bisectLeft(a, x) {
  let lo = 0, hi = a.length;
  while (lo < hi) {
    const m = (lo + hi) >> 1;
    if (a[m] < x) lo = m + 1; else hi = m;
  }
  return lo;
}

class Kmv {
  constructor() { this.v = []; this.extra = 0; }
  add(h, k) {
    const v = this.v;
    const i = bisectLeft(v, h);
    if (i < v.length && v[i] === h) return;
    if (v.length < k) v.splice(i, 0, h);
    else if (h < v[v.length - 1]) { v.splice(i, 0, h); v.pop(); }
  }
  estimate(k) {
    const v = this.v;
    if (v.length < k) return v.length + this.extra;
    return Math.floor((k - 1) * 4294967296.0 / v[v.length - 1]) + this.extra;
  }
}

/** traffic.SiteAcc: the run-level traffic partials of one detect partition */
export class SiteAcc {
  constructor(window, cfg) {
    [this.unit, this.b0, this.nb] = bucketUnit(window);
    this.u = this.unit === "hour" ? 3600 : 86400;
    this.k = Math.trunc(cfg.ua_kmv_k);
    this.buckets = new Map();
    this.hpp = [0, 0, 0];
    this.logged = { apim: 0, app: 0, afd: 0 };
    this.sets = new Map();
    this.set_over = 0;
    this.pop = new Set();
    this.ips = new Map();
  }

  bucket(sec) {
    if (!this.nb) return -1;
    const b = Math.floor(sec / this.u) - this.b0;
    return b >= 0 && b < this.nb ? b : -1;
  }

  kmvOf(b) {
    let kb = this.buckets.get(b);
    if (kb === undefined) this.buckets.set(b, kb = new Kmv());
    return kb;
  }

  add(entity, addr, xm, rotState, probeOnly = false) {
    const tr = xm ? get(xm, "traffic") : null;
    if (!tr || probeOnly) return;
    const k = this.k;
    const perB = new Map();
    const tab = get(tr, "tab") || [];
    for (const [h, , first] of tab) {
      const b = this.bucket(first);
      if (b < 0) continue;
      this.kmvOf(b).add(h, k);
      perB.set(b, (perB.get(b) || 0) + 1);
    }
    const over = Math.trunc(get(tr, "over") || 0);
    if (over && tab.length) {
      const b = this.bucket(tab[tab.length - 1][2]);
      if (b >= 0) this.kmvOf(b).extra += over;
    }
    const h = get(tr, "hpp") || [0, 0, 0];
    this.hpp[0] += h[0];
    this.hpp[1] += h[1];
    const hor = Math.trunc(get(tr, "hp_or") || 0);
    if (hor & HP_LOGGED) this.logged.apim |= hor;
    if (hor & HP_APP) this.logged.app |= hor;
    if (hor & HP_AFD) this.logged.afd |= hor;
    let eh = null;
    for (const [hs, c] of get(tr, "hs") || []) {
      if (eh === null) {
        eh = hash32(entity, 13);
        this.pop.add(eh);
      }
      let e = this.sets.get(hs);
      if (e === undefined) {
        if (this.sets.size >= SET_CAP) { this.set_over++; continue; }
        this.sets.set(hs, e = [[], 0]);
      }
      if (!e[0].includes(eh) && e[0].length < 3) e[0].push(eh);
      e[1] += c;
    }
    if (!addr || (tab.length < 2 && !h[0])) return;
    let ip = this.ips.get(addr);
    if (ip === undefined) {
      ip = { ua: [], ua_sat: false, win: 0, rot: 0, hpp: [0, 0, 0], names: new Map(), best: [0, -1] };
      this.ips.set(addr, ip);
    }
    for (const [hh] of tab) {
      if (!ip.ua.includes(hh)) {
        if (ip.ua.length < IP_UA_SLOTS) ip.ua.push(hh);
        else ip.ua_sat = true;
      }
    }
    if (over) ip.ua_sat = true;
    const w = Math.trunc(get(tr, "win") || 0);
    if (w > ip.win) ip.win = w;
    if (rotState === "rotating" || rotState === "rotating_or_shared") ip.rot++;
    ip.hpp[0] += h[0];
    ip.hpp[1] += h[1];
    if (h[2] > ip.hpp[2]) ip.hpp[2] = h[2];
    for (const [name, c] of get(tr, "hpp_names") || []) {
      const nm = ip.names;
      if (nm.has(name)) nm.set(name, nm.get(name) + c);
      else if (nm.size < IP_NAMES) nm.set(name, c);
    }
    for (const [b, c] of [...perB].sort((x, y) => x[0] - y[0])) if (c > ip.best[0]) ip.best = [c, b];
  }

  /** the spill form (traffic.SiteAcc.to_tuple): deep copies, sorted as Python sorts them */
  toTuple() {
    const ipc = (ip) => ({ ua: [...ip.ua], ua_sat: ip.ua_sat, win: ip.win, rot: ip.rot, hpp: [...ip.hpp],
      names: new Map(ip.names), best: [...ip.best] });
    return [this.unit, this.b0, this.nb,
      [...this.buckets].sort((x, y) => x[0] - y[0]).map(([b, kb]) => [b, [...kb.v], kb.extra]),
      [...this.hpp], { ...this.logged },
      [...this.sets].sort((x, y) => x[0] - y[0]).map(([h, e]) => [h, [...e[0]], e[1]]), this.set_over,
      [...this.pop].sort((x, y) => x - y), [...this.ips].sort((x, y) => cmpStr(x[0], y[0])).map(([a, ip]) => [a, ipc(ip)])];
  }

  mergeTuple(t) {
    const k = this.k;
    for (const [b, vs, extra] of t[3]) {
      const kb = this.kmvOf(b);
      for (const h of vs) kb.add(h, k);
      kb.extra += extra;
    }
    for (let i = 0; i < 2; i++) this.hpp[i] += t[4][i];
    for (const [s, m] of Object.entries(t[5])) this.logged[s] |= m;
    for (const [h, ents, req] of t[6]) {
      let e = this.sets.get(h);
      if (e === undefined) {
        if (this.sets.size >= SET_CAP) { this.set_over++; continue; }
        this.sets.set(h, e = [[], 0]);
      }
      for (const x of ents) if (!e[0].includes(x) && e[0].length < 3) e[0].push(x);
      e[1] += req;
    }
    this.set_over += t[7];
    for (const x of t[8]) this.pop.add(x);
    for (const [addr, ip] of t[9]) {
      const cur = this.ips.get(addr);
      if (cur === undefined) { this.ips.set(addr, ip); continue; }
      for (const hh of ip.ua) {
        if (!cur.ua.includes(hh)) {
          if (cur.ua.length < IP_UA_SLOTS) cur.ua.push(hh);
          else cur.ua_sat = true;
        }
      }
      cur.ua_sat = cur.ua_sat || ip.ua_sat;
      cur.win = Math.max(cur.win, ip.win);
      cur.rot += ip.rot;
      cur.hpp[0] += ip.hpp[0];
      cur.hpp[1] += ip.hpp[1];
      cur.hpp[2] = Math.max(cur.hpp[2], ip.hpp[2]);
      for (const [name, c] of [...ip.names].sort((x, y) => cmpStr(x[0], y[0]))) {
        if (cur.names.has(name)) cur.names.set(name, cur.names.get(name) + c);
        else if (cur.names.size < IP_NAMES) cur.names.set(name, c);
      }
      if (ip.best[0] > cur.best[0] || (ip.best[0] === cur.best[0] && ip.best[1] >= 0 && ip.best[1] < cur.best[1])) {
        cur.best = [...ip.best];
      }
    }
  }

  report(cfg, { baseline }) {
    const k = this.k;
    const series = [...this.buckets.keys()].sort((a, b) => a - b).map((b) => [b, this.buckets.get(b).estimate(k)]);
    const spikes = [];
    const hist = [];
    const nHist = Math.trunc(cfg.ua_spike_hist);
    const missing = [];
    for (const [b, d] of series) {
      if (hist.length < Math.trunc(cfg.ua_spike_min_hist)) {
        if (!missing.includes("short_history")) missing.push("short_history");
      } else {
        const prev = hist.slice(-nHist);
        const med = lowerMedian(prev);
        if (d >= Math.trunc(cfg.ua_spike_min) && d >= cfg.ua_spike_ratio * med) {
          const tops = [...this.ips].filter(([, ip]) => ip.best[1] === b).map(([a, ip]) => [ip.best[0], a])
            .sort((x, y) => (y[0] - x[0]) || cmpStr(x[1], y[1]));
          spikes.push({
            bucket: b, distinct: d, median: med, ratio: med ? r_(d / med, 2) : null, previous: prev.length,
            top_ips: tops.slice(0, SPIKE_TOP).map(([c, a]) => ({ ip: a, distinct: c })),
            top_ips_note: "addresses whose busiest bucket is this one",
            text: `distinct user agents rose to ${d} in this ${this.unit} ` +
              `(${med ? reprFloat(r_(d / med, 1)) : "-"} x the median of the ` +
              `previous ${prev.length} ${this.unit}s)` });
        }
      }
      hist.push(d);
    }
    const pop = this.pop.size;
    let sets = [];
    const setMissing = [];
    const minPop = Math.trunc(cfg.hset_rare_min_pop);
    if (!this.sets.size) setMissing.push("no_headers");
    else if (pop < minPop) setMissing.push("small_population");
    else {
      for (const h of [...this.sets.keys()].sort((a, b) => a - b)) {
        const [ents, req] = this.sets.get(h);
        const ne = ents.length;
        if (ne <= Math.trunc(cfg.hset_rare_max_entities) && ne < cfg.hset_rare_share * pop) {
          sets.push({ set: hex(h), entities: ne, requests: req, state: "rare" });
        }
      }
      sets.sort((x, y) => (x.entities - y.entities) || (y.requests - x.requests) || cmpStr(x.set, y.set));
      sets = sets.slice(0, SET_TOP);
    }
    setMissing.push(baseline ? "older_baseline" : "no_baseline");
    const logged = {};
    for (const s of Object.keys(this.logged).sort(cmpStr)) if (this.logged[s]) logged[s] = names(this.logged[s]);
    let hppIps = 0;
    for (const ip of this.ips.values()) if (ip.hpp[0]) hppIps++;
    return { version: TRAFFIC_VERSION,
      ua_series: { unit: this.unit, b0: this.b0, buckets: series, spikes, missing },
      hpp: { requests: this.hpp[0], conflicting: this.hpp[1], ips: hppIps, text: HPP_TEXT },
      headers: { logged, population: pop, sets, sets_seen: this.sets.size, sets_over: this.set_over,
        missing: setMissing },
      caveats: [CAPS_NOTE] };
  }

  /** ips.rows[].traffic of an address (null when it has no traffic state) */
  ipRow(addr) {
    const ip = this.ips.get(addr);
    if (ip === undefined) return null;
    const nm = [...ip.names].sort((a, b) => (b[1] - a[1]) || cmpStr(a[0], b[0]));
    const rot = ip.rot;
    return { ua: { distinct: ip.ua.length, capped: ip.ua_sat, rotating_sessions: rot, max_window: ip.win,
      state: rot ? "rotating_sessions" : null },
    hpp: { requests: ip.hpp[0], conflicting: ip.hpp[1], max_repeat: ip.hpp[2], names: nm.map((x) => x[0]) } };
  }
}
