// baseline.py: per-entity history (profiles), popularity tables and the as-of first-use
// index of parallel baselines (DESIGN.md section 9).

import { cmpStr } from "./pystr.js";
import { crc32Bytes, utf8 } from "./hash.js";
import { aggGroup, siteViaCounts } from "./aggregate.js";

export const POP_TABLES = ["route", "ua", "ja4"];

const cmpItem = (a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : cmpStr(a[1], b[1]));

/** As-of popularity for in-order baselines run in parallel (section 2.3.5) */
export class FirstUse {
  constructor(cap, maxKeys = 1_000_000) {
    this.cap = cap;
    this.max_keys = maxKeys;
    this.tables = Object.fromEntries(POP_TABLES.map((t) => [t, new Map()]));
  }
  add(table, key, start, entity) {
    const tab = this.tables[table];
    let lst = tab.get(key);
    if (lst === undefined) tab.set(key, lst = []);
    const item = [start, entity];
    if (lst.length >= this.cap && cmpItem(item, lst[lst.length - 1]) >= 0) return;
    for (let i = 0; i < lst.length; i++) {
      if (lst[i][1] === entity) {
        if (cmpItem(item, lst[i]) < 0) {
          lst.splice(i, 1);
          break;
        }
        return;
      }
    }
    let lo = 0, hi = lst.length;     // insort (right)
    while (lo < hi) {
      const m = (lo + hi) >> 1;
      if (cmpItem(item, lst[m]) < 0) hi = m; else lo = m + 1;
    }
    lst.splice(lo, 0, item);
    if (lst.length > this.cap) lst.pop();
  }
  count(table, key, before, exclude = "") {
    const lst = this.tables[table].get(key);
    if (!lst || !lst.length) return 0;
    let lo = 0, hi = lst.length;     // bisect_left
    while (lo < hi) {
      const m = (lo + hi) >> 1;
      if (cmpItem(lst[m], before) < 0) lo = m + 1; else hi = m;
    }
    const n = lo;
    if (n >= this.cap) return this.cap;
    let ex = 0;
    for (let i = 0; i < n; i++) if (lst[i][1] === exclude) ex++;
    return n - ex;
  }
  merge(other) {
    for (const [t, keys] of Object.entries(other.tables)) {
      for (const [k, lst] of keys) for (const [s, e] of lst) this.add(t, k, s, e);
    }
  }
}

export function fromAggsFirstUse(aggs, cfg) {
  const fu = new FirstUse(cfg.popularity_cap, cfg.popularity_keys);
  for (const a of aggs) {
    if (a.kind !== "ip" && a.kind !== "key" && a.kind !== "user") continue;
    for (const [t, k] of popKeys(a)) fu.add(t, k, a.start, a.entity);
  }
  return fu;
}

// ------------------------------------------------------------------------------ profiles

export const ARR_SETS = ["routes", "hosts", "methods", "ua_families", "ja4s", "nets", "countries", "apis"];
const SOURCES = ["ok_routes", "ok_hosts", "ok_methods", "ok_ua_families", "ok_ja4s", "ok_nets",
  "ok_countries", "ok_apis"];
const SETS = [...ARR_SETS, "hours", "status_classes"];
const SET_NO = Object.fromEntries(ARR_SETS.map((n, i) => [n, i]));
const FULL_BIT = Object.fromEntries(SETS.map((n, i) => [n, 1 << i]));
export const STATUS_CLASSES = ["0", "1xx", "2xx", "3xx", "4xx", "5xx"];
const SC_BIT = Object.fromEntries(STATUS_CLASSES.map((c, i) => [c, 1 << i]));
export const PROFILE_SHARDS = 64;

/** crc32 of the UTF-8 entity */
export const entityHash = (entity) => crc32Bytes(utf8(entity)) >>> 0;
export const startHour = (ts) => Math.floor(ts / 3600) % 24;

function bisectLeft(a, x, lo = 0, hi = a.length) {
  while (lo < hi) {
    const m = (lo + hi) >> 1;
    if (a[m] < x) lo = m + 1; else hi = m;
  }
  return lo;
}

/** Append-only str <-> int for one set name */
export class Vocab {
  constructor(strs = []) { this.ids = new Map(); this.strs = []; for (const s of strs) this.id(s); }
  id(s) {
    let i = this.ids.get(s);
    if (i === undefined) { i = this.strs.length; this.ids.set(s, i); this.strs.push(s); }
    return i;
  }
  get(s) { return this.ids.get(s); }
  str(i) { return this.strs[i]; }
  get length() { return this.strs.length; }
}

/** One entity's history: per array set a sorted list of vocabulary ids, bit masks for the rest */
export class Profile {
  constructor(vocab, group = "") {
    this.sessions = 0; this.first_seen = 0.0; this.last_seen = 0.0;
    this.max_requests = 0; this.max_bytes_out = 0;
    this.hours = 0; this.status_classes = 0; this.full = 0;
    this.sets = ARR_SETS.map(() => []);
    this.group = group;
    this._vocab = vocab;
  }
  has(name, value) {
    if (name === "hours") {
      const h = /^\s*[+-]?\d+\s*$/.test(value) ? parseInt(value, 10) : NaN;
      return Number.isNaN(h) ? false : h >= 0 && h < 31 && !!((this.hours >> h) & 1);
    }
    if (name === "status_classes") return !!(this.status_classes & (SC_BIT[value] || 0));
    const vid = this._vocab[name].get(value);
    if (vid === undefined) return false;
    const a = this.sets[SET_NO[name]];
    const j = bisectLeft(a, vid);
    return j < a.length && a[j] === vid;
  }
  size(name) {
    if (name === "hours") return popcount(this.hours);
    if (name === "status_classes") return popcount(this.status_classes);
    return this.sets[SET_NO[name]].length;
  }
  set(name) {
    if (name === "hours") {
      const out = new Set();
      for (let h = 0; h < 24; h++) if ((this.hours >> h) & 1) out.add(String(h).padStart(2, "0"));
      return out;
    }
    if (name === "status_classes") return new Set(STATUS_CLASSES.filter((c) => this.status_classes & SC_BIT[c]));
    const v = this._vocab[name];
    return new Set(this.sets[SET_NO[name]].map((i) => v.str(i)));
  }
  isFull(name) { return !!(this.full & FULL_BIT[name]); }
  /** add ids per array set, in admission order; a set reaching `cap` stops and is marked full */
  merge(adds, cap) {
    for (let i = 0; i < adds.length; i++) {
      const extra = adds[i];
      if (!extra.length || (this.full & (1 << i))) continue;
      const cur = this.sets[i];
      let n = cur.length;
      for (const vid of extra) {
        const j = bisectLeft(cur, vid);
        if (j < n && cur[j] === vid) continue;
        if (n >= cap) { this.full |= 1 << i; break; }
        cur.splice(j, 0, vid);
        n++;
      }
    }
  }
}

function popcount(x) {
  let n = 0;
  while (x) { n += x & 1; x >>>= 1; }
  return n;
}

// ------------------------------------------------------------------------------ popularity

/** The popularity overflow sketch (baseline._LocalCountMin: sketch.CountMin takes no seed, so
 * Python always falls back to this one), created on first use. */
export class LazyCountMin {
  constructor(width = 1 << 20, depth = 4, seed = 7) {
    this.width = width; this.depth = depth;
    this.seeds = [];
    for (let i = 0; i < depth; i++) {
      this.seeds.push(Number((BigInt(seed) * 0x9E3779B1n + BigInt(i) * 0x85EBCA6Bn) & 0xFFFFFFFFn));
    }
    this.rows = null;
  }
  cols(key) {
    const b = utf8(key);
    return this.seeds.map((s, i) => [i, (crc32Bytes(b, s) >>> 0) % this.width]);
  }
  add(key, w = 1) {
    if (this.rows === null) this.rows = Array.from({ length: this.depth }, () => new Uint16Array(this.width));
    for (const [i, c] of this.cols(key)) {
      const v = this.rows[i][c] + w;
      this.rows[i][c] = v > 65535 ? 65535 : v;
    }
  }
  estimate(key) {
    if (this.rows === null) return 0;
    return Math.min(...this.cols(key).map(([i, c]) => this.rows[i][c]));
  }
}

/** key -> up to `cap` entity hashes in arrival order; at most `max_keys` keys exactly */
export class PopularityTable {
  constructor(name, cap, maxKeys, cms = null) {
    this.name = name; this.cap = cap; this.max_keys = maxKeys;
    this.table = new Map(); this.cms = cms; this.overflow = 0;
  }
  add(key, entity) {
    let lst = this.table.get(key);
    if (lst === undefined) {
      if (this.table.size >= this.max_keys) {
        if (this.cms) this.cms.add(`${this.name}:${key}`);
        this.overflow++;
        return;
      }
      this.table.set(key, lst = []);
    }
    if (lst.length >= this.cap) return;
    const h = entityHash(entity);
    if (!lst.includes(h)) lst.push(h);
  }
  count(key, exclude = "") {
    const lst = this.table.get(key);
    if (lst === undefined) {
      if (this.cms && this.table.size >= this.max_keys) return Math.min(this.cap, this.cms.estimate(`${this.name}:${key}`));
      return 0;
    }
    const n = lst.length;
    if (n >= this.cap) return this.cap;
    return n - (exclude && lst.includes(entityHash(exclude)) ? 1 : 0);
  }
  merge(other) {
    for (const [k, lst] of other.table) {
      let mine = this.table.get(k);
      if (mine === undefined) {
        if (this.table.size >= this.max_keys) { this.overflow++; continue; }
        this.table.set(k, mine = []);
      }
      for (const h of lst) {
        if (mine.length >= this.cap) break;
        if (!mine.includes(h)) mine.push(h);
      }
    }
  }
}

/** (table, key) of every global popularity key a session contributes */
export function popKeys(agg) {
  const rs = new Set();
  for (const r of agg.ok_routes) { const i = r.indexOf("|"); if (i >= 0) rs.add(r.slice(i + 1)); }
  return [...[...rs].sort(cmpStr).map((r) => ["route", r]), ...agg.ok_ua_families.map((u) => ["ua", u]),
    ...agg.ok_ja4s.map((j) => ["ja4", j])];
}

// ------------------------------------------------------------------------------ the store

export class ProfileStore {
  constructor(cfg) {
    this.cfg = cfg;
    this.profiles = new Map();
    this.vocab = Object.fromEntries(ARR_SETS.map((n) => [n, new Vocab()]));
    this.newTables();
    this.site_via = new Map();
    this.window_start = null;
    this._evicted = false;
    this.frontedOverride = null;
  }
  newTables() {
    const cfg = this.cfg;
    this.cms = new LazyCountMin(1 << 20, 4, cfg.seed);
    const cap = cfg.popularity_cap, keys = cfg.popularity_keys;
    this.route_entities = new PopularityTable("route", cap, keys, this.cms);
    this.ua_entities = new PopularityTable("ua", cap, keys, this.cms);
    this.ja4_entities = new PopularityTable("ja4", cap, keys, this.cms);
  }
  table(name) { return { route: this.route_entities, ua: this.ua_entities, ja4: this.ja4_entities }[name]; }
  get(entity) { return this.profiles.get(entity); }
  get size() { return this.profiles.size; }
  established(ts) {
    return this.window_start !== null && ts - this.window_start >= this.cfg.warmup_days * 86400.0;
  }
  update(agg) {
    if (this.window_start === null || agg.start < this.window_start) this.window_start = agg.start;
    for (const [site, via, total] of siteViaCounts(agg)) {
      let sv = this.site_via.get(site);
      if (sv === undefined) this.site_via.set(site, sv = [0, 0]);
      sv[0] += via; sv[1] += total;
    }
    let p = this.profiles.get(agg.entity);
    if (p === undefined) {
      p = new Profile(this.vocab, aggGroup(agg, this.cfg));
      this.profiles.set(agg.entity, p);
      p.first_seen = agg.start;
    }
    p.sessions += 1;
    if (agg.start < p.first_seen) p.first_seen = agg.start;
    if (agg.end > p.last_seen) p.last_seen = agg.end;
    if (agg.requests > p.max_requests) p.max_requests = agg.requests;
    if (agg.bytes_out > p.max_bytes_out) p.max_bytes_out = agg.bytes_out;
    if ((agg.kind !== "ip" && agg.kind !== "key" && agg.kind !== "user") || !agg.last_ok) return;
    p.hours |= 1 << startHour(agg.start);
    for (const c of agg.ok_status_classes) p.status_classes |= SC_BIT[c] || 0;
    const adds = ARR_SETS.map((name, i) => agg[SOURCES[i]].map((x) => this.vocab[name].id(x)));
    p.merge(adds, this.cfg.profile_set_cap);
    for (const [t, k] of popKeys(agg)) this.table(t).add(k, agg.entity);
  }
  popularity(table, key, exclude = "") { return this.table(table).count(key, exclude); }
  fronted(site) {
    if (this.frontedOverride) return this.frontedOverride(site);
    const cfg = this.cfg;
    if ((cfg.fronted_sites || []).includes(site)) return true;
    const sv = this.site_via.get(site);
    return !!sv && sv[1] >= cfg.fronted_min_requests && sv[0] >= cfg.fronted_share * sv[1];
  }
  evict(now) {
    const cut = now - this.cfg.profile_ttl_days * 86400.0;
    const gone = [];
    for (const [e, p] of this.profiles) if (p.last_seen < cut) gone.push(e);
    for (const e of gone) this.profiles.delete(e);
    const extra = this.profiles.size - this.cfg.profile_max_entities;
    if (extra > 0) {
      const order = [...this.profiles].sort((x, y) => (x[1].last_seen - y[1].last_seen) || cmpStr(x[0], y[0]));
      for (const [e] of order.slice(0, extra)) { this.profiles.delete(e); gone.push(e); }
    }
    if (gone.length) this._evicted = true;
    return gone.length;
  }
  /** After evictions: the popularity tables from the surviving profiles, in entity order */
  rebuildPopularity() {
    this.newTables();
    for (const e of [...this.profiles.keys()].sort(cmpStr)) {
      const p = this.profiles.get(e);
      const rs = new Set();
      for (const r of p.set("routes")) { const i = r.indexOf("|"); if (i >= 0) rs.add(r.slice(i + 1)); }
      for (const r of [...rs].sort(cmpStr)) this.route_entities.add(r, e);
      for (const u of [...p.set("ua_families")].sort(cmpStr)) this.ua_entities.add(u, e);
      for (const j of [...p.set("ja4s")].sort(cmpStr)) this.ja4_entities.add(j, e);
    }
    this._evicted = false;
  }
  /** What State.save followed by State.load does to the store in memory */
  settle() { if (this._evicted) this.rebuildPopularity(); }
  /** engine._popularity_from_first_use */
  popularityFromFirstUse(fu) {
    for (const [name, table] of [["route", this.route_entities], ["ua", this.ua_entities], ["ja4", this.ja4_entities]]) {
      table.table.clear();
      table.overflow = 0;
      const keys = [...(fu.tables[name] || new Map())].sort((x, y) => {
        const a = x[1][0], b = y[1][0];
        return (a[0] - b[0]) || cmpStr(a[1], b[1]) || cmpStr(x[0], y[0]);
      });
      for (const [key, firsts] of keys) for (const [, entity] of firsts) table.add(key, entity);
    }
  }
}
