// sessionize.py: entities, views and sessions (DESIGN.md section 7). Every request yields one
// primary view and zero or more copies; each view is sessionized on its own by the batch
// Sessionizer (input sorted by (entity, ts, id)). The streaming sessionizer is not ported.

import { APIM_KEY_ERRORS, AFD_ONLY_CATS, AGW_CATS } from "./config.js";
import { classifier } from "./net.js";
import { netKey } from "./enrich.js";
import { FLAG_BIT } from "./route.js";
import { lower, partition, pyCmp, sortedBy } from "./pystr.js";
import { pyRound } from "./pyfmt.js";
import * as cisa from "./cisa.js";

const B_ALLOW = FLAG_BIT.allow, B_XFF = FLAG_BIT.xff_spoof, B_HOSTILE = FLAG_BIT.hostile;
const B_VIA_AFD = FLAG_BIT.via_afd, B_VIA_APIM = FLAG_BIT.via_apim;
const B_VIA_PROXY = FLAG_BIT.via_proxy, B_VIA_AGW = FLAG_BIT.via_agw;

/** View: one entity a request is counted for */
export function viewOf(kind, entity, display, target = "", group = "", peers = []) {
  return { kind, entity, display, target, group, peers };
}

const NAMES = new Map();
/** [entity, display] of one entity */
export function names(kind, key) {
  const ck = kind + "\u0000" + key;
  let v = NAMES.get(ck);
  if (v) return v;
  let display;
  if (kind === "ip") {
    const [ip, , fam] = partition(key, "|");
    display = fam ? `${ip} (${fam})` : ip;
  } else if (kind === "key") {
    const [res, , sub] = partition(key, "/");
    display = `API key ${sub} (${res})`;
  } else if (kind === "user") {
    if (key.startsWith("app/")) {
      const [site, , user] = partition(key.slice(4), "/");
      display = `User ${user} (App Service ${site})`;
    } else {
      const [res, , user] = partition(key, "/");
      display = `User ${user} (${res})`;
    }
  } else if (kind === "net") display = `Hostile requests from ${key}`;
  else {
    const [what, , res] = partition(key, "/");
    display = what === "app" ? `Front-tier traffic to App Service ${res}`
      : what === "apim" ? `API calls without a client identity (${res})`
        : what === "agw" ? `Proxied traffic to Application Gateway ${res}` : `Traffic to ${res}`;
  }
  v = [`${kind}:${key}`, display];
  if (NAMES.size >= 65536) NAMES.clear();
  NAMES.set(ck, v);
  return v;
}

const pad = (n, w = 2) => String(n).padStart(w, "0");

/** datetime.fromtimestamp(t, utc) seconds (microseconds rounded half-even, as Python does) */
export function utcSeconds(t) {
  let s = Math.floor(t);
  const us = pyRound((t - s) * 1e6);
  if (us >= 1e6) s += 1;
  return s;
}

const SID = new Map();
/** %Y%m%dT%H%M%SZ of an epoch time (UTC) */
export function sidTime(start) {
  let v = SID.get(start);
  if (v === undefined) {
    const d = new Date(utcSeconds(start) * 1000);
    v = `${pad(d.getUTCFullYear(), 4)}${pad(d.getUTCMonth() + 1)}${pad(d.getUTCDate())}T` +
      `${pad(d.getUTCHours())}${pad(d.getUTCMinutes())}${pad(d.getUTCSeconds())}Z`;
    if (SID.size >= 65536) SID.clear();
    SID.set(start, v);
  }
  return v;
}

export const sessionId = (entity, start) => `${entity}@${sidTime(start)}`;

/** The partition group of a view (section 2.3.2) */
export function groupKey(kind, entity, ip, asn, cfg) {
  if (kind === "net") return entity.slice(4);
  if (kind === "ip") return netKey(ip, asn, cfg) || entity;
  return entity;
}

const VCTX = new WeakMap();
function vctx(cfg) {
  const key = JSON.stringify([cfg.afd_backend, cfg.trusted_proxies, cfg.apim_vips,
    cfg.shared_subscriptions, cfg.entity_mode, cfg.kinds, cfg.net_view]);
  let c = VCTX.get(cfg);
  if (c && c.key === key) return c;
  c = {
    key, afd: classifier(cfg.afd_backend), trusted: classifier(cfg.trusted_proxies),
    vips: classifier(cfg.apim_vips), shared: new Set(cfg.shared_subscriptions.map(lower)),
    ipua: cfg.entity_mode === "ip+ua",
    wants: Object.fromEntries(["ip", "key", "user", "net", "origin"].map((k) => [k, cfg.wants(k)])),
    netView: !!cfg.net_view,
  };
  VCTX.set(cfg, c);
  return c;
}

const proxy = (c, ip) => [c.afd, c.trusted, c.vips].some((nc) => nc !== null && nc.contains(ip));

/** The views of one request, primary first, then copies */
export function views(r, cfg) {
  const c = vctx(cfg);
  const cat = r.category;
  const f = r.flags;
  const allow = f & B_ALLOW;
  let ip = "";
  const out = [];
  if (AFD_ONLY_CATS.includes(cat)) {
    ip = r.socket_ip || r.client_ip;
    if (r.socket_ip && r.client_ip && c.trusted !== null && c.trusted.contains(r.socket_ip)) ip = r.client_ip;
    out.push(ip ? ["ip", ip] : ["origin", "afd/" + (r.resource || r.host)]);
  } else if (cat === "apim") {
    if (!allow) {
      const xff = !(f & B_XFF) ? r.xff : "";
      ip = xff || r.client_ip;
      if (ip && !xff && proxy(c, ip)) ip = "";
    }
    const sub = r.subscription;
    if (sub && !c.shared.has(lower(sub))) out.push(["key", `${r.resource}/${sub}`]);
    else if (r.user) out.push(["user", `${r.resource}/${r.user}`]);
    if (out.length) {
      if (ip && r.corr !== "exact") out.push(["ip", ip]);
    } else if (ip) out.push(["ip", ip]);
    else out.push(["origin", "apim/" + r.resource]);
  } else if (AGW_CATS.includes(cat)) {
    // Application Gateway: clientIP is the TCP peer; a row from Front Door or a trusted proxy is
    // about the gateway, never an attacker address (design 0.1.7 section 3.5)
    if (f & (B_VIA_AFD | B_VIA_PROXY) || allow || !r.client_ip) out.push(["origin", "agw/" + (r.resource || r.host)]);
    else {
      ip = r.client_ip;
      out.push(["ip", ip]);
    }
  } else {
    if (f & (B_VIA_AFD | B_VIA_APIM | B_VIA_AGW) || allow || !r.client_ip) out.push(["origin", "app/" + r.resource]);
    else {
      ip = r.client_ip;
      out.push(["ip", ip]);
    }
    if (r.user) out.push(["user", `app/${r.resource}/${r.user}`]);
  }
  if (c.netView && f & B_HOSTILE && ip && out[0][0] !== "origin" && !proxy(c, ip)) {
    const nk = netKey(ip, r.asn, cfg);
    if (nk) out.push(["net", nk]);
  }
  let res = [];
  for (let [kind, key] of out) {
    if (!c.wants[kind]) continue;
    let target = "", group;
    if (kind === "ip") {
      group = netKey(key, r.asn, cfg) || key;
      if (c.ipua) key = `${key}|${r.ua_family}`;
    } else if (kind === "net") {
      group = key;
      target = cat === "apim" && APIM_KEY_ERRORS.has(r.error) ? "key:" + (r.subscription || r.resource) : r.route;
    } else group = "";
    const [entity, display] = names(kind, key);
    res.push(viewOf(kind, entity, display, target, group || entity));
  }
  if (res.length > 1) {
    const ents = res.map((v) => v.entity);
    res = res.map((v) => ({ ...v, peers: ents.filter((e) => e !== v.entity) }));
  }
  return res;
}

/** A list-keeping session for small inputs (tests) */
export class Session {
  constructor(view, start) {
    this.entity = view.entity; this.kind = view.kind; this.display = view.display; this.start = start;
    this.events = []; this.targets = new Map(); this.peers = new Map(); this.truncated_events = 0;
  }
  static make(view, start) { return new Session(view, start); }
  get end() { return this.events.length ? this.events[this.events.length - 1].ts : this.start; }
  get n() { return this.events.length; }
  get session_id() { return sessionId(this.entity, this.start); }
  add(r, view) {
    this.events.push(r);
    if (view.target) this.targets.set(view.target, (this.targets.get(view.target) || 0) + 1);
    for (const p of view.peers) this.peers.set(p, (this.peers.get(p) || 0) + 1);
  }
  truncate() { this.truncated_events++; }
}

/** The CISA summary (cisa.SummaryAcc.toDict) of a session accumulator: SessionAcc keeps one
 * (`cx`); a list Session is summarised from its requests (no authorization) */
export function cisaSummary(s) {
  const cx = s.cx;
  if (cx !== undefined && cx !== null) return cx.toDict();
  const ev = s.events;
  if (!ev || !ev.length) return null;
  let acc = null;
  for (const r of ev) {
    if (r.ioc) {
      if (acc === null) acc = new cisa.SummaryAcc(cisa.defaultMatcher());
      acc.add(r.ioc, r.category, r.ts);
    }
  }
  return acc !== null ? acc.toDict() : null;
}

/** An ip: session under min_events_ip is kept when its CISA indicators qualify (medium or
 * strong, or an attributed non-shared address; DESIGN.md 26.5). Weak-only ones stay thin. */
export function cisaKeep(s) {
  if (s.cx === null) return false;
  const d = cisaSummary(s);
  return d !== null && cisa.qualifies(d);
}

/** Batch driver over input sorted by (entity, ts, id) */
export class Sessionizer {
  /** `onDrop(session)`: called for each ip: session dropped under min_events_ip (the thin
   * tallies of splunk/DESIGN.md 23.3) */
  constructor(cfg, factory, onDrop = null) {
    this.onDrop = onDrop;
    this.cfg = cfg;
    this.factory = factory;
    this.idle = Number(cfg.idle_gap);
    this.maxs = Number(cfg.max_session || 0);
    this.window = Number(cfg.window || 0);
    this.minIp = cfg.min_events_ip;
    this.minOther = cfg.min_events;
    this.cur = null; this.entity = null; this.start = 0; this.last = 0;
  }
  keep(s) {
    if (s.kind === "ip") {
      if (s.n >= this.minIp || cisaKeep(s)) return true;
      if (this.onDrop !== null) this.onDrop(s);
      return false;
    }
    return s.n >= this.minOther;
  }

  /** The session this request closed, if it was kept, else null */
  feedOne(view, r) {
    const ts = r.ts;
    let cur = this.cur;
    let closed = null;
    if (cur === null || view.entity !== this.entity || ts - this.last > this.idle ||
        (this.maxs && ts - this.start > this.maxs)) {
      if (cur !== null && this.keep(cur)) closed = cur;
      cur = this.cur = this.factory(view, ts);
      this.entity = view.entity;
      this.start = this.last = ts;
    } else if (ts > this.last) this.last = ts;
    if (this.window && ts - this.start > this.window) cur.truncate(r, view);
    else cur.add(r, view);
    return closed;
  }

  close() {
    const cur = this.cur;
    this.cur = null; this.entity = null;
    return cur !== null && this.keep(cur) ? [cur] : [];
  }
}

/** Small batch: views of every request, sorted by (entity, ts, id), sessionized */
export function sessionize(requests, cfg, factory = Session.make) {
  const keyed = [];
  let i = 0;
  for (const r of requests) for (const v of views(r, cfg)) keyed.push([v.entity, r.ts, r.id, i++, v, r]);
  const sorted = sortedBy(keyed, (x) => x.slice(0, 4));
  const sz = new Sessionizer(cfg, factory);
  let out = [];
  for (const [, , , , v, r] of sorted) {
    const c = sz.feedOne(v, r);
    if (c) out.push(c);
  }
  out.push(...sz.close());
  return sortedBy(out, (s) => [s.start, s.entity]);
}
