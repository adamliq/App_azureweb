// correlate.py: joins between the four web categories (DESIGN.md section 6.1): AFD <-> WAF
// and AFD <-> APIM exactly by trackingReference, AFD/APIM -> App Service heuristically by
// origin host + path in a time window, and the origin-direct marks. The streaming Correlator
// is not ported (the browser runs batches).

import { HOSTILE_AFD_ERRORS, HOSTILE_AGW_ERRORS, HOSTILE_APIM_ERRORS, VIEWSTATE_KEYS, stripIpPort,
  AFD_ONLY_CATS, AGW_CATS } from "./config.js";
import { classifier as netClassifier } from "./net.js";
import { webRequest, replace, inc } from "./parser.js";
import { FLAG_BIT, PAYLOAD_MASK, classify, template, memo } from "./route.js";
import { verdict } from "./waf.js";
import { lower, cmpStr, sortedBy } from "./pystr.js";
import * as cisa from "./cisa.js";

const B_STATIC = FLAG_BIT.static, B_HOSTILE = FLAG_BIT.hostile, B_WAF_ONLY = FLAG_BIT.waf_only;
const B_VIA_AFD = FLAG_BIT.via_afd, B_VIA_APIM = FLAG_BIT.via_apim, B_DIRECT = FLAG_BIT.direct;
const B_XFF = FLAG_BIT.xff_spoof, B_ALLOW = FLAG_BIT.allow, B_SCANNER = FLAG_BIT.known_scanner;
const B_VIEWSTATE = FLAG_BIT["aspnet:viewstate"];
export const B_VIA_PROXY = FLAG_BIT.via_proxy, B_VIA_AGW = FLAG_BIT.via_agw;
const B_ASPNET_PROBE = FLAG_BIT["aspnet:tilde"] | FLAG_BIT["aspnet:diag"] | FLAG_BIT["aspnet:bin"];
const HOSTILE_STATUS = new Set([401, 403, 405, 429]);
const HOSTILE_ERRORS = new Set([...HOSTILE_APIM_ERRORS, ...HOSTILE_AFD_ERRORS, ...HOSTILE_AGW_ERRORS]);
export const LATENCY_CAP = 240.0, WINDOW_BEFORE = 5.0, WINDOW_AFTER = 2.0;
export const B_HORIZON = LATENCY_CAP + WINDOW_BEFORE + WINDOW_AFTER;

/** BFact: what the heuristic join needs from a forwarded front-tier request */
export function bFactOf(key, ts, id, latency_ms, ua_family, side, group = "", entity = "", front = null) {
  // front: [group, entity, ts, id] of the Front Door row's primary view of an exactly joined
  // APIM request (the plan only, DESIGN.md 27.3), the target of the origin_rid2 patch
  return { kind: "bfact", key, ts, id, latency_ms, ua_family, side, group, entity, front };
}
export const factRef = (f) => (f.side === "afd" && f.id.startsWith("afd|") ? f.id.slice(4) : f.id);

/** Patch: a heuristic-join result for a front request that lives elsewhere */
export function patchOf(group, entity, ts, id, origin_status, sub_status, origin_rid = "", rid2_only = false, front = null) {
  return { kind: "patch", group, entity, ts, id, origin_status, sub_status, origin_rid, rid2_only, front };
}

/** One classifier per CIDR list (null when empty) */
export const classifier = (cidrs) => netClassifier(cidrs);

const CTX = new WeakMap();
export function ctx(cfg) {
  const key = JSON.stringify([cfg.afd_backend, cfg.apim_vips, cfg.trusted_proxies, cfg.allow_cidrs,
    cfg.known_scanners, cfg.apim_behind_afd, cfg.join_ttl, cfg.cisa_rules, cfg.cisa_suppress, cfg.agw_subnets]);
  let c = CTX.get(cfg);
  if (c && c.key === key) return c;
  c = {
    key, cfg, afd: classifier(cfg.afd_backend), vips: classifier(cfg.apim_vips),
    trusted: classifier(cfg.trusted_proxies), allow: classifier(cfg.allow_cidrs),
    scanners: classifier(cfg.known_scanners), behind: !!cfg.apim_behind_afd, ttl: Number(cfg.join_ttl),
    cisa: cisa.forCfg(cfg),
    sup: cfg.cisa_suppress && cfg.cisa_suppress.length ? cisa.suppressMap(cfg.cisa_suppress) : null,
    agw: classifier(cfg.agw_subnets || []),
  };
  CTX.set(cfg, c);
  return c;
}

const inNet = (nc, ip) => nc !== null && !!ip && nc.contains(ip);

/** Section 7.3: is a request hostile */
export function isHostileReq(r) {
  const w = r.waf;
  if (w && w.matched) return true;
  const s = r.status;
  if (HOSTILE_STATUS.has(s) || (s === 404 && !(r.flags & B_STATIC))) return true;
  if (r.error && HOSTILE_ERRORS.has(r.error)) return true;
  const f = r.flags;
  if (f & PAYLOAD_MASK) return true;
  return !!(f & B_ASPNET_PROBE) && !(s >= 200 && s < 300);
}

const namesViewstate = (mv) => mv.some((v) => {
  const low = lower(v);
  for (const k of VIEWSTATE_KEYS) if (low.includes(k)) return true;
  return false;
});

/** Set the bits that need the WAF verdict (aspnet:viewstate, hostile). */
export function finalize(r) {
  let f = r.flags;
  const w = r.waf;
  if (w && w.match_vars.length && namesViewstate(w.match_vars)) f |= B_VIEWSTATE;
  const r2 = f !== r.flags ? replace(r, { flags: f }) : r;
  const h = isHostileReq(r2);
  const f2 = h ? f | B_HOSTILE : f & ~B_HOSTILE;
  return f2 !== f ? replace(r2, { flags: f2 }) : r2;
}

/** The join key of an item after premark ("t:", "w:", "b:" or "") */
export function joinKey(r) {
  if (r.kind === "waf") {
    if (r.src === "agwf") return r.tracking_ref ? "x:" + r.tracking_ref : "w:" + r.id;
    return r.tracking_ref ? "t:" + r.tracking_ref : "w:" + r.id;
  }
  const cat = r.category;
  if (cat === "afd" || cat === "apim") return r.tracking_ref ? "t:" + r.tracking_ref : "";
  // Application Gateway transactionId ("x:": never meets a "t:" key)
  if (cat === "agw") return r.tracking_ref ? "x:" + r.tracking_ref : "";
  if (cat === "app" && r.flags & (B_VIA_AFD | B_VIA_APIM)) return bKey(r.host, r.path);
  return "";
}

const BK = new Map();
export function bKey(host, path) {
  const k = host + "\u0000" + path;
  let v = BK.get(k);
  if (v === undefined) {
    v = `b:${lower(host)}|${lower(path)}`;
    if (BK.size >= 131072) BK.clear();
    BK.set(k, v);
  }
  return v;
}

function apimClient(c, caller, chain) {
  const hops = chain.split(",").map(stripIpPort).filter(Boolean);
  if (!hops.length) return ["", false];
  if (caller && !(inNet(c.afd, caller) || inNet(c.trusted, caller))) {
    return hops[0] !== caller ? [hops[0], true] : ["", false];
  }
  for (let i = hops.length - 1; i >= 0; i--) {
    const h = hops[i];
    if (!(inNet(c.afd, h) || inNet(c.trusted, h))) return [h, false];
  }
  return ["", false];
}

/** Map-time flags (join 4, xff_spoof, known_scanner) and, without a join, hostile. */
export function premark(r, cfg) {
  const c = ctx(cfg);
  let f = r.flags;
  const cat = r.category;
  const cip = r.client_ip;
  if (AFD_ONLY_CATS.includes(cat)) {
    const sip = r.socket_ip;
    if (cip && sip && cip !== sip && !inNet(c.trusted, sip)) f |= B_XFF;
  } else if (AGW_CATS.includes(cat)) {
    // clientIP is the TCP peer: behind Front Door or another proxy it is that proxy (3.5)
    if (cip) {
      if (inNet(c.afd, cip)) f |= B_VIA_AFD;
      else if (inNet(c.trusted, cip)) f |= B_VIA_PROXY;
    }
  } else if (cat === "app") {
    if (cip) {
      if (inNet(c.afd, cip)) f |= B_VIA_AFD;
      else if (inNet(c.vips, cip)) f |= B_VIA_APIM;
      else if (inNet(c.agw, cip)) f |= B_VIA_AGW;
      else if (!(f & B_ALLOW || inNet(c.trusted, cip) || inNet(c.allow, cip))) f |= B_DIRECT;
    }
  }
  let xff = r.xff;
  if (cat === "apim") {
    if (cip && inNet(c.afd, cip)) f |= B_VIA_AFD;
    else if (c.behind && cip && !r.tracking_ref && !(f & B_ALLOW) && !inNet(c.trusted, cip)) f |= B_DIRECT;
    if (xff) {
      let spoof;
      [xff, spoof] = apimClient(c, cip, xff);
      if (spoof) f |= B_XFF;
    }
  }
  if (c.scanners !== null) {
    const ip = r.socket_ip || (!(f & B_XFF) ? xff : "") || cip;
    if (ip && c.scanners.contains(ip)) f |= B_SCANNER;
  }
  if (c.cisa !== null) {
    const ioc = iocRoles(c, r, r.socket_ip || (!(f & B_XFF) ? xff : "") || cip);
    if (ioc !== r.ioc) r = replace(r, { ioc });
  }
  if (xff !== r.xff) r = replace(r, { flags: f, xff });
  else if (f !== r.flags) r = replace(r, { flags: f });
  if (!joinKey(r)) r = finalize(r);
  return r;
}

/** The request's item field `ioc` with the engine's IP roles (DESIGN.md 26.3): a listed best
 * address is attributed (@a); the other listed IP fields (client IP, socket IP, every
 * X-Forwarded-For hop as logged) are claimed (@c). Suppressed ids are left out. */
function iocRoles(c, r, bestIp) {
  const m = c.cisa;
  const ips = [r.socket_ip, r.client_ip];
  if (r.xff) for (const x of r.xff.split(",")) ips.push(stripIpPort(x));
  const bid = bestIp ? m.ipId(bestIp) : "";
  let roles = [];
  for (const ip of ips) {
    if (ip) {
      const i = m.ipId(ip);
      if (i) roles.push(i + (i === bid ? "@a" : "@c"));
    }
  }
  if (!roles.length) return r.ioc;
  if (c.sup) {
    const cat = r.category;
    roles = roles.filter((x) => !suppressed(c.sup, x, cat));
  }
  return cisa.merge(r.ioc, roles);
}

function suppressed(sup, x, cat) {
  const b = x.split("@")[0];
  if (!sup.has(b)) return false;
  const v = sup.get(b);
  return v === null || v.has(cat);
}

/** The marks of the first firewall row that has any (review R25: counted once) */
function hitsMarks(hits) {
  for (const h of hits) if (h.marks) return h.marks;
  return "";
}

/** correlate._agw_modes (R32): an explicit action's mode wins; the access row's WAFMode fills
 * the rest; disagreements are counted */
function agwModes(hits, mode, stats) {
  if (!mode) return [...hits];
  return hits.map((h) => {
    if (!h.mode) return replace(h, { mode });
    if (h.mode !== mode) inc(stats, "agw_mode_conflict");
    return h;
  });
}

const hitsIoc = (hits) => hits.filter((h) => h.ioc).flatMap((h) => h.ioc.split(";"));

/** The heuristic-join fact of a front request, or null */
export function bFact(r, cfg, group = "", entity = "") {
  if (r.category === "afd") {
    if (!r.origin_forwarded || !r.backend_host) return null;
    return bFactOf(bKey(r.backend_host, r.backend_path || r.path), r.ts, r.id, r.latency_ms,
      r.ua_family, "afd", group, entity);
  }
  if (r.category === "apim" && r.backend_host && cfg.apim_vips.length) {
    return bFactOf(bKey(r.backend_host, r.backend_path || "/"), r.ts, r.id, r.latency_ms,
      r.ua_family, "apim", group, entity);
  }
  return null;
}

/** (ts, id) order */
export const cmpTsId = (a, b) => (a.ts < b.ts ? -1 : a.ts > b.ts ? 1 : cmpStr(a.id, b.id));

function wafOnly(hits, cfg) {
  const h0 = hits[0];
  const v = verdict(hits);
  let [route, ids] = template(h0.path || "/");
  const [bits, family] = classify("-", h0.path || "/", "", cfg, { qkeys: h0.query_keys });
  if (bits & B_STATIC) ids = [];
  const rid = "wafonly|" + (h0.tracking_ref || h0.id);
  const r = webRequest(rid, h0.src || "waf", h0.ts, h0.resource, h0.host, "-", h0.path, route, h0.query_keys,
    ids, v.blocked ? 403 : 0);
  Object.assign(r, { client_ip: h0.client_ip, socket_ip: h0.socket_ip, tracking_ref: h0.tracking_ref,
    resource_id: h0.resource_id || "",
    waf: v, flags: bits | B_WAF_ONLY, sensitive: family, ioc: cisa.merge("", hitsIoc(hits)),
    pshape: h0.pshape || 0, penc: h0.penc || 0, qpol: h0.qpol || 0, pstat: h0.pstat || 0,
    marks: hitsMarks(hits) });
  return finalize(premark(r, cfg));
}

/** Joins 1 and 2 for one trackingReference; items in (ts, id) order, premarked. */
export function joinTGroup(items, cfg, stats) {
  const c = ctx(cfg);
  let afd = [], apim = [];
  const hits = [];
  let prev = null;
  for (const it of items) {
    if (it.id === prev) { inc(stats, "duplicates"); continue; }
    prev = it.id;
    if (it.kind === "waf") hits.push(it);
    else if (it.category === "afd" || it.category === "agw") afd.push(it);
    else apim.push(it);
  }
  const out = [];
  let far = hits;
  if (afd.length) {
    let access = afd[0];
    if (hits.length) {
      const ttl = c.ttl;
      let near = hits.filter((h) => Math.abs(h.ts - access.ts) <= ttl);
      far = hits.filter((h) => Math.abs(h.ts - access.ts) > ttl);
      if (near.length && access.category === "agw") {
        near = agwModes(near, access.waf_mode, stats);
        inc(stats, "agw_join");
      }
      if (near.length) {
        const v = verdict(near);
        const hio = hitsIoc(near);
        // the WAF rows' text indicators (details) belong to the request they judged
        afd = afd.map((a) => (hio.length ? replace(a, { waf: v, ioc: cisa.merge(a.ioc, hio) }) : replace(a, { waf: v })));
        // marks are counted once per joined request (R25): the access row's own, else the
        // first firewall row's
        if (!afd[0].marks) {
          const hm = hitsMarks(near);
          if (hm) afd[0] = replace(afd[0], { marks: hm });
        }
      }
    }
    if (apim.length) {
      afd[0] = replace(afd[0], { origin_status: apim[0].status, origin_rid: apim[0].resource_id ? "apim|" + apim[0].resource_id : "" });
      access = afd[0];
      let fip = access.socket_ip;
      if (fip && access.client_ip && inNet(c.trusted, fip)) fip = access.client_ip;
      apim = apim.map((a) => replace(a, {
        ref: access.tracking_ref, corr: "exact",
        xff: fip || (!(a.flags & B_XFF) ? a.xff : ""),
        flags: fip ? a.flags & ~(B_DIRECT | B_XFF) : a.flags & ~B_DIRECT,
      }));
      if (fip && c.cisa !== null) {
        // the Front Door socket IP is now the APIM request's attributed address
        const fid = c.cisa.ipId(fip);
        if (fid && !(c.sup && suppressed(c.sup, fid, "apim"))) apim = apim.map((a) => replace(a, { ioc: cisa.merge(a.ioc, [fid + "@a"]) }));
      }
      const aio = apim.filter((a) => a.ioc).flatMap((a) => a.ioc.split(";"));
      // one request seen by Front Door and APIM: the access row carries the APIM row's ids too
      // (ip: sessions count the request once, aggregate.SessionAcc)
      if (aio.length) afd[0] = replace(afd[0], { ioc: cisa.merge(afd[0].ioc, aio) });
    }
    for (const a of afd) out.push(finalize(a.waf_mode ? replace(a, { waf_mode: "" }) : a));
  } else if (apim.length && c.behind) {
    apim = apim.map((a) => (a.client_ip && !(a.flags & (B_VIA_AFD | B_ALLOW)) && !inNet(c.trusted, a.client_ip)
      ? replace(a, { flags: a.flags | B_DIRECT }) : a));
  }
  for (const a of apim) out.push(finalize(a));
  if (far.length) {
    out.push(wafOnly(far, cfg));
    inc(stats, "waf_only");
  }
  return out.sort(cmpTsId);
}

/** The BFacts of one b: key in (ts, id) order, with a moving left edge */
export class Facts {
  constructor() { this.items = []; this.lo = 0; this.used = new Set(); }
  add(f) {
    const items = this.items;
    if (!items.length || cmpTsId(items[items.length - 1], f) <= 0) items.push(f);
    else {
      // insort(items, f, lo=self.lo, key=(ts, id)): insert after equal keys
      let a = this.lo, b = items.length;
      while (a < b) {
        const m = (a + b) >> 1;
        if (cmpTsId(f, items[m]) < 0) b = m; else a = m + 1;
      }
      items.splice(a, 0, f);
    }
  }
  get length() { return this.items.length - this.lo; }
}

function bisectTs(items, t, lo) {
  let a = lo, b = items.length;
  while (a < b) {
    const m = (a + b) >> 1;
    if (items[m].ts < t) a = m + 1; else b = m;
  }
  return a;
}

const cmpDist = (a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : cmpStr(a[1], b[1]));

export function match(a, F) {
  const t = a.ts;
  let items = F.items;
  let lo = F.lo;
  let n = items.length;
  const edge = t - WINDOW_AFTER;
  const used = F.used;
  while (lo < n && items[lo].ts < edge) {
    used.delete(items[lo].id);
    lo++;
  }
  if (lo > 4096 && lo > Math.floor(n / 2)) {
    items.splice(0, lo);
    n -= lo;
    lo = 0;
  }
  F.lo = lo;
  if (lo >= n) return [a, null];
  const side = a.flags & B_VIA_AFD ? "afd" : "apim";
  const i = bisectTs(items, t, lo);
  let j = i - 1, k = i;
  let best = null, bestK = null;
  for (;;) {
    const dl = j >= lo ? t - items[j].ts : Infinity;
    const dr = k < n ? items[k].ts - t : Infinity;
    let d, f;
    if (dl <= dr) {
      d = dl; f = j >= lo ? items[j] : null;
      j--;
    } else {
      d = dr; f = items[k];
      k++;
    }
    if (f === null || d > B_HORIZON || (bestK !== null && d > bestK[0])) break;
    if (f.side !== side || used.has(f.id)) continue;
    let lat = f.latency_ms / 1000.0;
    if (lat > LATENCY_CAP) lat = LATENCY_CAP;
    if (!(f.ts - lat - WINDOW_BEFORE <= t && t <= f.ts + WINDOW_AFTER)) continue;
    const key = [d, f.id];
    if (bestK === null || cmpDist(key, bestK) < 0) { best = f; bestK = key; }
  }
  if (best === null) return [a, null];
  used.add(best.id);
  const corr = side === "afd" && a.ua_family === best.ua_family ? "strong" : "weak";
  a = replace(a, { ref: factRef(best), corr });
  return [a, patchOf(best.group, best.entity, best.ts, best.id, a.status, a.sub_status, a.resource_id ? "app|" + a.resource_id : "",
    false, best.front || null)];
}

/**
 * Joins 3 and 5 for one b: key as a sweep over time that can stop at a cut and resume (0.1.9
 * design 6.4, review R3, R4): feed(item) in (ts, id) order, drain(cut) matches the pending App
 * Service requests whose horizon ended before `cut` (every fact they can match is known then),
 * state(cut, unswept) is what a later cell needs, or null. run(items) feeds every item and drains
 * to the end: joinBGroup, the one-shot's path, is exactly that, so the one-shot and the sliced
 * build run one implementation.
 *
 * The duplicate check (R4): an App Service item with the id and the ts of the item before it,
 * as reducePart's (entity, ts, id) check; a same-ts pair always sits in one cell.
 */
export class BSweep {
  constructor(st = null) {
    this.F = new Facts();
    this.pending = []; this.ph = 0;
    this.prev = null; this.prevTs = null;
    if (st) {
      this.F.items = st.facts.slice(); this.F.used = new Set(st.used);
      this.pending = st.pending.slice(); this.prev = st.prev; this.prevTs = st.prevTs;
    }
  }
  /** one item; matched requests (and their patches) are pushed to `out` in match order */
  feed(it, stats, out) {
    if (it.id === this.prev && it.ts === this.prevTs && it.kind === "web") { inc(stats, "duplicates"); return; }
    this.prev = it.id; this.prevTs = it.ts;
    const t = it.ts, P = this.pending;
    while (this.ph < P.length && P[this.ph].ts + B_HORIZON < t) this._match(out);
    if (it.kind === "bfact") this.F.add(it);
    else P.push(it);
  }
  _match(out) {
    const [a, p] = match(this.pending[this.ph], this.F);
    this.pending[this.ph++] = null;
    out.push(a);
    if (p !== null) out.push(p);
  }
  /** match the pending requests whose horizon ends before `cut` (Infinity: all of them) */
  drain(cut, out) {
    const P = this.pending;
    while (this.ph < P.length && P[this.ph].ts + B_HORIZON < cut) this._match(out);
  }
  /** the pending requests left */
  open() { return this.pending.slice(this.ph); }
  /**
   * What a later cell needs of this sweep after drain(cut), or null when nothing can be read
   * again. A later request has ts >= min(pending, unswept, cut), so a fact before that minus
   * WINDOW_AFTER is never reached: the left edge moves over those facts and drops their used
   * ids in order, exactly as match() would (R3), rather than keeping "the used ids of the kept
   * facts" (wrong when two facts share an id).
   */
  state(cut, unswept = []) {
    const pending = this.open();
    const F = this.F;
    let lowA = cut;
    for (const a of pending) if (a.ts < lowA) lowA = a.ts;
    for (const x of unswept) if (x[1] < lowA) lowA = x[1];
    const edge = lowA - WINDOW_AFTER;
    const items = F.items;
    let lo = F.lo;
    while (lo < items.length && items[lo].ts < edge) { F.used.delete(items[lo].id); lo++; }
    F.lo = lo;
    const facts = items.slice(lo);
    if (!pending.length && !facts.length && !unswept.length) return null;
    return { facts, used: [...F.used], pending, prev: this.prev, prevTs: this.prevTs };
  }
  /** every item, then the end: the one-shot (a generator, as joinBGroup always was) */
  *run(items, stats) {
    const out = [];
    for (const it of items) {
      this.feed(it, stats, out);
      if (out.length) { yield* out; out.length = 0; }
    }
    this.drain(Infinity, out);
    yield* out;
  }
}

/** Joins 3 and 5 for one b: key; items (App Service requests and BFacts) in (ts, id) order. */
export function joinBGroup(items, cfg, stats) {
  return new BSweep().run(items, stats);
}

/** A Front Door row joined exactly to an APIM request (join 2), which can carry the backend
 * that APIM request reached as origin_rid2 (DESIGN.md 27.3) */
export const rid2Target = (r) => AFD_ONLY_CATS.includes(r.category) && r.origin_rid.startsWith("apim|");

/** origin_status (and the joined row's resource id) always; sub_status only when the front
 * request has none. A rid2_only patch sets origin_rid2 of an exact-join Front Door row that has
 * none yet (the first in (ts, id) order of its APIM rows wins, as in correlate()). */
export function applyPatch(r, p) {
  if (p.rid2_only) {
    if (p.origin_rid && !r.origin_rid2 && rid2Target(r) && p.origin_rid !== r.origin_rid) return replace(r, { origin_rid2: p.origin_rid });
    return r;
  }
  const origin_rid = p.origin_rid || "";
  r = r.sub_status || !p.sub_status ? replace(r, { origin_status: p.origin_status, origin_rid })
    : replace(r, { origin_status: p.origin_status, sub_status: p.sub_status, origin_rid });
  // a front row that no longer joins an APIM request (an App Service patch replaced its
  // origin_rid) drops an origin_rid2 an earlier patch gave it, as correlate() never sets it
  if (r.origin_rid2 && (!rid2Target(r) || r.origin_rid2 === r.origin_rid)) r = replace(r, { origin_rid2: "" });
  return r;
}

/** Small-input reference: all joins in memory, requests sorted by (ts, id). */
export function correlate(items, cfg, stats = {}) {
  const groups = new Map();
  let plain = [];
  for (let it of items) {
    if (it.kind === "web") it = premark(it, cfg);
    else if (it.kind !== "waf") continue;
    const k = joinKey(it);
    if (k) {
      if (!groups.has(k)) groups.set(k, []);
      groups.get(k).push(it);
    } else plain.push(it);
  }
  const out = [];
  plain = [...plain].sort(cmpTsId);
  let prev = null;
  for (const r of plain) {
    if (r.id === prev) { inc(stats, "duplicates"); continue; }
    prev = r.id;
    out.push(r);
  }
  const bitems = new Map();
  const addB = (k, x) => { if (!bitems.has(k)) bitems.set(k, []); bitems.get(k).push(x); };
  for (const k of [...groups.keys()].sort(cmpStr)) {
    const g = groups.get(k).sort(cmpTsId);
    if (k[0] === "b") { for (const x of g) addB(k, x); continue; }
    for (const r of joinTGroup(g, cfg, stats)) {
      out.push(r);
      const f = bFact(r, cfg);
      if (f !== null) addB(f.key, f);
    }
  }
  for (const r of plain) {
    if (r.category === "apim") {
      const f = bFact(r, cfg);
      if (f !== null) addB(f.key, f);
    }
  }
  const patches = new Map();
  for (const k of [...bitems.keys()].sort(cmpStr)) {
    const g = bitems.get(k).sort(cmpTsId);
    for (const x of joinBGroup(g, cfg, stats)) {
      if (x.kind === "patch") patches.set(x.id, x);
      else out.push(x);
    }
  }
  if (patches.size) {
    for (let i = 0; i < out.length; i++) {
      const p = patches.get(out[i].id);
      if (p !== undefined) {
        patches.delete(out[i].id);
        out[i] = applyPatch(out[i], p);
      }
    }
    inc(stats, "patch_orphans", patches.size);
  }
  // DESIGN.md 27.3: the backend an exactly joined APIM request reached, onto its Front Door
  // row (origin_rid2); with several APIM rows per reference the first in (ts, id) order wins
  const be = new Map();
  for (const r of out.filter((x) => x.category === "apim" && x.corr === "exact" && x.origin_rid && x.ref).sort(cmpTsId)) {
    if (!be.has(r.ref)) be.set(r.ref, r.origin_rid);
  }
  if (be.size) {
    for (let i = 0; i < out.length; i++) {
      const r = out[i];
      const o2 = r.tracking_ref ? be.get(r.tracking_ref) : undefined;
      if (o2 && rid2Target(r) && o2 !== r.origin_rid) out[i] = replace(r, { origin_rid2: o2 });
    }
  }
  return out.sort(cmpTsId);
}
