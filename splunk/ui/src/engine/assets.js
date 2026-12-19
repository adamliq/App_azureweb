// assets.py: report.assets v1, the asset engagement view (DESIGN.md 27; splunk/DESIGN.md 25):
// per Azure resource on the request path (Front Door, WAF, APIM, App Service, other), which
// risky addresses and campaigns engaged it and how far they got.
//
//   REDUCE (aggregate.js)  SessionAgg.resource_ids: the 17-slot rid vector (R_*), edge_rm,
//                          rid_rules
//   FPRINT (ipstats.js)    IpAcc.cells: cellAdd per ip: session
//   parent (ipstats.js)    AssetPop.add per address (regular and thin), then build()
//
// Python is the reference: every sort is in code point order (pystr.cmpStr), every number an
// integer but the 4-decimal shares (pyRound), and the block's canonical bytes are equal.

import { cmpStr } from "./pystr.js";
import { pyRound } from "./pyfmt.js";
import { pathHash } from "./hash.js";
import { resourceEntry } from "./azres.js";
import * as cisa from "./cisa.js";

export const ASSETS_VERSION = 1;
const RES_ROW_CAP = 16;          // ipstats.RES_ROW_CAP: resources listed per report.ips row
// the caps (mutable for the vectors' assets_caps, as Python's module globals); read through C
export const C = {
  ASSETS_LAYER_ROWS: 12, ASSETS_COLS: 128, ASSETS_CELLS: 1000, ASSETS_KMV: 64, ASSETS_RULES: 4,
  ASSETS_RULES_KEYS: 256, ASSETS_MITRE: 6, ASSETS_HOSTS: 4, ASSETS_POP_MAX: 10000,
  ASSETS_GROUP_SAMPLE: 8, ASSETS_SERIES_MAX: 400, ASSETS_THIN_RIDS: 4, ASSETS_CAMP_ITERS: 16,
};
export const DEFAULT_CAPS = Object.freeze({ ...C });

export const LAYERS = Object.freeze(["frontdoor", "waf", "apim", "appservice", "other"]);
const LAYER_OF = new Map(LAYERS.map((n, i) => [n, i]));
const KNOWN_PROVIDERS = new Set(["microsoft.cdn/profiles", "microsoft.network/frontdoors",
  "microsoft.network/frontdoorwebapplicationfirewallpolicies", "microsoft.apimanagement/service",
  "microsoft.web/sites"]);
const BACKEND_LAYERS = new Set([2, 3]);
export const OTHER = "(other)";
export const SPECIAL = "\u0000";       // cells[SPECIAL] = [rid_other_requests, rules_over, partial_sessions]

// rid vector (REDUCE): SessionAgg.resource_ids values
export const R_REQ = 0, R_BLK = 1, R_OK = 2, R_OAB = 3, R_JOIN = 4, R_2XX = 5, R_3XX = 6, R_4013 = 7,
  R_404 = 8, R_4XX = 9, R_5XX = 10, R_0 = 11, R_WDET = 12, R_FIRST = 13, R_LAST = 14, R_IOC = 15, R_IOCQ = 16;
export const RV = 17;
// cell (FPRINT): the rid sums, then these
export const C_SAB = 17, C_W2S = 18, C_PART = 19, C_KMV = 20, C_BK = 21, C_ATT = 22, C_RULES = 23, C_HOSTS = 24;

// flags
export const F_W2S = 1, F_ATT_OK = 2, F_CISA = 4, F_BLOCK = 8, F_AUTH = 16, F_DETECT = 32, F_ATT = 64,
  F_SAB = 128, F_CISA_WEAK = 256, F_JOINED = 512, F_5XX = 1024, F_PARTIAL = 2048, F_PATHS_EST = 4096,
  F_VIRTUAL = 8192;
const RED = F_W2S | F_ATT_OK | F_CISA;
const AMBER = F_BLOCK | F_AUTH | F_DETECT | F_ATT | F_SAB;

export const CELL_FIELDS = Object.freeze(["row", "col", "outcome", "flags", "requests", "blocked", "paths", "ips"]);
export const COL_FIELDS = Object.freeze(["kind", "key", "members", "anomalous", "max_severity", "outcome", "cisa",
  "cisa_attr", "requests", "sab"]);
const DETAIL_SUMS = [["ok", R_OK], ["joined", R_JOIN], ["waf_detect", R_WDET], ["s2xx", R_2XX], ["s3xx", R_3XX],
  ["s401_403", R_4013], ["s404", R_404], ["s4xx", R_4XX], ["s5xx", R_5XX], ["s0", R_0], ["ioc", R_IOC],
  ["iocq", R_IOCQ]];

// ------------------------------------------------------------------------------ helpers

/** bisect.bisect_left over numbers or (code point) strings */
function bisectLeft(a, x, str) {
  let lo = 0, hi = a.length;
  while (lo < hi) {
    const mid = (lo + hi) >> 1;
    if (str ? cmpStr(a[mid], x) < 0 : a[mid] < x) lo = mid + 1; else hi = mid;
  }
  return lo;
}

/** KMV(k) of 32-bit hashes: the sorted k smallest distinct values */
export function kmvAdd(v, h, k = C.ASSETS_KMV) {
  const i = bisectLeft(v, h, false);
  if (i < v.length && v[i] === h) return;
  if (v.length < k) v.splice(i, 0, h);
  else if (i < k) { v.splice(i, 0, h); v.pop(); }
}

export function kmvUnion(v, o, k = C.ASSETS_KMV) {
  for (const h of o) {
    if (v.length >= k && h >= v[v.length - 1]) break;
    kmvAdd(v, h, k);
  }
}

/** [estimate, exact]: ((k-1) << 32) // v[-1], integer, no float rounding */
export function kmvEst(v, k = C.ASSETS_KMV) {
  const n = v.length;
  if (n < k) return [n, true];
  const b = Math.max(v[n - 1], 1);
  const a = (k - 1) * 4294967296;
  return [(a - (a % b)) / b, false];
}

/** d[key] += n keeping the `cap` smallest keys (code point). Returns the count dropped: n when
 * key is beyond them, the evicted key's count when it displaces the largest, else 0 */
export function capPut(d, key, n, cap) {
  const v = d.get(key);
  if (v !== undefined) { d.set(key, v + n); return 0; }
  if (d.size < cap) { d.set(key, n); return 0; }
  let m = null;
  for (const x of d.keys()) if (m === null || cmpStr(x, m) > 0) m = x;
  if (cmpStr(key, m) > 0) return n;
  const x = d.get(m);
  d.delete(m);
  d.set(key, n);
  return x;
}

/** Sorted list of the `cap` smallest distinct strings (code point); the cells keep
 * ASSETS_HOSTS + 1 hosts: the detail shows ASSETS_HOSTS, the one more says the list is cut */
export function smallPut(lst, v, cap = C.ASSETS_HOSTS + 1) {
  const i = bisectLeft(lst, v, true);
  if (i < lst.length && lst[i] === v) return;
  if (lst.length < cap) lst.splice(i, 0, v);
  else if (i < cap) { lst.splice(i, 0, v); lst.pop(); }
}

/** `v` with `x` inserted at `i`: a new exact-size array while `v` is small (the cells' KMVs, host
 * lists and bucket pairs are mostly 1-4 long; splice would leave 16+ slots of slack in each) */
function insertAt(v, i, x) {
  const n = v.length;
  if (n >= 16) { v.splice(i, 0, x); return v; }
  const w = new Array(n + 1);
  for (let j = 0; j < i; j++) w[j] = v[j];
  w[i] = x;
  for (let j = i; j < n; j++) w[j + 1] = v[j];
  return w;
}

/** kmvAdd returning the (possibly new) array */
function kmvPut(v, h, k = C.ASSETS_KMV) {
  const i = bisectLeft(v, h, false);
  if (i < v.length && v[i] === h) return v;
  if (v.length < k) return insertAt(v, i, h);
  if (i < k) { v.splice(i, 0, h); v.pop(); }
  return v;
}

/** smallPut returning the (possibly new) array */
function hostPut(lst, x, cap = C.ASSETS_HOSTS + 1) {
  const i = bisectLeft(lst, x, true);
  if (i < lst.length && lst[i] === x) return lst;
  if (lst.length < cap) return insertAt(lst, i, x);
  if (i < cap) { lst.splice(i, 0, x); lst.pop(); }
  return lst;
}

/** The cell's bucket counts: flat [bucket, n, bucket, n, ...] pairs, unordered */
function bkPut(bk, b, n) {
  if (bk === null) return [b, n];
  for (let j = 0; j < bk.length; j += 2) if (bk[j] === b) { bk[j + 1] += n; return bk; }
  if (bk.length >= 16) { bk.push(b, n); return bk; }
  const w = new Array(bk.length + 2);
  for (let j = 0; j < bk.length; j++) w[j] = bk[j];
  w[bk.length] = b; w[bk.length + 1] = n;
  return w;
}

const entriesOf = (m) => (m instanceof Map ? m.entries() : Object.entries(m || {}));

/** A cell: 25 slots (the rid sums, C_SAB .. C_HOSTS); the maps are made on first use */
function newCell() {
  return [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, [], null, null, null, []];
}

/** The resource entry of a key with its layer and by_category (a per-run cache) */
class Entries {
  constructor() { this.m = new Map(); }
  get(key) {
    let e = this.m.get(key);
    if (e === undefined) {
      e = resourceEntry(key);
      e.layer = LAYER_OF.has(e.type) ? LAYER_OF.get(e.type) : 4;
      e.by_category = !KNOWN_PROVIDERS.has(e.provider || "");
      this.m.set(key, e);
    }
    return e;
  }
}

// ------------------------------------------------------------------------------ FPRINT fold

/**
 * One ip: session into the address's cells (the end of IpAcc.add). `att`: the session's first
 * attack id or null; `fbs0`: the address stream's first block before this session; `bkt`: the
 * session's start bucket or -1.
 */
export function cellAdd(cells, a, att, fbs0, bkt) {
  const rids = a.resource_ids;
  const ridsN = rids instanceof Map ? rids.size : Object.keys(rids || {}).length;
  if (!ridsN) return;
  // cells[SPECIAL] is made on the first non-zero count (most addresses never need it)
  const sp = (i, n) => {
    if (!n) return;
    let x = cells.get(SPECIAL);
    if (x === undefined) cells.set(SPECIAL, x = [0, 0, 0]);
    x[i] += n;
  };
  const edges = a.edges;
  const em = a.edge_rm || [];
  const rv = rids instanceof Map ? rids : new Map(Object.entries(rids));
  let detail = em.length === edges.length;
  if (detail) for (const v of rv.values()) if (v.length < RV) { detail = false; break; }
  if (!detail) sp(2, 1);
  const rrAll = a.rid_rules;
  const ruleOf = (k) => (rrAll instanceof Map ? rrAll.get(k) : rrAll ? rrAll[k] : undefined);
  const fb = a.first_block || 0.0, s = a.start;
  const keys = [...rv.keys()].sort(cmpStr).filter((k) => k !== OTHER);
  const cl = [];
  for (const k of keys) {
    const v = rv.get(k);
    const at = (i) => (i < v.length ? v[i] : 0);
    let c = cells.get(k);
    if (c === undefined) cells.set(k, c = newCell());
    cl.push(c);
    for (let i = 0; i < R_FIRST; i++) c[i] += at(i);
    const f0 = at(R_FIRST), l0 = at(R_LAST);
    if (f0 && (!c[R_FIRST] || f0 < c[R_FIRST])) c[R_FIRST] = f0;
    if (l0 > c[R_LAST]) c[R_LAST] = l0;
    c[R_IOC] += at(R_IOC);
    c[R_IOCQ] += at(R_IOCQ);
    if (!detail) c[C_PART] += 1;
    // success after the ADDRESS's first block (the IpAcc.add branches)
    if (fbs0 === 0.0) {
      if (fb > 0) c[C_SAB] += at(R_OAB);
    } else if (s > fbs0) c[C_SAB] += at(R_OK);
    else if (fb > 0) c[C_SAB] += at(R_OAB);
    if (bkt >= 0) c[C_BK] = bkPut(c[C_BK], bkt, at(R_REQ));
    if (att) {
      let am = c[C_ATT];
      if (am === null) am = c[C_ATT] = new Map();
      const m = am.get(att);
      if (m === undefined) am.set(att, [at(R_REQ), at(R_OK)]);
      else { m[0] += at(R_REQ); m[1] += at(R_OK); }
    }
    const rr = ruleOf(k);
    if (rr) {
      for (const [lab, n] of entriesOf(rr)) {
        let ru = c[C_RULES];
        if (ru === null) ru = c[C_RULES] = new Map();
        sp(1, capPut(ru, lab, n, C.ASSETS_RULES_KEYS));
      }
    }
  }
  // the rule hits REDUCE's per-session label cap dropped (aggregate.RULES_OVER)
  const ro = ruleOf(SPECIAL);
  if (ro) sp(1, (ro instanceof Map ? ro.get("hits") : ro.hits) || 0);
  if (rv.has(OTHER)) sp(0, rv.get(OTHER)[R_REQ]);
  if (detail) {
    for (let i = 0; i < edges.length; i++) {
      let m = em[i];
      if (!m) continue;
      const ed = edges[i];
      let ph = null;
      if (!ed.static && ed.host !== OTHER) ph = pathHash(`${ed.host}|${ed.method} ${ed.route}`);
      let j = 0;
      while (m) {
        if (m & 1) {
          const c = cl[j];
          if (ph !== null) c[C_KMV] = kmvPut(c[C_KMV], ph);
          if (ed.host !== OTHER) c[C_HOSTS] = hostPut(c[C_HOSTS], ed.host);
        }
        j++;
        m >>>= 1;
      }
    }
    // COR-003 waf_then_success, scoped to the resources of its ok edges
    for (const w of a.waf_then_success || []) {
      const okOn = w instanceof Map ? w.get("ok_on") : w.ok_on, route = w instanceof Map ? w.get("route") : w.route;
      let mm = 0;
      for (let i = 0; i < edges.length; i++) {
        const ed = edges[i];
        if (ed.host === okOn && ed.route === route && ed.ok > 0) mm = (mm | em[i]) >>> 0;
      }
      let j = 0;
      while (mm) {
        if (mm & 1) cl[j][C_W2S] += 1;
        j++;
        mm >>>= 1;
      }
    }
  }
}

/** o into c; returns the rule hits the label cap dropped */
export function cellMerge(c, o) {
  for (let i = 0; i < R_FIRST; i++) c[i] += o[i];
  if (o[R_FIRST] && (!c[R_FIRST] || o[R_FIRST] < c[R_FIRST])) c[R_FIRST] = o[R_FIRST];
  if (o[R_LAST] > c[R_LAST]) c[R_LAST] = o[R_LAST];
  c[R_IOC] += o[R_IOC]; c[R_IOCQ] += o[R_IOCQ];
  c[C_SAB] += o[C_SAB]; c[C_W2S] += o[C_W2S]; c[C_PART] += o[C_PART];
  if (c[C_KMV] === null || o[C_KMV] === null) c[C_KMV] = null;
  else for (const h of o[C_KMV]) {
    const v = c[C_KMV];
    if (v.length >= C.ASSETS_KMV && h >= v[v.length - 1]) break;
    c[C_KMV] = kmvPut(v, h);
  }
  if (o[C_BK] !== null) for (let j = 0; j < o[C_BK].length; j += 2) c[C_BK] = bkPut(c[C_BK], o[C_BK][j], o[C_BK][j + 1]);
  if (o[C_ATT] !== null) {
    if (c[C_ATT] === null) c[C_ATT] = new Map();
    for (const [aid, [r, ok]] of o[C_ATT]) {
      let m = c[C_ATT].get(aid);
      if (m === undefined) c[C_ATT].set(aid, m = [0, 0]);
      m[0] += r; m[1] += ok;
    }
  }
  let over = 0;
  if (o[C_RULES] !== null) {
    if (c[C_RULES] === null) c[C_RULES] = new Map();
    for (const [lab, n] of o[C_RULES]) over += capPut(c[C_RULES], lab, n, C.ASSETS_RULES_KEYS);
  }
  for (const h of o[C_HOSTS]) c[C_HOSTS] = hostPut(c[C_HOSTS], h);
  return over;
}

export function copyCell(c) {
  const x = c.slice();
  x[C_KMV] = c[C_KMV] !== null ? c[C_KMV].slice() : null;
  x[C_BK] = c[C_BK] !== null ? c[C_BK].slice() : null;
  x[C_ATT] = c[C_ATT] !== null ? new Map([...c[C_ATT]].map(([a, m]) => [a, m.slice()])) : null;
  x[C_RULES] = c[C_RULES] !== null ? new Map(c[C_RULES]) : null;
  x[C_HOSTS] = c[C_HOSTS].slice();
  return x;
}

/** Another partial's cells into `cells` (IpAcc.merge) */
export function cellsMerge(cells, o) {
  for (const [k, x] of o) {
    if (k === SPECIAL) {
      let sp = cells.get(SPECIAL);
      if (sp === undefined) cells.set(SPECIAL, sp = [0, 0, 0]);
      for (let i = 0; i < 3; i++) sp[i] += x[i];
    } else if (cells.has(k)) {
      const over = cellMerge(cells.get(k), x);
      if (over) {
        let sp = cells.get(SPECIAL);
        if (sp === undefined) cells.set(SPECIAL, sp = [0, 0, 0]);
        sp[1] += over;
      }
    } else cells.set(k, copyCell(x));
  }
}

/** Thin tally T_RID: Map key -> [requests, blocked], the ASSETS_THIN_RIDS smallest keys; the
 * requests of dropped keys and of (other) under OTHER (outside the cap). `rids`: a rid vector
 * Map (17 or 2 slots) */
export function thinRidAdd(m, rids) {
  for (let [k, v] of rids) {
    if (k !== OTHER) {
      const cur = m.get(k);
      if (cur !== undefined) { cur[0] += v[R_REQ]; cur[1] += v[R_BLK]; continue; }
      if (m.size - (m.has(OTHER) ? 1 : 0) < C.ASSETS_THIN_RIDS) { m.set(k, [v[R_REQ], v[R_BLK]]); continue; }
      let big = null;
      for (const x of m.keys()) if (x !== OTHER && (big === null || cmpStr(x, big) > 0)) big = x;
      if (cmpStr(k, big) < 0) {
        const o = m.get(big);
        m.delete(big);
        m.set(k, [v[R_REQ], v[R_BLK]]);
        v = [o[0], o[1]];
      }
    }
    let x = m.get(OTHER);
    if (x === undefined) m.set(OTHER, x = [0, 0]);
    x[0] += v.length > 2 ? v[R_REQ] : v[0];
    x[1] += v.length > 2 ? v[R_BLK] : v[1];
  }
}

/** thinRidAdd on the fold's compact form: a flat [key, requests, blocked, ...] array (exact size,
 * null when empty; a Map per thin address costs about 250 B). Returns the (possibly new) array;
 * the order of the triples is irrelevant (thinSorted sorts by key) */
export function thinRidPut(a, rids) {
  for (let [k, v] of rids) {
    let req = v.length > 2 ? v[R_REQ] : v[0], blk = v.length > 2 ? v[R_BLK] : v[1];
    const n = a === null ? 0 : a.length;
    if (k !== OTHER) {
      let at = -1, keys = 0, big = -1;
      for (let i = 0; i < n; i += 3) {
        const x = a[i];
        if (x === k) { at = i; break; }
        if (x === OTHER) continue;
        keys++;
        if (big < 0 || cmpStr(x, a[big]) > 0) big = i;
      }
      if (at >= 0) { a[at + 1] += req; a[at + 2] += blk; continue; }
      if (keys < C.ASSETS_THIN_RIDS) { a = triplePush(a, k, req, blk); continue; }
      if (cmpStr(k, a[big]) < 0) {
        const r0 = a[big + 1], b0 = a[big + 2];
        a[big] = k; a[big + 1] = req; a[big + 2] = blk;
        req = r0; blk = b0;
      }
    }
    let o = -1;
    for (let i = 0; a !== null && i < a.length; i += 3) if (a[i] === OTHER) { o = i; break; }
    if (o < 0) a = triplePush(a, OTHER, req, blk);
    else { a[o + 1] += req; a[o + 2] += blk; }
  }
  return a;
}

function triplePush(a, k, r, b) {
  const n = a === null ? 0 : a.length;
  const w = new Array(n + 3);
  for (let i = 0; i < n; i++) w[i] = a[i];
  w[n] = k; w[n + 1] = r; w[n + 2] = b;
  return w;
}

/** The compact T_RID as sorted [key, [requests, blocked]] pairs (thin_records) */
export function thinRidPairs(a) {
  const out = [];
  if (a instanceof Map) for (const [k, v] of a) out.push([k, [v[0], v[1]]]);
  else if (a) for (let i = 0; i < a.length; i += 3) out.push([a[i], [a[i + 1], a[i + 2]]]);
  return out.sort((x, y) => cmpStr(x[0], y[0]));
}

/** Another thin record's T_RID (a Map or [key, [req, blk]] pairs) into m */
export function thinRidMerge(m, o) {
  for (const [k, v] of entriesOf(o instanceof Map ? o : new Map(o))) {
    if (k === OTHER) {
      let x = m.get(OTHER);
      if (x === undefined) m.set(OTHER, x = [0, 0]);
      x[0] += v[0]; x[1] += v[1];
    } else thinRidAdd(m, new Map([[k, [v[0], v[1], 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]]]));
  }
}

/** The thin record's T_RID as a Map (it may be pairs, a Map, or absent) */
export function thinRidOf(th) {
  if (!th || th.length <= 12 || !th[12]) return new Map();
  const x = th[12];
  return x instanceof Map ? x : new Map(Array.isArray(x) ? x : Object.entries(x));
}

// ------------------------------------------------------------------------------ outcome

/** [tier 0 none / 1 seen / 2 denied / 3 got through, flags] of one cell */
export function outcomeOf(c, flagged, cisaOn, virtual = false) {
  let f = 0;
  if (c[C_W2S] > 0) f |= F_W2S;
  if (flagged && flagged.size && c[C_ATT] !== null) {
    for (const [aid, [, ok]] of c[C_ATT]) {
      if (flagged.has(aid)) {
        f |= F_ATT;
        if (ok > 0) f |= F_ATT_OK;
      }
    }
  }
  if (cisaOn) {
    if (c[R_IOCQ] > 0) f |= F_CISA;
    else if (c[R_IOC] > 0) f |= F_CISA_WEAK;
  }
  if (c[R_BLK] > 0) f |= F_BLOCK;
  if (c[R_4013] > 0) f |= F_AUTH;
  if (c[R_WDET] > 0) f |= F_DETECT;
  if (c[C_SAB] > 0) f |= F_SAB;
  if (c[R_JOIN] > 0) f |= F_JOINED;
  if (c[R_REQ] > 0 && 10 * c[R_5XX] > c[R_REQ]) f |= F_5XX;
  if (c[C_PART] > 0) f |= F_PARTIAL;
  if (virtual) f |= F_VIRTUAL;
  let o;
  if (f & RED) o = 3;
  else if (f & AMBER) o = 2;
  else o = c[R_REQ] > 0 ? 1 : 0;
  if (o === 3 && (virtual || c[C_PART] > 0)) o = 2;
  return [o, f];
}

/** The "WAF on <profile>" cell of a Front Door cell: what the WAF judged */
export function virtualCell(fd) {
  const n = fd[R_BLK] + fd[R_WDET];
  if (n <= 0) return null;
  const c = newCell();
  c[R_REQ] = n;
  c[R_BLK] = fd[R_BLK];
  c[R_WDET] = fd[R_WDET];
  c[R_4013] = fd[R_BLK];
  c[C_SAB] = fd[C_SAB];
  c[C_PART] = fd[C_PART];
  c[R_FIRST] = fd[R_FIRST]; c[R_LAST] = fd[R_LAST];
  c[C_RULES] = fd[C_RULES] !== null ? new Map(fd[C_RULES]) : null;
  c[C_HOSTS] = fd[C_HOSTS].slice();
  c[C_KMV] = null;
  return c;
}

export const vkey = (fdKey) => "waf@" + fdKey;

// ------------------------------------------------------------------------------ parent

const POP_SUMS = ["ips", "thin_ips", "anom", "req", "blk", "ok", "join", "wdet", "s4013", "ips_blk", "sab",
  "sab_ips", "w2s_ips", "cisa_ips", "through_na", "part"];

class Pop {
  constructor(nb) {
    this.ips = 0; this.thin_ips = 0; this.anom = 0; this.req = 0; this.blk = 0; this.ok = 0; this.join = 0;
    this.wdet = 0; this.s4013 = 0; this.ips_blk = 0; this.sab = 0; this.sab_ips = 0; this.w2s_ips = 0;
    this.cisa_ips = 0; this.through_na = 0; this.part = 0;
    this.kmv = [];
    this.oc = [0, 0, 0];
    this.series = new Array(nb).fill(0);
  }
}

/** Per-resource population over every address with engagement (the parent stream) */
export class AssetPop {
  constructor(nb, cisaOn, dataWaf) {
    this.nb = nb;
    this.cisaOn = !!cisaOn;
    this.dataWaf = !!dataWaf;
    this.pop = new Map();
    this.vpop = new Map();
    this.nIps = 0; this.nThin = 0; this.nAnom = 0;
    this.dropped = { resources_over: 0, rid_other_requests: 0, rules_over: 0, partial_sessions: 0, thin_no_resource: 0 };
    this.E = new Entries();
    this.over = new Set();           // keys beyond ASSETS_POP_MAX (refused or evicted)
    this.mx = new Map();             // pop Map -> its largest key while it is full
  }

  /** The population of key k: the ASSETS_POP_MAX smallest keys are kept, so the kept set and
   * `over` (every other key, counted once) do not depend on the arrival order */
  _get(d, k) {
    let p = d.get(k);
    if (p === undefined) {
      const maxOf = () => { let m = null; for (const x of d.keys()) if (m === null || cmpStr(x, m) > 0) m = x; return m; };
      if (d.size >= C.ASSETS_POP_MAX) {
        let m = this.mx.get(d);
        if (m === undefined || m === null) m = maxOf();
        if (cmpStr(k, m) > 0) {
          this.over.add(k);
          this.mx.set(d, m);
          this.dropped.resources_over = this.over.size;
          return null;
        }
        d.delete(m);
        this.over.add(m);
        this.dropped.resources_over = this.over.size;
        this.mx.set(d, null);
      }
      d.set(k, p = new Pop(this.nb));
      if (d.size >= C.ASSETS_POP_MAX && (this.mx.get(d) === undefined || this.mx.get(d) === null)) this.mx.set(d, maxOf());
    }
    return p;
  }

  _fold(p, c, o, f, anom, virtual) {
    p.ips += 1;
    p.anom += anom ? 1 : 0;
    p.req += c[R_REQ]; p.blk += c[R_BLK]; p.ok += c[R_OK]; p.join += c[R_JOIN]; p.wdet += c[R_WDET];
    p.s4013 += c[R_4013];
    if (c[R_BLK] > 0) p.ips_blk++;
    p.sab += c[C_SAB];
    if (c[C_SAB] > 0) p.sab_ips++;
    if (c[C_W2S] > 0) p.w2s_ips++;
    if (f & F_CISA) p.cisa_ips++;
    if (c[C_PART] > 0) p.part++;
    if (c[C_KMV] === null) p.kmv = null;
    else if (p.kmv !== null) kmvUnion(p.kmv, c[C_KMV]);
    if (o) p.oc[o - 1] += 1;
    if (o === 3 && !anom) p.through_na += 1;
    if (anom && !virtual && c[C_BK] !== null) for (let j = 0; j < c[C_BK].length; j += 2) p.series[c[C_BK][j]] += c[C_BK][j + 1];
  }

  _thin(p, req, blk, anom, hasCell, cellBlk = 0) {
    p.req += req;
    p.blk += blk;
    if (hasCell) {
      if (blk > 0 && cellBlk <= 0) p.ips_blk++;      // blocked only in its thin sessions
      return;
    }
    p.ips += 1;
    p.thin_ips += 1;
    p.anom += anom ? 1 : 0;
    if (blk > 0) p.ips_blk++;
    p.oc[blk > 0 ? 1 : 0] += 1;
  }

  /** One address of the parent stream: `cells` its IpAcc cells (a Map, may be empty), `th` its
   * thin record or null, `info` {flagged: Set} when it is anomalous, else null, `regular`: it
   * has ip: sessions of its own */
  add(addr, cells, th, info, regular = true) {
    const trid = thinRidOf(th);
    let anyCell = false;
    for (const k of cells.keys()) if (k !== SPECIAL) { anyCell = true; break; }
    let anyThin = false;
    for (const k of trid.keys()) if (k !== OTHER) { anyThin = true; break; }
    if (!regular && !anyThin) this.dropped.thin_no_resource += 1;
    if (!anyCell && !anyThin) {
      if (trid.has(OTHER)) this.dropped.rid_other_requests += trid.get(OTHER)[0];
      return;
    }
    const flagged = info ? info.flagged : null;
    const anom = info !== null;
    this.nIps += 1;
    if (anom) this.nAnom += 1;
    if (!anyCell) this.nThin += 1;
    const E = this.E;
    for (const [k, c] of cells) {
      if (k === SPECIAL) {
        this.dropped.rid_other_requests += c[0];
        this.dropped.rules_over += c[1];
        this.dropped.partial_sessions += c[2];
        continue;
      }
      const [o, f] = outcomeOf(c, flagged, this.cisaOn);
      const p = this._get(this.pop, k);
      if (p !== null) this._fold(p, c, o, f, anom, false);
      if (this.dataWaf && E.get(k).type === "frontdoor") {
        const vc = virtualCell(c);
        if (vc !== null) {
          const [vo, vf] = outcomeOf(vc, null, this.cisaOn, true);
          const vp = this._get(this.vpop, vkey(k));
          if (vp !== null) this._fold(vp, vc, vo, vf, anom, true);
        }
      }
    }
    for (const [k, [req, blk]] of trid) {
      if (k === OTHER) { this.dropped.rid_other_requests += req; continue; }
      const p = this._get(this.pop, k);
      const c = cells.get(k);
      if (p !== null) this._thin(p, req, blk, anom, c !== undefined, c !== undefined ? c[R_BLK] : 0);
      if (this.dataWaf && blk > 0 && E.get(k).type === "frontdoor") {
        const vp = this._get(this.vpop, vkey(k));
        if (vp !== null) {
          const hc = c !== undefined && virtualCell(c) !== null;
          this._thin(vp, blk, blk, anom, hc, hc ? c[R_BLK] : 0);
        }
      }
    }
  }
}

const lv = (n) => (n > 0 ? n.toString(2).length : 0);

/** Integer only (DESIGN.md 27, 5.2) */
export function riskOf(p) {
  const r = 6 * lv(p.oc[2]) + 3 * lv(p.oc[1]) + 2 * lv(p.anom) +
    (p.ips ? Math.floor((30 * p.oc[2]) / p.ips) : 0) + (p.sab > 0 ? 10 : 0) + (p.cisa_ips > 0 ? 15 : 0);
  return Math.min(100, r);
}

export const bandOf = (r) => (r >= 60 ? "high" : r >= 30 ? "medium" : r > 0 ? "low" : "none");

function seriesOut(s, step) {
  if (step === 1) return s.slice();
  const out = [];
  for (let i = 0; i < s.length; i += step) {
    let t = 0;
    for (let j = i; j < Math.min(i + step, s.length); j++) t += s[j];
    out.push(t);
  }
  return out;
}

function rowOut(key, p, layer, kind, folded, e, targeted, step, fdName = "") {
  const virtual = kind === "virtual";
  if (e === null) {
    e = { id: null, name: `(more ${LAYERS[layer]})`, type: LAYERS[layer], provider: null, subscription: null,
      resource_group: null, by_category: false };
  }
  const r = riskOf(p);
  let pe = null, pex = null;
  if (!(folded || p.kmv === null)) [pe, pex] = kmvEst(p.kmv);
  const backend = BACKEND_LAYERS.has(layer);
  return {
    key, id: e.id, name: virtual ? "WAF on " + fdName : e.name, type: virtual ? "waf" : e.type, layer,
    provider: e.provider, subscription: e.subscription, resource_group: e.resource_group, by_category: e.by_category,
    virtual, waf_only: kind === "waf_only", folded,
    ips: folded ? null : p.ips, thin_ips: folded ? null : p.thin_ips, anomalous_ips: folded ? null : p.anom,
    requests: p.req, blocked: p.blk,
    blocked_share: virtual || backend ? null : (p.req ? pyRound(p.blk / p.req, 4) : 0.0),
    denied_share: p.req ? pyRound(p.s4013 / p.req, 4) : 0.0,
    ips_blocked: folded ? null : p.ips_blk, ok: p.ok, joined: p.join, waf_detect: p.wdet, sab: p.sab,
    sab_ips: folded ? null : p.sab_ips, w2s_ips: folded ? null : p.w2s_ips,
    through_not_anomalous: folded ? null : p.through_na,
    paths: pe, paths_exact: pex, partial_ips: p.part,
    outcome_pairs: p.oc.slice(), cisa_ips: p.cisa_ips, risk: r,
    band: targeted ? null : bandOf(r),
    join_partial: !!(targeted && layer === 3),
    series: virtual ? null : seriesOut(p.series, step),
  };
}

function sumPop(ps, nb) {
  const x = new Pop(nb);
  x.kmv = null;
  for (const p of ps) {
    for (const f of POP_SUMS) x[f] += p[f];
    for (let i = 0; i < 3; i++) x.oc[i] += p.oc[i];
    for (let i = 0; i < nb; i++) x.series[i] += p.series[i];
  }
  return x;
}

function resolve(cid, merged) {
  const seen = new Set();
  while (merged.has(cid) && merged.get(cid) && !seen.has(cid)) {
    seen.add(cid);
    cid = merged.get(cid);
  }
  return cid;
}

const sameAssign = (a, b) => {
  if (a.size !== b.size) return false;
  for (const [k, v] of a) if (b.get(k) !== v) return false;
  return true;
};

/** Map ip -> campaign: merged_into chains resolved; each IP joins its eligible campaign with the
 * most assigned members (ties: smallest id); iterated to a fixed point (<= ASSETS_CAMP_ITERS
 * rounds); groups left with < 2 members dissolve. `candCamps`: Map ip -> iterable of ids */
export function collapse(candCamps, merged) {
  const cs = new Map();
  for (const [ip, v] of candCamps) {
    const s = new Set();
    for (const c of v) s.add(resolve(c, merged));
    if (s.size) cs.set(ip, [...s].sort(cmpStr));
  }
  let cnt = new Map();
  for (const v of cs.values()) for (const c of v) cnt.set(c, (cnt.get(c) || 0) + 1);
  let assign = new Map();
  const ips = [...cs.keys()].sort(cmpStr);
  for (let it = 0; it < C.ASSETS_CAMP_ITERS; it++) {
    const nw = new Map();
    for (const ip of ips) {
      let best = null;
      for (const c of cs.get(ip)) {
        const n = cnt.get(c) || 0;
        if (n < 2) continue;
        if (best === null || n > cnt.get(best) || (n === cnt.get(best) && cmpStr(c, best) < 0)) best = c;
      }
      if (best !== null) nw.set(ip, best);
    }
    const cnt2 = new Map();
    for (const c of nw.values()) cnt2.set(c, (cnt2.get(c) || 0) + 1);
    if (sameAssign(nw, assign)) break;
    assign = nw;
    cnt = cnt2;
  }
  const sizes = new Map();
  for (const c of assign.values()) sizes.set(c, (sizes.get(c) || 0) + 1);
  const out = new Map();
  for (const [ip, c] of assign) if (sizes.get(c) >= 2) out.set(ip, c);
  return out;
}

/** ipstats.mitre_split's technique id */
function mitreId(s) {
  const t = String(s).trim();
  const m = /^(\S+)/.exec(t);
  return m ? m[1] : "";
}

const pyNum = (x, y) => (x < y ? -1 : x > y ? 1 : 0);

/**
 * report.assets. `kept`: Map ip -> {cells, rids, req, sab, cx} of the kept report.ips addresses;
 * `an`: Map ip -> {anomalies, flagged: Set, sev}; `sev`: Map ip -> max severity of every kept
 * address; `camps`: Map ip -> Set of campaign ids; `merged`: Map id -> merged_into; `defs`: Map
 * id -> pattern definition (mitre); `log`: (line) => void.
 */
export function build(apop, { kept, an, sev, camps, merged, defs, unit, t0, nb, dataWaf, dataCisa, targeted,
  rowsNotKept, nAddresses, log = null }) {
  const cisaOn = apop.cisaOn;
  const pop = apop.pop;
  const E = apop.E;
  const step = nb > C.ASSETS_SERIES_MAX ? Math.ceil(nb / C.ASSETS_SERIES_MAX) : 1;
  // ---- rows
  const byLayer = LAYERS.map(() => []);
  for (const [k, p] of pop) {
    const e = E.get(k);
    byLayer[e.layer].push([k, p, e.layer === 1 ? "waf_only" : "real"]);
  }
  let nVirtual = 0;
  if (dataWaf) for (const [vk, p] of apop.vpop) byLayer[1].push([vk, p, "virtual"]);
  const rows = [], rowOf = new Map();
  let foldedN = 0;
  for (let li = 0; li < LAYERS.length; li++) {
    const items = byLayer[li].map((t) => [t, riskOf(t[1])]);
    items.sort(([x, rx], [y, ry]) => (y[1].anom - x[1].anom) || (ry - rx) || pyNum(y[1].req, x[1].req) || cmpStr(x[0], y[0]));
    const keep = items.slice(0, C.ASSETS_LAYER_ROWS), rest = items.slice(C.ASSETS_LAYER_ROWS);
    for (const [[k, p, kind]] of keep) {
      if (kind === "virtual") {
        const e = E.get(k.slice(4));
        rows.push(rowOut(k, p, li, kind, 0, e, targeted, step, e.name || e.id));
        nVirtual++;
      } else rows.push(rowOut(k, p, li, kind, 0, E.get(k), targeted, step));
      rowOf.set(k, rows.length - 1);
    }
    if (rest.length) {
      foldedN += rest.length;
      const ri = rows.length;
      rows.push(rowOut(`(more):${LAYERS[li]}`, sumPop(rest.map(([t]) => t[1]), nb), li, "folded", rest.length, null,
        targeted, step));
      for (const [[k]] of rest) rowOf.set(k, ri);
    }
  }
  const hasVirtualPop = apop.vpop.size > 0 && dataWaf;

  // Map row -> [cell, tier, flags, [seen, denied, through] pairs, keys]: the address's cells per
  // shown row. A folded row merges several keys: its tier is the worst of the keys' own tiers and
  // its flags their union (each key judged alone, as AssetPop counted its outcome_pairs)
  const addrCells = (x, flagged) => {
    const out = new Map();
    for (const [k, c] of x.cells) {
      if (k === SPECIAL) continue;
      const todo = [[k, c, false]];
      if (hasVirtualPop && E.get(k).type === "frontdoor") {
        const vc = virtualCell(c);
        if (vc !== null) todo.push([vkey(k), vc, true]);
      }
      for (const [kk, cc, virt] of todo) {
        const ri = rowOf.get(kk);
        if (ri === undefined) continue;
        const [o, f] = outcomeOf(cc, flagged, cisaOn, virt);
        let y = out.get(ri);
        if (y === undefined) out.set(ri, y = [copyCell(cc), o, f, [0, 0, 0], 0]);
        else {
          cellMerge(y[0], cc);
          if (o > y[1]) y[1] = o;
          y[2] |= f;
        }
        if (o) y[3][o - 1] += 1;
        y[4] += 1;
      }
    }
    return out;
  };

  const cand = new Map();
  const ipRows = {};
  for (const addr of [...kept.keys()].sort(cmpStr)) {
    const x = kept.get(addr);
    // the rows of an address whose Threat IPs row lists only RES_ROW_CAP resources: the Threat
    // IPs resource filter matches them here (virtual: the Front Door key blocked)
    if (x.rids && x.rids.size > RES_ROW_CAP) {
      const rs = new Set();
      for (const [k, v] of x.rids) {
        let ri = rowOf.get(k);
        if (ri !== undefined && !rows[ri].folded) rs.add(ri);
        if (v[1] > 0) {
          ri = rowOf.get(vkey(k));
          if (ri !== undefined && !rows[ri].folded) rs.add(ri);
        }
      }
      if (rs.size) ipRows[addr] = [...rs].sort((a, b) => a - b);
    }
    const info = an.get(addr) || null;
    const flagged = info ? info.flagged : null;
    const cs = addrCells(x, flagged);
    if (!cs.size) continue;
    const oc = new Map();
    let worst = 0;
    for (const [ri, y] of cs) {
      oc.set(ri, [y[1], y[2]]);
      if (y[1] > worst) worst = y[1];
    }
    const cxs = cisaOn && x.cx ? x.cx.sum : null;
    cand.set(addr, { cells: cs, oc, anom: info ? 1 : 0, worst,
      cisa: cxs ? (cisa.RANK[cisa.summaryStrength(cxs)] || 0) : 0,
      cattr: cxs && cxs.roles[0] > 0 ? 1 : 0,
      sev: sev.get(addr) || 0, anomalies: info ? info.anomalies : 0, req: x.req, sab: x.sab, flagged });
  }
  // ---- campaign collapse
  const cc = new Map();
  for (const a of cand.keys()) cc.set(a, camps.get(a) || []);
  const groupOf = collapse(cc, merged);
  const members = new Map();
  for (const addr of [...groupOf.keys()].sort(cmpStr)) {
    const g = groupOf.get(addr);
    if (!members.has(g)) members.set(g, []);
    members.get(g).push(addr);
  }
  const items = [];
  for (const [addr, x] of cand) {
    if (!groupOf.has(addr)) {
      items.push({ kind: 0, key: addr, ips: [addr], anom: x.anom, worst: x.worst, cisa: x.cisa, cattr: x.cattr,
        sev: x.sev, anomalies: x.anomalies, req: x.req, sab: x.sab });
    }
  }
  for (const [cid, ms] of members) {
    const xs = ms.map((a) => cand.get(a));
    const sum = (f) => xs.reduce((t, x) => t + x[f], 0);
    const max = (f) => xs.reduce((t, x) => Math.max(t, x[f]), xs[0][f]);
    items.push({ kind: 1, key: cid, ips: ms, anom: sum("anom"), worst: max("worst"), cisa: max("cisa"),
      cattr: max("cattr"), sev: max("sev"), anomalies: sum("anomalies"), req: sum("req"), sab: sum("sab") });
  }
  items.sort((x, y) => (Math.min(y.anom, 1) - Math.min(x.anom, 1)) || (y.worst - x.worst) || (y.cisa - x.cisa) ||
    (y.sev - x.sev) || (y.anomalies - x.anomalies) || pyNum(y.req, x.req) || cmpStr(x.key, y.key));
  // ---- columns and cells under the two caps
  const cols = [], cellsOut = [], detOut = [], groups = {};
  const cutItems = [];
  for (const it of items) {
    if (cols.length >= C.ASSETS_COLS) { cutItems.push(it); continue; }
    const perRow = new Map();
    for (const addr of it.ips) {
      const x = cand.get(addr);
      for (const [ri, [c, o, f, pairs, nk]] of x.cells) {
        const mit = new Set();
        if (c[C_ATT] !== null && x.flagged) {
          for (const aid of c[C_ATT].keys()) {
            if (!x.flagged.has(aid)) continue;
            const d = defs.get(aid);
            for (const m of (d && d.mitre) || []) {
              const tid = mitreId(m);
              if (tid) mit.add(tid);
            }
          }
        }
        let cur = perRow.get(ri);
        if (cur === undefined) perRow.set(ri, cur = [copyCell(c), o, f, 0, [0, 0, 0], mit, 0]);
        else {
          cellMerge(cur[0], c);
          cur[1] = Math.max(cur[1], o);
          cur[2] |= f;
          for (const m of mit) cur[5].add(m);
        }
        cur[3] += 1;
        for (let j = 0; j < 3; j++) cur[4][j] += pairs[j];
        cur[6] += nk;
      }
    }
    if (cellsOut.length + perRow.size > C.ASSETS_CELLS) { cutItems.push(it); continue; }
    const ci = cols.length;
    if (it.kind === 1) groups[it.key] = { members: it.ips.length, sample: it.ips.slice(0, C.ASSETS_GROUP_SAMPLE) };
    let worst = 0;
    for (const ri of [...perRow.keys()].sort((a, b) => a - b)) {
      const [c, o, f0, nips, oc, mit, nk] = perRow.get(ri);
      let f = f0;
      if (o > worst) worst = o;
      let pe;
      if (c[C_KMV] === null || (c[C_PART] > 0 && !c[C_KMV].length)) pe = null;
      else {
        let pex;
        [pe, pex] = kmvEst(c[C_KMV]);
        if (!pex) f |= F_PATHS_EST;
      }
      cellsOut.push([ri, ci, o, f, c[R_REQ], c[R_BLK], pe, nips]);
      const d = {};
      for (const [name, i] of DETAIL_SUMS) if (c[i]) d[name] = c[i];
      if (c[C_SAB]) d.sab = c[C_SAB];
      if (c[C_PART]) { d.partial = c[C_PART]; d.ok = null; d.sab = null; }
      if (c[C_W2S]) d.w2s = c[C_W2S];
      if (c[R_FIRST]) d.first = c[R_FIRST];
      if (c[R_LAST]) d.last = c[R_LAST];
      if (nk > 1) d.oc = oc;            // address-resource pairs by tier (several keys or IPs)
      const ru = c[C_RULES] !== null ? [...c[C_RULES]] : [];
      const rules = ru.sort((a, b) => (b[1] - a[1]) || cmpStr(a[0], b[0])).slice(0, C.ASSETS_RULES);
      if (rules.length) d.rules = rules.map(([k, n]) => [k, n]);
      if (ru.length > C.ASSETS_RULES) d.rules_more = ru.length - C.ASSETS_RULES;
      const ms = [...mit].sort(cmpStr);
      if (ms.length) d.mitre = ms.slice(0, C.ASSETS_MITRE);
      if (ms.length > C.ASSETS_MITRE) d.mitre_more = ms.length - C.ASSETS_MITRE;
      if (c[C_HOSTS].length) d.hosts = c[C_HOSTS].slice(0, C.ASSETS_HOSTS);
      if (c[C_HOSTS].length > C.ASSETS_HOSTS) d.hosts_more = true;
      detOut.push(d);
    }
    cols.push([it.kind, it.key, it.ips.length, it.anom, it.sev, worst, it.cisa, it.cattr, it.req, it.sab]);
  }
  let cellsCut = 0;
  for (const it of cutItems) {
    const rs = new Set();
    for (const addr of it.ips) for (const ri of cand.get(addr).cells.keys()) rs.add(ri);
    cellsCut += rs.size;
  }
  const dropped = { resources_folded: foldedN, resources_over: apop.dropped.resources_over,
    cols_cut: cutItems.length, cols_cut_ips: cutItems.reduce((t, i) => t + i.ips.length, 0),
    cells_cut: cellsCut, rows_not_kept: rowsNotKept, rid_other_requests: apop.dropped.rid_other_requests,
    thin_no_resource: apop.dropped.thin_no_resource, rules_over: apop.dropped.rules_over, partial_sessions: apop.dropped.partial_sessions };
  let reason = null;
  if (!rows.length) reason = nAddresses === 0 ? "no_addresses" : "no_resource_ids";
  const anyAnom = cols.some((c) => c[3] > 0);
  const out = {
    version: ASSETS_VERSION, unit, t0, buckets: nb, series_step: step,
    detail: apop.dropped.partial_sessions === 0, targeted: !!targeted,
    partial: targeted ? ["campaign", "origin_join", "waf_then_success"] : [],
    reason,
    data: { waf: !!dataWaf, cisa: !!dataCisa },
    defaults: { anomalous_only: !!(anyAnom && !targeted) },
    caps: { layer_rows: C.ASSETS_LAYER_ROWS, cols: C.ASSETS_COLS, cells: C.ASSETS_CELLS, kmv: C.ASSETS_KMV,
      rules: C.ASSETS_RULES, mitre: C.ASSETS_MITRE, hosts: C.ASSETS_HOSTS, series: C.ASSETS_SERIES_MAX },
    layers: [...LAYERS],
    totals: { resources: pop.size, rows: rows.length, ips: apop.nIps, thin_ips: apop.nThin,
      anomalous_ips: apop.nAnom, virtual_waf: nVirtual, candidates: cand.size, columns: items.length },
    rows,
    cols: { fields: [...COL_FIELDS], data: cols },
    groups,
    cells: { fields: [...CELL_FIELDS], data: cellsOut, detail: detOut },
    ip_rows: ipRows,
    dropped,
  };
  if (log) {
    log(`assets: ${rows.length} rows of ${pop.size + nVirtual} resources (${foldedN} folded), ${cols.length} of ` +
      `${items.length} columns (${cutItems.length} cut, ${cellsCut} cells cut), ${dropped.rid_other_requests} ` +
      `requests under (other) ids, ${dropped.partial_sessions} partial sessions`);
  }
  return out;
}
