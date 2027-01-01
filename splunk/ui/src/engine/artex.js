// artex.py: the run-level ARTEX marks (design 0.1.7 sections 6.3-6.6, 7.3-7.6 with review R2,
// R3, R6, R22-R26, R28): MAcc per open session (SessionAgg.marks), XMarks for the extras marks of
// X-REDUCE, PartAcc per detect partition and build() in the parent. Descriptive only: nothing
// here feeds a signal, score, verdict, attack tier, campaign key, High-fidelity family or AI
// state. A shown worker ID is a lead; absence is never "not ARTEX".

import * as M from "./marks.js";
import { pyRound } from "./pyfmt.js";
import { cmpStr } from "./pystr.js";
import GEN_TABLES from "./generated/tables.json" with { type: "json" };

const T = GEN_TABLES.marks;
const C = T.caps;
export const ARTEX_VERSION = T.version;
export const NAMES_MAX = C.names_max, LIT_MAX = C.lit_max, LOOT_MAX = C.loot_session_max;
export const SQL_MAX = C.sql_max, HOSTS_MAX = C.hosts_max, PART_OCC_MAX = C.part_occ_max;
export const PART_SQL_MAX = C.part_sql_max, PART_LOOT_MAX = C.part_loot_max, FAM_MAX = C.fam_max;
export const IDS_TRACK_MAX = C.ids_track_max, X_IDS_MAX = C.x_ids_max, X_PREFIX_MAX = C.x_prefix_max;
export const NAMES_REPORT_MAX = C.names_report_max, BY_IP_MAX = C.by_ip_max, GENERIC_MAX = C.generic_max;
export const LIST_MAX = C.list_max;
export const EXTRA_KINDS = M.SRC_KINDS.filter((k) => !k.startsWith("web:"));
const W = M.WORDING;

const srcBit = (k) => (Object.hasOwn(M.SRC_BIT, k) ? M.SRC_BIT[k] : 0);
const round3 = (x) => pyRound(x, 3);

// ------------------------------------------------------------------------- per session

const PCACHE = new Map();
function parse(marks) {
  let d = PCACHE.get(marks);
  if (d === undefined) {
    if (PCACHE.size > 8192) PCACHE.clear();
    d = M.parse(marks);
    PCACHE.set(marks, d);
  }
  return d;
}

/** artex.split_name: [class, literal] of a name key */
export function splitName(key) {
  if (key.slice(0, 1) === "~") return [key.slice(1), ""];
  if (key.slice(0, 1) === "#") {
    const rest = key.slice(1);
    const i = rest.indexOf("~");
    const h = i < 0 ? rest : rest.slice(0, i), cls = i < 0 ? "" : rest.slice(i + 1);
    return [cls, "h:" + h];
  }
  return [M.nameClass(key), key];
}

/** artex.MAcc: the marks of one open session (lazy) */
export class MAcc {
  constructor(cap) {
    this.w = new Map();
    this.l = [];
    this.n = new Map();
    this.q = new Map();
    this.over = 0;
    this.cap = cap;
  }

  /** `back`: the front tier ("afd", "apim", "agw") that forwarded this back-tier row, "" otherwise (review F2) */
  add(marks, ts, cat, host, attack, back = "") {
    const d = parse(marks);
    const fb = M.F_BACK[back] || 0, nb = M.N_BACK[back] || 0;
    const bit = srcBit("web:" + cat);
    const ws = this.w;
    for (const [wid, [t, kw]] of d.w) {
      let e = ws.get(wid);
      if (e === undefined) {
        if (ws.size >= this.cap) { this.over++; continue; }
        ws.set(wid, e = [0, ts, ts, 0, "", 0, []]);
      }
      e[0]++;
      if (ts < e[1]) e[1] = ts;
      if (ts > e[2]) e[2] = ts;
      e[3] |= (t ? M.F_TASK : 0) | (kw ? M.F_KW : 0) | (attack ? M.F_ATTACK : 0) | fb;
      if (t && !e[4]) e[4] = t;
      e[5] |= bit;
      if (host && !e[6].includes(host) && e[6].length < HOSTS_MAX) e[6].push(host);
    }
    for (const [wid, lh, lp] of d.l) {
      const e = ws.get(wid);
      if (e !== undefined) e[3] |= M.F_LOOT;
      const x = this.l.find((y) => y[0] === wid && y[1] === lh && y[2] === lp);
      if (x !== undefined) x[3]++;
      else if (this.l.length < LOOT_MAX) this.l.push([wid, lh, lp, 1]);
    }
    for (const k of d.n) {
      const [cls, lit] = splitName(k);
      let e = this.n.get(cls);
      if (e === undefined) {
        if (this.n.size >= NAMES_MAX) { this.over++; continue; }
        this.n.set(cls, e = [0, ts, ts, 0, 0, []]);
      }
      e[0]++;
      if (ts < e[1]) e[1] = ts;
      if (ts > e[2]) e[2] = ts;
      e[3] |= bit;
      if (attack) e[4] |= M.N_ATTACK;
      e[4] |= nb;
      if (!lit) e[4] |= M.N_WITHHELD;
      else if (!e[5].includes(lit) && e[5].length < LIT_MAX) e[5].push(lit);
    }
    for (const x of d.q) {
      if (this.q.has(x)) this.q.set(x, this.q.get(x) + 1);
      else if (this.q.size < SQL_MAX) this.q.set(x, 1);
    }
  }

  /** SessionAgg.marks (empty parts left out) */
  finish(sessionAttack) {
    const out = {};
    if (this.w.size) {
      if (sessionAttack) for (const e of this.w.values()) e[3] |= M.F_ATTACK;
      out.w = Object.fromEntries([...this.w.keys()].sort(cmpStr).map((k) => [k, this.w.get(k)]));
    }
    if (this.l.length) out.l = this.l;
    if (this.n.size) {
      if (sessionAttack) for (const e of this.n.values()) e[4] |= M.N_ATTACK;
      out.n = Object.fromEntries([...this.n.keys()].sort(cmpStr).map((k) => [k, this.n.get(k)]));
    }
    if (this.q.size) out.q = Object.fromEntries([...this.q].sort((a, b) => cmpStr(a[0], b[0])));
    if (this.over) out.o = this.over;
    return out;
  }
}

// --------------------------------------------------------------------- extras (X-REDUCE)

/** artex.XMarks: the marks of extras events of one X-REDUCE partition (or the run, merged) */
export class XMarks {
  constructor(cap) {
    this.stream = [];
    this.ids = new Map();
    this.prefixes = new Map();
    this.over = this.ids_over = 0;
    this.seen = new Set();
    this.cap = cap;
  }

  addEvent(ev) {
    const mk = ev.marks;
    if (!mk) return;
    const d = parse(mk);
    const bit = srcBit(ev.source);
    for (const wid of d.w.keys()) this.id(wid, ev.ts, ev.device || ev.ip, bit);
    for (const p of d.p) {
      let e = this.prefixes.get(p);
      if (e === undefined) {
        if (this.prefixes.size >= X_PREFIX_MAX) continue;
        this.prefixes.set(p, e = [0, 0, ev.ts, ev.ts, []]);
      }
      e[0]++;
      e[1] |= bit;
      e[2] = Math.min(e[2], ev.ts);
      e[3] = Math.max(e[3], ev.ts);
      if (ev.ip && !e[4].includes(ev.ip) && e[4].length < 4) e[4].push(ev.ip);
    }
    if (M.keepClass(mk) === "mark" || d.n.length) this.push([ev.source, ev.ts, ev.ip, ev.actor, ev.device, mk]);
  }

  id(wid, ts, dev, bit, n = 1) {
    let e = this.ids.get(wid);
    if (e === undefined) {
      if (this.ids.size >= X_IDS_MAX) { this.ids_over++; return; }
      this.ids.set(wid, e = [0, ts, ts, [], 0]);
    }
    e[0] += n;
    e[1] = Math.min(e[1], ts);
    e[2] = Math.max(e[2], ts);
    if (dev && !e[3].includes(dev) && e[3].length < 4) e[3].push(dev);
    e[4] |= bit;
  }

  push(t) {
    if (this.stream.length < this.cap) { this.stream.push(t); return; }
    const k = t[5] + "\u0000" + t[4];
    if (this.seen.has(k) || this.seen.size >= this.cap) { this.over++; return; }
    this.seen.add(k);
    this.over++;
  }

  toTuple() {
    return [this.stream.map((x) => [...x]),
      new Map([...this.ids].map(([k, e]) => [k, [e[0], e[1], e[2], [...e[3]], e[4]]])),
      new Map([...this.prefixes].map(([k, e]) => [k, [e[0], e[1], e[2], e[3], [...e[4]]]])),
      this.over, this.ids_over];
  }

  mergeTuple(t) {
    if (!t) return;
    const [stream, ids, prefixes, over, idsOver] = t;
    for (const x of stream) this.push([...x]);
    for (const [wid, e] of ids) {
      const c = this.ids.get(wid);
      if (c === undefined) {
        if (this.ids.size >= X_IDS_MAX) { this.ids_over++; continue; }
        this.ids.set(wid, [e[0], e[1], e[2], [...e[3]], e[4]]);
        continue;
      }
      c[0] += e[0];
      c[1] = Math.min(c[1], e[1]);
      c[2] = Math.max(c[2], e[2]);
      for (const dv of e[3]) if (!c[3].includes(dv) && c[3].length < 4) c[3].push(dv);
      c[4] |= e[4];
    }
    for (const [p, e] of prefixes) {
      const c = this.prefixes.get(p);
      if (c === undefined) {
        if (this.prefixes.size >= X_PREFIX_MAX) continue;
        this.prefixes.set(p, [e[0], e[1], e[2], e[3], [...e[4]]]);
      } else {
        c[0] += e[0];
        c[1] |= e[1];
        c[2] = Math.min(c[2], e[2]);
        c[3] = Math.max(c[3], e[3]);
        for (const ip of e[4]) if (!c[4].includes(ip) && c[4].length < 4) c[4].push(ip);
      }
    }
    this.over += over;
    this.ids_over += idsOver;
  }
}

/** artex.tap: the events with their marks folded into `acc`; "mark" / "mark_id" events stop here */
export function* tap(events, acc) {
  for (const ev of events) {
    if (acc !== null && acc !== undefined && ev.marks) acc.addEvent(ev);
    if (ev.ev_kind === "mark" || ev.ev_kind === "mark_id") continue;
    yield ev;
  }
}

// ---------------------------------------------------------------------- detect partition

const ndig = (wid) => wid.length - 1;
const sortedStr = (s) => [...s].sort(cmpStr);

/** artex.PartAcc: the sessions' marks of one detect partition */
export class PartAcc {
  constructor() {
    this.fam = new Map();
    this.idips = new Map();
    this.occ = [];
    this.loot = [];
    this.names = [];
    this.sql = [];
    this.over = 0;
    this.older = 0;
  }

  add(entity, kind, sid, marks, cfg) {
    if (!marks || !Object.keys(marks).length) return;
    const ip = kind === "ip" ? entity.slice(3).split("|", 1)[0] : "";
    const nsmax = cfg.worker_ns_max_ids + 1;
    for (const [wid, e] of Object.entries(marks.w || {})) {
      for (const h of e[6]) {
        const k = h + "|" + ndig(wid);
        let s = this.fam.get(k);
        if (s === undefined) {
          if (this.fam.size >= FAM_MAX) s = null;
          else this.fam.set(k, s = new Set());
        }
        if (s !== null && s.size < nsmax) s.add(wid);
      }
      if (ip) {
        let s = this.idips.get(wid);
        if (s === undefined && this.idips.size < IDS_TRACK_MAX) this.idips.set(wid, s = new Set());
        if (s !== undefined && s.size < cfg.worker_ns_min_ips) s.add(ip);
      } else if (!this.idips.has(wid) && this.idips.size < IDS_TRACK_MAX) this.idips.set(wid, new Set());
      if (!(e[3] & (M.F_ATTACK | M.F_TASK | M.F_KW | M.F_LOOT))) continue;
      if (this.occ.length >= PART_OCC_MAX) { this.over++; continue; }
      this.occ.push([wid, entity, sid, e[0], e[1], e[2], e[3], e[4], e[5], [...e[6]]]);
    }
    for (const x of marks.l || []) if (this.loot.length < PART_LOOT_MAX) this.loot.push([x[0], x[1], x[2], x[3], entity, sid]);
    for (const [k, e] of Object.entries(marks.n || {})) {
      if (this.names.length >= PART_OCC_MAX) { this.over++; continue; }
      this.names.push([k, entity, sid, e[0], e[1], e[2], e[3], e[4], e.length > 5 ? [...e[5]] : []]);
    }
    for (const [x, n] of Object.entries(marks.q || {})) if (this.sql.length < PART_SQL_MAX) this.sql.push([x, entity, sid, n]);
  }

  toTuple() {
    return [new Map([...this.fam].map(([k, v]) => [k, sortedStr(v)])),
      new Map([...this.idips].map(([k, v]) => [k, sortedStr(v)])),
      this.occ.map((x) => [...x]), this.loot.map((x) => [...x]), this.names.map((x) => [...x]),
      this.sql.map((x) => [...x]), this.over, this.older];
  }

  mergeTuple(t, cfg) {
    const [fam, idips, occ, loot, names, sql, over, older] = t;
    const nsmax = cfg.worker_ns_max_ids + 1;
    for (const [k, v] of fam) {
      let s = this.fam.get(k);
      if (s === undefined) {
        if (this.fam.size >= FAM_MAX) continue;
        this.fam.set(k, s = new Set());
      }
      for (const x of v) {
        if (s.size >= nsmax) break;
        s.add(x);
      }
    }
    for (const [k, v] of idips) {
      let s = this.idips.get(k);
      if (s === undefined) {
        if (this.idips.size >= IDS_TRACK_MAX) continue;
        this.idips.set(k, s = new Set());
      }
      for (const x of v) {
        if (s.size >= cfg.worker_ns_min_ips) break;
        s.add(x);
      }
    }
    for (const [name, cap, src] of [["occ", PART_OCC_MAX * 4, occ], ["loot", PART_LOOT_MAX * 4, loot],
      ["names", PART_OCC_MAX * 4, names], ["sql", PART_SQL_MAX * 4, sql]]) {
      const dst = this[name];
      const room = cap - dst.length;
      if (room < src.length) this.over += src.length - Math.max(room, 0);
      for (const x of src.slice(0, Math.max(room, 0))) dst.push([...x]);
    }
    this.over += over;
    this.older += older;
  }
}

// ------------------------------------------------------------------------------ report

const addrOf = (entity) => (entity.startsWith("ip:") ? entity.slice(3).split("|", 1)[0] : "");
const kindsOf = (mask) => M.SRC_KINDS.filter((k) => mask & M.SRC_BIT[k]);

function push(lst, v, cap = LIST_MAX) {
  if (v && !lst.includes(v) && lst.length < cap) lst.push(v);
}

/** artex.config_echo */
export function configEcho(cfg) {
  const out = {};
  for (const k of ["worker_show_min", "worker_strong_min", "worker_near", "worker_first_within_s",
    "worker_lifetime_s", "worker_multi_host_s", "worker_ns_max_ids", "worker_ns_min_ips",
    "marks_ids_max", "marks_report_max", "marks_extra_max"]) out[k] = cfg[k];
  return out;
}

/** artex.empty_block */
export function emptyBlock(cfg, sources) {
  return { version: ARTEX_VERSION, config: configEcho(cfg), workers: [], loot: [],
    suppressed: { app_namespace: 0, not_attack_like: 0, authorized: 0, relation_only: 0, back_tier: 0 },
    names: { tokens: [], by_ip: {}, authorized: [], benign: [], caveat: W.caveat },
    generic: [], layout: [], sources, gaps: [...M.GAPS],
    caveats: [W.worker, W.name, "marks never change a score, verdict, tier or campaign", "absence is not evidence"],
    truncated: 0 };
}

/** artex.sources_block: a source not in the run is "not_in_run", never 0 */
export function sourcesBlock(web, extrasCounts) {
  const out = { web: {} };
  for (const c of Object.keys(web).sort(cmpStr)) if (web[c]) out.web[c] = Math.trunc(web[c]);
  for (const s of EXTRA_KINDS) out[s] = extrasCounts[s] ? "in_run" : "not_in_run";
  return out;
}

/** artex.build: [report.artex, {ip: ips.rows[].artex}, {campaign id: campaigns[].artex}] */
export function build(part, x, cfg, { window, memberOf, sources, auth = null }) {
  const out = emptyBlock(cfg, sources);
  const span = window ? window[1] - window[0] : 0.0;
  const longRun = span >= 3 * cfg.worker_lifetime_s;
  if (x === null || x === undefined) x = new XMarks(cfg.marks_extra_max);
  const authorized = (ip, ts) => !!auth && auth.size > 0 && !!ip && auth.test(ip, "", "", ts);
  const mo = (sid) => (memberOf.has(sid) ? memberOf.get(sid) : null);

  // ---- back-tier rows (review F2): not counted again when their front tier is in the run
  const webIn = new Set(Object.entries((sources && sources.web) || {}).filter(([, n]) => n).map(([k]) => k));
  let fbOn = 0, nbOn = 0;
  for (const k of M.FRONT_KINDS) if (webIn.has(k)) { fbOn += M.F_BACK[k]; nbOn += M.N_BACK[k]; }
  const backSids = new Set(), backIds = new Set();
  let backN = 0;

  // ---- worker candidates: web occurrences
  const cand = new Map();
  const cOf = (wid) => {
    let c = cand.get(wid);
    if (c === undefined) {
      c = { id: wid, req: 0, first: null, last: null, flags: 0, task: "", mask: 0, hosts: [], ips: [], ents: [],
        camps: [], sight: [], loot: [], web: false };
      cand.set(wid, c);
    }
    return c;
  };
  const seen = (c, first, last, n, flags, task, mask, hosts, ip, camp, kk) => {
    c.req += n;
    c.first = c.first === null ? first : Math.min(c.first, first);
    c.last = c.last === null ? last : Math.max(c.last, last);
    c.flags |= flags;
    if (task && !c.task) c.task = task;
    c.mask |= mask;
    for (const h of hosts) push(c.hosts, h);
    push(c.ips, ip);
    push(c.camps, camp, 4);
    c.sight.push([kk, first]);
  };
  for (const [wid, ent, sid, n, first, last, flags, task, mask, hosts] of part.occ) {
    if (flags & fbOn) { backSids.add(sid); backIds.add(wid); backN++; continue; }
    const c = cOf(wid);
    c.web = true;
    push(c.ents, ent, 64);
    for (const h of hosts.length ? hosts : [""]) {
      seen(c, first, last, n, flags, task, mask, h ? [h] : [], addrOf(ent), mo(sid), ["web", h]);
    }
  }
  for (const [wid, lh, lp, n, , sid] of part.loot) {
    const c = cand.get(wid);
    if (c !== undefined && !backSids.has(sid)) {
      const y = c.loot.find((z) => z.host === lh && z.path === lp);
      if (y !== undefined) y.n += n;
      else if (c.loot.length < LOOT_MAX) c.loot.push({ host: lh, path: lp, n });
    }
  }
  // ---- namespace guard (web IDs without their own evidence)
  const nsSup = new Set();
  const nsmax = cfg.worker_ns_max_ids;
  for (const [wid, c] of cand) {
    if (c.flags & (M.F_TASK | M.F_KW | M.F_LOOT)) continue;
    const big = c.hosts.some((h) => {
      const s = part.fam.get(h + "|" + ndig(wid));
      return (s ? s.size : 0) > nsmax;
    });
    const s2 = part.idips.get(wid);
    const many = (s2 ? s2.size : 0) >= cfg.worker_ns_min_ips;
    if (big || many) nsSup.add(wid);
  }
  // ---- extras: named events add candidates; bare IDs join shown web IDs only (R24)
  const layout = [];
  for (const [src, ts, ip, , dev, mk] of x.stream) {
    const d = parse(mk);
    for (const [wid, [t, kw]] of d.w) {
      let flags = (t ? M.F_TASK : 0) | (kw ? M.F_KW : 0);
      if (d.l.some(([lw]) => lw === wid)) flags |= M.F_LOOT;
      if (!flags) continue;
      const c = cOf(wid);
      seen(c, ts, ts, 1, flags, t, srcBit(src), dev ? [dev] : [], ip, null, [src, dev || ip]);
      if (src === "mde_proc" && t && dev) {
        const v = { device: dev, id: wid, text: W.layout.replace("{device}", () => dev) };
        if (!layout.some((y) => y.device === v.device && y.id === v.id && y.text === v.text) && layout.length < 16) layout.push(v);
      }
    }
    for (const [wid, lh, lp] of d.l) {
      const c = cand.get(wid);
      if (c !== undefined && c.loot.length < LOOT_MAX && !c.loot.some((y) => y.host === lh && y.path === lp)) {
        c.loot.push({ host: lh, path: lp, n: 1 });
      }
    }
  }
  for (const [wid, e] of x.ids) {
    const c = cand.get(wid);
    if (c === undefined) continue;
    for (const k of kindsOf(e[4])) for (const dv of e[3].length ? e[3] : [""]) c.sight.push([[k, dv], e[1]]);
    c.mask |= e[4];
    for (const dv of e[3]) push(c.hosts, dv);
  }
  // ---- not attack-like (R22): IDs seen only on ordinary requests
  let notAttack = 0;
  for (const wid of part.idips.keys()) if (!cand.has(wid) && !backIds.has(wid)) notAttack++;
  // ---- score
  const near = cfg.worker_near, within = cfg.worker_first_within_s;
  const live = new Map([...cand].filter(([w]) => !nsSup.has(w)));
  const byLink = new Map();
  const link = (k, w) => { if (!byLink.has(k)) byLink.set(k, []); byLink.get(k).push(w); };
  for (const [w, c] of live) {
    for (const ip of c.ips) link("i:" + ip, w);
    for (const cp of c.camps) link("c:" + cp, w);
  }
  const rows = [];
  for (const [w, c] of live) {
    const reasons = [], missing = [];
    let score = 0;
    if (c.flags & M.F_TASK) { score += 3; reasons.push("task_path"); }
    if (c.flags & M.F_KW) { score += 2; reasons.push("keyword"); }
    // a decoded loot name is as specific as a keyword nearby (review F1); not a strong-evidence item
    if (c.flags & M.F_LOOT) { score += 2; reasons.push("loot"); }
    const num = Number(w.slice(1));
    const peers = new Set();
    for (const k of [...c.ips.map((ip) => "i:" + ip), ...c.camps.map((cp) => "c:" + cp)]) {
      for (const o of byLink.get(k) || []) peers.add(o);
    }
    peers.delete(w);
    if ([...peers].some((o) => Math.abs(Number(o.slice(1)) - num) <= near && Math.abs(live.get(o).first - c.first) <= within)) {
      score += 1;
      reasons.push("near_id");
    }
    const keys = new Map();
    for (const [kk, t] of c.sight) {
      const ks = kk[0] + "\u0000" + kk[1];
      if (!keys.has(ks)) keys.set(ks, [kk, t]);
    }
    let multi = false, multiHost = false;
    const ks = [...keys.values()];
    for (let i = 0; i < ks.length; i++) {
      for (let j = i + 1; j < ks.length; j++) {
        const [ka, ta] = ks[i], [kb, tb] = ks[j];
        const ext = ka[0] !== "web" || kb[0] !== "web";
        if (ext && Math.abs(ta - tb) > within) continue;
        multi = true;
        if (Math.abs(ta - tb) <= cfg.worker_multi_host_s) multiHost = true;
      }
    }
    if (multi) { score += 1; reasons.push("multi_host"); }
    if (!longRun) missing.push("short_run");
    else if (c.last - c.first < cfg.worker_lifetime_s) { score += 1; reasons.push("short_lifetime"); }
    rows.push([w, c, score, reasons, missing, multiHost, peers]);
  }
  // shown only with an anchor of its own (review F4): near_id and short_lifetime alone are relations
  const ANCHOR = ["task_path", "keyword", "loot", "multi_host"];
  const anchored = (r) => ANCHOR.some((a) => r[3].includes(a));
  const relationOnly = rows.filter((r) => r[2] >= cfg.worker_show_min && !anchored(r)).length;
  const shown = new Set(rows.filter((r) => r[2] >= cfg.worker_show_min && anchored(r)).map((r) => r[0]));
  let workers = [];
  for (const [w, c, score, reasons, missing, multiHost, peers] of rows) {
    if (!shown.has(w)) continue;
    const concurrent = [...peers].some((o) => shown.has(o) && live.get(o).first <= c.last && c.first <= live.get(o).last);
    const ev = [["multi_host", multiHost], ["concurrent", concurrent], ["task_path", !!(c.flags & M.F_TASK)],
      ["keyword", !!(c.flags & M.F_KW)]].filter(([, on]) => on).map(([k]) => k);
    const conf = ev.length >= cfg.worker_strong_min ? "strong" : "lead";
    const auth_ = c.ips.length > 0 && c.ips.every((ip) => authorized(ip, c.first));
    workers.push({ id: w, score, conf, reasons, evidence: ev, missing, task: c.task, keyword: !!(c.flags & M.F_KW),
      hosts: sortedStr(c.hosts).slice(0, LIST_MAX), sources: kindsOf(c.mask), ips: sortedStr(c.ips).slice(0, LIST_MAX),
      campaigns: sortedStr(c.camps).slice(0, 4), first: round3(c.first), last: round3(c.last), requests: c.req,
      loot: c.loot.slice(0, LOOT_MAX), authorized: auth_ ? "cisa" : null, wording: W.worker });
  }
  workers.sort((a, b) => (b.score - a.score) || (a.first < b.first ? -1 : a.first > b.first ? 1 : 0) || cmpStr(a.id, b.id));
  if (workers.length > cfg.marks_report_max) {
    out.truncated = workers.length - cfg.marks_report_max;
    workers = workers.slice(0, cfg.marks_report_max);
  }
  out.suppressed = { app_namespace: nsSup.size, not_attack_like: notAttack,
    authorized: workers.filter((r) => r.authorized).length, relation_only: relationOnly, back_tier: backN };
  out.workers = workers.filter((r) => !r.authorized);
  out.workers_authorized = workers.filter((r) => r.authorized);
  out.loot = workers.flatMap((r) => r.loot.map((y) => ({ id: r.id, ...y }))).slice(0, 64);
  out.layout = layout;
  // ---- generic odd prefix (7.6)
  const pre = new Map();
  const pOf = (p) => {
    let e = pre.get(p);
    if (e === undefined) pre.set(p, e = { prefix: p, kinds: new Set(), examples: [], ips: [], first: null, camps: [] });
    return e;
  };
  for (const [ident, ent, sid] of part.sql) {
    const p = M.oddPrefix(ident);
    if (p) {
      const e = pOf(p);
      e.kinds.add("web:sql");
      push(e.examples, ident, 4);
      push(e.ips, addrOf(ent));
      push(e.camps, mo(sid), 4);
    }
  }
  for (const [p, e] of x.prefixes) {
    if (pre.has(p)) {
      const g = pre.get(p);
      for (const k of kindsOf(e[1])) g.kinds.add(k);
      for (const ip of e[4]) push(g.ips, ip);
    }
  }
  let generic = [];
  for (const p of [...pre.keys()].sort(cmpStr)) {
    const e = pre.get(p);
    if (e.kinds.size >= 2 && e.kinds.has("web:sql")) {
      const ipsA = e.ips.filter((ip) => ip);
      const auth_ = e.ips.length > 0 && ipsA.every((ip) => authorized(ip, window ? window[0] : 0.0));
      generic.push({ prefix: p, kinds: sortedStr(e.kinds), examples: e.examples, ips: sortedStr(ipsA),
        conf: "low", named: M.KEYWORDS.includes(p), authorized: auth_ ? "cisa" : null,
        wording: "the same unusual prefix in several source kinds; generic pattern, lower confidence" });
    }
  }
  generic = generic.slice(0, GENERIC_MAX);
  out.generic = generic;
  const namedMulti = new Set(generic.filter((g) => g.named && !g.authorized).map((g) => g.prefix));
  // ---- names
  const toks = new Map();
  const tOf = (cls) => {
    let e = toks.get(cls);
    if (e === undefined) {
      e = { class: cls, literals: [], count: 0, kinds: new Set(), ips: [], first: null, last: null, attack: false,
        camps: [], lit_kinds: new Map() };
      toks.set(cls, e);
    }
    return e;
  };
  const nameSeen = (cls, lits, n, first, last, mask, attack, ip, camp) => {
    const e = tOf(cls);
    e.count += n;
    e.first = e.first === null ? first : Math.min(e.first, first);
    e.last = e.last === null ? last : Math.max(e.last, last);
    const ks = kindsOf(mask);
    for (const k of ks) e.kinds.add(k);
    e.attack = e.attack || attack;
    for (const lit of lits) {
      push(e.literals, lit);
      if (!M.isBare(lit)) {
        if (!e.lit_kinds.has(lit)) e.lit_kinds.set(lit, new Set());
        for (const k of ks) e.lit_kinds.get(lit).add(k);
      }
    }
    push(e.ips, ip);
    push(e.camps, camp, 4);
    return e;
  };
  const ipWorkersWeb = new Map();
  for (const r of workers) {
    for (const ip of r.ips) {
      if (!ipWorkersWeb.has(ip)) ipWorkersWeb.set(ip, new Set());
      for (const k of r.sources) if (k.startsWith("web:")) ipWorkersWeb.get(ip).add(k);
    }
  }
  for (const [cls, ent, sid, n, first, last, mask, flags, lits] of part.names) {
    if (flags & nbOn) { out.suppressed.back_tier++; continue; }
    nameSeen(cls, lits, n, first, last, mask, !!(flags & M.N_ATTACK), addrOf(ent), mo(sid));
  }
  for (const [src, ts, ip, , , mk] of x.stream) {
    for (const key of parse(mk).n) {
      const [cls, lit] = splitName(key);
      nameSeen(cls, lit ? [lit] : [], 1, ts, ts, srcBit(src), true, ip, null);
    }
  }
  let tokens = [];
  const authL = [], benign = [];
  const byIp = new Map();
  for (const cls of [...toks.keys()].sort(cmpStr)) {
    const e = toks.get(cls);
    const pent = cls.startsWith("pentest");
    const ips = e.ips.filter((ip) => ip);
    const auth_ = ips.length > 0 && ips.every((ip) => authorized(ip, e.first));
    const withWorkers = ips.some((ip) => ipWorkersWeb.has(ip) && [...ipWorkersWeb.get(ip)].some((k) => e.kinds.has(k)));
    const cross = !pent && [...e.lit_kinds.values()].some((k) => k.size >= 2);
    const gen = !pent && !M.isBare(cls) && namedMulti.has(cls.split("_")[0].split("-")[0]);
    const why = [["with_workers", withWorkers], ["cross_source", cross], ["odd_prefix", gen]]
      .filter(([, on]) => on).map(([w]) => w);
    const d = { class: cls, literals: e.literals, count: e.count, sources: sortedStr(e.kinds),
      ips: sortedStr(ips).slice(0, LIST_MAX), campaigns: sortedStr(e.camps.filter((c) => c)).slice(0, 4),
      first: round3(e.first), last: round3(e.last), authorized: auth_ ? "cisa" : null,
      conf: why.length ? "strong" : "lead", because: why, wording: W.name };
    if (pent && !auth_) d.note = W.pentest;
    if (auth_) {
      d.note = W.authorized;
      authL.push(d);
    } else if (pent && !e.attack) benign.push(d);
    else tokens.push(d);
    if (!auth_) {
      for (const ip of ips) {
        let b = byIp.get(ip);
        if (b === undefined) byIp.set(ip, b = { count: 0, classes: [], pivot: "ip:" + ip, note: W.pivot });
        b.count += e.count;
        push(b.classes, cls);
      }
    }
  }
  tokens.sort((a, b) => ((a.conf === "strong" ? 0 : 1) - (b.conf === "strong" ? 0 : 1)) || (b.count - a.count) || cmpStr(a.class, b.class));
  out.names = { tokens: tokens.slice(0, NAMES_REPORT_MAX), authorized: authL.slice(0, NAMES_REPORT_MAX),
    benign: benign.slice(0, NAMES_REPORT_MAX),
    by_ip: Object.fromEntries([...byIp].sort((a, b) => (b[1].count - a[1].count) || cmpStr(a[0], b[0])).slice(0, BY_IP_MAX)),
    caveat: W.caveat };
  if (tokens.length > NAMES_REPORT_MAX) out.truncated += tokens.length - NAMES_REPORT_MAX;
  out.parts_over = part.over + x.over;
  out.extras_ids_over = x.ids_over;
  // ---- per IP and per campaign roll-ups
  const ipRows = new Map();
  const ipRow = (ip) => {
    let v = ipRows.get(ip);
    if (v === undefined) ipRows.set(ip, v = { workers: [], strong: 0, names: [], best: "lead" });
    return v;
  };
  for (const r of out.workers) {
    for (const ip of r.ips) {
      const v = ipRow(ip);
      push(v.workers, r.id);
      if (r.conf === "strong") { v.strong++; v.best = "strong"; }
    }
  }
  for (const d of tokens) {
    for (const ip of d.ips) {
      const v = ipRow(ip);
      push(v.names, d.class);
      if (d.conf === "strong") v.best = "strong";
    }
  }
  const campRows = new Map();
  const campRow = (cp) => {
    let v = campRows.get(cp);
    if (v === undefined) campRows.set(cp, v = { workers: 0, strong: 0, names: 0, generic: 0, conf: "lead" });
    return v;
  };
  for (const r of out.workers) {
    for (const cp of r.campaigns) {
      const v = campRow(cp);
      v.workers++;
      if (r.conf === "strong") { v.strong++; v.conf = "strong"; }
    }
  }
  for (const d of tokens) {
    for (const cp of d.campaigns) {
      const v = campRow(cp);
      v.names++;
      if (d.conf === "strong") v.conf = "strong";
    }
  }
  for (const g of generic) for (const cp of pre.get(g.prefix).camps) if (cp) campRow(cp).generic++;
  return [out, ipRows, campRows];
}

/** artex.join_campaign_ips: a campaign whose member addresses have marks gets them */
export function joinCampaignIps(campRows, campaigns, ipRows) {
  for (const c of campaigns || []) {
    const cid = c.id;
    const ips = (c.ips || []).filter((ip) => typeof ip === "string");
    for (const ip of ips) {
      const v = ipRows.get(ip);
      if (v === undefined || campRows.has(cid)) continue;
      campRows.set(cid, { workers: v.workers.length, strong: v.strong, names: v.names.length, generic: 0, conf: v.best });
    }
  }
}

/** artex.strip_for_baseline (R6) */
export function stripForBaseline(agg) {
  if (agg.marks && Object.keys(agg.marks).length) agg.marks = {};
}
