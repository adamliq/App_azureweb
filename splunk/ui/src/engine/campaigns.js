// campaigns.py: campaigns and the kill chain (DESIGN.md sections 13.7 and 13.9).
//
// Candidates link through five band keys of their six-part signature by union-find; a key
// maps to the first candidate that had it, so linking is O(candidates x keys). Campaigns
// persist in the pattern state with HyperLogLog counts (p = 8), min/max times and bounded
// lists, so running detect twice on the same input changes nothing. Qualifying extra-source
// episodes join campaigns by IP, /24, device and identity to build the kill chain.

import { EXTRA_CATEGORIES, KILL_CHAIN, MARKS_ONLY_SOURCES } from "./config.js";
import { subnetOf } from "./net.js";
import { hash32 } from "./hash.js";
import { HyperLogLog } from "./sketch.js";
import { cmpStr } from "./pystr.js";
import { fixed, pyRoundInt } from "./pyfmt.js";
import { LIBRARY } from "./patterns.js";
import { unionCisa } from "./cisa.js";
import { toolingOfEvent, toolingUnion } from "./rollup.js";

export const HLL_P = 8;
export const MAX_KEYS = 32;
export const MAX_DAYS = 400;
export const SAMPLES = 20;
export const MAX_HOSTS = 10;
export const LIVE_SAMPLE = 50;
export const EVENTS_MAX = 50;
export const UNLINKED_MAX = 20;
export const WEB_SUCCESS = new Set(["sensitive_ok", "waf_through_ok", "upload_ok", "shell_calls", "mutation_through"]);
// Basis of a kill-chain stage seen only in the web sessions (campaigns.py WEB_BASIS); any stage
// seen in a joined backend episode is "corroborated".
export const WEB_BASIS = { recon: "attempt", probe: "attempt", credential_attack: "attempt", exploit: "inferred" };
// post-exploitation stages whose strong-join backend episode confirms an outcome (POST_STAGES)
export const POST_STAGES = ["foothold", "credential_access", "privilege", "cloud_recon"];
export const STAGE_MITRE = {
  recon: ["T1595.003 Active Scanning: Wordlist Scanning"],
  probe: ["T1595.002 Active Scanning: Vulnerability Scanning"],
  credential_attack: ["T1110 Brute Force"],
  exploit: ["T1190 Exploit Public-Facing Application"],
  foothold: ["T1505.003 Server Software Component: Web Shell", "T1059 Command and Scripting Interpreter"],
  credential_access: ["T1555.006 Credentials from Password Stores: Cloud Secrets Management Stores"],
  privilege: ["T1098.001 Account Manipulation: Additional Cloud Credentials",
    "T1098.003 Account Manipulation: Additional Cloud Roles"],
  cloud_recon: ["T1087.004 Account Discovery: Cloud Account", "T1526 Cloud Service Discovery"],
};
export const IMDS_MITRE = "T1552.005 Unsecured Credentials: Cloud Instance Metadata API";
export const STAGE_RANK = Object.fromEntries(KILL_CHAIN.map((s, i) => [s, i]));
const LATE = ["privilege", "credential_access", "cloud_recon"];
const JOIN_ORDER = ["ip", "device", "identity", "/24"];

const truthyDict = (v) => !!v && typeof v === "object" && Object.keys(v).length > 0;

/** A new campaign (the Campaign dataclass); `_samples` holds [start, entity] pairs */
export function newCampaign(id, fields = {}) {
  return Object.assign({ id, status: "active", merged_into: "", patterns: {}, signature: {}, keys: [],
    first_seen: 0.0, last_seen: 0.0, days: [], sessions: 0, entities: 0, networks: 0,
    sample_entities: [], sample_networks: [], hosts: {}, categories: {}, ips: [], success: {},
    max_risk: 0, kill_chain: null, live_sessions: [], agentic: false, origins: [], identities: [],
    created_run: "", cisa: null, tooling: [], _samples: [] }, fields);
}

/** campaign_to_dict */
export function campaignToDict(c) {
  const d = structuredClone(c);
  delete d._samples;
  d.samples = c._samples.map((x) => [...x]);
  return d;
}

/** campaign_from_dict */
export function campaignFromDict(d) {
  const c = newCampaign(d.id);
  for (const k of Object.keys(c)) if (k !== "_samples" && k in d) c[k] = structuredClone(d[k]);
  c._samples = (d.samples || []).map((x) => [...x]);
  return c;
}

// ----------------------------------------------------------------------------- signatures

export const BANDS = [["P", "M", "U"], ["P", "M", "J"], ["P", "M", "T"], ["P", "U", "J", "T"], ["P", "H", "U", "T"]];
export const AGENTIC_BANDS = [["P", "H", "M", "U"], ["P", "H", "M", "J"], ["P", "H", "M", "T"], ["P", "H", "U", "J", "T"]];

/** The linking keys of a signature; a key with a '-' (or empty) component is not formed */
export function bandKeys(sig) {
  const out = [];
  const bands = sig.P === "agentic_attack" ? AGENTIC_BANDS : BANDS;
  for (const parts of bands) {
    const vals = parts.map((p) => String(sig[p] || "-"));
    if (vals.some((v) => v === "-")) continue;
    out.push(parts.map((p, i) => `${p}=${vals[i]}`).join("|"));
  }
  return out;
}

/** Union-find over candidates through shared keys; groups by first member, members ascending */
export function linkGroups(keysOf) {
  const parent = keysOf.map((_, i) => i);
  const find = (a) => {
    while (parent[a] !== a) { parent[a] = parent[parent[a]]; a = parent[a]; }
    return a;
  };
  const first = new Map();
  keysOf.forEach((ks, i) => {
    for (const k of ks) {
      const j = first.get(k);
      if (j === undefined) first.set(k, i);
      else {
        const ra = find(i), rb = find(j);
        if (ra !== rb) { if (ra < rb) parent[rb] = ra; else parent[ra] = rb; }
      }
    }
  });
  const groups = new Map();
  keysOf.forEach((ks, i) => {
    if (!ks.length) return;
    const r = find(i);
    if (!groups.has(r)) groups.set(r, []);
    groups.get(r).push(i);
  });
  return [...groups.keys()].sort((a, b) => a - b).map((r) => groups.get(r));
}

// -------------------------------------------------------------------------- HLL helpers

function hllAdd(ps, name, value) {
  let reg = ps.campaign_hll.get(name);
  if (reg === undefined) { reg = new Uint8Array(1 << HLL_P); ps.campaign_hll.set(name, reg); }
  const h = hash32(value, 17);
  const i = h >>> (32 - HLL_P);
  const w = (h << HLL_P) >>> 0;
  const rho = Math.min(w ? Math.clz32(w) + 1 : 33 - HLL_P, 33 - HLL_P);
  if (rho > reg[i]) reg[i] = rho;
}

function est(ps, name) {
  const reg = ps.campaign_hll.get(name);
  if (reg === undefined) return 0;
  const h = new HyperLogLog(HLL_P, reg);
  return h.isEmpty() ? 0 : h.estimate();
}

/** campaign id -> its HLL names */
export function hllIndex(ps) {
  const idx = new Map();
  for (const n of ps.campaign_hll.keys()) {
    const c = n.split("|", 1)[0];
    if (!idx.has(c)) idx.set(c, new Set());
    idx.get(c).add(n);
  }
  return idx;
}

// -------------------------------------------------------------------------------- linking

export function resolve(ps, cid) {
  const seen = new Set();
  while (ps.campaigns.has(cid) && ps.campaigns.get(cid).merged_into && !seen.has(cid)) {
    seen.add(cid);
    cid = ps.campaigns.get(cid).merged_into;
  }
  return cid;
}

const isDigits = (s) => /^[0-9]+$/.test(s);
export const cno = (cid) => (isDigits(cid.slice(1)) ? Number(cid.slice(1)) : 0);

function nextId(ps) {
  let m = 0;
  for (const k of ps.campaigns.keys()) if (isDigits(k.slice(1))) m = Math.max(m, Number(k.slice(1)));
  return `K${String(m + 1).padStart(4, "0")}`;
}

const sampleKey = (x) => `${x[0]}\u0000${x[1]}`;
const cmpSample = (x, y) => (x[0] - y[0]) || cmpStr(x[1], y[1]);
function sampleUnion(...lists) {
  const m = new Map();
  for (const l of lists) for (const x of l) m.set(sampleKey(x), x);
  return [...m.values()].sort(cmpSample).slice(0, SAMPLES);
}

function merge(ps, into, other, idx) {
  const names = [...(idx.get(other.id) || [])].sort(cmpStr);
  for (const name of names) {
    const suffix = name.slice(other.id.length);
    const h = new HyperLogLog(HLL_P, ps.campaign_hll.get(into.id + suffix) || new Uint8Array(1 << HLL_P));
    h.merge(new HyperLogLog(HLL_P, ps.campaign_hll.get(name)));
    ps.campaign_hll.set(into.id + suffix, h.reg);
    if (!idx.has(into.id)) idx.set(into.id, new Set());
    idx.get(into.id).add(into.id + suffix);
  }
  for (const k of other.keys) {
    if (!into.keys.includes(k) && into.keys.length < MAX_KEYS) into.keys.push(k);
    ps.campaign_keys.set(k, into.id);
  }
  into.first_seen = Math.min(into.first_seen, other.first_seen);
  into.last_seen = Math.max(into.last_seen, other.last_seen);
  into.days = [...new Set([...into.days, ...other.days])].sort(cmpStr).slice(-MAX_DAYS);
  into._samples = sampleUnion(into._samples, other._samples);
  for (const ip of other.ips) if (!into.ips.includes(ip)) into.ips.push(ip);
  into.max_risk = Math.max(into.max_risk, other.max_risk);
  into.agentic = into.agentic || other.agentic;
  for (const x of other.origins) if (!into.origins.includes(x) && into.origins.length < 16) into.origins.push(x);
  for (const x of other.identities) if (!into.identities.includes(x) && into.identities.length < 32) into.identities.push(x);
  if (truthyDict(other.cisa)) into.cisa = unionCisa([into.cisa, other.cisa]);
  if (other.tooling && other.tooling.length) into.tooling = toolingUnion(into.tooling, other.tooling);
  other.status = "merged";
  other.merged_into = into.id;
}

function qualifies(members, cfg) {
  const keys = new Set(members.map((m) => m.ckey));
  const days = new Set(members.map((m) => m.day));
  const high = members.some((m) => m.attack && m.attack[2] === "high" && m.sig.P === m.attack[0]);
  const agentic = members.some((m) => m.agentic);
  return keys.size >= cfg.campaign_min_keys || days.size >= 2 || high || agentic;
}

/** link: candidates (in (start, entity) order) into the state's campaigns. Returns
 * [Map candidate index -> campaign id, touched ids (Set), new ids (Set)]. */
export function link(cands, ps, cfg, runTag = "") {
  const keysOf = cands.map((c) => bandKeys(c.sig));
  const groups = linkGroups(keysOf);
  const memberOf = new Map();
  const touched = new Set(), created = new Set();
  const idx = groups.length ? hllIndex(ps) : new Map();
  let nextNo = null;
  for (const g of groups) {
    const gkeys = [...new Set(g.flatMap((i) => keysOf[i]))];
    const existing = [...new Set(gkeys.filter((k) => ps.campaign_keys.has(k)).map((k) => resolve(ps, ps.campaign_keys.get(k))))]
      .sort((x, y) => (cno(x) - cno(y)) || cmpStr(x, y));
    const members = g.map((i) => cands[i]);
    let camp;
    if (existing.length) {
      camp = ps.campaigns.get(existing[0]);
      for (const other of existing.slice(1)) {
        merge(ps, camp, ps.campaigns.get(other), idx);
        touched.add(other);
      }
    } else {
      if (!qualifies(members, cfg)) continue;
      if (nextNo === null) nextNo = Number(nextId(ps).slice(1));
      const cid = `K${String(nextNo).padStart(4, "0")}`;
      nextNo += 1;
      camp = newCampaign(cid, { signature: { ...members[0].sig }, created_run: runTag,
        first_seen: members[0].start, last_seen: members[0].end });
      ps.campaigns.set(cid, camp);
      created.add(cid);
    }
    absorb(ps, camp, members, gkeys, cfg, idx);
    touched.add(camp.id);
    for (const i of g) memberOf.set(i, camp.id);
  }
  for (const cid of touched) {
    const c = ps.campaigns.get(cid);
    if (c.status !== "merged") c.status = "active";
  }
  return [memberOf, touched, created];
}

function absorb(ps, camp, members, gkeys, cfg, idx) {
  const cid = camp.id;
  if (!idx.has(cid)) idx.set(cid, new Set());
  const names = idx.get(cid);
  const hpre = cid + "|h:";
  const tracked = new Set([...names].filter((n) => n.startsWith(hpre)).map((n) => n.slice(cid.length + 3)));
  const add = (name, value) => { names.add(name); hllAdd(ps, name, value); };
  for (const k of gkeys) {
    if (!camp.keys.includes(k) && camp.keys.length < MAX_KEYS) camp.keys.push(k);
    if (camp.keys.includes(k)) ps.campaign_keys.set(k, cid);
  }
  const days = new Set(camp.days);
  let samples = camp._samples;
  const extra = [];
  for (const m of members) {
    add(cid + "|s", m.sid);
    add(cid + "|e", m.entity);
    add(cid + "|n", m.ckey);
    if (m.sig.P && m.sig.P !== "-") add(`${cid}|p:${m.sig.P}`, m.sid);
    for (const s of m.success || []) add(`${cid}|x:${s}`, m.sid);
    for (const h of (m.hosts || []).slice(0, 3)) {
      if (tracked.has(h) || tracked.size < MAX_HOSTS) {
        tracked.add(h);
        add(`${cid}|h:${h}`, m.sid);
      }
    }
    for (const cat of (m.categories instanceof Map ? m.categories.keys() : Object.keys(m.categories || {}))) {
      add(`${cid}|c:${cat}`, m.sid);
    }
    days.add(m.day);
    extra.push([m.start, m.entity]);
    camp.first_seen = camp.first_seen ? Math.min(camp.first_seen, m.start) : m.start;
    camp.last_seen = Math.max(camp.last_seen, m.end);
    for (const ip of m.ips || []) if (!camp.ips.includes(ip) && camp.ips.length < cfg.campaign_ips) camp.ips.push(ip);
    for (const o of m.origins || []) if (!camp.origins.includes(o) && camp.origins.length < 16) camp.origins.push(o);
    camp.max_risk = Math.max(camp.max_risk, Math.trunc(m.risk || 0));
    if (truthyDict(m.cisa)) camp.cisa = unionCisa([camp.cisa, m.cisa]);
    if (m.sig.P === "agentic_attack" || m.agentic || (m.attack && m.attack[0] === "agentic_attack")) camp.agentic = true;
  }
  camp.days = [...days].sort(cmpStr).slice(-MAX_DAYS);
  samples = sampleUnion(samples, extra);
  camp._samples = samples;
}

function netOf(entity) {
  if (entity.startsWith("ip:")) return subnetOf(entity.slice(3).split("|", 1)[0]);
  if (entity.startsWith("net:")) return entity.slice(4);
  return entity;
}

/** refresh: the estimate fields of a campaign from its HLLs */
export function refresh(ps, camp, idx = null) {
  const cid = camp.id;
  camp.sessions = est(ps, cid + "|s");
  camp.entities = est(ps, cid + "|e");
  camp.networks = est(ps, cid + "|n");
  const names = [...((idx || hllIndex(ps)).get(cid) || [])].sort(cmpStr);
  const pick = (pre) => {
    const o = {};
    for (const n of names) if (n.startsWith(cid + pre)) o[n.slice(cid.length + 3)] = est(ps, n);
    return o;
  };
  camp.patterns = pick("|p:");
  camp.success = pick("|x:");
  const hosts = Object.entries(pick("|h:")).sort((x, y) => (y[1] - x[1]) || cmpStr(x[0], y[0])).slice(0, MAX_HOSTS);
  camp.hosts = Object.fromEntries(hosts);
  camp.categories = pick("|c:");
  camp.sample_entities = camp._samples.map((x) => x[1]);
  const nets = [];
  for (const [, e] of camp._samples) {
    const n = netOf(e);
    if (!nets.includes(n)) nets.push(n);
  }
  camp.sample_networks = nets.slice(0, SAMPLES);
}

/** evict: campaigns unseen for campaign_ttl_days, then the oldest above campaign_max */
export function evict(ps, now, cfg) {
  const drop = [];
  for (const c of ps.campaigns.values()) if (now - c.last_seen > cfg.campaign_ttl_days * 86400) drop.push(c.id);
  let dset = new Set(drop);
  const alive = [...ps.campaigns.values()].filter((c) => !dset.has(c.id))
    .sort((x, y) => (x.last_seen - y.last_seen) || cmpStr(x.id, y.id));
  const over = alive.length - cfg.campaign_max;
  if (over > 0) for (const c of alive.slice(0, over)) drop.push(c.id);
  dset = new Set(drop);
  for (const cid of drop) ps.campaigns.delete(cid);
  if (dset.size) for (const n of [...ps.campaign_hll.keys()]) if (dset.has(n.split("|", 1)[0])) ps.campaign_hll.delete(n);
  for (const [k, v] of [...ps.campaign_keys]) if (dset.has(v)) ps.campaign_keys.delete(k);
  return drop.length;
}

// ------------------------------------------------------------------------------ kill chain

const ids = (s) => (s || "").split(",").filter(Boolean);
const pyStrVal = (v) => String(v);
const firstKey = (x) => {
  if (x instanceof Map) return x.size ? x.keys().next().value : undefined;
  if (Array.isArray(x)) return x.length ? x[0] : undefined;
  if (x && typeof x === "object") { const k = Object.keys(x); return k.length ? k[0] : undefined; }
  return undefined;
};

/** _what: one line on an episode */
export function what(d) {
  const s = d.source;
  const dur = Math.max(0.0, (d.last || 0) - (d.first || 0));
  const span = dur >= 60 ? `${fixed(dur / 60, 0)} min` : `${fixed(dur, 0)} s`;
  if (s === "mde_proc") {
    return `${d.parent} \u2192 ${d.examples.slice(0, 3).join(", ")} (${d.verbs.join(", ") || "new child"})` +
      ` x${pyStrVal(d.n)} in ${span} on ${d.device}`;
  }
  if (s === "kv") {
    const actor = d.actors.length ? d.actors[0] : "?";
    return `${pyStrVal(d.n)} Key Vault reads of ${pyStrVal(d.targets)} objects on ${d.device} by ${actor}` +
      ` from ${d.ips.slice(0, 2).join(", ") || "?"} in ${span}`;
  }
  if (s === "aad_audit") {
    const op = firstKey(d.ops) ?? "directory change";
    const actor = d.actors.length ? d.actors[0] : "?";
    return `${op} by ${actor} on ${d.examples.slice(0, 2).join(", ")}`;
  }
  if (s === "aad_signin") {
    return `${pyStrVal(d.fail)} failed Entra sign-ins from ${d.ips.slice(0, 1).join(", ")} in ${span}` +
      (d.success_after_burst ? `, then ${pyStrVal(d.success_after_burst)} succeeded` : "");
  }
  if (s === "graph") {
    const actor = d.actors.length ? d.actors[0] : "?";
    return `${pyStrVal(d.route_peak)} Graph resources read in ${span} by ${actor} (${pyStrVal(d.targets)} operations)`;
  }
  return s;
}

function epIdents(d) {
  const out = new Set();
  for (const a of d.actors || []) for (const x of ids(a)) out.add(x);
  if (d.source === "aad_audit") for (const t of d.examples || []) for (const x of ids(t)) out.add(x);
  return out;
}

const mapEntries = (m) => (m instanceof Map ? [...m] : Object.entries(m || {}));
const firstLabel = (h) => h.split(".", 1)[0];

/** join_episodes: qualifying episodes (sorted by (first, key)) joined to campaigns. `t0` maps
 * campaign id -> its first hostile request. Returns [{campaign id: events}, unlinked]. */
export function joinEpisodes(camps, t0, eps, cfg) {
  const byIp = new Map(), byNet = new Map();
  const hostsOf = [], idents = [];
  const push = (m, k, v) => { if (!m.has(k)) m.set(k, []); m.get(k).push(v); };
  camps.forEach((c, i) => {
    for (const ip of c.ips) { push(byIp, ip, i); push(byNet, subnetOf(ip), i); }
    const hs = new Set([...Object.keys(c.hosts), ...c.origins]);
    hostsOf.push(hs);
    const idset = new Set(c.identities);
    for (const [site, vals] of mapEntries(cfg.site_identities)) {
      const sl = site.toLowerCase();
      if (hs.has(sl) || [...hs].some((h) => sl === firstLabel(h))) {
        for (const v of vals) for (const x of ids(String(v).toLowerCase())) idset.add(x);
      }
    }
    idents.push(idset);
  });
  const dmap = new Map(mapEntries(cfg.device_map).map(([k, v]) => [firstLabel(k.toLowerCase()), v.toLowerCase()]));
  const out = new Map();
  const unlinked = [];
  const lead = cfg.killchain_lead, win = cfg.killchain_window;
  for (const d of eps) {
    const joins = new Map(), kinds = new Map();
    const offer = (i, rank, how, conf) => {
      if (!kinds.has(i)) kinds.set(i, new Set());
      kinds.get(i).add(how);
      if (!joins.has(i) || rank < joins.get(i)[0]) joins.set(i, [rank, how, conf]);
    };
    for (const ip of d.ips || []) for (const i of byIp.get(ip) || []) offer(i, 0, "ip", "strong");
    if (d.source === "mde_proc" && d.device) {
      const dev = d.device;
      const mapped = dmap.get(dev);
      hostsOf.forEach((hs, i) => {
        if (mapped && (hs.has(mapped) || [...hs].some((h) => mapped === firstLabel(h)))) offer(i, 1, "device", "strong");
        else if ([...hs].some((h) => dev === h || dev === firstLabel(h))) offer(i, 3, "device", "weak");
      });
    }
    const eids = epIdents(d);
    if (eids.size) {
      idents.forEach((s, i) => { if ([...s].some((x) => eids.has(x))) offer(i, 2, "identity", "strong"); });
    }
    for (const ip of d.ips || []) for (const i of byNet.get(subnetOf(ip)) || []) offer(i, 4, "/24", "weak");
    let hit = false;
    for (const i of [...joins.keys()].sort((a, b) => a - b)) {
      const c = camps[i];
      const t = t0.has(c.id) ? t0.get(c.id) : c.first_seen;
      if (!(t - lead <= d.first && d.first <= t + win)) continue;
      hit = true;
      const [, how, conf] = joins.get(i);
      if (!out.has(c.id)) out.set(c.id, []);
      out.get(c.id).push({ ts: d.first, stage: d.stage, source: d.source, join: how,
        joins: [...kinds.get(i)].sort((a, b) => JOIN_ORDER.indexOf(a) - JOIN_ORDER.indexOf(b)),
        confidence: conf, what: what(d), n: d.n, verbs: d.verbs || [], last: d.last, device: d.device || "" });
      if (truthyDict(d.cisa)) {
        c.cisa = unionCisa([c.cisa, d.cisa]);
        const evs = out.get(c.id);
        const tl = toolingOfEvent(evs[evs.length - 1], d.cisa);
        if (tl !== null) c.tooling = toolingUnion(c.tooling, [tl]);
      }
      if (d.source === "aad_audit") {
        const fresh = [...epIdents(d)].filter((x) => !idents[i].has(x)).sort(cmpStr);
        for (const x of fresh) idents[i].add(x);
        for (const x of fresh) if (!c.identities.includes(x) && c.identities.length < 32) c.identities.push(x);
      }
    }
    if (!hit) unlinked.push(d);
  }
  unlinked.sort((x, y) => ((STAGE_RANK[x.stage] ?? 99) - (STAGE_RANK[y.stage] ?? 99)) || (x.first - y.first) || cmpStr(x.key, y.key));
  return [out, unlinked.slice(0, UNLINKED_MAX)];
}

const evKey = (e) => JSON.stringify([e.ts, e.stage, e.source, e.join, e.joins, e.confidence, e.what, e.n, e.verbs, e.last]);

/** kill_chain: web stages from the members, the rest from joined episodes (13.9) */
export function killChain(web, events, success, cfg, missingSources) {
  const st = new Map(web instanceof Map ? web : Object.entries(web));
  for (const e of events) if (!st.has(e.stage) || e.ts < st.get(e.stage)) st.set(e.stage, e.ts);
  const stages = {};
  for (const s of KILL_CHAIN) if (st.has(s)) stages[s] = st.get(s);
  const names = Object.keys(stages);
  if (!names.length) return {};
  const vals = Object.values(stages);
  const t0 = Math.min(...vals), last = Math.max(...vals);
  const elapsed = last - t0;
  const slack = cfg.killchain_slack;
  const le = (a, b) => !(a in stages) || !(b in stages) || stages[a] <= stages[b] + slack;
  const orderOk = le("recon", "probe") && le("probe", "exploit") && le("exploit", "foothold") &&
    ["recon", "probe", "exploit", "foothold"].every((x) => LATE.every((y) => le(x, y))) && le("recon", "credential_attack");
  const webSuccess = [...WEB_SUCCESS].some((k) => success[k]);
  const full = names.length >= cfg.killchain_min_stages && elapsed <= cfg.killchain_window &&
    ("probe" in stages || "exploit" in stages) &&
    ("foothold" in stages || ("exploit" in stages && webSuccess)) &&
    ("privilege" in stages || "credential_access" in stages);
  const evStages = new Set(events.map((e) => e.stage));
  const basis = {};
  for (const s of names) basis[s] = evStages.has(s) ? "corroborated" : (WEB_BASIS[s] || "corroborated");
  const observed = !!full && basis.foothold === "corroborated";
  const byTs = (x, y) => (x.ts - y.ts) || cmpStr(x.source, y.source);
  const evs = [...events].sort(byTs);
  const conf = evs.find((e) => POST_STAGES.includes(e.stage) && e.confidence === "strong");
  let confirmedBy = null;
  if (conf) {
    confirmedBy = {};
    for (const k of ["ts", "stage", "source", "join", "what"]) if (k in conf) confirmedBy[k] = conf[k];
  }
  const firsts = [], seen = new Set();
  for (const e of evs) if (!seen.has(e.stage)) { seen.add(e.stage); firsts.push(e); }
  const fk = new Set(firsts.map(evKey));
  const rest = evs.filter((e) => !fk.has(evKey(e)));
  const shown = [...firsts, ...rest.slice(0, Math.max(0, EVENTS_MAX - firsts.length))].sort(byTs);
  const mitre = [];
  for (const s of names) for (const m of STAGE_MITRE[s] || []) if (!mitre.includes(m)) mitre.push(m);
  if (events.some((e) => (e.verbs || []).includes("imds"))) mitre.push(IMDS_MITRE);
  const tts = {};
  for (const s of names) tts[s] = pyRoundInt(stages[s] - t0);
  return { stages, time_to_stage: tts, elapsed_s: pyRoundInt(elapsed), within_window: elapsed <= cfg.killchain_window,
    full_chain: !!full, machine_speed: elapsed < cfg.killchain_window, order_ok: !!orderOk,
    full_chain_observed: observed, full_chain_inferred: !!full && !observed, stage_basis: basis,
    confirmed_by: confirmedBy,
    events: shown.map((e) => {
      const o = {};
      for (const k of ["ts", "stage", "source", "join", "joins", "confidence", "what"]) if (k in e) o[k] = e[k];
      return o;
    }),
    missing_stages: KILL_CHAIN.filter((s) => !(s in stages)), missing_sources: [...missingSources], mitre };
}

/** Extra sources with no records at all in the run */
// the kill-chain sources: the marks-only sources (design 0.1.7 7.4) feed no stage, never "missing"
export const missingSourcesOf = (counts) => EXTRA_CATEGORIES.filter((s) => !MARKS_ONLY_SOURCES.includes(s) && !counts[s]);

export function reportDict(ps, c, created, anomalies, idx = null) {
  refresh(ps, c, idx);
  const d = campaignToDict(c);
  for (const k of ["samples", "origins", "identities", "created_run", "keys"]) delete d[k];
  d.new = created === null ? null : created.has(c.id);     // null: not compared (no baseline)
  d.anomalies = [...(anomalies.get(c.id) || [])].sort(cmpStr).slice(0, LIVE_SAMPLE);
  d.machine_speed = !!(c.agentic && c.kill_chain && c.kill_chain.machine_speed);
  return d;
}

export function summaryForAnomaly(c, created) {
  return { id: c.id, days: c.days.length, entities: c.entities, networks: c.networks,
    new: created === null ? null : created.has(c.id),
    agentic: c.agentic, full_chain: !!(c.kill_chain && c.kill_chain.full_chain),
    full_chain_observed: !!(c.kill_chain && c.kill_chain.full_chain_observed),
    full_chain_inferred: !!(c.kill_chain && c.kill_chain.full_chain_inferred) };
}

const ATTACK_IDS = new Set(LIBRARY.filter((d) => d.family === "attack").map((d) => d.id));

/** CAMPAIGN flag: 2+ days or campaign_min_keys networks, and an attack pattern */
export function isFlaggable(c, cfg) {
  const hasAttack = Object.keys(c.patterns).some((p) => ATTACK_IDS.has(p)) || ATTACK_IDS.has(c.signature.P || "");
  return hasAttack && (c.days.length >= 2 || c.networks >= cfg.campaign_min_keys);
}

/** At most campaign_max_sessions candidates by (-score, start, entity), returned in (start,
 * entity) order with the number cut */
export function candidatesSorted(cands, cfg) {
  let cl = [...cands];
  let trunc = 0;
  if (cl.length > cfg.campaign_max_sessions) {
    cl.sort((x, y) => ((y.attack ? y.attack[1] : 0.0) - (x.attack ? x.attack[1] : 0.0)) || (x.start - y.start) || cmpStr(x.entity, y.entity));
    trunc = cl.length - cfg.campaign_max_sessions;
    cl = cl.slice(0, cfg.campaign_max_sessions);
  }
  cl.sort((x, y) => (x.start - y.start) || cmpStr(x.entity, y.entity));
  return [cl, trunc];
}
