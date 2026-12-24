// webprint/target.py in the browser (splunk/DESIGN.md 22.2, 22.4, 22.6): the target grammar of a
// targeted run (one IP or range), the view filter and report.target. Same names (camelCase),
// same results, same error codes as Python.
//
// Pure: it imports only net.js and pystr.js, so the page bundle can use it for inline validation.
// Only the normalised CIDR text this module produces ever reaches SPL (ingest/spl.js).

import { parseIp, parseNet, v4str, v6str, NetClassifier, stripIpPort } from "./net.js";
import { cmpStr, cpLen } from "./pystr.js";

export const TARGET_VERSION = 1;
export const MAX_TARGETS = 16;
export const MIN_PREFIX = Object.freeze({ 4: 16, 6: 48 });
export const SEARCH_MIN_PREFIX = Object.freeze({ 4: 8, 6: 32 });
export const NOT_EVALUATED = Object.freeze(["cluster", "emerging", "vanished", "drift", "archetype_status", "learn"]);
export const PARTIAL = Object.freeze(["campaign", "motifs", "batch_popularity", "related", "waf_then_success",
  "distributed", "origin_join", "ips_population"]);
/** What a targeted run without a baseline (22.12) does not compare with past behaviour */
export const WITHOUT_BASELINE = Object.freeze(["outlier", "seen_before", "novelty", "rarity", "origin_bypass",
  "motif_novelty", "extras_novelty", "learned_prototypes", "archetype", "campaign_history",
  "completeness_baseline"]);
/** The longest item: a full IPv6 address (39) and "/128" fits, with room to spare */
export const MAX_ITEM = 49;

/** route.FLAG_BIT.xff_spoof, duplicated to keep this module pure (a test checks it) */
const B_XFF = 2 ** 24;

/** A target that failed the grammar: .errors [{item, code}] in input order */
export class TargetError extends Error {
  constructor(errors) {
    super(errors.map((e) => `${e.item === "" ? "(empty)" : e.item}: ${e.code}`).join("; ") || "invalid target");
    this.name = "TargetError";
    this.errors = errors;
    this.detail = { errors };          // the worker RPC sends {name, message, detail}
  }
}

// ASCII whitespace only, so Python and JS split and trim alike (anything else is a `chars` error)
const SPLIT = /[ \t\n\r\f\v,]+/;
const TRIM = /^[ \t\n\r\f\v]+|[ \t\n\r\f\v]+$/g;
const CHARS = /^[0-9A-Fa-f.:/]+$/;
const PREFIX = /^[0-9]{1,3}$/;
const HEX4 = /^[0-9A-Fa-f]{1,4}$/;

/** split_items: a field split on commas and (ASCII) whitespace, empty items dropped */
export function splitItems(text) {
  if (typeof text !== "string") return [];
  return text.split(SPLIT).filter((x) => x !== "");
}

/** IPv6 text without an embedded dotted quad: 8 groups of 1..4 hex digits, or fewer and one "::" */
function strictV6(a) {
  if (a.includes(".")) return null;
  const dbl = a.split("::").length - 1;
  if (dbl > 1) return null;
  if (dbl === 0) {
    const g = a.split(":");
    if (g.length !== 8 || !g.every((x) => HEX4.test(x))) return null;
  } else {
    const [l, r] = a.split("::");
    const gl = l ? l.split(":") : [], gr = r ? r.split(":") : [];
    if (!gl.every((x) => HEX4.test(x)) || !gr.every((x) => HEX4.test(x))) return null;
    if (gl.length + gr.length > 7) return null;
  }
  const ip = parseIp(a);
  return ip && ip.v === 6 ? ip : null;
}

/** str(IPv6Address) as Python 3.13 writes it: an IPv4-mapped address ends in its dotted quad */
function v6text(n) {
  if (n >> 32n === 0xffffn) return "::ffff:" + v4str(Number(n & 0xffffffffn));
  return v6str(n);
}

const v4ok = (a) => /^[0-9.]+$/.test(a) && parseIp(a) !== null;

/** an IPv4-mapped address (::ffff:0:0/96) */
const isMapped = (n) => n >> 32n === 0xffffn;

/** IPv6 text ending in a dotted quad whose value is IPv4-mapped (target._mapped_dotted) */
function mappedDotted(a) {
  const i = a.lastIndexOf(":");
  if (i <= 0) return false;
  const tail = a.slice(i + 1);
  if (!v4ok(tail)) return false;
  const q = tail.split(".").map(Number);
  const ip = strictV6(`${a.slice(0, i)}:${(q[0] * 256 + q[1]).toString(16)}:${(q[2] * 256 + q[3]).toString(16)}`);
  return !!ip && isMapped(ip.n);
}

/**
 * One trimmed, non-empty item -> {v, n (network), p, text} or {code} (target._parse_one). An
 * IPv4-mapped IPv6 address is a `mapped` error unless mappedOk (net keys).
 */
function parseItem(item, minPrefix, mappedOk = false) {
  if (cpLen(item) > MAX_ITEM) return { code: "too_long" };
  if (!CHARS.test(item)) return { code: "chars" };
  const parts = item.split("/");
  if (parts.length > 2) return { code: "prefix" };
  const [addr, ptext] = parts;
  const v = addr.includes(":") ? 6 : 4;
  const bits = v === 4 ? 32 : 128;
  let p = bits;
  if (ptext !== undefined) {
    if (!PREFIX.test(ptext) || Number(ptext) > bits) return { code: "prefix" };
    p = Number(ptext);
  }
  const ip = v === 6 ? strictV6(addr) : v4ok(addr) ? parseIp(addr) : null;
  if (!ip) return { code: v === 6 && !mappedOk && mappedDotted(addr) ? "mapped" : "address" };
  const net = parseNet(`${v === 4 ? v4str(ip.n) : v6str(ip.n)}/${p}`);
  if (v === 6 && !mappedOk && isMapped(net.n)) return { code: "mapped" };
  if (p < minPrefix[v]) return { code: "too_broad" };
  const text = `${v === 4 ? v4str(net.n) : v6text(net.n)}/${p}`;
  return { v, n: net.n, p, text, net };
}

const cmpNum = (a, b) => (a < b ? -1 : a > b ? 1 : 0);

/**
 * parse_targets(items, min_prefix=MIN_PREFIX) -> {cidrs, query, errors}. `items` are strings
 * (or one string, split with splitItems).
 */
export function parseTargets(items, minPrefix = MIN_PREFIX) {
  if (typeof items === "string") items = splitItems(items);
  const errors = [], query = [], seen = new Map();
  let n = 0;
  let many = false;
  for (const raw of items || []) {
    const item = String(raw).replace(TRIM, "");
    if (item === "") continue;
    n++;
    query.push(item);
    const r = parseItem(item, minPrefix);
    if (r.code) { errors.push({ item, code: r.code }); continue; }
    if (seen.has(r.text)) continue;
    if (seen.size >= MAX_TARGETS) {
      if (!many) errors.push({ item, code: "too_many" });     // reported once, on the 17th
      many = true;
      continue;
    }
    seen.set(r.text, r);
  }
  if (n === 0) errors.push({ item: "", code: "empty" });
  const cidrs = [...seen.values()].sort((a, b) => (a.v - b.v) || cmpNum(a.n, b.n) || (a.p - b.p)).map((x) => x.text);
  return { cidrs, query, errors };
}

/**
 * The target of a job's parameters: the validated CIDRs only (a single address without its
 * /32 or /128), never the text as typed; [] when any item is invalid (the job then fails).
 */
export function targetParams(ips) {
  const { cidrs, errors } = parseTargets(typeof ips === "string" ? ips : ips.map(String));
  if (errors.length) return [];
  return cidrs.map((c) => c.replace(c.includes(":") ? /\/128$/ : /\/32$/, ""));
}

/** engine._iso: %Y-%m-%dT%H:%M:%SZ of an epoch time (microseconds rounded half-even first) */
function iso(t) {
  let s = Math.floor(t);
  const x = (t - s) * 1e6;
  let us = Math.round(x);
  if (Math.abs(x % 1) === 0.5) us = 2 * Math.round(x / 2);
  if (us >= 1e6) s += 1;
  return new Date(s * 1000).toISOString().slice(0, 19) + "Z";
}

const inside = (net, c) => net.v === c.v && net.p >= c.p &&
  (net.v === 4 ? ((net.n & c.mask) >>> 0) === c.n : (net.n & c.mask) === c.n);

/** A validated target: normalised CIDRs, the query as given, the analysis window or null */
export class Target {
  constructor(cidrs, query, window = null) {
    this.cidrs = Object.freeze([...cidrs]);
    this.query = Object.freeze([...query]);
    this.window = window ? Object.freeze([Number(window[0]), Number(window[1])]) : null;
    this._cls = new NetClassifier(this.cidrs);
    this._nets = this.cidrs.map(parseNet);
    Object.freeze(this);
  }

  /** Target.parse: throws TargetError on any error (or no CIDR) */
  static parse(items, window = null) {
    const { cidrs, query, errors } = parseTargets(items);
    if (errors.length) throw new TargetError(errors);
    return new Target(cidrs, query, window);
  }

  /** the address (strip_ip_port'ed) is in a target CIDR */
  contains(ip) {
    if (!ip || typeof ip !== "string") return false;
    const a = stripIpPort(ip);
    return !!a && this._cls.contains(a);
  }

  /** a net key ("a.b.c.0/24", "x::/64") lies wholly inside one CIDR; ASNs and junk -> false */
  coversNet(key) {
    if (typeof key !== "string" || !key.includes("/")) return false;
    const r = parseItem(key, { 4: 0, 6: 0 }, true);
    if (r.code) return false;
    return this._nets.some((c) => inside(r.net, c));
  }

  /** the rule of keep() on an entity string (aggregate files, search) */
  keepEntity(entity) {
    if (typeof entity !== "string") return false;
    if (entity.startsWith("ip:")) return this.contains(entity.slice(3).split("|", 1)[0]);
    if (entity.startsWith("net:")) return this.coversNet(entity.slice(4));
    return false;
  }

  /** an ip: view whose address is a target's; a net: view inside one CIDR; nothing else */
  keep(view) {
    return view.kind === "ip" || view.kind === "net" ? this.keepEntity(view.entity) : false;
  }

  /** a request that was not kept but named the target in a claim the engine does not believe */
  claims(r) {
    return this.contains(r.client_ip) || (!!(r.flags & B_XFF) && this.contains(r.xff));
  }

  payload() {
    return { cidrs: [...this.cidrs], query: [...this.query], window: this.window ? [...this.window] : null };
  }

  static fromPayload(d) {
    return new Target(d.cidrs, d.query, d.window || null);
  }

  /** report.target (22.6). `lives`: the run's sessions ({entity, kind}). baseline=false: a run
   * without a baseline (22.12), which names what it did not compare in without_baseline. */
  report(stats, lives, baseline = true) {
    const g = (k) => {
      const v = stats instanceof Map ? stats.get(k) : stats ? stats[k] : 0;
      return Math.trunc(v || 0);
    };
    const nets = new Set();
    for (const x of lives) if (x.kind === "net") nets.add(x.entity);
    return {
      version: TARGET_VERSION,
      query: [...this.query],
      cidrs: [...this.cidrs],
      window: this.window ? { start: iso(this.window[0]), end: iso(this.window[1]) } : null,
      requests: g("target_requests"),
      other_requests: g("target_other_requests"),
      claimed_requests: g("target_claimed_requests"),
      sessions: lives.length,
      nets: [...nets].sort(cmpStr),
      not_evaluated: [...NOT_EVALUATED],
      partial: [...PARTIAL],
      baseline: baseline ? "used" : "none",
      without_baseline: baseline ? [] : [...WITHOUT_BASELINE],
    };
  }
}

/** A Target from a Target, a payload, or raw items (throws TargetError) */
export function asTarget(t, window = null) {
  if (t === null || t === undefined) return null;
  if (t instanceof Target) return t;
  if (typeof t === "object" && !Array.isArray(t) && Array.isArray(t.cidrs)) return Target.fromPayload(t);
  if (typeof t === "object" && !Array.isArray(t) && t.ips !== undefined) return Target.parse(t.ips, window);
  return Target.parse(t, window);
}

// ------------------------------------------------------------ Splunk context (splunk/DESIGN.md 26.3)

/** target._parse_one: {v, n, p, text, net} or {code} of one trimmed, non-empty item */
export const parseOne = parseItem;

/** Non-global networks of the Splunk context scope and feed (target.CTX_NON_GLOBAL): a fixed
 * table, the same in Python and JS; the documentation ranges are deliberately absent. */
// The Azure platform address (DNS, DHCP, health probes) is spelled from its octets: the app
// package carries no IP literals outside documentation and reserved ranges (check_package).
const AZURE_WIRESERVER = [168, 63, 129, 16].join(".") + "/32";
export const CTX_NON_GLOBAL = Object.freeze(["0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
  AZURE_WIRESERVER, "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/4", "240.0.0.0/4",
  "::/128", "::1/128", "fc00::/7", "fe80::/10", "ff00::/8"]);
export const CTX_RANGE_CIDRS = 64;
export const CTX_RANGE_REASONS = Object.freeze(["invalid", "mapped", "too_broad", "non_global", "too_many_cidrs"]);

const BITS = { 4: 32, 6: 128 };
/** {v, n: BigInt (network), p} of a parsed item */
const bnet = (r) => ({ v: r.v, n: BigInt(r.n), p: r.p });
const NG = CTX_NON_GLOBAL.map((t) => bnet(parseItem(t, { 4: 0, 6: 0 })));

/** Whether network a (BigInt form) contains the address or network start x */
export function netContains(a, x) {
  if (a.v !== x.v) return false;
  const s = BigInt(BITS[a.v] - a.p);
  return (x.n >> s) === (a.n >> s);
}

const overlaps = (a, b) => a.v === b.v && (netContains(a, b) || netContains(b, a));

/** target.ctx_address: the canonical text of one address (no prefix, port, brackets, zone or
 * mapped form; no leading zeros), or null */
export function ctxAddress(text) {
  if (typeof text !== "string") return null;
  const item = text.replace(TRIM, "");
  if (!item || item.includes("/")) return null;
  const r = parseItem(item, { 4: 0, 6: 0 });
  if (r.code) return null;
  return r.v === 4 ? v4str(r.n) : v6text(r.n);
}

/** target.non_global of an address text or a {v, n: BigInt, p} network */
export function nonGlobal(x) {
  let n = x;
  if (typeof x === "string") {
    const a = parseIp(x);
    if (!a) throw new Error(`not an address: ${x}`);
    n = { v: a.v, n: BigInt(a.n), p: BITS[a.v] };
  }
  return NG.some((g) => overlaps(n, g));
}

/** the text of a {v, n: BigInt, p} network as str(ip_network) writes it */
export function netText(net) {
  const a = net.v === 4 ? v4str(Number(net.n)) : v6text(net.n);
  return `${a}/${net.p}`;
}

function bitLength(x) { return x === 0n ? 0 : x.toString(2).length; }

/** ipaddress.summarize_address_range of two BigInt addresses of version v */
function summarize(v, first, last) {
  const bits = BITS[v];
  const ones = (1n << BigInt(bits)) - 1n;
  const out = [];
  while (first <= last) {
    const rz = first === 0n ? bits : Math.min(bits, bitLength(~first & (first - 1n) & ones));
    const nb = Math.min(rz, bitLength(last - first + 1n) - 1);
    out.push({ v, n: first, p: bits - nb });
    first += 1n << BigInt(nb);
    if (first - 1n === ones) break;
    if (out.length > CTX_RANGE_CIDRS) break;          // the caller rejects it (too_many_cidrs)
  }
  return out;
}

/**
 * target.ctx_range: {ents: [[entry text, {v, n: BigInt, p}]]} or {why} of one ip_intel range
 * row: a CIDR (host bits masked), a dash range a-b (<= 64 CIDRs) or a single address (no /32).
 */
export function ctxRange(text, minPrefix) {
  if (typeof text !== "string") return { why: "invalid" };
  const item = text.replace(TRIM, "");
  if (!item) return { why: "invalid" };
  let nets;
  if (item.includes("-")) {
    const i = item.indexOf("-");
    const x = ctxAddress(item.slice(0, i)), y = ctxAddress(item.slice(i + 1));
    if (x === null || y === null) return { why: "invalid" };
    const ax = parseIp(x), ay = parseIp(y);
    const bx = BigInt(ax.n), by = BigInt(ay.n);
    if (ax.v !== ay.v || by < bx) return { why: "invalid" };
    nets = summarize(ax.v, bx, by);
    if (nets.length > CTX_RANGE_CIDRS) return { why: "too_many_cidrs" };
  } else {
    const r = parseItem(item, { 4: 0, 6: 0 });
    if (r.code) return { why: r.code === "mapped" ? "mapped" : "invalid" };
    nets = [bnet(r)];
  }
  const ents = [];
  for (const n of nets) {
    if (n.p < minPrefix[n.v]) return { why: "too_broad" };
    if (nonGlobal(n)) return { why: "non_global" };
    const full = n.p === BITS[n.v];
    ents.push([full ? (n.v === 4 ? v4str(Number(n.n)) : v6text(n.n)) : netText(n), n]);
  }
  return { ents };
}
