// IP addresses as Python's ipaddress module reads them, subnets, the bogon test and the CIDR
// classifier (config.NetClassifier). IPv4 values are Numbers, IPv6 values BigInts.

import { isDigit, intOfDigits } from "./pystr.js";

/** {v: 4, n: Number} | {v: 6, n: BigInt} | null, as ipaddress.ip_address(s) accepts it. */
export function parseIp(s) {
  if (typeof s !== "string") return null;
  if (s.includes(":")) return parseV6(s);
  const n = parseV4(s);
  return n === null ? null : { v: 4, n };
}

/** ipaddress.IPv4Address: four decimal octets 0..255, no leading zeros, ASCII digits only. */
export function parseV4(s) {
  const p = s.split(".");
  if (p.length !== 4) return null;
  let n = 0;
  for (const x of p) {
    if (!/^[0-9]{1,3}$/.test(x)) return null;
    if (x.length > 1 && x[0] === "0") return null;
    const v = Number(x);
    if (v > 255) return null;
    n = n * 256 + v;
  }
  return n;
}

function parseV6(s0) {
  let s = s0;
  const pct = s.indexOf("%");
  if (pct >= 0) { if (pct === s.length - 1) return null; s = s.slice(0, pct); }
  if (!s) return null;
  let parts = s.split(":");
  if (parts.length < 3) return null;
  let tail = [];
  const last = parts[parts.length - 1];
  if (last.includes(".")) {
    const v4 = parseV4(last);
    if (v4 === null) return null;
    tail = [(v4 >>> 16).toString(16), (v4 & 0xffff).toString(16)];
    parts = parts.slice(0, -1).concat(tail);
  }
  if (parts.length > 9) return null;
  let skip = -1;
  for (let i = 1; i < parts.length - 1; i++) {
    if (!parts[i]) { if (skip >= 0) return null; skip = i; }
  }
  let lo, hi, skipped;
  if (skip >= 0) {
    lo = skip; hi = parts.length - skip - 1;
    if (!parts[0]) { lo--; if (lo) return null; }
    if (!parts[parts.length - 1]) { hi--; if (hi) return null; }
    skipped = 8 - (lo + hi);
    if (skipped < 1) return null;
  } else {
    if (parts.length !== 8) return null;
    if (!parts[0] || !parts[parts.length - 1]) return null;
    lo = parts.length; hi = 0; skipped = 0;
  }
  let n = 0n;
  const hextet = (h) => {
    if (!/^[0-9a-fA-F]{1,4}$/.test(h)) throw 0;
    return BigInt(parseInt(h, 16));
  };
  try {
    for (let i = 0; i < lo; i++) n = (n << 16n) | hextet(parts[i]);
    n <<= 16n * BigInt(skipped);
    for (let i = -hi; i < 0; i++) n = (n << 16n) | hextet(parts[parts.length + i]);
  } catch { return null; }
  return { v: 6, n };
}

export function v4str(n) {
  return [n >>> 24 & 255, n >>> 16 & 255, n >>> 8 & 255, n & 255].join(".");
}

/** str(IPv6Address): lower-case, the longest run (>= 2) of zero hextets compressed, first wins. */
export function v6str(n) {
  const h = [];
  for (let i = 7; i >= 0; i--) h.push(Number((n >> BigInt(16 * i)) & 0xffffn));
  let bestS = -1, bestL = 0, curS = -1, curL = 0;
  for (let i = 0; i < 8; i++) {
    if (h[i] === 0) {
      if (curS < 0) curS = i;
      curL++;
      if (curL > bestL) { bestL = curL; bestS = curS; }
    } else { curS = -1; curL = 0; }
  }
  const hs = h.map((x) => x.toString(16));
  if (bestL > 1) {
    const left = hs.slice(0, bestS).join(":"), right = hs.slice(bestS + bestL).join(":");
    return left + "::" + right;
  }
  return hs.join(":");
}

/** config._dotted_quad: four parts of str.isdigit() digits, <= 3 long, int <= 255. */
export function dottedQuad(ip) {
  const p = ip.split(".");
  if (p.length !== 4) return false;
  for (const x of p) {
    if (!isDigit(x) || Array.from(x).length > 3) return false;
    const v = intOfDigits(x);
    if (v > 255) return false;
  }
  return true;
}

function v4Int(ip) {
  let n = 0;
  for (const x of ip.split(".")) n = n * 256 + Number(intOfDigits(x));
  return n;
}

const SUBNET = new Map();
/** config.subnet_of */
export function subnetOf(ip, v4 = 24, v6 = 64) {
  if (v4 === 24 && dottedQuad(ip)) return ip.slice(0, ip.lastIndexOf(".")) + ".0/24";
  const k = ip + "|" + v4 + "|" + v6;
  let r = SUBNET.get(k);
  if (r !== undefined) return r;
  const a = parseIp(ip);
  if (!a) r = ip;
  else if (a.v === 4) {
    const mask = v4 === 0 ? 0 : (0xffffffff << (32 - v4)) >>> 0;
    r = v4str((a.n & mask) >>> 0) + "/" + v4;
  } else {
    const mask = ((1n << 128n) - 1n) ^ ((1n << BigInt(128 - v6)) - 1n);
    r = v6str(a.n & mask) + "/" + v6;
  }
  if (SUBNET.size > 262144) SUBNET.clear();
  SUBNET.set(k, r);
  return r;
}

/** config.strip_ip_port */
export function stripIpPort(ip) {
  if (!ip || typeof ip !== "string") return "";
  ip = ip.trim();
  if (ip === "-" || ip === "N/A" || ip === "n/a" || ip === "unknown") return "";
  if (!ip) return "";
  if (ip[0] === "[") {
    const end = ip.indexOf("]");
    return end > 0 ? ip.slice(1, end) : ip.slice(1);
  }
  if (ip.split(":").length - 1 === 1) return ip.slice(0, ip.indexOf(":"));
  return ip;
}

/** {v, n, p} of a CIDR text as ip_network(text, strict=False) reads it, or null. */
export function parseNet(text) {
  const [a, p, ...rest] = text.split("/");
  if (rest.length) return null;
  const ip = parseIp(a);
  if (!ip) return null;
  const bits = ip.v === 4 ? 32 : 128;
  let plen = bits;
  if (p !== undefined) {
    if (!/^[0-9]+$/.test(p)) {
      // netmask form (v4 only)
      if (ip.v !== 4) return null;
      const m = parseV4(p);
      if (m === null) return null;
      let k = 0, x = m;
      while (x & 0x80000000) { k++; x = (x << 1) >>> 0; }
      if (x !== 0) return null;
      plen = k;
    } else plen = Number(p);
    if (plen > bits) return null;
  }
  if (ip.v === 4) {
    const mask = plen === 0 ? 0 : (0xffffffff << (32 - plen)) >>> 0;
    return { v: 4, n: (ip.n & mask) >>> 0, p: plen, mask };
  }
  const mask = ((1n << 128n) - 1n) ^ ((1n << BigInt(128 - plen)) - 1n);
  return { v: 6, n: ip.n & mask, p: plen, mask };
}

const BOGON4 = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16",
  "100.64.0.0/10", "0.0.0.0/8", "240.0.0.0/4"].map(parseNet);
const BOGON6 = ["::1/128", "fc00::/7", "fe80::/10"].map(parseNet);
const inNet = (a, net) => a.v === net.v && (a.v === 4 ? ((a.n & net.mask) >>> 0) === net.n : (a.n & net.mask) === net.n);

/** config.is_bogon */
export function isBogon(ip) {
  if (dottedQuad(ip)) {
    const n = v4Int(ip);
    return BOGON4.some((b) => ((n & b.mask) >>> 0) === b.n);
  }
  const a = parseIp(ip);
  if (!a) return false;
  if (a.v === 4) return isBogon(v4str(a.n));
  return BOGON6.some((b) => inNet(a, b));
}

const INTERNAL = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16",
  "0.0.0.0/32", "::1/128", "::/128", "fe80::/10", "fc00::/7"].map(parseNet);
/** parser._internal_ip */
export function internalIp(ip) {
  const a = parseIp(ip);
  if (!a) return false;
  return INTERNAL.some((n) => inNet(a, n));
}

/** config.NetClassifier */
export class NetClassifier {
  constructor(cidrs) {
    this.cidrs = [];
    const tables = { 4: new Map(), 6: new Map() };
    for (const entry of cidrs || []) {
      const text = String(entry).trim();
      if (!text || text.startsWith("#")) continue;
      const net = parseNet(text);
      if (!net) throw new Error(`not an IP address or CIDR: '${entry}'`);
      const idx = this.cidrs.length;
      this.cidrs.push(text);
      let t = tables[net.v].get(net.p);
      if (!t) tables[net.v].set(net.p, t = new Map());
      const key = net.v === 4 ? net.n : net.n.toString();
      if (!t.has(key)) t.set(key, idx);
    }
    this.tables = {};
    for (const v of [4, 6]) {
      this.tables[v] = [...tables[v].entries()].sort((a, b) => a[0] - b[0]).map(([p, nets]) => {
        if (v === 4) return [p, p === 0 ? 0 : (0xffffffff << (32 - p)) >>> 0, nets];
        return [p, ((1n << 128n) - 1n) ^ ((1n << BigInt(128 - p)) - 1n), nets];
      });
    }
    this.cache = new Map();
  }

  get size() { return this.cidrs.length; }

  lookup(ip) {
    let c = this.cache.get(ip);
    if (c !== undefined) return c;
    let version, n;
    if (dottedQuad(ip)) { version = 4; n = v4Int(ip); }
    else {
      const a = parseIp(stripIpPort(ip));
      if (!a) { c = -1; }
      else { version = a.v; n = a.n; }
    }
    if (c === undefined) {
      let best = -1;
      for (const [, mask, nets] of this.tables[version]) {
        const key = version === 4 ? (n & mask) >>> 0 : (n & mask).toString();
        const i = nets.get(key);
        if (i !== undefined && (best < 0 || i < best)) best = i;
      }
      c = best;
    }
    if (this.cache.size > 262144) this.cache.clear();
    this.cache.set(ip, c);
    return c;
  }

  contains(ip) { return this.cidrs.length > 0 && !!ip && this.lookup(ip) >= 0; }
  match(ip) {
    if (!this.cidrs.length || !ip) return null;
    const i = this.lookup(ip);
    return i >= 0 ? this.cidrs[i] : null;
  }
}

const CLS = new Map();
/** One classifier per CIDR list (correlate.classifier / parser._classifier): null when empty. */
export function classifier(cidrs) {
  if (!cidrs || !cidrs.length) return null;
  const k = cidrs.join("\u0000");
  let c = CLS.get(k);
  if (!c) { c = new NetClassifier(cidrs); if (CLS.size > 64) CLS.clear(); CLS.set(k, c); }
  return c;
}
