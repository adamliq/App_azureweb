// enrich.py without MaxMind files: the browser has no mmdb reader, so ASN and country stay
// unknown (status "off", or "unavailable: ..." when a path is configured) and only the
// threat-intel match runs, exactly as the Python Enricher does without its [geo] extra.

import { subnetOf } from "./config.js";
import { classifier } from "./net.js";
import { FLAG_BIT } from "./route.js";
import { replace } from "./parser.js";

const B_XFF = FLAG_BIT.xff_spoof;

/** The cfg.threat_ips entry that contains ip, or "" */
export function threatMatch(ip, cfg) {
  if (!ip || !cfg.threat_ips || !cfg.threat_ips.length) return "";
  return classifier(cfg.threat_ips).match(ip) || "";
}

/** 'AS13335' when the ASN is known, else the client's /24 (IPv4) or /64 (IPv6) */
export function netKey(ip, asn, cfg) {
  if (asn) return `AS${asn}`;
  return ip ? subnetOf(ip, cfg.net_prefix_v4, cfg.net_prefix_v6) : "";
}

export class Enricher {
  constructor(cfg) {
    this.cfg = cfg;
    const problems = [];
    if (cfg.mmdb_asn || cfg.mmdb_city) problems.push("maxminddb is not installed (pip install 'webprint[geo]')");
    this.status = problems.length ? "unavailable: " + problems.join("; ") : "off";
    this.threat = cfg.threat_ips && cfg.threat_ips.length ? classifier(cfg.threat_ips) : null;
    this.active = this.threat !== null;
    this.cache = new Map();
  }

  lookup(ip) {
    let v = this.cache.get(ip);
    if (v === undefined) {
      v = [0, "", this.threat ? this.threat.match(ip) || "" : ""];
      if (this.cache.size >= 262144) this.cache.clear();
      this.cache.set(ip, v);
    }
    return v;
  }

  apply(r) {
    if (!this.active) return r;
    const ip = r.socket_ip || (!(r.flags & B_XFF) ? r.xff : "") || r.client_ip;
    if (!ip) return r;
    const [asn, country, threat] = this.lookup(ip);
    if (!(asn || country || threat)) return r;
    return replace(r, { asn, country, threat });
  }

  close() {}
}
