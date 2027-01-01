// The traffic-features view model (design 0.1.7 section 4 and 14): the site's distinct user
// agents per bucket with its spikes ("rose", never "new"), repeated parameter names, header-set
// coverage, and the per-address and per-session cells. Descriptive only: nothing here is a
// score, a verdict or an execution label. Pure; a report from before 0.1.7 answers
// `available: false`.

const isObj = (v) => v !== null && typeof v === "object" && !Array.isArray(v);
const arr = (v) => (Array.isArray(v) ? v : []);

/** The report's traffic block, or null (an older report). */
export const trafficBlock = (r) => (isObj(r?.traffic) && Number.isInteger(r.traffic.version) ? r.traffic : null);

/** The Overview card: {available, series: {unit, b0, labels, values, spikes}, hpp, headers, caveats} */
export function trafficView(r) {
  const t = trafficBlock(r);
  if (!t) return { available: false };
  const s = isObj(t.ua_series) ? t.ua_series : {};
  const unit = s.unit === "day" ? "day" : "hour";
  const sec = unit === "day" ? 86400 : 3600;
  const b0 = Number(s.b0) || 0;
  const pts = arr(s.buckets).filter((x) => Array.isArray(x) && Number.isInteger(x[0]) && typeof x[1] === "number");
  const spikes = arr(s.spikes).filter(isObj);
  const spikeAt = new Set(spikes.map((x) => x.bucket));
  return {
    available: true,
    series: { unit, b0, points: pts.map(([b, n]) => ({ b, t: (b0 + b) * sec, n, spike: spikeAt.has(b) })), spikes, missing: arr(s.missing) },
    hpp: isObj(t.hpp) ? t.hpp : null,
    headers: isObj(t.headers) ? t.headers : null,
    caveats: arr(t.caveats),
  };
}

/** The UA state words (design 4.1 with R29): what the Threat IPs and session cells say. */
export const UA_STATE = {
  rotating: "rotating", rotating_or_shared: "rotating or shared", rotating_sessions: "rotating in a session",
  "contra:stable_clients": "stable clients", not_rotating: "not rotating",
};
/** The Threat IPs UA cell: {text, title, rank, rotating} of ips.rows[].traffic */
export function uaCell(row) {
  const u = isObj(row?.traffic?.ua) ? row.traffic.ua : null;
  if (!u) return null;
  const st = u.state ? UA_STATE[u.state] || u.state : null;
  const n = Number(u.distinct) || 0;
  const rot = u.state === "rotating_sessions" || (typeof u.state === "string" && u.state.startsWith("rotating"));
  return { text: `${n}${u.capped ? "+" : ""}${st ? ` \u00b7 ${st}` : ""}`, rotating: rot, rank: (rot ? 1000 : 0) + n,
    title: `${n}${u.capped ? " or more" : ""} distinct user agents; at most ${Number(u.max_window) || 0} within 5 minutes`
      + (u.rotating_sessions ? `; ${u.rotating_sessions} session(s) rotating (one client cycling user agents, or several clients behind one address)` : "")
      + ". User agents are client-written; descriptive only, never scored." };
}
/** The Threat IPs Params cell: {text, title, rank} of the repeated parameter names */
export function hppCell(row) {
  const h = isObj(row?.traffic?.hpp) ? row.traffic.hpp : null;
  if (!h) return null;
  const n = Number(h.requests) || 0, c = Number(h.conflicting) || 0;
  if (!n) return { text: "\u2013", rank: 0, title: "No repeated parameter name." };
  return { text: `${n}${c ? ` (${c} conflicting)` : ""}`, rank: n * 1000 + c,
    title: `${n} requests repeated a parameter name (${c} with conflicting values; up to ${Number(h.max_repeat) || 0} times)${arr(h.names).length ? `: ${arr(h.names).join(", ")}` : ""}. Repeated parameter names (common in multi-select forms; can also be HTTP parameter pollution). Names only, no values.` };
}

/** Per address, the most header sets one of its sessions sent (results[].traffic.hs), or null
 * when no session of the run logged headers. Cached per report object. */
const HS_CACHE = new WeakMap();
export function headerSetsByIp(r) {
  if (!r || typeof r !== "object") return new Map();
  let m = HS_CACHE.get(r);
  if (m) return m;
  m = new Map();
  for (const x of arr(r.results)) {
    const t = x?.traffic;
    if (!isObj(t) || typeof x.entity !== "string" || !x.entity.startsWith("ip:")) continue;
    const ip = x.entity.slice(3).split("|", 1)[0];
    const hs = Number(t.hs) || 0;
    m.set(ip, Math.max(m.get(ip) || 0, hs));
  }
  HS_CACHE.set(r, m);
  return m;
}
/** The Threat IPs Header set cell: {text, title, rank} */
export function headerSetCell(r, ip) {
  const t = trafficBlock(r);
  if (!t) return null;
  const hd = isObj(t.headers) ? t.headers : {};
  const logged = isObj(hd.logged) && Object.keys(hd.logged).length > 0;
  const n = headerSetsByIp(r).get(ip) || 0;
  if (!logged || !n) {
    return { text: "not logged", rank: -1, missing: true,
      title: "No header names were logged for this address: Front Door and Application Gateway do not log request headers; API Management logs them only where its diagnostic settings list them." };
  }
  const nov = arr(hd.missing).includes("older_baseline") ? " Novelty against the baseline is not available in this version (the baseline holds no header sets)." : "";
  return { text: `${n} set${n === 1 ? "" : "s"}`, rank: n,
    title: `Up to ${n} distinct request-header name sets in one session. Rare sets are counted for the whole site (Overview, Traffic features).${nov} Names only, no values.` };
}

/** The session panel's Traffic block: {ua, hpp, headers, pv} from features.traffic (anomalies)
 * or the compact results[].traffic; null when the session has neither. */
export function sessionTraffic(d) {
  const full = isObj(d?.features?.traffic) ? d.features.traffic : null;
  const pv = d?.classification?.execution?.react?.payload || null;
  if (full && isObj(full.ua)) return { full: true, ua: full.ua, hpp: full.hpp || null, headers: full.headers || null, pv: isObj(pv) ? pv : null, missing: arr(full.missing) };
  const c = isObj(d?.traffic) ? d.traffic : null;
  if (c && Array.isArray(c.ua)) {
    return { full: false, ua: { distinct: c.ua[0], state: c.ua[1] }, hpp: Array.isArray(c.hpp) ? { requests: c.hpp[0], conflicting: c.hpp[1] } : null,
      headers: { sets: new Array(Number(c.hs) || 0).fill(""), missing: [] }, pvState: typeof c.pv === "string" ? c.pv : null, pv: isObj(pv) ? pv : null, missing: [] };
  }
  if (full) return { full: true, ua: null, hpp: null, headers: null, pv: isObj(pv) ? pv : null, missing: arr(full.missing) };
  return null;
}
