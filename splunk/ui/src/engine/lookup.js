// Search over one report (splunk/DESIGN.md 22.8): "what do we know about this address?". Pure
// and synchronous over the report JSON, so the engine worker (the `lookup` method over its runs)
// and the page's ReportModel (imported Python reports, the Pages demo) give the same answer.
//
//   parseQuery(text) -> {kind: "entity" | "ip" | "cidr" | "text" | null, cidrs, entity, text, error}
//   lookupReport(report, {query, offset, limit, sort}, {raw, netPrefix}) -> the result of 22.8
//
// Every session of the run is searched when the report has detail rows (`results`); otherwise
// only the anomalies (`coverage: "anomalies"`). Sorts end with the session id.

import { parseTargets, splitItems, SEARCH_MIN_PREFIX } from "./target.js";
import { parseIp, parseNet, subnetOf } from "./net.js";
import { cmpStr, pyStrip } from "./pystr.js";
import { targetTerms } from "../ingest/spl.js";

const ENTITY_RE = /^(ip|net|key|user|origin):\S+$/;
const IPISH_RE = /^[0-9A-Fa-f.:/,\s]+$/;
const isHost = (c) => (c.includes(":") ? c.endsWith("/128") : c.endsWith("/32"));
const num = (x) => (typeof x === "number" && Number.isFinite(x) ? x : null);
const VERDICT_RANK = { likely_malicious: 3, suspicious: 2, benign: 1 };
const SCOPE_RANK = { entity: 0, ip: 0, cidr: 0, text: 0, net: 1 };
export const LOOKUP_MAX_LIMIT = 5000;
export const LOOKUP_SORT_KEYS = ["start", "end", "requests", "nn_score", "risk", "verdict", "entity", "scope", "anomaly", "attack", "exec"];
const TIER_RANK = { none: 0, low: 1, medium: 2, high: 3 };

/** The kind of a search text (22.8). `error` is a 22.2 error code ("empty", "chars", ...). */
export function parseQuery(text) {
  const t = pyStrip(String(text ?? ""));
  const out = { kind: null, cidrs: [], entity: null, text: t, error: null };
  if (!t) return { ...out, error: "empty" };
  if (ENTITY_RE.test(t)) {
    out.kind = "entity";
    out.entity = t;
    if (t.startsWith("ip:")) {
      const r = parseTargets([t.slice(3).split("|", 1)[0]], SEARCH_MIN_PREFIX);
      if (!r.errors.length) out.cidrs = r.cidrs;
    }
    return out;
  }
  const r = parseTargets(splitItems(t), SEARCH_MIN_PREFIX);
  if (!r.errors.length && r.cidrs.length) {
    const single = r.cidrs.length === 1 && isHost(r.cidrs[0]);
    return { ...out, kind: single ? "ip" : "cidr", cidrs: r.cidrs };
  }
  const looksIp = IPISH_RE.test(t) && /[.:]/.test(t) && /^[0-9A-Fa-f]*[0-9.:]/.test(t);
  if (!looksIp && [...t].length >= 3) return { ...out, kind: "text" };
  return { ...out, error: r.errors.length ? r.errors[0].code : "address" };
}

const insideOrOverlap = (a, b) => a.v === b.v && (a.p <= b.p
  ? (a.v === 4 ? ((b.n & a.mask) >>> 0) === a.n : (b.n & a.mask) === a.n)
  : (a.v === 4 ? ((a.n & b.mask) >>> 0) === b.n : (a.n & b.mask) === b.n));

const inNet = (ip, net) => ip.v === net.v &&
  (ip.v === 4 ? ((ip.n & net.mask) >>> 0) === net.n : (ip.n & net.mask) === net.n);

function edgeSum(edges, key) {
  let s = 0;
  for (const e of edges || []) s += Number(e[key]) || 0;
  return s;
}

function isoEpoch(s) {
  const t = Date.parse(String(s));
  return Number.isFinite(t) ? Math.floor(t / 1000) : null;
}

/** One row per session: the anomaly wins over the result of the same session */
function sessionRows(report) {
  const by = new Map();
  const results = Array.isArray(report.results) ? report.results : [];
  for (const x of results) if (x && typeof x.session_id === "string") by.set(x.session_id, { res: x, an: null });
  for (const a of report.anomalies || []) {
    if (!a || typeof a.session_id !== "string") continue;
    const e = by.get(a.session_id);
    if (e) e.an = a; else by.set(a.session_id, { res: null, an: a });
  }
  const rows = [];
  for (const [sid, { res, an }] of by) {
    const x = an || res;
    const mp = an?.matched_patterns || res?.matched_patterns || [];
    rows.push({
      session_id: sid, entity: String(x.entity ?? ""), display: String(x.display ?? ""), kind: String(x.kind ?? ""),
      start: num(x.start) ?? 0, end: num(x.end) ?? num(x.start) ?? 0,
      requests: num(an?.requests) ?? edgeSum(x.edges, "requests"),
      types: Array.isArray(x.types) ? [...x.types] : [], anomaly: !!an, nn_score: num(x.nn_score),
      verdict: an?.analysis?.verdict || null,
      risk: an?.analysis ? num(an.analysis.risk_score) ?? 0 : null,
      pattern: mp[0]?.id || null,
      campaign: x.campaign?.id ?? (typeof x.campaign === "string" ? x.campaign : null),
      archetype: x.archetype?.id || null,
      signals: (an?.signals || res?.signals || []).map((s) => (typeof s === "string" ? s : s?.kind)).filter(Boolean),
      related: Array.isArray(an?.related) ? an.related : [],
      neighbours: res?.neighbours?.other_entities || [],
      hosts: [...new Set([...(res?.edges || []), ...(an?.edges || [])].map((e) => e?.host).filter((h) => typeof h === "string"))],
      cls: clsOf(an?.classification, res?.cls), statement: an?.classification?.statement || null,
    });
  }
  return { rows, coverage: results.length ? "results" : "anomalies" };
}

const AI_OF = { u: "unconfirmed", s: "suspected", c: "confirmed" };
const CONF_OF = { l: "low", m: "medium", h: "high" };
/** The two-axis cell of a session (DESIGN.md 13.14): {p, conf, tier, basis, outcome, ai}, or null
 * for a report without classification. The anomaly's full classification wins over results[].cls. */
export function clsOf(cl, cls) {
  if (cl && cl.execution && cl.attack) {
    const p = cl.execution.primary || null;
    const lab = (cl.execution.labels || []).find((l) => l.label === p);
    return { p, conf: lab?.confidence || null, tier: cl.attack.tier || null, basis: cl.attack.basis || null,
      outcome: cl.attack.outcome || null, ai: cl.execution.ai || null };
  }
  if (cls && cls.p) {
    const l = (cls.l || []).find((x) => x.startsWith(`${cls.p}:`));
    return { p: cls.p, conf: l ? CONF_OF[l.split(":")[1]] || null : null, tier: cls.a || null, basis: cls.ab === "a" ? "analyst" : cls.ab === "s" ? "signals" : null,
      outcome: cls.o || null, ai: AI_OF[cls.ai] || null };
  }
  return null;
}

function comparator(key, dir) {
  const k = LOOKUP_SORT_KEYS.includes(key) ? key : "start";
  const get = {
    start: (x) => x.start, end: (x) => x.end, requests: (x) => x.requests,
    nn_score: (x) => (x.nn_score === null ? 2 : x.nn_score), risk: (x) => (x.risk === null ? -1 : x.risk),
    verdict: (x) => VERDICT_RANK[x.verdict] || 0, entity: (x) => x.entity, scope: (x) => SCOPE_RANK[x.scope] ?? 2,
    anomaly: (x) => (x.anomaly ? 1 : 0), attack: (x) => TIER_RANK[x.cls?.tier] ?? -1, exec: (x) => x.cls?.p || "",
  }[k];
  const sgn = dir === "desc" ? -1 : 1;
  return (a, b) => {
    const va = get(a), vb = get(b);
    const c = typeof va === "string" ? cmpStr(va, vb) : va - vb;
    return (c ? sgn * c : 0) || cmpStr(a.session_id, b.session_id);
  };
}

const empty = (query, q, report, coverage) => ({
  query, kind: q.kind, cidrs: q.cidrs, net: null, error: q.error, coverage,
  sessions: { total: 0, offset: 0, columns: columnsOf([]) }, entities: [], verdicts: {}, signals: [], patterns: [],
  campaigns: [], neighbours: [], related: [], window: report.window || null, raw: null, graph: [],
  target: report.target || null,
});

function columnsOf(page) {
  const col = (k) => page.map((x) => x[k]);
  return { session_id: col("session_id"), entity: col("entity"), display: col("display"), kind: col("kind"),
    scope: col("scope"), start: col("start"), end: col("end"), requests: col("requests"), types: col("types"),
    anomaly: col("anomaly"), nn_score: col("nn_score"), verdict: col("verdict"), risk: col("risk"),
    pattern: col("pattern"), campaign: col("campaign"), archetype: col("archetype"), cls: col("cls"), statement: col("statement") };
}

/**
 * Search a report for an IP, a range, an entity or a text (22.8).
 *   opts: {query, offset = 0, limit = 200, sort = {key: "start", dir: "asc"}}
 *   ctx: {raw: true (false in the demo: no Splunk to open), netPrefix: {v4: 24, v6: 64},
 *         rows: precomputed sessionRows (ReportModel may cache them)}
 */
export function lookupReport(report, { query = "", offset = 0, limit = 200, sort = { key: "start", dir: "asc" }, hosts = null } = {},
  { raw = true, netPrefix = null, rows = null } = {}) {
  if (!report || typeof report !== "object") throw new Error("lookup: no report");
  const q = parseQuery(query);
  const sr = rows || sessionRows(report);
  if (q.error) return empty(query, q, report, sr.coverage);
  const v4 = netPrefix?.v4 ?? 24, v6 = netPrefix?.v6 ?? 64;
  const nets = q.cidrs.map(parseNet);
  let net = null, netObj = null;
  if (q.cidrs.length === 1 && isHost(q.cidrs[0])) {
    const ip = q.cidrs[0].split("/")[0];
    net = subnetOf(ip, v4, v6);
    netObj = parseNet(net);
  }
  const lowered = q.kind === "text" ? q.text.toLowerCase() : null;
  // the Assets view's host filter (DESIGN.md 27): only sessions with an edge on a listed host
  const hostSet = Array.isArray(hosts) && hosts.length ? new Set(hosts.map(String)) : null;
  const matched = [];
  for (const x of sr.rows) {
    if (hostSet && !x.hosts.some((h) => hostSet.has(h))) continue;
    let scope = null;
    if (q.kind === "entity" && (x.entity === q.entity || x.entity.startsWith(q.entity + "|"))) scope = "entity";
    else if (q.kind === "text") {
      if (x.entity.toLowerCase().includes(lowered) || x.display.toLowerCase().includes(lowered)) scope = "text";
    }
    if (scope === null && nets.length) {
      if (x.kind === "ip" && x.entity.startsWith("ip:")) {
        const a = parseIp(x.entity.slice(3).split("|", 1)[0]);
        if (a && nets.some((n) => inNet(a, n))) scope = q.kind === "entity" ? "ip" : q.kind;
        else if (a && netObj && inNet(a, netObj)) scope = "net";
      } else if (x.kind === "net" && x.entity.startsWith("net:")) {
        const n = parseNet(x.entity.slice(4));
        if (n && nets.some((c) => insideOrOverlap(c, n))) scope = "net";
      }
    }
    if (scope !== null) matched.push({ ...x, scope });
  }
  const all = [...matched].sort(comparator(sort?.key, sort?.dir));
  const lim = Math.max(0, Math.min(Number(limit) || 0, LOOKUP_MAX_LIMIT));
  const off = Math.max(0, Number(offset) || 0);
  const page = all.slice(off, off + lim);

  const ents = new Map();
  for (const x of matched) {
    let e = ents.get(x.entity);
    if (!e) ents.set(x.entity, e = { entity: x.entity, display: x.display, kind: x.kind, scope: x.scope, sessions: 0,
      anomalies: 0, requests: 0, max_risk: null, first: x.start, last: x.end });
    e.sessions++;
    if (x.anomaly) e.anomalies++;
    e.requests += x.requests || 0;
    if (x.risk !== null) e.max_risk = Math.max(e.max_risk ?? 0, x.risk);
    e.first = Math.min(e.first, x.start);
    e.last = Math.max(e.last, x.end);
  }
  const entities = [...ents.values()].sort((a, b) => (SCOPE_RANK[a.scope] ?? 2) - (SCOPE_RANK[b.scope] ?? 2)
    || (b.anomalies - a.anomalies) || cmpStr(a.entity, b.entity));

  const verdicts = {};
  const sig = new Map(), pat = new Map(), camp = new Map();
  const related = new Set();
  const neigh = [];
  const own = new Set(matched.map((x) => x.session_id));
  for (const x of matched) {
    if (x.verdict) verdicts[x.verdict] = (verdicts[x.verdict] || 0) + 1;
    for (const k of new Set(x.signals)) sig.set(k, (sig.get(k) || 0) + 1);
    if (x.pattern) pat.set(x.pattern, (pat.get(x.pattern) || 0) + 1);
    if (x.campaign) camp.set(x.campaign, (camp.get(x.campaign) || 0) + 1);
    for (const r of x.related) if (!own.has(r)) related.add(r);
    for (const n of x.neighbours) {
      if (n && typeof n.session_id === "string" && n.entity !== x.entity) {
        neigh.push({ session_id: n.session_id, entity: n.entity, score: n.score, from: x.session_id });
      }
    }
  }
  const counted = (m, key) => [...m].map(([k, n]) => ({ [key]: k, sessions: n }))
    .sort((a, b) => (b.sessions - a.sessions) || cmpStr(a[key], b[key]));
  const campInfo = new Map((report.campaigns || []).map((c) => [c.id, c]));
  const campaigns = counted(camp, "id").map((c) => {
    const info = campInfo.get(c.id) || {};
    return { id: c.id, sessions: c.sessions, full_chain: !!info.kill_chain?.full_chain, status: info.status || null,
      kill_chain: info.kill_chain || null };
  });
  neigh.sort((a, b) => (b.score - a.score) || cmpStr(a.session_id, b.session_id) || cmpStr(a.from, b.from));
  const seenN = new Set(), neighbours = [];
  for (const n of neigh) {
    if (seenN.has(n.session_id)) continue;
    seenN.add(n.session_id);
    neighbours.push(n);
    if (neighbours.length >= 10) break;
  }

  let rawOut = null;
  const win = report.window || null;
  if (raw && q.cidrs.length && win) {
    const terms = targetTerms(q.cidrs);
    const a = isoEpoch(win.start), b = isoEpoch(win.end);
    if (terms && a !== null && b !== null) rawOut = { spl: "`webprint_base` " + terms, earliest: a - 3600, latest: b + 3600 };
  }
  const graph = entities.filter((e) => e.scope !== "net" || e.kind === "net").slice(0, 20)
    .map((e) => ({ scope: "entity", entity: e.entity }));

  return {
    query, kind: q.kind, cidrs: q.cidrs, net, error: null, coverage: sr.coverage, hosts: hostSet ? [...hostSet].sort(cmpStr) : null,
    sessions: { total: all.length, offset: off, columns: columnsOf(page) },
    entities, verdicts, signals: counted(sig, "kind"), patterns: counted(pat, "id"), campaigns, neighbours,
    related: [...related].sort(cmpStr), window: win, raw: rawOut, graph, target: report.target || null,
  };
}

export { sessionRows as lookupRows };
