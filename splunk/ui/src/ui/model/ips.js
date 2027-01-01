// The Threat IPs view model (splunk/DESIGN.md 23.10) over `report.ips`: the paged, sorted and
// filtered top-IP rows, the summary the tab draws, and one address's row for Investigate. Pure
// and deterministic (sorts end with the address in code-point order), so the engine worker and
// the page's ReportModel answer the same. A report from before Threat IPs has no `ips`: every
// function answers `available: false` / empty instead of throwing.

import { patternInfo, cisaCategory, stageLabel, tlNotes } from "../labels.js";
import { cisaWant, cisaRank, cisaIpIndicators } from "./cisa.js";
import { ctxWant, ctxSortKey, ctxOf, ctxSummary } from "./context.js";
import { strictIp, stepFor, allowedSteps, fromEngine, fromSessions, outcomeByBucket, rebin, thinOf, TL_CAPS, DENSE_COLS,
  EXEC_BITS, TIERS } from "./timeline.js";
import { hasAllowlist, markOf, alMode, alPasses, allowlistInfo } from "./allowlist.js";
import { hifiOf, aiConfOf } from "./hifi.js";
import { uaCell, hppCell, headerSetCell, trafficBlock } from "./traffic.js";

const cmpStr = (a, b) => (a < b ? -1 : a > b ? 1 : 0);
const num = (x) => (typeof x === "number" && Number.isFinite(x) ? x : null);
const VERDICT_RANK = { likely_malicious: 3, suspicious: 2, benign: 1 };
// a null baseline (not compared: a targeted run without a baseline, splunk/DESIGN.md 22.12) ranks 0
export const BASELINE_RANK = { new: 3, new_in_known_net: 2, returning: 1 };
export const IPS_SORT_KEYS = ["risk", "ip", "verdict", "requests", "days", "baseline", "assets", "types", "ttb", "bytes", "first_seen", "cisa", "es", "aifid", "hifi",
  "ua", "hpp", "hset", "artex"];
export const IPS_FILTERS = ["all", "anomalous", "malicious", "new", "sab", "direct", "cisa", "hifi", "ua_rotation", "artex"];
const ARTEX_RANK = { strong: 3, lead: 2, medium: 2, low: 1 };
/** The ARTEX marks sort value: the best confidence, then workers and name classes; -1 without marks */
const artexRank = (x) => (x.artex && typeof x.artex === "object"
  ? (x.artex.allowlisted ? 0 : ARTEX_RANK[x.artex.best] || 0) * 10000 + (x.artex.workers?.length || 0) * 100 + (x.artex.names?.length || 0) : -1);
const MAX_PAGE = 5000;

/** The `ips` block of a report, or null when it has none (an older report). */
export const ipsBlock = (r) => (r && r.ips && typeof r.ips === "object" && Array.isArray(r.ips.rows) ? r.ips : null);

const firstMitre = (row) => {
  for (const a of row.attacks || []) if (a.mitre?.length) return a.mitre[0];
  return null;
};

/** The text a row matches in the free-text filter: address, net, pattern ids and names, MITRE ids,
 * hosts, campaign ids, devices, resource names. */
function haystack(row) {
  const parts = [row.ip, row.net];
  for (const a of row.attacks || []) { parts.push(a.id, patternInfo(a.id).name); }
  parts.push(...(row.mitre || []), ...(row.campaigns || []), ...(row.devices || []));
  const as = row.assets || {};
  parts.push(...(as.hosts || []), ...(as.apim_apis || []), ...(as.app_sites || []), ...(as.origins || []));
  for (const x of row.resources || []) parts.push(x.name || "", x.resource_group || "");
  // ARTEX marks (design 0.1.7): the worker IDs and name classes, so "i314" or "artx_" finds the row
  if (row.artex && typeof row.artex === "object") parts.push(...(row.artex.workers || []), ...(row.artex.names || []));
  if (row.cisa) {
    parts.push("cisa", ...(row.cisa.ids || []));
    for (const k of Object.keys(row.cisa.categories || {})) parts.push(k, cisaCategory(k));
  }
  return parts.filter(Boolean).join("\n").toLowerCase();
}

const AI_RANK = { unconfirmed: 0, suspected: 1, confirmed: 2 };
/** The AI fidelity sort value: the AI state, then the number of fired reaction sub-signals; -1 without the block */
const aifidRank = (x) => {
  const rx = x.classify?.react;
  if (!rx || typeof rx !== "object") return -1;
  const n = ["think", "rephrase", "follow"].filter((k) => (rx.fired?.[k] || 0) > 0).length;
  return (AI_RANK[x.classify.ai] ?? 0) * 10 + n;
};
const EXEC_RANK = { unknown: 0, interactive: 1, mixed: 2, scripted: 3, adaptive: 4, ai_suspected: 5, ai_confirmed: 6 };
const SORT_VAL = {
  risk: (x) => (num(x.max_risk) ?? -1), ip: (x) => x.ip, verdict: (x) => VERDICT_RANK[x.verdict] || 0,
  requests: (x) => x.requests || 0, days: (x) => x.days_seen || 0, baseline: (x) => BASELINE_RANK[x.baseline] || 0,
  assets: (x) => x.assets?.n_hosts || 0, types: (x) => x.attacks?.[0]?.id || "",
  // never blocked sorts after any time; no anomaly (no time at all) after that
  ttb: (x) => (num(x.time_to_block_s) ?? (x.anomalies ? 1e15 : 2e15)), bytes: (x) => x.bytes_out || 0,
  first_seen: (x) => x.first_seen || 0, cisa: (x) => cisaRank(x.cisa),
  // two-axis rollup (IPS v3): execution primary by strength, accounts targeted, 24 h peak
  exec: (x) => EXEC_RANK[x.classify?.primary] ?? -1, accounts: (x) => x.classify?.accounts_targeted ?? -1,
  r24h: (x) => x.classify?.r24h_max ?? -1, resumed: (x) => x.classify?.resumed ?? -1,
  // the ES context key (open, notables, threat matches, risk): only when the user sorts by it (UX4)
  es: (x) => ctxSortKey(x),
  // the AI fidelity column (DESIGN.md 30): state, then fired reaction sub-signals; the Why column: family count
  aifid: aifidRank, hifi: (x) => x.hifi?.families?.length ?? 0,
  // traffic features and ARTEX marks (design 0.1.7 section 14): descriptive columns
  ua: (x) => uaCell(x)?.rank ?? -1, hpp: (x) => hppCell(x)?.rank ?? -1, hset: (x) => x.hs_cell?.rank ?? -2, artex: artexRank,
};

const cmpVal = (a, b) => {
  if (Array.isArray(a)) { for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return a[i] - b[i]; return 0; }
  return typeof a === "string" ? cmpStr(a, b) : a - b;
};

/** Does a row touch the subscription / resource group filter? */
const inScope = (row, sub, rg) => !sub && !rg ? true
  : (row.resources || []).some((r) => (!sub || r.subscription === sub) && (!rg || r.resource_group === rg));
/** Does a row engage one resource (the Assets view's filter: a resource id, and for a virtual
 * WAF row its Front Door profile with blocked requests)? */
const onResource = (row, id, blocked) => (row.resources || []).some((r) => r.id === id && (!blocked || (r.blocked || 0) > 0));
/** The addresses whose Threat IPs `resources` list was cut (resources_more > 0) that engaged the
 * report.assets row `ri` (report.assets.ip_rows), or null. */
function cutRowsOn(r, ri) {
  const m = r?.assets?.ip_rows;
  if (!Number.isInteger(ri) || !m || typeof m !== "object") return null;
  const out = new Set();
  for (const [a, rs] of Object.entries(m)) if (Array.isArray(rs) && rs.includes(ri)) out.add(a);
  return out;
}

/**
 * The top-IP rows: {filter, cisa, q, attack, subscription, resource_group, sort: {key, dir}, offset, limit}
 * -> {available, total, offset, rows, rowsTotal, rowsKept, other}. `resource` (an Azure resource id,
 * with `resource_blocked` for the Assets view's virtual WAF rows) keeps the rows that engaged it;
 * `resource_row` (its report.assets row) also keeps the addresses whose `resources` list was cut
 * at 16 but that engaged it (report.assets.ip_rows). `ip` keeps exactly one address. `cisa` ("any" | "strong" |
 * "medium" | "weak" | "attributed" | "shared_egress" | "claimed") narrows the rows to addresses
 * with a CISA rule hit (design 11.7); filter "cisa" is the same as cisa "any".
 */
export function ipsPage(r, { filter = "all", cisa = null, q = "", attack = null, subscription = null, resource_group = null,
  resource = null, resource_blocked = false, resource_row = null, ip = null, es = null, es_src = false, es_hide_ti_only = true,
  allowlisted = "hide", sort = { key: "risk", dir: "desc" }, offset = 0, limit = 200 } = {}, hifiOpts = null) {
  const ips = ipsBlock(r);
  if (!ips) return { available: false, total: 0, offset: 0, rows: [], rowsTotal: 0, rowsKept: 0, other: null };
  const text = String(q || "").trim().toLowerCase();
  const cut = resource ? cutRowsOn(r, resource_row) : null;
  const context = es && es !== "any" ? ctxOf(r) : null;
  const esOpt = { srcOnly: !!es_src, hideTiOnly: es_hide_ti_only !== false, context };
  // the High-fidelity preset (DESIGN.md 30): the selection over every row with the allow-listed
  // ones kept ("show"); the allow-list mode below hides the suppressed ones as in every filter
  const hf = filter === "hifi" ? hifiOf(r, { ...(hifiOpts || {}), allowlisted: "show" }) : null;
  const want = {
    all: () => true, anomalous: (x) => x.anomalies > 0, malicious: (x) => x.verdict === "likely_malicious",
    new: (x) => x.baseline === "new", sab: (x) => (x.success_after_block || 0) > 0, direct: (x) => !!x.direct_to_origin,
    cisa: (x) => x.cisa != null, hifi: (x) => hf.byIp.has(x.ip),
    ua_rotation: (x) => !!uaCell(x)?.rotating, artex: (x) => !!(x.artex && typeof x.artex === "object"),
  }[filter] || (() => true);
  let rows = ips.rows.filter((x) => x && typeof x.ip === "string" && want(x)
    && (!cisa || cisaWant(x.cisa, cisa))
    && (!attack || (x.attacks || []).some((a) => a.id === attack))
    && inScope(x, subscription, resource_group)
    && (!ip || x.ip === ip)
    && (!resource || onResource(x, resource, !!resource_blocked) || (cut !== null && cut.has(x.ip)))
    && (!context || ctxWant(x, es, esOpt))
    && (!text || haystack(x).includes(text)));
  // the IP allow-list (DESIGN.md 29): suppressed rows (marked, with anomalies, no conflict) are
  // hidden by default; shown again by the toggle they sort last, whatever the column (R17)
  const alm = alMode(r, allowlisted);
  const al = hasAllowlist(r);
  if (al) rows = rows.filter((x) => alPasses(markOf(x, { row: true }), alm));
  if (trafficBlock(r)) rows = rows.map((x) => ({ ...x, hs_cell: headerSetCell(r, x.ip) }));
  if (hf) rows = rows.map((x) => { const h = hf.byIp.get(x.ip); return { ...x, hifi: { families: h.families, reasons: h.reasons, notes: h.notes, blocklist: h.blocklist } }; });
  const key = Object.hasOwn(SORT_VAL, sort?.key) ? sort.key : "risk";
  const val = SORT_VAL[key];
  const sign = sort?.dir === "asc" ? 1 : -1;
  const sup = (x) => (al && markOf(x, { row: true }) === "suppressed" ? 1 : 0);
  rows = rows.map((x) => [val(x), x]).sort((a, b) => {
    const s0 = sup(a[1]) - sup(b[1]);
    if (s0) return s0;
    const c = cmpVal(a[0], b[0]);
    if (c) return sign * c;
    // ties: more requests first, then the address
    return (b[1].requests || 0) - (a[1].requests || 0) || cmpStr(a[1].ip, b[1].ip);
  }).map((p) => p[1]);
  const o = Math.max(0, offset | 0);
  let page = rows.slice(o, o + Math.max(0, Math.min(limit, MAX_PAGE)));
  // the ES column's title lists the address's top rules: its report.context.ips entry rides along
  const cx = ctxOf(r);
  if (cx && cx.ips && typeof cx.ips === "object") page = page.map((x) => (x.ctx && cx.ips[x.ip] ? { ...x, ctx_ips: cx.ips[x.ip] } : x));
  // the AI fidelity cell's confidence word of a suspected (or recorded) address
  const conf = page.some((x) => x.classify?.ai === "suspected" || x.classify?.ai === "confirmed") ? aiConfOf(r) : null;
  if (conf) page = page.map((x) => (conf.has(x.ip) && x.classify?.ai !== "unconfirmed" ? { ...x, ai_conf: conf.get(x.ip) } : x));
  return { available: true, total: rows.length, offset: o, rows: page,
    rowsTotal: ips.rows_total ?? null, rowsKept: ips.rows_kept ?? ips.rows.length, other: ips.other || null };
}

/** Bucket index (bisect_right) of a value among edges. */
const bisect = (edges, v) => { let i = 0; while (i < edges.length && v >= edges[i]) i++; return i; };

/** Everything the tab draws but the table: the report block without rows, plus splits from the rows. */
export function ipsSummary(r) {
  const ips = ipsBlock(r);
  const target = r?.target && typeof r.target === "object" ? r.target : null;
  if (!ips) return { available: false, target };
  const rows = ips.rows;
  // suppressed allow-listed rows keep their verdict but leave the malicious splits (R17)
  const al = hasAllowlist(r);
  const mal = rows.filter((x) => x.verdict === "likely_malicious" && !(al && markOf(x, { row: true }) === "suppressed"));
  const edges = ips.hist?.duration_edges_s || [60, 600, 3600, 14400, 86400];
  const durMal = new Array(edges.length + 1).fill(0);
  for (const x of mal) durMal[bisect(edges, num(x.duration_s) ?? 0)]++;
  const split = (key, vals) => Object.fromEntries(vals.map((v) => [v, mal.filter((x) => x[key] === v).length]));
  const subs = new Map(), rgs = new Map();
  for (const x of ips.totals?.resources?.subscriptions || []) if (x.subscription) subs.set(x.subscription, x.requests || 0);
  for (const x of ips.totals?.resources?.resource_groups || []) if (x.resource_group) rgs.set(`${x.subscription || ""}|${x.resource_group}`, x);
  const topMitre = {};
  for (const a of ips.attack_types || []) topMitre[a.id] = a.mitre?.[0] || null;
  const compared = !(ips.totals && "baseline" in ips.totals && ips.totals.baseline === null);
  return {
    available: true, version: ips.version, unit: ips.unit, t0: ips.t0, buckets: ips.buckets, data: ips.data || {}, caps: ips.caps || {},
    rowsTotal: ips.rows_total ?? null, rowsKept: ips.rows_kept ?? rows.length, totals: ips.totals || {}, series: ips.series || {},
    compare: ips.compare || null, hist: ips.hist || null, other: ips.other || null, attack_types: ips.attack_types || [],
    assets: ips.assets || [], mitre: ips.mitre || {}, geo: ips.geo || null, resources: ips.totals?.resources || null,
    target, enrichment: r.enrichment ?? null, window: r.window || null,
    malicious: { rows: mal.length, duration: durMal, aggressiveness: split("aggressiveness", ["spray", "focused"]),
      baseline: compared ? split("baseline", ["returning", "new_in_known_net", "new"]) : null },
    // false: seen-before was not compared (no baseline); a missing totals.baseline in an older
    // report is not this case
    compared,
    subscriptions: [...subs.keys()],
    resourceGroups: [...rgs.values()].map((x) => ({ subscription: x.subscription || null, resource_group: x.resource_group })),
    topMitre,
    // CISA rule hits (11.6): null when the run did not evaluate them (CISA off, an older report)
    cisa: ips.totals?.cisa ?? null,
    cisaStatus: r.cisa && typeof r.cisa === "object" ? r.cisa.status ?? null : null,
    // Splunk context (design ctx 11.1): null without report.context
    context: ctxOf(r) ? ctxSummary(r) : null,
    // reaction to failures per address (IPS v5): the AI fidelity column; false in an older report
    react: rows.some((x) => x?.classify?.react && typeof x.classify.react === "object"),
    // traffic features and ARTEX marks per address (IPS v6); false in an older report
    traffic: !!trafficBlock(r) && rows.some((x) => x?.traffic && typeof x.traffic === "object"),
    artex: rows.some((x) => x?.artex && typeof x.artex === "object"),
    artexBlock: !!(r?.artex && typeof r.artex === "object"),
    // the IP allow-list: only with an applied list (the summary of a report without one is unchanged)
    ...(al ? { allowlist: allowlistInfo(r) } : {}),
  };
}

/** One address's row: {available, row | null, reason: "listed" | "not_listed" | "absent" | "no_ips", other, thin} */
export function ipRow(r, { ip = "" } = {}) {
  const ips = ipsBlock(r);
  if (!ips) return { available: false, row: null, reason: "no_ips" };
  const a = String(ip || "").trim().toLowerCase();
  const row = ips.rows.find((x) => x.ip.toLowerCase() === a) || null;
  if (row) return { available: true, row, reason: "listed", data: ips.data || {} };
  // seen in the run? (a session of the address in the detail rows or the anomalies)
  const ent = `ip:${a}`;
  const seen = [...(Array.isArray(r.results) ? r.results : []), ...(r.anomalies || [])]
    .some((x) => typeof x?.entity === "string" && (x.entity.toLowerCase() === ent || x.entity.toLowerCase().startsWith(`${ent}|`)));
  return { available: true, row: null, reason: seen ? "not_listed" : "absent", other: ips.other || null, data: ips.data || {},
    thin: ips.totals?.thin_ips ?? 0, caps: ips.caps || {}, cisa: cisaIpIndicators(r, a) };
}

/** The kept rows of several addresses (the cidr form of the Metrics card), in table order. */
export function ipRows(r, { ips: list = [] } = {}) {
  const ips = ipsBlock(r);
  if (!ips) return { available: false, rows: [] };
  const want = new Set((list || []).map((x) => String(x).toLowerCase()));
  return { available: true, rows: ips.rows.filter((x) => want.has(x.ip.toLowerCase())) };
}

export { firstMitre };

// ------------------------------------------------------------------ per-IP time lapse (time lapse design 1.2.2)

const EDGES_REPORTED = 25;                 // engine.EDGES_REPORTED: a session row lists at most 25 edges
const OUTCOME_KINDS = new Set(["attempted", "indicated", "confirmed"]);
const STATUS_KEYS = [["2xx", "s2xx"], ["3xx", "s3xx"], ["4xx", "s4xx"], ["5xx", "s5xx"], ["0", "s_none"], ["none", "s_none"]];

/** address (lower case) -> indices of the model rows of its ip: sessions (entity "ip:<a>" or "ip:<a>|..."); net: copies excluded */
export function ipRowsIndex(rows) {
  const m = new Map();
  for (let i = 0; i < rows.length; i++) {
    const x = rows[i];
    if (x.kind !== "ip" || !x.entity.startsWith("ip:")) continue;
    const a = x.entity.slice(3).split("|", 1)[0].toLowerCase();
    let l = m.get(a);
    if (!l) m.set(a, l = []);
    l.push(i);
  }
  return m;
}

/** A session's numbers for the lower-bound fallback: status from features.status_classes, else its (at most 25) edges */
function sessionItem(x, e) {
  const src = e?.an || e?.res || {};
  const it = { start: x.start, end: x.end, requests: x.requests || 0, anomalous: !!x.anomaly, blocked: 0,
    s2xx: 0, s3xx: 0, s4xx: 0, s5xx: 0, s_none: 0, max_sev: 0, tier: null, exec: null, outcome: x.outcome || null, cut: false, analystTier: false };
  const edges = Array.isArray(src.edges) ? src.edges : [];
  for (const ed of edges) it.blocked += Number(ed.waf_blocked) || 0;
  const sc = src.features?.status_classes;
  if (sc && typeof sc === "object") {
    for (const [k, col] of STATUS_KEYS) it[col] += Number(sc[k]) || 0;
  } else {
    for (const ed of edges) { it.s2xx += Number(ed.s2xx) || 0; it.s3xx += Number(ed.s3xx) || 0; it.s4xx += Number(ed.s4xx) || 0; it.s5xx += Number(ed.s5xx) || 0; it.s_none += Number(ed.s0) || 0; }
  }
  if (edges.length >= EDGES_REPORTED) it.cut = true;
  for (const s of Array.isArray(src.signals) ? src.signals : []) if (s && typeof s === "object") it.max_sev = Math.max(it.max_sev, Number(s.severity) || 0);
  // the attack tier on the signals basis (the results row's cls); else the anomaly's, which can be the triage basis
  const cls = e?.res?.cls;
  if (cls && typeof cls.a === "string") it.tier = cls.a;
  else if (x.tier) { it.tier = x.tier; it.analystTier = x.basis !== "signals"; }
  it.exec = x.exec || (it.tier !== null ? "unknown" : null);
  return it;
}

/** The Assets cells of an address that is an Assets column: resource lanes with first / last times */
function assetLanes(r, ip) {
  const a = r?.assets;
  if (!a || typeof a !== "object" || !Array.isArray(a.rows)) return null;
  const cf = a.cols?.fields || [], kf = a.cells?.fields || [];
  const ki = cf.indexOf("kind"), kk = cf.indexOf("key");
  const col = (a.cols?.data || []).findIndex((v) => Array.isArray(v) && v[ki] === 0 && typeof v[kk] === "string" && v[kk].toLowerCase() === ip);
  if (col < 0) return null;
  const f = Object.fromEntries(kf.map((k, j) => [k, j]));
  const det = a.cells?.detail || [];
  const lanes = [];
  (a.cells?.data || []).forEach((v, i) => {
    if (!Array.isArray(v) || v[f.col] !== col) return;
    const row = a.rows[v[f.row]] || {};
    const d = det[i] || {};
    lanes.push({ name: String(row.name ?? row.key ?? ""), type: row.type ?? null, layer: row.layer ?? null, virtual: !!row.virtual,
      first: num(d.first), last: num(d.last), requests: v[f.requests] || 0, blocked: v[f.blocked] || 0, outcome: v[f.outcome] ?? 0 });
  });
  lanes.sort((x, y) => (x.first ?? Infinity) - (y.first ?? Infinity) || cmpStr(x.name, y.name));
  return lanes;
}

/** The markers of an address: its row's times, CISA, its campaigns' kill-chain events, ES notable rule times */
function markersOf(r, row, ip) {
  const out = [];
  const push = (t, kind, label, scope, detail = null) => { if (num(t) !== null && t > 0) out.push({ t, kind, label, scope, detail }); };
  if (row) {
    const fm = num(row.first_malicious);
    push(fm, "first_malicious", "First malicious request", "address");
    if (num(row.first_seen) !== null && num(row.time_to_detect_s) !== null) push(row.first_seen + row.time_to_detect_s, "detected", "Detected (first seen + time to detect)", "address");
    // time_to_block_s is measured from first_malicious (ipstats._row: fbs - fm), not from first_seen
    if (fm !== null && num(row.time_to_block_s) !== null) push(fm + row.time_to_block_s, "first_block", "First WAF block", "address");
    if (row.cisa && typeof row.cisa === "object") {
      push(row.cisa.first, "cisa_first", "CISA indicator first seen", "address");
      push(row.cisa.last, "cisa_last", "CISA indicator last seen", "address");
    }
    const camps = new Map((Array.isArray(r.campaigns) ? r.campaigns : []).filter((c) => c && typeof c.id === "string").map((c) => [c.id, c]));
    for (const id of Array.isArray(row.campaigns) ? row.campaigns : []) {
      for (const ev of camps.get(id)?.kill_chain?.events || []) {
        push(ev.ts, "killchain", `Campaign ${id}, stage ${stageLabel(ev.stage)} (campaign-level; may involve other addresses)`, "campaign", typeof ev.what === "string" ? ev.what : null);
      }
    }
  }
  const cx = ctxOf(r);
  const nb = cx?.ips && typeof cx.ips === "object" ? cx.ips[row?.ip ?? ip]?.notables : null;
  for (const q of Array.isArray(nb?.rules) ? nb.rules : []) {
    const title = String(q?.title || q?.rule || "notable");
    push(q?.first, "es_first", `ES notable first: ${title}`, "es");
    push(q?.last, "es_last", `ES notable last: ${title}`, "es");
    if (num(q?.event_time) !== null && q.event_time !== q.first && q.event_time !== q.last) push(q.event_time, "es_event", `ES notable event: ${title}`, "es");
  }
  out.sort((a, b) => a.t - b.t || cmpStr(a.kind, b.kind) || cmpStr(a.label, b.label));
  return out;
}

/**
 * One address's time lapse: {ip, step = null (the stored step)} ->
 * {available, ip, reason, source: "engine" | "sessions", basis, step, steps, t0, nb, window, compared, targeted,
 *  buckets: {i, started, active, ..., exec_mask, outcome, new_resources, notes}, lower_bound, thin, sessions,
 *  markers, markers_total, resources, coverage, notes}. At most 400 buckets, 2 000 sessions, 200 markers, 64 lanes.
 * `m` is the ReportModel (its rows, bySid and the lazy address index).
 */
export function ipTimeline(r, m, { ip = "", step = null } = {}) {
  const a = strictIp(String(ip ?? ""));
  if (!a) return { available: false, ip: null, reason: "invalid_ip" };
  const ips = ipsBlock(r);
  const low = a.toLowerCase();
  const row = ips ? ips.rows.find((x) => x && typeof x.ip === "string" && x.ip.toLowerCase() === low) || null : null;
  const idx = (m._ipRowsIdx ||= ipRowsIndex(m.rows)).get(low) || [];
  const reason = !ips ? "no_ips" : row ? "listed" : idx.length ? "not_listed" : "absent";
  const base = { ip: row ? row.ip : a, reason, window: r.window || null, targeted: !!(r.target && typeof r.target === "object"),
    compared: !(ips?.totals && "baseline" in ips.totals && ips.totals.baseline === null) };
  // the sessions lane: every session of the address (detail rows), else its flagged sessions
  const srows = idx.map((i) => m.rows[i]).sort((x, y) => x.start - y.start || cmpStr(x.sid, y.sid));
  const stored = row ? fromEngine(row, ips.timeline?.cols) : null;
  if (!stored && !srows.length) return { ...base, available: false };
  let d0, source;
  const items = stored ? null : srows.map((x) => sessionItem(x, m.bySid.get(x.sid)));
  if (stored) {
    source = "engine";
    d0 = stored;
    d0.outcome = outcomeByBucket(srows, d0.step, d0.t0, d0.nb);
  } else {
    source = "sessions";
    let f = Infinity, l = -Infinity;
    for (const x of srows) { f = Math.min(f, x.start); l = Math.max(l, x.end ?? x.start, x.start); }
    const [st, t0, nb] = stepFor(f, l);
    d0 = fromSessions(items, st, t0, nb);
  }
  const steps = allowedSteps(d0.step, d0.t0, d0.t0 + (d0.nb - 1) * d0.step);
  const want = Number(step);
  const d = Number.isFinite(want) && steps.includes(want) ? rebin(d0, want) : d0;
  const nb = d.nb;
  const buckets = { i: Array.from({ length: nb }, (_, i) => i) };
  for (const k of DENSE_COLS) buckets[k] = d.cols[k];
  buckets.outcome = d.outcome;
  // resource lanes: the Assets cells when the address is an Assets column, else its row's list (no times)
  const lanesAll = assetLanes(r, low);
  let resources;
  if (lanesAll) resources = { source: "assets", lanes: lanesAll.slice(0, TL_CAPS.lanes), shown: Math.min(TL_CAPS.lanes, lanesAll.length), total: lanesAll.length, listed: [], more: 0 };
  else {
    const listed = (row?.resources || []).map((x) => String(x?.name || x?.id || "")).filter(Boolean);
    resources = { source: listed.length ? "row" : null, lanes: [], shown: 0, total: listed.length, listed: listed.slice(0, TL_CAPS.lanes), more: (row?.resources_more || 0) + Math.max(0, listed.length - TL_CAPS.lanes) };
  }
  const end = d.t0 + nb * d.step;
  const bi = (t) => Math.floor(t / d.step) - Math.floor(d.t0 / d.step);
  buckets.new_resources = new Array(nb).fill(0);
  for (const x of resources.lanes) if (x.first !== null && x.first >= d.t0 && x.first < end) buckets.new_resources[bi(x.first)]++;
  const mAll = markersOf(r, row, low);
  const markers = mAll.slice(0, TL_CAPS.markers);
  buckets.notes = Array.from({ length: nb }, () => []);
  for (const k of markers) if (k.t >= d.t0 && k.t < end) buckets.notes[bi(k.t)].push(k.label);
  const thin = thinOf(d);
  const sl = srows.slice(0, TL_CAPS.sessions);
  const sessions = {
    n: sl.length, total: srows.length, sid: sl.map((x) => x.sid), start: sl.map((x) => x.start), end: sl.map((x) => x.end),
    requests: sl.map((x) => x.requests), anomaly: sl.map((x) => !!x.anomaly), verdict: sl.map((x) => x.verdict),
    // the lane tier: the signals basis (results cls) where stored, else the anomaly's
    tier: sl.map((x) => { const c = m.bySid.get(x.sid)?.res?.cls; return typeof c?.a === "string" ? c.a : x.tier || null; }),
    exec: sl.map((x) => x.exec || (x.tier ? "unknown" : null)), outcome: sl.map((x) => (OUTCOME_KINDS.has(x.outcome) ? x.outcome : null)),
    risk: sl.map((x) => x.risk), ai: sl.map((x) => x.ai || null),
  };
  const coverage = { sessions: Array.isArray(r.results) && r.results.length ? "results" : "anomalies",
    edges_cut: items ? items.filter((x) => x.cut).length : 0, analyst_tier: items ? items.filter((x) => x.analystTier).length : 0,
    timeline_omitted: !!row?.timeline_omitted, stored: !!ips?.timeline, rows_total: ips?.timeline?.rows_total ?? null,
    omitted_rows: ips?.timeline?.omitted_rows ?? null, points_max: ips?.timeline?.points_max ?? null,
    sessions_listed: num(row?.sessions), tally_missing: d.tally_missing || 0 };
  const out = { ...base, available: true, source, basis: "session_start", tier_basis: "signals", step: d.step, base_step: d0.step, steps, t0: d.t0, nb,
    rebinned: d.step !== d0.step, buckets, lower_bound: !!d.lower_bound, thin, sessions, markers, markers_total: mAll.length, resources, coverage,
    exec_bits: [...EXEC_BITS], tiers: [...TIERS] };
  out.notes = tlNotes(out);
  return out;
}
