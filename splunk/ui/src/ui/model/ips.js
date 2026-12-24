// The Threat IPs view model (splunk/DESIGN.md 23.10) over `report.ips`: the paged, sorted and
// filtered top-IP rows, the summary the tab draws, and one address's row for Investigate. Pure
// and deterministic (sorts end with the address in code-point order), so the engine worker and
// the page's ReportModel answer the same. A report from before Threat IPs has no `ips`: every
// function answers `available: false` / empty instead of throwing.

import { patternInfo, cisaCategory } from "../labels.js";
import { cisaWant, cisaRank, cisaIpIndicators } from "./cisa.js";
import { ctxWant, ctxSortKey, ctxOf, ctxSummary } from "./context.js";

const cmpStr = (a, b) => (a < b ? -1 : a > b ? 1 : 0);
const num = (x) => (typeof x === "number" && Number.isFinite(x) ? x : null);
const VERDICT_RANK = { likely_malicious: 3, suspicious: 2, benign: 1 };
// a null baseline (not compared: a targeted run without a baseline, splunk/DESIGN.md 22.12) ranks 0
export const BASELINE_RANK = { new: 3, new_in_known_net: 2, returning: 1 };
export const IPS_SORT_KEYS = ["risk", "ip", "verdict", "requests", "days", "baseline", "assets", "types", "ttb", "bytes", "first_seen", "cisa", "es"];
export const IPS_FILTERS = ["all", "anomalous", "malicious", "new", "sab", "direct", "cisa"];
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
  if (row.cisa) {
    parts.push("cisa", ...(row.cisa.ids || []));
    for (const k of Object.keys(row.cisa.categories || {})) parts.push(k, cisaCategory(k));
  }
  return parts.filter(Boolean).join("\n").toLowerCase();
}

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
  sort = { key: "risk", dir: "desc" }, offset = 0, limit = 200 } = {}) {
  const ips = ipsBlock(r);
  if (!ips) return { available: false, total: 0, offset: 0, rows: [], rowsTotal: 0, rowsKept: 0, other: null };
  const text = String(q || "").trim().toLowerCase();
  const cut = resource ? cutRowsOn(r, resource_row) : null;
  const context = es && es !== "any" ? ctxOf(r) : null;
  const esOpt = { srcOnly: !!es_src, hideTiOnly: es_hide_ti_only !== false, context };
  const want = {
    all: () => true, anomalous: (x) => x.anomalies > 0, malicious: (x) => x.verdict === "likely_malicious",
    new: (x) => x.baseline === "new", sab: (x) => (x.success_after_block || 0) > 0, direct: (x) => !!x.direct_to_origin,
    cisa: (x) => x.cisa != null,
  }[filter] || (() => true);
  let rows = ips.rows.filter((x) => x && typeof x.ip === "string" && want(x)
    && (!cisa || cisaWant(x.cisa, cisa))
    && (!attack || (x.attacks || []).some((a) => a.id === attack))
    && inScope(x, subscription, resource_group)
    && (!ip || x.ip === ip)
    && (!resource || onResource(x, resource, !!resource_blocked) || (cut !== null && cut.has(x.ip)))
    && (!context || ctxWant(x, es, esOpt))
    && (!text || haystack(x).includes(text)));
  const key = Object.hasOwn(SORT_VAL, sort?.key) ? sort.key : "risk";
  const val = SORT_VAL[key];
  const sign = sort?.dir === "asc" ? 1 : -1;
  rows = rows.map((x) => [val(x), x]).sort((a, b) => {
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
  const mal = rows.filter((x) => x.verdict === "likely_malicious");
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
