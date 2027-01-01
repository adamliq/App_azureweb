// The Assets view model (DESIGN.md 27, design contract section 10) over `report.assets`: rows by
// layer, the report's columns in the UI order (riskiest first, by `max_risk` of the address's
// Threat IPs row or of the campaign), the sparse cells with their detail, the filter ("Anomalous
// or CISA"), the exact "other" column per row, finding a column, the cell texts of the Table view
// and the validated click targets. Pure and deterministic: the engine worker and the page's
// ReportModel give the same answer, and the result is plain data (structured-cloneable).

import { parseIp } from "../../engine/net.js";
import { clsOf } from "../../engine/lookup.js";

const cmpStr = (a, b) => (a < b ? -1 : a > b ? 1 : 0);
const num = (x) => (typeof x === "number" && Number.isFinite(x) ? x : null);

export const LAYER_LABEL = { frontdoor: "Front Door", waf: "WAF", apim: "APIM", appservice: "App Service", appgateway: "Application Gateway", other: "Other" };
export const OUTCOME_LABEL = { 0: "No requests", 1: "Seen (no block)", 2: "Denied", 3: "Got through" };
export const OUTCOME_SHORT = { 0: "none", 1: "Seen", 2: "Denied", 3: "Got through" };

// cell flags (contract 5.1)
export const F = {
  W2S: 1, ATT_OK: 2, CISA: 4, BLOCK: 8, AUTH: 16, DETECT: 32, ATT: 64, SAB: 128, CISA_WEAK: 256,
  JOINED: 512, X5XX: 1024, PARTIAL: 2048, PATHS_EST: 4096, VIRTUAL: 8192,
};
/** Is a "Got through" cell red only by a CISA indicator (no request needs to have succeeded:
 * the qualifying indicator content reached the resource unblocked)? */
export const cisaOnly = (c) => c.outcome === 3 && !((c.flags || 0) & (F.W2S | F.ATT_OK)) && !!((c.flags || 0) & F.CISA);
/** The tier's words for one cell: "Got through", or "IOC reached (CISA)" when a CISA indicator
 * is its only red reason. */
export const outcomeLabel = (c) => (cisaOnly(c) ? "IOC reached (CISA)" : OUTCOME_LABEL[c.outcome] || "No requests");
export const outcomeShort = (c) => (cisaOnly(c) ? "IOC reached" : OUTCOME_SHORT[c.outcome]);

/** The reasons a cell has its tier, in words (tooltip, table, detail). */
export const RED_REASONS = [[F.W2S, "WAF-blocked route then answered 2xx/3xx here (status-inferred)"], [F.ATT_OK, "attack session got 2xx/3xx here"], [F.CISA, "CISA indicator on this resource"]];
export const AMBER_REASONS = [[F.BLOCK, "WAF block"], [F.AUTH, "401/403"], [F.DETECT, "WAF detect"], [F.ATT, "failed attack"], [F.SAB, "2xx/3xx after a block"]];

/** The `assets` block of a report, or null (an older report, assets off, no ips block). */
export const assetsBlock = (r) => (r && r.assets && typeof r.assets === "object" && Array.isArray(r.assets.rows) ? r.assets : null);

/** Does a column pass the "Anomalous or CISA" filter (exactly cisa.qualifies, design 15.6)? */
export const colPasses = (c) => (c.anomalous || 0) > 0 || (c.cisa || 0) >= 2 || c.cisa_attr === 1;

/** Text that never carries ECharts rich-text markup. */
export const plainLabel = (s) => String(s ?? "").replace(/[{}|]/g, "");

/** A middle ellipsis: "contoso-…-fd" keeps both ends of a long name. */
export function midEllipsis(s, n) {
  const t = String(s ?? "");
  const cp = [...t];
  if (cp.length <= n) return t;
  const a = Math.ceil((n - 1) / 2), b = Math.floor((n - 1) / 2);
  return `${cp.slice(0, a).join("")}\u2026${b ? cp.slice(cp.length - b).join("") : ""}`;
}

/** A column's label: "K0015 ×40" for a campaign, an IPv6 address shortened to its first and last two hextets. */
export function colLabel(c) {
  if (c.kind === 1) return plainLabel(`${c.key} \u00d7${c.members}`);
  const k = plainLabel(c.key);
  if (k.includes(":") && k.length > 18) {
    const h = k.split(":");
    return `${h.slice(0, 2).join(":")}:\u2026:${h.slice(-2).join(":")}`;
  }
  return k;
}

/** Is the text a click target the view may hand on: a valid IP literal, or a campaign id? */
export function safeQuery(s) {
  const t = String(s ?? "");
  if (/^K\d+$/.test(t)) return true;
  if (t.length > 45 || !/^[0-9A-Fa-f.:]+$/.test(t)) return false;
  return parseIp(t) !== null;
}

const tierIndex = (o) => (o >= 1 && o <= 3 ? o - 1 : -1);

/**
 * The view model: {available, reason, ...block fields, rows, cols, cells, order, groups}.
 *   cols[i]: the report's column i as an object plus `index`, `label`, `max_risk`, `passes`;
 *   order: column indexes in the UI order (max_risk desc, null last, then build index);
 *   cells[j]: {row, col, outcome, flags, requests, blocked, paths, ips, ...detail}.
 */
export function assetsModel(r) {
  const a = assetsBlock(r);
  if (!a) {
    const why = !r || typeof r !== "object" ? "no_report" : !("assets" in r) ? "not_in_report" : r.assets === null ? "off" : "not_in_report";
    return { available: false, why, target: r?.target ?? null };
  }
  const risk = new Map();
  for (const x of r.ips?.rows || []) if (x && typeof x.ip === "string") risk.set(x.ip, num(x.max_risk));
  const crisk = new Map();
  for (const c of r.campaigns || []) if (c && typeof c.id === "string") crisk.set(c.id, num(c.max_risk));
  const cf = a.cols?.fields || [];
  const cols = (a.cols?.data || []).map((v, index) => {
    const c = Object.fromEntries(cf.map((k, i) => [k, v[i]]));
    c.index = index;
    c.key = String(c.key ?? "");
    c.label = colLabel(c);
    c.max_risk = c.kind === 1 ? crisk.get(c.key) ?? null : risk.get(c.key) ?? null;
    c.passes = colPasses(c);
    if (c.kind === 1) {
      const g = a.groups?.[c.key];
      c.sample = Array.isArray(g?.sample) ? g.sample.map(String) : [];
    }
    return c;
  });
  const order = cols.map((c) => c.index).sort((x, y) => {
    const a1 = cols[x].max_risk, b1 = cols[y].max_risk;
    if (a1 === null && b1 !== null) return 1;
    if (b1 === null && a1 !== null) return -1;
    return (a1 !== null && b1 !== null ? b1 - a1 : 0) || x - y;
  });
  const kf = a.cells?.fields || [];
  const det = a.cells?.detail || [];
  const cells = (a.cells?.data || []).map((v, i) => ({ ...(det[i] || {}), ...Object.fromEntries(kf.map((k, j) => [k, v[j]])), index: i }));
  // Application Gateway (0.1.7): the engine keeps its rows in the last ("other") layer; they are
  // named as their own layer here
  const rows = a.rows.map((x, i) => {
    const ln = a.layers?.[x.layer] ?? "other";
    return { ...x, index: i, layerName: ln === "other" && x.type === "appgateway" ? "appgateway" : ln };
  });
  // a short resource group on names that collide
  const seen = new Map();
  for (const x of rows) seen.set(x.name, (seen.get(x.name) || 0) + 1);
  for (const x of rows) x.display = seen.get(x.name) > 1 && x.resource_group && !x.virtual && !x.folded ? `${x.name} (${midEllipsis(x.resource_group, 14)})` : String(x.name ?? x.key ?? "");
  // ATT&CK names of the ids the cells name (the Threat IPs block's mitre table)
  const mitre = {};
  const names = r.ips?.mitre && typeof r.ips.mitre === "object" ? r.ips.mitre : {};
  for (const c of cells) for (const id of c.mitre || []) if (typeof names[id] === "string") mitre[id] = names[id];
  return {
    mitre, available: true, version: a.version, unit: a.unit, t0: a.t0, buckets: a.buckets || 0, series_step: a.series_step || 1,
    detail: a.detail !== false, targeted: !!a.targeted, partial: a.partial || [], reason: a.reason ?? null, data: a.data || {},
    defaults: a.defaults || {}, caps: a.caps || {}, layers: a.layers || [], totals: a.totals || {}, dropped: a.dropped || {},
    rows, cols, cells, order, groups: a.groups || {}, target: r.target ?? null, hostCls: hostClassify(r),
  };
}

const TIERS = ["high", "medium", "low", "none"];
const HOST_CLS_MAX = 40;
/**
 * Two-axis classification per edge host (DESIGN.md 13.14 I, Assets): sessions by attack tier x
 * execution primary, % unknown, mean telemetry completeness and the sessions whose host telemetry
 * recorded AI tooling (never from web evidence). Joins every session's classification (the
 * anomaly's, else results[].cls) to the hosts of its edges; null for a report without it.
 * {cols, rows: [{host, sessions, cells (4 x cols), unknown, unknown_pct, tc, ai_confirmed, attack_ge_medium}], more}
 */
export function hostClassify(r) {
  const m = r?.classify?.counts?.matrix;
  if (!m || !Array.isArray(m.cols)) return null;
  const cols = m.cols.map(String);
  const ci = new Map(cols.map((c, i) => [c, i]));
  const by = new Map();
  for (const x of Array.isArray(r.results) ? r.results : []) if (x && typeof x.session_id === "string") by.set(x.session_id, { res: x, an: null });
  for (const a of r.anomalies || []) {
    if (!a || typeof a.session_id !== "string") continue;
    const e = by.get(a.session_id);
    if (e) e.an = a; else by.set(a.session_id, { res: null, an: a });
  }
  const hosts = new Map();
  for (const { res, an } of by.values()) {
    const c = clsOf(an?.classification, res?.cls);
    if (!c) continue;
    const tc = num(an?.classification?.completeness?.tc ?? res?.cls?.tc);
    const hs = new Set([...(res?.edges || []), ...(an?.edges || [])].map((e) => e?.host).filter((h) => typeof h === "string" && h));
    for (const h of hs) {
      let x = hosts.get(h);
      if (!x) hosts.set(h, x = { host: h, sessions: 0, cells: TIERS.map(() => cols.map(() => 0)), unknown: 0, tcSum: 0, tcN: 0, ai_confirmed: 0, attack_ge_medium: 0 });
      x.sessions++;
      const ti = TIERS.indexOf(c.tier), cj = ci.get(c.p);
      if (ti >= 0 && cj !== undefined) x.cells[ti][cj]++;
      if (c.p === "unknown") x.unknown++;
      if (c.tier === "high" || c.tier === "medium") x.attack_ge_medium++;
      if (tc !== null) { x.tcSum += tc; x.tcN++; }
      if (c.ai === "confirmed") x.ai_confirmed++;
    }
  }
  const rows = [...hosts.values()].map((x) => ({ host: x.host, sessions: x.sessions, cells: x.cells, unknown: x.unknown,
    unknown_pct: x.sessions ? Math.round((1000 * x.unknown) / x.sessions) / 10 : 0, tc: x.tcN ? Math.round((100 * x.tcSum) / x.tcN) / 100 : null,
    ai_confirmed: x.ai_confirmed, attack_ge_medium: x.attack_ge_medium }))
    .sort((a, b) => b.attack_ge_medium - a.attack_ge_medium || b.sessions - a.sessions || cmpStr(a.host, b.host));
  return { cols, tiers: TIERS, rows: rows.slice(0, HOST_CLS_MAX), more: Math.max(0, rows.length - HOST_CLS_MAX) };
}

/** The shown columns in UI order: every column, or those passing the filter. */
export const shownColumns = (m, anomalousOnly) => m.order.filter((i) => !anomalousOnly || m.cols[i].passes);

/** The cell's per-outcome address counts [seen, denied, through]. */
export function cellOc(c) {
  if (Array.isArray(c.oc) && c.oc.length === 3) return c.oc.map((x) => Number(x) || 0);
  const out = [0, 0, 0];
  const k = tierIndex(c.outcome);
  if (k >= 0) out[k] = 1;
  return out;
}

/**
 * The exact "other" of each row (contract 5.5): the row's sums less the cells of every shown
 * column (S does not depend on the zoom window). {requests, blocked, ips (null on folded rows),
 * oc: [seen, denied, through]}.
 */
export function otherColumn(m, shown) {
  const inS = new Set(shown);
  const out = m.rows.map((x) => ({ requests: x.requests || 0, blocked: x.blocked || 0, ips: x.folded ? null : (x.ips || 0),
    oc: Array.isArray(x.outcome_pairs) ? x.outcome_pairs.map((v) => Number(v) || 0) : [0, 0, 0] }));
  for (const c of m.cells) {
    if (!inS.has(c.col)) continue;
    const o = out[c.row];
    if (!o) continue;
    o.requests -= c.requests || 0;
    o.blocked -= c.blocked || 0;
    if (o.ips !== null) o.ips -= c.ips || 0;
    const oc = cellOc(c);
    for (let k = 0; k < 3; k++) o.oc[k] -= oc[k];
  }
  return out;
}

/** Find a column by its key (an address or K0015) among the shown ones:
 * {pos} (its place in `shown`), {inOther: true} (a report column filtered out, or an address in
 * a campaign group that is not shown), {inGroup: id, pos}, or null. */
export function findColumn(m, shown, text) {
  const q = String(text ?? "").trim().toLowerCase();
  if (!q) return null;
  const pos = shown.findIndex((i) => m.cols[i].key.toLowerCase() === q);
  if (pos >= 0) return { pos, col: shown[pos] };
  for (let p = 0; p < shown.length; p++) {
    const c = m.cols[shown[p]];
    if (c.kind === 1 && (c.sample || []).some((s) => s.toLowerCase() === q)) return { pos: p, col: shown[p], inGroup: c.key };
  }
  if (m.cols.some((c) => c.key.toLowerCase() === q)) return { inOther: true, filtered: true };
  return { inOther: true };
}

/** The reasons of a cell's tier in words. */
export function cellReasons(c) {
  const f = c.flags || 0;
  const list = c.outcome === 3 ? RED_REASONS : c.outcome === 2 ? AMBER_REASONS : [];
  const out = list.filter(([b]) => f & b).map(([, t]) => t);
  if (c.outcome === 2 && f & F.VIRTUAL) out.push("WAF cells stop at Denied");
  if (f & F.PARTIAL) out.push(c.outcome === 3 ? "partly from an older aggregate (those sessions stop at Denied)" : "partial (older aggregate: capped at Denied)");
  if (cisaOnly(c)) out.push("the indicator request was not blocked; its status need not be 2xx");
  return out;
}

/** The cell's text for the Table view and the live region:
 * "Got through, 741 requests, 2xx/3xx after a block, CISA strong". */
export function cellText(c, { cisa = false } = {}) {
  const f = c.flags || 0;
  const parts = [outcomeLabel(c), `${(c.requests || 0).toLocaleString("en-US")} requests`];
  const why = cellReasons(c);
  if (why.length) parts.push(why.join(", "));
  if (c.outcome !== 2 && f & F.SAB) parts.push("2xx/3xx after a block");
  if (cisa && f & F.CISA) parts.push("CISA indicator");
  else if (cisa && f & F.CISA_WEAK) parts.push("CISA indicator (not counted: weak, blocked or authorized)");
  if (f & F.X5XX) parts.push("5xx over 10%");
  if (f & F.JOINED) parts.push(`${(c.joined || 0).toLocaleString("en-US")} via Front Door`);
  return parts.join(", ");
}

/** Status classes of a cell with a count, in order: [[label, n], ...]. */
export const statusClasses = (c) => [["2xx", c.s2xx], ["3xx", c.s3xx], ["401/403", c.s401_403], ["404", c.s404], ["4xx", c.s4xx], ["5xx", c.s5xx], ["none", c.s0]]
  .filter(([, n]) => n);

/** The size step of a volume (5 log steps, 40-100%), null for a structural zero (n/a). */
export const SIZE_STEPS = [0.4, 0.55, 0.7, 0.85, 1];
export function sizeStep(v) {
  if (v === null || v === undefined) return null;
  if (v <= 0) return 0;
  return Math.min(4, Math.floor(Math.log10(v)));
}

/** The metric value of a cell: requests, distinct paths or WAF blocks; null when it is a
 * structural zero (WAF blocks on a backend row, paths on a virtual row). */
export function metricOf(c, row, metric) {
  if (metric === "paths") return c.paths ?? null;
  if (metric === "blocked") return row && (row.layer === 2 || row.layer === 3) ? null : c.blocked || 0;
  return c.requests || 0;
}

/** The Threat IPs resource filter of a row (a virtual WAF row: its Front Door key with blocked > 0);
 * `row` (its index) also matches the addresses whose Threat IPs resource list was cut at 16. */
export function ipsResourceOf(row) {
  if (!row || row.folded) return null;
  return { resource: row.id, blocked: !!row.virtual, row: row.index, name: row.display || row.name, ips: row.virtual ? row.ips_blocked ?? null : row.ips ?? null };
}

/** The view's notes (contract 10 "Notes"): through non-anomalous, thin and virtual WAF, dropped, reason. */
export function assetsNotes(m, { anomalousOnly = true } = {}) {
  if (!m?.available) return [];
  const out = [];
  const tna = m.rows.reduce((s, x) => s + (x.through_not_anomalous || 0), 0);
  if (tna > 0 && anomalousOnly) out.push({ key: "tna", text: `${tna.toLocaleString("en-US")} address-resource pairs got through but are not anomalous; they are in other.`, link: "sab" });
  const thin = m.totals.thin_ips || 0;
  if (thin > 0) out.push({ key: "thin", text: `${thin.toLocaleString("en-US")} addresses with only thin sessions (under 3 requests) count in the IPs, thin and other numbers but never in a column. Weak-only CISA hits of thin addresses never become cells.` });
  const virt = m.rows.filter((x) => x.virtual);
  if (virt.length) out.push({ key: "virt", text: `${virt.map((x) => x.display).join(", ")}: derived from the Front Door WAF verdicts (no WAF policy resource in the logs); its cells stop at Denied.` });
  const d = m.dropped || {};
  const dl = [];
  if (d.cols_cut) dl.push(`${d.cols_cut.toLocaleString("en-US")} columns (${(d.cells_cut || 0).toLocaleString("en-US")} cells) beyond the report caps are in other`);
  if (d.resources_folded) dl.push(`${d.resources_folded.toLocaleString("en-US")} resources folded into "+N more" rows`);
  if (d.resources_over) dl.push(`${d.resources_over.toLocaleString("en-US")} resources over the population cap`);
  if (d.rid_other_requests) dl.push(`${d.rid_other_requests.toLocaleString("en-US")} requests under the per-session resource cap ("(other)" ids)`);
  if (d.thin_no_resource) dl.push(`${d.thin_no_resource.toLocaleString("en-US")} thin addresses with no resource id`);
  if (d.rules_over) dl.push(`${d.rules_over.toLocaleString("en-US")} WAF rule hits beyond the per-resource rule label cap`);
  if (d.partial_sessions) dl.push(`${d.partial_sessions.toLocaleString("en-US")} sessions from an older aggregate without per-resource detail (their cells are partial)`);
  if (d.rows_not_kept) dl.push(`${d.rows_not_kept.toLocaleString("en-US")} anomalous addresses beyond the Threat IPs row cap (their engagement is in other)`);
  if (dl.length) out.push({ key: "dropped", text: `${dl.join("; ")}.` });
  if (m.targeted) out.push({ key: "target", text: `Targeted run: the rows cover the targeted addresses only; risk is relative to the targeted addresses and bands are not shown. Campaign grouping, App Service backend credit and "2xx/3xx after a block" can differ from a full run (${m.partial.join(", ")}).` });
  return out;
}

/** The legend's one-line keys and the disclosure's full explanations (contract 10 "Legend"): the
 * words follow the cell semantics above (RED_REASONS, AMBER_REASONS, cisaOnly, the glyphs of the
 * Table view). `metric` names the inner square's measure. Items with `cisa` only show when the
 * report carries the CISA block. */
export function legendHelp({ cisa = false, metric = "requests", es = false } = {}) {
  const red = RED_REASONS.filter(([b]) => cisa || b !== F.CISA).map(([, t]) => t);
  const amber = AMBER_REASONS.map(([, t]) => t);
  const items = [
    { key: "seen", swatch: 1, short: "Seen", term: OUTCOME_LABEL[1],
      text: "the address reached the resource and no request was blocked, denied or flagged: no Denied or Got through reason applies." },
    { key: "denied", swatch: 2, short: "Denied", term: OUTCOME_LABEL[2],
      text: `at least one of: ${amber.join(", ")}; and no Got through reason. WAF rows and cells partly from an older aggregate stop at Denied.` },
    { key: "through", swatch: 3, short: "Got through", term: OUTCOME_LABEL[3],
      text: `at least one of: ${red.join(", ")}${cisa ? " (a qualifying indicator that was not WAF-blocked or authorized)" : ""}.` },
  ];
  if (cisa) items.push({ key: "ioc", swatch: 3, short: "IOC reached", term: "IOC reached (CISA)",
    text: "the same red fill, when a CISA indicator is the only Got through reason: the indicator request was not blocked; its status need not be 2xx." });
  items.push({ key: "sab", glyph: "\u25b2", short: "2xx/3xx after block", term: "\u25b2 2xx/3xx after a block",
    text: "the address got a 2xx/3xx answer here after a WAF block: a Denied reason (the Table and the detail count them)." });
  if (cisa) {
    items.push({ key: "cisa", glyph: "\u25c6", short: "CISA", term: "\u25c6 CISA",
      text: "a qualifying CISA indicator on this resource: a Got through reason." });
    items.push({ key: "cisaweak", glyph: "\u25c7", short: "CISA, not a through reason", term: "\u25c7 CISA indicator, not a through reason",
      text: "CISA indicator hits that do not qualify (weak, WAF-blocked or authorized); weak-only CISA hits of thin addresses never become cells." });
  }
  items.push({ key: "5xx", glyph: "\u2013", short: "5xx > 10%", term: "\u2013 5xx > 10%", text: "more than 10% of the cell's requests were answered 5xx." });
  items.push({ key: "na", swatch: 0, short: "n/a", term: "Dashed outline: n/a", text: "the measure does not apply (no WAF on a backend, no paths on WAF)." });
  items.push({ key: "size", short: "", term: "Inner square",
    text: `the cell's ${metric} on a log scale in five steps, 1 to 10k+; the fill is the worst outcome.` });
  if (cisa) items.push({ key: "narrow", short: "", term: "Narrow cells",
    text: "show \u25c6/\u25c7 before \u25b2 when there is room for one glyph only: the Table view lists every glyph." });
  // ES context marks (design ctx 11.6): only when the report carries Splunk context and the
  // marks are on; display only, never an outcome or a risk input
  if (es) items.push({ key: "es", es: true, short: "ES", term: "ES \u25cf open notable \u00b7 \u25cb notable(s) \u00b7 TI threat intel",
    text: "Splunk context on an address column, display only (it never changes a cell's outcome or the risk order): \u25cf an open ES notable names the address; "
      + "\u25cb ES notables, none open or their open status unknown (no notable status in the report); TI a threat intel match, \"scored\" when the entry fed WEB-031, else context only. A campaign label counts its members with an open notable (\u00b7 3\u25cf). "
      + "No mark means no notable or threat intel match, or the address was not looked up or its lookup failed: never 0. Narrow cells drop the ES glyph first (the column label and the Table keep it)." });
  return items;
}

/** The chart's layout constants (px): the "other" bar, the sparklines, the gaps, the minimum and
 * maximum heatmap column width (the minimum keeps the cell glyphs legible). */
export const CHART_LAYOUT = { other: 58, spark: 170, gap: 12, x0: 8, minCol: 20, maxCol: 44, sparkMin: 560 };
/** Below this container width the strip drops its secondary columns (thin, % 401/403, paths) so
 * the heatmap keeps room for its columns. */
export const STRIP_COMPACT_BELOW = 1560;

/** The heatmap's column window for a chart `width` (px): how many of `n` shown columns fit at
 * the minimum column width, the column width that fills the heatmap area, and the x of the
 * "other" bar and the sparklines (never overlapping the heatmap). */
export function columnFit(width, n, { showOther = true, spark = true } = {}) {
  const L = CHART_LAYOUT;
  const sparkW = spark && width >= L.sparkMin ? L.spark : 0;
  const heatW = Math.max(40, width - L.x0 - (showOther ? L.other + L.gap : 0) - (sparkW ? sparkW + L.gap : 0) - L.gap - 6);
  const fit = Math.max(1, Math.min(Math.max(1, n), Math.floor(heatW / L.minCol)));
  const colW = Math.min(L.maxCol, heatW / fit);
  const gW = colW * fit;
  const xo = L.x0 + gW + L.gap;
  const xs = xo + (showOther ? L.other + L.gap : 0);
  return { fit, colW, gW, heatW, x0: L.x0, xo, xs, sparkW, otherW: L.other };
}

/** The column window after a resize: the same first column where it still fits. */
export function clampWindow(start, fit, n) {
  const s = Math.max(0, Math.min(start, Math.max(0, n - fit)));
  return [s, Math.max(s, Math.min(n, s + fit) - 1)];
}

/** The reason message of an empty block. */
export const REASON_TEXT = {
  no_resource_ids: "The run's records carry no Azure resource ids (an IR file made before resource ids were carried holds only the resource name), so there is nothing to place on the request path.",
  no_addresses: "No client address engaged a resource in this run.",
};

export { cmpStr };
