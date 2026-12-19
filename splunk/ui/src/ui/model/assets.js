// The Assets view model (DESIGN.md 27, design contract section 10) over `report.assets`: rows by
// layer, the report's columns in the UI order (riskiest first, by `max_risk` of the address's
// Threat IPs row or of the campaign), the sparse cells with their detail, the filter ("Anomalous
// or CISA"), the exact "other" column per row, finding a column, the cell texts of the Table view
// and the validated click targets. Pure and deterministic: the engine worker and the page's
// ReportModel give the same answer, and the result is plain data (structured-cloneable).

import { parseIp } from "../../engine/net.js";

const cmpStr = (a, b) => (a < b ? -1 : a > b ? 1 : 0);
const num = (x) => (typeof x === "number" && Number.isFinite(x) ? x : null);

export const LAYER_LABEL = { frontdoor: "Front Door", waf: "WAF", apim: "APIM", appservice: "App Service", other: "Other" };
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
export const RED_REASONS = [[F.W2S, "WAF-blocked route then succeeded here"], [F.ATT_OK, "attack session got 2xx/3xx here"], [F.CISA, "CISA indicator on this resource"]];
export const AMBER_REASONS = [[F.BLOCK, "WAF block"], [F.AUTH, "401/403"], [F.DETECT, "WAF detect"], [F.ATT, "failed attack"], [F.SAB, "2xx after a block"]];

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
  const rows = a.rows.map((x, i) => ({ ...x, index: i, layerName: a.layers?.[x.layer] ?? "other" }));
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
    rows, cols, cells, order, groups: a.groups || {}, target: r.target ?? null,
  };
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
 * "Got through, 741 requests, 2xx after a block, CISA strong". */
export function cellText(c, { cisa = false } = {}) {
  const f = c.flags || 0;
  const parts = [outcomeLabel(c), `${(c.requests || 0).toLocaleString("en-US")} requests`];
  const why = cellReasons(c);
  if (why.length) parts.push(why.join(", "));
  if (c.outcome !== 2 && f & F.SAB) parts.push("2xx after a block");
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
  if (m.targeted) out.push({ key: "target", text: `Targeted run: the rows cover the targeted addresses only; risk is relative to the targeted addresses and bands are not shown. Campaign grouping, App Service backend credit and "blocked then succeeded" can differ from a full run (${m.partial.join(", ")}).` });
  return out;
}

/** The reason message of an empty block. */
export const REASON_TEXT = {
  no_resource_ids: "The run's records carry no Azure resource ids (an IR file made before resource ids were carried holds only the resource name), so there is nothing to place on the request path.",
  no_addresses: "No client address engaged a resource in this run.",
};

export { cmpStr };
