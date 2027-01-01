// The page side of search and targeting (splunk/DESIGN.md 22.8): validate what the analyst typed,
// summarise the sessions of one address from a `lookup` result, and the targeted-run banner text.
// Pure (no DOM), tested in test/ui.test.mjs. The grammar is engine/target.js, the same as Python's.
import { parseTargets, splitItems, MIN_PREFIX, SEARCH_MIN_PREFIX } from "../../engine/target.js";
import { parseQuery } from "../../engine/lookup.js";
import { targetError, targetNotEvaluated, targetPartial, targetWithoutBaseline } from "../labels.js";
import { isMarkQuery, parseMarkQuery } from "./artex.js";

export { parseQuery };

/** The search box: {ok, query: {kind, cidrs, entity, text}, message} (message only when not ok). */
export function checkSearch(text) {
  // the ARTEX pivots (design 0.1.7 section 14): worker:i314 and name:<token>, page-side only
  if (isMarkQuery(text)) {
    const m = parseMarkQuery(text);
    return m.ok ? { ok: true, query: { kind: m.kind, value: m.value }, message: "" } : { ok: false, query: null, message: m.message };
  }
  const q = parseQuery(text);
  if (q.error) return { ok: false, query: q, message: targetError(q.error, SEARCH_MIN_PREFIX) };
  return { ok: true, query: q, message: "" };
}

/**
 * The "Analyse one IP" field: up to 16 addresses or CIDRs (at least /16 or /48).
 * {ok, cidrs, query, message}; an empty field is not ok but has no message.
 */
export function checkTarget(text) {
  const items = splitItems(String(text ?? ""));
  if (!items.length) return { ok: false, cidrs: [], query: [], message: "" };
  const r = parseTargets(items, MIN_PREFIX);
  if (r.errors.length) {
    const e = r.errors[0];
    const msg = targetError(e.code, MIN_PREFIX);
    return { ok: false, cidrs: r.cidrs, query: r.query, message: e.item && e.code !== "empty" && e.code !== "too_many" ? `${e.item}: ${msg}` : msg };
  }
  return { ok: true, cidrs: r.cidrs, query: r.query, message: "" };
}

/** The query that investigates an entity: the bare address of an ip: entity (so its /24 shows too). */
export function investigateQuery(entity) {
  const e = String(entity ?? "");
  if (e.startsWith("ip:")) return e.slice(3).split("|", 1)[0];
  return e;
}

/** The address (or range) a query can be analysed as a target, or null. */
export function targetOfQuery(res) {
  if (!res || res.error) return null;
  if ((res.kind === "ip" || res.kind === "cidr" || res.kind === "entity") && res.cidrs?.length) {
    const c = checkTarget(res.cidrs.map((x) => (x.endsWith("/32") || x.endsWith("/128") ? x.split("/")[0] : x)).join(" "));
    return c.ok ? c.query.join(", ") : null;
  }
  return null;
}

/**
 * Why a query that names addresses cannot be analysed as a target (a range broader than /16 or
 * /48, more than 16 ranges), or null when it can or names no address.
 */
export function whyNoTarget(res) {
  if (!res || res.error || !(res.kind === "ip" || res.kind === "cidr" || res.kind === "entity") || !res.cidrs?.length) return null;
  const c = checkTarget(res.cidrs.map((x) => (x.endsWith("/32") || x.endsWith("/128") ? x.split("/")[0] : x)).join(" "));
  return c.ok ? null : `No targeted analysis for this search. ${c.message}`;
}

/** The label of the "analyse over a longer window" button for a target (targetOfQuery's text). */
export function analyseLabel(target) {
  const items = splitItems(String(target ?? ""));
  const what = items.length > 1 ? "these addresses" : items[0]?.includes("/") ? "this range" : "this IP";
  return `Analyse ${what} over a longer window`;
}

/**
 * The estimate line of a targeted plan: the target's web rows, and the extra-source events,
 * which a targeted run fetches whole (they join by device and identity, not by IP).
 */
export function targetEstimateText(est, { fmtNum = String, fmtBytes = null } = {}) {
  if (!est) return "";
  const rows = est.estRows ?? est.estimates?.rows ?? 0;
  const bytes = est.estBytes ?? est.estimates?.bytes;
  const slices = (est.slices || []).filter((x) => x.kind !== "extras").length || est.blocks?.length || 0;
  const web = `About ${fmtNum(rows)} web rows${fmtBytes && Number.isFinite(bytes) ? ` (${fmtBytes(bytes)})` : ""} to read for the target in ${fmtNum(slices)} ${slices === 1 ? "slice" : "slices"}`;
  const xs = Number.isFinite(est.extrasEvents)
    ? `, plus all ${fmtNum(est.extrasEvents)} extra-source events of the window (Entra, Defender, Key Vault, Graph), which are never filtered by IP.`
    : ", plus every extra-source event of the window (Entra, Defender, Key Vault, Graph), which are never filtered by IP.";
  return web + xs;
}

/** Rows (objects) from a columns result {colName: array}. */
export function rowsOf(columns) {
  const keys = Object.keys(columns || {});
  const n = keys.length ? columns[keys[0]].length : 0;
  const rows = new Array(n);
  for (let i = 0; i < n; i++) { const r = {}; for (const k of keys) r[k] = columns[k][i]; rows[i] = r; }
  return rows;
}

const VERDICT_RANK = { likely_malicious: 3, suspicious: 2, benign: 1 };
const TIER_RANK = { none: 0, low: 1, medium: 2, high: 3 };
const AI_RANK = { unconfirmed: 0, suspected: 1, confirmed: 2 };

/**
 * Summary of the sessions that are the query itself (scope other than "net"): sessions, anomalies,
 * requests, first and last seen, worst verdict and risk, top patterns and campaigns.
 * columns: the lookup result's sessions.columns (a page as large as the result, at most 5000).
 */
export function summarise(columns) {
  const rows = rowsOf(columns);
  const own = rows.filter((r) => r.scope !== "net");
  const ctx = rows.length - own.length;
  const out = { sessions: own.length, context: ctx, anomalies: 0, requests: 0, first: null, last: null, verdict: null,
    risk: null, verdicts: {}, patterns: [], campaigns: [], entities: [], exec: [], tier: null, statement: null, ai: null };
  const ex = new Map();
  let top = null;
  const pat = new Map(), camp = new Map(), ents = new Set();
  for (const r of own) {
    if (r.anomaly) out.anomalies++;
    out.requests += Number(r.requests) || 0;
    if (Number.isFinite(r.start)) out.first = out.first === null ? r.start : Math.min(out.first, r.start);
    if (Number.isFinite(r.end)) out.last = out.last === null ? r.end : Math.max(out.last, r.end);
    if (r.verdict) {
      out.verdicts[r.verdict] = (out.verdicts[r.verdict] || 0) + 1;
      if ((VERDICT_RANK[r.verdict] || 0) > (VERDICT_RANK[out.verdict] || 0)) out.verdict = r.verdict;
    }
    if (r.risk !== null && r.risk !== undefined) out.risk = Math.max(out.risk ?? 0, r.risk);
    if (r.pattern) pat.set(r.pattern, (pat.get(r.pattern) || 0) + 1);
    if (r.campaign) camp.set(r.campaign, (camp.get(r.campaign) || 0) + 1);
    ents.add(r.entity);
    // two-axis classification (DESIGN.md 13.14 I): execution mix, the highest attack tier, and the
    // statement of the highest-risk session that has one
    const c = r.cls;
    if (c) {
      ex.set(c.p || "unknown", (ex.get(c.p || "unknown") || 0) + 1);
      if ((TIER_RANK[c.tier] ?? -1) > (TIER_RANK[out.tier] ?? -1)) out.tier = c.tier;
      if ((AI_RANK[c.ai] ?? -1) > (AI_RANK[out.ai] ?? -1)) out.ai = c.ai;
    }
    if (r.statement && (top === null || (r.risk ?? -1) > (top.risk ?? -1))) top = r;
  }
  const counted = (m) => [...m].sort((a, b) => b[1] - a[1] || (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));
  out.patterns = counted(pat);
  out.campaigns = counted(camp);
  out.entities = [...ents].sort();
  out.exec = counted(ex);
  if (top) out.statement = { text: top.statement, session_id: top.session_id, risk: top.risk ?? null };
  return out;
}

const shortIso = (s) => (typeof s === "string" && /^\d{4}-\d\d-\d\dT\d\d:\d\d/.test(s) ? `${s.slice(0, 10)} ${s.slice(11, 16)}` : String(s ?? ""));

/**
 * The parts of the targeted-run banner (22.8): {who, window, counts, notEvaluated, partial, claims,
 * noBaseline, withoutBaseline, sessions}. noBaseline: a run without a baseline (22.12; a missing
 * report.target.baseline reads as "used", for runs saved before it).
 */
export function targetBanner(t) {
  if (!t || typeof t !== "object") return null;
  const who = (t.query?.length ? t.query : t.cidrs || []).join(", ");
  const win = t.window && t.window.start ? `${shortIso(t.window.start)} \u2013 ${shortIso(t.window.end)} UTC` : null;
  const n = (x, one, many) => `${Number(x || 0).toLocaleString("en-US")} ${Number(x) === 1 ? one : many}`;
  return {
    who, window: win,
    counts: `${n(t.requests, "request", "requests")}, ${n(t.sessions, "session", "sessions")}`,
    notEvaluated: (t.not_evaluated || []).filter((k) => k !== "learn").map(targetNotEvaluated),
    partial: (t.partial || []).map(targetPartial),
    claims: Number(t.claimed_requests) || 0,
    noBaseline: t.baseline === "none",
    withoutBaseline: t.baseline === "none" ? (t.without_baseline || []).map(targetWithoutBaseline) : [],
    sessions: Number(t.sessions) || 0,
  };
}
