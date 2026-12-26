// The Splunk context view model (design ctx 11) over `report.context` and the rows' `ctx` keys:
// the Threat IPs ES column text, the ES filter and sort key, the "Splunk context" tile, the gap
// and closed-but-malicious lists, the panel of one address, the status chip, the notes, the
// Incident Review and Search links, and the Assets marks. Pure and deterministic (no clock: the
// callers pass `now`), so the engine worker and the page's ReportModel answer the same.
//
// Every Splunk string here is data: it is only ever put in text nodes, titles or URL parameters
// built with URLSearchParams, never in markup or chart labels (design 10, UX14).

import { hasAllowlist, markOf } from "./allowlist.js";
import { CTX_REASON, CTX_SIDE_LABEL, CTX_OWNER_LABEL, CTX_SEEN_LABEL, CTX_FILTERS, ctxReason, ctxPartial, sigLabel } from "../labels.js";

const isObj = (x) => x !== null && typeof x === "object" && !Array.isArray(x);
const num = (x) => (typeof x === "number" && Number.isFinite(x) ? x : null);
const cmpStr = (a, b) => (a < b ? -1 : a > b ? 1 : 0);
const fmtN = (n) => (num(n) === null ? "\u2013" : Number(n).toLocaleString("en-US", { maximumFractionDigits: 2 }));

export const CTX_STALE_S = 86400;
export const CTX_MARKS_MAX_SHARE = 0.3;
export const EVENT_ID_RE = /^[A-Za-z0-9._:@-]{1,200}$/;
export const LOCALE_RE = /^[a-z]{2}(-[A-Z]{2})?$/;
const FIELD_RE = /^[A-Za-z][A-Za-z0-9_]{0,63}$/;
const V4_RE = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;
const V6_RE = /^[0-9a-f:]{2,39}$/;
const OK = new Set(["ok", "partial"]);

/** The report's context block (v1), or null. */
export const ctxOf = (r) => (r && isObj(r.context) && r.context.version === 1 ? r.context : null);
/** A source's block, or {} */
export const srcOf = (c, name) => (c && isObj(c.sources) && isObj(c.sources[name]) ? c.sources[name] : {});
/** Did a source answer (ok or partial)? */
export const sourceOk = (c, name) => OK.has(srcOf(c, name).status);

/** The fixed reason text of a source that did not answer, or null. */
export function sourceReason(c, name) {
  const s = srcOf(c, name);
  if (OK.has(s.status)) return null;
  if (s.status === "off") return CTX_REASON.disabled;
  return ctxReason(s.reason || (s.status === "not_available" ? "no_es" : "error"));
}

/** "ES as of <relative>" and whether the status/owner/open columns are stale (UX7). */
export function asOf(c, now) {
  const t = num(c?.fetched_at);
  if (t === null) return { text: "ES as of an unknown time", stale: true, age: null };
  const age = Math.max(0, (num(now) ?? t) - t);
  const rel = age < 90 ? "just now" : age < 3600 ? `${Math.round(age / 60)} min ago` : age < 172800 ? `${Math.round(age / 3600)} h ago` : `${Math.round(age / 86400)} days ago`;
  return { text: `ES as of ${rel}`, stale: age > CTX_STALE_S, age };
}

// ------------------------------------------------------------------ the row cell (11.1)

/** The Threat IPs "ES context (not scored)" cell: {parts: [{t, glyph?, kind}], title, empty} */
export function ctxCell(row, c, now = null) {
  const x = row?.ctx;
  const nb = srcOf(c, "notables");
  if (!c || !isObj(x)) return { parts: [{ t: "\u2013", kind: "none" }], title: c ? "not looked up: only the listed Threat IPs in the scope are" : "no Splunk context in this run", empty: true };
  const parts = [], lines = [];
  const failed = Array.isArray(c.failed) && c.failed.includes(row.ip);
  if (x.nb === null || x.nb === undefined) {
    const why = failed ? "lookup failed for this address (its search chunk failed or was cut): not 0" : sourceReason(c, "notables") || "not looked up";
    parts.push({ t: failed ? "lookup failed" : "\u2013", kind: "none" });
    lines.push(`Notables: ${why}`);
  } else if (x.nb > 0) {
    const raw = nb.mode === "raw";
    if (x.open > 0) parts.push({ t: `${fmtN(x.nb)} \u00b7 `, kind: "nb" }, { t: `${fmtN(x.open)} open`, glyph: "\u25cf", kind: "open" });
    else if (x.open === null && !raw) parts.push({ t: `${fmtN(x.nb)} \u00b7 ?`, kind: "nb" });
    else parts.push({ t: fmtN(x.nb), kind: "nb" });
  } else parts.push({ t: "0", kind: "nb" });
  if (num(x.risk) !== null && x.risk > 0) parts.push({ t: `ES risk ${fmtN(Math.round(x.risk))}`, kind: "risk" });
  if (num(x.tm) !== null && x.tm > 0) parts.push({ t: "ES threat match", kind: "tm" });
  const ti = srcOf(c, "ti");
  if (ti.mode === "display" && isObj(x.ti) && x.ti.hit) parts.push({ t: `TI (not scored) ${x.ti.w ?? ""}`.trim(), kind: "ti" });
  const ipc = isObj(row.ctx_ips) ? row.ctx_ips : isObj(c.ips) ? c.ips[row.ip] : null;
  const rules = ipc?.notables?.rules || [];
  for (const r of rules.slice(0, 3)) lines.push(`${r.title || r.rule} (${(r.sides || []).map((s) => CTX_SIDE_LABEL[s] || s).join(", ") || "side unknown"}): ${fmtN(r.n)}`);
  if (rules.length > 3 || ipc?.notables?.rules_more) lines.push(`and ${fmtN(rules.length - 3 + (ipc?.notables?.rules_more || 0))} more rules`);
  if (x.prior > 0) lines.push(`before the window: ${fmtN(x.prior)}`);
  if ((x.risk === null || x.risk === undefined) && !sourceOk(c, "risk")) lines.push(`Risk: ${sourceReason(c, "risk")}`);
  else if (x.risk === null || x.risk === undefined) lines.push("Risk: lookup failed for this address (its search chunk failed or was cut): not 0");
  lines.push(asOf(c, now).text);
  return { parts, title: `ES context, never used for the verdict. ${lines.join(" \u00b7 ")}`, empty: false };
}

/** The Verdict cell's TI tag (feed mode, fed): {text, title} or null. */
export function tiTag(row, c) {
  const t = row?.ctx?.ti;
  if (!c || !isObj(t) || !t.hit || !t.fed || srcOf(c, "ti").mode !== "feed") return null;
  return { text: "TI", title: `Fed WEB-031 (scored); weight ${t.w ?? "none"}` };
}

/** The ES column's sort key (used only when the user sorts by that column, UX4). */
export function ctxSortKey(row) {
  const x = row?.ctx;
  if (!isObj(x)) return [-2, -2, -2, -2];
  const v = (k) => (num(x[k]) === null ? -1 : x[k]);
  return [v("open"), v("nb"), v("tm"), v("risk")];
}

/** The ES filter (11.1): does a row pass? `srcOnly` keeps notables with the address as source. */
export function ctxWant(row, filter, { srcOnly = false, hideTiOnly = true, context = null } = {}) {
  if (!filter || filter === "any") return true;
  const x = row?.ctx;
  if (!isObj(x)) return false;
  const nb = () => {
    if (!srcOnly) return x.nb > 0;
    const s = context?.ips?.[row.ip]?.notables?.by_side;
    return isObj(s) && (s.src || 0) > 0;
  };
  switch (filter) {
    case "notables": return nb();
    case "open": return x.open > 0 && (!srcOnly || nb());
    case "prior": return x.prior > 0 && (!srcOnly || nb());
    case "gap": return x.gap === true && !(hideTiOnly && x.ti_only === true);
    case "closed": return x.cd === true && (!srcOnly || nb());
    case "ti": return isObj(x.ti) && x.ti.hit === true;
    case "risk": return num(x.risk) !== null && x.risk > 0;
    case "near": return x.near === true && (!srcOnly || nb());
    default: return true;
  }
}

/** The ES filter options that apply: [key, label, disabled reason | null] */
export function ctxFilterOptions(c, { pending = false } = {}) {
  if (!c) return [];
  const raw = srcOf(c, "notables").mode === "raw";
  return CTX_FILTERS.map(([k, label, src]) => {
    let why = null;
    if (pending && k !== "any") why = "the ES context is still loading";
    else if (src && !sourceOk(c, src)) why = sourceReason(c, src);
    else if (raw && (k === "open" || k === "closed")) why = "the notable macro was not found: the workflow status is unknown";
    return [k, label, why];
  });
}

// ------------------------------------------------------------------ tile, gap and closed lists

/** The rows whose `ctx` passes `pred`, by max_risk then requests then address. */
function rowsBy(r, pred) {
  const rows = (r?.ips?.rows || []).filter((x) => x && typeof x.ip === "string" && isObj(x.ctx) && pred(x));
  return rows.sort((a, b) => (num(b.max_risk) ?? -1) - (num(a.max_risk) ?? -1) || (b.requests || 0) - (a.requests || 0) || cmpStr(a.ip, b.ip));
}

/** The "Splunk context" tile (UX6): three sub-lines, each a filter. */
export function ctxTile(r) {
  const c = ctxOf(r);
  if (!c) return null;
  const t = c.totals || {};
  const nbOk = sourceOk(c, "notables");
  const raw = srcOf(c, "notables").mode === "raw";
  return {
    notables: nbOk ? { n: t.ips_notables ?? 0, open: raw ? null : t.ips_open ?? 0 } : null,
    gap: nbOk ? { n: Math.max(0, (t.gap ?? 0) - (t.gap_ti_only ?? 0)), tiOnly: t.gap_ti_only ?? 0 } : null,
    closed: nbOk && !raw ? { n: t.closed_disagree ?? 0 } : null,
    reason: nbOk ? null : sourceReason(c, "notables"),
    lookback: c.lookback_days ?? null,
  };
}

/** The gap list (UX5): likely malicious, no notable in the look-back; TI-only hidden by default. */
export function gapList(r, { hideTiOnly = true } = {}) {
  const c = ctxOf(r);
  if (!c || !sourceOk(c, "notables")) return { available: false, rows: [], hidden: 0, window: null, raw: false };
  // a suppressed allow-listed address is not a coverage gap (DESIGN.md 29); without a list nothing changes
  const all = rowsBy(r, (x) => x.ctx.gap === true && !(hasAllowlist(r) && markOf(x, { row: true }) === "suppressed"));
  const rows = hideTiOnly ? all.filter((x) => x.ctx.ti_only !== true) : all;
  return { available: true, rows: rows.map(gapRow), hidden: all.length - rows.length, window: Array.isArray(c.gap_window) ? c.gap_window : null,
    raw: srcOf(c, "notables").mode === "raw" };
}

const gapRow = (x) => ({ ip: x.ip, max_risk: num(x.max_risk), requests: x.requests || 0, driver: x.ctx.driver || null,
  driverLabel: x.ctx.driver ? sigLabel(x.ctx.driver) : null, tiOnly: x.ctx.ti_only === true, verdict: x.verdict || null });

/** "ES closed it, webprint disagrees" (UX5d): macro mode only. */
export function closedList(r) {
  const c = ctxOf(r);
  if (!c || !sourceOk(c, "notables") || srcOf(c, "notables").mode === "raw") return { available: false, rows: [] };
  return { available: true, rows: rowsBy(r, (x) => x.ctx.cd === true).map((x) => ({ ...gapRow(x), nb: x.ctx.nb,
    dispo: c.ips?.[x.ip]?.notables?.benign_dispo === true })) };
}

// ------------------------------------------------------------------ status chip and notes

/** The status chip: "Splunk context: ES 8.2 · notables ✓ · risk – (no access) · ip_intel ✓ 351 fed · as of …" */
export function chipParts(c, now = null) {
  if (!c) return null;
  const v = c.es?.present ? `ES ${String(c.es.version || "").split(".").slice(0, 2).join(".") || "?"}` : "ES not found";
  const one = (name) => {
    const s = srcOf(c, name), label = { ti: "ip_intel", notables: "notables", risk: "risk", threat_activity: "threat matches" }[name];
    if (s.status === "off") return null;
    if (OK.has(s.status)) {
      const fed = name === "ti" && s.mode === "feed" && isObj(s.feed) ? ` ${fmtN((s.feed.exact || 0) + (s.feed.ranges || 0))} fed` : "";
      return { name, text: `${label} \u2713${s.status === "partial" ? " (partial)" : ""}${fed}`, ok: true, title: s.status === "partial" ? (s.partial || []).map(ctxPartial).join("; ") : "" };
    }
    return { name, text: `${label} \u2013 (${(s.reason || "error").replace(/_/g, " ")})`, ok: false, title: sourceReason(c, name) };
  };
  return { es: v, sources: ["notables", "risk", "threat_activity", "ti"].map(one).filter(Boolean), asOf: asOf(c, now) };
}

/** The notes under the table (11.1): coverage, mode and plan, partial reasons, excluded rules. */
export function ctxNotes(c) {
  if (!c) return [];
  const out = [], sc = c.scope || {};
  out.push(`Splunk context covers ${fmtN(sc.looked_up ?? sc.ips)} of ${fmtN(sc.rows)} listed IPs; not looked up: non-global ${fmtN(sc.non_global || 0)}, infrastructure ${fmtN(sc.infra || 0)}, IPv6 skipped ${fmtN(sc.v6_skipped || 0)}${sc.invalid ? `, not canonical ${fmtN(sc.invalid)}` : ""}${(sc.ips || 0) > (sc.looked_up ?? sc.ips) ? `, over the cap of ${fmtN(sc.cap)}` : ""}.`);
  const nb = srcOf(c, "notables");
  if (OK.has(nb.status)) {
    out.push(nb.mode === "raw" ? "Notables are read from index=notable without the ES notable macro: there is no workflow status, urgency is the ES severity, and any notable counts as coverage."
      : `Notables use the ES notable macro (plan ${nb.plan || "?"})${nb.status_known === false ? "; the workflow status could not be read, so open counts are unknown" : ""}.`);
    if (nb.excluded) out.push(`Excluded ${fmtN(nb.excluded)} notables by rule name (${(nb.excluded_rules || []).map(([k, n]) => `${k} \u00d7${fmtN(n)}`).join(", ")}).`);
    if (nb.effective_earliest && nb.requested_earliest && nb.effective_earliest > nb.requested_earliest) {
      out.push(`Notables available from ${new Date(nb.effective_earliest * 1000).toISOString().slice(0, 10)} (your role or retention starts later than the ${fmtN(c.lookback_days)}-day look-back).`);
    }
  }
  for (const name of ["ti", "notables", "risk", "threat_activity"]) {
    const s = srcOf(c, name);
    if (s.status === "partial" && (s.partial || []).length) out.push(`${{ ti: "ip_intel", notables: "Notables", risk: "Risk", threat_activity: "Threat matches" }[name]} is partial: ${s.partial.map(ctxPartial).join("; ")}.`);
  }
  const ti = srcOf(c, "ti");
  if (ti.status === "error" && ti.mode === "feed") out.push("WEB-031 did not use ip_intel in this run: it used the static threat_ips list only.");
  const g = ti.guard;
  if (isObj(g) && (g.total_dropped || (g.dropped || []).length || g.truncated)) {
    out.push(g.truncated ? "Too many addresses near the threat intel ranges to check them: no range fed WEB-031."
      : g.total_dropped ? `The threat intel ranges together matched ${fmtN(g.range_effect)} of ${fmtN(g.window_total)} addresses: no range fed WEB-031.`
        : `${fmtN(g.dropped.length)} threat intel ranges matched too many addresses and did not feed WEB-031.`);
  }
  if (c.es?.present && String(c.es.version || "").startsWith("8")) out.push("ES 8: findings hidden in the analyst queue still count here.");
  out.push("ES context counts IP-notable pairs, not notables; it never changes a verdict.");
  return out;
}

// ------------------------------------------------------------------ panel (11.2)

const toSides = (xs) => (xs || []).map((s) => CTX_SIDE_LABEL[s] || s);

/** The context panel of one address (Investigate, session panel). */
export function ctxPanel(r, ip, now = null) {
  const c = ctxOf(r);
  if (!c) return { available: false };
  const a = String(ip || "").trim().toLowerCase();
  const row = (r?.ips?.rows || []).find((x) => x && typeof x.ip === "string" && x.ip.toLowerCase() === a) || null;
  const sc = c.scope || {};
  const base = { available: true, ip: row ? row.ip : a, es: c.es || null, fetchedAt: c.fetched_at ?? null, asOf: asOf(c, now), scope: { looked_up: sc.looked_up ?? sc.ips ?? 0, rows: sc.rows ?? 0 } };
  if (!row || !isObj(row.ctx)) return { ...base, inScope: false };
  const x = row.ctx, ipc = isObj(c.ips?.[row.ip]) ? c.ips[row.ip] : {};
  const tiS = srcOf(c, "ti"), nbS = srcOf(c, "notables"), rkS = srcOf(c, "risk"), taS = srcOf(c, "threat_activity");
  const hit = (tiS.hits?.list || []).find((h) => h.ip === row.ip) || null;
  let attribution = null;
  if ((row.attribution?.forwarded || 0) > 0) attribution = "claimed via a trusted X-Forwarded-For hop";
  else if (hit?.attribution === "claimed") attribution = "spoofed or untrusted X-Forwarded-For: WEB-031 did not fire on this address";
  const failed = Array.isArray(c.failed) && c.failed.includes(row.ip);
  const ti = !OK.has(tiS.status) ? { ok: false, reason: sourceReason(c, "ti") }
    : { ok: true, mode: tiS.mode, hit: !!x.ti?.hit, fed: !!ipc.ti?.fed, w: ipc.ti?.w ?? null, more: ipc.ti?.more || 0,
      entries: (ipc.ti?.entries || []).map((e) => ({ entry: e.entry, key: e.threat_key, weight: e.weight ?? null, description: e.description ?? null, fed: !!e.fed })),
      seenIn: (ipc.ti?.seen_in || []).map((s) => CTX_SEEN_LABEL[s] || s), attribution };
  const n = ipc.notables;
  const notables = !OK.has(nbS.status) ? { ok: false, reason: sourceReason(c, "notables") }
    : failed && x.nb === null ? { ok: false, reason: "lookup failed for this address (its search chunk failed or was cut): not 0", failed: true }
      : { ok: true, raw: nbS.mode === "raw", statusKnown: nbS.status_known !== false && nbS.mode !== "raw", n: x.nb ?? 0, open: x.open, prior: x.prior ?? 0,
        in: n?.in ?? 0, after: n?.after ?? 0, near: x.near === true, tm: x.tm ?? 0, tmRules: n?.tm?.rules || [], bySide: n?.by_side || {},
        urgencyLabel: nbS.urgency_source === "severity" || nbS.mode === "raw" ? "ES severity" : "ES urgency",
        rulesMore: n?.rules_more || 0, rulesCut: n?.rules_cut || 0,
        rules: (n?.rules || []).map((q) => ({ rule: q.rule, title: q.title || q.rule, sides: toSides(q.sides), n: q.n, prior: q.prior, in: q.in, after: q.after,
          open: q.open, urgency: q.urgency, status: q.status ?? null, owner: q.owner ? CTX_OWNER_LABEL[q.owner] || "assigned" : null,
          disposition: q.disposition ?? null, last: q.last ?? null, eventId: typeof q.event_id === "string" && EVENT_ID_RE.test(q.event_id) ? q.event_id : null,
          eventTime: q.event_time ?? null })) };
  const k = ipc.risk;
  // null vs 0 (UX26): a risk source that is ok or partial still leaves x.risk null for an
  // address whose chunk failed or was cut; that is "lookup failed", never "ES risk score 0"
  const risk = !OK.has(rkS.status) ? { ok: false, reason: sourceReason(c, "risk") }
    : x.risk === null || x.risk === undefined ? { ok: false, reason: "lookup failed for this address (its search chunk failed or was cut): not 0", failed: true }
    : { ok: true, score: x.risk ?? 0, events: k?.events || { object: 0, threat: 0, other: 0 }, prior: k?.prior ?? 0,
      rules: (k?.rules || []).map(([rule, side, score, cnt]) => ({ rule, side: CTX_SIDE_LABEL[side] || side, score, n: cnt })), rulesMore: k?.rules_more || 0 };
  const activity = taS.status === "off" ? null : !OK.has(taS.status) ? { ok: false, reason: sourceReason(c, "threat_activity") }
    : { ok: true, n: ipc.activity?.n ?? 0, collections: ipc.activity?.collections || [], first: ipc.activity?.first ?? null, last: ipc.activity?.last ?? null };
  return { ...base, inScope: true, row: { ip: row.ip, verdict: row.verdict || null }, ti, notables, risk, activity, shared: x.shared === true,
    near: x.near, gap: x.gap, cd: x.cd, window: c.window || null, lookback: c.lookback_days ?? null, stale: asOf(c, now).stale };
}

/** An ES risk score for display: "140", a fraction under 0.5 "<1" (never "0"); null when absent,
 * failed, no access or not above 0. */
export function riskText(score) {
  const v = num(score);
  if (v === null || !(v > 0)) return null;
  return Math.round(v) > 0 ? fmtN(Math.round(v)) : "<1";
}

/** The compact line (session panel, Assets pinned detail): "ES context: 5 notables (2 open) · ES risk 140 · TI 80 (scored)" */
export function compactLine(p) {
  if (!p?.available) return null;
  if (!p.inScope) return "ES context: not looked up (only the listed Threat IPs are)";
  const out = [];
  const nb = p.notables;
  if (!nb.ok) out.push(nb.failed ? "notables: lookup failed" : "notables: \u2013");
  else out.push(`${fmtN(nb.n)} ${nb.n === 1 ? "notable" : "notables"}${nb.n > 0 && nb.open !== null && nb.open !== undefined ? ` (${fmtN(nb.open)} open)` : nb.n > 0 && !nb.raw ? " (open ?)" : ""}`);
  if (p.risk.ok && riskText(p.risk.score) !== null) out.push(`ES risk ${riskText(p.risk.score)}`);
  else if (p.risk.failed) out.push("ES risk: lookup failed");
  if (p.ti.ok && p.ti.hit) out.push(`TI${p.ti.w === null ? "" : ` ${p.ti.w}`} (${p.ti.fed ? "scored" : "not scored"})`);
  return `ES context: ${out.join(" \u00b7 ")}`;
}

// ------------------------------------------------------------------ links (10, UX11, UX12)

/** The page locale from a pathname ("/fr-FR/app/..."), else en-US */
export function localeOf(pathname) {
  const seg = String(pathname || "").split("/").filter(Boolean)[0] || "";
  return LOCALE_RE.test(seg) ? seg : "en-US";
}

function sameOrigin(path, loc) {
  if (!loc || typeof loc.origin !== "string" || !/^https?:\/\/[^/]+$/.test(loc.origin)) return null;
  const u = new URL(path, loc.origin);
  if (u.origin !== loc.origin) return null;
  return u;
}

/**
 * The Incident Review link of one notable, or null: built in code (no template), the event id
 * validated, the parameters through URLSearchParams, same origin only.
 */
export function incidentReviewUrl({ eventId, eventTime = null, location: loc = globalThis.location, root = "" } = {}) {
  if (typeof eventId !== "string" || !EVENT_ID_RE.test(eventId)) return null;
  const locale = localeOf(loc?.pathname);
  const rt = typeof root === "string" && /^(\/[A-Za-z0-9._-]+)*$/.test(root) ? root : "";
  const u = sameOrigin(`${rt}/${locale}/app/SplunkEnterpriseSecuritySuite/incident_review`, loc);
  if (!u || !u.pathname.startsWith(`${rt}/${locale}/app/`)) return null;
  const t = num(eventTime);
  const q = new URLSearchParams();
  q.set("earliest", t !== null ? String(Math.floor(t) - 86400) : "-90d@d");
  q.set("latest", t !== null ? String(Math.floor(t) + 86400) : "now");
  q.set("search", `event_id=${eventId}`);
  u.search = q.toString();
  return u.href;
}

/** "Show in Search": the notables of one address in this app's Search, built from a validated
 * address and validated field names only; same origin; null otherwise. */
export function notablesSearchUrl({ ip, fields = [], earliest = null, location: loc = globalThis.location, root = "", app = "webprint" } = {}) {
  const a = String(ip || "");
  if (!(V4_RE.test(a) || (V6_RE.test(a) && a.includes(":")))) return null;
  const fs = (fields || []).filter((f) => typeof f === "string" && FIELD_RE.test(f) && !/^wp_/i.test(f));
  if (!fs.length || !/^[A-Za-z0-9_.-]{1,64}$/.test(app)) return null;
  const locale = localeOf(loc?.pathname);
  const rt = typeof root === "string" && /^(\/[A-Za-z0-9._-]+)*$/.test(root) ? root : "";
  const u = sameOrigin(`${rt}/${locale}/app/${app}/search`, loc);
  if (!u || !u.pathname.startsWith(`${rt}/${locale}/app/`)) return null;
  const spl = a.includes(":") ? `search index=notable | where ${fs.map((f) => `cidrmatch("${a}/128", '${f}')`).join(" OR ")}`
    : `search index=notable TERM(${a}*) | where ${fs.map((f) => `'${f}'=="${a}"`).join(" OR ")}`;
  const q = new URLSearchParams({ q: spl });
  if (num(earliest) !== null) q.set("earliest", String(Math.floor(earliest)));
  q.set("latest", "now");
  u.search = q.toString();
  return u.href;
}

/** Imported reports from another ES site: links disabled (UX16). */
export function linksAllowed(c, { inSplunk = false, readOnly = false, siteEs = null } = {}) {
  if (!inSplunk || !c?.es?.present) return false;
  if (!readOnly) return true;
  const maj = (v) => String(v || "").split(".")[0];
  return !!siteEs?.present && maj(siteEs.version) === maj(c.es.version);
}

// ------------------------------------------------------------------ Assets marks (11.6)

/** The ES mark of an address: "open" (●), "notable" (○) or null, with the TI flag. `openUnknown`:
 * a ○ whose open status the report does not have (raw mode, status not known: ctx.open null);
 * it never reads "none open". */
export function assetMark(row) {
  const x = row?.ctx;
  if (!isObj(x)) return null;
  const nb = x.nb > 0 ? (x.open > 0 ? "open" : "notable") : null;
  const ti = isObj(x.ti) && x.ti.hit === true;
  if (!nb && !ti) return null;
  // the ES risk score rides along on a marked address (display only; null when absent, failed
  // or no access: never "0")
  const risk = num(x.risk) !== null && x.risk > 0 ? x.risk : null;
  const openUnknown = nb === "notable" && num(x.open) === null;
  return { mark: nb, openUnknown, ti, fed: ti && x.ti.fed === true, w: ti ? x.ti.w ?? null : null, risk, glyph: nb === "open" ? "\u25cf" : nb ? "\u25cb" : "" };
}

/** The 30 % rule over the visible address columns: {share, defaultOn, note}. `marked`: has(ip). */
export function marksDefault(marked, ips) {
  const n = (ips || []).length;
  const k = (ips || []).filter((ip) => marked(ip)).length;
  const share = n ? k / n : 0;
  const on = share <= CTX_MARKS_MAX_SHARE;
  return { share, defaultOn: on,
    note: on ? null : `ES context marks are off: ${Math.round(100 * share)}% of the visible address columns would be marked (over ${Math.round(100 * CTX_MARKS_MAX_SHARE)}%).` };
}

/** The marks of the Assets IP columns: {byIp: Map, share, defaultOn, note} (the 30 % rule) */
export function assetMarks(r, ips) {
  const c = ctxOf(r);
  if (!c) return { available: false, byIp: new Map(), share: 0, defaultOn: false, note: null };
  const rows = new Map((r?.ips?.rows || []).filter((x) => x && typeof x.ip === "string").map((x) => [x.ip, x]));
  const byIp = new Map();
  for (const ip of ips || []) {
    const m = assetMark(rows.get(ip));
    if (m) byIp.set(ip, m);
  }
  return { available: true, byIp, ...marksDefault((ip) => byIp.has(ip), ips) };
}

/**
 * The Assets view's ES marks over the report's asset columns (plain data, structured-cloneable):
 * {available, ips: {ip: mark}, lines: {ip: compact line}, camps: {K: {open, notable, ti}}}.
 * `ips` holds the marked addresses only; `lines` every address column in the context scope (the
 * pinned detail); `camps` the members of a campaign column with a mark (its label "· 3●"):
 * {open, notable (none open), unknown (open status not known), ti}.
 * No report.context: {available: false} and the view shows nothing.
 */
export function assetMarksOf(r) {
  const c = ctxOf(r);
  if (!c) return { available: false };
  const a = r?.assets;
  const cf = Array.isArray(a?.cols?.fields) ? a.cols.fields : [];
  const ki = cf.indexOf("kind"), kk = cf.indexOf("key");
  const cols = (Array.isArray(a?.cols?.data) ? a.cols.data : []).map((v) => ({ kind: v?.[ki], key: String(v?.[kk] ?? "") }));
  const rows = new Map((r?.ips?.rows || []).filter((x) => x && typeof x.ip === "string").map((x) => [x.ip, x]));
  const ips = {}, lines = {}, camps = {};
  for (const col of cols) {
    if (col.kind === 1) continue;
    const row = rows.get(col.key);
    const m = assetMark(row);
    if (m) ips[col.key] = m;
    if (isObj(row?.ctx)) lines[col.key] = compactLine(ctxPanel(r, col.key));
  }
  const members = new Map((r?.campaigns || []).filter((x) => x && typeof x.id === "string").map((x) => [x.id, Array.isArray(x.ips) ? x.ips : []]));
  for (const col of cols) {
    if (col.kind !== 1) continue;
    let open = 0, notable = 0, unknown = 0, ti = 0;
    for (const ip of members.get(col.key) || []) {
      const m = assetMark(rows.get(ip));
      if (!m) continue;
      if (m.mark === "open") open++;
      else if (m.mark && m.openUnknown) unknown++;
      else if (m.mark) notable++;
      if (m.ti) ti++;
    }
    if (open || notable || unknown || ti) camps[col.key] = { open, notable, unknown, ti };
  }
  return { available: true, ips, lines, camps };
}

/** A campaign column's mark suffix: " · 3●" (open), else " · 2○" (notables, none open or open
 * status unknown), else "" (TI only:
 * the Table and the detail say it). */
export function campMarkLabel(k) {
  if (!k) return "";
  if (k.open) return ` \u00b7 ${k.open}\u25cf`;
  if (k.notable || k.unknown) return ` \u00b7 ${(k.notable || 0) + (k.unknown || 0)}\u25cb`;
  return "";
}

/** A campaign column's mark text: ", 3 members with an open ES notable, 1 with threat intel". */
export function campMarkText(k) {
  if (!k) return "";
  const out = [];
  if (k.open) out.push(`, ${k.open} ${k.open === 1 ? "member" : "members"} with an open ES notable`);
  if (k.notable) out.push(`, ${k.notable} ${k.notable === 1 ? "member" : "members"} with ES notables (none open)`);
  // the report does not have the open status (raw mode, status not known): never "none open"
  if (k.unknown) out.push(`, ${k.unknown} ${k.unknown === 1 ? "member" : "members"} with ES notables (open status unknown)`);
  if (k.ti) out.push(`, ${k.ti} with threat intel`);
  return out.join("");
}

/** The Assets Table view's "ES context" cell text suffix. */
export function assetMarkText(m) {
  if (!m) return "";
  const out = [];
  if (m.mark === "open") out.push(", open ES notable");
  else if (m.mark) out.push(m.openUnknown ? ", ES notable (open status unknown)" : ", ES notable");
  // a fraction under 0.5 reads "<1", never "ES risk 0" (the compact line uses the same rule)
  if (riskText(m.risk) !== null) out.push(`, ES risk ${riskText(m.risk)}`);
  // scored only when the entry fed WEB-031; display-mode and unfed hits are context only (UX3)
  if (m.ti) out.push(`, threat intel${m.w === null ? "" : ` ${m.w}`} (${m.fed ? "scored" : "not scored"})`);
  return out.join("");
}

/** The summary ReportModel hands the views (no per-address map: that is the panel's). */
export function ctxSummary(r, now = null) {
  const c = ctxOf(r);
  if (!c) return { available: false };
  const { ips: _ips, ...rest } = c;
  return { available: true, ...rest, tile: ctxTile(r), chip: chipParts(c, now), notes: ctxNotes(c), filters: ctxFilterOptions(c) };
}
