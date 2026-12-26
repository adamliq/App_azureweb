// The IP allow-list in the view models (DESIGN.md 29, splunk/DESIGN.md 27). Pure and
// deterministic, no DOM: the engine worker's ReportModel and the page's answer the same.
//
// The marks are the report's own (engine/allowlist.js apply/finalize): `rows[].allowlist` and
// `anomalies[].allowlist` = {net, conflict: [...]}. A suppressed item is marked with no conflict
// (a Threat IPs row also needs anomalies > 0, R2). Scores and verdicts are never changed: the
// views only leave suppressed items out by default and show them again with one toggle. A report
// without `report.allowlist` is answered exactly as before.

import { Matcher, display, parseItem, MIN_PREFIX, BROAD_PREFIX } from "../../engine/allowlist.js";

const own = (o, k) => o !== null && typeof o === "object" && Object.prototype.hasOwnProperty.call(o, k);
const isObj = (v) => v !== null && typeof v === "object" && !Array.isArray(v);

/** Does the report carry an applied allow-list? (every new key depends on it) */
export const hasAllowlist = (r) => own(r, "allowlist") && isObj(r.allowlist);

/** The mark of a row or anomaly: null | "suppressed" | "conflict" */
export function markOf(x, { row = false } = {}) {
  const m = x && x.allowlist;
  if (!isObj(m)) return null;
  if (Array.isArray(m.conflict) && m.conflict.length) return "conflict";
  if (row && !((x.anomalies || 0) > 0)) return "listed";        // never hidden (R2)
  return "suppressed";
}

/** The allowlisted filter value: "hide" (default) | "show" | "only" | "conflict" */
export const AL_MODES = ["hide", "show", "only", "conflict"];
export const alMode = (r, v) => (!hasAllowlist(r) ? "show" : AL_MODES.includes(v) ? v : "hide");

/** Does an item pass the allowlisted filter? mark: markOf(...) */
export function alPasses(mark, mode) {
  if (mode === "show") return true;
  if (mode === "hide") return mark !== "suppressed";
  if (mode === "only") return mark !== null;
  return mark === "conflict";
}

/** The reasons of a conflict as words (badges, tooltips) */
export const CONFLICT_LABEL = { cisa: "CISA indicator", threat_intel: "threat intelligence", splunk_ti: "Splunk threat intel", kill_chain: "full kill chain" };
export const conflictText = (why) => (Array.isArray(why) ? why.map((w) => CONFLICT_LABEL[w] || w).join(", ") : "");

/** The entry of a net in report.allowlist.hits: {net, reason, expires} or null */
export function hitOf(r, net) {
  const hits = hasAllowlist(r) && Array.isArray(r.allowlist.hits) ? r.allowlist.hits : [];
  for (const h of hits) if (isObj(h) && h.net === net) return { net: h.net, reason: typeof h.reason === "string" ? h.reason : "", expires: h.expires ?? null };
  return null;
}

/** report.allowlist for the views (null without one): counts, conflicts, hits */
export function allowlistInfo(r) {
  if (!hasAllowlist(r)) return null;
  const a = r.allowlist;
  const n = (x) => (typeof x === "number" && Number.isFinite(x) ? x : 0);
  return {
    digest: typeof a.digest === "string" ? a.digest : null, entries: n(a.entries), active: n(a.active), expired: n(a.expired),
    evaluated_at: typeof a.evaluated_at === "string" ? a.evaluated_at : null, expired_hits: n(a.expired_hits),
    matched: { ips: n(a.matched?.ips), anomalies: n(a.matched?.anomalies), campaigns: n(a.matched?.campaigns) },
    suppressed: { ips: n(a.suppressed?.ips), anomalies: n(a.suppressed?.anomalies) },
    hits: (Array.isArray(a.hits) ? a.hits : []).filter(isObj).map((h) => ({ net: String(h.net ?? ""), reason: typeof h.reason === "string" ? h.reason : "",
      expires: h.expires ?? null, ips: n(h.ips), anomalies: n(h.anomalies) })),
    conflicts: (Array.isArray(a.conflicts) ? a.conflicts : []).filter(isObj).map((c) => ({ ip: String(c.ip ?? ""), net: String(c.net ?? ""),
      reason: typeof c.reason === "string" ? c.reason : "", why: Array.isArray(c.why) ? c.why.map(String) : [] })),
    conflicts_more: n(a.conflicts_more),
  };
}

const addrOfEntity = (e) => (typeof e === "string" && e.startsWith("ip:") ? e.slice(3).split("|", 1)[0] : null);

/**
 * One address in this run and the allow-list: {applied, listed, net, reason, expires, conflict,
 * suppressed, anomalies, hidden} (the Investigate banner). Only what the report carries.
 */
export function allowlistOf(r, { ip = "" } = {}) {
  const a = String(ip || "").trim();
  if (!hasAllowlist(r) || !a) return { applied: hasAllowlist(r), listed: false };
  const rows = Array.isArray(r.ips?.rows) ? r.ips.rows : [];
  const row = rows.find((x) => x && x.ip === a) || null;
  let mark = row && isObj(row.allowlist) ? row.allowlist : null;
  let nAn = 0, hidden = 0;
  for (const x of r.anomalies || []) {
    if (x?.kind !== "ip" || addrOfEntity(x.entity) !== a || !isObj(x.allowlist)) continue;
    nAn++;
    if (!(x.allowlist.conflict || []).length) hidden++;
    if (!mark) mark = x.allowlist;
  }
  if (!mark) return { applied: true, listed: false };
  const h = hitOf(r, mark.net) || { net: mark.net, reason: "", expires: null };
  const conflict = Array.isArray(mark.conflict) ? [...mark.conflict] : [];
  return { applied: true, listed: true, net: h.net, reason: h.reason, expires: h.expires, conflict,
    suppressed: !conflict.length && (row ? (row.anomalies || 0) > 0 : nAn > 0), anomalies: nAn, hidden };
}

/**
 * What allow-listing `net` would do in this run (the confirm dialog of "Allow-list this IP"):
 * {anomalies, rows, conflict: [...]} from the report's own evidence: the CISA hits, WEB-031, the
 * Splunk TI and a full kill chain of the covered addresses. Display only; the engine decides.
 */
export function allowlistPreviewIp(r, { net = "" } = {}) {
  const m = new Matcher([{ net: String(net || "") }]);
  const rows = Array.isArray(r.ips?.rows) ? r.ips.rows : [];
  const why = new Set();
  let nRows = 0, nAn = 0, nHide = 0;
  const conflictAddr = new Set();
  const ctxIps = isObj(r.context) && isObj(r.context.ips) ? r.context.ips : {};
  for (const x of rows) {
    if (!x || m.find(x.ip) === null) continue;
    nRows++;
    if (x.cisa !== null && x.cisa !== undefined) { why.add("cisa"); conflictAddr.add(x.ip); }
    if (x.full_chain === true) { why.add("kill_chain"); conflictAddr.add(x.ip); }
    if ((isObj(x.ctx) && ((isObj(x.ctx.ti) && x.ctx.ti.hit === true) || (typeof x.ctx.tm === "number" && x.ctx.tm > 0)))
      || (own(ctxIps, x.ip) && isObj(ctxIps[x.ip]) && (ctxIps[x.ip].ti || ctxIps[x.ip].activity))) { why.add("splunk_ti"); conflictAddr.add(x.ip); }
  }
  const anAddr = [];
  for (const a of r.anomalies || []) {
    const ad = a?.kind === "ip" ? addrOfEntity(a.entity) : null;
    if (!ad || m.find(ad) === null) continue;
    nAn++;
    anAddr.push(ad);
    if (a.cisa) { why.add("cisa"); conflictAddr.add(ad); }
    if ((a.signals || []).some((s) => isObj(s) && s.kind === "threat_intel_ip")) { why.add("threat_intel"); conflictAddr.add(ad); }
  }
  for (const ad of anAddr) if (!conflictAddr.has(ad)) nHide++;
  return { rows: nRows, anomalies: nAn, hides: nHide, conflict: [...why].sort() };
}

/** "/24" (IPv4) or "/64" (IPv6) of an exact address: the dialog's wider choice */
export function widerNet(ip) {
  const r = parseItem(String(ip || ""));
  if (r.code || !r.net) return null;
  const p = r.v === 4 ? 24 : 64;
  if (r.p <= p) return null;
  const w = parseItem(`${String(ip).split("/")[0]}/${p}`);
  // host bits are set by construction: the masked net is the suggestion
  return w.net || null;
}

/** Validate one IP or CIDR as typed: {net, code, broad} (code null when valid) */
export function checkItem(text) {
  const t = String(text || "").trim();
  const r = parseItem(t);
  return { net: r.net, code: r.code, broad: !r.code && r.p < BROAD_PREFIX[r.v], v: r.v, p: r.p };
}

export { Matcher, display, MIN_PREFIX, BROAD_PREFIX };
