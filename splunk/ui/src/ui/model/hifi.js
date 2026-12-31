// High-fidelity Threat IPs and the per-IP AI fidelity in the app (DESIGN.md 30, splunk/DESIGN.md
// 28): the view model over engine/hifi.js and engine/aifid.js. Pure functions of the report (the
// engine worker's ReportModel and the page's answer the same); the selection is memoised per
// report and recomputed when the allow-list, the threat list or the Splunk context changes (they
// are replaced, not edited, by allowlist.apply and context.attach). A view and an export: nothing
// here changes a score, a verdict, a ranking or a campaign, and the AI state is never a criterion.

import { evaluate, exportHifi, fileName, familiesOf, FAMILIES, FAMILY_NAME } from "../../engine/hifi.js";
import { reasons as aifidReasons } from "../../engine/aifid.js";
import { hasAllowlist } from "./allowlist.js";
import { BEHAVIOUR_ONLY } from "../labels.js";

const isObj = (v) => v !== null && typeof v === "object" && !Array.isArray(v);
const rowsOf = (r) => (isObj(r?.ips) && Array.isArray(r.ips.rows) ? r.ips.rows : null);
export { FAMILIES, FAMILY_NAME };

/** The hifi_* thresholds of the run (report.classify.config echoes them), plus the run's network
 * lists when the engine knows them (trusted proxies, allow_cidrs and Front Door back ends keep an
 * address off the plain IP list). */
export function hifiCfg(r, extra = null) {
  const c = isObj(r?.classify?.config) ? r.classify.config : {};
  const out = { hifi_min_families: Number.isInteger(c.hifi_min_families) ? c.hifi_min_families : 2,
    hifi_web_min_signals: Number.isInteger(c.hifi_web_min_signals) ? c.hifi_web_min_signals : 2 };
  // the floors the AI-fidelity reason list quotes ("4 failures (needs 6)")
  for (const k of ["react_min_n", "react_ok_min", "react_rephrase_min"]) if (typeof c[k] === "number") out[k] = c[k];
  if (isObj(extra)) for (const k of ["trusted_proxies", "allow_cidrs", "afd_backend"]) if (Array.isArray(extra[k])) out[k] = extra[k];
  return out;
}

const memo = new WeakMap();
export const SUMMARY_ROWS = 200;

/** hifi.evaluate over the report ({threatIps, cfg, allowlisted}), memoised per report and inputs:
 * {available, version, rows, near, considered, truncated, caveats, byIp: Map(ip -> row), min} */
export function hifiOf(r, { threatIps = null, cfg = null, allowlisted = "hide" } = {}) {
  const rows = rowsOf(r);
  if (!rows) return { available: false, rows: [], near: 0, considered: 0, truncated: false, caveats: [], byIp: new Map(), min: 2 };
  const mode = allowlisted === "show" ? "show" : "hide";
  let m = memo.get(r);
  if (!m || m.al !== r.allowlist || m.ctx !== r.context || m.ti !== threatIps || m.cfg !== cfg || m.n !== rows.length) {
    m = { al: r.allowlist, ctx: r.context, ti: threatIps, cfg, n: rows.length, out: {} };
    memo.set(r, m);
  }
  if (!m.out[mode]) {
    const c = hifiCfg(r, cfg);
    const h = evaluate(r, threatIps, c, { allowlisted: mode });
    m.out[mode] = { available: true, ...h, byIp: new Map(h.rows.map((x) => [x.ip, x])), min: c.hifi_min_families };
  }
  return m.out[mode];
}

/** What the preset's note and the export buttons need, without the rows: {available, n, considered,
 * near, min, truncated, caveats, blocklist (addresses the IP list would hold), hidden (allow-listed
 * qualifying addresses the hide mode leaves out), allowlisted (the mode), applied (an allow-list is
 * applied to the report)} */
export function hifiSummary(r, opts = {}) {
  const h = hifiOf(r, opts);
  if (!h.available) return { available: false };
  const shown = hifiOf(r, { ...opts, allowlisted: "show" });
  return { available: true, n: h.rows.length, considered: h.considered, near: h.near, min: h.min, truncated: h.truncated,
    allowlisted: opts.allowlisted === "show" ? "show" : "hide", applied: hasAllowlist(r),
    caveats: h.caveats, blocklist: h.rows.filter((x) => x.blocklist === "yes").length,
    hidden: Math.max(0, shown.rows.length - h.rows.length),
    // the reasons list under the table (the keyboard path to the Why cells' titles), capped
    rows: h.rows.slice(0, SUMMARY_ROWS).map((x) => ({ ip: x.ip, families: x.families, reasons: x.reasons, notes: x.notes, blocklist: x.blocklist,
      allowlist: x.allowlist })) };
}

/** One export of the selection: {name, mime, text, count, format}; meta {run, window_end} */
export function hifiExport(r, { format = "csv", run = "", ...opts } = {}) {
  const h = hifiOf(r, opts);
  const rows = h.available ? h.rows : [];
  const text = exportHifi(rows, format, { run, window_end: r?.window?.end || "" });
  const count = format === "txt" ? (text ? text.split("\n").length - 1 : 0) : rows.length;
  return { name: fileName(format, run), mime: format === "txt" ? "text/plain" : "text/csv", text, count, format };
}

/** The address -> highest ai_suspected / ai_confirmed confidence of its ip: anomalies (memoised).
 * A behaviour-only low (reaction signals alone, no external corroborator) reads "low, behaviour
 * only"; a corroborated label of the same confidence wins. */
const confMemo = new WeakMap();
const RANK = { low: 1, medium: 2, high: 3 };
export function aiConfOf(r) {
  let m = confMemo.get(r);
  if (m) return m;
  m = new Map();
  for (const a of Array.isArray(r?.anomalies) ? r.anomalies : []) {
    if (a?.kind !== "ip" || typeof a.entity !== "string" || !a.entity.startsWith("ip:")) continue;
    const ip = a.entity.slice(3).split("|")[0];
    for (const l of a.classification?.execution?.labels || []) {
      if (l?.label !== "ai_suspected" && l?.label !== "ai_confirmed") continue;
      const alone = l.label === "ai_suspected" && a.classification?.execution?.react?.effect === "behaviour_only";
      const cur = m.get(ip);
      const rk = RANK[l.confidence] || 0, rc = RANK[String(cur || "").split(",")[0]] || 0;
      if (rk > rc || (rk === rc && !alone && cur !== l.confidence)) m.set(ip, alone ? `${l.confidence}, ${BEHAVIOUR_ONLY}` : l.confidence);
    }
  }
  confMemo.set(r, m);
  return m;
}

/** Investigate's AI-fidelity card of one address: {available, listed, react, reasons, hifi} */
export function ipAiFidelity(r, { ip = "", threatIps = null, cfg = null } = {}) {
  const rows = rowsOf(r);
  if (!rows) return { available: false, listed: false };
  const a = String(ip || "").trim().toLowerCase();
  const row = rows.find((x) => typeof x?.ip === "string" && x.ip.toLowerCase() === a) || null;
  if (!row) return { available: true, listed: false };
  const c = hifiCfg(r, cfg);
  const fam = familiesOf(r, row.ip, threatIps, c);
  const shown = hifiOf(r, { threatIps, cfg, allowlisted: "show" });
  return { available: true, listed: true, ip: row.ip, react: isObj(row.classify?.react), reasons: aifidReasons(r, row.ip, c),
    hifi: { ...fam, min: c.hifi_min_families, qualifies: fam.families.length >= c.hifi_min_families,
      blocklist: shown.byIp.get(row.ip)?.blocklist ?? null, suppressed: !!(isObj(row.allowlist) && !(row.allowlist.conflict || []).length) } };
}
