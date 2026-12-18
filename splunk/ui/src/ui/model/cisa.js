// CISA rule indicators in the view model (design 11.5-11.7, splunk/DESIGN.md 24): the compact
// per-session form the Anomalies table sorts and filters on, the report's `cisa` block for the
// run summary (Threat IPs tile, Settings card), and the indicators of one session for the session
// panel. Pure and deterministic; a report without `cisa` (made before the rule tables) answers
// null everywhere ("not evaluated"), never throws. Indicator values come only from
// report.cisa.indicators (public IOCs from the rule table, hit ids only); they are shown as text.

const STRENGTH_RANK = { strong: 3, medium: 2, weak: 1 };
const isObj = (x) => !!x && typeof x === "object" && !Array.isArray(x);
const num = (x) => (typeof x === "number" && Number.isFinite(x) ? x : null);

/** The strongest address role of a cisa object: the anomaly/campaign form carries `ip`, the
 * Threat IPs row form carries booleans. "attributed" | "shared" | "claimed" | "". */
export function cisaRole(c) {
  if (!isObj(c)) return "";
  if (typeof c.ip === "string") return c.ip;
  return c.attributed ? "attributed" : c.shared_egress ? "shared" : c.claimed ? "claimed" : "";
}

/** The compact row form of an anomaly's (or result's) cisa: {strength, ip, authorized, categories, n, clause, corroborated}. */
export function cisaRow(c) {
  if (!isObj(c)) return null;
  const strength = STRENGTH_RANK[c.strength] ? c.strength : "weak";
  return {
    strength, ip: cisaRole(c), authorized: !!c.authorized, categories: isObj(c.categories) ? c.categories : {},
    n: Array.isArray(c.ids) ? c.ids.length : 0, clause: typeof c.clause === "string" ? c.clause : "",
    corroborated: !!c.corroborated,
  };
}

/** Sort value: strength rank * 2 + 1 when the address is attributed (none 0). */
export function cisaRank(c) {
  if (!isObj(c)) return 0;
  return (STRENGTH_RANK[c.strength] || 1) * 2 + (cisaRole(c) === "attributed" || c.attributed ? 1 : 0);
}

/** Does a cisa object (row or anomaly form) pass the CISA filter value? */
export function cisaWant(c, f) {
  if (!f) return true;
  if (!isObj(c)) return false;
  switch (f) {
    case "any": return true;
    case "strong": case "medium": case "weak": return (STRENGTH_RANK[c.strength] ? c.strength : "weak") === f;
    case "attributed": return !!c.attributed || cisaRole(c) === "attributed";
    case "shared_egress": return !!c.shared_egress || cisaRole(c) === "shared";
    case "claimed": return !!c.claimed || cisaRole(c) === "claimed";
    default: return true;
  }
}

/** The report's `cisa` block for the run summary: status, tables, hits, and the indicator count
 * (the list itself is served per session). null when the report predates the rule tables. */
export function cisaSummary(r) {
  const c = r?.cisa;
  if (!isObj(c)) return null;
  return {
    status: typeof c.status === "string" ? c.status : "off",
    tables: Array.isArray(c.tables) ? c.tables : [],
    hits: isObj(c.hits) ? c.hits : null,
    indicators: Array.isArray(c.indicators) ? c.indicators.length : 0,
    parse: {
      records: num(r.parse_stats?.cisa_records), excluded: num(r.parse_stats?.cisa_excluded),
      suppressed: num(r.parse_stats?.cisa_suppressed), extras_kept: num(r.parse_stats?.extras_kept_ioc),
    },
  };
}

/** "partial: a; b" -> ["a", "b"]; "on" / "off" -> []. */
export function cisaPartial(status) {
  const s = String(status || "");
  return s.startsWith("partial") ? s.replace(/^partial:?\s*/, "").split(/;\s*/).filter(Boolean) : [];
}

/** The display fields of a rule table for a link and a title: {prefix, tag, title, id, tlp, url}. */
export function tableRef(t) {
  if (!isObj(t)) return null;
  const p = isObj(t.provenance) ? t.provenance : {};
  const url = typeof p.source_url === "string" && /^https:\/\/github\.com\/cisagov\//.test(p.source_url) ? p.source_url : null;
  return { prefix: t.prefix || "", tag: t.tag || "", title: t.rule?.title || "", id: t.rule?.id || p.rule_id || "",
    incident: t.rule?.incident || p.incident || "", tlp: t.rule?.tlp || p.tlp || "", url };
}

/** Split "c261455:87@a" into {id: "c261455:87", role: "attributed" | "claimed" | ""}. */
export function splitId(x) {
  const s = String(x || "");
  const i = s.indexOf("@");
  const id = i < 0 ? s : s.slice(0, i), r = i < 0 ? "" : s.slice(i + 1);
  return { id, role: r === "a" ? "attributed" : r === "c" ? "claimed" : "" };
}

const idNum = (id) => { const n = Number(String(id).split(":")[1]); return Number.isFinite(n) ? n : 1e9; };

/**
 * The indicators of one session (or campaign) for the session panel:
 * {strength, ip, authorized, clause, corroborated, categories, tables: [tableRef], indicators:
 * [{id, role, known, list, category, confidence, value, by_source, sessions, ips, first, last}]}.
 * `known` is false for an id the report's (capped) indicator list does not describe.
 */
export function cisaSession(r, c) {
  if (!isObj(c)) return null;
  const all = new Map((Array.isArray(r?.cisa?.indicators) ? r.cisa.indicators : []).map((x) => [x.id, x]));
  const tables = (Array.isArray(r?.cisa?.tables) ? r.cisa.tables : []).map(tableRef).filter(Boolean);
  const indicators = (Array.isArray(c.ids) ? c.ids : []).map(splitId).sort((a, b) => idNum(a.id) - idNum(b.id) || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0))
    .map(({ id, role }) => {
      const x = all.get(id);
      return x ? { ...x, id, role, known: true } : { id, role, known: false };
    });
  return { ...cisaRow(c), tables, indicators, more: Math.max(0, num(c.ids_more) ?? 0) };
}

/** Indicators of the report naming an address as a listed IP (an extras-only address has no
 * Threat IPs row; Investigate shows these instead). */
export function cisaIpIndicators(r, ip) {
  const a = String(ip || "").trim().toLowerCase();
  if (!a || !Array.isArray(r?.cisa?.indicators)) return [];
  return r.cisa.indicators.filter((x) => x.category === "ip" && String(x.value || "").toLowerCase() === a);
}
