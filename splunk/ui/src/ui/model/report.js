// ReportModel: the view model over one analysis report (the Python engine's report JSON, or the
// JS engine's, which has the same shape). It answers the paged queries the views make
// (DESIGN.md 12: openRun, anomalies, session, patterns, explain, campaigns, graph, vectors) with
// the result shapes documented in DESIGN.md 13.8. Pure JS with no DOM, so the engine worker can
// serve the same queries over its own runs; the page uses it for imported Python reports and for
// the demo. Everything here is deterministic: sorts end with the session id, never with input
// order or timing.

import { TABLES, patternInfo, execCell } from "../labels.js";
import { buildPrompt, primaryType, SYSTEM_PROMPT } from "../../engine/prompt.js";
import { lookupReport, lookupRows } from "../../engine/lookup.js";
import { stringifyTo, jsonlTo } from "../../engine/jsonout.js";
import { ipsPage, ipsSummary, ipRow, ipRows, ipTimeline } from "./ips.js";
import { hifiSummary, hifiExport, ipAiFidelity } from "./hifi.js";
import { artexView, artexLookup, ipArtex, artexOverview } from "./artex.js";
import { trafficView } from "./traffic.js";
import { build as kqlBuild, fileName as kqlFileName } from "../../engine/kql.js";
import { assetsModel } from "./assets.js";
import { ctxSummary, ctxPanel, gapList, closedList, compactLine, ctxOf, assetMarksOf, ctxWant, ctxFilterOptions } from "./context.js";
import { cisaRow, cisaWant, cisaRank, cisaSummary, cisaSession } from "./cisa.js";
import { hasAllowlist, markOf, alMode, alPasses, allowlistInfo, allowlistOf, allowlistPreviewIp } from "./allowlist.js";
import { normFilter, hasClientFilter, IPF, CISA_BITS, G_ES, G_LAYERS, G_VERDICTS, G_TYPES, G_TIERS, G_EXEC, G_OUTCOMES, G_AI, G_BASELINE,
  SIG_BITS, SIG_OTHER, RES_PER_IP } from "./graphfilter.js";

/** parse_stats as a plain object: an engine run keeps it as a Map (canonical key order), a
 * Python report as an object */
const statsObj = (v) => (v instanceof Map ? Object.fromEntries(v) : v && typeof v === "object" ? v : {});
const cmpStr = (a, b) => (a < b ? -1 : a > b ? 1 : 0);   // code-point order, as Python sorts
const num = (x) => (typeof x === "number" && Number.isFinite(x) ? x : null);
const VERDICT_RANK = { likely_malicious: 3, suspicious: 2, benign: 1 };

/** Sum of an edge field (the report's anomalies carry `requests`; plain results only edges). */
function edgeSum(edges, key) {
  let s = 0;
  for (const e of edges || []) s += Number(e[key]) || 0;
  return s;
}

export function netOf(entity, ips) {
  // the /24 (or /64) of a session's client, for colouring campaign dots by network
  if (entity?.startsWith("net:")) return entity.slice(4);
  const ip = ips || (entity?.startsWith("ip:") ? entity.slice(3) : "");
  const v4 = /^(\d+)\.(\d+)\.(\d+)\.\d+$/.exec(ip);
  if (v4) return `${v4[1]}.${v4[2]}.${v4[3]}.0/24`;
  if (ip.includes(":")) return `${ip.split(":").slice(0, 4).join(":")}::/64`;
  return entity || "";
}

/** fnv-1a 32 of a string: stable palette slot for a network. */
export function fnv32(s) {
  let h = 0x811c9dc5;
  for (let i = 0; i < s.length; i++) { h ^= s.charCodeAt(i); h = Math.imul(h, 0x01000193) >>> 0; }
  return h >>> 0;
}

/**
 * View caps (S6, splunk/PERFORMANCE.md "Memory guard"): what one chart draws. They change only
 * what is drawn, never a report, an export or a count; the views say "n of N shown".
 */
export const VIEW_CAPS = Object.freeze({ mapPoints: 50_000, graphNodes: 20_000, timelinePoints: 50_000, tablePages: 64 });

/**
 * Indices of `items` to draw within `cap`: every one `keep(item)` holds, then the others with
 * the smallest fnv-1a of their session id (a stable sample, the same each time), in their order.
 */
export function capIndices(items, cap, keep, sidOf) {
  const n = items.length;
  if (n <= cap) return null;
  const must = [], rest = [];
  for (let i = 0; i < n; i++) (keep(items[i], i) ? must : rest).push(i);
  let take = new Set(must.slice(0, cap));
  const room = cap - take.size;
  if (room > 0) {
    const h = rest.map((i) => [fnv32(String(sidOf(items[i], i))), i]).sort((a, b) => a[0] - b[0] || a[1] - b[1]);
    for (let j = 0; j < room && j < h.length; j++) take.add(h[j][1]);
  }
  return [...take].sort((a, b) => a - b);
}

export const SORT_KEYS = ["risk", "start", "nn_score", "requests", "entity", "types", "verdict", "campaign", "pattern", "cisa", "exec", "attack", "ai"];
export const ANOMALY_COLUMNS = ["session_id", "entity", "display", "kind", "start", "end", "requests", "nn_score", "risk",
  "verdict", "types", "cluster", "pattern", "campaign", "archetype", "anomaly", "signals", "cisa"];

export class ReportModel {
  /** report: parsed report JSON; opts: {runId, label, source: "python" | "engine", readOnly} */
  constructor(report, { runId = "report", label = "report", source = "python", readOnly = true } = {}) {
    if (!report || typeof report !== "object" || !Array.isArray(report.anomalies)) {
      throw new Error("not a webprint report: no anomalies list");
    }
    this.r = report;
    this.runId = runId;
    this.label = label;
    this.source = source;
    this.readOnly = readOnly;
    this._index();
  }

  _index() {
    const r = this.r;
    const bySid = new Map();
    const results = Array.isArray(r.results) ? r.results : [];
    for (const x of results) if (x && typeof x.session_id === "string") bySid.set(x.session_id, { res: x, an: null });
    for (const a of r.anomalies) {
      if (!a || typeof a.session_id !== "string") continue;
      const e = bySid.get(a.session_id);
      if (e) e.an = a; else bySid.set(a.session_id, { res: null, an: a });
    }
    this.bySid = bySid;
    const rows = [];
    for (const [sid, { res, an }] of bySid) {
      const x = an || res;
      const types = Array.isArray(x.types) ? x.types : [];
      const mp = (an?.matched_patterns || res?.matched_patterns || []);
      const sigs = an?.signals || res?.signals || [];
      const sig = sigs.map((s) => (typeof s === "string" ? s : s?.kind)).filter(Boolean);
      let sev = 0;
      for (const g of sigs) if (g && typeof g === "object" && num(g.severity) !== null && g.severity > sev) sev = g.severity;
      rows.push({
        sid, entity: String(x.entity ?? ""), display: String(x.display ?? ""), kind: String(x.kind ?? ""),
        start: num(x.start) ?? 0, end: num(x.end) ?? num(x.start) ?? 0,
        requests: num(an?.requests) ?? edgeSum(x.edges, "requests"),
        nn: num(x.nn_score), own: num(x.own_history_score),
        risk: an?.analysis ? num(an.analysis.risk_score) ?? 0 : null,
        verdict: an?.analysis?.verdict || null,
        types, anomaly: !!an, cluster: x.cluster?.id ?? (typeof x.cluster === "string" ? x.cluster : null),
        campaign: x.campaign?.id ?? (typeof x.campaign === "string" ? x.campaign : null),
        pattern: mp[0]?.id || null, patterns: mp.map((m) => m.id),
        archetype: x.archetype?.id || null, signals: sig, sev, cisa: cisaRow(an?.cisa ?? res?.cisa),
        // the IP allow-list mark of an anomaly (DESIGN.md 29): null | "suppressed" | "conflict"
        al: an ? markOf(an) : null,
        ...execOf(an?.classification?.execution, res?.cls), ...attackOf(an?.classification, res?.cls),
        // the reaction-to-failures family state of an anomaly (DESIGN.md 30): "fired", ... or null
        react: an?.classification?.execution?.react?.family ?? null,
      });
    }
    rows.sort((a, b) => cmpStr(a.sid, b.sid));
    this.rows = rows;
    this.rowBySid = new Map(rows.map((x) => [x.sid, x]));
  }

  /** After the allow-list was applied or finalized on this report in place (R18): the copied
   * fields and the caches are rebuilt. */
  alReindex() {
    this._index();
    this._lookupRows = null;
    this._ipIdx = null;
    this._ipRowsIdx = null;
  }

  // ---------------------------------------------------------------- run summary and overview
  summary() {
    const r = this.r, rows = this.rows;
    const counts = Object.fromEntries(["OUTLIER", "CLUSTER", "PATTERN", "CAMPAIGN"].map((t) => [t, 0]));
    const verdicts = { likely_malicious: 0, suspicious: 0, benign: 0 };
    // allow-listed anomalies without a conflict stay out of the verdict counts (DESIGN.md 29)
    const al = hasAllowlist(r);
    for (const a of r.anomalies) {
      for (const t of a.types || []) if (t in counts) counts[t]++;
      const v = a.analysis?.verdict;
      if (v in verdicts && !(al && markOf(a) === "suppressed")) verdicts[v]++;
    }
    const camps = r.campaigns || [];
    return {
      runId: this.runId, label: this.label, source: this.source, readOnly: this.readOnly,
      webprint: r.webprint || null, window: r.window || null,
      sessions: num(r.sessions) ?? rows.length, requests: num(r.requests), anomalies: r.anomalies.length,
      thresholds: r.thresholds || {}, counts, verdicts,
      clusters: (r.clusters || []).length,
      // new: null when no campaign was compared with a baseline (a run without one, 22.12)
      campaigns: { total: camps.length, new: camps.length && camps.every((c) => c.new === null) ? null : camps.filter((c) => c.new).length, agentic: camps.filter((c) => c.agentic).length,
        adaptive: camps.some((c) => c.classification) ? camps.filter((c) => ADAPTIVE_SET.has(c.classification?.primary)).length : null,
        ai_tooling: camps.some((c) => c.classification) ? camps.filter((c) => c.classification?.ai === "confirmed").length : null,
        full_chain: camps.filter((c) => c.kill_chain?.full_chain).length,
        full_chain_inferred: camps.filter((c) => c.kill_chain?.full_chain_inferred).length },
      emerging: (r.emerging || []).length, vanished: (r.vanished || []).length,
      sources: r.sources || {}, parse_stats: statsObj(r.parse_stats), score_distribution: r.score_distribution || null,
      enrichment: r.enrichment ?? null, layers: r.patterns?.layers || [], library_version: r.patterns?.library_version || null,
      hasResults: Array.isArray(r.results) && r.results.length > 0,
      target: r.target && typeof r.target === "object" ? r.target : null,
      cisa: cisaSummary(r),
      classify: classifySummary(r),
      hasContext: !!ctxOf(r),
      sampling: r.sampling && typeof r.sampling === "object" ? r.sampling : null,
      // 0.1.7: whether the report carries traffic features and ARTEX marks (older reports do not)
      traffic: !!(r.traffic && typeof r.traffic === "object"),
      marks: r.artex && typeof r.artex === "object" ? { workers: (r.artex.workers || []).length, names: (r.artex.names?.tokens || []).length,
        generic: (r.artex.generic || []).length } : null,
      // only with an applied list: the summary of a report without one is unchanged
      ...(al ? { allowlist: allowlistInfo(r) } : {}),
    };
  }

  // ---------------------------------------------------------------- IP allow-list (DESIGN.md 29)
  /** report.allowlist for the views, or null */
  allowlistInfo() { return allowlistInfo(this.r); }
  /** One address's allow-list mark in this run ({ip}) */
  allowlistOf(args = {}) { return allowlistOf(this.r, args); }
  /** What allow-listing a net would hide here ({net}): display only */
  allowlistPreviewIp(args = {}) { return allowlistPreviewIp(this.r, args); }

  // ---------------------------------------------------------------- search (splunk/DESIGN.md 22.8)
  /**
   * Look an IP, a range, an entity or a text up in this run: every session when the report has
   * detail rows, else the anomalies. raw: also build the Splunk search of the address (the page
   * passes it; the SPL is plain text, the link is only offered inside Splunk).
   */
  lookup({ query = "", offset = 0, limit = 200, sort = { key: "start", dir: "asc" }, raw = false, hosts = null } = {}) {
    if (!this._lookupRows) this._lookupRows = lookupRows(this.r);
    // the report carries no config: the /24 and /64 context uses the defaults (22.8)
    return lookupReport(this.r, { query, offset, limit, sort, hosts }, { raw: !!raw, rows: this._lookupRows });
  }

  overview({ bins = 40, topN = 15, heatKinds = 10, timelinePoints = VIEW_CAPS.timelinePoints, allowlisted = "hide" } = {}) {
    const alm = alMode(this.r, allowlisted);
    const rows = this.rows;
    const hist = { lo: 0, hi: 1, counts: new Array(bins).fill(0) };
    const n = rows.length;
    const tl = { start: new Float64Array(n), nn: new Float64Array(n), cls: new Array(n), sid: new Array(n) };
    let k = 0;
    for (const x of rows) {
      if (x.nn === null) continue;
      const b = Math.min(bins - 1, Math.max(0, Math.floor(x.nn * bins)));
      hist.counts[b]++;
      tl.start[k] = x.start; tl.nn[k] = x.nn; tl.cls[k] = x.anomaly ? (x.verdict || "suspicious") : "normal"; tl.sid[k] = x.sid;
      k++;
    }
    let timeline = { start: tl.start.slice(0, k), nn: tl.nn.slice(0, k), cls: tl.cls.slice(0, k), sid: tl.sid.slice(0, k), total: k, shown: k };
    // above the cap: every anomaly, then a stable sample of the others (view only)
    const pick = capIndices(timeline.sid, timelinePoints, (_, i) => timeline.cls[i] !== "normal", (sid) => sid);
    if (pick) {
      timeline = { start: Float64Array.from(pick, (i) => timeline.start[i]), nn: Float64Array.from(pick, (i) => timeline.nn[i]),
        cls: pick.map((i) => timeline.cls[i]), sid: pick.map((i) => timeline.sid[i]), total: k, shown: pick.length };
    }
    // top entities by risk among anomalies
    const ent = new Map();
    for (const x of rows) {
      if (!x.anomaly || !alPasses(x.al, alm)) continue;
      const e = ent.get(x.entity) || { entity: x.entity, risk: 0, anomalies: 0, kinds: new Map() };
      e.risk = Math.max(e.risk, x.risk || 0); e.anomalies++;
      for (const s of new Set(x.signals)) e.kinds.set(s, (e.kinds.get(s) || 0) + 1);
      ent.set(x.entity, e);
    }
    const ranked = [...ent.values()].sort((a, b) => b.risk - a.risk || b.anomalies - a.anomalies || cmpStr(a.entity, b.entity));
    const topEntities = ranked.slice(0, topN).map((e) => ({ entity: e.entity, risk: e.risk, anomalies: e.anomalies }));
    const heatEnt = [...ent.values()].sort((a, b) => b.anomalies - a.anomalies || b.risk - a.risk || cmpStr(a.entity, b.entity)).slice(0, topN);
    const kindTot = new Map();
    for (const e of heatEnt) for (const [s, c] of e.kinds) kindTot.set(s, (kindTot.get(s) || 0) + c);
    const kinds = [...kindTot.entries()].sort((a, b) => b[1] - a[1] || cmpStr(a[0], b[0])).slice(0, heatKinds).map(([s]) => s);
    const cells = [];
    heatEnt.forEach((e, i) => kinds.forEach((s, j) => { const c = e.kinds.get(s) || 0; if (c) cells.push([i, j, c]); }));
    const sources = {};
    // records parsed per source (parse_stats), else the report's per-source count
    const ps = statsObj(this.r.parse_stats);
    for (const s of [...TABLES.web_sources, ...TABLES.extra_sources]) sources[s] = num(ps[s]) ?? num(this.r.sources?.[s]) ?? 0;
    return { hist, timeline, topEntities, heatmap: { entities: heatEnt.map((e) => e.entity), kinds, cells }, sources,
      thresholds: this.r.thresholds || {} };
  }

  // ---------------------------------------------------------------- anomalies (virtual table pages)
  _filter(f = {}) {
    const scope = f.scope || "anomalies";
    const text = String(f.text || "").trim().toLowerCase();
    const alm = alMode(this.r, f.allowlisted);
    return this.rows.filter((x) => (scope === "all" || x.anomaly) && rowPasses(x, f, text) && alPasses(x.al, alm));
  }

  /** The address row (report.ips.rows) of a session's client, by address; built once. */
  _ipRowOf(x) {
    if (!this._ipIdx) {
      this._ipIdx = new Map();
      for (const r of Array.isArray(this.r.ips?.rows) ? this.r.ips.rows : []) if (r && typeof r.ip === "string") this._ipIdx.set(r.ip, r);
    }
    const a = addrOf(x.entity);
    return a ? this._ipIdx.get(a) || null : null;
  }

  /**
   * The sessions of a graph scope (before any filter). With an applied allow-list, the
   * "anomalies" and "all" scopes leave out suppressed anomalies like the Anomalies table
   * (allowlisted: "hide", the default; "show" keeps them), and "anomalies" flags a client only
   * through an anomaly that is shown. Entity, campaign and cluster scopes are explicit drill-ins:
   * everything of them is drawn.
   */
  _scopeRows({ scope = "anomalies", entity = null, campaign = null, cluster = null, allowlisted = null } = {}) {
    if (scope === "entity") return this.rows.filter((x) => x.entity === entity);
    if (scope === "campaign") return this.rows.filter((x) => x.campaign === campaign);
    if (scope === "cluster") return this.rows.filter((x) => x.cluster === cluster);
    const pass = alMode(this.r, allowlisted) === "hide" ? (x) => alPasses(x.al, "hide") : null;
    if (scope === "all") return pass ? this.rows.filter(pass) : this.rows;
    const flagged = new Set();
    for (const x of this.rows) if (x.anomaly && (!pass || pass(x))) flagged.add(x.entity);
    return this.rows.filter((x) => flagged.has(x.entity) && (!pass || pass(x)));
  }

  /** Suppressed (allow-listed) anomalies a graph scope leaves out (0 when shown), or null without
   * an applied list or for a drill-in scope */
  _graphAlHidden(args, shown) {
    if (!hasAllowlist(this.r) || (args.scope !== "anomalies" && args.scope !== "all")) return null;
    if (alMode(this.r, args.allowlisted) !== "hide") return 0;
    const all = this._scopeRows({ ...args, allowlisted: "show" });
    const kept = new Set(shown.map((x) => x.sid));
    let n = 0;
    for (const x of all) if (x.anomaly && x.al === "suppressed" && !kept.has(x.sid)) n++;
    return n;
  }

  static comparator(key = "risk", dir = "desc") {
    const sign = dir === "asc" ? 1 : -1;
    const val = {
      risk: (x) => x.risk ?? -1, start: (x) => x.start, nn_score: (x) => (x.nn === null ? 2 : x.nn), requests: (x) => x.requests,
      entity: (x) => x.entity, types: (x) => x.types.join(","), verdict: (x) => VERDICT_RANK[x.verdict] || 0,
      campaign: (x) => x.campaign || "", pattern: (x) => x.pattern || "", cisa: (x) => cisaRank(x.cisa),
      exec: (x) => x.execCell || "", attack: (x) => (TIER_RANK[x.tier] ?? -1) * 4 + (OUTCOME_RANK[x.outcome] ?? 0),
      ai: (x) => AI_RANK[x.ai] ?? -1,
    }[key];
    if (!val) throw new Error(`unknown sort key ${key}`);
    return (a, b) => {
      const x = val(a), y = val(b);
      const c = typeof x === "string" ? cmpStr(x, y) : x - y;
      if (c) return sign * c;
      if (key === "risk" && a.start !== b.start) return b.start - a.start;     // risk ties: newest first
      return cmpStr(a.sid, b.sid);
    };
  }

  /** {sort: {key, dir}, filter, offset, limit} → {total, offset, columns} */
  anomalies({ sort = { key: "risk", dir: "desc" }, filter = {}, offset = 0, limit = 100 } = {}) {
    const cmp = ReportModel.comparator(sort.key, sort.dir);
    // shown again by the toggle, suppressed anomalies sort last whatever the column (R17)
    const last = hasAllowlist(this.r) && alMode(this.r, filter?.allowlisted) !== "hide";
    const all = this._filter(filter).sort(last ? (a, b) => ((a.al === "suppressed") - (b.al === "suppressed")) || cmp(a, b) : cmp);
    const page = all.slice(Math.max(0, offset), Math.max(0, offset) + Math.max(0, Math.min(limit, 5000)));
    const cols = {
      session_id: page.map((x) => x.sid), entity: page.map((x) => x.entity), display: page.map((x) => x.display),
      kind: page.map((x) => x.kind), start: Float64Array.from(page, (x) => x.start), end: Float64Array.from(page, (x) => x.end),
      requests: Float64Array.from(page, (x) => x.requests), nn_score: Float64Array.from(page, (x) => (x.nn === null ? NaN : x.nn)),
      risk: Int16Array.from(page, (x) => (x.risk === null ? -1 : x.risk)), verdict: page.map((x) => x.verdict),
      types: page.map((x) => x.types), cluster: page.map((x) => x.cluster), pattern: page.map((x) => x.pattern),
      campaign: page.map((x) => x.campaign), archetype: page.map((x) => x.archetype),
      anomaly: Uint8Array.from(page, (x) => (x.anomaly ? 1 : 0)), signals: page.map((x) => x.signals),
      cisa: page.map((x) => x.cisa), exec: page.map((x) => x.execCell),
      attack: page.map((x) => (x.tier ? { tier: x.tier, basis: x.basis, outcome: x.outcome } : null)), ai: page.map((x) => x.ai),
    };
    if (hasAllowlist(this.r)) cols.allowlist = page.map((x) => x.al);
    return { total: all.length, offset, columns: cols };
  }

  /**
   * Distinct values for the filter menus, with counts. With an applied list the counts follow
   * the allowlisted mode (hidden suppressed anomalies are not counted, as in the table); the
   * allowlisted facet itself counts every mark.
   */
  facets({ allowlisted = null } = {}) {
    const alm = alMode(this.r, allowlisted);
    const c = (f, every = false) => { const m = new Map(); for (const x of this.rows) if (x.anomaly && (every || alPasses(x.al, alm))) for (const v of [].concat(f(x))) if (v) m.set(v, (m.get(v) || 0) + 1); return [...m.entries()].sort((a, b) => b[1] - a[1] || cmpStr(a[0], b[0])); };
    return { types: c((x) => x.types), verdicts: c((x) => x.verdict), kinds: c((x) => x.kind), patterns: c((x) => x.patterns),
      campaigns: c((x) => x.campaign), signals: c((x) => x.signals), cisa: c((x) => (x.cisa ? x.cisa.strength || "weak" : null)),
      exec: c((x) => (x.tier !== null ? x.exec || "unknown" : null)), tiers: c((x) => x.tier), ai: c((x) => x.ai),
      ...(hasAllowlist(this.r) ? { allowlisted: c((x) => x.al, true) } : {}) };
  }

  /** Everything about one session (anomaly fields win over the plain result). */
  session({ sessionId }) {
    const e = this.bySid.get(sessionId);
    if (!e) return null;
    const res = e.res || {}, an = e.an || {};
    const out = { ...res, ...an, anomaly: !!e.an };
    out.campaignInfo = out.campaign?.id ? (this.r.campaigns || []).find((c) => c.id === out.campaign.id) || null : null;
    out.clusterInfo = out.cluster?.id ? (this.r.clusters || []).find((c) => c.id === out.cluster.id) || null
      : typeof out.cluster === "string" ? (this.r.clusters || []).find((c) => c.id === out.cluster) || null : null;
    delete out.vector;
    out.cisaInfo = cisaSession(this.r, out.cisa);
    // the Splunk context compact line of the session's client address (design ctx 11.2)
    const ip = typeof out.entity === "string" && out.entity.startsWith("ip:") ? out.entity.slice(3).split("|", 1)[0] : null;
    out.ctxLine = ip && ctxOf(this.r) ? compactLine(ctxPanel(this.r, ip)) : null;
    return out;
  }

  /** analyst.build_prompt for an anomaly: {type, system, prompt} (the "Copy LLM prompt" text). */
  prompt({ sessionId }) {
    const e = this.bySid.get(sessionId);
    if (!e?.an) throw new Error(`${sessionId} is not an anomaly of this run`);
    const type = primaryType(e.an);
    const prompt = buildPrompt(e.an, type, this.r?.sampling?.baseline || null);
    return { type, system: SYSTEM_PROMPT, prompt: `${SYSTEM_PROMPT}\n\n${prompt}`, user: prompt };
  }

  /** Every library pattern's evidence for a session (the report has the matched ones). */
  explain({ sessionId }) {
    const s = this.session({ sessionId });
    if (!s) return null;
    const matched = new Map((s.matched_patterns || []).map((m) => [m.id, m]));
    return TABLES.library.map((p) => matched.get(p.id) ? { ...matched.get(p.id), matched: true }
      : { id: p.id, name: p.name, family: p.family, matched: false, score: null, because: [], against: [], missing: [] })
      .sort((a, b) => (b.matched - a.matched) || (b.score ?? -1) - (a.score ?? -1) || cmpStr(a.id, b.id));
  }

  // ---------------------------------------------------------------- patterns
  patterns() {
    const r = this.r;
    const counts = r.patterns?.counts || {};
    const ids = [...TABLES.library.map((p) => p.id), ...Object.keys(counts).filter((k) => !TABLES.library.some((p) => p.id === k)).sort(cmpStr)];
    const library = ids.map((id) => {
      const p = patternInfo(id), c = counts[id] || {};
      return { id, name: p.name, family: p.family, mitre: p.mitre, catalogue: p.catalogue,
        sessions: c.sessions || 0, entities: c.entities || 0, anomalies: c.anomalies || 0 };
    });
    return {
      library, unmatched: r.patterns?.unmatched ?? null, layers: r.patterns?.layers || [], library_version: r.patterns?.library_version || null,
      archetypes: r.archetypes || [], emerging: r.emerging || [], vanished: r.vanished || [], drift: r.drift || null,
      motifs: { shared: r.motifs?.shared || [], novel: r.motifs?.novel || [] },
    };
  }

  // ---------------------------------------------------------------- campaigns
  /** Campaign list (sorted by max risk) plus timeline columns: session dots and extra events. */
  campaigns() {
    const camps = [...(this.r.campaigns || [])].sort((a, b) => (b.max_risk ?? 0) - (a.max_risk ?? 0) || cmpStr(a.id, b.id))
      .map((c) => (c?.cisa ? { ...c, cisaInfo: cisaSession(this.r, c.cisa) } : c));
    const lane = new Map(camps.map((c, i) => [c.id, i]));
    const dots = { lane: [], ts: [], requests: [], net: [], sid: [], risk: [] };
    const days = { lane: [], day: [] };
    const events = { lane: [], ts: [], stage: [], source: [], what: [], join: [] };
    const bands = [];
    for (const c of camps) {
      const li = lane.get(c.id);
      for (const sid of c.live_sessions || c.anomalies || []) {
        const x = this.rowBySid.get(sid);
        if (!x) continue;
        dots.lane.push(li); dots.ts.push(x.start); dots.requests.push(x.requests); dots.net.push(netOf(x.entity)); dots.sid.push(sid); dots.risk.push(x.risk ?? 0);
      }
      for (const d of c.days || []) { days.lane.push(li); days.day.push(d); }
      const kc = c.kill_chain;
      if (kc) {
        for (const ev of kc.events || []) {
          events.lane.push(li); events.ts.push(ev.ts); events.stage.push(ev.stage); events.source.push(ev.source); events.what.push(ev.what); events.join.push(ev.join);
        }
        if ((ADAPTIVE_SET.has(c.classification?.primary) || c.agentic) && kc.stages) {
          const st = Object.entries(kc.stages).sort((a, b) => a[1] - b[1] || TABLES.kill_chain.indexOf(a[0]) - TABLES.kill_chain.indexOf(b[0]));
          st.forEach(([stage, t0], i) => bands.push({ lane: li, stage, from: t0, to: i + 1 < st.length ? st[i + 1][1] : t0 + 60 }));
        }
      }
    }
    return { campaigns: camps, timeline: { lanes: camps.map((c) => c.id), dots, days, events, bands }, unlinked: this.r.extras_unlinked || [] };
  }

  // ---------------------------------------------------------------- Threat IPs (splunk/DESIGN.md 23.10)
  /** The top-IP rows, filtered, sorted and paged: {total, offset, rows, rowsTotal, rowsKept, other}. */
  ips(args = {}) { return ipsPage(this.r, args, this._hifiOpts()); }
  /** The run's threat list and network lists for the High-fidelity selection (engine runs know them). */
  _hifiOpts() { return { threatIps: Array.isArray(this.alThreat) ? this.alThreat : null, cfg: this.hifiNets || null }; }
  /** The High-fidelity preset's note ({allowlisted}): counts only (DESIGN.md 30). */
  ipsHifi({ allowlisted = "hide" } = {}) { return hifiSummary(this.r, { ...this._hifiOpts(), allowlisted: alMode(this.r, allowlisted) }); }
  /** One export of the High-fidelity list ({format: csv | txt | lookup, allowlisted}): {name, mime, text, count}. */
  ipsHifiExport({ format = "csv", allowlisted = "hide" } = {}) {
    return hifiExport(this.r, { format, run: this.runId, ...this._hifiOpts(), allowlisted: alMode(this.r, allowlisted) });
  }
  // ---------------------------------------------------------------- 0.1.7: traffic, ARTEX marks, KQL
  /** The Overview's Traffic features card (report.traffic): the distinct-UA series and its spikes. */
  traffic() { return trafficView(this.r); }
  /** The Workers view ({campaign, ip}): worker IDs, loot names, name tokens, generic prefixes. */
  artex(args = {}) { return artexView(this.r, args); }
  /** The Overview's ARTEX marks card: counts only. */
  artexOverview() { return artexOverview(this.r); }
  /** Investigate's `worker:` / `name:` pivot ({query}). */
  artexLookup(args = {}) { return artexLookup(this.r, args); }
  /** Investigate's ARTEX section of one address ({ip}). */
  ipArtex(args = {}) { return ipArtex(this.r, args); }
  /**
   * The KQL hunting queries of this run ({what, tables, lookback, max_ips}): {name, mime, text,
   * count, counts}. The same text as `webprint kql --report <run>.json` (kql.js is kql.py's
   * twin); the run's effective threat list goes in as the CLI's --threat-ips. Counts only leave
   * with it (the toast says "KQL file with N queries").
   */
  kqlExport({ what = "all", tables = "all", lookback = "run", max_ips = 500, campaign = null, ip = null } = {}) {
    const ti = Array.isArray(this.alThreat) && this.alThreat.length ? this.alThreat : null;
    // the Workers view's filter: only the worker IDs it lists ("KQL for these workers")
    const ids = what === "workers" && (campaign || ip) ? artexView(this.r, { campaign, ip }).workers.map((w) => w.id) : null;
    const opts = { what, tables, lookback, max_ips, run: this.runId, ...(ti ? { threat_ips: ti } : {}), ...(ids ? { worker_ids: ids } : {}) };
    const [text, counts] = kqlBuild(this.r, opts);
    return { name: kqlFileName(this.runId), mime: "text/plain", text, count: counts.queries, counts };
  }
  /** Investigate's AI-fidelity card of one address ({ip}). */
  ipAiFidelity({ ip = "" } = {}) { return ipAiFidelity(this.r, { ip, ...this._hifiOpts() }); }
  /** The report's ips block without rows, plus the splits the tab draws. */
  ipsSummary() { return ipsSummary(this.r); }
  /** One address's row and, when it has none, why: {row, reason}. */
  ipRow(args = {}) { return ipRow(this.r, args); }
  /** The kept rows of several addresses. */
  ipRows(args = {}) { return ipRows(this.r, args); }
  /** One address's time lapse ({ip, step}): the stored timeline (IPS v4), else a lower bound from its sessions. */
  ipTimeline(args = {}) { return ipTimeline(this.r, this, args); }
  /** The Assets view model over report.assets (DESIGN.md 27): rows, ordered columns, cells. */
  assets() { return assetsModel(this.r); }

  // ---------------------------------------------------------------- Splunk context (design ctx 11)
  /** report.context without the per-address map, with the tile, chip parts, notes and filters. */
  ctxSummary() { return ctxSummary(this.r); }
  /** The gap list ({hideTiOnly}) and the closed-but-malicious list. */
  ctxLists({ hideTiOnly = true } = {}) { return { gap: gapList(this.r, { hideTiOnly }), closed: closedList(this.r) }; }
  /** One address's context panel model ({ip, now}). */
  ctxPanel({ ip = "", now = null } = {}) { return ctxPanel(this.r, ip, now); }
  /** The Assets view's ES marks per address and campaign column (design ctx 11.6). */
  ctxAssetMarks() { return assetMarksOf(this.r); }

  // ---------------------------------------------------------------- graph model (13.5)
  /**
   * scope: "anomalies" (every session of a flagged entity) | "all" | "entity" | "campaign" |
   * "cluster"; filter: the graph filter (graphfilter.js normFilter keys), applied before the sort
   * and the node cap. Nodes and edges as columns, attrs (typed arrays, -1 = not applicable) and
   * their dict; matched / scope_total / drawn / dropped / capped say what was left out.
   */
  graph({ scope = "anomalies", entity = null, campaign = null, cluster = null, maxNodes = 5000, routesPerSession = 6, filter = null, allowlisted = null } = {}) {
    maxNodes = clampNodes(maxNodes);
    const all = this._scopeRows({ scope, entity, campaign, cluster, allowlisted });
    const alHidden = this._graphAlHidden({ scope, entity, campaign, cluster, allowlisted }, all);
    const nf = normFilter(filter);
    const layers = this._layers();
    const ctx = { ipRow: (x) => this._ipRowOf(x), layers };
    let sel = Object.keys(nf).length ? all.filter((x) => graphPasses(x, nf, ctx)) : all;
    const matched = sel.length;
    sel = [...sel].sort((a, b) => (b.anomaly - a.anomaly) || ((b.risk ?? -1) - (a.risk ?? -1)) || cmpStr(a.sid, b.sid));
    const nodes = { id: [], label: [], kind: [], type: [], size: [], sid: [] };
    const idx = new Map();
    const edges = { src: [], dst: [], kind: [] };
    const rowOf = [];                       // node -> its session row or address row source
    const refused = { route: new Set(), host: new Set(), campaign: new Set(), cluster: new Set() };
    let dropped = 0;
    const add = (id, label, kind, type, size, sid = null, src = null) => {
      let i = idx.get(id);
      if (i !== undefined) { nodes.size[i] = Math.max(nodes.size[i], size); return i; }
      if (nodes.id.length >= maxNodes) { refused[kind]?.add(id); return -1; }
      i = nodes.id.length; idx.set(id, i);
      nodes.id.push(id); nodes.label.push(label); nodes.kind.push(kind); nodes.type.push(type); nodes.size.push(size); nodes.sid.push(sid);
      rowOf.push(src);
      return i;
    };
    const link = (a, b, kind) => { if (a >= 0 && b >= 0) { edges.src.push(a); edges.dst.push(b); edges.kind.push(kind); } };
    for (const x of sel) {
      // room for the session and its client, or neither (no orphan client, no session without its owner)
      const cid = `c:${x.entity}`, sidKey = `s:${x.sid}`;
      const need = (idx.has(cid) ? 0 : 1) + (idx.has(sidKey) ? 0 : 1);
      if (nodes.id.length + need > maxNodes) { dropped++; continue; }
      const type = x.types.includes("CLUSTER") ? "CLUSTER" : x.types.includes("OUTLIER") ? "OUTLIER" : x.types.includes("CAMPAIGN") ? "CAMPAIGN" : x.types.includes("PATTERN") ? "PATTERN" : "normal";
      const c = add(cid, x.entity, "client", null, 6, null, x);
      const s = add(sidKey, x.sid.split("@")[1] || x.sid, "session", type, x.anomaly ? 6 : 3.5, x.sid, x);
      link(c, s, "owns");
      const e = this.bySid.get(x.sid);
      const edgesOf = [...((e.an || e.res)?.edges || [])].sort((a, b) => (b.requests || 0) - (a.requests || 0) || cmpStr(`${a.host} ${a.route}`, `${b.host} ${b.route}`));
      for (const ed of edgesOf.slice(0, routesPerSession)) {
        // room for a new route and its new host together, or neither (no host without a link)
        const hid = `h:${ed.host}`, rid = `r:${ed.host} ${ed.method} ${ed.route}`;
        if (!idx.has(rid) && nodes.id.length + (idx.has(hid) ? 1 : 2) > maxNodes) { refused.route.add(rid); if (!idx.has(hid)) refused.host.add(hid); continue; }
        const h = add(hid, ed.host, "host", null, 7);
        const rt = add(rid, `${ed.method} ${ed.route}`, "route", null, 2.5);
        link(s, rt, "request"); link(rt, h, "on");
      }
      if (x.campaign) link(s, add(`k:${x.campaign}`, x.campaign, "campaign", null, 9), "campaign");
      if (x.cluster) link(s, add(`g:${x.cluster}`, x.cluster, "cluster", null, 8), "cluster");
    }
    // de-duplicate edges (same pair and kind), deterministic order
    const seen = new Set(), E = { src: [], dst: [], kind: [] };
    edges.src.forEach((a, i) => { const b = edges.dst[i], k = `${Math.min(a, b)}:${Math.max(a, b)}:${edges.kind[i]}`; if (!seen.has(k)) { seen.add(k); E.src.push(a); E.dst.push(b); E.kind.push(edges.kind[i]); } });
    const { attrs, dict } = this._graphAttrs(nodes, rowOf, layers);
    const drawn = sel.length - dropped;
    return { nodes, edges: { src: Int32Array.from(E.src), dst: Int32Array.from(E.dst), kind: E.kind }, dropped, sessions: drawn,
      drawn, matched, scope_total: all.length, maxNodes, filtered: Object.keys(nf).length > 0,
      capped: { routes: refused.route.size, hosts: refused.host.size, campaigns: refused.campaign.size, clusters: refused.cluster.size },
      attrs, dict, ...(alHidden !== null ? { allowlist: { hidden: alHidden } } : {}) };
  }

  /** The resource layers (report.assets.layers, else the default list). */
  _layers() {
    const l = this.r.assets?.layers;
    return Array.isArray(l) && l.length && l.length <= 16 && l.every((x) => typeof x === "string") ? l : G_LAYERS;
  }

  /** Per-node typed attributes of a graph and their dictionaries (about 40 B a node). */
  _graphAttrs(nodes, rowOf, layers) {
    const N = nodes.id.length;
    const attrs = {
      anomaly: new Uint8Array(N), vr: new Int8Array(N).fill(-1), risk: new Int16Array(N).fill(-1), typ: new Uint8Array(N),
      tier: new Int8Array(N).fill(-1), exec: new Int8Array(N).fill(-1), outcome: new Int8Array(N).fill(-1), ai: new Int8Array(N).fill(-1),
      cisa: new Int8Array(N).fill(-1), camp: new Int32Array(N).fill(-1), clu: new Int32Array(N).fill(-1), ek: new Int8Array(N).fill(-1),
      start: new Float64Array(N).fill(NaN), end: new Float64Array(N).fill(NaN), sig: new Uint32Array(N),
      patPtr: new Uint32Array(N + 1), patIdx: null, ipf: new Uint16Array(N), esf: new Uint16Array(N),
      resPtr: new Uint32Array(N + 1), resIdx: null, layer: new Uint16Array(N),
      sigOPtr: new Uint32Array(N + 1), sigOIdx: null,
    };
    const pats = new Map(), camps = new Map(), clus = new Map(), kinds = new Map(), res = new Map(), sigCount = new Map();
    const slot = (m, v) => { let i = m.get(v); if (i === undefined) { i = m.size; m.set(v, i); } return i; };
    for (let i = 0; i < N; i++) if (nodes.kind[i] === "session") for (const g of new Set(rowOf[i].signals)) sigCount.set(g, (sigCount.get(g) || 0) + 1);
    const signals = [...sigCount.entries()].sort((a, b) => b[1] - a[1] || cmpStr(a[0], b[0])).slice(0, SIG_BITS).map(([g]) => g);
    const sigBit = new Map(signals.map((g, b) => [g, b]));
    // the other signals share the SIG_OTHER bit; their exact lists are a CSR (sigOPtr / sigOIdx)
    // into dict.signalsOther, so a filter on one of them matches exactly as rowPasses does
    const sigOther = new Map();
    const patIdx = [], resIdx = [], sigOIdx = [];
    for (let i = 0; i < N; i++) {
      const x = rowOf[i], kind = nodes.kind[i];
      if (kind === "session") {
        attrs.anomaly[i] = x.anomaly ? 1 : 0;
        attrs.vr[i] = x.verdict ? G_VERDICTS.indexOf(x.verdict) : -1;
        attrs.risk[i] = x.risk === null ? -1 : Math.max(-1, Math.min(32767, Math.round(x.risk)));
        let t = 0;
        G_TYPES.forEach((n, b) => { if (x.types.includes(n)) t |= 1 << b; });
        attrs.typ[i] = t;
        attrs.tier[i] = x.tier ? G_TIERS.indexOf(x.tier) : -1;
        attrs.exec[i] = x.exec ? G_EXEC.indexOf(x.exec) : x.tier !== null ? G_EXEC.indexOf("unknown") : -1;
        attrs.outcome[i] = x.outcome ? G_OUTCOMES.indexOf(x.outcome) : -1;
        attrs.ai[i] = x.ai ? G_AI.indexOf(x.ai) : -1;
        if (x.cisa) {
          let c = CISA_BITS[x.cisa.strength] || CISA_BITS.weak;
          if (x.cisa.ip === "attributed") c |= CISA_BITS.attributed;
          else if (x.cisa.ip === "shared") c |= CISA_BITS.shared;
          else if (x.cisa.ip === "claimed") c |= CISA_BITS.claimed;
          attrs.cisa[i] = c;
        }
        for (const p of x.patterns) patIdx.push(slot(pats, p));
        if (x.campaign) attrs.camp[i] = slot(camps, x.campaign);
        if (x.cluster) attrs.clu[i] = slot(clus, x.cluster);
        attrs.ek[i] = slot(kinds, x.kind);
        attrs.start[i] = x.start; attrs.end[i] = x.end;
        let sg = 0;
        for (const g of new Set(x.signals)) {
          const b = sigBit.get(g);
          if (b === undefined) { sg = (sg | SIG_OTHER) >>> 0; sigOIdx.push(slot(sigOther, g)); } else sg = (sg | (1 << b)) >>> 0;
        }
        attrs.sig[i] = sg;
      } else if (kind === "client") {
        attrs.ek[i] = slot(kinds, x.kind);
        const facts = clientFacts(this._ipRowOf(x), layers);
        if (facts) {
          attrs.ipf[i] = facts.ipf; attrs.esf[i] = facts.esf; attrs.layer[i] = facts.layer;
          for (const n of facts.res) resIdx.push(slot(res, n));
        }
      }
      attrs.patPtr[i + 1] = patIdx.length;
      attrs.resPtr[i + 1] = resIdx.length;
      attrs.sigOPtr[i + 1] = sigOIdx.length;
    }
    attrs.patIdx = Int32Array.from(patIdx);
    attrs.resIdx = Int32Array.from(resIdx);
    attrs.sigOIdx = Int32Array.from(sigOIdx);
    const keys = (m) => [...m.keys()];
    return { attrs, dict: { patterns: keys(pats), campaigns: keys(camps), clusters: keys(clus), signals, signalsOther: keys(sigOther), kinds: keys(kinds), resources: keys(res), layers } };
  }

  /**
   * The graph filter menus of a scope: counts per option (sessions), the resources (top 50 of N, by
   * sessions), layers, the time extent and 48 start-histogram bins, and what the run can answer.
   */
  graphFacets({ scope = "anomalies", entity = null, campaign = null, cluster = null, allowlisted = null } = {}) {
    const rows = this._scopeRows({ scope, entity, campaign, cluster, allowlisted });
    const layers = this._layers();
    const count = (f) => { const m = new Map(); for (const x of rows) for (const v of new Set([].concat(f(x)))) if (v) m.set(v, (m.get(v) || 0) + 1); return [...m.entries()].sort((a, b) => b[1] - a[1] || cmpStr(a[0], b[0])); };
    const facts = new Map();
    const factsOf = (x) => { if (!facts.has(x.entity)) facts.set(x.entity, clientFacts(this._ipRowOf(x), layers)); return facts.get(x.entity); };
    const resAll = count((x) => factsOf(x)?.res || []);
    let t0 = Infinity, t1 = -Infinity;
    for (const x of rows) { if (x.start < t0) t0 = x.start; if (x.end > t1) t1 = x.end; }
    const BINS = 48;
    const bins = new Array(BINS).fill(0);
    if (rows.length) {
      const w = Math.max(1, (t1 - t0) / BINS);
      for (const x of rows) bins[Math.min(BINS - 1, Math.max(0, Math.floor((x.start - t0) / w)))]++;
    } else { t0 = null; t1 = null; }
    const ips = Array.isArray(this.r.ips?.rows) ? this.r.ips.rows : [];
    const c = ctxOf(this.r);
    return {
      scope_total: rows.length,
      verdicts: count((x) => x.verdict), types: count((x) => x.types), tiers: count((x) => x.tier),
      exec: count((x) => (x.tier !== null ? x.exec || "unknown" : x.exec)), outcomes: count((x) => (x.tier !== null ? x.outcome || "none" : null)),
      ai: count((x) => x.ai), cisa: count((x) => (x.cisa ? ["any", x.cisa.strength || "weak", CISA_ROLE_KEY[x.cisa.ip] || null] : null)),
      patterns: count((x) => x.patterns), campaigns: count((x) => x.campaign), clusters: count((x) => x.cluster),
      signals: count((x) => x.signals), kinds: count((x) => x.kind),
      baseline: count((x) => { const f = factsOf(x); return f ? G_BASELINE_OF(f.ipf) : null; }),
      es: c ? count((x) => { const f = factsOf(x); return f ? G_ES.filter((k, b) => f.esf & (1 << b)) : []; }) : [],
      esOptions: c ? ctxFilterOptions(c) : [],
      resources: resAll.slice(0, 50), resources_total: resAll.length,
      layers: count((x) => { const f = factsOf(x); return f ? layers.filter((l, b) => f.layer & (1 << b)) : []; }),
      time: { from: t0, to: t1, bins },
      window: this.r.window || null,
      compared: ips.some((x) => x && G_BASELINE.includes(x.baseline)),
      hasCisa: !!this.r.cisa, hasContext: !!c,
      cold: this.r.target?.baseline === "none",
    };
  }

  // ---------------------------------------------------------------- vectors for the archetype map
  /** Session vectors as CSR (the report's detail results carry them), plus colouring columns. */
  vectors({ maxPoints = VIEW_CAPS.mapPoints } = {}) {
    let rows = [];
    for (const x of this.rows) {
      const res = this.bySid.get(x.sid).res;
      if (res && Array.isArray(res.vector) && res.vector.length) rows.push([x, res.vector]);
    }
    // above the cap: every anomaly, then a stable sample of the others (view only)
    const total = rows.length;
    const pick = capIndices(rows, Math.max(1, Math.floor(Number(maxPoints)) || VIEW_CAPS.mapPoints), ([x]) => !!x.anomaly, ([x]) => x.sid);
    if (pick) rows = pick.map((i) => rows[i]);
    let nnz = 0;
    for (const [, v] of rows) nnz += v.length;
    const rowptr = new Int32Array(rows.length + 1), cols = new Int32Array(nnz), vals = new Float32Array(nnz);
    let k = 0;
    rows.forEach(([, v], i) => { for (const [c, w] of v) { cols[k] = c; vals[k] = w; k++; } rowptr[i + 1] = k; });
    return {
      n: rows.length, total, dim: 2048, rowptr, cols, vals,
      sid: rows.map(([x]) => x.sid), archetype: rows.map(([x]) => x.archetype), anomaly: Uint8Array.from(rows, ([x]) => (x.anomaly ? 1 : 0)),
      emerging: new Set((this.r.emerging || []).map((e) => e.id)),
    };
  }

  // ---------------------------------------------------------------- export
  /** as: "text" → {name, mime, text}; "blob" (json, jsonl) → {name, mime, blob, bytes}, the same
   * bytes streamed into a Blob, never one string of the whole report (O-EXP, PERFORMANCE.md
   * "Memory guard"). The Anomalies view asks for the Blob; csv is always text. */
  exportRun({ format = "json", includeContext = false, as = "text" } = {}) {
    if (as !== "text" && as !== "blob") throw new Error(`unknown export form ${as}`);
    if (format === "json") {
      // Splunk context leaves only when asked (design ctx 10, UX18): it reflects the exporter's ES access
      const rep = ctxOf(this.r) && !includeContext ? withoutContext(this.r) : this.r;
      const name = `${this.runId}.report.json`, mime = "application/json";
      if (as === "blob") { const o = stringifyTo(rep, 1, { blob: true, type: mime }); return { name, mime, blob: o.blob, bytes: o.bytes }; }
      return { name, mime, text: JSON.stringify(rep, null, 1) };
    }
    if (format === "jsonl") {
      const name = `${this.runId}.results.jsonl`, mime = "application/x-ndjson";
      const items = this.r.results || this.r.anomalies;
      if (as === "blob") { const o = jsonlTo(items, { blob: true, type: mime }); return { name, mime, blob: o.blob, bytes: o.bytes }; }
      return { name, mime, text: items.map((x) => JSON.stringify(x)).join("\n") + "\n" };
    }
    if (format === "csv") {
      const head = ["session_id", "entity", "kind", "start", "end", "requests", "nn_score", "risk", "verdict", "types", "pattern", "campaign", "cluster", "cisa"];
      // the allowlist column only with an applied list: the default export bytes are unchanged
      const al = hasAllowlist(this.r);
      if (al) head.push("allowlist");
      const lines = [head.join(",")];
      for (const x of this._filter({ scope: "anomalies", allowlisted: "show" }).sort(ReportModel.comparator("risk", "desc"))) {
        const cells = [x.sid, x.entity, x.kind, x.start, x.end, x.requests, x.nn ?? "", x.risk ?? "", x.verdict ?? "", x.types.join(" "),
          x.pattern ?? "", x.campaign ?? "", x.cluster ?? "", x.cisa ? `${x.cisa.strength}${x.cisa.ip ? ` ${x.cisa.ip}` : ""}${x.cisa.authorized ? " authorized" : ""}` : ""];
        if (al) cells.push(x.al || "");
        lines.push(cells.map(csvCell).join(","));
      }
      return { name: `${this.runId}.anomalies.csv`, mime: "text/csv", text: lines.join("\r\n") + "\r\n" };
    }
    throw new Error(`unknown export format ${format}`);
  }
}

/** A shallow copy of a report without report.context and the rows' ctx keys. */
export function withoutContext(r) {
  const { context: _c, ...rest } = r;
  if (rest.ips && Array.isArray(rest.ips.rows)) rest.ips = { ...rest.ips, rows: rest.ips.rows.map((x) => { if (!x || !("ctx" in x)) return x; const { ctx: _x, ...y } = x; return y; }) };
  return rest;
}

/** A CSV cell, quoted when needed and formula-escaped (DESIGN.md 20.1). */
export function csvCell(v) {
  let s = v === null || v === undefined ? "" : String(v);
  if (/^[=+\-@\t\r]/.test(s) && !/^-?\d+(\.\d+)?(e-?\d+)?$/i.test(s)) s = `'${s}`;
  return /[",\r\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

/** Parse report bytes (JSON or gzip JSON is handled by the caller); accepts a results JSONL too. */
export function parseReportText(text) {
  const t = text.trim();
  // A report is one JSON object; a results JSONL has one object per line (and also starts with "{").
  if (t.startsWith("{") && !/\}\s*\r?\n\s*\{/.test(t)) {
    const obj = JSON.parse(t);
    if (Array.isArray(obj.anomalies)) return obj;
    throw new Error("JSON file is not a webprint report (no anomalies list)");
  }
  // results JSONL: one result per line → a minimal report
  const results = t.split(/\r?\n/).filter((l) => l.trim()).map((l) => JSON.parse(l));
  if (!results.length || typeof results[0].session_id !== "string") throw new Error("not a webprint report or results JSONL");
  return { anomalies: results.filter((x) => x.types?.length), results, sessions: results.length };
}

/** a filter value as a list: one value, a list of values, or none (no filter) */
const anyOf = (v, pred) => (Array.isArray(v) ? v.length === 0 || v.some(pred) : !v || pred(v));
const ANY_TIER = (x, t) => x.tier === t || (t === "ge_medium" && (x.tier === "high" || x.tier === "medium"));
const ANY_EXEC = (x, e) => x.exec === e || (e === "unknown" && x.exec === null && x.tier !== null);

/**
 * The session predicate shared by the Anomalies filter, the graph filter and the facets: every
 * key is one value or a list of values (any of them). `text` is the lower-cased free text.
 */
export function rowPasses(x, f, text = String(f?.text || "").trim().toLowerCase()) {
  return anyOf(f.type, (t) => x.types.includes(t))
    && anyOf(f.verdict, (v) => x.verdict === v)
    && anyOf(f.kind, (k) => x.kind === k)
    && anyOf(f.pattern, (p) => x.patterns.includes(p))
    && anyOf(f.campaign, (c) => x.campaign === c)
    && anyOf(f.cluster, (c) => x.cluster === c)
    && anyOf(f.archetype, (a) => x.archetype === a)
    && anyOf(f.signal, (g) => x.signals.includes(g))
    && anyOf(f.cisa, (c) => cisaWant(x.cisa, c))
    && anyOf(f.exec, (e) => ANY_EXEC(x, e))
    && anyOf(f.tier, (t) => ANY_TIER(x, t))
    && anyOf(f.ai, (a) => x.ai === a)
    && anyOf(f.react, (v) => x.react === v)
    && (!f.sessions || f.sessions.includes(x.sid))
    && (f.minRisk === undefined || f.minRisk === null || (x.risk ?? 0) >= f.minRisk)
    && (!text || x.entity.toLowerCase().includes(text) || x.sid.toLowerCase().includes(text) || x.display.toLowerCase().includes(text)
      || x.signals.some((s) => s.includes(text)) || (x.pattern || "").includes(text));
}

const CISA_ROLE_KEY = { attributed: "attributed", shared: "shared_egress", claimed: "claimed" };
const G_BASELINE_OF = (ipf) => (ipf & IPF.new ? "new" : ipf & IPF.new_in_known_net ? "new_in_known_net" : ipf & IPF.returning ? "returning" : null);
/** maxNodes of a graph: [100, VIEW_CAPS.graphNodes] (20 000), 5 000 when unusable. */
/** maxNodes clamped to 100..VIEW_CAPS.graphNodes; 5000 only when it is not a number (null, "",
 * text): 0 or 0.5 are numbers below the minimum and give 100 */
export const clampNodes = (n) => {
  const v = n === null || n === undefined || (typeof n === "string" && n.trim() === "") ? NaN : Math.floor(Number(n));
  return Number.isFinite(v) ? Math.max(100, Math.min(VIEW_CAPS.graphNodes, v)) : 5000;
};

/** The address of an "ip:<a>[|ua]" entity, else null. */
function addrOf(entity) {
  return typeof entity === "string" && entity.startsWith("ip:") ? entity.slice(3).split("|", 1)[0] : null;
}

/** The ES filter bits, the baseline and flag bits, the resources and layers of an address row (graph attrs). */
function clientFacts(row, layers) {
  if (!row) return null;
  let ipf = IPF.row;
  if (row.baseline && IPF[row.baseline]) ipf |= IPF[row.baseline];
  if (row.cisa) ipf |= IPF.cisa;
  if ((row.success_after_block || 0) > 0) ipf |= IPF.sab;
  if (row.direct_to_origin) ipf |= IPF.direct;
  // the IP allow-list (DESIGN.md 29): allow-listed, and with a conflict (CISA, TI, kill chain)
  if (row.allowlist && typeof row.allowlist === "object") ipf |= Array.isArray(row.allowlist.conflict) && row.allowlist.conflict.length ? IPF.allowlisted | IPF.al_conflict : IPF.allowlisted;
  let esf = 0;
  if (row.ctx) G_ES.forEach((k, b) => { if (ctxWant(row, k)) esf |= 1 << b; });
  const res = [];
  let layer = 0;
  for (const r of Array.isArray(row.resources) ? row.resources.slice(0, RES_PER_IP) : []) {
    const name = String(r?.name || r?.id || "");
    if (name && !res.includes(name)) res.push(name);
    const li = layers.indexOf(r?.type);
    layer |= 1 << (li >= 0 ? li : Math.max(0, layers.indexOf("other")));
  }
  return { ipf, esf, res, layer };
}

/** graphPasses: rowPasses (the session keys of the graph filter, normFilter form) plus outcome,
 * time overlap and the client joins (baseline, ES, resource, layer) through `ipRow(x)`. */
export function graphPasses(x, f, ctx) {
  if (!f) return true;
  if (!rowPasses(x, f, "")) return false;
  if (f.outcome && !f.outcome.some((o) => (o === "none" ? !x.outcome : x.outcome === o))) return false;
  if (f.from !== undefined && !(x.end >= f.from)) return false;
  if (f.to !== undefined && !(x.start <= f.to)) return false;
  if (!hasClientFilter(f)) return true;
  const facts = clientFacts(ctx.ipRow(x), ctx.layers);
  if (!facts) return false;
  if (f.baseline && !f.baseline.some((b) => G_BASELINE.includes(b) && (facts.ipf & IPF[b]))) return false;
  if (f.es && !f.es.some((e) => { const b = G_ES.indexOf(e); return b >= 0 && (facts.esf & (1 << b)); })) return false;
  if (f.resource && !facts.res.includes(f.resource)) return false;
  if (f.layer && !f.layer.some((l) => { const b = ctx.layers.indexOf(l); return b >= 0 && (facts.layer & (1 << b)); })) return false;
  return true;
}

/** The execution cell of a row: from the anomaly's classification, else the results row's cls */
function execOf(ex, cls) {
  if (ex && ex.primary) return { exec: ex.primary, execCell: execCell(ex) };
  if (cls && cls.p) return { exec: cls.p, execCell: execCell(cls) };
  return { exec: null, execCell: "" };
}

const TIER_RANK = { none: 0, low: 1, medium: 2, high: 3 };
const OUTCOME_RANK = { attempted: 1, indicated: 2, confirmed: 3 };
const AI_RANK = { unconfirmed: 0, suspected: 1, confirmed: 2 };
const AI_OF = { u: "unconfirmed", s: "suspected", c: "confirmed" };
const BASIS_OF = { a: "analyst", s: "signals" };

/** The attack-axis fields of a row (tier, basis, outcome) and the AI state: from the anomaly's
 * classification, else the results row's compact cell; all null for a report without them */
function attackOf(cl, cls) {
  if (cl && cl.attack) {
    return { tier: cl.attack.tier || null, basis: cl.attack.basis || null, outcome: cl.attack.outcome || null,
      ai: cl.execution?.ai || null, statement: cl.statement || null, tc: num(cl.completeness?.tc) };
  }
  if (cls && cls.a) {
    return { tier: cls.a, basis: BASIS_OF[cls.ab] || null, outcome: cls.o || null, ai: AI_OF[cls.ai] || null, statement: null, tc: num(cls.tc) };
  }
  return { tier: null, basis: null, outcome: null, ai: null, statement: null, tc: null };
}

/** report.classify for the Overview: counts, unknown shares and caveats (null for older reports) */
/** execution primaries of adaptive automation or AI tiers (campaign bands, counts) */
const ADAPTIVE_SET = new Set(["adaptive", "ai_suspected", "ai_confirmed"]);

function classifySummary(r) {
  const c = r.classify;
  if (!c || typeof c !== "object" || !c.counts) return null;
  const camps = (r.campaigns || []).filter((x) => x && x.classification);
  return { counts: c.counts, unknown: c.unknown || null, caveats: c.caveats || [],
    tc_bands: c.telemetry?.tc_bands || null, not_measurable: c.telemetry?.not_measurable || [],
    fields: c.telemetry?.fields || null, recommend: c.telemetry?.recommend || [], config: c.config || null,
    series: c.series && c.series.scales ? c.series : null,
    // campaigns whose host telemetry recorded AI tooling (never from web or client-written evidence)
    campaigns_ai_confirmed: camps.length ? camps.filter((x) => x.classification.ai === "confirmed").length : null };
}
