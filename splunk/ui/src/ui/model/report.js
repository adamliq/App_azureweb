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
import { assetsModel } from "./assets.js";
import { ctxSummary, ctxPanel, gapList, closedList, compactLine, ctxOf, assetMarksOf } from "./context.js";
import { cisaRow, cisaWant, cisaRank, cisaSummary, cisaSession } from "./cisa.js";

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
      const sig = (an?.signals || res?.signals || []).map((s) => (typeof s === "string" ? s : s?.kind)).filter(Boolean);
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
        archetype: x.archetype?.id || null, signals: sig, cisa: cisaRow(an?.cisa ?? res?.cisa),
        ...execOf(an?.classification?.execution, res?.cls), ...attackOf(an?.classification, res?.cls),
      });
    }
    rows.sort((a, b) => cmpStr(a.sid, b.sid));
    this.rows = rows;
    this.rowBySid = new Map(rows.map((x) => [x.sid, x]));
  }

  // ---------------------------------------------------------------- run summary and overview
  summary() {
    const r = this.r, rows = this.rows;
    const counts = Object.fromEntries(["OUTLIER", "CLUSTER", "PATTERN", "CAMPAIGN"].map((t) => [t, 0]));
    const verdicts = { likely_malicious: 0, suspicious: 0, benign: 0 };
    for (const a of r.anomalies) {
      for (const t of a.types || []) if (t in counts) counts[t]++;
      const v = a.analysis?.verdict;
      if (v in verdicts) verdicts[v]++;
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
      sources: r.sources || {}, parse_stats: r.parse_stats || {}, score_distribution: r.score_distribution || null,
      enrichment: r.enrichment ?? null, layers: r.patterns?.layers || [], library_version: r.patterns?.library_version || null,
      hasResults: Array.isArray(r.results) && r.results.length > 0,
      target: r.target && typeof r.target === "object" ? r.target : null,
      cisa: cisaSummary(r),
      classify: classifySummary(r),
      hasContext: !!ctxOf(r),
      sampling: r.sampling && typeof r.sampling === "object" ? r.sampling : null,
    };
  }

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

  overview({ bins = 40, topN = 15, heatKinds = 10, timelinePoints = VIEW_CAPS.timelinePoints } = {}) {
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
      if (!x.anomaly) continue;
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
    for (const s of [...TABLES.web_sources, ...TABLES.extra_sources]) sources[s] = num(this.r.parse_stats?.[s]) ?? num(this.r.sources?.[s]) ?? 0;
    return { hist, timeline, topEntities, heatmap: { entities: heatEnt.map((e) => e.entity), kinds, cells }, sources,
      thresholds: this.r.thresholds || {} };
  }

  // ---------------------------------------------------------------- anomalies (virtual table pages)
  _filter(f = {}) {
    const scope = f.scope || "anomalies";
    const text = String(f.text || "").trim().toLowerCase();
    return this.rows.filter((x) => (scope === "all" || x.anomaly)
      && (!f.type || x.types.includes(f.type))
      && (!f.verdict || x.verdict === f.verdict)
      && (!f.kind || x.kind === f.kind)
      && (!f.pattern || x.patterns.includes(f.pattern))
      && (!f.campaign || x.campaign === f.campaign)
      && (!f.cluster || x.cluster === f.cluster)
      && (!f.archetype || x.archetype === f.archetype)
      && (!f.signal || x.signals.includes(f.signal))
      && (!f.cisa || cisaWant(x.cisa, f.cisa))
      && (!f.exec || x.exec === f.exec || (f.exec === "unknown" && x.exec === null && x.tier !== null))
      && (!f.tier || x.tier === f.tier || (f.tier === "ge_medium" && (x.tier === "high" || x.tier === "medium")))
      && (!f.ai || x.ai === f.ai)
      && (!f.sessions || f.sessions.includes(x.sid))
      && (f.minRisk === undefined || f.minRisk === null || (x.risk ?? 0) >= f.minRisk)
      && (!text || x.entity.toLowerCase().includes(text) || x.sid.toLowerCase().includes(text) || x.display.toLowerCase().includes(text)
        || x.signals.some((s) => s.includes(text)) || (x.pattern || "").includes(text)));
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
    const all = this._filter(filter).sort(ReportModel.comparator(sort.key, sort.dir));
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
    return { total: all.length, offset, columns: cols };
  }

  /** Distinct values for the filter menus. */
  facets() {
    const c = (f) => { const m = new Map(); for (const x of this.rows) if (x.anomaly) for (const v of [].concat(f(x))) if (v) m.set(v, (m.get(v) || 0) + 1); return [...m.entries()].sort((a, b) => b[1] - a[1] || cmpStr(a[0], b[0])); };
    return { types: c((x) => x.types), verdicts: c((x) => x.verdict), kinds: c((x) => x.kind), patterns: c((x) => x.patterns),
      campaigns: c((x) => x.campaign), signals: c((x) => x.signals), cisa: c((x) => (x.cisa ? x.cisa.strength || "weak" : null)),
      exec: c((x) => (x.tier !== null ? x.exec || "unknown" : null)), tiers: c((x) => x.tier), ai: c((x) => x.ai) };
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
    const prompt = buildPrompt(e.an, type);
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
  ips(args = {}) { return ipsPage(this.r, args); }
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
  /** scope: "anomalies" | "entity" | "campaign" | "cluster"; nodes and edges as columns. */
  graph({ scope = "anomalies", entity = null, campaign = null, cluster = null, maxNodes = 5000, routesPerSession = 6 } = {}) {
    maxNodes = Math.max(1, Math.min(VIEW_CAPS.graphNodes, Math.floor(Number(maxNodes)) || 5000));
    let sel;
    if (scope === "entity") sel = this.rows.filter((x) => x.entity === entity);
    else if (scope === "campaign") sel = this.rows.filter((x) => x.campaign === campaign);
    else if (scope === "cluster") sel = this.rows.filter((x) => x.cluster === cluster);
    else {
      const flagged = new Set(this.rows.filter((x) => x.anomaly).map((x) => x.entity));
      sel = this.rows.filter((x) => flagged.has(x.entity));
    }
    sel = [...sel].sort((a, b) => (b.anomaly - a.anomaly) || ((b.risk ?? -1) - (a.risk ?? -1)) || cmpStr(a.sid, b.sid));
    const nodes = { id: [], label: [], kind: [], type: [], size: [], sid: [] };
    const idx = new Map();
    const edges = { src: [], dst: [], kind: [] };
    let dropped = 0;
    const add = (id, label, kind, type, size, sid = null) => {
      let i = idx.get(id);
      if (i !== undefined) { nodes.size[i] = Math.max(nodes.size[i], size); return i; }
      if (nodes.id.length >= maxNodes) return -1;
      i = nodes.id.length; idx.set(id, i);
      nodes.id.push(id); nodes.label.push(label); nodes.kind.push(kind); nodes.type.push(type); nodes.size.push(size); nodes.sid.push(sid);
      return i;
    };
    const link = (a, b, kind) => { if (a >= 0 && b >= 0) { edges.src.push(a); edges.dst.push(b); edges.kind.push(kind); } };
    for (const x of sel) {
      if (nodes.id.length >= maxNodes) { dropped++; continue; }
      const type = x.types.includes("CLUSTER") ? "CLUSTER" : x.types.includes("OUTLIER") ? "OUTLIER" : x.types.includes("CAMPAIGN") ? "CAMPAIGN" : x.types.includes("PATTERN") ? "PATTERN" : "normal";
      const c = add(`c:${x.entity}`, x.entity, "client", null, 6);
      const s = add(`s:${x.sid}`, x.sid.split("@")[1] || x.sid, "session", type, x.anomaly ? 6 : 3.5, x.sid);
      if (s < 0) { dropped++; continue; }
      link(c, s, "owns");
      const e = this.bySid.get(x.sid);
      const edgesOf = [...((e.an || e.res)?.edges || [])].sort((a, b) => (b.requests || 0) - (a.requests || 0) || cmpStr(`${a.host} ${a.route}`, `${b.host} ${b.route}`));
      for (const ed of edgesOf.slice(0, routesPerSession)) {
        const h = add(`h:${ed.host}`, ed.host, "host", null, 7);
        const rt = add(`r:${ed.host} ${ed.method} ${ed.route}`, `${ed.method} ${ed.route}`, "route", null, 2.5);
        link(s, rt, "request"); link(rt, h, "on");
      }
      if (x.campaign) link(s, add(`k:${x.campaign}`, x.campaign, "campaign", null, 9), "campaign");
      if (x.cluster) link(s, add(`g:${x.cluster}`, x.cluster, "cluster", null, 8), "cluster");
    }
    // de-duplicate edges (same pair and kind), deterministic order
    const seen = new Set(), E = { src: [], dst: [], kind: [] };
    edges.src.forEach((a, i) => { const b = edges.dst[i], k = `${Math.min(a, b)}:${Math.max(a, b)}:${edges.kind[i]}`; if (!seen.has(k)) { seen.add(k); E.src.push(a); E.dst.push(b); E.kind.push(edges.kind[i]); } });
    return { nodes, edges: { src: Int32Array.from(E.src), dst: Int32Array.from(E.dst), kind: E.kind }, dropped, sessions: sel.length - dropped };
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
      const lines = [head.join(",")];
      for (const x of this._filter({ scope: "anomalies" }).sort(ReportModel.comparator("risk", "desc"))) {
        lines.push([x.sid, x.entity, x.kind, x.start, x.end, x.requests, x.nn ?? "", x.risk ?? "", x.verdict ?? "", x.types.join(" "),
          x.pattern ?? "", x.campaign ?? "", x.cluster ?? "", x.cisa ? `${x.cisa.strength}${x.cisa.ip ? ` ${x.cisa.ip}` : ""}${x.cisa.authorized ? " authorized" : ""}` : ""].map(csvCell).join(","));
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
