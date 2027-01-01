// Threat IPs (splunk/DESIGN.md 23.10): which client addresses attacked us in this window, how
// hard, with what, against which assets and Azure resources, and did the WAF stop them. Every
// number is the run's own `report.ips` (no history across runs, no threat intelligence). Tiles
// with deltas, the per-bucket series, the top-IP table (a row opens Investigate), the attack
// types with MITRE ids, the outcome per attack type, the targeted assets and Azure resources
// (the resource filter narrows the table too) and the engagement mix.
import { useCallback, useContext, useEffect, useMemo, useRef, useState } from "preact/hooks";
import { Ctx, NoRun } from "../app.jsx";
import { Card, Tile, Seg, Verdict, Risk, EntityCell, Empty, ErrorNote, useAsync, MixBar, Delta } from "../components/basic.jsx";
import { VirtualTable } from "../components/VirtualTable.jsx";
import { Chart, rankedBarsOption, ipSeriesOption, stackedBarsOption, outcomeBarsOption, categoryBarsOption, themeVars, bucketLabel } from "../charts.jsx";
import { fmtNum, fmtPct, fmtDur, fmtBytes, fmtDelta, fmtTime, DASH } from "../format.js";
import { patternLabel, BASELINE_LABEL, BASELINE_SHORT, BASELINE_NOTE, BASELINE_NOT_COMPARED, BASELINE_NOT_COMPARED_NOTE, AGGR_NOTE, ASSET_KIND_LABEL, RES_TYPE_LABEL, IP_FILTERS, VERDICT_LABEL, CISA_FILTERS, cisaCategory, ctxReason, execMixCell, EXEC_LABEL, IP_EXEC_NOTE, ACCOUNTS_NOTE,
  aiFidelityCell, HIFI_FAMILY_SHORT, HIFI_NOTE, HIFI_EXPORTS, BLOCKLIST_LABEL } from "../labels.js";
import { FAMILY_NAME } from "../model/hifi.js";
import { CisaBadge, CisaLegend, cisaTitle } from "../components/CisaBadge.jsx";
import { cisaPartial } from "../model/cisa.js";
import { portalUrl } from "../../engine/azres.js";
import { ctxCell, tiTag, asOf, ctxFilterOptions, chipParts } from "../model/context.js";
import { download, exportName, copyText } from "../download.js";
import { AllowlistBadge, AllowlistAction, AllowlistToggle, AllowlistBanners, AL_BADGE_W } from "../components/Allowlist.jsx";
import { markOf } from "../model/allowlist.js";
import { uaCell, hppCell } from "../model/traffic.js";
import { KqlExport } from "../components/KqlExport.jsx";
import { MARK_CONF_LABEL, ARTEX_NOTE, TRAFFIC_NOTE } from "../labels.js";

export const DURATION_LABELS = ["<1 m", "1\u201310 m", "10 m\u20131 h", "1\u20134 h", "4\u201324 h", "\u22651 d"];
const NAME_CAP = 80;
/** An untrusted name for display: capped (the full text, up to the engine's cap, goes in a title). */
export const capText = (s, n = NAME_CAP) => { const t = String(s ?? ""); return t.length > n ? `${t.slice(0, n - 1)}\u2026` : t; };
const shortSub = (s) => (s ? `${s.slice(0, 8)}\u2026` : DASH);

/** "Types (MITRE)" cell text: pattern names with the first MITRE id of the first attack. */
export function typesText(row) {
  const a = row.attacks || [];
  if (!a.length) return "";
  const first = a.find((x) => x.mitre?.length)?.mitre[0];
  return `${a.map((x) => patternLabel(x.id)).join(", ")}${first ? ` \u00b7 ${first}` : ""}`;
}

/** Time to block for a row: a duration, "never" (anomalous, WAF data, never blocked) or a dash. */
export function ttbText(row, data) {
  if (row.time_to_block_s !== null && row.time_to_block_s !== undefined) return fmtDur(row.time_to_block_s);
  if (!row.anomalies || data?.waf === false) return DASH;
  return "never";
}

/** The note lines under the tiles (23.10 item 8). */
export function ipsNotes(s) {
  if (!s?.available) return [];
  const t = s.totals || {}, out = [];
  if (s.target) out.push("Targeted run: the rows and totals cover the targeted addresses only; unique IPs, baseline mix and the series are not the whole population.");
  if (s.compared === false) out.push("Run without a baseline: seen-before is not compared.");
  if (s.rowsTotal !== null && s.rowsKept < s.rowsTotal) out.push(`${fmtNum(s.rowsKept)} of ${fmtNum(s.rowsTotal)} addresses are listed: every anomalous IP (up to ${fmtNum(s.caps?.anomalous)}) and the top ${fmtNum(s.caps?.top)} others by requests. The other ${fmtNum(s.other?.ips)} addresses (${fmtNum(s.other?.requests)} requests) are summed, not listed.`);
  if (t.verdicts_complete === false) out.push(`Verdict totals are incomplete: ${s.other?.anomalous ? `${fmtNum(s.other.anomalous)} anomalous IPs were cut by the row cap` : "the report's anomaly cap cut some anomalies"}.`);
  if (s.data?.waf === false) out.push("No WAF logs in this run: blocked counts and time to block are not available.");
  else if (!t.blocked_requests && t.waf_detect > 0) out.push(`WAF in detection mode: nothing was blocked (${fmtNum(t.waf_detect)} requests matched a block rule in detection mode).`);
  if (s.data?.signin === false) out.push("No Entra sign-in logs: sign-in failures per IP are not available.");
  if (s.data?.defender === false) out.push("No Defender logs: compromised devices per IP are not available.");
  if (t.thin_ips > 0) out.push(`${fmtNum(t.thin_ips)} IPs with fewer than 3 requests per session (${fmtNum(t.thin_requests)} requests) are counted but not listed.`);
  out.push(...cisaNotes(s));
  return out;
}

/** The CISA lines of the notes (11.7): matching off or partial, addresses cut by the row cap. */
export function cisaNotes(s) {
  const out = [], c = s?.cisa, st = s?.cisaStatus;
  if (st === "off") out.push("CISA rule indicators were not evaluated in this run (cisa_rules is empty or matching was turned off).");
  const why = cisaPartial(c?.status ?? st);
  if (why.length) out.push(`CISA rule indicators were evaluated on part of the data only: ${why.join("; ")}.`);
  if (c && (s.other?.cisa_ips || 0) > 0) out.push(`${fmtNum(s.other.cisa_ips)} addresses with a CISA rule hit are not listed (only weak hits, thin sessions or the cap of ${fmtNum(s.caps?.cisa)}); they are in the CISA totals.`);
  return out;
}

/** The CISA tile's note: how many need attention and why (strong, medium, or weak from a listed
 * connecting address), the weak-only rest that does not, then the address roles. Weak addresses
 * that need attention are the listed connecting ones: weak = weak and listed + weak only. */
export function cisaTileNote(c) {
  if (!c) return "";
  const q = c.ips_qualifying || 0;
  const rest = Math.max(0, (c.ips_matching || 0) - q);
  const weakListed = Math.max(0, (c.ips_weak || 0) - rest);
  return `${fmtNum(q)} need attention (${fmtNum(c.ips_strong || 0)} strong, ${fmtNum(c.ips_medium || 0)} medium, ${fmtNum(weakListed)} weak from a listed connecting address)`
    + ` \u00b7 ${fmtNum(rest)} weak only (no attention needed) \u00b7 attributed ${fmtNum(c.ips_attributed)} \u00b7 shared egress ${fmtNum(c.ips_shared_egress)}`;
}

/** Whether the tiles and the series may show the compare: both sides hold buckets, and the run
 * is not targeted (report.target.partial lists ips_population: the counts are the targeted
 * addresses', not the population's, so a change between the sides says nothing). */
export function compareUsable(s) {
  const c = s?.compare;
  if (!c || !c.previous || !c.current) return false;
  if (!(c.previous.to > c.previous.from) || !(c.current.to > c.current.from)) return false;
  return !(s.target && (s.target.partial || []).includes("ips_population"));
}

const compareText = (s) => {
  if (!compareUsable(s)) return null;
  if (s.compare.basis === "half") return "vs first half";
  return s.unit === "hour" ? "vs day 1" : "vs previous day";
};

/** The "Median time to block" tile's note: which addresses the median covers. */
export function ttbNote(t) {
  const lm = t?.likely_malicious, n = t?.malicious_blocked;
  if (lm === null || lm === undefined || n === null || n === undefined) return "first malicious request to first WAF block";
  if (!lm) return "no likely-malicious IP";
  const never = Math.max(0, lm - n);
  return `over the ${fmtNum(n)} blocked of ${fmtNum(lm)} likely-malicious IPs${never ? `; ${fmtNum(never)} never blocked are not in it` : ""}`;
}

/** An Assets text: the distinct Host count, the named hosts, and why the others are not named. */
export function hostsText(as) {
  const n = as?.n_hosts ?? 0, hs = as?.hosts || [];
  const named = hs.length ? `: ${hs.map((h) => capText(h)).join(", ")}` : "";
  const rest = Math.max(0, n - hs.length);
  const why = rest ? ` (${fmtNum(rest)} more not named: Host values that never got a successful answer are attacker-controlled text)` : "";
  return `${fmtNum(n)} distinct ${n === 1 ? "host" : "hosts"}${named}${why}`;
}

/** Top-IP table columns. */
/** The ES column outside Splunk Web (the demo, the engine without Splunk): one dash with the reason, never 0 (11.1, 11.4). */
export const ES_UNAVAILABLE = { parts: [{ t: "\u2013", kind: "none" }], empty: true,
  title: `ES context: not available here. ${ctxReason("not_splunk")} It is never shown as 0.` };

/** The Why cell of a High-fidelity row: one chip per strong family (word and border, never colour
 * alone); the title holds the reason lines. */
export function WhyCell({ h, testid = "ips-why" }) {
  if (!h) return <span class="wp-muted">{DASH}</span>;
  return <span class="wp-hifi-why" data-testid={testid}>{h.families.map((f) => <span key={f} class={`wp-tag wp-hifi-fam f-${f}`}>{HIFI_FAMILY_SHORT[f] || f}</span>)}</span>;
}
export const whyTitle = (h) => (h ? [...h.reasons, ...(h.notes || []).map((n) => `Note: ${n}`), `IP list: ${BLOCKLIST_LABEL[h.blocklist] || h.blocklist}`].join("\n") : "");

/** The AI fidelity column (DESIGN.md 30): "suspected · low", "unconfirmed · 3/3 signals" or a dash. */
export function AiFidCell({ r }) {
  const c = aiFidelityCell(r, r.ai_conf || null);
  if (!c) return <span class="wp-muted">{DASH}</span>;
  return <span class={`wp-aifid-cell${c.rank < 0 ? " wp-muted" : ""}`} data-testid="ips-aifid">{c.text}</span>;
}

/** A traffic cell ({text, title}) or a dash */
const cellOr = (c) => (c ? <span class={c.missing ? "wp-muted" : ""}>{c.text}</span> : <span class="wp-muted">{DASH}</span>);
/** The ARTEX cell: "2 workers, 3 names · strong lead" (words, never colour alone) */
export function artexCellText(a) {
  if (!a || typeof a !== "object") return "";
  const w = (a.workers || []).length, n = (a.names || []).length;
  return `${w ? `${fmtNum(w)} ${w === 1 ? "worker" : "workers"}` : ""}${w && n ? ", " : ""}${n ? `${fmtNum(n)} ${n === 1 ? "name" : "names"}` : ""}${a.allowlisted ? " \u00b7 authorised testing (allow-listed)" : a.best ? ` \u00b7 ${MARK_CONF_LABEL[a.best] || a.best}` : ""}`;
}
export const artexCellTitle = (a) => (a ? `Worker IDs: ${(a.workers || []).join(", ") || "none"}; name classes: ${(a.names || []).join(", ") || "none"}. ${ARTEX_NOTE}` : "no ARTEX mark");

/** The traffic-feature and ARTEX columns (design 0.1.7 section 14): descriptive, never scored */
export function markColumns({ traffic = false, artex = false } = {}) {
  return [
    ...(traffic ? [
      { key: "ua", label: "UA", width: 150, render: (r) => cellOr(uaCell(r)), title: (r) => uaCell(r)?.title || "no user-agent data", headTitle: `Distinct user agents and the rotation state. ${TRAFFIC_NOTE}` },
      { key: "hpp", label: "Params (HPP)", width: 112, num: true, render: (r) => cellOr(hppCell(r)), title: (r) => hppCell(r)?.title || "", headTitle: "Requests with repeated parameter names (common in multi-select forms; can also be HTTP parameter pollution). Names only, no values." },
      { key: "hset", label: "Header set", width: 96, render: (r) => cellOr(r.hs_cell), title: (r) => r.hs_cell?.title || "", headTitle: "Request-header name sets where the logs carry header names (API Management): rare sets are counted for the site; novelty against the baseline is not available in this version." },
    ] : []),
    ...(artex ? [{ key: "artex", label: "ARTEX", width: 170, render: (r) => (r.artex ? <span data-testid="ips-artex">{artexCellText(r.artex)}</span> : <span class="wp-muted">{DASH}</span>),
      title: (r) => artexCellTitle(r.artex), headTitle: `ARTEX worker IDs and self-naming tokens of the address. ${ARTEX_NOTE}` }] : []),
  ];
}

export function ipColumns(onInvestigate, data, context = null, now = null, { unavailable = false, onTimelapse = null, allow = false, listed = false, aifid = false, why = false, traffic = false, artex = false } = {}) {
  // a run with an applied allow-list: the Verdict cell also holds the Allow-listed badge
  const alW = listed ? AL_BADGE_W : 0;
  const cols = [
    { key: "risk", label: "Risk", width: 80, num: true, render: (r) => <Risk score={r.max_risk} />, title: (r) => (r.max_risk === null ? "no anomaly" : `max risk ${r.max_risk}`) },
    { key: "ip", label: "IP", width: 170, render: (r) => <EntityCell entity={r.ip} onInvestigate={onInvestigate} />, title: (r) => `${r.ip} (${r.net})` },
    ...(onTimelapse ? [{ key: "tl", label: "Time lapse", width: 84, sortable: false, headTitle: "Open the address's time lapse (requests, blocks and sessions by time)",
      render: (r) => <TimelapseButton ip={r.ip} onOpen={onTimelapse} />, title: (r) => `Time lapse of ${r.ip}` }] : []),
    { key: "verdict", label: "Verdict", width: (context ? 156 : 132) + alW, render: (r) => { const tg = tiTag(r, context); const al = markOf(r, { row: true }); return <span class="wp-ctx-verdict">{r.verdict ? <Verdict verdict={r.verdict} /> : <span class="wp-muted">{r.anomalies ? "not triaged" : "normal"}</span>}{tg && <span class="wp-ti-tag" data-testid="ctx-ti-tag" title={tg.title}>{tg.text}</span>}{al && <AllowlistBadge mark={al} why={r.allowlist.conflict} />}</span>; },
      title: (r) => { const tg = tiTag(r, context); const al = markOf(r, { row: true }); return `${VERDICT_LABEL[r.verdict] || (r.anomalies ? "anomalous" : "no anomaly")}${tg ? ` \u00b7 ${tg.title}` : ""}${al ? ` \u00b7 ${al === "conflict" ? "Allow-listed, conflict" : "Allow-listed"}` : ""}`; } },
    ...(data?.cisa ? [{ key: "cisa", label: "CISA", width: 108, render: (r) => (r.cisa ? <CisaBadge c={r.cisa} compact /> : ""),
      title: (r) => (r.cisa ? cisaTitle(r.cisa) : "no CISA rule indicator") }] : []),
    { key: "requests", label: "Reqs", width: 76, num: true, render: (r) => fmtNum(r.requests), title: (r) => `${fmtNum(r.requests)} requests in ${fmtNum(r.sessions)} sessions` },
    { key: "exec", label: "Execution", width: 190, render: (r) => (r.classify ? execMixCell(r.classify) : <span class="wp-muted">{DASH}</span>),
      title: (r) => (r.classify ? `${Object.entries(r.classify.exec || {}).map(([k, n]) => `${EXEC_LABEL[k] || k} ${n}`).join(", ")} (${r.classify.sessions} sessions). ${IP_EXEC_NOTE}` : "") },
    ...(why ? [{ key: "hifi", label: "Why (High fidelity)", width: 196, render: (r) => <WhyCell h={r.hifi} />, title: (r) => whyTitle(r.hifi),
      headTitle: HIFI_NOTE }] : []),
    ...(aifid ? [{ key: "aifid", label: "AI fidelity", width: 256, render: (r) => <AiFidCell r={r} />,
      title: (r) => aiFidelityCell(r, r.ai_conf || null)?.title || "Reaction evidence not in this report (older engine)",
      headTitle: "AI involvement and the reaction-to-failures signals (pause, rephrase, follow) of the address's sessions. Observed client behaviour; not proof of AI involvement. Open the address for the full reason list." }] : []),
    { key: "accounts", label: "Keys/users", width: 84, num: true, render: (r) => (r.classify?.accounts_targeted ? `${fmtNum(r.classify.accounts_targeted)}${r.classify.accounts_capped ? "+" : ""}` : DASH),
      title: () => ACCOUNTS_NOTE },
    { key: "r24h", label: "24 h peak", width: 84, num: true, render: (r) => (r.classify ? fmtNum(r.classify.r24h_max) : DASH),
      title: (r) => (r.classify ? `most requests started within any 24 hours; ${fmtNum(r.classify.resumed)} session(s) resumed earlier activity${r.classify.sched_period_s ? `; scheduled every ${fmtNum(r.classify.sched_period_s)} s` : ""}` : "") },
    { key: "resumed", label: "Resumed", width: 76, num: true, render: (r) => (r.classify ? fmtNum(r.classify.resumed) : DASH),
      title: (r) => (r.classify ? `${fmtNum(r.classify.resumed)} session(s) resumed activity after a gap of a day or more` : "not in this report") },
    { key: "days", label: "Days", width: 54, num: true, render: (r) => fmtNum(r.days_seen) },
    { key: "baseline", label: "Baseline", width: 122, render: (r) => (r.baseline === null
      ? <span class="wp-tag wp-muted" data-testid="ips-not-compared">{BASELINE_NOT_COMPARED}</span>
      : <span class={`wp-tag${r.baseline === "new" ? " new" : ""}`}>{BASELINE_SHORT[r.baseline] || r.baseline}</span>),
    title: (r) => (r.baseline === null ? BASELINE_NOT_COMPARED_NOTE : BASELINE_NOTE[r.baseline] || "") },
    { key: "assets", label: "Assets", width: 92, num: true, render: (r) => <span>{r.direct_to_origin && <span class="wp-tag attack" title="Reached an origin directly, around Front Door">direct</span>} {fmtNum(r.assets?.n_hosts)}</span>,
      title: (r) => `${hostsText(r.assets)}${r.direct_to_origin ? " (direct to origin)" : ""}` },
    ...markColumns({ traffic, artex }),
    { key: "types", label: "Types (MITRE)", width: 220, grow: true, render: (r) => typesText(r) || <span class="wp-muted">{DASH}</span>,
      title: (r) => (r.attacks || []).map((a) => `${patternLabel(a.id)}: ${(a.mitre || []).join(", ") || "no technique"}`).join("; ") || "no pattern" },
    { key: "ttb", label: "Time to block", width: 104, num: true, render: (r) => ttbText(r, data),
      title: (r) => (r.time_to_detect_s !== null && r.time_to_detect_s !== undefined ? `looked normal for ${fmtDur(r.time_to_detect_s)}; ` : "") + (r.time_to_block_s !== null && r.time_to_block_s !== undefined ? `first WAF block ${fmtDur(r.time_to_block_s)} after its first malicious request` : "never blocked") },
    { key: "bytes", label: "Bytes out", width: 90, num: true, render: (r) => fmtBytes(r.bytes_out), title: (r) => `in ${fmtBytes(r.bytes_in)} \u00b7 out ${fmtBytes(r.bytes_out)}` },
  ];
  // the IP allow-list action (DESIGN.md 29): a mouse shortcut, as the time lapse; the keyboard
  // path is the address's Investigate view, whose banner has the same actions
  if (allow) {
    const al = { key: "allowlist", label: "Allow-list", width: 104, sortable: false, headTitle: "Allow-list this IP, or remove it from the IP allow-list",
      render: (r) => <AllowlistAction ip={r.ip} compact />, title: (r) => (r.allowlist ? `On the IP allow-list (${r.allowlist.net})` : `Allow-list ${r.ip}`) };
    cols.splice(onTimelapse ? 3 : 2, 0, al);
  }
  if (!context && unavailable) {
    const na = { key: "es", label: "ES context (not scored)", width: 96, sortable: false, headTitle: ES_UNAVAILABLE.title,
      render: () => <EsCell c={ES_UNAVAILABLE} />, title: () => ES_UNAVAILABLE.title };
    const i = cols.findIndex((c) => c.key === "types");
    return [...cols.slice(0, i), na, ...cols.slice(i)];
  }
  if (!context) return cols;
  // Splunk context (design ctx 11.1): one 96 px column, never scored; Bytes out hidden by default
  const es = { key: "es", label: "ES context (not scored)", width: 96, headTitle: "ES notables, ES risk and threat matches: context only, they never change a verdict",
    render: (r) => <EsCell c={ctxCell(r, context, now)} />, title: (r) => ctxCell(r, context, now).title };
  const at = cols.findIndex((c) => c.key === "types");
  return [...cols.slice(0, at), es, ...cols.slice(at)].filter((c) => c.key !== "bytes");
}

/** The time lapse action of a Threat IPs row: a mouse shortcut (tabIndex -1: the row keeps the
 * single tab stop; the keyboard path is the row's Investigate view, whose card has the time lapse). */
export function TimelapseButton({ ip, onOpen }) {
  return (
    <button class="wp-inv wp-tl-btn" type="button" title={`Time lapse of ${ip}`} aria-label={`Time lapse of ${ip}`} tabIndex={-1} data-testid="ips-timelapse"
      onClick={(e) => { e.stopPropagation(); onOpen(ip, e.currentTarget); }} onKeyDown={(e) => e.stopPropagation()}>
      <svg width="14" height="12" viewBox="0 0 18 14" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" aria-hidden="true"><path d="M1 13h16" /><path d="M3 13V8M7 13V4M11 13V6M15 13V2" /></svg>
    </button>
  );
}

/** The ES column's text: glyphs come with words (11.5). */
export function EsCell({ c }) {
  return <span class={`wp-ctx-cell${c.empty ? " wp-muted" : ""}`} data-testid="ctx-cell">{c.parts.map((p, i) => (
    <span key={i} class={`k-${p.kind}`}>{i > 0 && p.kind !== "open" ? " \u00b7 " : ""}{p.glyph && <span class="wp-ctx-glyph" aria-hidden="true">{p.glyph} </span>}{p.t}</span>))}</span>;
}

/** The asset filter's note: "showing K of N addresses that engaged <name>". With other filters
 * on (text, attack, subscription or resource group, a Show filter), K is what matches them all. */
export function resourceNote(k, r, narrowed = false) {
  const n = r?.ips;
  const what = r?.blocked ? `were blocked on ${r.name}` : `engaged ${r?.name || "the resource"}`;
  if (narrowed) return `${fmtNum(k)} listed addresses that ${what} match the filters.`;
  return n === null || n === undefined ? `Showing ${fmtNum(k)} listed addresses that ${what}.`
    : `Showing ${fmtNum(k)} of ${fmtNum(n)} addresses that ${what}; the others are not listed in Threat IPs (thin sessions only, or beyond the Threat IPs row caps).`;
}

/** "Show as table" for a chart: a plain table of the same numbers. */
function ChartTable({ head, rows, label }) {
  return (
    <details class="wp-details">
      <summary>Show as table</summary>
      <div class="wp-table-wrap" style={{ maxHeight: "260px" }}>
        <table class="wp-table" aria-label={label}>
          <thead><tr>{head.map((h, i) => <th key={i} class={i ? "num" : ""}>{h}</th>)}</tr></thead>
          <tbody>{rows.map((r, j) => <tr key={j}>{r.map((c, i) => <td key={i} class={i ? "num" : "wp-wrap"}>{c}</td>)}</tr>)}</tbody>
        </table>
      </div>
    </details>
  );
}

/** A resource's portal link when its id is a strict Azure resource id, else nothing. */
export function PortalLink({ id }) {
  const url = portalUrl(id);
  if (!url) return null;
  return <a class="wp-link wp-small" href={url} target="_blank" rel="noopener noreferrer" title={`Open ${capText(id, 200)} in the Azure portal`}>Open in Azure portal</a>;
}

/** The "Splunk context" tile (UX6): three sub-lines, each opening its ES filter. */
export function CtxTile({ tile, pick, disabled }) {
  const line = (key, text, testid) => <button type="button" class="wp-ctx-line" data-testid={testid} disabled={disabled} onClick={() => pick(key)}>{text}</button>;
  return (
    <div class="wp-tile wp-ctx-tile" data-testid="ctx-tile">
      <div class="label">Splunk context <span class="wp-muted">(not scored)</span></div>
      {tile.reason ? <div class="note" data-testid="ctx-tile-na">{DASH} {tile.reason}</div> : <>
        {line("notables", `In ES notables ${fmtNum(tile.notables.n)}${tile.notables.open === null ? "" : ` (open ${fmtNum(tile.notables.open)})`}`, "ctx-tile-notables")}
        {line("gap", `Likely malicious, no ES notable (look-back ${fmtNum(tile.lookback)} d): ${fmtNum(tile.gap.n)}${tile.gap.tiOnly ? ` \u00b7 TI-only hidden: ${fmtNum(tile.gap.tiOnly)}` : ""}`, "ctx-tile-gap")}
        {tile.closed && line("closed", `ES closed, webprint disagrees: ${fmtNum(tile.closed.n)}`, "ctx-tile-closed")}</>}
    </div>
  );
}

function Tiles({ s, setFilter, pickEs, esPending }) {
  const t = s.totals || {}, c = s.compare, vs = compareText(s);
  const d = (k) => (vs ? fmtDelta(c.current?.[k], c.previous?.[k]) : null);
  const tg = s.target ? " (targeted addresses)" : "";
  const waf = s.data?.waf === false ? "no WAF logs" : !t.blocked_requests && t.waf_detect > 0 ? "WAF in detection mode" : null;
  const lm = t.likely_malicious;
  const ttb = lm === null || lm === undefined ? DASH : t.median_time_to_block_s === null ? (lm && !waf ? "never" : DASH) : fmtDur(t.median_time_to_block_s);
  return (
    <div class={`wp-tiles ips${s.cisa ? " n10" : ""}${s.context ? " ctx" : ""}`} data-testid="ips-tiles">
      <Tile label={`Unique IPs${tg}`} value={fmtNum(t.ips)} note={<><Delta d={d("ips")} vs={vs} />{t.thin_ips ? <div>{fmtNum(t.thin_ips)} with under 3 requests</div> : null}</>} />
      <Tile label="Likely malicious" value={fmtNum(lm)} onClick={() => setFilter("malicious")} note={<><Delta d={d("malicious")} vs={vs} /><div>{fmtNum(t.suspicious)} suspicious</div></>} />
      {s.compared === false
        ? <Tile label="New vs baseline" value={DASH} note="not compared (run without a baseline)" />
        : <Tile label="New vs baseline" value={fmtNum(t.baseline?.new)} onClick={() => setFilter("new")}
          note={`${fmtNum(t.baseline?.returning)} returning \u00b7 ${fmtNum(t.baseline?.new_in_known_net)} new in a known network`} />}
      <Tile label="Requests" value={fmtNum(t.requests)} note={<Delta d={d("requests")} vs={vs} />} />
      <Tile label="WAF blocked" value={waf ? (waf === "no WAF logs" ? DASH : "0%") : fmtPct(t.blocked_share, 1)} note={waf || `${fmtNum(t.blocked_requests)} requests`} />
      <Tile label="Malicious blocked" value={lm === null || lm === undefined ? DASH : `${fmtNum(t.malicious_blocked)}/${fmtNum(lm)}`} note="likely-malicious IPs the WAF blocked at least once" />
      <Tile label="Median time to block" value={ttb} note={ttbNote(t)} />
      <Tile label="Median time to detect" value={t.median_time_to_detect_s === null || t.median_time_to_detect_s === undefined ? DASH : fmtDur(t.median_time_to_detect_s)} note="first seen to first malicious request" />
      <Tile label="2xx/3xx after a block" value={fmtNum(t.success_after_block)} onClick={() => setFilter("sab")} note={`requests from ${fmtNum(t.ips_success_after_block)} IPs answered 2xx/3xx after a block (status-inferred)`} />
      {s.cisa && <Tile label="CISA ARTEX indicator" value={fmtNum(s.cisa.ips_matching)} onClick={() => setFilter("cisa")} note={cisaTileNote(s.cisa)} />}
      {s.context?.tile && <CtxTile tile={s.context.tile} pick={pickEs} disabled={esPending} />}
    </div>
  );
}

function SeriesCard({ s, theme }) {
  const t = useMemo(() => themeVars(), [theme]);
  const ser = s.series || {};
  const unitWord = s.unit === "hour" ? "hour" : "day";
  const opts = useMemo(() => [
    ["Unique IPs", ser.ips, t.s1], ["Likely-malicious IPs", ser.malicious, t.critical], ["Requests", ser.requests, t.s1],
  ].map(([name, values, color]) => ({ name, values: values || [], option: ipSeriesOption({ values: values || [], unit: s.unit, t0: s.t0, compare: s.compare, name, color }) })), [s, theme]);
  const c = compareUsable(s) ? s.compare : null;
  const range = (x) => (x ? `${bucketLabel(s.unit, s.t0, x.from, true)} \u2013 ${bucketLabel(s.unit, s.t0, Math.max(x.from, x.to - 1), true)}` : "");
  return (
    <Card title="Over the window" sub={`Per ${unitWord} (UTC).${c ? ` Shaded: the compared ranges, ${c.basis === "half" ? "first half against second half of the day" : "previous against current day"} (previous ${range(c.previous)}, current ${range(c.current)}).` : ""}`}>
      <div class="wp-grid cols-3">
        {opts.map((o) => (
          <div key={o.name} class="wp-minichart">
            <h3>{o.name}</h3>
            {s.buckets ? <Chart option={o.option} height={150} label={`${o.name} per ${unitWord}: ${o.values.join(", ")}`} /> : <div class="wp-muted">No data.</div>}
          </div>))}
      </div>
    </Card>
  );
}

function Engagement({ s, theme }) {
  const t = useMemo(() => themeVars(), [theme]);
  const tot = s.totals || {}, m = s.malicious || {};
  const dur = useMemo(() => categoryBarsOption({ labels: DURATION_LABELS, series: [
    { name: "All IPs", values: s.hist?.duration || [], color: t.s1 }, { name: "Likely malicious", values: m.duration || [], color: t.critical }] }), [s, theme]);
  const bl = [["returning", t.s1], ["new_in_known_net", t.s4], ["new", t.s2]];
  const att = tot.attribution || {};
  return (
    <Card title="Engagement" sub="How long the addresses stayed, whether the baseline knew them, how widely they sprayed, and how sure the client address is.">
      <div class="wp-grid cols-2">
        <div>
          <h3>Duration (first to last request)</h3>
          <Chart option={dur} height={200} label={`IPs by duration: ${DURATION_LABELS.map((l, i) => `${l} ${s.hist?.duration?.[i] ?? 0}`).join(", ")}`} />
          <ChartTable label="IPs by duration" head={["Duration", "All IPs", "Likely malicious"]} rows={DURATION_LABELS.map((l, i) => [l, fmtNum(s.hist?.duration?.[i] ?? 0), fmtNum(m.duration?.[i] ?? 0)])} />
        </div>
        <div class="wp-engage">
          <h3>Baseline</h3>
          {s.compared === false ? <div class="wp-small wp-muted" data-testid="ips-mix-not-compared">Baseline mix: not compared (run without a baseline).</div> : <>
          <MixBar label="All IPs by baseline" parts={bl.map(([k, color]) => ({ key: k, label: BASELINE_LABEL[k], value: tot.baseline?.[k] || 0, color, title: BASELINE_NOTE[k] }))} />
          <div class="wp-small wp-muted">Likely malicious: {bl.map(([k]) => `${BASELINE_LABEL[k].toLowerCase()} ${fmtNum(m.baseline?.[k] || 0)}`).join(" \u00b7 ")}</div></>}
          <h3 title={AGGR_NOTE}>Spray against focused</h3>
          <MixBar label="IPs by aggressiveness" parts={[{ key: "spray", label: "Spray", value: tot.aggressiveness?.spray || 0, color: t.s2, title: AGGR_NOTE }, { key: "focused", label: "Focused", value: tot.aggressiveness?.focused || 0, color: t.s1, title: AGGR_NOTE }]} />
          <div class="wp-small wp-muted">Likely malicious: spray {fmtNum(m.aggressiveness?.spray || 0)} {"\u00b7"} focused {fmtNum(m.aggressiveness?.focused || 0)}. {AGGR_NOTE}</div>
          <h3>Attribution confidence</h3>
          <MixBar label="Requests by how the client address is known" unit="" parts={[{ key: "direct", label: "Direct (the connecting peer)", value: att.direct || 0, color: t.s1 }, { key: "fwd", label: "From a trusted forwarded-for header", value: att.forwarded || 0, color: t.s4 }]} />
          <div class="wp-small wp-muted">{fmtNum(att.ips_forwarded)} IPs known through a forwarded-for header {"\u00b7"} {fmtNum(att.spoofed_claims)} spoofed claims (never attributed) {"\u00b7"} {fmtNum(tot.direct_to_origin)} IPs went direct to an origin.</div>
          {tot.signins && <><h3>Entra sign-ins</h3>
            <div class="wp-small">{fmtNum(tot.signins.failed)} failed {"\u00b7"} {fmtNum(tot.signins.ok)} succeeded from {fmtNum(tot.signins.ips)} IPs{tot.signins.ips_without_web !== null ? `, ${fmtNum(tot.signins.ips_without_web)} of them with no web request` : ""}.</div></>}
        </div>
        {s.geo && ["asn", "country"].map((k) => (s.geo[k]?.length ? <div key={k}>
          <h3>{k === "asn" ? "Top ASNs" : "Top countries"}</h3>
          <div class="wp-table-wrap"><table class="wp-table"><thead><tr><th>{k === "asn" ? "ASN" : "Country"}</th><th class="num">IPs</th><th class="num">Likely malicious</th></tr></thead>
            <tbody>{s.geo[k].map(([key, n, lm]) => <tr key={key}><td class="wp-mono">{capText(key, 40)}</td><td class="num">{fmtNum(n)}</td><td class="num">{fmtNum(lm)}</td></tr>)}</tbody></table></div>
        </div> : null))}
      </div>
    </Card>
  );
}

/** The resources card's subtitle: what its IPs column counts (every address with a session,
 * before the row cap), and that the filter narrows the top-IP table to the listed ones. */
export function resourcesSub(s) {
  const all = s?.rowsTotal ?? null, kept = s?.rowsKept ?? null;
  const cut = all !== null && kept !== null && kept < all;
  return `Per resource, the IPs that reached it (${cut ? `counted over all ${fmtNum(all)} addresses with a session, of which ${fmtNum(kept)} are listed` : "every address with a session"}) and the likely-malicious ones among them. A request through Front Door counts for the profile and for the API Management service or App Service site it reached; WAF records count under their Front Door profile. The filter also narrows the top-IP table${cut ? " to the listed addresses" : ""}.`;
}

function Resources({ s, theme, sub, rg, setSub, setRg }) {
  const t = useMemo(() => themeVars(), [theme]);
  const res = s.resources;
  const rows = useMemo(() => (res?.rows || []).filter((x) => (!sub || x.subscription === sub) && (!rg || x.resource_group === rg)), [res, sub, rg]);
  const top = rows.slice(0, 15);
  const option = useMemo(() => (top.length ? stackedBarsOption({
    items: top.map((x) => ({ id: x.id, label: `${RES_TYPE_LABEL[x.type] || x.type} \u00b7 ${capText(x.name || x.id, 40)}`, title: capText(x.id, 200),
      values: [x.malicious_ips || 0, Math.max(0, (x.ips || 0) - (x.malicious_ips || 0))] })),
    names: ["Likely-malicious IPs", "Other IPs (listed or not)"], colors: [t.critical, t.s1] }) : null), [top, theme]);
  if (!res || !res.total) {
    return <Card title="Azure resources targeted" sub="The Front Door profiles, API Management services and App Service sites the IPs reached.">
      <div class="wp-muted" data-testid="ips-res-empty">No Azure resource ids in this run's records. Records from an IR file made before resource ids were carried hold only the resource name.</div></Card>;
  }
  const rgs = (s.resourceGroups || []).filter((x) => !sub || x.subscription === sub);
  return (
    <Card title={`Azure resources targeted (${fmtNum(res.total)})`} id="ips-resources"
      sub={resourcesSub(s)}>
      <div class="wp-row" style={{ marginBottom: "8px" }}>
        <select class="wp-input" aria-label="Subscription" data-testid="ips-sub" value={sub} onChange={(e) => { setSub(e.target.value); setRg(""); }}>
          <option value="">Any subscription</option>{(s.subscriptions || []).map((x) => <option key={x} value={x}>{capText(x, 40)}</option>)}
        </select>
        <select class="wp-input" aria-label="Resource group" data-testid="ips-rg" value={rg} onChange={(e) => setRg(e.target.value)}>
          <option value="">Any resource group</option>{rgs.map((x) => <option key={`${x.subscription}|${x.resource_group}`} value={x.resource_group}>{capText(x.resource_group, 40)}</option>)}
        </select>
        {(sub || rg) && <button class="wp-btn sm" type="button" onClick={() => { setSub(""); setRg(""); }}>Clear</button>}
      </div>
      <div class="wp-grid cols-2">
        <div>{option ? <Chart option={option} height={Math.max(140, 26 * top.length + 50)} label={`IPs per Azure resource: ${top.map((x) => `${x.name || x.id} ${x.ips}`).join(", ")}`} />
          : <div class="wp-muted">No resource in this filter.</div>}</div>
        <div class="wp-table-wrap" style={{ maxHeight: "360px" }}>
          <table class="wp-table" aria-label="Azure resources" data-testid="ips-res-table">
            <thead><tr><th>Resource</th><th>Resource group</th><th class="num">Requests</th><th class="num">IPs</th><th class="num">Likely mal.</th><th class="num">Blocked</th></tr></thead>
            <tbody>{rows.map((x) => (
              <tr key={`${x.type}|${x.id}`}>
                <td class="wp-wrap"><div title={capText(x.id, 512)}><span class="wp-tag">{RES_TYPE_LABEL[x.type] || x.type}</span> <span class="wp-mono">{capText(x.name || x.id, 60)}</span></div>
                  <div class="wp-small wp-muted wp-mono" title={x.subscription || ""}>{x.subscription ? `sub ${shortSub(x.subscription)}` : "no subscription in the id"}</div>
                  <PortalLink id={x.id} /></td>
                <td class="wp-wrap wp-mono">{x.resource_group ? capText(x.resource_group, 60) : DASH}</td>
                <td class="num">{fmtNum(x.requests)}</td><td class="num">{fmtNum(x.ips)}</td><td class="num">{fmtNum(x.malicious_ips)}</td><td class="num">{fmtNum(x.blocked)}</td>
              </tr>))}</tbody>
          </table>
        </div>
      </div>
      {(res.resource_groups || []).length > 0 && <details class="wp-details">
        <summary>By subscription and resource group</summary>
        <div class="wp-table-wrap" style={{ maxHeight: "260px" }}><table class="wp-table" aria-label="Resource groups">
          <thead><tr><th>Subscription</th><th>Resource group</th><th class="num">Resources</th><th class="num">Requests</th><th class="num">IPs</th><th class="num">Likely mal.</th><th class="num">Blocked</th></tr></thead>
          <tbody>{res.resource_groups.filter((x) => (!sub || x.subscription === sub)).map((x) => (
            <tr key={`${x.subscription}|${x.resource_group}`} class="clickable" tabIndex={0} onClick={() => { setSub(x.subscription || ""); setRg(x.resource_group || ""); }}
              onKeyDown={(e) => { if (e.key === "Enter") { setSub(x.subscription || ""); setRg(x.resource_group || ""); } }}>
              <td class="wp-mono" title={x.subscription || ""}>{shortSub(x.subscription)}</td><td class="wp-mono wp-wrap">{x.resource_group ? capText(x.resource_group, 60) : DASH}</td>
              <td class="num">{fmtNum(x.resources)}</td><td class="num">{fmtNum(x.requests)}</td><td class="num">{fmtNum(x.ips)}</td><td class="num">{fmtNum(x.malicious_ips)}</td><td class="num">{fmtNum(x.blocked)}</td>
            </tr>))}</tbody></table></div>
      </details>}
    </Card>
  );
}

/** Under the table: what the CISA badge's marks mean and the totals by category. */
function CisaTotals({ c }) {
  const cats = Object.entries(c.by_category || {}).sort((a, b) => b[1] - a[1] || (a[0] < b[0] ? -1 : 1));
  return (
    <div class="wp-small" data-testid="ips-cisa-totals" style={{ marginTop: "10px" }}>
      <div class="wp-muted">CISA ARTEX indicators ({(c.tables || []).join(", ") || "no table"}): {fmtNum(c.ips_matching)} {c.ips_matching === 1 ? "address matches" : "addresses match"}
        ({fmtNum(c.ips_strong)} strong, {fmtNum(c.ips_medium)} medium, {fmtNum(c.ips_weak)} weak; {fmtNum(c.ips_claimed)} claimed only, {fmtNum(c.ips_authorized)} authorized; {fmtNum(c.thin_ips)} with thin sessions only) over {fmtNum(c.requests)} requests.
        {cats.length ? ` By category (IPs): ${cats.map(([k, n]) => `${cisaCategory(k)} ${fmtNum(n)}`).join(", ")}.` : ""}</div>
      <CisaLegend />
    </div>
  );
}

/** The status chip (11.1) with its menu: Refresh, Download context input, Copy to clipboard. */
function CtxChip({ c, now, pending, canFetch, onRefresh, onExport, onCopy, error, bg = null }) {
  // the post-pass's own progress (progress v2 background job): "Splunk context: 1 of 3 searches"
  const bgText = bg?.cur ? `Splunk context: ${bg.cur.detail || "loading"}${typeof bg.cur.done === "number" && bg.cur.total ? ` (${bg.cur.done} of ${bg.cur.total})` : ""}` : null;
  const p = chipParts(c, now);
  const a = asOf(c, now);
  return (
    <div class="wp-ctx-chip" data-testid="ctx-chip" role="group" aria-label="Splunk context status">
      <span><b>Splunk context:</b> {p.es}</span>
      {p.sources.map((x) => <span key={x.name} class={x.ok ? "ok" : "na"} title={x.title || undefined} data-testid={`ctx-chip-${x.name}`}>{x.text}</span>)}
      <span class={a.stale ? "wp-stale" : ""} data-testid="ctx-asof">{pending ? (bgText || "loading\u2026") : a.stale ? `${a.text.replace("ES as of", "as of")} (stale, refresh)` : a.text.replace("ES as of", "as of")}</span>
      {error && <span class="na" data-testid="ctx-chip-error" title={ctxReason(error)}>last fetch: {ctxReason(error)}</span>}
      <span class="wp-row" style={{ gap: "4px" }}>
        {canFetch && <button class="wp-btn sm" type="button" disabled={pending} onClick={onRefresh} data-testid="ctx-refresh">Refresh</button>}
        {onExport && <button class="wp-btn sm" type="button" onClick={onExport} data-testid="ctx-download">Download context input</button>}
        {onCopy && <button class="wp-btn sm" type="button" onClick={onCopy} title="When downloads are blocked by policy">Copy to clipboard</button>}
      </span>
    </div>
  );
}

/** The gap list and the closed-but-malicious list (UX5). */
function CtxLists({ api, run, ctxGen, c, onInvestigate }) {
  const [hide, setHide] = useState(true);
  const l = useAsync(() => (api.can("ctxLists") ? api.q("ctxLists", { hideTiOnly: hide }) : null), [run?.runId, hide, ctxGen]);
  const d = l.data;
  if (!d || !d.gap.available) return null;
  const day = (t) => (Number.isFinite(t) ? new Date(t * 1000).toISOString().slice(0, 10) : DASH);
  const gw = d.gap.window;
  const rows = (xs, extra = null) => (
    <div class="wp-table-wrap" style={{ maxHeight: "300px" }}><table class="wp-table" aria-label={extra ? "ES closed, webprint disagrees" : "Likely malicious, no ES notable"}>
      <thead><tr><th>IP</th><th class="num">Risk</th><th class="num">Reqs</th><th>Top driver</th>{extra && <th>ES</th>}</tr></thead>
      <tbody>{xs.map((x) => <tr key={x.ip} class="clickable" tabIndex={0} onClick={() => onInvestigate(x.ip)} onKeyDown={(e) => { if (e.key === "Enter") onInvestigate(x.ip); }}>
        <td class="wp-mono">{x.ip}</td><td class="num">{x.max_risk ?? DASH}</td><td class="num">{fmtNum(x.requests)}</td>
        <td>{x.driverLabel ? <span title={x.driver}>{x.driverLabel}</span> : DASH}{x.tiOnly && <> <span class="wp-tag" title="The only severity 3+ reason is WEB-031 (threat intel)">TI only</span></>}</td>
        {extra && <td class="wp-small">{fmtNum(x.nb)} notables, all closed{x.dispo ? " (benign disposition)" : ""}</td>}</tr>)}</tbody></table></div>);
  return (
    <div class="wp-grid cols-2" data-testid="ctx-lists">
      <Card title={`Likely malicious, no ES notable (${fmtNum(d.gap.rows.length)})`} id="ctx-gap"
        sub={`No notable mentions these IPs from ${day(gw?.[0])} to ${day(gw?.[1])} (notables created; notables raised later count as coverage).${d.gap.raw ? " Read without the ES notable macro: any notable counts as coverage." : ""} Sorted by risk, then requests.`}>
        <label class="wp-small wp-row" style={{ gap: "6px", marginBottom: "6px" }}><input type="checkbox" checked={hide} onChange={(e) => setHide(e.target.checked)} data-testid="ctx-hide-ti" />
          Hide TI-only rows{d.gap.hidden ? ` (${fmtNum(d.gap.hidden)} hidden)` : ""}</label>
        <div data-testid="ctx-gap">{d.gap.rows.length ? rows(d.gap.rows) : <div class="wp-muted">None: every likely-malicious address has an ES notable.</div>}</div>
      </Card>
      <Card title={`ES closed it, webprint disagrees (${d.closed.available ? fmtNum(d.closed.rows.length) : DASH})`} id="ctx-closed"
        sub="Likely malicious here, while every ES notable about the address is closed or has a benign disposition.">
        <div data-testid="ctx-closed">{!d.closed.available ? <div class="wp-muted">Needs the ES notable macro (the workflow status).</div>
          : d.closed.rows.length ? rows(d.closed.rows, true) : <div class="wp-muted">None.</div>}</div>
      </Card>
    </div>
  );
}

/** The preset's note: "N of M listed addresses have at least two independent strong families (K have one)". */
export function hifiNoteText(h) {
  if (!h?.available) return "";
  return `${fmtNum(h.n)} of ${fmtNum(h.considered)} listed addresses have at least ${h.min === 2 ? "two" : fmtNum(h.min)} independent strong signal families (${fmtNum(h.near)} have one).`
    + hifiAllowNote(h);
}
/** The allow-list sentence of the note: only with an applied list; hidden ones counted in the hide mode */
function hifiAllowNote(h) {
  if (!h.applied) return "";
  if (h.allowlisted === "show") return " Allow-listed addresses are shown.";
  return h.hidden ? ` ${fmtNum(h.hidden)} allow-listed ${h.hidden === 1 ? "address is" : "addresses are"} hidden.` : " Allow-listed addresses without a conflict are hidden.";
}

/** The High-fidelity bar: the note, the caveats and the Export disclosure (CSV, IP list, Splunk
 * lookup). Downloads come from the worker or the page model (no REST call); the toast gives a count only. */
function HifiBar({ h, error, api, alArg, toast, sampling = null }) {
  const [busy, setBusy] = useState(false);
  if (error) return <ErrorNote error={error} />;
  if (!h) return <div class="wp-small wp-muted">Selecting High-fidelity addresses{"\u2026"}</div>;
  if (!h.available) return null;
  const none = !h.n;
  const exp = async (format) => {
    setBusy(true);
    try {
      const f = await api.q("ipsHifiExport", { format, ...alArg });
      download(exportName(f.name, sampling), f.text, f.mime);
      toast(`Exported ${fmtNum(f.count)} ${f.count === 1 ? "address" : "addresses"}`);
    } catch (e) { toast(e.message, "error"); } finally { setBusy(false); }
  };
  return (
    <div class="wp-hifi-bar" data-testid="ips-hifi">
      <p class="wp-small" style={{ margin: 0 }} data-testid="ips-hifi-note" title={HIFI_NOTE}>{hifiNoteText(h)}</p>
      <div class="wp-row" role="group" aria-label="Export the High-fidelity list" data-testid="ips-hifi-export">
        <span class="wp-small wp-muted">Export:</span>
        {HIFI_EXPORTS.map(([k, label, why]) => <button key={k} class="wp-btn sm" type="button" disabled={none || busy} data-testid={`ips-hifi-${k}`}
          title={none ? "no address qualifies" : k === "txt" ? `${why}: ${fmtNum(h.blocklist)} of ${fmtNum(h.n)}` : why} onClick={() => exp(k)}>{label}</button>)}
        {none && <span class="wp-small wp-muted" data-testid="ips-hifi-none">no address qualifies</span>}
      </div>
      {!none && <KqlExport what="hifi" label="KQL (.kql)" compact testid="ips-hifi-kql" />}
      {!none && <Disclosure testid="ips-hifi-reasons" summary={`Why each address qualifies (${fmtNum(h.n)})`}>
        <ul class="wp-small wp-hifi-list" style={{ margin: "4px 0 0 18px", padding: 0 }}>{h.rows.map((x) => <li key={x.ip}>
          <span class="wp-mono">{x.ip}</span> <WhyCell h={x} testid="ips-why-list" />{x.allowlist ? <span class={`wp-tag wp-al-badge${x.allowlist.conflict?.length ? " conflict" : ""}`}>{x.allowlist.conflict?.length ? "allow-listed, conflict" : "allow-listed"}</span> : null}
          <span class="wp-muted"> {"\u00b7"} IP list: {BLOCKLIST_LABEL[x.blocklist] || x.blocklist}</span>
          <ul style={{ margin: "2px 0 4px 18px", padding: 0 }}>{x.reasons.map((t) => <li key={t}>{t}</li>)}{(x.notes || []).map((t) => <li key={t} class="wp-muted">Note: {t}</li>)}</ul></li>)}
          {h.n > h.rows.length && <li class="wp-muted">{fmtNum(h.n - h.rows.length)} more in the exports.</li>}</ul></Disclosure>}
      <Disclosure testid="ips-hifi-caveats" summary="How High fidelity is chosen">
        <ul class="wp-small" style={{ margin: "4px 0 0 18px", padding: 0 }}>
          <li>{HIFI_NOTE}</li>
          {Object.entries(FAMILY_NAME).map(([k, v]) => <li key={k}><b>{v}</b> ({HIFI_FAMILY_SHORT[k]}): {FAMILY_HELP[k]}</li>)}
          {h.caveats.map((c) => <li key={c}>{c}</li>)}
        </ul></Disclosure>
    </div>
  );
}
/** A details element whose body is rendered only while open (nothing hidden is laid out). */
function Disclosure({ testid, summary, children }) {
  const [open, setOpen] = useState(false);
  return <details class="wp-details" data-testid={testid} open={open} onToggle={(e) => setOpen(e.currentTarget.open)}><summary>{summary}</summary>{open && children}</details>;
}
const FAMILY_HELP = {
  listed: "threat intelligence (static list, WEB-031, Splunk ip_intel or ES threat activity), or CISA hits on the connecting address (attributed) or its JA4 whose strength, recomputed over those two categories only, is strong. With the vendored CISA table (address indicators low, JA4 medium) that does not happen, so in practice this family comes from threat intelligence. CISA hits in client-written text count as web evidence, not as a listing.",
  telemetry: "one of the address's own sessions has an outcome confirmed by host telemetry. A campaign's kill chain alone is context only; a status code is never proof.",
  web: "likely malicious, also on the web evidence alone, attack tier high on at least two non-claim attack signals (user agents, CISA and intel signals and kill-chain factors excluded).",
};

export function IpsView() {
  const { api, run, setTab, theme, investigate, focus, setFocus, ctxGen = 0, toast, runOp, bgJob = null, openIpDrawer = null, alGen = 0, showAl = false } = useContext(Ctx);
  const can = !!run && api.can("ipsSummary");
  const sum = useAsync(() => (can ? api.q("ipsSummary") : null), [run?.runId, can, ctxGen, alGen]);
  // Splunk context of the run: pending while the post-pass runs (the ES filter is disabled then)
  const cst = useAsync(() => (run && !run.readOnly && api.has("ctxStatus") ? api.call("ctxStatus", { runId: run.runId }) : null), [run?.runId, ctxGen]);
  const esPending = !!cst.data?.run?.pending;
  const [esF, setEsF] = useState("any");
  const [esSrc, setEsSrc] = useState(false);
  const [filter, setFilter] = useState("all");
  const [cisaF, setCisaF] = useState("any");
  const [q, setQ] = useState("");
  const [attack, setAttack] = useState(null);
  const [sub, setSub] = useState("");
  const [rg, setRg] = useState("");
  // the Assets view's resource filter (DESIGN.md 27): {resource: id, blocked, name, ips}
  const [resF, setResF] = useState(null);
  // the Assets view's "Threat IPs row": exactly one address (not the substring text filter)
  const [ipF, setIpF] = useState(null);
  const fi = focus?.ips;
  useEffect(() => {
    if (!fi) return;
    setResF(fi.resource ? { resource: fi.resource, blocked: !!fi.blocked, row: Number.isInteger(fi.row) ? fi.row : null, name: fi.name || "", ips: fi.ips ?? null } : null);
    setIpF(typeof fi.ip === "string" && fi.ip ? fi.ip : null);
    setQ(fi.q || "");
    setFilter(fi.filter || "all");
    setAttack(null); setSub(""); setRg("");
    setFocus((f) => ({ ...f, ips: null }));   // applied once: a later visit keeps the user's own filters
    requestAnimationFrame(() => tableRef.current?.scrollIntoView?.({ block: "start" }));
  }, [fi?.at]);
  const [sort, setSort] = useState({ key: "risk", dir: "desc" });
  const [total, setTotal] = useState(null);
  const alArg = sum.data?.allowlist ? { allowlisted: showAl ? "show" : "hide" } : {};
  const canHifi = !!run && api.can("ipsHifi");
  const hifi = useAsync(() => (canHifi && filter === "hifi" ? api.q("ipsHifi", alArg) : null), [run?.runId, canHifi, filter === "hifi", ctxGen, alGen, showAl]);
  const tableRef = useRef(null);
  const s = sum.data;
  const onInvestigate = useCallback((ip) => investigate(ip), [investigate]);
  const nowS = Math.floor(Date.now() / 1000);
  // outside Splunk Web (the demo) the ES column says why it is empty: a dash and the reason, never 0
  const esOffline = !!cst.data && !cst.data.inSplunk;
  const canTl = !!run && api.can("ipTimeline") && !!openIpDrawer;
  const canAl = api.has("allowlistSet");
  const columns = useMemo(() => ipColumns(onInvestigate, s?.data, s?.context || null, nowS, { unavailable: esOffline, onTimelapse: canTl ? openIpDrawer : null, allow: canAl, listed: !!s?.allowlist, aifid: !!s?.react, why: filter === "hifi", traffic: !!s?.traffic, artex: !!s?.artexBlock }), [onInvestigate, s, esOffline, canTl, canAl, filter === "hifi"]);
  const esOn = !!s?.context && esF !== "any";
  const args = { filter, q: q.trim(), attack, subscription: sub || null, resource_group: rg || null, sort, ...(esOn ? { es: esF, es_src: esSrc } : {}),
    ...(resF ? { resource: resF.resource, resource_blocked: resF.blocked, resource_row: resF.row } : {}), ...(ipF ? { ip: ipF } : {}), ...(filter === "cisa" && cisaF !== "any" ? { cisa: cisaF } : {}),
    ...(s?.allowlist ? { allowlisted: showAl ? "show" : "hide" } : {}) };
  // late context fills cells in place; it re-sorts only when the ES column is the sort key (UX8)
  const queryKey = `${run?.runId}|${JSON.stringify(args)}${sort.key === "es" || esOn ? `|${ctxGen}` : ""}|al${alGen}`;
  const fetchPage = useCallback((offset, limit) => api.q("ips", { ...args, offset, limit }).then((x) => { setTotal(x.total); return { total: x.total, rows: x.rows }; }), [queryKey]);
  const t = useMemo(() => themeVars(), [theme]);
  const att = useMemo(() => (s?.available ? s.attack_types.slice(0, 12) : []), [s]);
  const label = (a) => `${patternLabel(a.id)}${a.mitre?.[0] ? ` \u00b7 ${a.mitre[0]}` : ""}`;
  const opts = useMemo(() => (s?.available ? {
    attacks: att.length ? rankedBarsOption({ items: att.map((a) => ({ id: a.id, label: label(a), value: a.ips })), valueName: "IPs" }) : null,
    outcome: att.length ? outcomeBarsOption({ items: att.map((a) => ({ id: a.id, label: label(a), blocked: a.blocked, failed: a.failed, succeeded: a.succeeded })) }) : null,
    assets: s.assets.length ? stackedBarsOption({ items: s.assets.slice(0, 15).map((a) => ({ id: `${a.kind}|${a.name}`, label: `${ASSET_KIND_LABEL[a.kind] || a.kind}: ${capText(a.name, 40)}`, title: `${ASSET_KIND_LABEL[a.kind] || a.kind}: ${capText(a.name, 200)}`,
      values: [a.likely_malicious, Math.max(0, a.ips - a.likely_malicious)] })), names: ["Likely-malicious IPs", "Other anomalous IPs"], colors: [t.critical, t.s1] }) : null,
  } : null), [s, theme]);

  if (!run) return <NoRun setTab={setTab} what="The Threat IPs view" />;
  if (!can) return <Empty title="Threat IPs are not available">The browser engine does not serve Threat IPs for this run yet.</Empty>;
  if (sum.error) return <ErrorNote error={sum.error} />;
  if (!s) return <div class="wp-muted">Loading{"\u2026"}</div>;
  if (!s.available) return <Empty title="No Threat IPs in this report">This report predates Threat IPs; re-run the analysis to see per-IP metrics.</Empty>;

  const toTable = () => requestAnimationFrame(() => tableRef.current?.scrollIntoView?.({ block: "start" }));
  const pickFilter = (f) => { setFilter(f); toTable(); };
  const pickAttack = (id) => { setAttack(id); toTable(); };
  const notes = ipsNotes(s);
  const cx = s.context;
  const pickEs = (k) => { setEsF(k); toTable(); };
  const esOpts = cx ? ctxFilterOptions(cx, { pending: esPending }) : [];
  const ctxError = cst.data?.run?.error || null;
  const exportInput = cst.data?.run?.hasInput ? async (copy) => {
    try {
      const f = await api.call("ctxExportInput", { runId: run.runId });
      if (copy) { const ok = await copyText(f.text); toast(ok ? "Copied the context input" : "Copy failed", ok ? "info" : "warn"); } else download(exportName(f.name), f.text, f.mime);
    } catch (e) { toast(e.message, "error"); }
  } : null;
  const refresh = () => runOp("ctxFetch", () => api.call("ctxFetch", { runId: run.runId }), { quiet: false }).catch(() => {});
  const shown = total ?? s.rowsKept;
  return (
    <div class="wp-grid wp-ips" data-testid="ips-view">
      <Tiles s={s} setFilter={pickFilter} pickEs={pickEs} esPending={esPending} />
      {notes.length > 0 && <div class="wp-banners" style={{ padding: 0 }} data-testid="ips-notes">{notes.map((n) => <div key={n} class="wp-banner info">{n}</div>)}</div>}
      <AllowlistBanners info={s.allowlist || null} hidden={s.totals?.allowlisted ?? null} onInvestigate={onInvestigate} />
      {cx && <CtxChip c={cx} now={nowS} pending={esPending} bg={bgJob?.params?.runId === run.runId || bgJob?.job === `ctx:${run.runId}` ? bgJob : null} error={ctxError} canFetch={!run.readOnly && !!cst.data?.inSplunk && !!cst.data?.enabled && api.has("ctxFetch")}
        onRefresh={refresh} onExport={exportInput ? () => exportInput(false) : null} onCopy={exportInput ? () => exportInput(true) : null} />}
      {cx && cx.notes?.length > 0 && <details class="wp-details" data-testid="ctx-notes"><summary>Splunk context notes ({fmtNum(cx.notes.length)})</summary>
        <ul class="wp-small" style={{ margin: "4px 0 0 18px", padding: 0 }}>{cx.notes.map((n) => <li key={n}>{n}</li>)}</ul></details>}
      <SeriesCard s={s} theme={theme} />
      <Card id="ips-top" title={`Top IPs (${fmtNum(shown)})`} actions={<details class="wp-menu" data-testid="ips-export"><summary class="wp-btn sm">Export</summary>
          <div class="wp-menu-body"><KqlExport testid="ips-kql" /></div></details>}
        sub={`${fmtNum(shown)} of ${fmtNum(s.rowsKept)} listed IPs shown${s.other?.ips ? ` \u00b7 ${fmtNum(s.other.ips)} others summarised (${fmtNum(s.other.requests)} requests)` : ""}. Sorted by risk; click a column to sort. Click a row (or press Enter) to investigate the address.`}>
        <div ref={tableRef} class="wp-row" style={{ marginBottom: "10px", scrollMarginTop: "calc(var(--wp-top-h, 96px) + 8px)" }}>
          <Seg value={filter} label="Show" options={IP_FILTERS.filter(([k]) => (k !== "cisa" || s.cisa) && (k !== "new" || s.compared !== false) && (k !== "hifi" || canHifi)
            && (k !== "ua_rotation" || s.traffic) && (k !== "artex" || s.artexBlock))} onChange={setFilter} />
          {filter === "cisa" && <Seg value={cisaF} label="CISA IOC" options={CISA_FILTERS} onChange={setCisaF} />}
          {s.allowlist && <AllowlistToggle n={s.totals?.allowlisted ?? s.allowlist.suppressed.ips} />}
          {cx && <span class="wp-row wp-ctx-filter" style={{ gap: "6px" }}>
            <select class="wp-input" aria-label="ES context filter" data-testid="ctx-filter" value={esF} disabled={esPending} title={esPending ? "the ES context is still loading" : "Combines with the Show filter"}
              onChange={(e) => setEsF(e.target.value)}>
              {esOpts.map(([k, label, why]) => <option key={k} value={k} disabled={!!why} title={why || undefined}>{label}{why && k !== "any" ? " (n/a)" : ""}</option>)}
            </select>
            <label class="wp-small" title="Only notables in which this address is the source (src, src_ip)"><input type="checkbox" checked={esSrc} disabled={esPending} onChange={(e) => setEsSrc(e.target.checked)} data-testid="ctx-src-only" /> source side only</label>
          </span>}
          <input class="wp-input" type="search" placeholder="Filter address, pattern, MITRE id, host, campaign" value={q} onInput={(e) => setQ(e.target.value)} style={{ flex: "1 1 220px" }} aria-label="Filter IPs" data-testid="ips-filter" />
          {attack && <span class="wp-tag own wp-chip">attack: {patternLabel(attack)} <button class="wp-iconbtn x" type="button" aria-label="Clear the attack filter" onClick={() => setAttack(null)}>{"\u2715"}</button></span>}
          {ipF && <span class="wp-tag own wp-chip" data-testid="ips-ip-chip">address: {ipF} <button class="wp-iconbtn x" type="button" aria-label="Clear the address filter" onClick={() => setIpF(null)}>{"\u2715"}</button></span>}
          {resF && <span class="wp-tag own wp-chip" data-testid="ips-resource-chip" title={resF.resource}>{resF.blocked ? "blocked on" : "engaged"}: {capText(resF.name, 30)} <button class="wp-iconbtn x" type="button" aria-label="Clear the asset filter" onClick={() => setResF(null)}>{"\u2715"}</button></span>}
          {(sub || rg) && <span class="wp-tag own wp-chip" title={sub || ""}>resource: {rg ? capText(rg, 30) : `sub ${shortSub(sub)}`} <button class="wp-iconbtn x" type="button" aria-label="Clear the resource filter" onClick={() => { setSub(""); setRg(""); }}>{"\u2715"}</button></span>}
        </div>
        {filter === "hifi" && <HifiBar sampling={run?.sampling || null} h={hifi.data} error={hifi.error} api={api} alArg={alArg} toast={toast} />}
        {!s.react && <p class="wp-small wp-muted" data-testid="ips-no-react" style={{ margin: "0 0 8px" }}>Reaction evidence not in this report (older engine): the AI fidelity column is not shown.</p>}
        {resF && total !== null && <p class="wp-small wp-muted" data-testid="ips-resource-note" style={{ margin: "0 0 8px" }}>{resourceNote(total, resF, !!(q.trim() || attack || sub || rg || ipF || filter !== "all"))}</p>}
        <VirtualTable columns={columns} fetchPage={fetchPage} queryKey={queryKey} refreshKey={`${ctxGen}:${alGen}`} sort={sort} onSort={setSort} height={520} freeze={2}
          rowKey={(r) => r.ip} onRowClick={(r) => investigate(r.ip)} label="Top IPs" rowClass={(r) => (markOf(r, { row: true }) === "suppressed" ? "wp-al-dim" : "")} />
        {s.cisa && <CisaTotals c={s.cisa} />}
      </Card>
      {cx && <CtxLists api={api} run={run} ctxGen={ctxGen} c={cx} onInvestigate={onInvestigate} />}
      <div class="wp-grid cols-2">
        <Card title="Attack types (MITRE ATT&CK)" sub="IPs per matched pattern, labelled with its first MITRE technique. Click a bar to filter the table.">
          {opts.attacks ? <><Chart option={opts.attacks} height={Math.max(140, 24 * att.length + 40)} label={`IPs per attack type: ${att.map((a) => `${label(a)} ${a.ips}`).join(", ")}`} onClick={(p) => p.data?.id && pickAttack(p.data.id)} />
            <ChartTable label="Attack types" head={["Attack type", "IPs", "Likely malicious", "Requests", "MITRE"]} rows={att.map((a) => [label(a), fmtNum(a.ips), fmtNum(a.likely_malicious), fmtNum(a.requests), (a.mitre || []).join(", ")])} /></>
            : <div class="wp-muted">No listed IP matched a pattern.</div>}
        </Card>
        <Card title="Outcome by attack type" sub={s.data?.waf === false ? "Share of each attack type's requests that failed or were answered 2xx/3xx (status-inferred; no WAF logs: nothing counts as blocked)." : "Share of each attack type's requests the WAF blocked, that failed (4xx/5xx) or that were answered 2xx/3xx (status-inferred, not proof of success)."}>
          {opts.outcome ? <><Chart option={opts.outcome} height={Math.max(140, 24 * att.length + 50)} label={`Outcome per attack type: ${att.map((a) => `${label(a)} blocked ${a.blocked}, failed ${a.failed}, answered 2xx/3xx ${a.succeeded}`).join("; ")}`} onClick={(p) => p.data?.id && pickAttack(p.data.id)} />
            <ChartTable label="Outcome by attack type" head={["Attack type", "Blocked", "Failed", "Answered 2xx/3xx (status-inferred)", "Corroborated (host telemetry)"]} rows={att.map((a) => [label(a), fmtNum(a.blocked), fmtNum(a.failed), fmtNum(a.succeeded), a.corroborated === undefined ? "\u2014" : fmtNum(a.corroborated)])} /></>
            : <div class="wp-muted">No attack types.</div>}
        </Card>
      </div>
      <div class="wp-grid cols-2">
        <Card title="Targeted assets" sub="Hosts, APIs, App Service sites, origins and Defender devices the anomalous IPs touched (top 15).">
          {opts.assets ? <><Chart option={opts.assets} height={Math.max(140, 24 * Math.min(15, s.assets.length) + 50)} label={`Anomalous IPs per asset: ${s.assets.slice(0, 15).map((a) => `${a.kind} ${a.name} ${a.ips}`).join(", ")}`} />
            <ChartTable label="Targeted assets" head={["Asset", "Anomalous IPs", "Likely malicious"]} rows={s.assets.map((a) => [`${ASSET_KIND_LABEL[a.kind] || a.kind}: ${capText(a.name)}`, fmtNum(a.ips), fmtNum(a.likely_malicious)])} /></>
            : <div class="wp-muted">No anomalous IP touched a named asset.</div>}
        </Card>
        <Resources s={s} theme={theme} sub={sub} rg={rg} setSub={setSub} setRg={setRg} />
      </div>
      <Engagement s={s} theme={theme} />
      {s.window && <p class="wp-small wp-muted" style={{ margin: 0 }}>Window {fmtTime(Date.parse(s.window.start) / 1000)} {"\u2192"} {fmtTime(Date.parse(s.window.end) / 1000)}. Every number comes from this run's records; {s.compared === false ? "no baseline was used, so \"seen before\" is not answered." : "the baseline only answers \"seen before\"."}</p>}
    </div>
  );
}

