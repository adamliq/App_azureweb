// Assets (DESIGN.md 27, contract 10): for each Azure resource on the request path (Front Door,
// the WAF on each profile, API Management, App Service, other), which risky addresses and
// campaigns engaged it, how far they got (Seen / Denied / Got through) and how that changed over
// the window. An HTML strip of the resources, an ECharts heatmap of the riskiest columns with the
// exact "other" column and per-row sparklines, the Table view (the accessible primary view, the
// default under forced colours), a pinned detail with the ways on (Investigate on the cell's
// hosts, the Threat IPs row or resource filter, the Azure portal) and the notes. Everything from
// the logs reaches the page as text nodes, or the tooltip through esc().
import { useCallback, useContext, useEffect, useLayoutEffect, useMemo, useRef, useState } from "preact/hooks";
import { Ctx, NoRun, esMarksPref, setEsMarksPref, hashOf } from "../app.jsx";
import { Card, Seg, Empty, ErrorNote, useAsync } from "../components/basic.jsx";
import { AssetStrip } from "../components/AssetStrip.jsx";
import { AssetTable } from "../components/AssetTable.jsx";
import { AssetDetail, assetTime, multiDayOf } from "../components/AssetDetail.jsx";
import { echarts, esc, assetEngagementOption, ASSET_ROW_H, bucketLabel } from "../charts.jsx";
import { fmtNum, DASH } from "../format.js";
import { shownColumns, otherColumn, findColumn, cellText, cellReasons, statusClasses, assetsNotes, REASON_TEXT, outcomeLabel,
  LAYER_LABEL, SIZE_STEPS, F, legendHelp, columnFit, clampWindow, STRIP_COMPACT_BELOW } from "../model/assets.js";
import { marksDefault } from "../model/context.js";
import { colMark } from "../components/AssetTable.jsx";
import { EXEC_SHORT, TIER_LABEL, CLASSIFY_NOTE } from "../labels.js";

/** "high: adaptive 1, scripted 2; medium: scripted 4" from a host's 4 x 7 cells (tiers low and up) */
export function hostCellsText(h, cols, tiers) {
  const parts = [];
  tiers.forEach((t, i) => {
    if (t === "none") return;
    const e = cols.map((c, j) => [c, h.cells[i][j]]).filter(([, n]) => n > 0);
    if (e.length) parts.push(`${TIER_LABEL[t].toLowerCase()}: ${e.map(([c, n]) => `${EXEC_SHORT[c] || c} ${fmtNum(n)}`).join(", ")}`);
  });
  return parts.join("; ");
}

/** Per edge host: sessions by attack x execution, % unknown, completeness, AI tooling (host telemetry only) */
function HostClassCard({ hc }) {
  if (!hc) return <div class="wp-small wp-muted" data-testid="asset-cls-none">Classification not in this report (engine &lt; 0.2).</div>;
  return (
    <Card title="Classification by host" sub={`${CLASSIFY_NOTE} Each session counts once on every host it reached.`}>
      <div class="wp-table-wrap"><table class="wp-table wp-hostcls" data-testid="asset-cls" aria-label="Sessions per host by attack confidence and execution">
        <thead><tr><th scope="col">Host</th><th scope="col" class="num">Sessions</th><th scope="col" class="num">Attack medium+</th>
          <th scope="col">Attack by execution (low and up)</th><th scope="col" class="num">Unknown</th><th scope="col" class="num">Completeness</th>
          <th scope="col" class="num" title="Only host telemetry (Defender) records AI tooling; web evidence never does">AI tooling recorded</th></tr></thead>
        <tbody>{hc.rows.map((h) => <tr key={h.host}>
          <th scope="row" class="wp-mono">{h.host}</th><td class="num">{fmtNum(h.sessions)}</td><td class="num">{fmtNum(h.attack_ge_medium)}</td>
          <td class="wrap">{hostCellsText(h, hc.cols, hc.tiers) || <span class="wp-muted">none</span>}</td>
          <td class="num">{fmtNum(h.unknown_pct, 1)}%</td><td class="num">{h.tc === null ? DASH : fmtNum(h.tc, 2)}</td>
          <td class="num">{fmtNum(h.ai_confirmed)}</td></tr>)}</tbody>
      </table></div>
      {hc.more > 0 && <p class="wp-small wp-muted">{fmtNum(hc.more)} more hosts not shown.</p>}
    </Card>
  );
}

const METRICS = [["requests", "Requests"], ["paths", "Distinct paths"], ["blocked", "WAF blocks"]];
const METRIC_WORD = { requests: "requests", paths: "distinct paths", blocked: "WAF blocks" };
const VIEWS = [["chart", "Chart"], ["table", "Table"]];
const BOTTOM = 42, MAX_W = 1680;
const MONO = "ui-monospace, SFMono-Regular, Menlo, Consolas, monospace";
const forcedColors = () => { try { return matchMedia("(forced-colors: active)").matches; } catch { return false; } };

/** The rotated column labels' height (canvas measureText), within 90-170 px. */
function labelHeight(labels) {
  let w = 0;
  try {
    const ctx = document.createElement("canvas").getContext("2d");
    ctx.font = `bold 10.5px ${MONO}`;
    for (const l of labels) w = Math.max(w, ctx.measureText(l).width);
  } catch { w = 7 * Math.max(0, ...labels.map((l) => l.length)); }
  return Math.max(90, Math.min(170, Math.ceil(w) + 22));
}

/** The tooltip (about 10 lines): every string through esc, numbers through toLocaleString. */
/** The tooltip's ES line: "ES context (display only): open ES notable, ES risk 140, threat intel 80
 * (scored)" from a mark text (", open ES notable, ..."); one parenthetical, no stray comma. */
export function esTipText(text) {
  return `ES context (display only): ${String(text || "").replace(/^, /, "")}`;
}

function tipHtml(m, p, other, multi, marks) {
  const n = (v) => esc(Number(v || 0).toLocaleString("en-US"));
  if (p.seriesId === "other") {
    const row = m.rows[p.value[2]], o = other[p.value[2]];
    return `<div class="wp-atip"><div class="h">Other \u00b7 ${esc(row.display)}</div><div>${o.ips === null ? "" : `${n(o.ips)} addresses not in a shown column \u00b7 `}${n(o.requests)} requests</div>`
      + `<div class="s">seen ${n(o.oc[0])} \u00b7 denied ${n(o.oc[1])} \u00b7 got through ${n(o.oc[2])}</div><div class="s">Enter / click to pin</div></div>`;
  }
  if (p.seriesId !== "heat") return "";
  const c = m.cells[p.value[2]], col = m.cols[c.col], row = m.rows[c.row];
  const why = cellReasons(c);
  const st = statusClasses(c).map(([k, v]) => `${esc(k)} ${n(v)}`).join(" \u00b7 ");
  const rules = c.rules || [], mitre = c.mitre || [];
  const rMore = Math.max(0, rules.length - 2) + (c.rules_more || 0), mMore = Math.max(0, mitre.length - 3) + (c.mitre_more || 0);
  const cisa = m.data.cisa ? (c.flags & F.CISA ? "\u25c6 CISA indicator on this resource" : c.flags & F.CISA_WEAK ? "\u25c7 CISA indicator (not counted: weak, blocked or authorized)" : "") : "";
  const lines = [
    `<div class="h">${esc(col.kind === 1 ? `${col.key} \u00d7${col.members} IPs` : col.key)}</div>`,
    `<div class="s">${esc(row.display)} \u00b7 ${esc(LAYER_LABEL[row.layerName] || row.layerName)}</div>`,
    `<div class="o${c.outcome}">${esc(outcomeLabel(c))}</div>${why.length ? `<div class="s">${esc(why.join("; "))}</div>` : ""}`,
    `<div>Requests ${n(c.requests)}${c.joined ? ` (${n(c.joined)} via Front Door)` : ""} \u00b7 paths ${c.paths === null || c.paths === undefined ? "\u2013" : `${c.flags & F.PATHS_EST ? "~" : ""}${n(c.paths)}`}</div>`,
    st ? `<div class="s">${st}</div>` : "",
    c.blocked || c.waf_detect ? `<div>Blocked ${n(c.blocked)} \u00b7 WAF detect ${n(c.waf_detect)}</div>` : "",
    rules.length ? `<div>Rules ${rules.slice(0, 2).map(([l, k]) => `${esc(l)} (${n(k)})`).join(", ")}${rMore ? ` +${rMore}` : ""}</div>` : "",
    mitre.length ? `<div>ATT&amp;CK ${mitre.slice(0, 3).map(esc).join(", ")}${mMore ? ` +${mMore}` : ""}</div>` : "",
    c.sab ? `<div>\u25b2 2xx/3xx after a block: ${n(c.sab)}</div>` : "",
    cisa ? `<div>${esc(cisa)}</div>` : "",
    colMark(marks, col) ? `<div class="s">${esc(esTipText(colMark(marks, col).text))}</div>` : "",
    `<div class="s">${esc(assetTime(c.first, multi))} \u2192 ${esc(assetTime(c.last, multi))} \u00b7 Enter / click to pin</div>`];
  return `<div class="wp-atip">${lines.join("")}</div>`;
}

/** The legend: one compact line of keys, the full explanations behind a disclosure button
 * (keyboard reachable, aria-expanded; not hover-only). */
function Legend({ m, metric, es = false }) {
  const [open, setOpen] = useState(false);
  const items = legendHelp({ cisa: !!m.data.cisa, metric: METRIC_WORD[metric], es });
  return (
    <div class="wp-alegend-box">
      <div class="wp-alegend" data-testid="asset-legend">
        {items.filter((x) => x.short).map((x) => (x.es
          ? <span key={x.key} class="chip" data-key={x.key} data-testid="asset-legend-es">ES <span class="wp-amark" aria-hidden="true">{"\u25cf"}</span> open notable {"\u00b7"} <span class="wp-amark" aria-hidden="true">{"\u25cb"}</span> notable(s) {"\u00b7"} <span class="wp-amark" aria-hidden="true"><sup class="wp-amark-ti">TI</sup></span> threat intel</span>
          : <span key={x.key} class="chip" data-key={x.key}>
            {x.swatch !== undefined
              ? <span class={`wp-asw o${x.swatch || 1}`} aria-hidden="true" style={x.swatch === 0 ? { borderStyle: "dashed", borderColor: "var(--text-tertiary)" } : null}>{x.swatch ? <i /> : null}</span>
              : <span class="g" aria-hidden="true">{x.glyph}</span>}
            {x.short}</span>))}
        <span class="chip" data-key="size">{METRICS.find(([k]) => k === metric)[1]} <span class="wp-asteps" aria-hidden="true">{SIZE_STEPS.map((s) => <i key={s} style={{ width: `${10 * s}px`, height: `${10 * s}px` }} />)}</span> 1{"\u2192"}10k+</span>
        <button type="button" class="wp-link more" aria-expanded={open ? "true" : "false"} aria-controls="wp-alegend-help" data-testid="asset-legend-more"
          onClick={() => setOpen((v) => !v)}>What do the colours mean?</button>
      </div>
      <dl id="wp-alegend-help" class="wp-alegend-help" data-testid="asset-legend-help" hidden={!open}>
        {items.map((x) => <div key={x.key}><dt>{x.term}</dt><dd>{x.text}</dd></div>)}
      </dl>
    </div>
  );
}

/** The chart's caption: "columns 1–24 of 54 shown · 128 in report · rest in other". It counts the
 * shown columns only ("other" is named, never counted), like the Table view's footer (footText). */
export function chartCaption(a, b, ns, total, showOther) {
  return ns ? `columns ${fmtNum(a)}\u2013${fmtNum(b)} of ${fmtNum(ns)} shown \u00b7 ${fmtNum(total)} in report${showOther ? " \u00b7 rest in other" : ""}`
    : `no column passes the filter \u00b7 ${fmtNum(total)} in report`;
}

/** The canvas chart with its keyboard focus, column window and live region. */
function EngagementChart({ m, shown, rows, other, metric, sparkShared, width: width0, labelH, showOther, theme, focusReq, onPin, onWin, marks = null }) {
  // the chart's own box (flex: the strip's neighbour) sets the width: a ResizeObserver follows a
  // resize, a zoom or the strip changing its columns; the view's estimate is the first guess
  const box = useRef(null);
  const [boxW, setBoxW] = useState(0);
  useLayoutEffect(() => {
    const e = box.current;
    if (!e || typeof ResizeObserver === "undefined") return undefined;
    const read = () => setBoxW(Math.floor(e.getBoundingClientRect().width));
    const ro = new ResizeObserver(read);
    ro.observe(e);
    read();
    return () => ro.disconnect();
  }, []);
  const width = boxW > 0 ? boxW : width0;
  const el = useRef(null);
  const inst = useRef(null);
  const [focus, setFocusState] = useState(null);      // {pos (-1: other), rpos}
  const focusRef = useRef(null);                      // read by a key press before the next render
  const setFocus = (f) => { focusRef.current = f; setFocusState(f); };
  const [live, setLive] = useState("");
  const liveT = useRef(0);
  const multi = multiDayOf(m);
  // the column window fills the heatmap area of the current width (the box's ResizeObserver
  // sets `width` on a resize or a zoom): as many columns as fit at the minimum width
  const fitL = columnFit(width, shown.length, { showOther, spark: m.buckets > 0 });
  const { fit, sparkW } = fitL;
  const layout = { top: labelH, bottom: BOTTOM, x0: fitL.x0, gW: fitL.gW, fit, otherW: fitL.otherW, sparkW, xo: fitL.xo, xs: fitL.xs };
  const height = rows.length * ASSET_ROW_H + labelH + BOTTOM;
  const win = useRef(clampWindow(0, fit, shown.length));
  const [cap, setCap] = useState(win.current);
  const lastShown = useRef(""), lastFit = useRef(fit);
  const shownKey = shown.join(",");
  if (lastShown.current !== shownKey) { lastShown.current = shownKey; lastFit.current = fit; win.current = clampWindow(0, fit, shown.length); }
  else if (lastFit.current !== fit) { lastFit.current = fit; win.current = clampWindow(win.current[0], fit, shown.length); }
  // a filter or collapse change can leave the focus past the grid: drop it (a key press
  // starts again from the window), and clamp a stale one read before the effect runs
  const gridKey = `${shown.join(",")}|${rows.join(",")}`;
  // (the ref is dropped while rendering, so a key press before the effect runs already starts
  // from the window; the effect clears the drawn focus and the live region)
  const lastGrid = useRef(gridKey);
  if (lastGrid.current !== gridKey) { lastGrid.current = gridKey; focusRef.current = null; }
  useEffect(() => { if (!focusRef.current) { setFocusState(null); setLive(""); } }, [gridKey]);
  const clampF = (f) => (f ? { pos: f.pos < 0 ? (showOther ? -1 : Math.max(0, shown.length - 1)) : Math.min(f.pos, shown.length - 1),
    rpos: Math.max(0, Math.min(rows.length - 1, f.rpos)) } : f);
  const handlers = useRef({});
  handlers.current = { onPin, other, m, marks };
  const option = useMemo(() => assetEngagementOption({ m, shown, rows, other, metric, layout, win: win.current, focus, sparkShared, showOther, marks,
    tip: (p) => tipHtml(m, p, handlers.current.other, multi, handlers.current.marks) }), [m, shown, rows, other, metric, width, labelH, focus, sparkShared, showOther, theme, marks]);

  useEffect(() => {
    const c = echarts.init(el.current, null, { renderer: "canvas" });
    inst.current = c;
    c.on("click", (p) => {
      if (p.seriesId === "heat") handlers.current.onPin({ kind: "cell", cell: p.value[2] });
      else if (p.seriesId === "other") handlers.current.onPin({ kind: "other", row: p.value[2] });
    });
    c.on("datazoom", () => {
      const dz = c.getOption().dataZoom?.[0];
      if (!dz) return;
      win.current = [Math.round(dz.startValue), Math.round(dz.endValue)];
      setCap([...win.current]);
    });
    return () => c.dispose();
  }, []);
  useEffect(() => { inst.current?.resize({ height, width: "auto" }); }, [height, width]);
  useEffect(() => { if (inst.current && option) { inst.current.setOption(option, true); setCap([...win.current]); } }, [option]);
  useEffect(() => { onWin?.(cap); }, [cap[0], cap[1]]);

  const showWin = useCallback((pos) => {
    if (pos < 0 || shown.length <= fit) return;
    const [a, b] = win.current;
    if (pos >= a && pos <= b) return;
    const s = pos < a ? pos : pos - fit + 1;
    win.current = [s, s + fit - 1];
    inst.current?.dispatchAction({ type: "dataZoom", dataZoomIndex: 0, startValue: s, endValue: s + fit - 1 });
    setCap([...win.current]);
  }, [shown, fit]);

  const say = (text) => { clearTimeout(liveT.current); liveT.current = setTimeout(() => setLive(text), 300); };
  const cellAt = (f0) => { const f = clampF(f0); return f.pos < 0 ? null : m.cells.find((c) => c.row === rows[f.rpos] && c.col === shown[f.pos]) || null; };
  const describe = (f0) => {
    const f = clampF(f0);
    const row = m.rows[rows[f.rpos]];
    if (!row || (f.pos >= 0 && !m.cols[shown[f.pos]])) return "";
    if (f.pos < 0) { const o = other[rows[f.rpos]]; return `${row.display}, other: ${o.ips === null ? "" : `${fmtNum(o.ips)} addresses, `}${fmtNum(o.requests)} requests`; }
    const c = cellAt(f);
    return `${row.display}, ${m.cols[shown[f.pos]].key}: ${c ? cellText(c, { cisa: !!m.data.cisa }) : "no engagement"}${colMark(marks, m.cols[shown[f.pos]])?.text || ""}`;
  };
  const moveTo = (f0) => { const f = clampF(f0); setFocus(f); showWin(f.pos); say(describe(f)); };
  // the Find column input asks for a column
  useEffect(() => { if (focusReq && focusReq.pos >= 0 && rows.length) { moveTo({ pos: focusReq.pos, rpos: 0 }); el.current?.focus(); } }, [focusReq]);

  const onKey = (e) => {
    if (!shown.length && !showOther) return;
    const focus = clampF(focusRef.current);
    if (e.key === "Escape") { if (focus) { e.preventDefault(); setFocus(null); say(""); } el.current?.focus(); return; }
    const maxPos = shown.length - 1;
    const f = focus || { pos: Math.min(win.current[0], maxPos), rpos: 0 };
    let { pos, rpos } = f;
    if (!focus && ["ArrowRight", "ArrowLeft", "ArrowUp", "ArrowDown", "Home", "End"].includes(e.key)) { e.preventDefault(); moveTo(f.pos < 0 && showOther ? { pos: -1, rpos: 0 } : f); return; }
    if (e.key === "ArrowRight") { if (pos >= 0 && pos < maxPos) pos++; else if (pos >= 0 && showOther) pos = -1; }
    else if (e.key === "ArrowLeft") { if (pos === -1) pos = maxPos; else if (pos > 0) pos--; }
    else if (e.key === "ArrowDown") rpos = Math.min(rows.length - 1, rpos + 1);
    else if (e.key === "ArrowUp") rpos = Math.max(0, rpos - 1);
    else if (e.key === "Home") pos = 0;
    else if (e.key === "End") pos = showOther ? -1 : maxPos;
    else if (e.key === "Enter" || e.key === " ") {
      e.preventDefault();
      if (!focus) return;
      if (focus.pos < 0) onPin({ kind: "other", row: rows[focus.rpos] });
      else { const c = cellAt(focus); if (c) onPin({ kind: "cell", cell: c.index }); }
      return;
    } else return;
    e.preventDefault();
    if (pos < 0 && !showOther) pos = Math.max(0, maxPos);
    moveTo({ pos, rpos });
  };
  const nT = m.cells.filter((c) => c.outcome === 3).length;
  const a = Math.min(cap[0], cap[1]) + 1, b = Math.min(shown.length, cap[1] + 1);
  const capText = chartCaption(a, b, shown.length, m.cols.length, showOther);
  const lastB = Math.max(0, ...rows.map((ri) => m.rows[ri].series?.length || 0)) - 1;
  const sparkLab = (i) => bucketLabel(m.unit, m.t0, i * (m.series_step || 1), multi);
  return (
    <div ref={box} class="wp-achart" style={{ height: `${height}px` }} data-testid="asset-chart-box" data-fit={fit} data-shown={shown.length} data-colw={fitL.colW.toFixed(2)}
      data-x0={fitL.x0} data-gw={fitL.gW.toFixed(2)} data-xo={fitL.xo.toFixed(2)} data-xs={fitL.xs.toFixed(2)} data-other={showOther ? fitL.otherW : 0} data-spark={sparkW} data-width={width}>
      <div ref={el} class="canvas" style={{ height: `${height}px` }} role="application" aria-roledescription="chart" tabIndex={0} data-testid="asset-chart"
        aria-label={`Asset engagement: ${rows.length} resources by ${shown.length} columns; ${nT} cells got through. Arrow keys move a focus over the cells, Enter pins one; use the Table view for cell-by-cell navigation.`}
        onKeyDown={onKey} />
      <div id="wp-asset-live" class="wp-sr" aria-live="polite" data-testid="asset-live">{live}</div>
      <div class="cap" data-testid="asset-caption" title={capText}>{capText}</div>
      {sparkW > 0 && <>
        <div class="sparkhead" style={{ left: `${layout.xs}px`, width: `${sparkW}px` }}>{m.unit === "hour" ? "Anomalous-IP requests per hour" : "Anomalous-IP requests per day"}<br />(independent of the toggle)</div>
        {lastB >= 0 && <div class="sparkaxis" style={{ left: `${layout.xs}px`, width: `${sparkW - 40}px` }}><span>{sparkLab(0)} UTC</span><span>{sparkLab(lastB)}</span></div>}
      </>}
    </div>
  );
}

export function AssetsView() {
  const { api, run, setTab, theme, investigate, openCampaign, openIps, ctxGen } = useContext(Ctx);
  const can = !!run && api.can("assets");
  const res = useAsync(() => (can ? api.q("assets") : null), [run?.runId, can]);
  const m = res.data;
  // Splunk context marks (design ctx 11.6): a separate query, so a late arrival fills them in place
  const canEs = !!run && api.can("ctxAssetMarks");
  const esRes = useAsync(() => (canEs ? api.q("ctxAssetMarks") : null), [run?.runId, canEs, ctxGen || 0]);
  const esAll = esRes.data?.available ? esRes.data : null;
  // the ES marks toggle the user chose (null: the 30 % rule decides); kept in the hash across tab switches
  const [esPref, setEsPrefState] = useState(esMarksPref);
  const setEsPref = (v) => {
    setEsMarksPref(v); setEsPrefState(v);
    try { history.replaceState(null, "", hashOf("assets")); } catch { /* sandboxed */ }
  };
  const [metric, setMetric] = useState("requests");
  // Every column is shown when a run opens (anomalous and not): the "Anomalous IPs only" toggle
  // starts unchecked for every run. report.assets.defaults.anomalous_only is still written by the
  // engine (report bytes unchanged) but is no longer the initial state.
  const [anomalousOnly, setAnomalousOnly] = useState(false);
  const [view, setView] = useState(() => (forcedColors() ? "table" : "chart"));
  const [pinned, setPinned] = useState(null);
  const [collapsed, setCollapsed] = useState(() => new Set());
  const [sparkShared, setSparkShared] = useState(false);
  const [find, setFind] = useState("");
  const [findMsg, setFindMsg] = useState("");
  const [focusReq, setFocusReq] = useState(null);
  const [width, setWidth] = useState(1200);
  const [stripW, setStripW] = useState(620);
  const wrap = useRef(null);
  const strip = useRef(null);
  const pinRef = useRef(null);
  useEffect(() => { if (m?.available) { setAnomalousOnly(false); setPinned(null); } }, [m]);
  useLayoutEffect(() => {
    const e = wrap.current;
    if (!e || typeof ResizeObserver === "undefined") return undefined;
    const ro = new ResizeObserver(() => setWidth(Math.min(MAX_W, Math.floor(e.clientWidth))));
    ro.observe(e);
    setWidth(Math.min(MAX_W, Math.floor(e.clientWidth)));
    return () => ro.disconnect();
  }, [m?.available, view]);
  const compact = width < STRIP_COMPACT_BELOW;
  useLayoutEffect(() => {
    const e = strip.current;
    if (!e) return undefined;
    const read = () => setStripW(Math.ceil(e.getBoundingClientRect().width));
    read();
    if (typeof ResizeObserver === "undefined") return undefined;
    const ro = new ResizeObserver(read);
    ro.observe(e);
    return () => ro.disconnect();
  }, [m, compact, width, collapsed, view]);

  const shown = useMemo(() => (m?.available ? shownColumns(m, anomalousOnly) : []), [m, anomalousOnly]);
  const other = useMemo(() => (m?.available ? otherColumn(m, shown) : []), [m, shown]);
  const showOther = useMemo(() => !(m?.targeted && other.every((o) => !o.requests && !(o.ips || 0))), [m, other]);
  const collapsible = !!m?.available && m.rows.length > 30;
  const rows = useMemo(() => {
    if (!m?.available) return [];
    const firstOf = new Map();
    for (const x of m.rows) if (!firstOf.has(x.layer)) firstOf.set(x.layer, x.index);
    return m.rows.filter((x) => !collapsible || !collapsed.has(x.layer) || firstOf.get(x.layer) === x.index).map((x) => x.index);
  }, [m, collapsed, collapsible]);
  const esDef = useMemo(() => (esAll && m?.available ? marksDefault((ip) => !!esAll.ips[ip], shown.filter((i) => m.cols[i].kind !== 1).map((i) => m.cols[i].key)) : null), [esAll, m, shown]);
  const esOn = !!esAll && (esPref === null ? !!esDef?.defaultOn : esPref);
  const marks = esOn ? esAll : null;
  // the rotated labels carry the marks' glyphs too ("203.0.113.150 ●TI", "K0015 ×40 · 3●")
  const labelH = useMemo(() => (m?.available ? labelHeight(shown.map((i) => { const k = colMark(marks, m.cols[i]); return `${m.cols[i].label}${k ? ` ${k.glyph}${k.ti ? "TI" : ""}` : ""}`; })) : 90), [m, shown, marks]);
  const pin = useCallback((p) => { setPinned(p); requestAnimationFrame(() => pinRef.current?.scrollIntoView?.({ block: "nearest" })); }, []);

  if (!run) return <NoRun setTab={setTab} what="The Assets view" />;
  if (!can) return <Empty title="Assets are not available">The browser engine does not serve the Assets view for this run.</Empty>;
  if (res.error) return <ErrorNote error={res.error} />;
  if (!m) return <div class="wp-muted">Loading{"\u2026"}</div>;
  if (!m.available) {
    return m.why === "off"
      ? <Empty title="Asset engagement is off for this run">The run was analysed with <span class="wp-mono">assets_enabled = false</span>; turn it on in the configuration and re-run to see which risky addresses engaged each Azure resource.</Empty>
      : <Empty title="Asset engagement is not in this report">This report predates the Assets view (or has no Threat IPs block); re-run the analysis to see it.</Empty>;
  }

  const toggleLayer = (l) => setCollapsed((s) => { const n = new Set(s); if (n.has(l)) n.delete(l); else n.add(l); return n; });
  const doFind = () => {
    const r = findColumn(m, shown, find);
    if (!r) { setFindMsg(""); return; }
    if (r.inOther) { setFindMsg(`${find.trim()} is in other${r.filtered ? " (its column does not pass the filter)" : " (not a column of this report)"}.`); return; }
    setFindMsg(`${find.trim()} is column ${r.pos + 1}${r.inGroup ? ` (in campaign ${r.inGroup})` : ""}.`);
    if (view === "chart") setFocusReq({ pos: r.pos, at: Date.now() });
  };
  const onInvestigate = (q, opts) => investigate(q, opts);
  const onIps = (args) => openIps(args);
  const notes = assetsNotes(m, { anomalousOnly });
  const anomCols = m.cols.filter((c) => c.passes).length;
  const toggleLabel = m.data.cisa ? "Anomalous or CISA IPs only" : "Anomalous IPs only";
  const chartW = Math.max(200, width - stripW - 2);
  const r0 = m.rows.find((x) => !x.virtual && !x.folded);
  const o0 = r0 ? other[r0.index] : null;
  return (
    <div class="wp-grid wp-assets" data-testid="assets-view">
      <Card title="Asset engagement"
        sub={m.reason ? null : `${fmtNum(m.rows.length)} assets in request-path order \u00d7 the riskiest attacker IPs and campaigns (${fmtNum(anomCols)} ${m.data.cisa ? "anomalous or CISA" : "anomalous"} of ${fmtNum(m.cols.length)} columns)${showOther ? " + other" : ""}. Fill: worst outcome; inner square: ${METRIC_WORD[metric]} (log). Per-layer sums are not additive: a request that reached App Service through Front Door counts in both. Risk is relative to ${m.targeted ? "the targeted addresses" : "this run's addresses"}.`}>
        {m.reason ? <div class="wp-muted" data-testid="asset-reason">{REASON_TEXT[m.reason] || m.reason}</div> : <>
          <div class="controls">
            {view === "chart" && <><span>Metric</span><Seg value={metric} label="Metric" options={METRICS} onChange={setMetric} /></>}
            <label class="chk"><input type="checkbox" checked={anomalousOnly} data-testid="asset-anomalous" onChange={(e) => { setAnomalousOnly(e.target.checked); setPinned(null); }} />{toggleLabel}</label>
            <Seg value={view} label="View" options={VIEWS} onChange={(v) => setView(v)} />
            <input class="wp-input find" type="search" placeholder="Find column (IP or K0015)" aria-label="Find column" data-testid="asset-find" value={find}
              onInput={(e) => setFind(e.target.value)} onKeyDown={(e) => { if (e.key === "Enter") { e.preventDefault(); doFind(); } }} />
            {esAll && <label class="chk" title="Splunk context on the address columns: display only, never an outcome or risk input"><input type="checkbox" checked={esOn} data-testid="asset-es-toggle" onChange={(e) => setEsPref(e.target.checked)} />ES context marks</label>}
            {view === "chart" && m.buckets > 0 && chartW >= 560 && <label class="chk" title="One scale for every sparkline"><input type="checkbox" checked={sparkShared} onChange={(e) => setSparkShared(e.target.checked)} />shared scale</label>}
            <span class="sp" />
            {view === "chart" && <button class="wp-skip" type="button" data-testid="asset-skip" onClick={() => { setView("table"); requestAnimationFrame(() => document.querySelector('[data-testid="asset-table"] td[tabindex="0"]')?.focus()); }}>Keyboard / screen reader: use Table</button>}
          </div>
          {findMsg && <div class="wp-small" role="status" data-testid="asset-find-msg" style={{ marginBottom: "6px" }}>{findMsg}</div>}
          {esAll && !esOn && esPref === null && esDef?.note && <div class="wp-small wp-muted" data-testid="asset-es-note" style={{ marginBottom: "6px" }}>{esDef.note}</div>}
          <Legend m={m} metric={metric} es={!!marks} />
          {view === "chart"
            ? <div class="wp-awrap" ref={wrap}>
              <div ref={strip}><AssetStrip m={m} rows={rows} labelH={labelH} compact={compact} collapsible={collapsible} collapsed={collapsed} onToggleLayer={toggleLayer} /></div>
              <EngagementChart m={m} shown={shown} rows={rows} other={other} metric={metric} sparkShared={sparkShared} width={chartW} labelH={labelH}
                showOther={showOther} theme={theme} focusReq={focusReq} onPin={pin} marks={marks} />
            </div>
            : <div ref={wrap}><AssetTable m={m} shown={shown} rows={rows} other={other} showOther={showOther} pinned={pinned} onPin={pin} marks={marks} /></div>}
          <div ref={pinRef}><AssetDetail m={m} pinned={pinned} other={other} onInvestigate={onInvestigate} onIps={onIps} onCampaign={openCampaign} onClose={() => setPinned(null)} ctx={esAll} anomalousOnly={anomalousOnly} /></div>
        </>}
        {(notes.length > 0 || (o0 && showOther && !m.reason)) && <div class="wp-anote" data-testid="asset-notes">
          {o0 && showOther && !m.reason && <p>Other on {r0.display}: {o0.ips === null ? DASH : fmtNum(o0.ips)} addresses ({anomalousOnly ? `${m.data.cisa ? "neither anomalous nor CISA" : "non-anomalous"}, ` : ""}cut columns, and {fmtNum(r0.thin_ips)} thin-only addresses that appear in no column).</p>}
          {notes.map((x) => <p key={x.key}>{x.text}{x.link === "sab" && <> <button class="wp-link" type="button" data-testid="asset-sab-link" onClick={() => openIps({ filter: "sab" })}>Threat IPs: 2xx/3xx after a block</button></>}</p>)}
        </div>}
      </Card>
      <HostClassCard hc={m.hostCls} />
    </div>
  );
}
