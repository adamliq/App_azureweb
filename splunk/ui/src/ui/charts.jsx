// ECharts (tree-shaken, no toolbox: its save/data-view fallbacks use iframes and document.write)
// and the chart option builders. Colours come from the CSS custom properties on .wp-root, so
// light and dark themes swap in one place. Text from data is escaped before it reaches a tooltip.
import { useEffect, useRef } from "preact/hooks";
import * as echarts from "echarts/core";
import { BarChart, ScatterChart, HeatmapChart, CustomChart } from "echarts/charts";
import { GridComponent, TooltipComponent, LegendComponent, MarkLineComponent, MarkAreaComponent, DataZoomComponent, VisualMapComponent } from "echarts/components";
import { CanvasRenderer } from "echarts/renderers";
import { fmtTime, fmtScore } from "./format.js";
import { sigLabel, stageLabel, sourceLabel, VERDICT_LABEL } from "./labels.js";
import { fnv32 } from "./model/report.js";

echarts.use([BarChart, ScatterChart, HeatmapChart, CustomChart, GridComponent, TooltipComponent, LegendComponent,
  MarkLineComponent, MarkAreaComponent, DataZoomComponent, VisualMapComponent, CanvasRenderer]);

export function themeVars() {
  const el = document.querySelector(".wp-root") || document.body;
  const cs = getComputedStyle(el);
  const v = (n) => cs.getPropertyValue(n).trim();
  return {
    dark: el.getAttribute("data-theme") === "dark",
    surface: v("--surface-1"), text: v("--text-primary"), text2: v("--text-secondary"), grid: v("--grid"), axis: v("--axis"),
    s1: v("--series-1"), s2: v("--series-2"), s3: v("--series-3"), s4: v("--series-4"), s5: v("--series-5"), base: v("--baseline-pt"),
    critical: v("--critical"), serious: v("--serious"), warning: v("--warning"), good: v("--good"), band: v("--stage-band"),
  };
}

/** The categorical palette (12 slots) for archetypes and networks; grey is "other". */
export const PALETTE = ["#257de0", "#f47230", "#00b894", "#8a5cd1", "#d1408a", "#c9a100", "#1f9bb4", "#7a8a00", "#b4532a", "#5468c4", "#2e9d5e", "#a14fb8"];
export const paletteOf = (key) => PALETTE[fnv32(String(key)) % PALETTE.length];

export const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

export function Chart({ option, height = 280, onClick, label }) {
  const ref = useRef(null);
  const inst = useRef(null);
  const handlers = useRef({});
  handlers.current = { onClick };
  useEffect(() => {
    const c = echarts.init(ref.current, null, { renderer: "canvas" });
    inst.current = c;
    c.on("click", (p) => handlers.current.onClick?.(p));
    const ro = new ResizeObserver(() => c.resize());
    ro.observe(ref.current);
    return () => { ro.disconnect(); c.dispose(); };
  }, []);
  useEffect(() => { if (inst.current && option) inst.current.setOption(option, true); }, [option]);
  return <div ref={ref} style={{ height: `${height}px`, width: "100%" }} role="img" aria-label={label} />;
}

const axisCommon = (t) => ({
  axisLine: { lineStyle: { color: t.axis } }, axisTick: { lineStyle: { color: t.axis } },
  axisLabel: { color: t.text2, fontSize: 11 }, splitLine: { lineStyle: { color: t.grid } }, nameTextStyle: { color: t.text2, fontSize: 11 },
});
/** The dataZoom slider in the app palette (ECharts' default is a light lavender in both themes). */
const sliderZoom = (t, extra = {}) => ({
  type: "slider", height: 18, bottom: 8, borderColor: t.grid, backgroundColor: "transparent",
  fillerColor: t.dark ? "rgba(51,140,237,0.18)" : "rgba(37,125,224,0.12)",
  dataBackground: { lineStyle: { color: t.axis }, areaStyle: { color: t.grid } },
  selectedDataBackground: { lineStyle: { color: t.s1 }, areaStyle: { color: t.s1, opacity: 0.25 } },
  handleStyle: { color: t.surface, borderColor: t.axis }, moveHandleStyle: { color: t.axis },
  emphasis: { handleStyle: { borderColor: t.s1 }, moveHandleStyle: { color: t.s1 } },
  textStyle: { color: t.text2 }, ...extra,
});
const timeLabels = { year: "{yyyy}", month: "{MMM}", day: "{MMM} {d}", hour: "{HH}:{mm}", minute: "{HH}:{mm}", second: "{HH}:{mm}:{ss}" };
const tooltipBase = (t) => ({ backgroundColor: t.surface, borderColor: t.axis, borderWidth: 1, textStyle: { color: t.text, fontSize: 12 }, confine: true });
export const verdictColor = (t, v) => ({ likely_malicious: t.critical, suspicious: t.serious, benign: t.good, normal: t.base }[v] || t.base);

/** nn_score histogram, log count, with the OUTLIER threshold line (13.1). */
export function histogramOption({ hist, thresholds }) {
  const t = themeVars();
  const w = (hist.hi - hist.lo) / Math.max(1, hist.counts.length);
  const data = hist.counts.map((c, i) => [hist.lo + (i + 0.5) * w, c === 0 ? null : c, hist.lo + i * w, hist.lo + (i + 1) * w]);
  const lines = [];
  // Labels sit horizontally above the plot, one row per line, so they never cover bars or each other.
  if (Number.isFinite(thresholds?.outlier)) lines.push({ name: `OUTLIER < ${thresholds.outlier}`, xAxis: thresholds.outlier, label: { distance: 4 } });
  if (Number.isFinite(thresholds?.cluster)) lines.push({ name: `CLUSTER \u2265 ${thresholds.cluster}`, xAxis: thresholds.cluster, label: { distance: 20 } });
  return {
    animation: false, grid: { left: 48, right: 16, top: lines.length ? 64 : 28, bottom: 40 },
    tooltip: { ...tooltipBase(t), trigger: "item", formatter: (p) => `<b>${esc(p.value[1])}</b> sessions<br/><span style="color:${t.text2}">similarity ${p.value[2].toFixed(3)}\u2013${p.value[3].toFixed(3)}</span>` },
    xAxis: { type: "value", min: hist.lo, max: hist.hi, name: "Nearest-neighbour similarity to the baseline", nameLocation: "middle", nameGap: 26, ...axisCommon(t), splitLine: { show: false } },
    yAxis: { type: "log", logBase: 10, name: "sessions (log)", minInterval: 1, ...axisCommon(t) },
    series: [{ type: "bar", barWidth: "88%", data, itemStyle: { color: t.s1, borderRadius: [3, 3, 0, 0] },
      markLine: lines.length ? { symbol: "none", silent: true, lineStyle: { color: t.text2, type: "solid", width: 1 },
        label: { color: t.text2, formatter: "{b}", fontSize: 11, position: "end", align: "right", padding: [0, 4, 0, 0] }, data: lines } : undefined }],
  };
}

/** Session start × nn_score, coloured by verdict (13.1); large mode past 5 000 points. */
export function timelineOption({ timeline, thresholds }) {
  const t = themeVars();
  const groups = { normal: [], benign: [], suspicious: [], likely_malicious: [] };
  for (let i = 0; i < timeline.start.length; i++) (groups[timeline.cls[i]] || groups.normal).push([timeline.start[i] * 1000, timeline.nn[i], i]);
  const name = { normal: "Normal", ...VERDICT_LABEL };
  const series = Object.entries(groups).map(([k, data]) => ({
    name: name[k], type: "scatter", symbolSize: k === "normal" ? 4 : 8, large: data.length > 5000, largeThreshold: 5000,
    itemStyle: { color: verdictColor(t, k), opacity: k === "normal" ? 0.6 : 1 }, data,
  }));
  if (Number.isFinite(thresholds?.outlier)) {
    // on its own (empty) series above the points, with a backing so dots never cover the text
    series.push({ name: "threshold", type: "scatter", data: [], z: 10, silent: true, tooltip: { show: false },
      markLine: { symbol: "none", silent: true, z: 10, lineStyle: { color: t.text2, width: 1, type: "solid" },
        label: { color: t.text, fontSize: 11, formatter: "{b}", position: "insideEndTop", backgroundColor: t.surface, padding: [1, 4], borderRadius: 3,
          borderColor: t.grid, borderWidth: 1 },
        data: [{ name: `OUTLIER threshold ${thresholds.outlier}`, yAxis: thresholds.outlier }] } });
  }
  return {
    animation: false, legend: { top: 0, right: 0, textStyle: { color: t.text2 }, itemWidth: 10, itemHeight: 10, data: series.filter((x) => x.name !== "threshold").map((x) => x.name) },
    grid: { left: 48, right: 16, top: 30, bottom: 56 },
    tooltip: { ...tooltipBase(t), trigger: "item", formatter: (p) => `<b>${fmtScore(p.value[1])}</b> similarity<br/>${esc(timeline.sid[p.value[2]])}<br/><span style="color:${t.text2}">${fmtTime(p.value[0] / 1000)}</span>` },
    xAxis: { type: "time", ...axisCommon(t), axisLabel: { ...axisCommon(t).axisLabel, formatter: timeLabels, hideOverlap: true }, splitLine: { show: false } },
    yAxis: { type: "value", name: "NN similarity", max: 1, ...axisCommon(t) },
    dataZoom: [{ type: "inside" }, sliderZoom(t)],
    series,
  };
}

export function rankedBarsOption({ items, valueName = "count", color }) {
  const t = themeVars();
  const rows = [...items].reverse();
  return {
    animation: false, grid: { left: 8, right: 40, top: 8, bottom: 24, containLabel: true },
    tooltip: { ...tooltipBase(t), trigger: "item", formatter: (p) => `<b>${esc(p.value)}</b> ${valueName}<br/>${esc(p.name)}` },
    xAxis: { type: "value", minInterval: 1, ...axisCommon(t) },
    yAxis: { type: "category", data: rows.map((r) => r.label), ...axisCommon(t), axisTick: { show: false }, axisLabel: { color: t.text2, fontSize: 11, width: 220, overflow: "truncate" } },
    series: [{ type: "bar", data: rows.map((r) => ({ value: r.value, name: r.label, id: r.id })), barMaxWidth: 16,
      itemStyle: { color: color || t.s1, borderRadius: [0, 4, 4, 0] }, label: { show: true, position: "right", color: t.text2, fontSize: 11 } }],
  };
}

/** Entity × signal heatmap, sequential single hue. */
export function heatmapOption({ entities, kinds, cells }) {
  const t = themeVars();
  let max = 1;
  for (const c of cells) if (c[2] > max) max = c[2];
  const ramp = ["#cce3fd", "#84b9f3", "#338ced", "#1b64be", "#0e3d7e"];
  const labels = kinds.map(sigLabel);
  return {
    animation: false, grid: { left: 8, right: 16, top: 8, bottom: 44, containLabel: true },
    tooltip: { ...tooltipBase(t), formatter: (p) => `<b>${esc(p.value[2])}</b> session${p.value[2] === 1 ? "" : "s"}<br/>${esc(entities[p.value[0]])} \u00b7 ${esc(labels[p.value[1]])}` },
    xAxis: { type: "category", data: entities, ...axisCommon(t), axisLabel: { color: t.text2, rotate: 30, fontSize: 10, width: 120, overflow: "truncate" } },
    yAxis: { type: "category", data: labels, inverse: true, ...axisCommon(t) },
    visualMap: { min: 0, max, calculable: false, orient: "horizontal", right: 16, bottom: 0, itemHeight: 100, itemWidth: 10,
      text: [String(max), "0"], inRange: { color: t.dark ? [...ramp].reverse() : ramp }, textStyle: { color: t.text2, fontSize: 11 } },
    series: [{ type: "heatmap", data: cells, itemStyle: { borderColor: t.surface, borderWidth: 2, borderRadius: 3 } }],
  };
}

export const STAGE_COLORS = { recon: "#84b9f3", probe: "#257de0", credential_attack: "#f47230", exploit: "#dc3c3d", foothold: "#5468c4",
  privilege: "#a14fb8", credential_access: "#c9a100", cloud_recon: "#00b894", post: "#7a8a00" };

/**
 * Campaign timeline (13.4): time on x, one lane per campaign, session dots sized by requests and
 * coloured by network, baseline days as ticks, extra-source events as stage-coloured diamonds,
 * stage bands for agentic campaigns.
 */
export const SESSIONS = "Sessions (colour = network)";
export function campaignTimelineOption({ timeline, campaigns, selected = null }) {
  const t = themeVars();
  const lanes = timeline.lanes;
  const laneLabel = lanes.map((id, i) => { const c = campaigns[i]; return `${id}${c?.agentic ? " \u2022 agentic" : ""}${c?.new ? " \u2022 new" : ""}`; });
  const maxReq = Math.max(1, ...timeline.dots.requests);
  const dots = timeline.dots.ts.map((ts, i) => ({
    value: [ts * 1000, timeline.dots.lane[i], timeline.dots.requests[i], i],
    symbolSize: 5 + 13 * Math.sqrt(timeline.dots.requests[i] / maxReq),
    itemStyle: { color: paletteOf(timeline.dots.net[i]), opacity: selected === null || timeline.dots.lane[i] === selected ? 0.9 : 0.25 },
  }));
  const days = timeline.days.day.map((d, i) => [Date.parse(`${d}T12:00:00Z`), timeline.days.lane[i]]);
  const byStage = new Map();
  timeline.events.ts.forEach((ts, i) => {
    const s = timeline.events.stage[i];
    if (!byStage.has(s)) byStage.set(s, []);
    byStage.get(s).push([ts * 1000, timeline.events.lane[i], i]);
  });
  let lo = Infinity, hi = -Infinity, allLo = Infinity;
  for (const arr of [timeline.dots.ts, timeline.events.ts]) for (const v of arr) if (Number.isFinite(v)) { if (v < lo) lo = v; if (v > hi) hi = v; }
  for (const d of days) if (d[0] / 1000 < allLo) allLo = d[0] / 1000;
  allLo = Math.min(allLo, lo);
  let win = {};
  if (hi >= lo) {
    // only zoom when the run is a small part of the whole span
    if ((hi - lo) * 4 < hi - allLo) win = { startValue: (lo - 6 * 3600) * 1000, endValue: (hi + 3600) * 1000 };
  }
  const series = [
    { name: "Baseline days", type: "scatter", symbol: "rect", symbolSize: [3, 14], itemStyle: { color: t.base, opacity: 0.7 }, data: days, z: 1, silent: true },
    { name: SESSIONS, type: "scatter", data: dots, z: 3, large: dots.length > 5000, itemStyle: { color: t.text2 } },
    ...[...byStage.entries()].map(([s, data]) => ({ name: stageLabel(s), type: "scatter", symbol: "diamond", symbolSize: 13, z: 4,
      itemStyle: { color: STAGE_COLORS[s] || t.s4, borderColor: t.surface, borderWidth: 1 }, data })),
  ];
  if (timeline.bands.length) {
    series.push({ name: "Stage bands", type: "custom", z: 0, silent: true, itemStyle: { color: t.band.replace(/[\d.]+\)$/, "0.5)") }, data: timeline.bands.map((b) => [b.from * 1000, b.to * 1000, b.lane, b.stage]),
      renderItem: (params, api) => {
        const a = api.coord([api.value(0), api.value(2)]), b = api.coord([api.value(1), api.value(2)]);
        const h = api.size([0, 1])[1] * 0.8;
        return { type: "rect", shape: { x: a[0], y: a[1] - h / 2, width: Math.max(2, b[0] - a[0]), height: h },
          style: { fill: STAGE_COLORS[api.value(3)] || t.s4, opacity: 0.18 } };
      } });
  }
  return {
    animation: false, legend: { top: 0, right: 0, textStyle: { color: t.text2 }, itemWidth: 10, itemHeight: 10, type: "scroll" },
    grid: { left: 8, right: 16, top: 30, bottom: 56, containLabel: true },
    tooltip: { ...tooltipBase(t), trigger: "item", formatter: (p) => {
      if (p.seriesName === SESSIONS) {
        const i = p.value[3];
        return `${esc(timeline.dots.sid[i])}<br/><span style="color:${t.text2}">${esc(timeline.dots.net[i])} \u00b7 ${esc(timeline.dots.requests[i])} requests \u00b7 ${fmtTime(p.value[0] / 1000)}</span>`;
      }
      if (p.seriesName === "Baseline days") return `${esc(lanes[p.value[1]])}: active on ${esc(new Date(p.value[0]).toISOString().slice(0, 10))}`;
      const i = p.value[2];
      return `<b>${esc(stageLabel(timeline.events.stage[i]))}</b> (${esc(sourceLabel(timeline.events.source[i]))}, joined by ${esc(timeline.events.join[i])})<br/>${esc(timeline.events.what[i])}<br/><span style="color:${t.text2}">${fmtTime(p.value[0] / 1000)}</span>`;
    } },
    xAxis: { type: "time", ...axisCommon(t), axisLabel: { ...axisCommon(t).axisLabel, formatter: timeLabels, hideOverlap: true }, splitLine: { show: true, lineStyle: { color: t.grid } } },
    yAxis: { type: "category", data: laneLabel, inverse: true, ...axisCommon(t), axisLabel: { color: t.text2, fontSize: 11 } },
    // open on this run's sessions and events (the baseline days stay reachable by dragging the slider)
    dataZoom: [{ type: "inside", filterMode: "none", ...win }, sliderZoom(t, { filterMode: "none", ...win, labelFormatter: (v) => fmtTime(v / 1000) })],
    series,
  };
}

/** ECharts scatter for the archetype map when WebGL2 in a worker is unavailable. */
export function mapFallbackOption({ x, y, color, outline, sid, label }) {
  const t = themeVars();
  const data = Array.from(x, (v, i) => ({ value: [v, y[i], i], itemStyle: { color: color[i], borderColor: outline[i] ? t.text : undefined, borderWidth: outline[i] ? 1.5 : 0 } }));
  return {
    animation: false, grid: { left: 40, right: 16, top: 16, bottom: 36 },
    tooltip: { ...tooltipBase(t), trigger: "item", formatter: (p) => `${esc(sid[p.value[2]])}<br/><span style="color:${t.text2}">${esc(label[p.value[2]])}</span>` },
    dataZoom: [{ type: "inside", xAxisIndex: 0 }, { type: "inside", yAxisIndex: 0 }],
    xAxis: { type: "value", scale: true, ...axisCommon(t), splitLine: { show: false } },
    yAxis: { type: "value", scale: true, ...axisCommon(t), splitLine: { show: false } },
    series: [{ type: "scatter", symbolSize: 5, data, large: data.length > 20000, largeThreshold: 20000 }],
  };
}

/** Plain bars over a pre-binned histogram (tune: leave-one-out scores). */
export function binsOption({ hist, xName, line = null }) {
  const t = themeVars();
  const w = (hist.hi - hist.lo) / Math.max(1, hist.counts.length);
  return {
    animation: false, grid: { left: 44, right: 12, top: 16, bottom: 40 },
    tooltip: { ...tooltipBase(t), trigger: "item", formatter: (p) => `<b>${esc(p.value[1])}</b><br/>${(p.value[0] - w / 2).toFixed(3)}\u2013${(p.value[0] + w / 2).toFixed(3)}` },
    xAxis: { type: "value", min: hist.lo, max: hist.hi, name: xName, nameLocation: "middle", nameGap: 26, ...axisCommon(t), splitLine: { show: false } },
    yAxis: { type: "value", minInterval: 1, ...axisCommon(t) },
    series: [{ type: "bar", barWidth: "88%", data: hist.counts.map((c, i) => [hist.lo + (i + 0.5) * w, c]), itemStyle: { color: t.s1 },
      markLine: line !== null ? { symbol: "none", silent: true, lineStyle: { color: t.critical }, data: [{ xAxis: line, name: "suggested" }], label: { formatter: "{b}", color: t.text2 } } : undefined }],
  };
}

// ---------------------------------------------------------------- Threat IPs (splunk/DESIGN.md 23.10)
const pad2 = (n) => String(n).padStart(2, "0");
const MON = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
/** The label of bucket i of a series: "13:00" (hour; "Dec 14 13:00" at midnight) or "Dec 14" (day). */
export function bucketLabel(unit, t0, i, long = false) {
  const u = unit === "hour" ? 3600 : 86400;
  const d = new Date((Number(t0) + i * u) * 1000);
  if (!Number.isFinite(d.getTime())) return String(i);
  const day = `${MON[d.getUTCMonth()]} ${d.getUTCDate()}`;
  if (unit !== "hour") return day;
  const hh = `${pad2(d.getUTCHours())}:00`;
  return long || d.getUTCHours() === 0 ? `${day} ${hh}` : hh;
}

/** Per-bucket bars (hour or day) of one series, with the compare ranges as faint areas and the
 * tooltip's change against the previous bucket. */
export function ipSeriesOption({ values, unit, t0, compare = null, name, color }) {
  const t = themeVars();
  const v = (values || []).map((x) => Number(x) || 0);
  const labels = v.map((_, i) => bucketLabel(unit, t0, i));
  const areas = [];
  if (compare) {
    for (const [k, side] of [["previous", compare.previous], ["current", compare.current]]) {
      if (!side || side.to <= side.from) continue;
      areas.push([{ name: k, xAxis: labels[side.from], itemStyle: k === "previous" ? { color: t.grid, opacity: 0.45 } : { color: t.band } },
        { xAxis: labels[Math.min(v.length - 1, side.to - 1)] }]);
    }
  }
  return {
    animation: false, grid: { left: 8, right: 12, top: 12, bottom: 4, containLabel: true },
    tooltip: { ...tooltipBase(t), trigger: "axis", axisPointer: { type: "shadow", shadowStyle: { color: t.grid, opacity: 0.4 } }, formatter: (ps) => {
      const p = ps[0];
      const i = p.dataIndex;
      const d = i > 0 ? v[i] - v[i - 1] : null;
      const delta = d === null ? "" : `<br/><span style="color:${t.text2}">${d > 0 ? "\u25b2 +" : d < 0 ? "\u25bc \u2212" : "\u00b1"}${Math.abs(d).toLocaleString("en-US")} vs previous ${unit === "hour" ? "hour" : "day"}</span>`;
      return `<b>${esc(v[i].toLocaleString("en-US"))}</b> ${esc(name)}<br/>${esc(bucketLabel(unit, t0, i, true))} UTC${delta}`;
    } },
    xAxis: { type: "category", data: labels, ...axisCommon(t), axisTick: { show: false }, axisLabel: { ...axisCommon(t).axisLabel, hideOverlap: true } },
    yAxis: { type: "value", minInterval: 1, splitNumber: 3, ...axisCommon(t) },
    series: [{ type: "bar", name, data: v, barMaxWidth: 18, itemStyle: { color: color || t.s1, borderRadius: [3, 3, 0, 0] },
      markArea: areas.length ? { silent: true, data: areas, label: { show: false } } : undefined }],
  };
}

/** Horizontal stacked bars: items [{label, id, values: [a, b, ...]}], one legend entry per part. */
export function stackedBarsOption({ items, names, colors, valueName = "IPs" }) {
  const t = themeVars();
  const rows = [...items].reverse();
  return {
    animation: false, legend: { top: 0, left: 0, textStyle: { color: t.text2 }, itemWidth: 10, itemHeight: 10, data: names },
    grid: { left: 8, right: 24, top: 28, bottom: 8, containLabel: true },
    tooltip: { ...tooltipBase(t), trigger: "axis", axisPointer: { type: "shadow", shadowStyle: { color: t.grid, opacity: 0.4 } }, formatter: (ps) => {
      const r = rows[ps[0].dataIndex];
      return `${esc(r.title || r.label)}<br/>${names.map((n, k) => `<span style="color:${t.text2}">${esc(n)}</span> <b>${esc(r.values[k].toLocaleString("en-US"))}</b>`).join("<br/>")}`;
    } },
    xAxis: { type: "value", minInterval: 1, ...axisCommon(t) },
    yAxis: { type: "category", data: rows.map((r) => r.label), ...axisCommon(t), axisTick: { show: false }, axisLabel: { color: t.text2, fontSize: 11, width: 230, overflow: "truncate" } },
    series: names.map((n, k) => ({ type: "bar", name: n, stack: "s", barMaxWidth: 16, data: rows.map((r) => ({ value: r.values[k], id: r.id })),
      itemStyle: { color: colors[k], borderColor: t.surface, borderWidth: 1, borderRadius: k === names.length - 1 ? [0, 4, 4, 0] : 0 } })),
  };
}

/** 100% stacked bars of blocked, failed and succeeded requests per attack type; counts in the tooltip. */
export const OUTCOME_NAMES = ["Blocked by the WAF", "Failed (4xx/5xx)", "Succeeded (2xx/3xx)"];
export function outcomeBarsOption({ items }) {
  const t = themeVars();
  const rows = [...items].reverse();
  const keys = ["blocked", "failed", "succeeded"];
  const colors = [t.good, t.base, t.critical];
  const share = (r, k) => { const tot = keys.reduce((s, x) => s + (r[x] || 0), 0); return tot ? (100 * (r[k] || 0)) / tot : 0; };
  return {
    animation: false, legend: { top: 0, left: 0, textStyle: { color: t.text2 }, itemWidth: 10, itemHeight: 10, data: OUTCOME_NAMES },
    grid: { left: 8, right: 24, top: 28, bottom: 8, containLabel: true },
    tooltip: { ...tooltipBase(t), trigger: "axis", axisPointer: { type: "shadow", shadowStyle: { color: t.grid, opacity: 0.4 } }, formatter: (ps) => {
      const r = rows[ps[0].dataIndex];
      return `${esc(r.label)}<br/>${keys.map((k, i) => `<span style="color:${t.text2}">${OUTCOME_NAMES[i]}</span> <b>${esc((r[k] || 0).toLocaleString("en-US"))}</b> (${share(r, k).toFixed(0)}%)`).join("<br/>")}`;
    } },
    xAxis: { type: "value", max: 100, ...axisCommon(t), axisLabel: { ...axisCommon(t).axisLabel, formatter: "{value}%" } },
    yAxis: { type: "category", data: rows.map((r) => r.label), ...axisCommon(t), axisTick: { show: false }, axisLabel: { color: t.text2, fontSize: 11, width: 200, overflow: "truncate" } },
    series: keys.map((k, i) => ({ type: "bar", name: OUTCOME_NAMES[i], stack: "o", barMaxWidth: 16, data: rows.map((r) => ({ value: share(r, k), id: r.id })),
      itemStyle: { color: colors[i], borderColor: t.surface, borderWidth: 1 } })),
  };
}

/** Vertical grouped bars over labelled categories (a histogram with named buckets). */
export function categoryBarsOption({ labels, series, valueName = "IPs" }) {
  const t = themeVars();
  return {
    animation: false, legend: series.length > 1 ? { top: 0, left: 0, textStyle: { color: t.text2 }, itemWidth: 10, itemHeight: 10 } : undefined,
    grid: { left: 8, right: 12, top: series.length > 1 ? 30 : 12, bottom: 4, containLabel: true },
    tooltip: { ...tooltipBase(t), trigger: "axis", axisPointer: { type: "shadow", shadowStyle: { color: t.grid, opacity: 0.4 } },
      formatter: (ps) => `${esc(labels[ps[0].dataIndex])}<br/>${ps.map((p) => `<span style="color:${t.text2}">${esc(p.seriesName)}</span> <b>${esc(Number(p.value).toLocaleString("en-US"))}</b>`).join("<br/>")}` },
    xAxis: { type: "category", data: labels, ...axisCommon(t), axisTick: { show: false } },
    yAxis: { type: "value", minInterval: 1, ...axisCommon(t) },
    series: series.map((s) => ({ type: "bar", name: s.name, data: s.values, barMaxWidth: 22, barGap: "10%", itemStyle: { color: s.color, borderRadius: [3, 3, 0, 0] } })),
  };
}
