// ECharts (tree-shaken, no toolbox: its save/data-view fallbacks use iframes and document.write)
// and the chart option builders. Colours come from the CSS custom properties on .wp-root, so
// light and dark themes swap in one place. Text from data is escaped before it reaches a tooltip.
import { useEffect, useRef } from "preact/hooks";
import * as echarts from "echarts/core";
import { BarChart, ScatterChart, HeatmapChart, CustomChart } from "echarts/charts";
import { GridComponent, TooltipComponent, LegendComponent, MarkLineComponent, MarkAreaComponent, DataZoomComponent, VisualMapComponent, BrushComponent } from "echarts/components";
import { CanvasRenderer } from "echarts/renderers";
import { fmtTime, fmtScore } from "./format.js";
import { sigLabel, stageLabel, sourceLabel, VERDICT_LABEL } from "./labels.js";
import { fnv32 } from "./model/report.js";
import { campMarkLabel } from "./model/context.js";
import { stepLabel, classText, sessionExecText } from "./model/timeline.js";

echarts.use([BarChart, ScatterChart, HeatmapChart, CustomChart, GridComponent, TooltipComponent, LegendComponent,
  MarkLineComponent, MarkAreaComponent, DataZoomComponent, VisualMapComponent, BrushComponent, CanvasRenderer]);

export { echarts };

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

/**
 * One ECharts instance. `option` replaces the whole option when it changes (notMerge), so callers
 * memoise it. onReady(inst) hands the instance over after each full option set (and null on
 * dispose): a caller that updates one series on a timer (the time lapse cursor) merges into it
 * with setOption({series: [{id, ...}]}, {lazyUpdate: true}) instead of replacing the option.
 */
export function Chart({ option, height = 280, onClick, label, onReady = null, testId = undefined }) {
  const ref = useRef(null);
  const inst = useRef(null);
  const handlers = useRef({});
  handlers.current = { onClick, onReady };
  useEffect(() => {
    const c = echarts.init(ref.current, null, { renderer: "canvas" });
    inst.current = c;
    c.on("click", (p) => handlers.current.onClick?.(p));
    const ro = new ResizeObserver(() => c.resize());
    ro.observe(ref.current);
    return () => { ro.disconnect(); handlers.current.onReady?.(null); inst.current = null; c.dispose(); };
  }, []);
  useEffect(() => {
    if (!inst.current || !option) return;
    inst.current.setOption(option, true);
    handlers.current.onReady?.(inst.current);
  }, [option]);
  return <div ref={ref} style={{ height: `${height}px`, width: "100%" }} role="img" aria-label={label} data-testid={testId} />;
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
 * stage bands for adaptive-automation campaigns.
 */
export const SESSIONS = "Sessions (colour = network)";
export function campaignTimelineOption({ timeline, campaigns, selected = null }) {
  const t = themeVars();
  const lanes = timeline.lanes;
  const laneLabel = lanes.map((id, i) => { const c = campaigns[i]; return `${id}${c?.agentic ? " \u2022 adaptive" : ""}${c?.new ? " \u2022 new" : ""}`; });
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

/** 100% stacked bars of blocked, failed and answered (2xx/3xx) requests per attack type; counts in the tooltip. */
export const OUTCOME_NAMES = ["Blocked by the WAF", "Failed (4xx/5xx)", "Answered 2xx/3xx (status-inferred)"];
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

/** report.classify.series (DESIGN.md 13.14 F.4, I): sessions by start, stacked by execution primary, for the
 * attack tiers in `tiers`; `scale` is 60, 900 or 86400 (1 min for the last 24 h, 15 min for the last 14 days). */
export function classifySeriesOption({ series, scale, tiers, names }) {
  const t = themeVars();
  const sc = series.scales[String(scale)] || { t0: 0, rows: [] };
  const nc = series.cols.length;
  const ti = series.tiers.map((x, i) => [x, i]).filter(([x]) => tiers.includes(x)).map(([, i]) => i);
  const xs = sc.rows.map((r) => (sc.t0 + r[0] * scale) * 1000);
  const out = series.cols.map((col, j) => ({
    type: "bar", stack: "p", name: names[col] || col, barMaxWidth: 14, large: sc.rows.length > 2000,
    data: sc.rows.map((r, k) => [xs[k], ti.reduce((s, i) => s + r[1 + i * nc + j], 0)]),
    itemStyle: { color: col === "unknown" ? t.base : PALETTE[j % PALETTE.length] },
  }));
  return {
    animation: false, legend: { top: 0, left: 0, textStyle: { color: t.text2 }, itemWidth: 10, itemHeight: 10 },
    grid: { left: 48, right: 16, top: 52, bottom: 56 },
    tooltip: { ...tooltipBase(t), trigger: "axis", axisPointer: { type: "shadow", shadowStyle: { color: t.grid, opacity: 0.4 } },
      formatter: (ps) => `<span style="color:${t.text2}">${fmtTime(ps[0].value[0] / 1000)}</span><br/>${ps.filter((p) => p.value[1])
        .map((p) => `<span style="color:${t.text2}">${esc(p.seriesName)}</span> <b>${esc(Number(p.value[1]).toLocaleString("en-US"))}</b>`).join("<br/>") || "no sessions"}` },
    xAxis: { type: "time", ...axisCommon(t), axisLabel: { ...axisCommon(t).axisLabel, formatter: timeLabels, hideOverlap: true }, splitLine: { show: false } },
    yAxis: { type: "value", name: "sessions", minInterval: 1, ...axisCommon(t) },
    dataZoom: [{ type: "inside" }, sliderZoom(t)],
    series: out,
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

// ---------------------------------------------------------------- Assets (DESIGN.md 27, contract 10)
/** The per-theme cell colours (fixed lightness, at least 3:1 against --surface-1). */
export function cellColors() {
  const el = document.querySelector(".wp-root") || document.body;
  const cs = getComputedStyle(el);
  const v = (n) => cs.getPropertyValue(n).trim();
  return { 1: v("--cell-seen"), 2: v("--cell-denied"), 3: v("--cell-through") };
}
export const ASSET_ROW_H = 26;
const GLYPH_SAB = "\u25b2", GLYPH_CISA = "\u25c6", GLYPH_WEAK = "\u25c7";

function assetCellShape(rect, c, ctx) {
  const { t, oc, metric, row, cisaOn, focus, es } = ctx;
  const col = oc[c.outcome] || t.axis;
  const f = c.flags || 0;
  const v = metric === "paths" ? (c.paths ?? null) : metric === "blocked" ? (row && (row.layer === 2 || row.layer === 3) ? null : c.blocked || 0) : c.requests || 0;
  const ch = [{ type: "rect", shape: { x: rect.x + 1.5, y: rect.y + 1.5, width: rect.width - 3, height: rect.height - 3, r: 2 },
    style: { fill: "rgba(0,0,0,0)", stroke: col, lineWidth: 1, lineDash: v === null ? [2, 2] : null } }];
  if (v === null) {
    ch.push({ type: "text", style: { text: "n/a", x: rect.x + rect.width / 2, y: rect.y + rect.height / 2, align: "center", verticalAlign: "middle", fill: t.text2, fontSize: 8 } });
  } else if (v > 0) {
    const s = [0.4, 0.55, 0.7, 0.85, 1][Math.min(4, Math.floor(Math.log10(v)))];
    const iw = (rect.width - 6) * s, ih = (rect.height - 6) * s;
    const ix = rect.x + (rect.width - iw) / 2, iy = rect.y + (rect.height - ih) / 2;
    ch.push({ type: "rect", shape: { x: ix, y: iy, width: iw, height: ih, r: 1 }, style: { fill: col } });
    if (c.outcome === 3) {
      // diagonal hatch: 3.4 px fill bands between 1.6 px surface lines
      for (let k = -ih; k < iw; k += 5) {
        const xa = ix + Math.max(0, k), ya = iy + ih - Math.max(0, -k), len = Math.min(iw - Math.max(0, k), ih - Math.max(0, -k));
        if (len > 0) ch.push({ type: "line", shape: { x1: xa, y1: ya, x2: xa + len, y2: ya - len }, style: { stroke: t.surface, lineWidth: 1.6 } });
      }
    }
  }
  const glyph = (text, x, y, align) => ch.push({ type: "text", style: { text, x, y, align, verticalAlign: "top", fill: t.text, fontSize: 8.5, stroke: t.surface, lineWidth: 2 } });
  const cisa = cisaOn ? (f & 4 ? GLYPH_CISA : f & 256 ? GLYPH_WEAK : "") : "";
  // both 8.5 px glyphs fit from 16 px (the usual fit is about 20 px); below, CISA wins (legend)
  if (rect.width < 16) {
    if (cisa) glyph(cisa, rect.x + rect.width - 2, rect.y + 3, "right");
    else if (f & 128) glyph(GLYPH_SAB, rect.x + 2, rect.y + 3, "left");
  } else {
    if (f & 128) glyph(GLYPH_SAB, rect.x + 2, rect.y + 3, "left");
    if (cisa) glyph(cisa, rect.x + rect.width - 2, rect.y + 3, "right");
  }
  // the ES context mark (design ctx 11.6) takes the third slot (bottom left) from 22 px only:
  // CISA > SAB > ES; narrower cells drop it (the column label and the Table view keep it)
  if (es && es.glyph && rect.width >= 22) ch.push({ type: "text", style: { text: es.glyph, x: rect.x + 2, y: rect.y + rect.height - 2, align: "left", verticalAlign: "bottom", fill: t.accent, fontSize: 8, stroke: t.surface, lineWidth: 2 } });
  if (f & 1024) ch.push({ type: "line", shape: { x1: rect.x + rect.width - 8, y1: rect.y + rect.height - 3, x2: rect.x + rect.width - 3, y2: rect.y + rect.height - 3 }, style: { stroke: t.text, lineWidth: 1.5 } });
  if (focus) ch.push({ type: "rect", shape: { x: rect.x, y: rect.y, width: rect.width, height: rect.height, r: 2 }, style: { fill: "rgba(0,0,0,0)", stroke: t.accent, lineWidth: 2 } });
  return { type: "group", children: ch };
}

/**
 * The asset engagement heatmap (contract 10): a custom series of cells (outcome border and fill
 * at fixed lightness, inner square by the metric's log step, hatch on "got through", glyph slots),
 * the "other" column as a stacked outcome bar with its address count, per-row sparklines on one
 * shared time axis, and a horizontal column window (dataZoom slider). Every string from the data
 * reaches the canvas as plain text (labels stripped of rich-text markup) and the tooltip through
 * esc(); the tooltip uses CSS classes only.
 *   m: assetsModel(); shown: column indexes in order; rows: visible row indexes; other: otherColumn()
 *   layout: {top, bottom, x0, gW, xo, otherW, xs, sparkW, fit}; win: [start, end] positions
 */
export function assetEngagementOption({ m, shown, rows, other, metric = "requests", layout, win, focus = null, sparkShared = false,
  showOther = true, tip, marks = null }) {
  const t = { ...themeVars(), accent: getComputedStyle(document.querySelector(".wp-root") || document.body).getPropertyValue("--accent").trim() };
  const oc = cellColors();
  const rpos = new Map(rows.map((ri, i) => [ri, i]));
  const cpos = new Map(shown.map((ci, i) => [ci, i]));
  const data = [];
  for (const c of m.cells) {
    const x = cpos.get(c.col), y = rpos.get(c.row);
    if (x === undefined || y === undefined) continue;
    data.push([x, y, c.index]);
  }
  const yCats = rows.map((_, i) => i);
  const labels = shown.map((ci) => m.cols[ci].label);
  // ES marks (design ctx 11.6): fixed glyphs after the label in the accent token, never a Splunk string
  const esOf = (ci) => (marks && m.cols[ci]?.kind !== 1 ? marks.ips?.[m.cols[ci].key] || null : null);
  const esSuffix = (ci) => {
    const col = m.cols[ci];
    if (!marks || !col) return "";
    if (col.kind === 1) {
      const k = marks.camps?.[col.key], g = campMarkLabel(k);
      return g ? ` {e|${g.trim()}}` : k?.ti ? " {t|TI}" : "";
    }
    const e = esOf(ci);
    return e ? ` ${e.glyph ? `{e|${e.glyph}}` : ""}${e.ti ? "{t|TI}" : ""}` : "";
  };
  const series = [];
  const maxB = Math.max(0, ...rows.map((ri) => m.rows[ri].series?.length || 0));
  const sharedMax = Math.max(1, ...rows.flatMap((ri) => m.rows[ri].series || []));
  const ctx = { t, oc, metric, cisaOn: !!m.data.cisa };
  series.push({ id: "heat", type: "custom", xAxisIndex: 0, yAxisIndex: 0, data, clip: true,
    renderItem: (params, api) => {
      const p = api.coord([api.value(0), api.value(1)]), s = api.size([1, 1]);
      const c = m.cells[api.value(2)];
      return assetCellShape({ x: p[0] - s[0] / 2, y: p[1] - s[1] / 2, width: s[0], height: s[1] }, c,
        { ...ctx, row: m.rows[c.row], es: esOf(c.col), focus: !!focus && focus.pos === api.value(0) && focus.rpos === api.value(1) });
    } });
  // the keyboard focus on an empty cell
  if (focus && focus.pos >= 0) {
    series.push({ id: "focus", type: "custom", xAxisIndex: 0, yAxisIndex: 0, data: [[focus.pos, focus.rpos]], clip: true, silent: true, z: 5,
      renderItem: (params, api) => {
        const p = api.coord([api.value(0), api.value(1)]), s = api.size([1, 1]);
        return { type: "rect", shape: { x: p[0] - s[0] / 2, y: p[1] - s[1] / 2, width: s[0], height: s[1], r: 2 }, style: { fill: "rgba(0,0,0,0)", stroke: t.accent, lineWidth: 2 } };
      } });
  }
  if (showOther) {
    series.push({ id: "other", type: "custom", xAxisIndex: 1, yAxisIndex: 1, data: rows.map((ri, i) => [0, i, ri]),
      renderItem: (params, api) => {
        const p = api.coord([0, api.value(1)]), s = api.size([1, 1]);
        const rect = { x: p[0] - s[0] / 2, y: p[1] - s[1] / 2, width: s[0], height: s[1] };
        const o = other[api.value(2)];
        const n = o.oc[0] + o.oc[1] + o.oc[2];
        const isFocus = focus && focus.pos === -1 && focus.rpos === api.value(1);
        const ch = [{ type: "rect", shape: { x: rect.x + 1.5, y: rect.y + 1.5, width: rect.width - 3, height: rect.height - 3, r: 2 }, style: { fill: "rgba(0,0,0,0)", stroke: isFocus ? t.accent : t.axis, lineWidth: isFocus ? 2 : 1 } }];
        if (n > 0) {
          let x = rect.x + 4;
          const w = rect.width - 8, y = rect.y + rect.height - 8;
          for (let k = 0; k < 3; k++) {
            const ww = (w * Math.max(0, o.oc[k])) / n;
            if (ww > 0) { ch.push({ type: "rect", shape: { x, y, width: ww, height: 4 }, style: { fill: oc[k + 1] } }); x += ww; }
          }
        }
        ch.push({ type: "text", style: { text: o.ips === null ? "\u2013" : o.ips.toLocaleString("en-US"), x: rect.x + rect.width / 2, y: rect.y + 3, align: "center", verticalAlign: "top", fill: t.text2, fontSize: 9.5 } });
        return { type: "group", children: ch };
      } });
  }
  if (layout.sparkW > 0 && maxB > 0) {
    series.push({ id: "spark", type: "custom", xAxisIndex: 2, yAxisIndex: 2, silent: true, data: rows.map((ri, i) => [0, i, ri]),
      renderItem: (params, api) => {
        const i = api.value(1), ser = m.rows[api.value(2)].series;
        const cy = api.coord([0, i])[1];
        if (!ser || !ser.length) return { type: "text", style: { text: "\u2013", x: params.coordSys.x, y: cy, fill: t.text2, verticalAlign: "middle", fontSize: 10 } };
        const mx = sparkShared ? sharedMax : Math.max(1, ...ser);
        const h = api.size([0, 1])[1] - 8, yb = cy + h / 2;
        const pts = ser.map((v, b) => [api.coord([b, i])[0], yb - (h * v) / mx]);
        return { type: "group", children: [
          { type: "polygon", shape: { points: [[pts[0][0], yb], ...pts, [pts[pts.length - 1][0], yb]] }, style: { fill: t.s1, opacity: 0.18 } },
          { type: "polyline", shape: { points: pts }, style: { stroke: t.s1, lineWidth: 1.3, fill: null } },
          { type: "text", style: { text: Math.max(...ser).toLocaleString("en-US"), x: params.coordSys.x + params.coordSys.width + 4, y: cy, fill: t.text2, fontSize: 9.5, verticalAlign: "middle" } }] };
      } });
  }
  const top = layout.top, bottom = layout.bottom;
  return {
    animation: false, aria: { enabled: false }, backgroundColor: "transparent",
    tooltip: { trigger: "item", confine: true, renderMode: "html", backgroundColor: t.surface, borderColor: t.axis, borderWidth: 1,
      textStyle: { color: t.text, fontSize: 12 }, extraCssText: "max-width:360px;white-space:normal;", className: "wp-atip-box",
      formatter: (p) => (tip ? tip(p) : "") },
    grid: [{ left: layout.x0, width: Math.max(1, layout.gW), top, bottom },
      { left: layout.xo, width: layout.otherW, top, bottom },
      { left: layout.xs, width: Math.max(1, layout.sparkW - 40), top, bottom }],
    xAxis: [
      { gridIndex: 0, type: "category", data: labels, position: "top", axisTick: { show: false }, axisLine: { show: false },
        axisLabel: { rotate: 90, interval: 0, fontSize: 10.5, fontFamily: "ui-monospace, SFMono-Regular, Menlo, Consolas, monospace", color: t.text2,
          formatter: (v, i) => `${m.cols[shown[i]]?.kind === 1 ? `{k|${v}}` : v}${esSuffix(shown[i])}`,
          rich: { k: { fontWeight: 700, color: t.text, fontSize: 10.5, fontFamily: "ui-monospace, SFMono-Regular, Menlo, Consolas, monospace" },
            e: { color: t.accent, fontSize: 10.5, fontWeight: 700 }, t: { color: t.accent, fontSize: 7.5, fontWeight: 700, verticalAlign: "top", padding: [0, 0, 0, 1] } } } },
      { gridIndex: 1, type: "category", data: ["other"], position: "top", show: showOther, axisTick: { show: false }, axisLine: { show: false },
        axisLabel: { rotate: 90, fontSize: 10.5, color: t.text2, fontStyle: "italic" } },
      { gridIndex: 2, type: "value", min: 0, max: Math.max(1, maxB - 1), show: false },
    ],
    yAxis: [0, 1, 2].map((g) => ({ gridIndex: g, type: "category", data: yCats, inverse: true, show: false })),
    dataZoom: shown.length > layout.fit ? [{ id: "cols", type: "slider", xAxisIndex: 0, startValue: win[0], endValue: win[1], height: 12, bottom: 20, left: layout.x0,
      width: Math.max(1, layout.gW), showDetail: false, borderColor: t.grid, fillerColor: t.dark ? "rgba(81,156,237,0.22)" : "rgba(37,125,224,0.16)",
      backgroundColor: t.surface, dataBackground: { lineStyle: { opacity: 0 }, areaStyle: { opacity: 0 } }, selectedDataBackground: { lineStyle: { opacity: 0 }, areaStyle: { opacity: 0 } },
      handleStyle: { color: t.surface, borderColor: t.axis }, moveHandleSize: 0, brushSelect: false, zoomLock: true, minValueSpan: layout.fit - 1, maxValueSpan: layout.fit - 1 }] : [],
    series,
  };
}

// ---------------------------------------------------------------- per-IP time lapse (time lapse design 1.3)
/** Lanes of the sessions panel, top to bottom */
export const TL_LANES = ["high", "medium", "low", "none"];
const TL_LANE_WORD = { high: "High", medium: "Medium", low: "Low", none: "None" };
/** Outcome glyphs: shape and text, never colour alone (attempted open, indicated half, confirmed filled) */
export const TL_OUTCOME_GLYPH = { attempted: "\u25cb", indicated: "\u25d0", confirmed: "\u25cf" };
const TL_MARK = {
  first_malicious: ["Address", "triangle"], detected: ["Address", "triangle"], first_block: ["Address", "triangle"],
  cisa_first: ["Address", "pin"], cisa_last: ["Address", "pin"], killchain: ["Campaign", "diamond"],
  es_first: ["ES", "rect"], es_last: ["ES", "rect"], es_event: ["ES", "rect"],
};
const TL_EVENT_ROWS = ["Address", "Campaign", "ES"];
/** The cursor series' markArea: the bucket (highlight) or a veil over the buckets still to come (build up) */
export function tlCursorArea(i, nb, mode, t) {
  if (i === null || i === undefined || i < 0) return { silent: true, data: [] };
  const band = [{ xAxis: i, itemStyle: { color: t.band || "rgba(37,125,224,0.12)", borderColor: t.s1, borderWidth: 1 } }, { xAxis: i + 1 }];
  if (mode !== "build" || i + 1 >= nb) return { silent: true, data: [band] };
  return { silent: true, data: [band, [{ xAxis: i + 1, itemStyle: { color: t.surface, opacity: 0.86 } }, { xAxis: nb }]] };
}

/**
 * The time lapse chart of one address (ReportModel.ipTimeline's answer v): A requests by status
 * (stacked) with the blocked line, B WAF actions, C sessions in attack-tier lanes, D events, E
 * Azure resource lanes. Panels A and B use a category axis of the buckets, the others a value
 * axis in bucket units over the same pixels. The cursor is one markArea on a full-height frame
 * series (id "cursor"), updated alone during playback. -> {option, height, lanesShown}
 */
export function ipTimelapseOption({ v, mode = "highlight", lanes = 4, cursor = null, theme = null }) {
  const t = theme || themeVars();
  const nb = v.nb, step = v.step, t0 = v.t0, b = v.buckets;
  const ge = v.lower_bound ? "\u2265" : "";
  // a lower bound; "flagged sessions only" only when the report kept no detail results (tlNotes)
  const lbTag = !v.lower_bound ? "" : v.coverage?.sessions === "anomalies" ? " (\u2265, flagged sessions only)" : " (\u2265)";
  const labels = Array.from({ length: nb }, (_, i) => stepLabel(t0 + i * step, step));
  const thin = v.thin?.shown_in_buckets ? v.thin.buckets : null;
  const resLanes = (v.resources?.lanes || []).slice(0, Math.max(0, lanes));
  // layout (px): legend, A, B, C, D, E, axis labels
  // the left gutter widens when resource lanes are drawn, so their names (up to 18 code points) fit
  const L = resLanes.length ? 112 : 56, R = 16;
  let y = 28;
  const gA = { top: y, height: 84 }; y += 84 + 12;
  const gB = { top: y, height: 34 }; y += 34 + 12;
  const gC = { top: y, height: 60 }; y += 60 + 8;
  const gD = { top: y, height: 36 }; y += 36 + 8;
  const gE = resLanes.length ? { top: y, height: 13 * resLanes.length } : null;
  if (gE) y += gE.height + 8;
  const height = y + 26;
  const grid = [gA, gB, gC, gD, ...(gE ? [gE] : []), { top: gA.top, height: y - gA.top - 4 }].map((g) => ({ left: L, right: R, ...g }));
  const FRAME = grid.length - 1;
  const ax = axisCommon(t);
  const catAxis = (gi) => ({ type: "category", gridIndex: gi, data: labels, boundaryGap: true, axisLabel: { show: false }, axisTick: { show: false }, axisLine: ax.axisLine });
  const timeFmt = (x) => {
    const tt = t0 + Math.round(x) * step;
    const d = new Date(tt * 1000);
    if (!Number.isFinite(d.getTime())) return "";
    return step >= 86400 || (d.getUTCHours() === 0 && d.getUTCMinutes() === 0) ? `${MON[d.getUTCMonth()]} ${d.getUTCDate()}` : `${pad2(d.getUTCHours())}:${pad2(d.getUTCMinutes())}`;
  };
  const valAxis = (gi, show) => ({ type: "value", gridIndex: gi, min: 0, max: nb, axisLabel: { show, color: t.text2, fontSize: 11, formatter: timeFmt, hideOverlap: true },
    axisTick: { show }, axisLine: { show: gi !== FRAME, lineStyle: { color: t.axis } }, splitLine: { show: false }, minInterval: 1 });
  const lastGrid = gE ? 4 : 3;
  const xAxis = [catAxis(0), catAxis(1), valAxis(2, false), valAxis(3, lastGrid === 3), ...(gE ? [valAxis(4, true)] : []), { ...valAxis(FRAME, false), show: false }];
  const yAxis = [
    { type: "value", gridIndex: 0, name: "Requests", nameLocation: "middle", nameGap: 40, nameTextStyle: { color: t.text2, fontSize: 10 }, splitNumber: 2, minInterval: 1, ...ax, axisLabel: { color: t.text2, fontSize: 10 } },
    { type: "value", gridIndex: 1, name: "WAF", nameLocation: "middle", nameGap: 40, nameTextStyle: { color: t.text2, fontSize: 10 }, splitNumber: 1, minInterval: 1, ...ax, axisLabel: { color: t.text2, fontSize: 10 } },
    { type: "category", gridIndex: 2, data: [...TL_LANES].reverse().map((k) => TL_LANE_WORD[k]), axisLabel: { color: t.text2, fontSize: 10, interval: 0 }, axisTick: { show: false }, axisLine: ax.axisLine, splitLine: { show: true, lineStyle: { color: t.grid } } },
    { type: "category", gridIndex: 3, data: [...TL_EVENT_ROWS].reverse(), axisLabel: { color: t.text2, fontSize: 10, interval: 0 }, axisTick: { show: false }, axisLine: ax.axisLine, splitLine: { show: true, lineStyle: { color: t.grid } } },
    ...(gE ? [{ type: "category", gridIndex: 4, data: resLanes.map((x) => plainText(x.name, 18)).reverse(), axisLabel: { color: t.text2, fontSize: 10, width: L - 6, overflow: "truncate", interval: 0 }, axisTick: { show: false }, axisLine: ax.axisLine }] : []),
    { type: "value", gridIndex: FRAME, min: 0, max: 1, show: false },
  ];
  const tipBucket = (i) => {
    const parts = [`<b>${esc(labels[i])} UTC</b>`, `${ge}${fmtN(b.requests[i])} requests \u00b7 ${ge}${fmtN(b.blocked[i])} blocked`,
      `2xx ${fmtN(b.s2xx[i])} (status-inferred) \u00b7 3xx ${fmtN(b.s3xx[i])} \u00b7 4xx ${fmtN(b.s4xx[i])} \u00b7 5xx ${fmtN(b.s5xx[i])}${b.s_none[i] ? ` \u00b7 no status ${fmtN(b.s_none[i])}` : ""}`,
      `${fmtN(b.started[i])} started \u00b7 ${fmtN(b.active[i])} active${v.rebinned ? " (peak)" : ""}`];
    const c = classText(b.tier_max[i], b.exec_mask[i]);
    if (c) parts.push(esc(c));
    if (thin && thin[i]) parts.push(`${fmtN(thin[i])} requests in thin sessions (no status)`);
    for (const n of (b.notes[i] || []).slice(0, 4)) parts.push(esc(n));
    return parts.join("<br/>");
  };
  const stack = (name, key, color) => ({ name: `${name}${lbTag}`, type: "bar", xAxisIndex: 0, yAxisIndex: 0, stack: "status", data: b[key], itemStyle: { color }, barMaxWidth: 28,
    tooltip: { formatter: (p) => tipBucket(p.dataIndex) } });
  const series = [
    // the frame: a full-height empty series that carries the cursor markArea and the address markLines
    { id: "cursor", name: "cursor", type: "scatter", xAxisIndex: FRAME, yAxisIndex: yAxis.length - 1, data: [], silent: true, z: 0, tooltip: { show: false },
      markArea: tlCursorArea(cursor, nb, mode, t),
      markLine: { silent: true, symbol: "none", label: { show: false }, lineStyle: { color: t.text2, type: "dashed", width: 1 },
        data: (v.markers || []).filter((m) => m.kind === "first_malicious" || m.kind === "first_block").filter((m) => m.t >= t0 && m.t < t0 + nb * step)
          .map((m) => ({ xAxis: (m.t - t0) / step, lineStyle: m.kind === "first_block" ? { type: "solid" } : undefined })) } },
    stack("2xx (status-inferred)", "s2xx", t.critical), stack("3xx", "s3xx", t.serious), stack("4xx", "s4xx", t.base), stack("5xx", "s5xx", t.s4),
    stack("No status", "s_none", t.grid),
  ];
  if (thin) {
    series.push({ name: "Thin sessions (by hour, no status)", type: "bar", xAxisIndex: 0, yAxisIndex: 0, stack: "status", data: thin, barMaxWidth: 28,
      itemStyle: { color: t.surface, borderColor: t.text2, borderWidth: 1, decal: { symbol: "rect", dashArrayX: [1, 0], dashArrayY: [2, 3], rotation: Math.PI / 4, color: t.text2 } },
      tooltip: { formatter: (p) => tipBucket(p.dataIndex) } });
  }
  // the blocked line: one dashed polyline over the bucket centres (a custom series: no line chart in the bundle)
  series.push({ name: `Blocked${lbTag}`, type: "custom", xAxisIndex: 0, yAxisIndex: 0, data: [[0, Math.max(0, ...b.blocked)]], encode: { x: 0, y: 1 },
    itemStyle: { color: t.text }, silent: true, z: 5, tooltip: { show: false },
    renderItem: (params, api) => ({ type: "polyline", shape: { points: b.blocked.map((x, i) => api.coord([i, x])) },
      style: { stroke: t.text, lineWidth: 1.5, lineDash: [4, 3], fill: null } }) });
  const waf = (name, key, color) => ({ name, type: "bar", xAxisIndex: 1, yAxisIndex: 1, stack: "waf", data: b[key], itemStyle: { color }, barMaxWidth: 28,
    tooltip: { formatter: (p) => `<b>${esc(labels[p.dataIndex])} UTC</b><br/>${esc(name)}: ${fmtN(p.value)}` } });
  series.push(waf("WAF detect", "waf_detect", t.warning), waf("WAF challenge", "waf_challenge", t.s5), waf("WAF log", "waf_log", t.s1), waf("WAF allow", "waf_allow", t.s3));
  // C: sessions from start to end in their attack-tier lane
  const s = v.sessions;
  const sdata = [];
  for (let k = 0; k < s.n; k++) {
    const x0 = Math.max(0, (s.start[k] - t0) / step), x1 = Math.min(nb, Math.max(x0, (s.end[k] - t0) / step));
    const lane = TL_LANES.indexOf(s.tier[k] || "none");
    sdata.push({ value: [x0, x1, TL_LANES.length - 1 - (lane < 0 ? 3 : lane), k] });
  }
  series.push({ name: "Sessions", type: "custom", xAxisIndex: 2, yAxisIndex: 2, data: sdata, encode: { x: [0, 1], y: 2 }, clip: true,
    renderItem: (params, api) => {
      const k = api.value(3);
      const a = api.coord([api.value(0), api.value(2)]), z = api.coord([api.value(1), api.value(2)]);
      const h = Math.max(4, api.size([0, 1])[1] * 0.56);
      const w = Math.max(2, z[0] - a[0]);
      const color = s.anomaly[k] ? verdictColor(t, s.verdict[k] || "suspicious") : t.base;
      const g = { type: "group", children: [{ type: "rect", shape: { x: a[0], y: a[1] - h / 2, width: w, height: h, r: 1 }, style: { fill: color } }] };
      const glyph = TL_OUTCOME_GLYPH[s.outcome[k]];
      if (glyph) g.children.push({ type: "text", x: a[0] + w + 2, y: a[1], style: { text: glyph, fill: t.text, fontSize: 10, verticalAlign: "middle" } });
      return g;
    },
    tooltip: { formatter: (p) => {
      const k = p.value[3];
      return `<b>${esc(s.sid[k])}</b><br/>${esc(fmtTime(s.start[k]))} \u2192 ${esc(fmtTime(s.end[k]))}<br/>${fmtN(s.requests[k])} requests${s.anomaly[k] ? ` \u00b7 ${esc(VERDICT_LABEL[s.verdict[k]] || "flagged")}${s.risk[k] !== null && s.risk[k] !== undefined ? `, risk ${fmtN(s.risk[k])}` : ""}` : " \u00b7 not flagged"}`
        + `<br/>Attack tier (signals): ${esc(TL_LANE_WORD[s.tier[k]] || "not classified")}${s.exec[k] ? ` \u00b7 ${esc(sessionExecText(s.exec[k]))}` : ""}${s.outcome[k] ? ` \u00b7 outcome ${esc(s.outcome[k])}` : ""}`;
    } } });
  // D: events (address times, campaign kill chain, ES)
  const byRow = { Address: [], Campaign: [], ES: [] };
  for (const m of v.markers || []) {
    if (!(m.t >= t0 && m.t < t0 + nb * step)) continue;
    const [row, sym] = TL_MARK[m.kind] || ["Address", "circle"];
    byRow[row].push({ value: [(m.t - t0) / step, row], symbol: sym, m });
  }
  for (const [row, color] of [["Address", t.critical], ["Campaign", t.s5], ["ES", t.s1]]) {
    series.push({ name: `${row} events`, type: "scatter", xAxisIndex: 3, yAxisIndex: 3, data: byRow[row], symbolSize: 9, itemStyle: { color, borderColor: t.surface, borderWidth: 1 },
      tooltip: { formatter: (p) => `<b>${esc(fmtTime(p.data.m.t))}</b><br/>${esc(p.data.m.label)}${p.data.m.detail ? `<br/>${esc(String(p.data.m.detail).slice(0, 200))}` : ""}` } });
  }
  // E: Azure resource lanes (first to last request on the resource)
  if (gE) {
    const rdata = resLanes.map((x, k) => ({ value: [x.first === null ? 0 : Math.max(0, (x.first - t0) / step), x.last === null ? nb : Math.min(nb, (x.last - t0) / step), resLanes.length - 1 - k, k] }));
    series.push({ name: "Azure resources", type: "custom", xAxisIndex: 4, yAxisIndex: 4, data: rdata, encode: { x: [0, 1], y: 2 }, clip: true,
      renderItem: (params, api) => {
        const a = api.coord([api.value(0), api.value(2)]), z = api.coord([api.value(1), api.value(2)]);
        const h = Math.max(3, api.size([0, 1])[1] * 0.5);
        const x = resLanes[api.value(3)];
        return { type: "rect", shape: { x: a[0], y: a[1] - h / 2, width: Math.max(2, z[0] - a[0]), height: h, r: 1 },
          style: { fill: x.outcome === 3 ? t.critical : x.outcome === 2 ? t.warning : t.base } };
      },
      tooltip: { formatter: (p) => { const x = resLanes[p.value[3]]; return `<b>${esc(x.name)}</b><br/>${esc(fmtTime(x.first))} \u2192 ${esc(fmtTime(x.last))}<br/>${fmtN(x.requests)} requests \u00b7 ${fmtN(x.blocked)} blocked`; } } });
  }
  const legendNames = series.filter((x) => x.xAxisIndex === 0 || x.xAxisIndex === 1).map((x) => x.name);
  return {
    height, lanesShown: resLanes.length,
    option: {
      animation: false, grid, xAxis, yAxis, series,
      legend: { top: 0, left: L - 4, right: R, type: "scroll", textStyle: { color: t.text2, fontSize: 11 }, itemWidth: 10, itemHeight: 10, data: legendNames,
        pageIconColor: t.text2, pageTextStyle: { color: t.text2 } },
      tooltip: { ...tooltipBase(t), trigger: "item" },
    },
  };
}
const fmtN = (n) => Number(n || 0).toLocaleString("en-US");
const plainText = (x, n) => { const cp = [...String(x ?? "").replace(/[{}|]/g, "")]; return cp.length > n ? `${cp.slice(0, n - 1).join("")}\u2026` : cp.join(""); };

/** The Graph filter's 40 px time strip: session starts in 48 bins, with a lineX brush (graph.jsx
 * listens to brushEnd and mirrors it in the From / To range inputs). */
export function graphTimeOption({ bins, theme = null }) {
  const t = theme || themeVars();
  return {
    animation: false, grid: { left: 4, right: 4, top: 2, bottom: 2 },
    xAxis: { type: "category", data: bins.map((_, i) => i), show: false },
    yAxis: { type: "value", show: false, min: 0 },
    brush: { xAxisIndex: 0, brushMode: "single", brushType: "lineX", transformable: true, throttleType: "debounce", throttleDelay: 150,
      brushStyle: { borderWidth: 1, color: t.dark ? "rgba(51,140,237,0.22)" : "rgba(37,125,224,0.16)", borderColor: t.s1 },
      outOfBrush: { colorAlpha: 0.35 } },
    series: [{ type: "bar", data: bins, barWidth: "90%", itemStyle: { color: t.s1 }, silent: true }],
  };
}
