// Graph (DESIGN.md 13.5): sigma (WebGL) graph of client → session → route → host, session →
// campaign and cluster, with shapes per anomaly type. ForceAtlas2 and noverlap run in the render
// worker. Filters work in two modes: instantly, as sigma isHidden / isDimmed states over the drawn
// graph (graphfilter.js visible(); no relayout, no graph rebuild), or "Lay out filtered set", which
// asks the model for the filtered graph. The Table view is always available (the default under
// forced colours, and the only view without WebGL2).
import { useContext, useEffect, useMemo, useRef, useState, useCallback } from "preact/hooks";
import Graph from "graphology";
import Sigma from "sigma";
import { sdfCircle, sdfDiamond, sdfTriangle, sdfSquare } from "sigma/rendering";
import { Ctx, NoRun, graphPref, setGraphPref, hashOf } from "../app.jsx";
import { Card, Seg, Empty, forcedColors, reducedMotion } from "../components/basic.jsx";
import { VirtualTable } from "../components/VirtualTable.jsx";
import { Chart, themeVars, graphTimeOption } from "../charts.jsx";
import { fmtNum } from "../format.js";
import { download, exportName } from "../download.js";
import { investigateQuery } from "../model/lookup.js";
import { VIEW_CAPS, csvCell, clampNodes } from "../model/report.js";
import { strictIp } from "../model/timeline.js";
import { AllowlistToggle, AllowlistBadge } from "../components/Allowlist.jsx";
import { buildIndex, visible, search, statusText, normFilter, activeCount, shownDegree, nodeRows, linkRows, NODE_COLS, LINK_COLS,
  canvasLabel, clampTime, validScopeId, PRESETS, G_KINDS, G_VERDICTS, G_TYPES, G_TIERS, G_EXEC, G_OUTCOMES, G_AI, G_CISA,
  G_BASELINE, MAX_NODES_MIN, RISK_MAX, IPF } from "../model/graphfilter.js";
import { VERDICT_LABEL, TYPE_LABEL, TIER_LABEL, EXEC_SHORT, OUTCOME_LABEL, AI_LABEL, CISA_STRENGTH_LABEL, BASELINE_LABEL,
  KIND_LABEL, sigLabel, humanize, patternInfo } from "../labels.js";

/** The address a node's time lapse is for: a client "ip:<a>[|ua]" node, or a session node's client
 * (its "owns" neighbour); null for anything that is not one exact IP. */
export function nodeAddress(g, node) {
  if (!g || !node || !g.hasNode(node)) return null;
  const of = (label) => (typeof label === "string" && label.startsWith("ip:") ? strictIp(label.slice(3).split("|", 1)[0]) : null);
  const a = g.getNodeAttributes(node);
  if (a.kind === "client") return of(a.label);
  if (a.kind === "session") {
    for (const n of g.neighbors(node)) if (g.getNodeAttribute(n, "kind") === "client") return of(g.getNodeAttribute(n, "label"));
  }
  return null;
}

// Squares are the non-session nodes (clients, hosts, campaigns, clusters; colour tells them apart),
// small grey circles are routes, and a session's shape is its type: OUTLIER diamond, CLUSTER
// triangle, any other session a circle (colour gives PATTERN, CAMPAIGN or none).
const SHAPE = { client: "square", host: "square", route: "circle", campaign: "square", cluster: "square", session: "circle" };
const TYPE_SHAPE = { OUTLIER: "diamond", CLUSTER: "triangle", CAMPAIGN: "circle", PATTERN: "circle", normal: "circle" };
const MAX_HIGHLIGHT_LABELS = 40;

/** The graph's legend, from the same theme variables as colorOf. */
function GraphLegend() {
  const k = (cls, color, text, extra = {}) => <span class="k"><span class={`sw ${cls}`} style={{ background: color, ...extra }} />{text}</span>;
  return (
    <div class="wp-legend" style={{ marginTop: "8px" }} data-testid="graph-legend">
      {k("sq", "var(--text-secondary)", "client")}
      {k("sq", "var(--text-primary)", "host")}
      {k("sq", "var(--series-5)", "campaign")}
      {k("sq", "var(--series-3)", "cluster")}
      {k("", "var(--baseline-pt)", "route", { width: "7px", height: "7px" })}
      {k("diamond", "var(--series-2)", "OUTLIER session")}
      {k("tri", "var(--series-3)", "CLUSTER session")}
      {k("", "var(--series-4)", "PATTERN session")}
      {k("", "var(--series-5)", "CAMPAIGN session")}
      {k("", "var(--series-1)", "other session")}
      {k("line", "var(--series-3)", "cluster link")}
      {k("line", "var(--series-5)", "campaign link")}
    </div>
  );
}

export function hasWebGL2() {
  try { return !!document.createElement("canvas").getContext("webgl2"); } catch { return false; }
}

function colorOf(t, kind, type) {
  if (kind === "session") return { OUTLIER: t.s2, CLUSTER: t.s3, CAMPAIGN: t.s5, PATTERN: t.s4, normal: t.s1 }[type] || t.s1;
  return { client: t.text2, host: t.text, route: t.base, campaign: t.s5, cluster: t.s3 }[kind] || t.base;
}

function toGraphology(data, pos, t) {
  const g = new Graph({ type: "undirected", multi: false });
  const N = data.nodes.id.length;
  for (let i = 0; i < N; i++) {
    const kind = data.nodes.kind[i], type = data.nodes.type[i] || "normal";
    g.addNode(String(i), {
      x: pos[2 * i], y: pos[2 * i + 1], size: data.nodes.size[i], color: colorOf(t, kind, type),
      shape: kind === "session" ? TYPE_SHAPE[type] : SHAPE[kind] || "circle", label: data.nodes.label[i],
      showLabel: false, // set by placeLabels (collision-free, priority order)
      z: kind === "session" && type !== "normal" ? 4 : kind === "host" ? 3 : 1, kind, type, nid: data.nodes.id[i], sid: data.nodes.sid[i],
    });
  }
  // edge keys are the edge index, so the filter's edge mask maps onto sigma states directly
  for (let e = 0; e < data.edges.src.length; e++) {
    const a = String(data.edges.src[e]), b = String(data.edges.dst[e]);
    if (a === b || g.hasEdge(a, b)) continue;
    const k = data.edges.kind[e];
    g.addEdgeWithKey(String(e), a, b, { size: k === "cluster" || k === "campaign" ? 1.4 : 0.7, color: k === "cluster" ? t.s3 : k === "campaign" ? t.s5 : t.grid, kind: k });
  }
  return g;
}

const KIND_TEXT = { client: "Clients", session: "Sessions", route: "Routes", host: "Hosts", campaign: "Campaigns", cluster: "Clusters" };
const SCOPES = [["anomalies", "Flagged entities"], ["all", "All sessions"], ["entity", "One entity"], ["campaign", "One campaign"], ["cluster", "One cluster"]];
const CISA_TEXT = { any: "Any CISA hit", strong: CISA_STRENGTH_LABEL.strong, medium: CISA_STRENGTH_LABEL.medium, weak: CISA_STRENGTH_LABEL.weak,
  attributed: "Attributed", shared_egress: "Shared egress", claimed: "Claimed only" };
const LAYER_TEXT = { frontdoor: "Front Door", waf: "WAF", apim: "API Management", appservice: "App Service", other: "Other" };
const AI_HINT = "Confirmed only from host telemetry; a user-agent claim is never attribution.";
const BINS = 48;
const DEFAULT_VIEW = { mode: "hide", kinds: G_KINDS, depth: 0, isolated: false };
const utc = (t) => (Number.isFinite(t) ? `${new Date(t * 1000).toISOString().slice(0, 16).replace("T", " ")} UTC` : "");
const countOf = (pairs) => new Map(pairs || []);

/** The graph state a link or an earlier visit left (validated by parseHash), with defaults. */
export function initialGraphState(pref, window = null) {
  const p = pref || {};
  const scope = p.scope || "anomalies";
  const needsId = scope === "entity" || scope === "campaign" || scope === "cluster";
  const id = needsId ? validScopeId(scope, p.id) : null;
  return {
    scope: needsId && !id ? "anomalies" : scope, arg: id || "", filter: normFilter(clampTime(p.filter || {}, window)),
    view: { ...DEFAULT_VIEW, ...(p.view || {}) }, max: clampNodes(p.max || 5000), q: typeof p.q === "string" ? p.q : "",
  };
}

/** One checkbox group of a multi-value filter key: options [value, label, count, disabled reason]. */
function Checks({ legend, value = [], options, onChange, hint = null, testId }) {
  const set = new Set(value);
  return (
    <fieldset class="wp-gf-group" data-testid={testId}>
      <legend>{legend}</legend>
      {options.map(([v, label, n, why]) => (
        <label class="wp-check" key={v} title={why || undefined}>
          <input type="checkbox" checked={set.has(v)} disabled={!!why && !set.has(v)}
            onChange={(e) => { const next = new Set(set); if (e.currentTarget.checked) next.add(v); else next.delete(v); onChange([...next]); }} />
          {label}{n !== undefined && n !== null && <span class="wp-muted"> {fmtNum(n)}</span>}{why && <span class="wp-small wp-muted"> ({why})</span>}
        </label>))}
      {hint && <div class="wp-small wp-muted">{hint}</div>}
    </fieldset>
  );
}

/** A single-value filter key as a select with counts ("Any" clears it). */
function Pick({ label, value, pairs, onChange, name = (v) => v, testId, total = null }) {
  return (
    <label class="wp-check wp-gf-pick">{label}
      <select class="wp-input" value={value || ""} data-testid={testId} onChange={(e) => onChange(e.currentTarget.value || null)}>
        <option value="">Any</option>
        {value && !(pairs || []).some(([v]) => v === value) && <option value={value}>{name(value)}</option>}
        {(pairs || []).map(([v, n]) => <option value={v} key={v}>{name(v)} ({fmtNum(n)})</option>)}
      </select>
      {total !== null && total > (pairs || []).length && <span class="wp-small wp-muted">{fmtNum((pairs || []).length)} of {fmtNum(total)}</span>}
    </label>
  );
}

/** The Find combobox: up to 20 shown nodes whose label contains the text; Enter selects one. */
function FindBox({ data, vis, q, setQ, onPick }) {
  const [open, setOpen] = useState(false);
  const [active, setActive] = useState(0);
  const hits = useMemo(() => (data ? search(data, q, vis, 20) : []), [data, q, vis]);
  const id = "wp-graph-find-list";
  const pick = (h) => { if (h) { onPick(h.i); setOpen(false); } };
  return (
    <div class="wp-gf-find">
      <input class="wp-input" role="combobox" aria-label="Find a node" aria-autocomplete="list" aria-expanded={open && hits.length ? "true" : "false"}
        aria-controls={id} aria-activedescendant={open && hits[active] ? `${id}-${hits[active].i}` : undefined} value={q} placeholder="label contains" maxLength={64}
        data-testid="graph-find" onInput={(e) => { setQ(e.currentTarget.value); setOpen(true); setActive(0); }}
        onKeyDown={(e) => {
          if (e.key === "ArrowDown") { e.preventDefault(); setOpen(true); setActive((a) => Math.min(hits.length - 1, a + 1)); }
          else if (e.key === "ArrowUp") { e.preventDefault(); setActive((a) => Math.max(0, a - 1)); }
          else if (e.key === "Enter") { e.preventDefault(); pick(hits[active]); }
          else if (e.key === "Escape") { setOpen(false); }
        }} onBlur={() => setTimeout(() => setOpen(false), 150)} />
      {open && hits.length > 0 && <ul class="wp-gf-list" role="listbox" id={id} aria-label="Matching nodes">
        {hits.map((h, k) => <li role="option" id={`${id}-${h.i}`} key={h.i} aria-selected={k === active ? "true" : "false"}
          onMouseDown={(e) => { e.preventDefault(); pick(h); }}><span class="wp-muted">{h.kind}</span> <span class="wp-mono">{h.label}</span></li>)}
      </ul>}
      {q && !hits.length && <div class="wp-small wp-muted">No shown node matches.</div>}
    </div>
  );
}

/** The time strip (a 40 px brush chart) and its keyboard equivalent, From / To over the 48 bins. */
function TimeFilter({ time, filter, onRange, theme }) {
  const t0 = time?.from, t1 = time?.to;
  const ok = Number.isFinite(t0) && Number.isFinite(t1) && t1 >= t0;
  const w = ok ? Math.max(1, (t1 - t0) / BINS) : 1;
  // from / to are whole seconds at bin edges (floor and ceil), so a bin is read back by rounding
  const binOf = (t, dflt) => (typeof t === "number" && ok ? Math.max(0, Math.min(BINS - 1, Math.round((t - t0) / w))) : dflt);
  const a = binOf(filter.from, 0), b = typeof filter.to === "number" && ok ? Math.max(0, Math.min(BINS - 1, Math.round((filter.to - t0) / w) - 1)) : BINS - 1;
  const inst = useRef(null);
  const cb = useRef(null);
  cb.current = (i0, i1) => {
    const lo = Math.max(0, Math.min(i0, i1)), hi = Math.min(BINS - 1, Math.max(i0, i1));
    onRange(lo <= 0 ? null : Math.floor(t0 + lo * w), hi >= BINS - 1 ? null : Math.ceil(t0 + (hi + 1) * w));
  };
  const option = useMemo(() => (ok ? graphTimeOption({ bins: time.bins }) : null), [time, theme]);
  const paint = (c) => {
    if (!c) return;
    c.dispatchAction({ type: "takeGlobalCursor", key: "brush", brushOption: { brushType: "lineX", brushMode: "single" } });
    c.dispatchAction({ type: "brush", areas: a === 0 && b === BINS - 1 ? [] : [{ brushType: "lineX", xAxisIndex: 0, coordRange: [a, b] }] });
  };
  const onReady = useCallback((c) => {
    inst.current = c;
    if (!c) return;
    c.off("brushEnd");
    c.on("brushEnd", (ev) => {
      const area = ev?.areas?.[0];
      if (!area) { cb.current(0, BINS - 1); return; }
      const r = area.coordRange || [0, BINS - 1];
      cb.current(Math.round(r[0]), Math.round(r[1]));
    });
    paint(c);
  }, []);
  useEffect(() => { paint(inst.current); }, [a, b]);
  if (!ok) return <div class="wp-small wp-muted">No session times in this scope.</div>;
  const at = (i) => utc(t0 + i * w), end = (i) => utc(t0 + (i + 1) * w);
  return (
    <div class="wp-gf-time">
      <Chart option={option} height={40} onReady={onReady} label={`Session starts in ${BINS} bins from ${utc(t0)} to ${utc(t1)}; drag to choose a time range, or use From and To.`} testId="graph-time-strip" />
      <div class="wp-row">
        <label class="wp-check">From <input type="range" min="0" max={BINS - 1} step="1" value={a} aria-valuetext={at(a)} data-testid="graph-from"
          onInput={(e) => cb.current(Number(e.currentTarget.value), Math.max(Number(e.currentTarget.value), b))} /></label>
        <label class="wp-check">To <input type="range" min="0" max={BINS - 1} step="1" value={b} aria-valuetext={end(b)} data-testid="graph-to"
          onInput={(e) => cb.current(Math.min(a, Number(e.currentTarget.value)), Number(e.currentTarget.value))} /></label>
      </div>
      <div class="wp-small wp-muted" data-testid="graph-time-text">{at(a)} {"\u2013"} {end(b)}</div>
    </div>
  );
}

/** Export sizes: the longest side of the PNG, in pixels. */
export const IMAGE_SIZES = [["2k", 2560, "2560 px"], ["4k", 3840, "3840 px (4K)"], ["8k", 7680, "7680 px (8K)"]];

/** The pixel ratio for a long side, capped by what the GPU can draw (and never below 1). */
export function imageScale(w, h, long, maxPx) {
  const side = Math.max(1, w, h);
  return Math.max(1, Math.min(long / side, Math.max(1, maxPx) / side));
}

/**
 * The graph as drawn, at high resolution: a second sigma on a hidden container of the same size in
 * CSS pixels, built with the same options and a larger pixel ratio (sigma reads devicePixelRatio when
 * it is built and on resize), so nodes, links and labels keep their on-screen proportions with more
 * pixels. The camera and every node and link state (hidden, dimmed, highlighted) are copied; the
 * labels placed on screen are graph attributes and come along. The stage is read in the same task as
 * its render (the WebGL buffer is not preserved), onto a 2D canvas with the theme background and a
 * caption line. Nothing leaves the browser: the PNG is a local download.
 */
export async function graphImage(s, opts, { long = 3840, bg = "#ffffff", text = "#555555", caption = "" } = {}) {
  const { width, height } = s.getDimensions();
  if (!width || !height) throw new Error("the graph has no size");
  const gl0 = s.getWebGLContext();
  const dims = gl0.getParameter(gl0.MAX_VIEWPORT_DIMS);
  const maxPx = Math.min(gl0.getParameter(gl0.MAX_RENDERBUFFER_SIZE) || 4096, dims ? Math.min(dims[0], dims[1]) : 4096, 16384);
  const scale = imageScale(width, height, long, maxPx);
  const host = document.createElement("div");
  host.setAttribute("aria-hidden", "true");
  Object.assign(host.style, { position: "fixed", left: "-100000px", top: "0", width: `${width}px`, height: `${height}px`, pointerEvents: "none", visibility: "hidden" });
  document.body.appendChild(host);
  const own = Object.getOwnPropertyDescriptor(window, "devicePixelRatio");
  let s2 = null, out = null;
  try {
    // the larger ratio holds only while the copy is built and drawn (synchronous), not while the PNG encodes
    Object.defineProperty(window, "devicePixelRatio", { configurable: true, get: () => scale });
    s2 = new Sigma(s.getGraph(), host, { ...opts, settings: { ...(opts.settings || {}), hideEdgesOnMove: false } });
    s2.resize(true);
    s2.getCamera().setState(s.getCamera().getState());
    const g = s.getGraph(), groups = (keys, get) => {
      const by = new Map();
      for (const k of keys) { const st = get(k), sig = `${st.isHidden ? 1 : 0}${st.isDimmed ? 1 : 0}${st.isHighlighted ? 1 : 0}`; (by.get(sig) || by.set(sig, []).get(sig)).push(k); }
      return [...by].map(([sig, ks]) => [ks, { isHidden: sig[0] === "1", isDimmed: sig[1] === "1", isHighlighted: sig[2] === "1" }]);
    };
    for (const [ks, st] of groups(g.nodes(), (k) => s.getNodeState(k))) s2.setNodesState(ks, st);
    for (const [ks, st] of groups(g.edges(), (k) => s.getEdgeState(k))) s2.setEdgesState(ks, st);
    s2.refresh();
    s2.render();
    const stage = host.querySelector("canvas");
    if (!stage || !stage.width) throw new Error("the image could not be drawn");
    const W = stage.width, H = stage.height, pad = Math.round(10 * scale), fs = Math.round(11 * scale);
    const band = caption ? fs + 2 * pad : 0;
    out = document.createElement("canvas");
    out.width = W; out.height = H + band;
    const c = out.getContext("2d");
    c.fillStyle = bg; c.fillRect(0, 0, out.width, out.height);
    c.drawImage(stage, 0, 0, W, H);
    if (caption) {
      c.fillStyle = text; c.font = `${fs}px system-ui, -apple-system, "Segoe UI", sans-serif`; c.textBaseline = "middle";
      c.fillText(caption, pad, H + band / 2, W - 2 * pad);
    }
  } finally {
    if (own) Object.defineProperty(window, "devicePixelRatio", own); else delete window.devicePixelRatio;
    try { s2?.kill(); } catch { /* already gone */ }
    host.remove();
  }
  const blob = await new Promise((res, rej) => out.toBlob((b) => (b ? res(b) : rej(new Error("the browser could not encode the PNG"))), "image/png"));
  return { blob, width: out.width, height: out.height, scale };
}

export function GraphView() {
  const { api, run, render, runOp, focus, setFocus, openSession, openCampaign, toast, setTab, theme, investigate, openIpDrawer = null, showAl = false } = useContext(Ctx);
  const init = useMemo(() => initialGraphState(graphPref(), run?.window), []);
  const [scope, setScope] = useState(init.scope);
  const [arg, setArg] = useState(init.arg);
  const [maxNodes, setMaxNodes] = useState(init.max);
  const [filter, setFilter] = useState(init.filter);        // what the controls show
  const [applied, setApplied] = useState(init.filter);      // what the graph shows (text, slider and brush: 150 ms later)
  const [view, setView] = useState(init.view);
  const [q, setQ] = useState(init.q);
  const [panel, setPanel] = useState(false);
  const [table, setTable] = useState(() => forcedColors());
  const [tableTab, setTableTab] = useState("nodes");
  const [tableAll, setTableAll] = useState(false);
  const [data, setData] = useState(null);
  const [facets, setFacets] = useState(null);
  const [selected, setSelected] = useState(null);
  const [labelled, setLabelled] = useState(null);
  const [glError, setGlError] = useState(() => (hasWebGL2() ? null : "This browser has no WebGL2 (often a virtual desktop without a GPU)."));
  const container = useRef(null);
  const sigma = useRef(null);
  const optsRef = useRef(null);
  const [imgSize, setImgSize] = useState("4k");
  const [imgBusy, setImgBusy] = useState(false);
  const graphRef = useRef(null);
  const highlightRef = useRef(null);
  const applyRef = useRef(null);
  const debounce = useRef(0);
  const forced = useMemo(() => forcedColors(), []);
  const close = () => { setSelected(null); highlightRef.current?.(null); };
  useEffect(() => {
    if (!selected) return undefined;
    const onKey = (e) => { if (e.key === "Escape") close(); };
    document.addEventListener("keydown", onKey);
    return () => document.removeEventListener("keydown", onKey);
  }, [selected]);
  useEffect(() => () => clearTimeout(debounce.current), []);

  /** Change filter keys: selects apply now, text / slider / brush after 150 ms. */
  const patch = (p, { later = false } = {}) => {
    setFilter((f) => {
      const next = normFilter({ ...f, ...p });
      clearTimeout(debounce.current);
      if (later) debounce.current = setTimeout(() => setApplied(next), 150); else setApplied(next);
      return next;
    });
  };
  const clearFilters = () => { clearTimeout(debounce.current); setFilter({}); setApplied({}); };

  // an applied allow-list: suppressed anomalies stay out of the anomalies and all scopes unless
  // Show allow-listed is on, as on Anomalies and Threat IPs
  const scopeArgs = (sc, a) => ({ scope: sc, entity: sc === "entity" ? a : null, campaign: sc === "campaign" ? a : null, cluster: sc === "cluster" ? a : null,
    ...(run?.allowlist ? { allowlisted: showAl ? "show" : "hide" } : {}) });
  const draw = async (sc = scope, a = arg, { filtered = false } = {}) => {
    if ((sc === "entity" || sc === "campaign" || sc === "cluster") && !a) { toast("Enter an entity, campaign or cluster id first", "warn"); return; }
    try {
      const d = await runOp("graph", async () => {
        const args = { ...scopeArgs(sc, a), maxNodes, ...(filtered ? { filter: applied } : {}) };
        const g = await api.q("graph", args);
        const n = g.nodes.id.length;
        const pos = g.pos || (await render.op("layout", { n, src: g.edges.src, dst: g.edges.dst, size: Float32Array.from(g.nodes.size) })).pos;
        return { ...g, pos, layoutFiltered: filtered };
      });
      setSelected(null);
      setData(d);
      if (api.can("graphFacets")) api.q("graphFacets", scopeArgs(sc, a)).then(setFacets, () => setFacets(null));
    } catch { /* toast shown */ }
  };

  useEffect(() => {
    if (!run || !api.can("graph")) return;
    const f = focus.graph;
    if (f) {
      const sc = f.scope || "entity", a = f.entity || f.campaign || f.cluster || "";
      setScope(sc); setArg(a); draw(sc, a);
      setFocus((x) => ({ ...x, graph: null }));
    } else if (!data) draw();
  }, [run?.runId, focus.graph]);
  // Show allow-listed changed: draw the scope again (the open layout stays until then)
  const alSeen = useRef(showAl);
  useEffect(() => {
    if (alSeen.current === showAl) return;
    alSeen.current = showAl;
    if (run?.allowlist && data && (scope === "anomalies" || scope === "all")) draw(scope, arg, { filtered: !!data.layoutFiltered });
  }, [showAl]);

  // the hash (#graph?...): scope, filters and view options, written 300 ms after a change
  useEffect(() => {
    setGraphPref({ scope, id: arg, filter: applied, view, max: maxNodes, q });
    const tm = setTimeout(() => { try { history.replaceState(null, "", hashOf("graph", { tl: focus.tl })); } catch { /* sandboxed */ } }, 300);
    return () => clearTimeout(tm);
  }, [scope, arg, applied, view, maxNodes, q, focus.tl]);

  const index = useMemo(() => (data ? buildIndex(data) : null), [data]);
  const selIdx = selected !== null && selected !== undefined ? Number(selected) : null;
  const vis = useMemo(() => (data && index ? visible(index, data, applied, view, view.depth ? selIdx : null) : null),
    [data, index, applied, view, view.depth ? selIdx : null]);
  const deg = useMemo(() => (index && vis ? shownDegree(index, vis) : null), [index, vis]);
  const showCanvas = !glError && !table;

  useEffect(() => {
    if (!data || !container.current || !showCanvas) return undefined;
    const t = themeVars();
    const halo = t.dark ? "rgba(25,25,25,0.82)" : "rgba(255,255,255,0.82)";
    const g = toGraphology(data, data.pos, t);
    graphRef.current = g;
    let s;
    const off = (st) => st.isHidden || st.isDimmed;
    try {
      s = new Sigma(g, container.current, optsRef.current = {
        primitives: { nodes: { shapes: [sdfCircle(), sdfSquare(), sdfDiamond(), sdfTriangle()] } },
        styles: {
          nodes: {
            x: { attribute: "x" }, y: { attribute: "y" }, shape: { attribute: "shape", defaultValue: "circle" },
            // the app replaces sigma's default styles, so hiding is declared here (hidden nodes are not drawn or picked)
            visibility: (a, st) => (st.isHidden ? "hidden" : "visible"),
            size: (a, st) => (st.isHovered ? a.size * 1.35 : a.size),
            color: (a, st, gs) => (st.isDimmed || (gs.hasHighlighted && !st.isHighlighted) ? t.grid : a.color),
            zIndex: { attribute: "z", defaultValue: 0 }, label: { attribute: "label" }, labelPosition: { attribute: "labelPosition", defaultValue: "right" },
            labelColor: (a, st, gs) => (gs.hasHighlighted && !st.isHighlighted ? t.text2 : t.text), labelSize: 11,
            // only placeLabels (collision-free) and hover show labels; highlighting alone does not
            labelVisibility: (a, st) => (off(st) ? "hidden" : st.isHovered || a.showLabel ? "visible" : "hidden"),
            labelBackgroundColor: (a, st) => (!off(st) && (st.isHovered || a.showLabel) ? halo : "transparent"), labelBackgroundPadding: 2,
            backdropVisibility: (a, st) => (st.isHovered && !st.isHidden ? "visible" : "hidden"), backdropColor: t.surface,
            depth: (a, st) => (st.isHovered || st.isHighlighted ? "topNodes" : "nodes"), cursor: "pointer",
          },
          edges: {
            visibility: (a, st) => (st.isHidden ? "hidden" : "visible"),
            size: { attribute: "size", defaultValue: 1 },
            color: (a, st, gs) => (st.isDimmed || (gs.hasHighlighted && !st.isHighlighted) ? t.grid : a.color),
            depth: (a, st) => (st.isHighlighted ? "topEdges" : "edges"),
          },
        },
        settings: { gestureTarget: "graph", itemSizesReference: "screen", labelRenderedSizeThreshold: 0, hideEdgesOnMove: g.size > 8000, zIndex: true, stagePadding: 24 },
      });
    } catch (e) { setGlError(e.message || String(e)); return undefined; }
    sigma.current = s;
    // Labels are placed here, not by sigma's grid (which let them collide). Always-on labels are the
    // hosts, campaigns and clusters (session and client labels show on hover or select). In priority
    // order, each label tries right, left, above and below its node and is shown at the first spot
    // whose box, in screen pixels, clears every label already placed and every labelled node's glyph.
    // With a node selected, the candidates are the node and its neighbours (any kind, sessions
    // included), so the same placement caps how many neighbour labels show; the rest show on hover.
    // Nodes the filter hides or dims are never candidates.
    const PRIO = { host: 3, campaign: 2, cluster: 1 };
    const byPrio = (a, b) => b.p - a.p || b.s - a.s || (a.n < b.n ? -1 : 1);
    const entry = (n) => ({ n, p: PRIO[g.getNodeAttribute(n, "kind")] || 0, s: g.getNodeAttribute(n, "size") || 1 });
    const baseAll = g.nodes().filter((n) => g.getNodeAttribute(n, "label") && PRIO[g.getNodeAttribute(n, "kind")]).map(entry).sort(byPrio);
    let shownMask = null;
    const isShown = (n) => !shownMask || shownMask[Number(n)] === 1;
    let base = baseAll;
    let order = base, focusNode = null;
    let shown = new Map(), frame = 0;
    const placeLabels = () => {
      frame = 0;
      const cap = focusNode ? MAX_HIGHLIGHT_LABELS + 1 : 200;
      const { width, height } = s.getDimensions();
      const glyphs = order.map(({ n }) => {
        const a = g.getNodeAttributes(n), v = s.graphToViewport({ x: a.x, y: a.y }), r = (a.size || 3) + 2;
        return { n, v, r, box: { x0: v.x - r, x1: v.x + r, y0: v.y - r, y1: v.y + r } };
      });
      const boxes = [], next = new Map();
      const clearOfLabels = (b) => b.x0 >= 0 && b.x1 <= width && b.y0 >= 0 && b.y1 <= height && !boxes.some((o) => b.x0 < o.x1 && b.x1 > o.x0 && b.y0 < o.y1 && b.y1 > o.y0);
      const clear = (b, self) => b.x0 >= 0 && b.x1 <= width && b.y0 >= 0 && b.y1 <= height
        && !boxes.some((o) => b.x0 < o.x1 && b.x1 > o.x0 && b.y0 < o.y1 && b.y1 > o.y0)
        && !glyphs.some((o) => o.n !== self && b.x0 < o.box.x1 && b.x1 > o.box.x0 && b.y0 < o.box.y1 && b.y1 > o.box.y0);
      for (const { n, v, r } of glyphs) {
        if (next.size >= cap) break;
        const w = 6.6 * String(g.getNodeAttribute(n, "label")).length + 4, h = 14;
        const spots = [
          ["right", { x0: v.x + r, x1: v.x + r + w, y0: v.y - h / 2, y1: v.y + h / 2 }],
          ["left", { x0: v.x - r - w, x1: v.x - r, y0: v.y - h / 2, y1: v.y + h / 2 }],
          ["above", { x0: v.x - w / 2, x1: v.x + w / 2, y0: v.y - r - h, y1: v.y - r }],
          ["below", { x0: v.x - w / 2, x1: v.x + w / 2, y0: v.y + r, y1: v.y + r + h }],
        ];
        // the selected node's own label only has to stay clear of other labels and the canvas edge
        const hitSpot = spots.find(([, b]) => clear(b, n)) || (n === focusNode ? spots.find(([, b]) => clearOfLabels(b)) || spots[0] : null);
        if (!hitSpot) continue;
        boxes.push(hitSpot[1]);
        next.set(n, hitSpot[0]);
      }
      for (const n of new Set([...shown.keys(), ...next.keys()])) {
        if (shown.get(n) === next.get(n)) continue;
        g.mergeNodeAttributes(n, { showLabel: next.has(n), labelPosition: next.get(n) || "right" });
      }
      shown = next;
      if (focusNode) setLabelled(next.size);
    };
    const schedule = () => { if (!frame) frame = requestAnimationFrame(placeLabels); };
    s.getCamera().on("updated", schedule);
    schedule();
    const neighboursOf = (node) => g.neighbors(node).filter(isShown);
    const highlight = (node) => {
      s.setNodesState(g.nodes(), { isHighlighted: false });
      s.setEdgesState(g.edges(), { isHighlighted: false });
      if (node) {
        s.setNodesState([node, ...neighboursOf(node)], { isHighlighted: true });
        s.setEdgesState(g.edges(node).filter((e) => isShown(g.source(e)) && isShown(g.target(e))), { isHighlighted: true });
      }
      s.setGraphState({ hasHighlighted: !!node });
      focusNode = node || null;
      order = node ? [{ ...entry(node), p: 99 }, ...neighboursOf(node).filter((n) => g.getNodeAttribute(n, "label")).map(entry).sort(byPrio)] : base;
      if (!node) setLabelled(null);
      schedule();
    };
    highlightRef.current = highlight;
    // the filter: isHidden (mode hide) or isDimmed (mode dim) states; no attribute writes, no relayout
    applyRef.current = (v, mode) => {
      const hide = [], show = [], dim = [], undim = [];
      g.forEachNode((n) => {
        const on = !v || v.nodes[Number(n)] === 1;
        if (on) { show.push(n); undim.push(n); } else if (mode === "dim") { show.push(n); dim.push(n); } else { hide.push(n); undim.push(n); }
      });
      s.setNodesState(hide, { isHidden: true }); s.setNodesState(show, { isHidden: false });
      s.setNodesState(dim, { isDimmed: true }); s.setNodesState(undim, { isDimmed: false });
      const eh = [], es = [], ed = [], eu = [];
      g.forEachEdge((e) => {
        const on = !v || v.edges[Number(e)] === 1;
        if (on) { es.push(e); eu.push(e); } else if (mode === "dim") { es.push(e); ed.push(e); } else { eh.push(e); eu.push(e); }
      });
      s.setEdgesState(eh, { isHidden: true }); s.setEdgesState(es, { isHidden: false });
      s.setEdgesState(ed, { isDimmed: true }); s.setEdgesState(eu, { isDimmed: false });
      shownMask = v ? v.nodes : null;
      base = baseAll.filter((x) => isShown(x.n));
      highlight(focusNode && isShown(focusNode) ? focusNode : null);
    };
    s.on("clickNode", ({ node }) => { setSelected(node); highlight(node); });
    s.on("doubleClickNode", ({ node }) => { const sid = g.getNodeAttribute(node, "sid"); if (sid) openSession(sid); });
    s.on("clickStage", () => { setSelected(null); highlight(null); });
    return () => {
      if (frame) cancelAnimationFrame(frame);
      s.getCamera().removeListener?.("updated", schedule);
      s.kill(); sigma.current = null; highlightRef.current = null; applyRef.current = null;
    };
  }, [data, theme, glError, showCanvas]);

  useEffect(() => { applyRef.current?.(vis, view.mode); }, [vis, view.mode, data, theme, showCanvas]);

  /** Select a node (Find, the Table view): highlight it and centre the camera on it. */
  const selectNode = (i) => {
    const key = String(i);
    setSelected(key);
    const s = sigma.current;
    if (!s || !graphRef.current?.hasNode(key)) return;
    highlightRef.current?.(key);
    const d = s.getNodeDisplayData(key);
    if (!d) return;
    const cam = s.getCamera();
    const to = { x: d.x, y: d.y, ratio: Math.min(cam.getState().ratio, 0.5) };
    if (reducedMotion()) cam.setState(to); else cam.animate(to, { duration: 400 });
  };

  const fc = facets;
  const cold = !!fc?.cold || run?.target?.baseline === "none";
  const n = activeCount(filter);
  const status = data && vis ? statusText(vis.counts, { dropped: data.dropped, maxNodes: data.maxNodes ?? maxNodes, mode: view.mode, fmt: fmtNum }) : "";
  const nodeTable = useMemo(() => (data && (table || glError) ? nodeRows(data, vis, deg, { all: tableAll, mode: view.mode }) : null), [data, vis, deg, tableAll, view.mode, table, glError]);
  const linkTable = useMemo(() => (data && (table || glError) ? linkRows(data, tableAll ? null : vis) : null), [data, vis, tableAll, table, glError]);
  const csv = () => {
    const cols = tableTab === "nodes" ? NODE_COLS : LINK_COLS, rows = tableTab === "nodes" ? nodeTable : linkTable;
    const text = [cols.map(([, h]) => csvCell(h)).join(","), ...(rows || []).map((r) => cols.map(([k]) => csvCell(r[k])).join(","))].join("\r\n");
    const safe = String(run?.runId || "run").replace(/[^A-Za-z0-9._-]/g, "") || "run";
    download(exportName(`${safe}.graph-${tableTab}.csv`, run?.sampling), `${text}\r\n`, "text/csv");
  };

  const png = async () => {
    if (!sigma.current || !optsRef.current || imgBusy) return;
    setImgBusy(true);
    try {
      const long = IMAGE_SIZES.find(([k]) => k === imgSize)?.[1] ?? 3840;
      const t = themeVars();
      const caption = `webprint \u00b7 ${run?.label || run?.runId || "run"} \u00b7 ${status} \u00b7 exported ${new Date().toISOString().slice(0, 16).replace("T", " ")} UTC`;
      const { blob, width, height } = await graphImage(sigma.current, optsRef.current, { long, bg: t.surface || (t.dark ? "#191919" : "#ffffff"), text: t.text2 || "#555", caption });
      const safe = String(run?.runId || "run").replace(/[^A-Za-z0-9._-]/g, "") || "run";
      download(exportName(`${safe}.graph-${width}x${height}.png`, run?.sampling), blob, "image/png");
      toast(`Graph image saved (${fmtNum(width)} \u00d7 ${fmtNum(height)} px)`);
    } catch (e) { toast(`Graph image: ${e.message || e}`, "error"); } finally { setImgBusy(false); }
  };

  if (!run) return <NoRun setTab={setTab} what="The graph" />;
  if (!api.can("graph")) return <Empty title="The graph is not available">The browser engine does not serve the graph for this run yet.</Empty>;
  const g = graphRef.current;
  const selN = selIdx !== null && data && selIdx >= 0 && selIdx < data.nodes.id.length ? selIdx : null;
  const sel = selN !== null ? { label: data.nodes.label[selN], nid: data.nodes.id[selN], kind: data.nodes.kind[selN], type: data.nodes.type[selN] || "normal", sid: data.nodes.sid[selN] } : null;
  // an allow-listed client (clientFacts IPF bits): its badge in the details
  const selIpf = selN !== null && sel.kind === "client" && data.attrs?.ipf ? data.attrs.ipf[selN] : 0;
  const selAl = selIpf & IPF.al_conflict ? "conflict" : selIpf & IPF.allowlisted ? "suppressed" : null;
  const selDeg = selN !== null && index ? index.ptr[selN + 1] - index.ptr[selN] : 0;
  // a node the filter or the kind toggles hide is not drawn again through "Show only its neighbours"
  const selShown = selN !== null && (!vis || !!vis.nodes[selN]);
  // the address of a client node, or of a session node's client (the table finds it through the index)
  const ipOfLabel = (l) => (typeof l === "string" && l.startsWith("ip:") ? strictIp(l.slice(3).split("|", 1)[0]) : null);
  const selIp = sel && openIpDrawer && api.can("ipTimeline") ? (g && showCanvas ? nodeAddress(g, selected)
    : sel.kind === "client" ? ipOfLabel(sel.label) : sel.kind === "session" && index && index.own[selN] >= 0 ? ipOfLabel(data.nodes.label[index.own[selN]]) : null) : null;
  const counts = data ? data.nodes.kind.reduce((m, k) => { m[k] = (m[k] || 0) + 1; return m; }, {}) : {};
  const opt = (pairs, names, vals, extra = {}) => { const c = countOf(pairs); return vals.map((v) => [v, names[v] || humanize(v), c.get(v) || 0, extra[v] || null]); };
  const kindsOn = new Set(view.kinds || G_KINDS);
  const setKinds = (k, on) => { const next = G_KINDS.filter((x) => (x === k ? on : kindsOn.has(x))); setView((v) => ({ ...v, kinds: next })); };
  const isPreset = (k) => Object.entries(PRESETS[k]).every(([key, vals]) => vals.every((x) => (filter[key] || []).includes(x)));
  const togglePreset = (k) => {
    const on = isPreset(k);
    const p = {};
    for (const [key, vals] of Object.entries(PRESETS[k])) p[key] = on ? (filter[key] || []).filter((x) => !vals.includes(x)) : [...new Set([...(filter[key] || []), ...vals])];
    patch(p);
  };
  const details = sel && (
    <div class={showCanvas ? "wp-graph-info" : "wp-graph-info static"} role="region" aria-label="Node details" data-testid="graph-node-info">
      <div class="wp-card-head"><b class="wp-mono" style={{ wordBreak: "break-all" }}>{sel.label || sel.nid}</b><button class="wp-iconbtn" type="button" onClick={close} aria-label="Close">{"\u2715"}</button></div>
      <dl class="wp-kv" style={{ marginTop: "6px" }}><dt>Kind</dt><dd>{sel.kind}{sel.kind === "session" ? ` (${sel.type})` : ""}</dd><dt>Links</dt><dd>{fmtNum(selDeg)}{deg && deg[selN] !== selDeg ? ` (${fmtNum(deg[selN])} shown)` : ""}</dd>
        {sel.label && sel.label !== sel.nid && <><dt>Id</dt><dd class="wp-mono wp-small" style={{ wordBreak: "break-all" }}>{sel.nid}</dd></>}
        {selAl && <><dt>Allow-list</dt><dd data-testid="graph-node-al"><AllowlistBadge mark={selAl} /></dd></>}</dl>
      {showCanvas && labelled !== null && selDeg + 1 > labelled && <div class="wp-small wp-muted" style={{ margin: "4px 0" }}>{fmtNum(labelled)} of {fmtNum(selDeg + 1)} labels shown; hover a node for the rest.</div>}
      <div class="wp-row" style={{ marginTop: "6px" }}>
        {sel.sid && <button class="wp-btn sm primary" type="button" onClick={() => openSession(sel.sid)}>Open session</button>}
        {selIp && <button class="wp-btn sm" type="button" data-testid="graph-timelapse" aria-label={`Time lapse of ${selIp}`} onClick={(e) => openIpDrawer(selIp, e.currentTarget)}>Time lapse</button>}
        <button class="wp-btn sm" type="button" data-testid="graph-only-neighbours" disabled={!selShown}
          title={selShown ? undefined : "The filter or the node kinds hide this node"} onClick={() => setView((v) => ({ ...v, depth: v.depth || 1 }))}>Show only its neighbours</button>
        {sel.kind === "campaign" && <>
          <button class="wp-btn sm primary" type="button" onClick={() => openCampaign(sel.label)}>Open campaign</button>
          <button class="wp-btn sm" type="button" onClick={() => { setScope("campaign"); setArg(sel.label); draw("campaign", sel.label); }}>Graph this campaign</button></>}
        {sel.kind === "cluster" && <button class="wp-btn sm" type="button" onClick={() => { setScope("cluster"); setArg(sel.label); draw("cluster", sel.label); }}>Graph this cluster</button>}
        {sel.kind === "client" && <>
          <button class="wp-btn sm" type="button" onClick={() => { setScope("entity"); setArg(sel.label); draw("entity", sel.label); }}>Graph this entity</button>
          <button class="wp-btn sm" type="button" onClick={() => { setFocus((f) => ({ ...f, filter: { text: sel.label } })); setTab("anomalies"); }}>Show its anomalies</button>
          <button class="wp-btn sm" type="button" data-testid="investigate" onClick={() => investigate(investigateQuery(sel.label))}>Investigate</button></>}
      </div>
    </div>
  );
  return (
    <Card title="Graph" sub="Clients own sessions; sessions reach routes on hosts and join their campaign and cluster. Squares are clients, hosts, campaigns and clusters (by colour); a session's shape is its type. Click a node to trace it (Esc clears), double-click a session to open it.">
      <div class="wp-row wp-gf-bar" style={{ marginBottom: "8px" }}>
        <Seg value={scope} label="Scope" options={SCOPES}
          onChange={(v) => { setScope(v); if (v === "anomalies" || v === "all") draw(v, ""); }} />
        {(scope === "entity" || scope === "campaign" || scope === "cluster") && <form class="wp-row" onSubmit={(e) => { e.preventDefault(); draw(scope, arg.trim()); }}>
          <input class="wp-input" value={arg} onInput={(e) => setArg(e.target.value)} placeholder={scope === "entity" ? "ip:<address> or user:<name>" : scope === "campaign" ? "K0001" : "C1"} aria-label="Scope id" />
          <button class="wp-btn sm" type="submit">Draw</button></form>}
        <button class="wp-btn sm" type="button" aria-expanded={panel ? "true" : "false"} aria-controls="wp-graph-filters" data-testid="graph-filters-toggle"
          onClick={() => setPanel((x) => !x)}>Filters ({n} active)</button>
        <Seg value={table || glError ? "table" : "graph"} label="Show as" options={glError ? [["table", "Table"]] : [["graph", "Graph"], ["table", "Table"]]} onChange={(v) => setTable(v === "table")} />
        <button class="wp-btn sm" type="button" onClick={() => draw(scope, arg, { filtered: !!data?.layoutFiltered })}>Redraw</button>
        <button class="wp-btn sm" type="button" disabled={!sigma.current || !showCanvas} onClick={() => { const cam = sigma.current?.getCamera(); if (cam) cam.reset(reducedMotion() ? { duration: 0 } : { duration: 400 }); }}>Fit</button>
        <span class="wp-row" style={{ gap: "4px", margin: 0 }}>
          <select class="wp-input" aria-label="Image size (longest side)" data-testid="graph-png-size" value={imgSize} onChange={(e) => setImgSize(e.currentTarget.value)}>
            {IMAGE_SIZES.map(([k, , label]) => <option key={k} value={k}>{label}</option>)}</select>
          <button class="wp-btn sm" type="button" data-testid="graph-png" disabled={!data || !showCanvas || imgBusy}
            title={showCanvas ? "Save the graph as drawn (camera, filters, labels) as a high-resolution PNG" : "Switch to Graph to save an image"} onClick={png}>{imgBusy ? "Saving\u2026" : "Save image (PNG)"}</button>
        </span>
        <label class="wp-check">max nodes <input class="wp-input" type="number" min={MAX_NODES_MIN} max={VIEW_CAPS.graphNodes} step="100" value={maxNodes} style={{ width: "86px" }}
          data-testid="graph-max" onChange={(e) => setMaxNodes(clampNodes(e.currentTarget.value))} /></label>
      </div>
      <div class="wp-row wp-gf-presets" role="group" aria-label="Filter presets">
        <button class="wp-btn sm" type="button" aria-pressed={isPreset("malicious") ? "true" : "false"} data-testid="graph-preset-malicious" onClick={() => togglePreset("malicious")}>Likely malicious</button>
        {fc?.hasCisa && <button class="wp-btn sm" type="button" aria-pressed={isPreset("cisa") ? "true" : "false"} data-testid="graph-preset-cisa" onClick={() => togglePreset("cisa")}>CISA</button>}
        <button class="wp-btn sm" type="button" aria-pressed={isPreset("confirmed") ? "true" : "false"} data-testid="graph-preset-confirmed" onClick={() => togglePreset("confirmed")}>Confirmed outcome</button>
        <Pick label="Campaign" value={filter.campaign} pairs={fc?.campaigns} onChange={(v) => patch({ campaign: v })} testId="graph-preset-campaign" />
        <Pick label="Resource" value={filter.resource} pairs={fc?.resources} total={fc?.resources_total ?? null} onChange={(v) => patch({ resource: v })} testId="graph-preset-resource" />
        <button class="wp-btn sm" type="button" disabled={!n} data-testid="graph-clear" onClick={clearFilters}>Clear filters</button>
        {data && n > 0 && <button class="wp-btn sm" type="button" data-testid="graph-layout-filtered" onClick={() => draw(scope, arg, { filtered: true })}>Lay out filtered set</button>}
        {data?.layoutFiltered && <button class="wp-btn sm" type="button" onClick={() => draw(scope, arg)}>Lay out whole scope</button>}
      </div>
      {panel && <div class="wp-gf-panel" id="wp-graph-filters" data-testid="graph-filter-panel">
        <fieldset class="wp-gf-section"><legend>Sessions</legend>
          <Checks legend="Verdict" value={filter.verdict} options={opt(fc?.verdicts, VERDICT_LABEL, G_VERDICTS)} onChange={(v) => patch({ verdict: v })} testId="graph-f-verdict" />
          <label class="wp-check">Min risk <input type="range" min="0" max={RISK_MAX} step="1" value={filter.minRisk || 0} aria-valuetext={`${filter.minRisk || 0} or more`}
            data-testid="graph-f-risk" onInput={(e) => patch({ minRisk: Number(e.currentTarget.value) }, { later: true })} /> <span class="wp-small">{filter.minRisk || 0}</span></label>
          <Checks legend="Type" value={filter.type} options={opt(fc?.types, TYPE_LABEL, G_TYPES, cold ? { OUTLIER: "not available without a baseline", CLUSTER: "not available without a baseline" } : {})} onChange={(v) => patch({ type: v })} />
          <Checks legend="Attack tier" value={filter.tier} options={[...opt(fc?.tiers, TIER_LABEL, [...G_TIERS].reverse()), ["ge_medium", "Medium or higher", null, null]]} onChange={(v) => patch({ tier: v })} />
          <Checks legend="Execution" value={filter.exec} options={opt(fc?.exec, EXEC_SHORT, G_EXEC)} onChange={(v) => patch({ exec: v })} />
          <Checks legend="Outcome" value={filter.outcome} options={opt(fc?.outcomes, { ...OUTCOME_LABEL, none: "None" }, [...G_OUTCOMES, "none"])} onChange={(v) => patch({ outcome: v })} testId="graph-f-outcome" />
          <Checks legend="AI" value={filter.ai} options={opt(fc?.ai, AI_LABEL, G_AI)} onChange={(v) => patch({ ai: v })} hint={AI_HINT} />
          {fc?.hasCisa && <Checks legend="CISA" value={filter.cisa} options={opt(fc?.cisa, CISA_TEXT, G_CISA)} onChange={(v) => patch({ cisa: v })} />}
          <Pick label="Pattern" value={filter.pattern} pairs={fc?.patterns} name={(v) => patternInfo(v).name || v} onChange={(v) => patch({ pattern: v })} />
          <Pick label="Signal" value={filter.signal} pairs={fc?.signals} name={sigLabel} onChange={(v) => patch({ signal: v })} />
          <Pick label="Cluster" value={filter.cluster} pairs={fc?.clusters} onChange={(v) => patch({ cluster: v })} />
        </fieldset>
        <fieldset class="wp-gf-section"><legend>Addresses</legend>
          <Checks legend="Seen before" value={filter.baseline} options={opt(fc?.baseline, BASELINE_LABEL, G_BASELINE, fc && !fc.compared ? Object.fromEntries(G_BASELINE.map((b) => [b, "not compared (run without a baseline)"])) : {})} onChange={(v) => patch({ baseline: v })} />
          {fc?.hasContext && fc.esOptions?.length > 0 && <Checks legend="Splunk context" value={filter.es}
            options={fc.esOptions.filter(([k]) => k !== "any").map(([k, label, why]) => [k, label, countOf(fc.es).get(k) || 0, why])} onChange={(v) => patch({ es: v })} />}
          <Pick label="Resource" value={filter.resource} pairs={fc?.resources} total={fc?.resources_total ?? null} onChange={(v) => patch({ resource: v })} />
          {fc?.layers?.length > 0 && <Checks legend="Layer" value={filter.layer} options={fc.layers.map(([l, c]) => [l, LAYER_TEXT[l] || humanize(l), c, null])} onChange={(v) => patch({ layer: v })} />}
          <Checks legend="Entity kind" value={filter.kind} options={(fc?.kinds || []).map(([k, c]) => [k, KIND_LABEL[k] || k, c, null])} onChange={(v) => patch({ kind: v })} />
        </fieldset>
        <fieldset class="wp-gf-section"><legend>Time</legend>
          <TimeFilter time={fc?.time} filter={filter} theme={theme} onRange={(from, to) => patch({ from, to }, { later: true })} />
        </fieldset>
        <fieldset class="wp-gf-section"><legend>Find</legend>
          <FindBox data={data} vis={vis} q={q} setQ={setQ} onPick={(i) => { if (!showCanvas) setSelected(String(i)); else selectNode(i); }} />
        </fieldset>
        <fieldset class="wp-gf-section"><legend>View</legend>
          <Seg value={view.mode} label="Filtered-out nodes" options={[["hide", "Hide"], ["dim", "Dim"]]} onChange={(m) => setView((v) => ({ ...v, mode: m }))} />
          <fieldset class="wp-gf-group"><legend>Kinds</legend>
            {G_KINDS.map((k) => <label class="wp-check" key={k}><input type="checkbox" checked={kindsOn.has(k)} onChange={(e) => setKinds(k, e.currentTarget.checked)} />{KIND_TEXT[k]}</label>)}
          </fieldset>
          <label class="wp-check">Neighbours <select class="wp-input" value={String(view.depth || 0)} disabled={selN === null && !view.depth} data-testid="graph-depth"
            onChange={(e) => setView((v) => ({ ...v, depth: Number(e.currentTarget.value) }))}>
            <option value="0">Off</option><option value="1">1</option><option value="2">2</option><option value="3">3</option></select></label>
          {selN === null && <span class="wp-small wp-muted">Select a node first.</span>}
          <label class="wp-check"><input type="checkbox" checked={!!view.isolated} data-testid="graph-isolated" onChange={(e) => setView((v) => ({ ...v, isolated: e.currentTarget.checked }))} />Hide isolated nodes</label>
        </fieldset>
      </div>}
      <p class="wp-small wp-gf-status" role="status" aria-live="polite" data-testid="graph-status">{status}</p>
      {run?.allowlist && data?.allowlist && <div class="wp-row wp-small" style={{ margin: "0 0 6px" }} data-testid="graph-al">
        <span class={showAl ? "" : "wp-muted"}>{showAl ? "Allow-listed anomalies are drawn." : data.allowlist.hidden > 0
          ? `${fmtNum(data.allowlist.hidden)} allow-listed ${data.allowlist.hidden === 1 ? "anomaly is" : "anomalies are"} not drawn (on the IP allow-list, no conflict).`
          : "No allow-listed anomaly is hidden in this scope."}</span>
        <AllowlistToggle n={run.allowlist.suppressed?.anomalies || 0} /></div>}
      {cold && data && scope === "anomalies" && (data.matched ?? data.sessions) < 20 && <div class="wp-small wp-muted" data-testid="graph-suggest-all">
        Few sessions are flagged without a baseline. <button class="wp-link" type="button" onClick={() => { setScope("all"); draw("all", ""); }}>Show all sessions</button></div>}
      {glError && <div class="wp-banner info">{glError} The graph is shown as a table instead.</div>}
      {forced && table && !glError && <div class="wp-banner info" data-testid="graph-forced">Forced colours are on, so the graph opens as a table. Choose Graph above to see the canvas.</div>}
      {(table || glError) ? <div data-testid="graph-table" key="table">
        <div class="wp-row" style={{ margin: "6px 0" }}>
          <Seg value={tableTab} label="Table" options={[["nodes", "Nodes"], ["links", "Links"]]} onChange={setTableTab} />
          <label class="wp-check"><input type="checkbox" checked={tableAll} onChange={(e) => setTableAll(e.currentTarget.checked)} />List every drawn {tableTab === "nodes" ? "node" : "link"}, not only shown ones</label>
          <button class="wp-btn sm" type="button" data-testid="graph-csv" disabled={!data} onClick={csv}>Download CSV</button>
        </div>
        {details}
        {tableTab === "nodes" && nodeTable && <VirtualTable rows={nodeTable} rowKey={(r) => r.key} height={480} label="Graph nodes" selectedKey={selected}
          onRowClick={(r) => { if (r.kind === "session" && r.sid && selected === r.key) openSession(r.sid); else setSelected(r.key); }} columns={[
            { key: "kind", label: "Kind", width: 80 }, { key: "label", label: "Label", width: 280, render: (r) => <span class="wp-mono">{r.label}</span> },
            { key: "type", label: "Type", width: 90 }, { key: "verdict", label: "Verdict", width: 120 }, { key: "risk", label: "Risk", width: 60, render: (r) => (r.risk === null ? "" : r.risk) },
            { key: "start", label: "Start (UTC)", width: 170 }, { key: "links", label: "Links", width: 60 }, { key: "shown", label: "Shown", width: 80 }]} />}
        {tableTab === "links" && linkTable && <VirtualTable rows={linkTable} rowKey={(r) => r.k} height={480} label="Graph links" onRowClick={(r) => r.sid && openSession(r.sid)} columns={[
          { key: "a", label: "From", width: 300, render: (r) => <span class="wp-mono">{r.a}</span> }, { key: "ak", label: "Kind", width: 80 },
          { key: "kind", label: "Link", width: 90 }, { key: "b", label: "To", width: 300, render: (r) => <span class="wp-mono">{r.b}</span> }, { key: "bk", label: "Kind", width: 80 }]} />}
      </div> : <div class="wp-graph" ref={container} key="canvas" data-testid="graph" role="img" tabIndex={0}
        aria-label={data ? canvasLabel(data.nodes.id.length, data.edges.src.length, fmtNum) : "Graph (laying out)"}>{!data && <div class="wp-empty">Laying out{"\u2026"}</div>}
        {details}
      </div>}
      {showCanvas && data && <GraphLegend />}
      {data && data.dropped > 0 && <div class="wp-small" data-testid="graph-capped" style={{ marginTop: "8px" }}>{fmtNum(data.sessions)} of {fmtNum(data.sessions + data.dropped)} sessions shown (at most {fmtNum(data.maxNodes ?? maxNodes)} nodes{(data.maxNodes ?? maxNodes) >= VIEW_CAPS.graphNodes ? ", the most one graph draws in this tab" : ""}); narrow the scope to an entity, a campaign or a cluster to see the rest.</div>}
      {data && <div class="wp-small wp-muted" style={{ marginTop: "8px" }} data-testid="graph-footer">{Object.entries(counts).map(([k, c]) => `${fmtNum(c)} ${k}${c === 1 ? "" : "s"}`).join(" \u00b7 ")} {"\u00b7"} {fmtNum(data.edges.src.length)} links {"\u00b7"} layout: ForceAtlas2 + noverlap in the render worker {"\u00b7"} {data.layoutFiltered ? "Layout of the filtered set" : "Layout of the whole scope; filters hide nodes without moving the rest"}</div>}
    </Card>
  );
}
