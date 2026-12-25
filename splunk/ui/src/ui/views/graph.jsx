// Graph (DESIGN.md 13.5): sigma (WebGL) graph of client → session → route → host, session →
// campaign and cluster, with shapes per anomaly type. ForceAtlas2 and noverlap run in the render
// worker. Without WebGL2 (GPU-less VDI) the view shows an adjacency table and says why.
import { useContext, useEffect, useMemo, useRef, useState } from "preact/hooks";
import Graph from "graphology";
import Sigma from "sigma";
import { sdfCircle, sdfDiamond, sdfTriangle, sdfSquare } from "sigma/rendering";
import { Ctx, NoRun } from "../app.jsx";
import { Card, Seg, Empty } from "../components/basic.jsx";
import { VirtualTable } from "../components/VirtualTable.jsx";
import { themeVars } from "../charts.jsx";
import { fmtNum } from "../format.js";
import { investigateQuery } from "../model/lookup.js";
import { VIEW_CAPS } from "../model/report.js";
import { strictIp } from "../model/timeline.js";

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
  for (let e = 0; e < data.edges.src.length; e++) {
    const a = String(data.edges.src[e]), b = String(data.edges.dst[e]);
    if (a === b || g.hasEdge(a, b)) continue;
    const k = data.edges.kind[e];
    g.addEdge(a, b, { size: k === "cluster" || k === "campaign" ? 1.4 : 0.7, color: k === "cluster" ? t.s3 : k === "campaign" ? t.s5 : t.grid, kind: k });
  }
  return g;
}

export function GraphView() {
  const { api, run, render, runOp, focus, setFocus, openSession, openCampaign, toast, setTab, theme, investigate, openIpDrawer = null } = useContext(Ctx);
  const [scope, setScope] = useState("anomalies");
  const [arg, setArg] = useState("");
  const [maxNodes, setMaxNodes] = useState(5000);
  const [data, setData] = useState(null);
  const [selected, setSelected] = useState(null);
  const [labelled, setLabelled] = useState(null);
  const [glError, setGlError] = useState(() => (hasWebGL2() ? null : "This browser has no WebGL2 (often a virtual desktop without a GPU)."));
  const container = useRef(null);
  const sigma = useRef(null);
  const graphRef = useRef(null);
  const highlightRef = useRef(null);
  const close = () => { setSelected(null); highlightRef.current?.(null); };
  useEffect(() => {
    if (!selected) return undefined;
    const onKey = (e) => { if (e.key === "Escape") close(); };
    document.addEventListener("keydown", onKey);
    return () => document.removeEventListener("keydown", onKey);
  }, [selected]);

  const draw = async (sc = scope, a = arg) => {
    if (sc !== "anomalies" && !a) { toast("Enter an entity, campaign or cluster id first", "warn"); return; }
    try {
      const d = await runOp("graph", async () => {
        const args = { scope: sc, maxNodes, entity: sc === "entity" ? a : null, campaign: sc === "campaign" ? a : null, cluster: sc === "cluster" ? a : null };
        const g = await api.q("graph", args);
        const n = g.nodes.id.length;
        const pos = g.pos || (await render.op("layout", { n, src: g.edges.src, dst: g.edges.dst, size: Float32Array.from(g.nodes.size) })).pos;
        return { ...g, pos };
      });
      setSelected(null);
      setData(d);
      if (d.dropped) toast(`Showing ${fmtNum(d.nodes.id.length)} nodes; ${fmtNum(d.dropped)} sessions were left out (raise the limit or narrow the scope)`, "warn");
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

  useEffect(() => {
    if (!data || !container.current || glError) return undefined;
    const t = themeVars();
    const halo = t.dark ? "rgba(25,25,25,0.82)" : "rgba(255,255,255,0.82)";
    const g = toGraphology(data, data.pos, t);
    graphRef.current = g;
    let s;
    try {
      s = new Sigma(g, container.current, {
        primitives: { nodes: { shapes: [sdfCircle(), sdfSquare(), sdfDiamond(), sdfTriangle()] } },
        styles: {
          nodes: {
            x: { attribute: "x" }, y: { attribute: "y" }, shape: { attribute: "shape", defaultValue: "circle" },
            size: (a, st) => (st.isHovered ? a.size * 1.35 : a.size),
            color: (a, st, gs) => (gs.hasHighlighted && !st.isHighlighted ? t.grid : a.color),
            zIndex: { attribute: "z", defaultValue: 0 }, label: { attribute: "label" }, labelPosition: { attribute: "labelPosition", defaultValue: "right" },
            labelColor: (a, st, gs) => (gs.hasHighlighted && !st.isHighlighted ? t.text2 : t.text), labelSize: 11,
            // only placeLabels (collision-free) and hover show labels; highlighting alone does not
            labelVisibility: (a, st) => (st.isHovered || a.showLabel ? "visible" : "hidden"),
            labelBackgroundColor: (a, st) => (st.isHovered || a.showLabel ? halo : "transparent"), labelBackgroundPadding: 2,
            backdropVisibility: (a, st) => (st.isHovered ? "visible" : "hidden"), backdropColor: t.surface,
            depth: (a, st) => (st.isHovered || st.isHighlighted ? "topNodes" : "nodes"), cursor: "pointer",
          },
          edges: {
            size: { attribute: "size", defaultValue: 1 },
            color: (a, st, gs) => (gs.hasHighlighted && !st.isHighlighted ? t.grid : a.color),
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
    const PRIO = { host: 3, campaign: 2, cluster: 1 };
    const byPrio = (a, b) => b.p - a.p || b.s - a.s || (a.n < b.n ? -1 : 1);
    const entry = (n) => ({ n, p: PRIO[g.getNodeAttribute(n, "kind")] || 0, s: g.getNodeAttribute(n, "size") || 1 });
    const base = g.nodes().filter((n) => g.getNodeAttribute(n, "label") && PRIO[g.getNodeAttribute(n, "kind")]).map(entry).sort(byPrio);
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
    const highlight = (node) => {
      s.setNodesState(g.nodes(), { isHighlighted: false });
      s.setEdgesState(g.edges(), { isHighlighted: false });
      if (node) { s.setNodesState([node, ...g.neighbors(node)], { isHighlighted: true }); s.setEdgesState(g.edges(node), { isHighlighted: true }); }
      s.setGraphState({ hasHighlighted: !!node });
      focusNode = node || null;
      order = node ? [{ ...entry(node), p: 99 }, ...g.neighbors(node).filter((n) => g.getNodeAttribute(n, "label")).map(entry).sort(byPrio)] : base;
      if (!node) setLabelled(null);
      schedule();
    };
    highlightRef.current = highlight;
    s.on("clickNode", ({ node }) => { setSelected(node); highlight(node); });
    s.on("doubleClickNode", ({ node }) => { const sid = g.getNodeAttribute(node, "sid"); if (sid) openSession(sid); });
    s.on("clickStage", () => { setSelected(null); highlight(null); });
    return () => { if (frame) cancelAnimationFrame(frame); s.getCamera().removeListener?.("updated", schedule); s.kill(); sigma.current = null; highlightRef.current = null; };
  }, [data, theme, glError]);

  const adjacency = useMemo(() => {
    if (!data || !glError) return null;
    return Array.from(data.edges.src, (a, e) => ({ k: e, a: data.nodes.label[a], ak: data.nodes.kind[a], b: data.nodes.label[data.edges.dst[e]], bk: data.nodes.kind[data.edges.dst[e]], kind: data.edges.kind[e], sid: data.nodes.sid[a] || data.nodes.sid[data.edges.dst[e]] }));
  }, [data, glError]);

  if (!run) return <NoRun setTab={setTab} what="The graph" />;
  if (!api.can("graph")) return <Empty title="The graph is not available">The browser engine does not serve the graph for this run yet.</Empty>;
  const g = graphRef.current;
  const sel = selected && g?.hasNode(selected) ? g.getNodeAttributes(selected) : null;
  const selIp = sel && openIpDrawer && api.can("ipTimeline") ? nodeAddress(g, selected) : null;
  const counts = data ? data.nodes.kind.reduce((m, k) => { m[k] = (m[k] || 0) + 1; return m; }, {}) : {};
  return (
    <Card title="Graph" sub="Clients own sessions; sessions reach routes on hosts and join their campaign and cluster. Squares are clients, hosts, campaigns and clusters (by colour); a session's shape is its type. Click a node to trace it (Esc clears), double-click a session to open it.">
      <div class="wp-row" style={{ marginBottom: "10px" }}>
        <Seg value={scope} label="Scope" options={[["anomalies", "Flagged entities"], ["entity", "One entity"], ["campaign", "One campaign"], ["cluster", "One cluster"]]}
          onChange={(v) => { setScope(v); if (v === "anomalies") draw(v, ""); }} />
        {scope !== "anomalies" && <form class="wp-row" onSubmit={(e) => { e.preventDefault(); draw(scope, arg.trim()); }}>
          <input class="wp-input" value={arg} onInput={(e) => setArg(e.target.value)} placeholder={scope === "entity" ? "ip:<address> or user:<name>" : scope === "campaign" ? "K0001" : "C1"} aria-label="Scope id" />
          <button class="wp-btn sm" type="submit">Draw</button></form>}
        <label class="wp-check">max nodes <input class="wp-input" type="number" min="100" max={VIEW_CAPS.graphNodes} step="100" value={maxNodes} style={{ width: "86px" }} onChange={(e) => setMaxNodes(Math.min(VIEW_CAPS.graphNodes, Number(e.target.value) || 5000))} /></label>
        <button class="wp-btn sm" type="button" onClick={() => draw()}>Redraw</button>
        <button class="wp-btn sm" type="button" disabled={!sigma.current} onClick={() => sigma.current?.getCamera().animatedReset()}>Fit</button>
      </div>
      {glError ? <>
        <div class="wp-banner info">{glError} The graph is shown as a table of its links instead.</div>
        {adjacency && <VirtualTable rows={adjacency} rowKey={(r) => r.k} height={560} label="Graph links" onRowClick={(r) => r.sid && openSession(r.sid)} columns={[
          { key: "a", label: "From", width: 300, render: (r) => <span class="wp-mono">{r.a}</span> }, { key: "ak", label: "Kind", width: 80 },
          { key: "kind", label: "Link", width: 90 }, { key: "b", label: "To", width: 300, render: (r) => <span class="wp-mono">{r.b}</span> }, { key: "bk", label: "Kind", width: 80 }]} />}
      </> : <div class="wp-graph" ref={container} data-testid="graph">{!data && <div class="wp-empty">Laying out{"\u2026"}</div>}
        {sel && <div class="wp-graph-info" role="region" aria-label="Node details">
          <div class="wp-card-head"><b class="wp-mono" style={{ wordBreak: "break-all" }}>{sel.label || sel.nid}</b><button class="wp-iconbtn" type="button" onClick={close} aria-label="Close">{"\u2715"}</button></div>
          <dl class="wp-kv" style={{ marginTop: "6px" }}><dt>Kind</dt><dd>{sel.kind}{sel.kind === "session" ? ` (${sel.type})` : ""}</dd><dt>Links</dt><dd>{fmtNum(g.degree(selected))}</dd>
            {sel.label && sel.label !== sel.nid && <><dt>Id</dt><dd class="wp-mono wp-small" style={{ wordBreak: "break-all" }}>{sel.nid}</dd></>}</dl>
          {labelled !== null && g.degree(selected) + 1 > labelled && <div class="wp-small wp-muted" style={{ margin: "4px 0" }}>{fmtNum(labelled)} of {fmtNum(g.degree(selected) + 1)} labels shown; hover a node for the rest.</div>}
          <div class="wp-row" style={{ marginTop: "6px" }}>
            {sel.sid && <button class="wp-btn sm primary" type="button" onClick={() => openSession(sel.sid)}>Open session</button>}
            {selIp && <button class="wp-btn sm" type="button" data-testid="graph-timelapse" aria-label={`Time lapse of ${selIp}`} onClick={(e) => openIpDrawer(selIp, e.currentTarget)}>Time lapse</button>}
            {sel.kind === "campaign" && <>
              <button class="wp-btn sm primary" type="button" onClick={() => openCampaign(sel.label)}>Open campaign</button>
              <button class="wp-btn sm" type="button" onClick={() => { setScope("campaign"); setArg(sel.label); draw("campaign", sel.label); }}>Graph this campaign</button></>}
            {sel.kind === "cluster" && <button class="wp-btn sm" type="button" onClick={() => { setScope("cluster"); setArg(sel.label); draw("cluster", sel.label); }}>Graph this cluster</button>}
            {sel.kind === "client" && <>
              <button class="wp-btn sm" type="button" onClick={() => { setScope("entity"); setArg(sel.label); draw("entity", sel.label); }}>Graph this entity</button>
              <button class="wp-btn sm" type="button" onClick={() => { setFocus((f) => ({ ...f, filter: { text: sel.label } })); setTab("anomalies"); }}>Show its anomalies</button>
              <button class="wp-btn sm" type="button" data-testid="investigate" onClick={() => investigate(investigateQuery(sel.label))}>Investigate</button></>}
          </div>
        </div>}
      </div>}
      {!glError && data && <GraphLegend />}
      {data && data.dropped > 0 && <div class="wp-small" data-testid="graph-capped" style={{ marginTop: "8px" }}>{fmtNum(data.sessions)} of {fmtNum(data.sessions + data.dropped)} sessions shown (at most {fmtNum(maxNodes)} nodes{maxNodes >= VIEW_CAPS.graphNodes ? ", the most one graph draws in this tab" : ""}); narrow the scope to an entity, a campaign or a cluster to see the rest.</div>}
      {data && <div class="wp-small wp-muted" style={{ marginTop: "8px" }}>{Object.entries(counts).map(([k, n]) => `${fmtNum(n)} ${k}${n === 1 ? "" : "s"}`).join(" \u00b7 ")} {"\u00b7"} {fmtNum(data.edges.src.length)} links {"\u00b7"} layout: ForceAtlas2 + noverlap in the render worker</div>}
    </Card>
  );
}
