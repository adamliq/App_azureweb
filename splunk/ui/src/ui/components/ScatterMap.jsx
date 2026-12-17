// The archetype / embedding map (DESIGN.md 13.3): points drawn by the render worker on an
// OffscreenCanvas with WebGL2 (instanced point sprites, up to about a million points), with
// pan, zoom, click-to-pick and lasso selection. Without WebGL2 in a worker (no GPU, VDI, old
// browser) it falls back to an ECharts scatter and says so.
import { useEffect, useRef, useState } from "preact/hooks";
import { RenderClient } from "../../render/client.js";
import { Chart, mapFallbackOption, themeVars } from "../charts.jsx";

const hexToRgb = (h) => { const m = /^#?([0-9a-f]{2})([0-9a-f]{2})([0-9a-f]{2})/i.exec(h || ""); return m ? [1, 2, 3].map((i) => parseInt(m[i], 16) / 255) : [1, 1, 1]; };
const cssColorToRgba = (c) => { const m = /rgba?\(([^)]+)\)/.exec(c || ""); if (m) { const p = m[1].split(",").map(Number); return [p[0] / 255, p[1] / 255, p[2] / 255, p[3] ?? 1]; } return [...hexToRgb(c), 1]; };

/** The view that fits all points: centre and pixels per unit. */
export function fitView(x, y, w, h, pad = 24) {
  let minx = Infinity, maxx = -Infinity, miny = Infinity, maxy = -Infinity;
  for (let i = 0; i < x.length; i++) { if (x[i] < minx) minx = x[i]; if (x[i] > maxx) maxx = x[i]; if (y[i] < miny) miny = y[i]; if (y[i] > maxy) maxy = y[i]; }
  if (!x.length) return { cx: 0, cy: 0, ppu: 1 };
  const sx = (maxx - minx) || 1, sy = (maxy - miny) || 1;
  return { cx: (minx + maxx) / 2, cy: (miny + maxy) / 2, ppu: Math.min((w - 2 * pad) / sx, (h - 2 * pad) / sy) };
}

export function ScatterMap({ base, points, centres = [], onPick, onLasso, height = 560, theme }) {
  const wrap = useRef(null);
  const canvasRef = useRef(null);
  const client = useRef(null);
  const view = useRef({ cx: 0, cy: 0, ppu: 1, w: 800, h: height, dpr: 1 });
  const [mode, setMode] = useState("pending");       // pending | webgl | fallback
  const [reason, setReason] = useState(null);
  const [tool, setTool] = useState("pan");
  const [poly, setPolyState] = useState(null);
  const polyRef = useRef(null);
  const setPoly = (p) => { polyRef.current = typeof p === "function" ? p(polyRef.current) : p; setPolyState(polyRef.current); };
  const [, redraw] = useState(0);

  // one render worker per mounted map (a transferred canvas cannot be re-attached)
  useEffect(() => {
    const rc = new RenderClient(base);
    client.current = rc;
    rc.attach(canvasRef.current).then((r) => {
      if (r.webgl2) setMode("webgl"); else { setMode("fallback"); setReason(r.reason); }
    }, (e) => { setMode("fallback"); setReason(e.message); });
    return () => rc.terminate();
  }, []);

  const send = () => {
    const t = themeVars();
    const el = wrap.current;
    if (el) { view.current.w = el.clientWidth; view.current.h = el.clientHeight; view.current.dpr = globalThis.devicePixelRatio || 1; }
    client.current?.op("view", { ...view.current, theme: { bg: cssColorToRgba(t.surface), outline: cssColorToRgba(t.text) } }).catch(() => {});
    redraw((x) => x + 1);
  };

  useEffect(() => {
    if (mode !== "webgl" || !points) return;
    const el = wrap.current;
    Object.assign(view.current, fitView(points.x, points.y, el.clientWidth, el.clientHeight));
    client.current.op("points", { x: points.x, y: points.y, rgba: points.rgba, size: points.size, flags: points.flags }).then(send, () => {});
  }, [mode, points]);
  useEffect(() => { if (mode === "webgl") send(); }, [theme]);
  useEffect(() => {
    if (mode !== "webgl") return;
    const ro = new ResizeObserver(() => send());
    ro.observe(wrap.current);
    return () => ro.disconnect();
  }, [mode]);

  const toData = (e) => {
    const r = wrap.current.getBoundingClientRect(), v = view.current;
    return [v.cx + (e.clientX - r.left - r.width / 2) / v.ppu, v.cy - (e.clientY - r.top - r.height / 2) / v.ppu];
  };
  const drag = useRef(null);
  const onDown = (e) => {
    if (mode !== "webgl") return;
    wrap.current.setPointerCapture?.(e.pointerId);
    drag.current = { x: e.clientX, y: e.clientY, moved: false, v: { ...view.current } };
    if (tool === "lasso") setPoly([...toData(e)]);
  };
  const onMove = (e) => {
    const d = drag.current;
    if (!d) return;
    if (Math.abs(e.clientX - d.x) + Math.abs(e.clientY - d.y) > 3) d.moved = true;
    if (tool === "lasso") { setPoly((p) => (p ? [...p, ...toData(e)] : p)); return; }
    view.current.cx = d.v.cx - (e.clientX - d.x) / d.v.ppu;
    view.current.cy = d.v.cy + (e.clientY - d.y) / d.v.ppu;
    send();
  };
  const onUp = async (e) => {
    const d = drag.current;
    drag.current = null;
    if (!d) return;
    const pl = polyRef.current;
    if (tool === "lasso" && pl && pl.length >= 6) {
      const r = await client.current.op("lasso", { poly: Float32Array.from(pl) });
      onLasso?.(r.indices);
      return;
    }
    if (!d.moved) {
      const [x, y] = toData(e);
      const r = await client.current.op("pick", { x, y, r: 8 / view.current.ppu });
      if (r.index >= 0) onPick?.(r.index);
    }
  };
  const onWheel = (e) => {
    if (mode !== "webgl") return;
    e.preventDefault();
    const [x, y] = toData(e);
    const f = Math.exp(-e.deltaY * 0.0015);
    const v = view.current;
    v.cx = x - (x - v.cx) / f; v.cy = y - (y - v.cy) / f; v.ppu *= f;
    send();
  };

  const v = view.current;
  const toPx = (x, y) => [v.w / 2 + (x - v.cx) * v.ppu, v.h / 2 - (y - v.cy) * v.ppu];
  return (
    <div>
      <div class="wp-row" style={{ marginBottom: "6px" }} role="toolbar" aria-label="Map tools">
        <button type="button" class={`wp-btn sm${tool === "pan" ? " primary" : ""}`} aria-pressed={tool === "pan"} onClick={() => { setTool("pan"); setPoly(null); }}>Pan and zoom</button>
        <button type="button" class={`wp-btn sm${tool === "lasso" ? " primary" : ""}`} aria-pressed={tool === "lasso"} disabled={mode !== "webgl"} onClick={() => setTool("lasso")}>Lasso</button>
        <button type="button" class="wp-btn sm" disabled={mode !== "webgl"} onClick={() => { if (points) { Object.assign(view.current, fitView(points.x, points.y, wrap.current.clientWidth, wrap.current.clientHeight)); send(); } setPoly(null); }}>Fit</button>
        <span class="wp-small wp-muted">{mode === "webgl" ? `WebGL2 in the render worker \u00b7 ${points ? points.x.length.toLocaleString("en-US") : 0} points` : mode === "fallback" ? `ECharts fallback (${reason})` : "starting the render worker\u2026"}</span>
      </div>
      <div class="wp-mapwrap" ref={wrap} style={{ height: `${height}px`, display: mode === "fallback" ? "none" : "block" }}
        onPointerDown={onDown} onPointerMove={onMove} onPointerUp={onUp} onWheel={onWheel} data-render={mode}>
        <canvas ref={canvasRef} aria-label="Map of sessions" role="img" />
        <svg class="wp-lasso" width="100%" height="100%">
          {mode === "webgl" && centres.map((c) => { const [px, py] = toPx(c.x, c.y); return (
            <g key={c.id}><circle cx={px} cy={py} r="4" fill="none" stroke="var(--text-primary)" stroke-width="1.5" />
              <text x={px + 6} y={py - 6} font-size="11" fill="var(--text-primary)" stroke="var(--surface-1)" stroke-width="3" paint-order="stroke">{c.id}</text></g>); })}
          {poly && poly.length >= 4 && <polygon points={Array.from({ length: poly.length / 2 }, (_, i) => toPx(poly[2 * i], poly[2 * i + 1]).join(",")).join(" ")}
            fill="var(--accent-wash)" stroke="var(--accent)" stroke-width="1" />}
        </svg>
      </div>
      {mode === "fallback" && points && <Chart height={height} label="Map of sessions" option={mapFallbackOption({
        x: points.x, y: points.y, sid: points.sid, label: points.label,
        color: Array.from({ length: points.x.length }, (_, i) => `rgb(${points.rgba[4 * i]},${points.rgba[4 * i + 1]},${points.rgba[4 * i + 2]})`),
        outline: points.flags.map((f) => f & 1) })} onClick={(p) => onPick?.(p.value?.[2])} />}
    </div>
  );
}
