// The render worker (DESIGN.md 8.1, name "render"): an OffscreenCanvas WebGL2 scatter for the
// archetype / embedding map (up to about a million points), nearest-point picking and lasso
// selection on a grid, and the off-thread computations of compute.js (PCA, graph layout).
// Protocol: ← {id, op, ...args}; → {id, ok, result | error}. Results carry transferables.
import { VERT, FRAG } from "./scatter.glsl.js";
import { pca, layoutGraph, lasso, PointGrid } from "./compute.js";

function shader(gl, type, src) {
  const s = gl.createShader(type);
  gl.shaderSource(s, src);
  gl.compileShader(s);
  if (!gl.getShaderParameter(s, gl.COMPILE_STATUS)) throw new Error(`shader: ${gl.getShaderInfoLog(s)}`);
  return s;
}

export class Scatter {
  constructor(canvas) {
    const gl = canvas.getContext("webgl2", { antialias: true, premultipliedAlpha: false, preserveDrawingBuffer: false });
    if (!gl) throw new Error("WebGL2 is not available in this worker");
    this.canvas = canvas; this.gl = gl;
    const p = gl.createProgram();
    gl.attachShader(p, shader(gl, gl.VERTEX_SHADER, VERT));
    gl.attachShader(p, shader(gl, gl.FRAGMENT_SHADER, FRAG));
    gl.linkProgram(p);
    if (!gl.getProgramParameter(p, gl.LINK_STATUS)) throw new Error(`program: ${gl.getProgramInfoLog(p)}`);
    this.p = p;
    this.u = Object.fromEntries(["u_scale", "u_offset", "u_dpr", "u_pass", "u_outline"].map((n) => [n, gl.getUniformLocation(p, n)]));
    this.vao = gl.createVertexArray();
    this.buf = {};
    this.n = 0;
    this.view = { cx: 0, cy: 0, ppu: 1, w: canvas.width, h: canvas.height, dpr: 1 };
    this.bg = [1, 1, 1, 1]; this.outline = [0.1, 0.1, 0.1, 1];
    gl.enable(gl.BLEND);
    gl.blendFunc(gl.SRC_ALPHA, gl.ONE_MINUS_SRC_ALPHA);
  }

  _attr(name, data, size, type, normalized = false) {
    const gl = this.gl;
    const loc = gl.getAttribLocation(this.p, name);
    if (!this.buf[name]) this.buf[name] = gl.createBuffer();
    gl.bindBuffer(gl.ARRAY_BUFFER, this.buf[name]);
    gl.bufferData(gl.ARRAY_BUFFER, data, gl.STATIC_DRAW);
    gl.enableVertexAttribArray(loc);
    gl.vertexAttribPointer(loc, size, type, normalized, 0, 0);
  }

  /** x, y: Float32Array; rgba: Uint8Array (4 per point); size: Float32Array; flags: Uint8Array */
  setPoints({ x, y, rgba, size, flags }) {
    const gl = this.gl, n = x.length;
    const pos = new Float32Array(2 * n);
    for (let i = 0; i < n; i++) { pos[2 * i] = x[i]; pos[2 * i + 1] = y[i]; }
    gl.bindVertexArray(this.vao);
    this._attr("a_pos", pos, 2, gl.FLOAT);
    this._attr("a_color", rgba, 4, gl.UNSIGNED_BYTE, true);
    this._attr("a_size", size, 1, gl.FLOAT);
    this._attr("a_flags", Float32Array.from(flags), 1, gl.FLOAT);
    gl.bindVertexArray(null);
    this.n = n; this.x = x; this.y = y;
    this.grid = new PointGrid(x, y);
  }

  setView(v) { Object.assign(this.view, v); }
  setTheme({ bg, outline }) { if (bg) this.bg = bg; if (outline) this.outline = outline; }

  draw() {
    const gl = this.gl, v = this.view;
    const W = Math.max(1, Math.round(v.w * v.dpr)), H = Math.max(1, Math.round(v.h * v.dpr));
    if (this.canvas.width !== W || this.canvas.height !== H) { this.canvas.width = W; this.canvas.height = H; }
    gl.viewport(0, 0, W, H);
    gl.clearColor(...this.bg);
    gl.clear(gl.COLOR_BUFFER_BIT);
    if (!this.n) return;
    gl.useProgram(this.p);
    const sx = (2 * v.ppu) / v.w, sy = (2 * v.ppu) / v.h;
    gl.uniform2f(this.u.u_scale, sx, sy);
    gl.uniform2f(this.u.u_offset, -v.cx * sx, -v.cy * sy);
    gl.uniform1f(this.u.u_dpr, v.dpr);
    gl.uniform4f(this.u.u_outline, ...this.outline);
    gl.bindVertexArray(this.vao);
    for (const pass of [0, 1]) { gl.uniform1i(this.u.u_pass, pass); gl.drawArrays(gl.POINTS, 0, this.n); }
    gl.bindVertexArray(null);
  }
}

/** Serve the render protocol on a worker scope (registered with registerRender). */
export function serveRender(scope) {
  let sc = null;
  let pts = null;                 // {x, y} kept for picking without a canvas
  let grid = null;
  const ops = {
    init({ canvas }) {
      try { sc = new Scatter(canvas); return { webgl2: true }; } catch (e) { sc = null; return { webgl2: false, reason: e.message }; }
    },
    points(a) {
      pts = { x: a.x, y: a.y }; grid = new PointGrid(a.x, a.y);
      if (sc) { sc.setPoints(a); sc.draw(); }
      return { n: a.x.length };
    },
    view(a) { if (sc) { sc.setView(a); if (a.theme) sc.setTheme(a.theme); sc.draw(); } return { drawn: !!sc }; },
    pick({ x, y, r }) { return { index: grid ? grid.nearest(x, y, r) : -1 }; },
    lasso({ poly }) { const idx = pts ? lasso(pts.x, pts.y, poly) : new Int32Array(0); return { result: { indices: idx }, transfer: [idx.buffer] }; },
    pca(a) { const r = pca(a); return { result: { x: r.x, y: r.y }, transfer: [r.x.buffer, r.y.buffer] }; },
    layout(a) { const p = layoutGraph(a); return { result: { pos: p }, transfer: [p.buffer] }; },
  };
  scope.onmessage = (e) => {
    const { id, op, ...args } = e.data || {};
    if (id === undefined) return;
    try {
      const f = ops[op];
      if (!f) throw new Error(`unknown render op ${op}`);
      const out = f(args);
      if (out && out.transfer) scope.postMessage({ id, ok: true, result: out.result }, out.transfer);
      else scope.postMessage({ id, ok: true, result: out });
    } catch (err) {
      scope.postMessage({ id, ok: false, error: err?.message || String(err) });
    }
  };
  scope.postMessage({ type: "ready" });
}
