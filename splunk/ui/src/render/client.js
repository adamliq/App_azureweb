// Page side of the render worker. One worker per page (name "render", started from the app's
// own engine.worker.mjs). When module workers or OffscreenCanvas are unavailable, compute ops run
// on the page thread through the same functions and the map falls back to ECharts.
import { pca, layoutGraph } from "./compute.js";

export class RenderClient {
  constructor(base) {
    this.base = base;
    this.seq = 0;
    this.pending = new Map();
    this.worker = null;
    this.ready = null;
    this.canvasOwned = false;
  }

  start(timeoutMs = 8000) {
    if (this.ready) return this.ready;
    this.ready = new Promise((resolve) => {
      let w;
      try { w = new Worker(`${this.base}engine.worker.mjs`, { type: "module", name: "render" }); }
      catch { resolve(false); return; }
      const t = setTimeout(() => { w.terminate(); resolve(false); }, timeoutMs);
      w.onerror = () => { clearTimeout(t); w.terminate(); this.worker = null; resolve(false); };
      w.onmessage = ({ data }) => {
        if (data?.type === "ready") { clearTimeout(t); this.worker = w; w.onmessage = ({ data: d }) => this._reply(d); resolve(true); }
        else if (data?.type === "error") { clearTimeout(t); w.terminate(); resolve(false); }
      };
    });
    return this.ready;
  }

  _reply(d) {
    const p = this.pending.get(d?.id);
    if (!p) return;
    this.pending.delete(d.id);
    if (d.ok) p.resolve(d.result); else p.reject(new Error(d.error));
  }

  async op(op, args = {}, transfer = []) {
    const ok = await this.start();
    if (!ok) return this._local(op, args);
    const id = ++this.seq;
    return new Promise((resolve, reject) => {
      this.pending.set(id, { resolve, reject });
      this.worker.postMessage({ id, op, ...args }, transfer);
    });
  }

  _local(op, args) {
    if (op === "pca") return pca(args);
    if (op === "layout") return { pos: layoutGraph(args) };
    throw new Error(`render op ${op} needs the render worker`);
  }

  /** Hand a canvas to the worker; resolves {webgl2, reason}. */
  async attach(canvas) {
    if (typeof canvas.transferControlToOffscreen !== "function") return { webgl2: false, reason: "OffscreenCanvas is not available" };
    const ok = await this.start();
    if (!ok) return { webgl2: false, reason: "the render worker did not start" };
    if (this.canvasOwned) return { webgl2: false, reason: "a canvas is already attached" };
    const off = canvas.transferControlToOffscreen();
    this.canvasOwned = true;
    return this.op("init", { canvas: off }, [off]);
  }

  terminate() { this.worker?.terminate(); this.worker = null; this.ready = null; }
}
