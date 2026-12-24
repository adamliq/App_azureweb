// The page side of the engine RPC (DESIGN.md 12). Starts the engine worker from the app's own
// static folder (pages/engine.worker.mjs: Splunk Web serves .mjs untouched and a same-origin
// URL satisfies `worker-src 'self'`); falls back to the page thread (rung R4) when the worker
// does not start within 8 s. A crash after start rejects every pending call, restarts the
// worker and re-runs init; a job then resumes from its checkpoint.

export class EngineCrash extends Error {
  constructor(m) { super(m); this.name = "EngineCrash"; }
}

export class EngineClient {
  constructor(base) {
    this.base = base;              // URL of appserver/static/pages/ (trailing slash)
    this.seq = 0;
    this.pending = new Map();
    this.listeners = new Map();    // event type ("*" = all) → Set(fn)
    this.mode = null;
    this.initArgs = null;
    this.pagePool = [];
    this.restarts = 0;
  }

  /** opts: {timeoutMs, forceMainThread, pagePool (create pool workers here, hand ports over)} */
  async start({ timeoutMs = 8000, forceMainThread = false, pagePool = 0 } = {}) {
    this.opts = { timeoutMs, forceMainThread, pagePool };
    if (!forceMainThread && typeof Worker !== "undefined") {
      try {
        await this._startWorker(timeoutMs);
        this.mode = "worker";
        this._lifecycle();
        return this;
      } catch (e) {
        this._emit({ type: "log", level: "warn", message: `Engine worker unavailable (${e.message}); running on the page thread` });
      }
    }
    const mod = await import(/* webpackIgnore: true */ `${this.base}engine.host.mjs`);
    this.host = new mod.EngineHost((ev) => this._event(ev), { mainThread: true, base: this.base });
    this.mode = "main-thread";
    this._lifecycle();
    return this;
  }

  _startWorker(timeoutMs) {
    return new Promise((resolve, reject) => {
      let w;
      try { w = new Worker(`${this.base}engine.worker.mjs`, { type: "module", name: "engine" }); }
      catch (e) { reject(e); return; }
      const t = setTimeout(() => { w.terminate(); reject(new Error("worker did not start")); }, timeoutMs);
      w.onerror = (e) => { clearTimeout(t); w.terminate(); reject(new Error(e.message || "worker failed to load")); };
      w.onmessage = ({ data }) => {
        if (data?.type !== "ready") return;
        clearTimeout(t);
        w.onerror = (e) => { e.preventDefault?.(); this._crashed(e.message || "engine worker error"); };
        w.onmessage = ({ data: d }) => this._onMessage(d);
        this.worker = w;
        resolve();
      };
    });
  }

  async _crashed(why) {
    const err = new EngineCrash(`the engine stopped (${why}); restarting`);
    for (const p of this.pending.values()) p.reject(err);
    this.pending.clear();
    try { this.worker?.terminate(); } catch { /* gone */ }
    this._emit({ type: "log", level: "error", message: err.message });
    if (++this.restarts > 3) { this._emit({ type: "fatal", message: "the engine keeps crashing" }); return; }
    try {
      await this._startWorker(this.opts.timeoutMs);
      if (this.initArgs) await this.call("init", this.initArgs);
      this._emit({ type: "restarted" });
    } catch (e) { this._emit({ type: "fatal", message: e.message }); }
  }

  _emit(ev) {
    for (const k of [ev.type, "*"]) for (const fn of this.listeners.get(k) || []) { try { fn(ev); } catch { /* listener */ } }
  }

  /** An engine event: a job's progress goes to that call's onProgress only (ev.job is the RPC
   * call id; a v1 event of a stored job matches no call), then to the listeners. */
  _event(ev) {
    if (ev?.type === "progress" && ev.job !== undefined && ev.job !== null) {
      const p = this.pending.get(ev.job);
      if (p?.onProgress) { try { p.onProgress(ev); } catch { /* caller */ } }
    }
    this._emit(ev);
  }

  _onMessage(msg) {
    if (msg?.type === "event") { this._event(msg.ev); return; }
    const p = this.pending.get(msg.id);
    if (!p) return;
    this.pending.delete(msg.id);
    if (msg.ok) p.resolve(msg.result);
    else { const e = new Error(msg.error.message); e.name = msg.error.name; e.detail = msg.error.detail; p.reject(e); }
  }

  /** on("progress" | "log" | "capsChanged" | "stateChanged" | "job" | "memory" | "*", fn) */
  on(type, fn) {
    if (typeof type === "function") { fn = type; type = "*"; }
    if (!this.listeners.has(type)) this.listeners.set(type, new Set());
    this.listeners.get(type).add(fn);
    return () => this.listeners.get(type).delete(fn);
  }

  async _pagePorts(n) {
    // nested worker creation unavailable or forced off: create the pool here and hand the
    // engine a MessagePort to each
    const ports = [];
    for (let i = 0; i < n; i++) {
      const w = new Worker(`${this.base}engine.worker.mjs`, { type: "module", name: `pool-${i}` });
      await new Promise((resolve, reject) => {
        const t = setTimeout(() => reject(new Error("pool worker did not start")), this.opts.timeoutMs);
        w.onmessage = ({ data }) => { if (data?.type === "ready") { clearTimeout(t); resolve(); } };
        w.onerror = (e) => { clearTimeout(t); reject(new Error(e.message || "pool worker failed")); };
      });
      const ch = new MessageChannel();
      w.postMessage({ type: "port", port: ch.port1 }, [ch.port1]);
      ports.push(ch.port2);
      this.pagePool.push(w);
    }
    return ports;
  }

  async init(args = {}) {
    this.initArgs = { ...args };
    if (this.mode === "worker" && this.opts.pagePool > 0) {
      const ports = await this._pagePorts(this.opts.pagePool);
      return this.call("init", { ...args, ports }, { transfer: ports });
    }
    return this.call("init", args);
  }

  call(method, args = {}, { transfer = null, onProgress = null, signal = null } = {}) {
    const id = ++this.seq;
    if (this.mode === "main-thread") {
      // rung R4: the same call ids, so progress routes as with the worker
      this.pending.set(id, { resolve: null, reject: null, onProgress, main: true });
      return this.host.call(method, args, { signal, id }).finally(() => this.pending.delete(id));
    }
    const tr = transfer || [args?.data, ...(args?.files || []).map((f) => f?.data)].filter((x) => x instanceof ArrayBuffer);
    return new Promise((resolve, reject) => {
      if (signal?.aborted) { reject(Object.assign(new Error("cancelled"), { name: "AbortError" })); return; }
      this.pending.set(id, { resolve, reject, onProgress });
      // cancel this call in the engine (it stops at its next checkpoint, and the engine runs
      // the next build or analysis only after that) and settle the caller now
      if (signal) signal.addEventListener("abort", () => {
        if (!this.pending.has(id)) return;
        this.worker?.postMessage({ id: ++this.seq, method: "cancel", args: { callId: id } });
        this.pending.delete(id);
        reject(Object.assign(new Error("cancelled"), { name: "AbortError" }));
      }, { once: true });
      this.worker.postMessage({ id, method, args }, tr);
    });
  }

  /** Forward page lifecycle to the engine (11.5): freeze, resume, hidden, pagehide. */
  _lifecycle() {
    if (typeof document === "undefined" || this._lc) return;
    this._lc = true;
    const send = (state) => { this.call("lifecycle", { state }).catch(() => {}); };
    document.addEventListener("freeze", () => send("frozen"));
    document.addEventListener("resume", () => send("active"));
    addEventListener("pagehide", () => send("hidden"));
    document.addEventListener("visibilitychange", () => send(document.visibilityState === "hidden" ? "hidden" : "active"));
  }

  terminate() {
    this.worker?.terminate();
    for (const w of this.pagePool) w.terminate();
  }
}

/** Test and demo switches from the URL: ?wp_rung= &wp_pool= &wp_storage= */
export function urlOptions(search = typeof location !== "undefined" ? location.search : "") {
  const q = new URLSearchParams(search);
  const o = {};
  if (q.get("wp_rung")) o.rung = q.get("wp_rung");
  if (q.get("wp_pool") !== null) o.pool = q.get("wp_pool") === "page" ? "page" : Number(q.get("wp_pool"));
  if (q.get("wp_storage")) o.storage = q.get("wp_storage");
  return o;
}
