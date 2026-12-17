// The worker pool (DESIGN.md 8.1): P workers from the app's own engine.worker.mjs (names
// pool-0 .. pool-{P-1}), or P = 0: tasks run in-process through the same executeTask. Each
// unpinned task without transferred buffers is retried once on a fresh worker when its worker
// crashes (such tasks are idempotent). A pinned task (vector shards live in that worker's
// memory, which the crash lost) or one whose buffers were transferred (now detached) is
// rejected with WorkerCrash instead. `epoch` counts restarts, so state kept in workers (the
// shards) knows to reload.
//
// Protocol: → {type: "task", id, task} | {type: "abort", id};  ← {type: "ready"} |
// {type: "result", id, ok, out | error} | {type: "progress", id, n} | {type: "memory", snap}.

import { executeTask, abortTask, transfersOf } from "./taskrun.js";
import { ledger } from "./memledger.js";

export class WorkerCrash extends Error {
  constructor(m) { super(m); this.name = "WorkerCrash"; }
}

/** The browser spawner: the app's own worker module (check_package enforces this form). */
export function browserSpawner(base) {
  return (name) => new Worker(`${base}engine.worker.mjs`, { type: "module", name });
}

/** Wrap MessagePorts the page created (nested worker creation failed) as spawn targets. */
export function portSpawner(ports) {
  return (name, i) => {
    const p = ports[i];
    p.start?.();
    return { postMessage: (m, t) => p.postMessage(m, t), set onmessage(f) { p.onmessage = f; }, set onerror(f) {}, terminate() { p.close(); } };
  };
}

class Slot {
  constructor(pool, i) { this.pool = pool; this.i = i; this.name = `pool-${i}`; this.busy = 0; this.w = null; this.ready = null; }

  start() {
    const w = this.pool.spawn(this.name, this.i);
    this.w = w;
    this.ready = new Promise((resolve, reject) => {
      const t = setTimeout(() => reject(new Error(`${this.name} did not start`)), this.pool.startTimeout);
      t.unref?.();
      w.onmessage = (e) => {
        const m = e.data ?? e;
        if (m?.type === "ready") { clearTimeout(t); resolve(); return; }
        this.pool._onMessage(this, m);
      };
      w.onerror = (e) => { clearTimeout(t); e?.preventDefault?.(); reject(new Error(e?.message || "worker error")); this.pool._crash(this, e); };
    });
    return this.ready;
  }
}

export class Pool {
  constructor({ size = 0, spawn = null, env = {}, startTimeout = 15000 } = {}) {
    this.size = spawn ? size : 0;
    this.spawn = spawn;
    this.env = env;
    this.startTimeout = startTimeout;
    this.slots = [];
    this.seq = 0;
    this.pending = new Map();      // id → {resolve, reject, slot, task, retried, onProgress}
    this.queue = [];
    this.epoch = 0;                // bumps whenever a worker is restarted after a crash
  }

  get inProcess() { return this.size === 0; }

  async start() {
    if (this.inProcess) return this;
    this.slots = Array.from({ length: this.size }, (_, i) => new Slot(this, i));
    await Promise.all(this.slots.map((s) => s.start()));
    return this;
  }

  _onMessage(slot, m) {
    if (m.type === "progress") { this.pending.get(m.id)?.onProgress?.(m.n); return; }
    if (m.type === "memory") { ledger.merge(slot.name, m.snap); return; }
    if (m.type !== "result") return;
    const p = this.pending.get(m.id);
    if (!p) return;
    this.pending.delete(m.id);
    slot.busy--;
    if (m.ok) p.resolve(m.out);
    else { const e = new Error(m.error?.message || "task failed"); e.name = m.error?.name || "Error"; e.detail = m.error?.detail; p.reject(e); }
    this._drain();
  }

  _crash(slot, e) {
    const lost = [...this.pending.entries()].filter(([, p]) => p.slot === slot);
    try { slot.w?.terminate(); } catch { /* gone */ }
    slot.busy = 0;
    this.epoch++;
    slot.start().catch(() => {});
    for (const [id, p] of lost) {
      this.pending.delete(id);
      const retryable = !p.retried && (p.pinned === undefined || p.pinned === null) && !(p.transfer && p.transfer.length);
      if (retryable) { p.retried = true; this.queue.unshift({ ...p, id }); }
      else p.reject(new WorkerCrash(`${slot.name} crashed: ${e?.message || "unknown error"}`));
    }
    this._drain();
  }

  _drain() {
    while (this.queue.length) {
      const job = this.queue[0];
      const slot = job.pinned !== undefined && job.pinned !== null ? this.slots[job.pinned]
        : this.slots.reduce((a, b) => (b.busy < a.busy ? b : a), this.slots[0]);
      if (slot.busy >= 2 && (job.pinned === undefined || job.pinned === null)) return;   // keep two in flight per worker
      this.queue.shift();
      slot.busy++;
      this.pending.set(job.id, { ...job, slot });
      slot.ready.then(() => {
        try { slot.w.postMessage({ type: "task", id: job.id, task: { ...job.task, id: job.id } }, job.transfer || []); }
        catch (e) {
          // e.g. DataCloneError: the task never reached the worker, so fail it here
          if (this.pending.get(job.id)?.slot === slot) { this.pending.delete(job.id); slot.busy = Math.max(0, slot.busy - 1); }
          job.reject(e);
          this._drain();
        }
      }, (e) => this._crash(slot, e));
    }
  }

  /** Run a task; `worker` pins it to pool-{worker} (vector shards live there). */
  run(task, { worker = null, transfer = [], signal = null, onProgress = null } = {}) {
    if (this.inProcess) {
      const id = ++this.seq;
      if (signal) signal.addEventListener("abort", () => abortTask(id), { once: true });
      return executeTask({ ...task, id }, { ...this.env, signal, progress: (_i, n) => onProgress?.(n) });
    }
    const id = ++this.seq;
    return new Promise((resolve, reject) => {
      if (signal) {
        if (signal.aborted) { reject(Object.assign(new Error("cancelled"), { name: "AbortError" })); return; }
        signal.addEventListener("abort", () => {
          const p = this.pending.get(id);
          if (p) p.slot.w.postMessage({ type: "abort", id });
        }, { once: true });
      }
      this.queue.push({ id, task, transfer, resolve, reject, pinned: worker, onProgress });
      this._drain();
    });
  }

  /** The same task on every worker (or once in-process). */
  broadcast(task) {
    if (this.inProcess) return Promise.all([this.run(task)]);
    return Promise.all(this.slots.map((_, i) => this.run(task, { worker: i })));
  }

  terminate() {
    for (const s of this.slots) { try { s.w?.terminate(); } catch { /* gone */ } }
    for (const p of this.pending.values()) p.reject(new WorkerCrash("pool terminated"));
    this.pending.clear();
    this.slots = [];
  }
}

/** Worker side of the protocol: install on a pool worker's scope. */
export function servePool(scope, env) {
  const post = (m, t) => scope.postMessage(m, t || []);
  scope.onmessage = async (e) => {
    const m = e.data ?? e;
    if (m?.type === "abort") { abortTask(m.id); return; }
    if (m?.type === "port" && m.port) {
      // a page-created pool worker: serve the engine over the port it was handed
      const port = m.port;
      port.start?.();
      servePool({ postMessage: (x, t) => port.postMessage(x, t), set onmessage(f) { port.onmessage = f; } }, env);
      return;
    }
    if (m?.type !== "task") return;
    try {
      const out = await executeTask(m.task, { ...env, progress: (id, n) => post({ type: "progress", id, n }) });
      const t = transfersOf(out);
      post({ type: "result", id: m.id, ok: true, out }, t);
    } catch (err) {
      post({ type: "result", id: m.id, ok: false, error: { name: err?.name || "Error", message: err?.message || String(err), detail: err?.detail } });
    }
  };
  post({ type: "ready" });
}
