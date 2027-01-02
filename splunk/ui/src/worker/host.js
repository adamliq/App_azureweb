// EngineHost: the engine worker's RPC server (DESIGN.md 12). Methods run here; heavy work goes
// to the pool through the ladder's Runtime. Builder B's pipeline registers the analysis methods
// (buildBaseline, detect, tune, anomalies, ...) with registerMethods; until then they answer
// "not implemented".

import { detectCaps } from "../compute/caps.js";
import { Runtime } from "../compute/ladder.js";
import { browserSpawner, portSpawner } from "../compute/pool.js";
import { Jobs } from "../compute/jobs.js";
import { gate } from "../compute/sched.js";
import { ledger } from "../compute/memledger.js";
import { openFs, SubFs, userDir, MemoryFs } from "../vdb/fs.js";
import { listBaselines, exportState, importState, checkName } from "../vdb/statefs.js";
import { listen, lockName, lockFree } from "../vdb/locks.js";
import { sweepCaches, deleteCaches, cacheSummary, CACHE_DIR, CACHE_IDLE_TTL_H, ttlSeconds } from "../engine/partials.js";
import { selftest } from "../compute/selftest.js";
import { deviceState, loseDevice } from "../gpu/device.js";
import { Tracker } from "../engine/progress.js";

export const METHODS = ["init", "status", "caps", "bench", "getConfig", "setConfig", "resetConfig", "planIr", "buildBaseline",
  "tune", "detect", "cancel", "resume", "discard", "runs", "openRun", "deleteRun", "anomalies", "session", "neighbours",
  "queryByExample", "patterns", "explain", "campaigns", "embeddingMap", "graph", "storeStats", "irDiagnostics",
  "exportState", "importState", "exportRun", "importFiles", "clear", "deleteBaseline", "baselineCache", "baselineJobs", "setCacheTtl", "fsList",
  "ctxStatus", "ctxProbe", "ctxSettings", "ctxSetSettings", "ctxFetch", "ctxApply", "ctxExportInput",
  "allowlistGet", "allowlistPreview", "allowlistSet", "allowlistExport", "allowlistApply"];

const EXTRA = new Map();
/** Builder B (and tests) add or replace methods: fn(args, host, {signal, progress, transfer}). */
export function registerMethods(obj) { for (const [k, v] of Object.entries(obj)) EXTRA.set(k, v); }

export class NotImplemented extends Error {
  constructor(m) { super(`${m} is not implemented yet`); this.name = "NotImplemented"; }
}

const BUILD = "0.1.0";

// Methods that change the session, the store or the ladder run one at a time, in arrival
// order: a build started after a cancelled one waits until the cancelled one has stopped, so
// two runs never share the session state, the shards or the GPU uploads.
export const EXCLUSIVE = new Set(["init", "bench", "buildBaseline", "tune", "detect", "resume", "discard", "deleteRun", "deleteBaseline",
  "importState", "importFiles", "clear", "setConfig", "resetConfig", "testJob", "ctxSetSettings"]);

const aborted = () => Object.assign(new Error("cancelled"), { name: "AbortError" });

export class EngineHost {
  constructor(emit = () => {}, { mainThread = false, base = null } = {}) {
    // a lost GPU during a job shows on that job's progress (DESIGN.md 8.4, compute)
    this.emit = (ev) => {
      if (ev?.type === "capsChanged" && ev.reason && this.wpTrackers?.size) {
        for (const tr of this.wpTrackers) { tr.compute({ fellBack: String(ev.reason).slice(0, 80) }); tr.warn("gpu_lost", "WebGPU device lost; continuing on WebAssembly"); }
      }
      emit(ev);
    };
    this.mainThread = mainThread;
    this.base = base;
    this.rt = null;
    this.jobsRunning = new Map();       // job id → AbortController
    this.calls = new Map();             // RPC call id → AbortController (serveEngine)
    this.chain = Promise.resolve();     // tail of the EXCLUSIVE queue
    this.memTimer = null;
  }

  async call(method, args = {}, extra = {}) {
    if (!EXCLUSIVE.has(method)) return this._call(method, args, extra);
    const prev = this.chain;
    let release;
    this.chain = new Promise((r) => { release = r; });
    try {
      // progress v2: a call that waits behind another one says so (seq 0: its own tracker's
      // first snapshot replaces it)
      if (this.busy && extra.id !== undefined && extra.id !== null && method !== "init") {
        const q = new Tracker({ emit: (ev) => this.emit({ ...ev, seq: 0 }), job: extra.id, op: method });
        q.plan(["queue"]).stage("queue", { detail: `behind ${this.busy}` });
      }
      await prev;
      if (extra.signal?.aborted) throw aborted();
      this.busy = method;
      return await this._call(method, args, extra);
    } finally { this.busy = null; release(); }
  }

  async _call(method, args = {}, extra = {}) {
    const own = EXTRA.get(method);
    if (own) return own(args, this, extra);
    const f = this[`m_${method}`];
    if (f) return f.call(this, args || {}, extra);
    if (METHODS.includes(method)) throw new NotImplemented(method);
    throw new Error(`unknown method ${method}`);
  }

  async m_init(a) {
    const t0 = Date.now();
    this.caps = await detectCaps({ withGpu: a.rung !== "nogpu" });
    if (a.rung === "nogpu") this.caps.gpuReason = "disabled by request";
    this.fs = a.storage === "memory" ? new MemoryFs() : await openFs(a.storage || "auto", { root: "webprint/1", inWorker: !this.mainThread });
    this.udir = userDir(a.user);
    this.ufs = new SubFs(this.fs, this.udir);
    this.jobs = new Jobs(this.ufs);
    // 0.1.9 (design 11, R16): the stored baseline slices past their lifetime go first, before
    // anything else reads the cache; then hourly while this worker lives
    if (Number(a.cacheTtlH) >= 0 && Number(a.cacheTtlH) <= 336) this.wpCacheTtlH = Number(a.cacheTtlH);
    await this.sweepCache();
    clearInterval(this.sweepTimer);
    this.sweepTimer = setInterval(() => { this.sweepCache().catch(() => {}); }, 3600 * 1000);
    this.sweepTimer?.unref?.();
    const P = a.pool ?? null;
    let spawn = null;
    if (a.ports?.length) spawn = portSpawner(a.ports);
    else if (!this.mainThread && typeof Worker !== "undefined" && P !== 0) spawn = browserSpawner(this.base || new URL(".", self.location.href).href);
    const env = { fs: this.fs.kind === "memory" ? null : this.fs };
    this.rt?.terminate();
    this.rt = await Runtime.create({ caps: this.caps, spawn, P: a.ports?.length ? a.ports.length : P, forced: a.rung && a.rung !== "nogpu" ? a.rung : (this.mainThread ? "main" : "auto"),
      cacheFs: this.fs.kind === "memory" ? null : this.fs, build: a.build || BUILD, emit: this.emit, env, mainThread: this.mainThread, benchRows: a.benchRows || 20000 });
    this.stopListen?.();
    this.stopListen = listen((m) => { if (m?.type === "stateChanged") this.emit({ type: "stateChanged", ...m }); });
    this.args = a;
    this.lastInitMs = Date.now() - t0;
    return { caps: this.caps, ladder: this.rt.status(), storage: this.fs.kind, user: this.udir,
      baselines: await listBaselines(this.ufs).catch(() => []), jobs: (await this.jobs.unfinished().catch(() => [])).map((j) => j.toJSON()),
      ms: Date.now() - t0, methods: [...new Set([...METHODS.filter((m) => this[`m_${m}`] || EXTRA.has(m)), ...EXTRA.keys()])].sort() };
  }

  _need() { if (!this.rt) throw new Error("call init first"); }

  async m_status() {
    this._need();
    return { ladder: this.rt.status(), storage: this.fs.kind, memory: ledger.snapshot(), frozen: !!gate.frozen,
      jobs: [...this.jobsRunning.keys()], gpuLost: deviceState()?.lost || null };
  }

  async m_caps() { this._need(); return this.caps; }
  async m_bench(a) { this._need(); return this.rt.bench({ force: a.force !== false }); }

  /** Cancel one RPC call ({callId}), one job ({jobId}), or, with neither, every running call
   * and job. The cancelled method stops at its next checkpoint and rejects with AbortError. */
  async m_cancel(a) {
    if (a.callId !== undefined && a.callId !== null) {
      const c = this.calls.get(a.callId);
      c?.abort();
      return { cancelled: c ? 1 : 0 };
    }
    const c = a.jobId ? this.jobsRunning.get(a.jobId) : null;
    if (c) { c.abort(); return { cancelled: 1 }; }
    let n = 0;
    for (const x of this.jobsRunning.values()) { x.abort(); n++; }
    for (const x of this.calls.values()) { if (!x.signal.aborted) { x.abort(); n++; } }
    return { cancelled: n };
  }

  async m_discard(a) { this._need(); await this.jobs.discard(a.jobId); return { discarded: a.jobId }; }

  /** Page lifecycle (11.5): freeze → running steps pause at their next yield; resume → go on. */
  async m_lifecycle(a) {
    if (a.state === "frozen" || a.state === "freeze") gate.freeze();
    else gate.resume();
    return { frozen: !!gate.frozen };
  }

  async m_storeStats() { return this.store ? this.store.stats() : null; }

  /** The sweep of the stored baseline slices (design 11) and of the baseline build jobs older
   * than RESUME_MAX_S + the TTL; a baseline another tab is building is skipped (R18) */
  async sweepCache() {
    if (!this.ufs) return { freed: 0, removed: [] };
    const ttlH = this.wpCacheTtlH ?? CACHE_IDLE_TTL_H;
    const out = await sweepCaches(this.ufs, { ttlH, udir: this.udir }).catch(() => ({ freed: 0, removed: [] }));
    const maxAge = (86400 + ttlSeconds(ttlH)) * 1000;
    for (const j of await this.jobs.list().catch(() => [])) {
      if (j.kind === "baseline" && Date.now() - (j.updated || j.created || 0) > maxAge && !this.jobsRunning.has(j.id)) await this.jobs.discard(j.id).catch(() => {});
    }
    return out;
  }

  /** Settings: the lifetime of stored slices in hours (0 .. 336; 0 keeps them only to resume) */
  async m_setCacheTtl(a) {
    const h = Number(a.hours);
    if (!(h >= 0 && h <= 336)) throw new Error("the slice lifetime is 0 to 336 hours");
    this.wpCacheTtlH = h;
    return { hours: h, ...(await this.sweepCache()) };
  }

  /** The stored slices of each baseline (numbers and names only) */
  async m_baselineCache() {
    this._need();
    return { storage: this.fs.kind, ttlH: this.wpCacheTtlH ?? CACHE_IDLE_TTL_H, caches: await cacheSummary(this.ufs, { ttlH: this.wpCacheTtlH ?? CACHE_IDLE_TTL_H }),
      estimate: await this.ufs.estimate?.().catch(() => null) ?? null };
  }

  /** Baseline build jobs: resumable only when no tab holds the baseline's lock (R19) */
  async m_baselineJobs() {
    this._need();
    const out = [];
    for (const j of await this.jobs.list().catch(() => [])) {
      if (j.kind !== "baseline") continue;
      const cells = j.steps.filter((x) => x.name.startsWith("cell:"));
      const name = j.args?.name ?? null;
      const free = name ? await lockFree(lockName(this.udir, name)) : true;
      const here = !!(name && this.wpBuilding?.has(name));
      const num = (v) => (Number.isFinite(Number(v)) && v !== null ? Number(v) : null);
      out.push({ id: j.id, status: j.status, name, created: j.created, updated: j.updated, cells: [cells.filter((x) => x.done).length, cells.length],
        window: num(j.args?.earliest) !== null && num(j.args?.latest) !== null ? [num(j.args.earliest), num(j.args.latest)] : null,
        error: j.error ? { name: j.error.name } : null, here, busy: !here && (!free || this.jobsRunning.has(j.id)) });
    }
    return out;
  }

  /** Delete a saved baseline and its stored slices (design 11, R17): baselines/<name>, every
   * slice cache of that name or saved as it, and its unfinished build jobs */
  async m_deleteBaseline(a) {
    this._need();
    const name = checkName(a.name);
    await this.ufs.remove(`baselines/${name}`);
    const caches = await deleteCaches(this.ufs, name, { udir: this.udir });
    let jobs = 0;
    for (const j of await this.jobs.list().catch(() => [])) {
      if (j.kind === "baseline" && j.args?.name === name && j.status !== "done") { await this.jobs.discard(j.id).catch(() => {}); jobs++; }
    }
    return { deleted: name, caches: caches.length, jobs };
  }

  /** Test hook (sliced.spec): the stored paths under a prefix of the user's directory (names
   * are hashes and fixed words) */
  async m_fsList(a) { this._need(); return (await this.ufs.list(a.prefix || "")).slice(0, 5000); }

  async m_clear(a) {
    this._need();
    const scope = a.scope || "all";
    const what = { runs: "runs", jobs: "jobs", baseline: a.baseline ? `baselines/${checkName(a.baseline)}` : "baselines",
      blcache: a.baseline ? `${CACHE_DIR}/${checkName(a.baseline)}` : CACHE_DIR, all: "" }[scope];
    if (what === undefined) throw new Error(`unknown scope ${scope}`);
    if (scope === "blcache") {
      if (a.baseline) await deleteCaches(this.ufs, checkName(a.baseline), { udir: this.udir }); else await deleteCaches(this.ufs, null, { udir: this.udir, all: true });
      return { cleared: scope };
    }
    await this.ufs.remove(what);
    if (scope === "all") { this.wpCtxSettings = null; this.wpAllow = null; }    // the Splunk context settings and the allow-list went with it
    return { cleared: scope };
  }

  async m_exportState(a) {
    this._need();
    const name = checkName(a.baseline);
    const bytes = await exportState(this.ufs, `baselines/${name}`, name);
    return { name: `${name}.webprint-state.tar.gz`, data: bytes.buffer, transfer: [bytes.buffer] };
  }

  async m_importState(a) {
    this._need();
    const name = checkName(a.baseline);
    // exclusive per user and baseline across tabs: two imports of one name must not remove each
    // other's vNNNN.tmp or write the same version
    return importState(this.ufs, `baselines/${name}`, new Uint8Array(a.data), { lock: lockName(this.udir, name) });
  }

  // ---- test and diagnostics hooks (used by the Playwright specs and the benchmark)
  async m_selftest(a) {
    this._need();
    return selftest(this.rt, a.storage === false ? null : this.ufs, a);
  }

  async m_loseDevice() { loseDevice(); return { lost: true }; }

  /** A job of n steps, each spinning `ms` with yields (resume.spec: freeze/reload mid-job). */
  async m_testJob(a, extra = {}) {
    this._need();
    const job = a.jobId ? await this.jobs.load(a.jobId) : await this.jobs.create("test", { n: a.n || 6, ms: a.ms || 200 }, Array.from({ length: a.n || 6 }, (_, i) => `step:${i}`));
    const ctl = new AbortController();
    extra.signal?.addEventListener("abort", () => ctl.abort(), { once: true });
    this.jobsRunning.set(job.id, ctl);
    const { Ticker } = await import("../compute/sched.js");
    try {
      const res = await job.run({
        step: async (ctx) => {
          const tk = new Ticker(8);
          const t0 = Date.now();
          let x = 0;
          while (Date.now() - t0 < ctx.args.ms) { for (let i = 0; i < 1e4; i++) x += i; await tk.maybe(); }
          const i = Number(ctx.step.split(":")[1]);
          const prev = i ? ctx.outOf(`step:${i - 1}`) : 0;
          this.emit({ type: "progress", job: job.id, stage: ctx.step, done: i + 1, total: job.steps.length });
          return prev * 31 + i + 1;
        },
      }, { signal: ctl.signal });
      return { jobId: job.id, result: res, steps: job.steps.map((s) => s.done) };
    } finally { this.jobsRunning.delete(job.id); }
  }

  /** Write n bytes under diag/ (resume.spec: the storage quota error path). */
  async m_diagWrite(a) {
    this._need();
    const b = new Uint8Array(a.bytes || 0);
    for (let i = 0; i < b.length; i += 4096) b[i] = i & 255;
    try { await this.ufs.write(`diag/${a.name || "blob"}`, b); return { ok: true, storage: this.fs.kind }; }
    finally { if (a.cleanup !== false) await this.ufs.remove("diag").catch(() => {}); }
  }

  async m_jobs() { this._need(); return (await this.jobs.list()).map((j) => j.toJSON()); }
}

/** Serve the RPC protocol on a worker scope: ← {id, method, args}; → {id, ok, result | error},
 * {type: "event", ev}, {type: "ready"}. Results may carry `transfer` (ArrayBuffers). */
export function serveEngine(scope, opts = {}) {
  const host = new EngineHost((ev) => scope.postMessage({ type: "event", ev }), opts);
  scope.onmessage = async (e) => {
    const { id, method, args } = e.data || {};
    if (id === undefined) return;
    const ctl = new AbortController();
    if (method !== "cancel") host.calls.set(id, ctl);
    try {
      const result = await host.call(method, args, { signal: ctl.signal, id });
      const transfer = result && Array.isArray(result.transfer) ? result.transfer : [];
      if (result && result.transfer) delete result.transfer;
      scope.postMessage({ id, ok: true, result }, transfer);
    } catch (err) {
      scope.postMessage({ id, ok: false, error: { name: err?.name || "Error", message: err?.message || String(err), detail: err?.detail ?? null } });
    } finally { host.calls.delete(id); }
  };
  scope.postMessage({ type: "ready" });
  return host;
}
