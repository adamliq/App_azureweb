// The compute ladder (DESIGN.md 10.1, 10.3): picks a rung from the capabilities and the
// benchmark (or a forced choice), owns the pool and the scoring runtimes, and falls down a rung
// when the GPU device is lost, re-running the interrupted call (results are identical).
//
//   gpu    WebGPU candidates + exact CPU re-score; plan stages on the pool
//   wasm   WASM SIMD kernels in P pool workers
//   js     JS typed-array kernels in P pool workers
//   single P = 0: everything in the engine worker (WASM kernels when allowed)
//   main   P = 0 on the page thread (the engine runs there; same runtime as single)

import { Pool } from "./pool.js";
import { ShardRuntime } from "./shards.js";
import { runStage } from "./executor.js";
import { benchRuntimes, chooseRung } from "./bench.js";
import { capsDigest, poolSize } from "./caps.js";
import { GpuScorer, GpuRuntime } from "../gpu/scorer.js";
import { GpuLost, deviceState } from "../gpu/device.js";

/** Did this error come from losing the GPU? (device.lost may resolve just after the failure) */
async function gpuGone(e, rt) {
  if (e instanceof GpuLost) return true;
  if (rt.rung !== "gpu") return false;
  if (rt.disabled.gpu) return true;
  const d = deviceState();
  if (d && !d.lost) await Promise.race([d.device.lost, new Promise((r) => setTimeout(r, 500))]);
  return !!deviceState()?.lost || !!rt.disabled.gpu;
}
import { linkPass } from "../vdb/links.js";
import "./tasks.js";

export const RUNGS = ["gpu", "wasm", "js", "single", "main"];
const NEXT = { gpu: "wasm", wasm: "js", js: "single", single: "single", main: "main" };

export function available(caps, { hasPool = true } = {}) {
  return {
    gpu: !!caps.gpu && hasPool,
    wasm: !!caps.wasmSimd && hasPool,
    js: hasPool,
    single: true,
    main: true,
  };
}

export class Runtime {
  /** opts: {caps, spawn (name, i) → worker | null, P, forced ("auto" | rung), cacheFs, build,
   *  emit(event), env (pool env), benchRows} */
  static async create(opts) {
    const rt = new Runtime(opts);
    await rt.init();
    return rt;
  }

  constructor({ caps, spawn = null, P = null, forced = "auto", cacheFs = null, build = "dev", emit = () => {}, env = {}, benchRows = 20000, mainThread = false } = {}) {
    Object.assign(this, { caps, spawn, forced, cacheFs, build, emit, env, benchRows, mainThread });
    this.Pwanted = P ?? poolSize(caps);
    this.pool = null; this.shards = null; this.gpu = null;
    this.rung = null; this.kernel = "js"; this.decision = null; this.disabled = {};
  }

  async _startPool(P) {
    if (this.pool) this.pool.terminate();
    if (!P || !this.spawn) { this.pool = new Pool({ size: 0, env: this.env }); return 0; }
    try {
      this.pool = await new Pool({ size: P, spawn: this.spawn, env: this.env }).start();
      return P;
    } catch (e) {
      this.emit({ type: "log", level: "warn", message: `pool workers did not start (${e.message}); running in the engine worker` });
      this.pool?.terminate();
      this.pool = new Pool({ size: 0, env: this.env });
      return 0;
    }
  }

  async init() {
    const P = this.mainThread ? 0 : await this._startPool(this.Pwanted);
    this.P = P;
    const avail = available(this.caps, { hasPool: P > 0 });
    this.avail = avail;
    let rung = this.forced;
    if (rung && rung !== "auto") {
      if (!RUNGS.includes(rung)) throw new Error(`unknown rung ${rung}`);
      if (!avail[rung]) {
        this.emit({ type: "log", level: "warn", message: `rung ${rung} is unavailable here; falling back` });
        while (!avail[rung]) rung = NEXT[rung] === rung ? "single" : NEXT[rung];
      }
      this.decision = { rung, forced: true };
    } else {
      this.decision = await this._decide();
      rung = this.decision.rung;
    }
    await this._enter(rung);
  }

  /** setRung, stepping down when the GPU cannot be brought up now (a cached or forced 'gpu'
   * decision whose requestDevice or shader compilation fails this time). */
  async _enter(rung) {
    for (;;) {
      try { await this.setRung(rung); return; }
      catch (e) {
        if (rung !== "gpu") throw e;
        this.disabled.gpu = e.message;
        this.avail.gpu = false;
        this.gpu = null;
        rung = NEXT.gpu;
        while (!this.avail[rung]) rung = NEXT[rung] === rung ? "single" : NEXT[rung];
        this.emit({ type: "log", level: "warn", message: `the GPU did not start (${e.message}); running on ${rung}` });
        this.decision = { ...this.decision, rung, fellBack: `gpu: ${e.message}` };
      }
    }
  }

  async _decide(force = false) {
    const digest = capsDigest(this.caps, this.build) + `|P${this.P}`;
    if (!force && this.cacheFs) {
      try {
        const b = await this.cacheFs.read("caps.json");
        if (b) {
          const c = JSON.parse(new TextDecoder().decode(b));
          if (c.digest === digest && c.decision) return { ...c.decision, cached: true };
        }
      } catch { /* re-run */ }
    }
    const cands = [];
    if (this.avail.gpu) {
      try { cands.push({ name: "gpu", runtime: await this._gpuRuntime() }); }
      catch (e) { this.disabled.gpu = e.message; }
    }
    if (this.avail.wasm) cands.push({ name: "wasm", runtime: new ShardRuntime(this.pool, { kernel: "wasm" }) });
    if (this.avail.js) cands.push({ name: "js", runtime: new ShardRuntime(this.pool, { kernel: "js" }) });
    const single = new ShardRuntime(new Pool({ size: 0, env: this.env }), { kernel: this.caps.wasmSimd ? "wasm" : "js" });
    cands.push({ name: "single", runtime: single });
    const t0 = Date.now();
    const b = await benchRuntimes(cands, { rows: this.benchRows });
    for (const c of cands) if (c.runtime instanceof ShardRuntime) await c.runtime.drop();
    for (const r of b.results) if (!r.ok) this.disabled[r.name] = r.error;
    const rung = chooseRung(b.results);
    const decision = { rung, P: this.P, timings: b.results.map(({ name, ok, ms, warmMs, error }) => ({ name, ok, ms, warmMs, error })),
      refMs: b.refMs, benchMs: Date.now() - t0, rows: b.rows, queries: b.queries };
    if (this.cacheFs) {
      try { await this.cacheFs.write("caps.json", new TextEncoder().encode(JSON.stringify({ digest, decision }))); } catch { /* best effort */ }
    }
    return decision;
  }

  async _gpuRuntime() {
    if (this.gpu) return this.gpu;
    const scorer = await GpuScorer.create({ onLost: (why) => this._lost(why) });
    this.gpu = new GpuRuntime(scorer);
    return this.gpu;
  }

  _lost(why) {
    if (this.disabled.gpu && !this.gpu) return;
    if (this.rung === "gpu") {
      this.emit({ type: "capsChanged", reason: `GPU device lost (${why}); continuing on ${NEXT.gpu}` });
    }
    this.disabled.gpu = `device lost: ${why}`;
    this.avail.gpu = false;
    this.gpu = null;
  }

  async setRung(rung) {
    if (!RUNGS.includes(rung)) throw new Error(`unknown rung ${rung}`);
    if (this.shards) await this.shards.drop();
    this.rung = rung;
    const pool = rung === "single" || rung === "main" ? new Pool({ size: 0, env: this.env }) : this.pool;
    this.kernel = rung === "js" ? "js" : rung === "wasm" ? "wasm" : this.caps.wasmSimd ? "wasm" : "js";
    this.shards = new ShardRuntime(pool, { kernel: this.kernel });
    this.scoring = rung === "gpu" ? await this._gpuRuntime() : this.shards;
    this.emit({ type: "capsChanged", rung, P: this.P, kernel: this.kernel });
  }

  /** store.searchMany through the current rung; a lost GPU re-runs the call one rung down. */
  async searchMany(store, Q, k, entities, ownIds, opts = {}) {
    for (;;) {
      try {
        return await store.searchMany(Q, k, entities, ownIds, { ...opts, runtime: this.scoring });
      } catch (e) {
        if (!(await gpuGone(e, this))) throw e;
        this._lost(deviceState()?.lost || e.message);
        await this.setRung(NEXT[this.rung]);
      }
    }
  }

  async loo(store, rows) {
    for (;;) {
      try { return await store.loo(rows, { runtime: this.scoring }); }
      catch (e) {
        if (!(await gpuGone(e, this))) throw e;
        this._lost(deviceState()?.lost || e.message);
        await this.setRung(NEXT[this.rung]);
      }
    }
  }

  /** The cluster linking pass (vdb/links.js), with GPU candidates on R0. */
  async links(Q, thr, entities, { dim = 2048 } = {}) {
    for (;;) {
      try {
        if (this.rung === "gpu" && this.gpu) return await linkPass(Q, thr, entities, { dim, candidates: (ix, q, t) => this.gpu.linkCandidates(ix, q, t) });
        return linkPass(Q, thr, entities, { dim });
      } catch (e) {
        if (!(await gpuGone(e, this))) throw e;
        this._lost(deviceState()?.lost || e.message);
        await this.setRung(NEXT[this.rung]);
      }
    }
  }

  runStage(spec, opts = {}) { return runStage(spec, { pool: this.rung === "single" || this.rung === "main" ? new Pool({ size: 0, env: this.env }) : this.pool, ...opts }); }

  async bench({ force = true } = {}) {
    this.decision = await this._decide(force);
    if (this.forced === "auto") await this._enter(this.decision.rung);
    else this.decision = { ...this.decision, forced: true };   // measured, but the rung stays as forced
    return this.decision;
  }

  /** Pool workers the current rung uses (0 on single and main). */
  get activeP() { return this.rung === "single" || this.rung === "main" ? 0 : this.P; }

  status() {
    return { rung: this.rung, P: this.activeP, poolWorkers: this.P, kernel: this.kernel, decision: this.decision, disabled: { ...this.disabled }, available: { ...this.avail },
      gpu: this.caps.gpu, gpuStats: this.gpu?.stats || null };
  }

  terminate() { this.pool?.terminate(); this.gpu?.release(); }
}
