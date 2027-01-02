// The browser engine's public face: the port's entry points, and the engine-worker methods of
// DESIGN.md section 12 that run the analysis (registered with worker/host.js).
//
// The methods keep the baseline state and the runs in memory (one engine per worker). Inputs
// are IR files ({name, data: ArrayBuffer}, gzip or plain); the view queries over a run
// (anomalies, session, patterns, campaigns, ...) are answered by the page's ReportModel over the
// run's report, so the views see the same shapes for engine runs and imported Python reports.

import { Config, FIELD_TYPES } from "./config.js";
import { RecordReader, Interner } from "./records.js";
import { SLICE_CATEGORY, KEY as CISA_KEY, tables as cisaTables, matcherOfIds as cisaMatcherOfIds } from "./cisa.js";
import { PlanBuilder } from "./plan.js";
import { BaselineSink, SlicedBuild, cacheInputs, memoryStore, joinCarryS } from "./sliced.js";
import { openStore, quotaGuard, cacheNames, CACHE_IDLE_TTL_H } from "./partials.js";
import { scrubText } from "../ingest/scrub.js";
import { State, buildBaseline, detect, extendBaseline, tune } from "./pipeline.js";
import { analyseAll } from "./analyst.js";
import { canonical, canonicalChunks } from "./pyjson.js";
import { TextSink } from "./jsonout.js";
import "./extras.js";
import "./patternrun.js";
import { registerMethods } from "../worker/host.js";
import { IrReader, SCHEMA, DROP } from "./ir.js";
import { collect, splunkSource, isPlanned } from "../ingest/collect.js";
import { Target, TargetError, targetParams } from "./target.js";
import { lookupReport } from "./lookup.js";
import { Ticker } from "../compute/sched.js";
import { ReportModel } from "../ui/model/report.js";
import * as CTX from "./context.js";
import * as AL from "./allowlist.js";
import { withLock, holdLock, lockName } from "../vdb/locks.js";
import { ContextFetcher, Semaphore, makeInput } from "../ingest/context.js";
import { PAD_DEFAULT } from "../ingest/spl.js";
import { Tracker, planStages } from "./progress.js";
import { estimate, deviceBudget, verdict, rowsThatFit, MEM, rowsThatFitBaseline, baselineRowsMax, estimateBaseline, rowsThatFitSliced, estimateSliced } from "./memmodel.js";
import { BB } from "../ingest/plan.js";
import { Watchdog, MemoryGuardError, preflight as memPreflight, allowOf, planRows, preflightBaseline, baselinePlanRows } from "./watchdog.js";
import { checkSampling } from "./sampling.js";
import { spillRun, loadRun } from "./runspill.js";
import { stateDigests, walkDigests } from "./statedigest.js";
import { checkName } from "../vdb/statefs.js";

export { runIr } from "./run.js";
export { Config } from "./config.js";
export { recordsOf } from "./records.js";
export { runPlan } from "./plan.js";
export { buildBaseline, detect, extendBaseline, tune, State } from "./pipeline.js";
export { analyseAll, heuristicAnalysis, heuristicRisk } from "./analyst.js";
export { canonical } from "./pyjson.js";
export { Target, TargetError, parseTargets, splitItems } from "./target.js";
export { lookupReport, parseQuery } from "./lookup.js";
export * as ipstats from "./ipstats.js";
export * as assets from "./assets.js";
export { portalUrl, parseResourceId, resourceEntry } from "./azres.js";
export { LIBRARY, LIBRARY_VERSION, Matcher, buildView } from "./patterns.js";
export { estimate, deviceBudget, verdict, rowsThatFit, MEM } from "./memmodel.js";
export { Watchdog, MemoryGuardError } from "./watchdog.js";

/** The cache directory name of a baseline name (vdb/statefs.js checkName rules; anything else: "baseline") */
function checkCacheName(n) {
  try { return checkName(String(n || "baseline")); } catch { return "baseline"; }
}

/** The cache inputs of a planned baseline window (design 8.1, 10): the partial keys, census
 * signatures and seal of each cell. Shared by the build and the Data card's preview. */
function planCacheInputs(cfg, p, { source = null, macros = null, now = () => Date.now(), ttlH = CACHE_IDLE_TTL_H, reuse = true } = {}) {
  const pi = p.planInputs || {};
  return cacheInputs(cfg, p.cells, { J: joinCarryS(cfg), pad: p.pad, census: { census: p.census || [], xcensus: pi.ctx?.xcensus || [], fine: pi.ctx?.fine || null },
    src: { kind: "splunk", extras: (p.slices || []).some((x) => x.kind === "extras"), cisa: !!source?.cisa, marks: !!source?.marks, macros },
    planTimeS: Number.isFinite(Number(pi.at)) ? Number(pi.at) / 1000 : now() / 1000, reuse,
    ttlS: Math.round((Number(ttlH) >= 0 ? Number(ttlH) : CACHE_IDLE_TTL_H) * 3600) });
}

/** Free storage a run spill needs before it is tried (O8); below it the run is released as a stub */
const SPILL_MIN_FREE = 256 * 2 ** 20;

/** openRun (and the views) on a run released to free memory (splunk/PERFORMANCE.md "Memory guard") */
export class RunReleased extends Error {
  constructor(runId) {
    super(`run ${runId} was released to free memory for a later Analyse: export runs you want to keep, or run it again`);
    this.name = "RunReleased";
    this.detail = { code: "run_released", runId };
  }
}

// ------------------------------------------------------------------------------ files

const isGzip = (b) => b.length > 2 && b[0] === 0x1f && b[1] === 0x8b;

const isBlob = (d) => typeof Blob !== "undefined" && d instanceof Blob;

/** {gz, size} of an IR file's data (bytes, or a File/Blob read for its first two bytes only: O9) */
export async function fileInfo(data) {
  if (isBlob(data)) {
    const h = new Uint8Array(await data.slice(0, 2).arrayBuffer());
    return { gz: h[0] === 0x1f && h[1] === 0x8b, size: data.size };
  }
  const u = data instanceof Uint8Array ? data : new Uint8Array(data);
  return { gz: u[0] === 0x1f && u[1] === 0x8b, size: u.byteLength };
}

/** The text of an IR file (gzip is decompressed with the platform's DecompressionStream) */
export async function fileText(data) {
  if (isBlob(data)) data = new Uint8Array(await data.arrayBuffer());
  let b = data instanceof Uint8Array ? data : new Uint8Array(data);
  if (isGzip(b)) {
    const ds = new Blob([b]).stream().pipeThrough(new DecompressionStream("gzip"));
    b = new Uint8Array(await new Response(ds).arrayBuffer());
  }
  return new TextDecoder("utf-8").decode(b);
}

/**
 * The text of an IR file as pieces, streamed (splunk/PERFORMANCE.md): the bytes go through the
 * platform's DecompressionStream when gzipped and TextDecoderStream, so neither the inflated
 * bytes nor the whole text is ever held (a 1M-row day is ~430 MB of text, near V8's string
 * limit). Falls back to fileText where the streams are missing.
 */
export async function* fileTextPieces(data) {
  // a File or Blob (O9) is streamed from its own storage: its bytes never enter the JS heap whole
  const blob = isBlob(data);
  const b = blob ? null : data instanceof Uint8Array ? data : new Uint8Array(data);
  const gz = blob ? (await fileInfo(data)).gz : isGzip(b);
  if (typeof TextDecoderStream === "undefined" || (gz && typeof DecompressionStream === "undefined")) {
    yield await fileText(blob ? data : b);
    return;
  }
  let st = blob ? data.stream() : new Blob([b]).stream();
  if (gz) st = st.pipeThrough(new DecompressionStream("gzip"));
  const rd = st.pipeThrough(new TextDecoderStream("utf-8")).getReader();
  try {
    for (;;) {
      const { value, done } = await rd.read();
      if (done) return;
      if (value) yield value;
    }
  } finally { rd.releaseLock(); }
}

/** Field names of a category's slots (web or extras), for the IR diagnostics. */
function slotNames(cat) {
  if (SCHEMA.web[cat]) return SCHEMA.web[cat].fields;
  if (SCHEMA.extras[cat]) return SCHEMA.extras[cat].slots.map((x) => x.name);
  return null;
}

/** IR diagnostics (DESIGN.md 13.6), accumulated row by row: rows per category, fill rate of
 *  every slot, rows the extra-source prefilters dropped (by parser counter). */
export class IrDiag {
  constructor() { this.cats = {}; }
  row(row) {
    const cats = this.cats, cat = row[0];
    if (cat === DROP) {
      const key = row[SCHEMA.drop.key_slot + 1] || "unknown", src = row[9] || "unknown";
      const d = (cats[src] ||= { rows: 0, filled: {}, rejected: {} });
      d.rejected[key] = (d.rejected[key] || 0) + 1;
      return;
    }
    const names = slotNames(cat);
    if (!names) return;
    const d = (cats[cat] ||= { rows: 0, filled: {}, rejected: {} });
    d.rows++;
    for (let k = 0; k < names.length; k++) if (row[k + 1]) d.filled[names[k]] = (d.filled[names[k]] || 0) + 1;
  }
  result() {
    const cats = this.cats, out = {};
    for (const cat of Object.keys(cats).sort()) {
      const d = cats[cat], names = slotNames(cat) || [];
      out[cat] = { rows: d.rows, rejected: d.rejected,
        fill: Object.fromEntries(names.map((n) => [n, d.rows ? (d.filled[n] || 0) / d.rows : 0])) };
    }
    return { categories: out };
  }
}

/** IR diagnostics of whole texts (see IrDiag) */
export function irDiagnostics(textList) {
  const diag = new IrDiag();
  for (const text of textList) {
    const r = new IrReader((row) => diag.row(row));
    r.push(text);
    r.end();
  }
  return diag.result();
}

// --------------------------------------------------------------------------- config

/** Validate a config overlay: [{key: value} accepted, [messages]] */
export function checkConfig(over) {
  const ok = {}, errors = [];
  if (!over || typeof over !== "object" || Array.isArray(over)) return [ok, ["the config must be a JSON object"]];
  for (const [k, v] of Object.entries(over)) {
    const t = FIELD_TYPES[k];
    if (t === undefined) { errors.push(`${k}: unknown setting`); continue; }
    const good = t === "float" || t === "int" ? typeof v === "number" && Number.isFinite(v) && (t === "float" || Number.isInteger(v))
      : t === "bool" ? typeof v === "boolean"
        : t === "str" ? typeof v === "string"
          : t === "list" ? Array.isArray(v)
            : t === "dict" ? v !== null && typeof v === "object" && !Array.isArray(v) : true;
    if (good) ok[k] = v;
    else errors.push(`${k}: expected ${t}`);
  }
  return [ok, errors];
}

// --------------------------------------------------------------------------- session

/** One engine's in-memory state: the config, the baseline state and the runs */
export class EngineSession {
  constructor() {
    this.cfg = new Config();
    this.state = null;
    this.baselineName = null;
    this.tuned = null;
    this.runs = new Map();
    this.current = null;
    this.seq = 0;
    this.ctxRuns = new Map();     // runId -> {gen, pending, input, feedSha, error, window, fetchWindow, target}
    // the memory guard (splunk/PERFORMANCE.md "Memory guard"): the budget's inputs (the host sets
    // them per call), on/off (off only in tests: it never changes a report), released run stubs
    this.memEnv = {};
    this.memGuard = true;
    this.released = new Map();
    this.keepRuns = 2;
    // O8: released runs are written here (vdb/fs.js, this tab's runs/ folder) and read back when
    // opened; null (tests, no storage): a released run is a stub only, as before
    this.spillFs = null;
    this.loading = new Map();
    // the IP allow-list (DESIGN.md 29, splunk/DESIGN.md 27): the user's current entries (the host
    // reads them from settings/allowlist.json) and their digest; null until read
    this.alEntries = null;
    this.alDigest = null;
  }

  // ------------------------------------------------------------------ IP allow-list

  /** The run's effective threat list (static threat_ips plus its ip_intel feed): its addresses are conflicts */
  alThreatOf(m) {
    if (Array.isArray(m.alThreat)) return m.alThreat;
    const cfg = (this.state ? this.state.cfg : this.cfg).toDict();
    const st = [...(cfg.threat_ips || [])];
    const cr = this.ctxRuns.get(m.runId);
    // a run read back from storage: its stored threat_intel conflicts are kept (null) unless it
    // was never allow-listed; then the static list and its context feed are what it was scored with
    if (Object.prototype.hasOwnProperty.call(m.r, "allowlist")) return null;
    return cr?.input ? CTX.threatList(cr.input, st).list : st;
  }

  /**
   * Put the current allow-list on a run (in place), unless it is read-only or already carries
   * this list. An empty list strips the marks (the report is then byte-identical to one never
   * allow-listed). The model is re-indexed and a spilled copy is stale. → whether it changed.
   */
  alSync(m, { force = false } = {}) {
    if (!m || m.readOnly || this.alEntries === null) return false;
    const has = Object.prototype.hasOwnProperty.call(m.r, "allowlist");
    if (!this.alEntries.length && !has) return false;
    if (!force && has && m.r.allowlist?.digest === this.alDigest) return false;
    AL.apply(m.r, this.alEntries, this.alThreatOf(m));
    m.alReindex?.();
    m.spillPath = null;
    return true;
  }

  // ------------------------------------------------------------------ memory guard

  /** the bytes this tab may use for one Analyse */
  memBudget() { return deviceBudget(this.memEnv || {}); }

  /** about how many bytes a kept run's report holds */
  runBytes(m) {
    const s = m.summary();
    return (Number(s.sessions) || 0) * MEM.session;
  }

  /** estimate() inputs other than the rows: the state, the kept runs, the pool, learn and detail */
  memBase({ learn = false, detail = true, cold = false, keep = null } = {}) {
    let runs = 0;
    const ids = [...this.runs.keys()];
    const room = keep === null ? ids.length : Math.max(0, keep - 1);
    ids.forEach((id, i) => {
      const cr = this.ctxRuns.get(id);
      if (i >= ids.length - room || (cr && (cr.pending || cr.fetching))) runs += this.runBytes(this.runs.get(id));
    });
    return { baseSessions: cold || !this.state ? 0 : this.state.store.size, detail: detail || cold, learn: !!learn && !cold, cold,
      poolWorkers: Number(this.memEnv?.poolWorkers) || 0, retainedRunBytes: runs,
      partitions: Number((this.state ? this.state.cfg : this.cfg).partitions) || null };
  }

  /**
   * Release the engine runs beyond the newest `keep - 1` (the run about to start is the last
   * one kept). A run whose Splunk context post-pass is still pending is never released; the
   * current run moves to the newest kept one. → released run ids. listRuns keeps their stubs.
   * O8: with storage (spillFs), a released run's report is written there first (spilled: true)
   * and openRun reads it back; a run that cannot be written is released as a stub only, or with
   * `spillOnly` stays in memory.
   */
  async releaseRuns(keep = this.keepRuns, { spillOnly = false } = {}) {
    const ids = [...this.runs.keys()];
    const out = [];
    const room = Math.max(0, keep - 1);
    for (const id of ids.slice(0, Math.max(0, ids.length - room))) {
      const cr = this.ctxRuns.get(id);
      if (cr && (cr.pending || cr.fetching)) continue;
      const m = this.runs.get(id);
      const s = m.summary();
      const t = m.r?.target;
      const stub = { runId: id, label: m.label, source: m.source, readOnly: false, sessions: s.sessions, anomalies: s.anomalies, window: s.window,
        target: t ? { query: t.query, cidrs: t.cidrs, baseline: t.baseline || "used" } : null, released: true };
      const path = await this.spillOne(id, m, cr);
      if (!path && spillOnly) continue;
      if (path) Object.assign(stub, { spilled: true, path, gen: cr ? cr.gen + 1 : 0 });
      this.released.set(id, stub);
      if (cr) cr.gen++;
      this.runs.delete(id);
      this.ctxRuns.delete(id);
      out.push(id);
    }
    if (this.current !== null && !this.runs.has(this.current)) this.current = [...this.runs.keys()].pop() ?? null;
    return out;
  }

  /**
   * Undo the moves of an Analyse that did not finish (detect's moveOut): the runs it moved to
   * storage are read back in their old order, and the open run is the one open before. A run that
   * cannot be read back stays listed as stored (it opens from there).
   */
  async restoreRuns({ order, current, ids }) {
    const back = new Map();
    for (const id of ids) {
      const stub = this.released.get(id);
      if (!stub?.spilled || this.runs.has(id)) continue;
      try {
        const { report, meta } = await loadRun(this.spillFs, stub.path);
        const model = new ReportModel(report, { runId: id, label: meta?.label ?? stub.label, source: meta?.source ?? "engine", readOnly: !!meta?.readOnly });
        model.spillPath = stub.path;
        const c = meta?.ctx;
        back.set(id, { model, ctx: { gen: stub.gen || 0, pending: false, input: c?.input ?? null, feedSha: c?.feedSha ?? null, error: c?.error ?? null,
          ...(c?.input ? { window: c.window, fetchWindow: c.fetchWindow, target: c.target } : {}) } });
      } catch { /* stays stored */ }
    }
    if (!back.size) return;
    const runs = new Map(), ctxRuns = new Map();
    for (const id of order) {
      const b = back.get(id);
      if (b) { runs.set(id, b.model); ctxRuns.set(id, b.ctx); this.released.delete(id); }
      else if (this.runs.has(id)) { runs.set(id, this.runs.get(id)); if (this.ctxRuns.has(id)) ctxRuns.set(id, this.ctxRuns.get(id)); }
    }
    for (const [id, m] of this.runs) if (!runs.has(id)) { runs.set(id, m); if (this.ctxRuns.has(id)) ctxRuns.set(id, this.ctxRuns.get(id)); }
    for (const [id, c] of this.ctxRuns) if (!ctxRuns.has(id)) ctxRuns.set(id, c);
    this.runs.clear(); this.ctxRuns.clear();
    for (const [id, m] of runs) this.runs.set(id, m);
    for (const [id, c] of ctxRuns) this.ctxRuns.set(id, c);
    for (const id of back.keys()) this.alSync(this.runs.get(id));
    if (current !== null && runs.has(current)) this.current = current;
  }

  /** Write one run to spillFs (O8) → its path, or null (no storage, full, or a value it cannot keep). */
  async spillOne(id, m, cr) {
    const fs = this.spillFs;
    if (!fs) return null;
    if (m.spillPath) return m.spillPath;        // read back and unchanged since: the file is current
    const path = `${id}.wprun.gz`;
    try {
      const e = typeof fs.estimate === "function" ? await fs.estimate().catch(() => null) : null;
      if (e && Number(e.quota) > 0 && Number(e.quota) - Number(e.usage || 0) < SPILL_MIN_FREE) return null;
      const ctx = cr ? { feedSha: cr.feedSha ?? null, input: cr.input ?? null, error: cr.error ?? null, window: cr.window ?? null,
        fetchWindow: cr.fetchWindow ?? null, target: cr.target ?? null } : null;
      await spillRun(fs, path, m.r, { label: m.label, source: m.source, readOnly: !!m.readOnly, ctx });
      return path;
    } catch { return null; }
  }

  /**
   * The run's model, read back from storage first when it was spilled (O8): the run becomes the
   * newest kept one and the oldest beyond keepRuns are released (spilled) in its place.
   */
  async load(runId) {
    const id = runId || this.current;
    if (this.runs.has(id)) return this.runs.get(id);
    const stub = this.released.get(id);
    if (!stub || !stub.spilled || !this.spillFs) return this.model(runId);
    if (!this.loading.has(id)) {
      this.loading.set(id, (async () => {
        try {
          const { report, meta } = await loadRun(this.spillFs, stub.path);
          if (this.runs.has(id)) return this.runs.get(id);
          const model = new ReportModel(report, { runId: id, label: meta?.label ?? stub.label, source: meta?.source ?? "engine", readOnly: !!meta?.readOnly });
          model.spillPath = stub.path;
          await this.releaseRuns(this.keepRuns);
          this.released.delete(id);
          this.runs.set(id, model);
          const c = meta?.ctx;
          this.ctxRuns.set(id, { gen: stub.gen || 0, pending: false, input: c?.input ?? null, feedSha: c?.feedSha ?? null, error: c?.error ?? null,
            ...(c?.input ? { window: c.window, fetchWindow: c.fetchWindow, target: c.target } : {}) });
          // the allow-list may have changed while the run was in storage (R19: never a read-only run)
          this.alSync(model);
          if (this.current === null) this.current = id;
          return model;
        } finally { this.loading.delete(id); }
      })());
    }
    return this.loading.get(id);
  }

  /** Remove a run (kept or released) and its spilled file */
  async deleteRun(runId) {
    const stub = this.released.get(runId);
    const m = this.runs.get(runId);
    const path = stub?.path || m?.spillPath || null;
    const deleted = this.runs.delete(runId) || this.released.delete(runId);
    this.ctxRuns.delete(runId);
    if (this.current === runId) this.current = [...this.runs.keys()].pop() ?? null;
    if (path && this.spillFs) await this.spillFs.remove(path).catch(() => {});
    return deleted;
  }

  /**
   * The memory estimate of a planned (or bare) live window for the page's preflight dialog:
   * {est, budget, verdict, fits, limitRows, overLimit, liveRows, parts}. `plan` from planIr.
   */
  memEstimate({ plan = null, learn = false, detail = true, baseline = true, files = null, kind = null } = {}) {
    if (kind === "baseline") {
      // 0.1.8 (design 5.1, 8.3): the baseline model; rowsMax is the Row budget input's maximum
      const budget = this.memBudget();
      const mb = this.memBase({ learn: false, detail: false, cold: true, keep: this.spillFs ? this.keepRuns : null });
      const base = { baseSessions: this.state ? this.state.store.size : 0, retainedRunBytes: mb.retainedRunBytes, poolWorkers: mb.poolWorkers, partitions: mb.partitions };
      const { rows, fetch } = baselinePlanRows(plan);
      // 0.1.9 (design 5.3): the sliced model for a plan with cells (and for a bare request when
      // this tab builds in cells)
      const sliced = this.sliced !== false && (plan ? Array.isArray(plan.cells) && plan.cells.length > 0 : true);
      const store = this.cacheEnv?.ufs && this.cacheEnv.persistent !== false ? "opfs" : "memory";
      const est = sliced ? estimateSliced({ ...base, rows, cells: plan?.cells?.length || null, concurrency: plan?.concurrency ?? 2, store,
        ...(plan?.cells?.length ? { cellRows: Math.max(0, ...plan.cells.map((c) => Number(c.estRows) || 0)) } : {}) })
        : estimateBaseline({ ...base, rows, fetchRows: fetch, concurrency: plan?.concurrency ?? 2 });
      return { kind: "baseline", est: est.peak, retained: est.retained, parts: est.parts, budget: budget.bytes, budgetSource: budget.source, deviceGB: budget.deviceGB,
        verdict: verdict(est.peak, budget), fits: sliced ? rowsThatFitSliced(budget, { ...base, concurrency: 4, store }) : rowsThatFitBaseline(budget, { ...base, concurrency: 4 }),
        rowsMax: this.baselineRowsMax({ sliced }), rows, fetchRows: fetch, model: MEM.version, mode: sliced ? "sliced" : "oneshot", store: sliced ? store : null };
    }
    const cold = baseline === false;
    // the runs beyond keepRuns leave memory before the fetch only when they can be stored (detect)
    const base = this.memBase({ learn, detail, cold, keep: this.spillFs ? this.keepRuns : null });
    const budget = this.memBudget();
    let live = 0, fetch = 0;
    if (plan) ({ live, fetch } = planRows(plan));
    else if (files) live = fetch = Math.round((Number(files.bytes) || 0) / MEM.refRowBytes);
    const est = estimate({ ...base, liveRows: live, fetchRows: fetch });
    const fits = rowsThatFit(budget, { ...base, fetchRatio: live > 0 ? fetch / live : 1 }, { frac: 1 });
    // S6 "Analyse without detail": the same window with detail off (never for a cold run, whose
    // detail is forced on): offered by the dialog when only it fits
    const off = cold || !detail ? null : estimate({ ...base, detail: false, liveRows: live, fetchRows: fetch });
    return { est: est.peak, retained: est.retained, parts: est.parts, budget: budget.bytes, budgetSource: budget.source, deviceGB: budget.deviceGB,
      verdict: verdict(est.peak, budget), fits: plan && plan.limitRows ? Math.min(fits, plan.limitRows) : fits, limitRows: plan?.limitRows ?? null,
      overLimit: !!plan?.overLimit, liveRows: live, fetchRows: fetch, rowsPerEvent: plan?.rowsPerEvent ?? null, runs: this.runs.size,
      keepRuns: this.keepRuns, spill: !!this.spillFs, model: MEM.version,
      detailOff: off ? { est: off.peak, retained: off.retained, verdict: verdict(off.peak, budget) } : null };
  }

  getConfig() { return { config: this.cfg.toDict(), state: this.state ? this.state.cfg.toDict() : null }; }

  setConfig({ config = {}, replace = false } = {}) {
    const [ok, errors] = checkConfig(config);
    const base = replace ? {} : this.cfg.toDict();
    this.cfg = Config.fromDict({ ...base, ...ok });
    return { config: this.cfg.toDict(), errors };
  }

  resetConfig() { this.cfg = new Config(); return { config: this.cfg.toDict() }; }

  /**
   * Keep the config, the baseline state and the tune result aside (one slot), so a scratch
   * baseline can be built, tuned and scored (the demo's targeted run, which starts from Python's
   * reference state) and the analyst's own state put back after. buildBaseline (replace),
   * setConfig and tune replace these objects rather than change them, so the kept ones stay as
   * they were. Runs are not touched: a run's model holds its own report.
   */
  stashState() {
    this.stash = { cfg: this.cfg, state: this.state, baselineName: this.baselineName, tuned: this.tuned };
    return { stashed: true, baseline: !!this.state };
  }

  restoreState() {
    const k = this.stash;
    if (!k) return { restored: false };
    this.stash = null;
    this.cfg = k.cfg;
    this.state = k.state;
    this.baselineName = k.baselineName;
    this.tuned = k.tuned;
    return { restored: true, ...this.summary() };
  }

  /**
   * Stream the IR of a call into a PlanBuilder (MAP runs while the bytes arrive): the given
   * files (each decompressed and decoded piece by piece), or the slices of a Splunk plan fetched
   * now. The IR diagnostics are counted in the same pass. Records are never all held.
   */
  async ingest(what, { files, plan }, pb, { source = null, step = () => {}, signal = null, preflight = null, watchdog = null, replan = false } = {}) {
    const diag = new IrDiag();
    const onRow = (row) => diag.row(row);
    const onRecord = (rec) => pb.add(rec);
    // one string table for the whole ingest (O2): text cells come out flat and repeated values shared
    const interner = new Interner();
    let bytes = 0, next = 16 << 20, nextTick = 1 << 20;
    const tk = new Ticker(16);               // freeze gate (sleeping tabs) and page-thread yields
    if (files) {
      // progress v2: bytes read; a total only when no file is compressed (pieces count characters)
      const infos = await Promise.all(files.map((f) => fileInfo(f.data)));
      const gz = infos.some((x) => x.gz);
      const size = infos.reduce((n, x) => n + (x.size || 0), 0);
      step({ stage: "ingest", unit: "bytes", ...(gz ? {} : { total: size, totalKind: "exact" }), done: 0, detail: `${files.length} file${files.length === 1 ? "" : "s"}` });
      for (const f of files) {
        const rr = new RecordReader(onRecord, { onRow, slices: true, interner });   // + its ~end tag record
        for await (const piece of fileTextPieces(f.data)) {
          rr.push(piece);
          await tk.maybe();
          bytes += piece.length;
          if (bytes >= nextTick) {           // progress, and a cancellation point
            nextTick = bytes + (1 << 20);
            step({ stage: "ingest", done: bytes, count: null });
          }
          if (bytes >= next) {
            next = bytes + (16 << 20);
            // the watchdog: records so far, projected over the rest of the files when their size is known
            if (watchdog) watchdog.records(gz || !(bytes > 0) ? pb.records : Math.round(pb.records * Math.max(1, size / bytes)), "ingest");
            step({ stage: "ingest", detail: `${Math.round(bytes / 2 ** 20)} MB read, ${pb.records} records` });
          }
        }
        rr.end();
      }
      step({ stage: "ingest", done: bytes, detail: `${Math.round(bytes / 2 ** 20)} MB read, ${pb.records} records` });
      watchdog?.records(pb.records, "ingest", { final: true });
    } else if (plan) {
      if (!source) throw new Error(`${what}: Splunk windows need the app running inside Splunk Web; elsewhere pass IR files`);
      // O4: each chunk is parsed as soon as its slice and the slices before it are done (in plan
      // order, as before), so the window is never held as text; the parse stage then closes
      let nText = 0;
      const onText = async (text, slice) => {
        // 0.1.9 (design 6.5): a sliced baseline routes a slice's records to its cell's builder
        if (typeof pb.slice === "function") await pb.slice(slice);
        const rr = new RecordReader(onRecord, { onRow, interner });
        rr.push(text);
        rr.end();
        if (watchdog && (++nText & 15) === 0) watchdog.records(pb.records, "parse");
        await tk.maybe();
      };
      // 0.1.9 (design 4): MAP can take a slice back (PlanBuilder checkpoint and restore, the IR
      // diagnostics' counters), so collect streams the head-of-line slice as it arrives
      const rollback = this.headStream !== false && typeof pb.checkpoint === "function" ? {
        mark: async (slice) => ({ pb: await pb.checkpoint(slice), diag: structuredClone(diag.cats) }),
        undo: (m) => { pb.restore(m.pb); diag.cats = structuredClone(m.diag); },
      } : null;
      // the sink of a baseline learns its plan (cells or not) before the first slice
      const pf = typeof pb.setPlan === "function" ? async (p) => { await pb.setPlan(p); if (preflight) await preflight(p); } : preflight;
      // 0.1.9 (design 9, 10): the cells the store cannot give are fetched; each slice's end tag
      // goes to its cell (the flush feeds them)
      const sliced = typeof pb.slicesToFetch === "function";
      const got = await collect(source, plan, { purpose: what === "buildBaseline" ? "baseline" : "live", signal, progress: step, preflight: pf, watchdog, onText,
        rollback, ...(replan ? { replan: true } : {}), ...(sliced ? { select: (p) => pb.slicesToFetch(p), onSliceEnd: (s, r) => pb.sliceEnd(s, r) } : {}) });
      this.lastFetch = { what, plan: got.plan, slices: got.slices, rows: got.rows, bytes: got.bytes, stream: got.stream || null,
        target: got.plan?.target || null };
      pb.fetchedPlan = got.plan;
      step({ stage: "parse", total: pb.records, totalKind: "exact", unit: "records", done: pb.records, detail: "parsed while fetching" });
      // ir.read_ir(slices=True): one record per complete slice with its ~end f29 (the chunks
      // carry no sentinel; the splitter kept the tag), from which report.cisa.status is derived
      for (const s of got.slices) {
        if (!s.complete) continue;
        const rec = { category: SLICE_CATEGORY, [CISA_KEY]: s.endTag || "" };
        if (typeof pb.sentinel === "function") pb.sentinel(rec, s.id); else onRecord(rec);
      }
      watchdog?.records(pb.records, "parse", { final: true });
    } else throw new Error(`${what}: no files and no plan`);
    this.lastIr = diag.result();
    return pb;
  }

  /**
   * The stored cells of this session's builds (design 8-11): the host sets
   * {ufs (the user's SubFs), udir (Web Lock names), jobs (compute/jobs.js Jobs), persistent (OPFS:
   * true; IndexedDB or memory storage: false, D3), ttlH, now}. Tests pass a MemoryFs. null: every
   * Splunk baseline keeps its cells in memory for the build (no resume, no reuse).
   */
  cacheSetup({ cfg, name, source, signal, step, job }) {
    const env = this.cacheEnv || null;
    const persistent = !!(env?.ufs && env.persistent !== false);
    const now = env?.now || (() => Date.now());
    const ttlH = env?.ttlH ?? CACHE_IDLE_TTL_H;
    const warn = (code, text) => step({ warn: { code, text }, quiet: true });
    const ctx = { job, lock: null, store: null, persistent };
    ctx.cacheFor = async (p) => {
      let macros = null;
      if (persistent && typeof source?.macroDigest === "function") macros = await source.macroDigest({ signal }).catch((e) => { if (e?.name === "AbortError") throw e; return null; });
      if (persistent && macros === null) warn("cache_off_macros", "The app's search macros could not be read, so stored slices are only used to resume this build.");
      if (persistent && env.udir && !ctx.lock) {
        step({ quiet: true, detail: "waiting for another tab building this baseline" });
        ctx.lock = await holdLock(lockName(env.udir, name));
      }
      if (persistent && env.jobs) {
        const steps = ["plan", ...p.cells.map((c) => `cell:${c.i}`), "flush", "finalize"];
        // a build is a job (design 9): its plan and its cells, numbers and the name only
        if (!ctx.job) {
          ctx.job = await env.jobs.create("baseline", { earliest: p.window?.[0] ?? null, latest: p.window?.[1] ?? null, name,
            budgetRows: p.budget?.rows ?? null, budgetSource: p.budget?.source ?? null, minBp: p.minBp ?? null, extras: p.slices.some((x) => x.kind === "extras") }, steps);
        }
        const st0 = ctx.job.steps[0];
        if (st0?.out?.planId !== p.id) {
          // a new plan (the first, or a re-plan: k, sessions, the one-shot's): its steps and plan.json
          if (st0?.out) ctx.job.steps = steps.map((n) => ({ name: n, done: false, out: null }));
          // numbers, fixed words and the name (a baseline plan has no target)
          await env.jobs.fs.write(`${ctx.job.dir}/plan.json`, new TextEncoder().encode(JSON.stringify(p)));
          ctx.job.steps[0].done = true;
          ctx.job.steps[0].out = { planId: p.id, cells: p.cells.length, mode: "sliced", store: "opfs" };
        }
        ctx.job.status = "running";
        ctx.job.error = null;
        await ctx.job.save();
      }
      const store = persistent ? await openStore(env.ufs, name, { now, ttlH, jobId: ctx.job?.id ?? null, onWarn: warn,
        ensureSpace: quotaGuard(env.ufs, { udir: env.udir || null, now, ttlH, self: name }) }) : memoryStore();
      if (macros === null) store.crossJob = false;
      if (persistent) await store.sweep().catch(() => 0);
      ctx.store = store;
      const cache = planCacheInputs(cfg, p, { source, macros, now, ttlH, reuse: persistent });
      return { store, cache };
    };
    let saving = Promise.resolve();
    ctx.onCell = async (k, info) => {
      const j = ctx.job;
      if (!j) return;
      const st = j.steps.find((x) => x.name === `cell:${k}`);
      if (st) { st.done = true; st.out = { how: info.how, records: info.records }; }
      // a restart (or a cell fetched after all) makes the later cells pending again
      for (const x of j.steps) { const m = /^cell:(\d+)$/.exec(x.name); if (m && Number(m[1]) > k) { x.done = false; x.out = null; } }
      saving = saving.then(() => j.save()).catch(() => {});
      await saving;
    };
    ctx.end = async (status, err = null) => {
      const j = ctx.job;
      try {
        if (j) {
          if (status === "done") for (const x of j.steps) { x.done = true; }
          j.status = status;
          if (err) j.error = { name: err?.name || "Error", message: scrubText(String(err?.message || err)) };
          await saving;
          await j.save().catch(() => {});
        }
        // a TTL of 0 keeps the cells only to resume: a finished build removes them
        if (status === "done" && ctx.store?.persistent && !(Number(ttlH) > 0) && env?.ufs) await env.ufs.remove(`blcache/${name}`).catch(() => {});
      } finally { ctx.lock?.release(); ctx.lock = null; }
    };
    return ctx;
  }

  async buildBaseline({ files = null, plan = null, name = "baseline", mode = "replace", minPct = null, budgetSource = null, resumeJob = null } = {}, { runtime = null, step = () => {}, source = null, signal = null, tr = null } = {}) {
    // 0.1.9 (design 9): a stopped build resumes from its job: the stored plan, its stored cells
    let job = null;
    if (resumeJob) {
      const env = this.cacheEnv;
      job = env?.jobs ? await env.jobs.load(String(resumeJob)) : null;
      if (!job || job.kind !== "baseline") throw new Error("no such baseline build to resume");
      const pb0 = await env.jobs.fs.read(`${job.dir}/plan.json`);
      if (!pb0) throw new Error("the stored plan of this build is missing");
      const sp = JSON.parse(new TextDecoder().decode(pb0));
      plan = sp;
      name = job.args?.name || name;
      files = null; mode = "replace";
    }
    if (plan && Array.isArray(plan.target) && plan.target.length) throw new Error("a baseline takes no target: plan the window without one");
    const append = mode === "append" && this.state;
    // R6: Append and a sample would give a fraction that describes neither part
    const appendRefusal = () => new MemoryGuardError("Append is not available for a sampled baseline; rebuild the window", { code: "append_sampled", stage: "plan", kind: "baseline" });
    if (append && this.state.sampling) throw appendRefusal();
    const cfg = append ? this.state.cfg : Config.fromDict(this.cfg.toDict());
    // 0.1.9 (design 6.5, D10): a Splunk baseline is built in cells (BaselineSink picks the sliced
    // build when the plan has cells); files, Append and the fallback run the one-shot
    this.lastSliced = null;
    const cc = plan && !files && !append && this.sliced !== false ? this.cacheSetup({ cfg, name: checkCacheName(name), source, signal, step, job }) : null;
    // the sliced watchdog (design 5.4) sees every cell done; the merge is checked first
    const hooks = { wd: null };
    const onCell = async (k, info) => {
      if (cc) await cc.onCell(k, info);
      if (hooks.wd?.kind === "sliced") hooks.wd.cellDone({ i: k, rows: info.records, sessions: info.sessions, carryRows: info.carryRows, tGroups: info.closedKeys });
    };
    const beforeFinalize = async (sessions) => { if (hooks.wd?.kind === "sliced") hooks.wd.finalizeCheck(sessions); };
    const sinkFor = (oneshot = false) => (plan && !files ? new BaselineSink(cfg, { purpose: append ? "detect" : "baseline", progress: step, oneshot: oneshot || !!append || this.sliced === false,
      cacheFor: cc ? cc.cacheFor : null, onCell, beforeFinalize })
      : new PlanBuilder(cfg, { purpose: append ? "detect" : "baseline", progress: step }));
    try {
      const out = await this._buildBaseline({ files, plan, name, append, minPct, budgetSource, cfg, sinkFor, appendRefusal, hooks, store: cc?.persistent ? "opfs" : "memory" }, { step, source, signal, tr });
      await cc?.end("done");
      return out;
    } catch (e) {
      // stopped (Stop, a closed tab's abort) or failed: both resumable from the stored cells
      await cc?.end(e?.name === "AbortError" ? "stopped" : "failed", e).catch(() => {});
      throw e;
    }
  }

  async _buildBaseline({ files, plan, name, append, minPct, budgetSource, cfg, sinkFor, appendRefusal, hooks = {}, store = "memory" }, { step, source, signal, tr }) {
    let pb = sinkFor();
    const sliced = !files && !append && this.sliced !== false;
    const guardFor = () => { const g = this.baseGuardFor({ step, tr, append, sliced, store }); hooks.wd = g?.wd || null; return g; };
    // 0.1.8 (design 5): a Splunk window is planned within the memory budget (the Row budget
    // maximum, the minimum fraction), checked before any fetch (refusals, the baseline model)
    // and watched while it runs (stopped at 1.00 of the budget); a k far above the probe's
    // re-plans once within the budget. Files are read as before.
    let guard = !files && plan ? guardFor() : null;
    if (plan && !files && !isPlanned(plan)) plan = this.baselineReq(plan, { minPct, budgetSource, sliced });
    const pre = (p) => { if (append && p?.sampling) throw appendRefusal(); guard?.preflight(p); };
    let replanned = false, sessReplanned = false;
    // a join-span trip (design 6.6, D5), while the cells are fetched or merged: the cells from
    // the one that closed the key are fetched again, with the key sticky; beyond the sticky
    // bounds (or a key that pins the carry, R6) the one-shot over the same plan, within the
    // same memory preflight. A cell that was to come from the store and cannot (its carry in
    // differs after all, or its file failed its checks) is fetched then (need).
    let restarts = 0;
    const isFallback = (e) => e?.name === "MemoryGuardError" && e.fallback === true;
    const recover = async (e) => {
      for (;;) {
        if (isFallback(e)) {
          step({ warn: { code: "join_span_oneshot", text: "a join reference recurs across the build's 6-hour slices, so the window was built in one piece" }, quiet: true });
          this.lastSliced = { fallback: e.code, ...(pb.build ? { cells: pb.build.cells.length, restarts: pb.build.restarts } : {}) };
          let full = pb.plan;
          pb.build?.close();
          pb = sinkFor(true);
          // the one-shot over the same plan, checked on the one-shot model. A plan sized for the
          // sliced build may not fit in one piece: a default budget is planned again within the
          // one-shot's maximum from the cached census (usually a sample); a typed one is refused
          guard = this.baseGuardFor({ step, tr, append, sliced: false });
          hooks.wd = null;
          if (guard && full?.planInputs && source?.replan && (full.budget?.source ?? "default") !== "user") {
            let over = false;
            try { guard.preflight(full); } catch (e3) { if (e3?.code !== "over_budget") throw e3; over = true; }
            if (over) {
              const rowsMax = this.baselineRowsMax({ sliced: false });
              const next = await source.replan(full, { k: full.rowsPerEvent || 1, rowsMax, signal });
              if (!next.refused) {
                step({ warn: { code: "join_span_resampled", text: "the window does not fit in memory in one piece, so it was planned again within what this tab holds that way" }, quiet: true });
                next.replanned = { ...(next.replanned || {}), oneshot: true };
                full = next;
              }
            }
          }
          await this.ingest("buildBaseline", { plan: full }, pb, { source, step, signal, watchdog: guard?.wd || null, preflight: guard ? (p) => guard.preflight(p) : null });
          return;
        }
        if (e?.name !== "CellRestart" || restarts++ >= 8 + pb.build.cells.length) throw e;
        if (!e.need) step({ quiet: true, detail: `slices from ${e.from + 1} fetched again (a join reference recurs)` });
        pb.resumeFrom(e.from, { need: !!e.need });
        const sub = { ...pb.plan, slices: pb.plan.slices.filter((x) => x.cell >= e.from) };
        try {
          await this.ingest("buildBaseline", { plan: sub }, pb, { source, step, signal, watchdog: guard?.wd || null, preflight: null });
          pb.fetchedPlan = pb.plan;            // the whole plan was fetched, some cells twice
          return;
        } catch (e2) { e = e2; }
      }
    };
    for (;;) {
      try {
        await this.ingest("buildBaseline", { files, plan }, pb, { source, step, signal, watchdog: guard?.wd || null, preflight: plan && !files ? pre : null,
          replan: !replanned && !files && !!source?.replan });
        break;
      } catch (e) {
        if (e?.name === "CellRestart" || isFallback(e)) { await recover(e); break; }
        // design 5.4: fewer rows per session than the model: planned again within the budget
        // from the cached census (the cells built so far stay stored; their pieces differ)
        if (e?.code === "sessions_replan" && !sessReplanned && source?.replan && (plan?.budget?.source ?? "default") !== "user") {
          sessReplanned = true;
          const rps = Number(e.detail?.rowsPerSession) || 1;
          const rowsMax = this.baselineRowsMax({ sliced: true, rowsPerSession: rps, store });
          const next = await source.replan(pb.plan || plan, { k: (pb.plan || plan).rowsPerEvent || 1, rowsMax, signal });
          if (next.refused) throw e;
          next.replanned = { ...(next.replanned || {}), rowsPerSession: Math.round(rps * 100) / 100 };
          step({ warn: { code: "sessions_replanned", text: `the window has about ${rps.toFixed(1)} rows per session; the plan was redone within the budget` }, quiet: true });
          plan = next;
          pb.build?.close();
          pb = sinkFor();
          guard = guardFor();
          guard?.wd && (guard.wd.noReplan = true);
          continue;
        }
        if (e?.code !== "k_replan" || replanned || !e.plan) throw e;
        // R23: everything built so far goes (the rows, the chunks, the jobs: collect deleted
        // them), then the plan is made again with the measured k from the cached census
        replanned = true;
        pb = null;
        const from = e.plan.rowsPerEvent;
        const next = await source.replan(e.plan, { k: e.k, kx: e.kx, signal });
        if (next.refused) {
          const r = next.refused;
          const err = Object.assign(new MemoryGuardError(`The records per event turned out to be ${e.k} (probe: ${from}). Re-planned: ${r.text}`, { code: "k_underestimated", stage: "plan", kind: "baseline" }), { facts: r.facts || null });
          // the refusal card reads the facts from the detail (worker/host.js forwards it)
          err.detail.facts = r.facts || null;
          throw err;
        }
        step({ warn: { code: "k_replanned", text: `the records per event were about ${e.k}, not ${from}; the plan was redone within the budget` }, quiet: true });
        plan = next;
        pb = sinkFor();
        guard = guardFor();
      }
    }
    tr?.put("records", pb.records);
    const fetched = pb.fetchedPlan || pb.plan || null;
    const sampling = fetched?.sampling ? checkSampling(Object.fromEntries(Object.entries(fetched.sampling).filter(([k]) => k !== "pushdown"))) : null;
    const tick = new Ticker(16);
    let run = null;
    // the fetch is done: the session re-plan window is over (the merge check still runs)
    if (hooks.wd) hooks.wd.noReplan = true;
    while (run === null) {
      try {
        run = await pb.finishAsync(() => tick.maybe());
      } catch (e) {
        if (e?.name === "CellRestart" || isFallback(e)) { await recover(e); continue; }
        throw e;
      }
    }
    // the execution facts of the build (numbers only; never in the State or a report)
    if (pb.build) this.lastSliced = { fallback: null, ...pb.build.stats, storeBytes: pb.build.store.bytesWritten, store: pb.build.store.kind === "opfs" ? 1 : 0 };
    // the Baseline card's "Built exactly from 28 slices (20 reused)" (design 14): numbers only
    const builtFacts = pb.build ? { mode: "sliced", cells: pb.build.stats.cells, reused: pb.build.stats.reused + pb.build.stats.rebased, fetched: pb.build.stats.built,
      store: pb.build.store.kind === "opfs" ? "opfs" : "memory" } : files ? null : { mode: "oneshot", fallback: this.lastSliced?.fallback ? 1 : 0 };
    tr?.put("sessions", run.sessions);
    try {
      if (append) {
        const added = extendBaseline(this.state, [...run], { progress: step });
        this.state.settle();
        return this.summary({ added });
      }
      if (run.sessions === 0) throw new Error("no sessions to build a baseline from");
      guard?.wd.sessions(run.sessions, "reduce");
      const st = buildBaseline(run, cfg, { progress: step });
      st.sampling = sampling;
      st.settle();
      this.state = st;
      this.builtFacts = builtFacts ? { st, facts: builtFacts } : null;
      this.baselineName = name;
      this.tuned = null;
      return this.summary({ added: run.sessions, ...(fetched?.replanned ? { replanned: fetched.replanned } : {}) });
    } finally { pb.build?.close(); }
  }

  summary(extra = {}) {
    const st = this.state;
    // 0.1.9 (design 14): how the baseline in use was built in this tab (numbers and fixed words)
    const built = st && this.builtFacts?.st === st ? this.builtFacts.facts : null;
    return { name: this.baselineName, version: st ? st.version : 0, rows: st ? st.store.size : 0,
      outlier_threshold: st ? st.cfg.outlier_threshold : null, tuned: this.tuned, sampling: st?.sampling ?? null, ...(built ? { built } : {}), ...extra };
  }

  /**
   * The Data card's preview of a planned baseline window (design 14): how many of its cells this
   * browser holds from an earlier build and would reuse, and how many would be fetched. Numbers
   * and fixed words only; nothing is written and no lock is taken. store: "opfs" (cells kept),
   * "memory" (no OPFS: no resume or reuse, D3), "off" (built in one piece).
   */
  async cachePreview({ plan = null, name = "baseline" } = {}, { source = null, signal = null } = {}) {
    const cells = Array.isArray(plan?.cells) ? plan.cells : [];
    const env = this.cacheEnv || null;
    const persistent = !!(env?.ufs && env.persistent !== false);
    const rowsOf = (ks) => ks.reduce((a, k) => a + (Number(cells[k]?.estRows) || 0), 0);
    const all = cells.map((_, k) => k);
    const out = { store: this.sliced === false || !cells.length ? "off" : persistent ? "opfs" : "memory", cells: cells.length, cellS: Number(plan?.cellS) || BB.sliced.cell_s,
      stored: 0, fetch: cells.length, fetchRows: rowsOf(all), usedAt: null, crossBuild: true, ttlH: env?.ttlH ?? CACHE_IDLE_TTL_H };
    if (out.store !== "opfs" || plan?.refused) return out;
    const nm = checkCacheName(name);
    if (!(await cacheNames(env.ufs).catch(() => [])).includes(nm)) return out;
    const now = env.now || (() => Date.now());
    let macros = null;
    if (typeof source?.macroDigest === "function") macros = await source.macroDigest({ signal }).catch((e) => { if (e?.name === "AbortError") throw e; return null; });
    if (macros === null) { out.crossBuild = false; return out; }
    const store = await openStore(env.ufs, nm, { now, ttlH: out.ttlH });
    const cfg = Config.fromDict(this.cfg.toDict());
    const bd = new SlicedBuild(cfg, cells, { store, cache: planCacheInputs(cfg, plan, { source, macros, now, ttlH: out.ttlH }) });
    const need = [...bd.predictFetch(0)].sort((a, b) => a - b);
    out.stored = cells.length - need.length;
    out.fetch = need.length;
    out.fetchRows = rowsOf(need);
    out.usedAt = out.stored ? store.stats().usedAt : null;
    return out;
  }

  /** The Row budget maximum of a baseline in this tab (design 3.3): 90 % of the rows the
   * baseline model fits in the memory budget, in steps of 100 000 */
  baselineRowsMax({ append = false, sliced = null, rowsPerSession = null, store = null } = {}) {
    const base = this.memBase({ learn: false, detail: false, cold: !append, keep: this.spillFs ? this.keepRuns : null });
    const ctx = { ...base, baseSessions: this.state && !append ? this.state.store.size : base.baseSessions, concurrency: 4 };
    // 0.1.9 (design 5.3, D7): a baseline built in cells fits more: min(EXACT_ROWS_CAP, 90 % of
    // the sliced model's rows) in steps of 100 000; Append and the one-shot keep the one-shot model
    if (sliced ?? (!append && this.sliced !== false)) {
      const st = store ?? (this.cacheEnv?.ufs && this.cacheEnv.persistent !== false ? "opfs" : "memory");
      const m = rowsPerSession > 0 ? { ...MEM, rowsPerSession } : MEM;
      const fit = rowsThatFitSliced(this.memBudget(), { ...ctx, store: st, m });
      return Math.max(100000, Math.min(BB.sliced.exact_rows_cap, Math.floor((0.9 * fit) / 100000) * 100000));
    }
    return baselineRowsMax(this.memBudget(), ctx);
  }

  /** A bare baseline request with the budget's inputs (the Row budget maximum, the minimum
   * fraction, whether the budget was typed) */
  baselineReq(req, { minPct = null, budgetSource = null, sliced = null } = {}) {
    const out = { ...req, rowsMax: this.baselineRowsMax({ sliced }) };
    const mp = Number(minPct ?? req.minPct);
    if (mp >= 1 && mp <= 100) out.minPct = mp;
    const bs = budgetSource ?? req.budgetSource;
    if (bs === "user" || bs === "default") out.budgetSource = bs;
    else if (!(Number(req.budgetRows) > 0)) { out.budgetSource = "default"; delete out.budgetRows; }
    return out;
  }

  need() { if (!this.state) throw new Error("build a baseline first"); }

  async tune({ outlierPct = 0.5, margin = 0.02, apply = true } = {}, { runtime = null, step = () => {} } = {}) {
    this.need();
    this.state.cfg = Config.fromDict(this.state.cfg.toDict());
    const res = await tune(this.state, outlierPct, margin, { runtime, progress: step });
    if (apply) {
      this.state.cfg.outlier_threshold = res.suggested_outlier_threshold;
      this.state.settle();
    }
    this.tuned = res;
    return res;
  }

  /**
   * Score a live window against the baseline. `target: {ips: string[]}` (splunk/DESIGN.md 22.7)
   * makes it a targeted run: the items are validated (TargetError with .errors), a Splunk plan
   * fetches only the target's web rows (and every extra-source row), the engine keeps only the
   * target's views, and the run never learns nor changes the state.
   * `baseline: false` (22.12, a targeted run only): the target is analysed from the window alone
   * on a fresh empty state with the current config; this.state, this.cfg and this.tuned are not
   * touched, and no baseline needs to be loaded.
   */
  async detect({ files = null, plan = null, learn = false, detail = true, target = null, context = null, baseline = true, allow = null, keepRuns = null, allowlist = null } = {}, { runtime = null, step = () => {}, source = null, signal = null, ctx = null, tr = null } = {}) {
    const cold = baseline === false;
    if (cold) {
      if (target === null || target === undefined) throw new Error("a run without a baseline needs a target");
      detail = true;
    } else this.need();
    let tgt = null;
    if (target !== null && target !== undefined) {
      const ips = Array.isArray(target) || typeof target === "string" ? target : target.ips;
      const win = plan && Number.isFinite(Number(plan.earliest ?? plan.window?.[0])) && Number.isFinite(Number(plan.latest ?? plan.window?.[1]))
        ? [Number(plan.earliest ?? plan.window[0]), Number(plan.latest ?? plan.window[1])] : null;
      // with files, `target.window` ([a, b] epoch s, e.g. the demo's live window) only records the
      // window in report.target, as ir.run's live_window does; the rows are not cut to it
      const fw = Array.isArray(target?.window) && target.window.length === 2 && target.window.every((x) => Number.isFinite(Number(x)))
        ? target.window.map(Number) : null;
      tgt = Target.parse(ips ?? [], files ? fw : win);
      if (learn) throw new Error("a targeted run never learns");
      if (plan && !files) {
        if (isPlanned(plan)) {
          if (JSON.stringify(plan.target || null) !== JSON.stringify(tgt.cidrs)) throw new Error("the plan was made for another target: plan the window again with this target");
        } else plan = { ...plan, target: [...tgt.cidrs] };
      }
    } else if (plan && isPlanned(plan) && plan.target) throw new Error("a targeted plan needs the target");
    // the memory guard (splunk/PERFORMANCE.md "Memory guard"): earlier runs are released first
    // (S5), then a Splunk window is refused before any fetch when it is over the live limit or
    // the budget (unless allow is "override"), and the watchdog stops a run heading over it.
    // Counters only: a run's report is the same with the guard on or off.
    const allowed = allowOf(allow);
    // sampled live (allow "sample", opt-in): the window is planned within its row budget as whole
    // time blocks and the report says so (report.sampling); never for a targeted run, never silently
    if (allowed === "sample" && tgt) throw new Error("a targeted run is never sampled: shorten the window instead");
    const sampleCheck = (p) => {
      if (p?.purpose === "live" && p.sampled && allowed !== "sample") throw new Error("this live plan samples the window within a row budget: pass allow \"sample\" to run it (the report then says so)");
    };
    const keep = Number.isInteger(keepRuns) && keepRuns >= 1 ? Math.min(keepRuns, 8) : allowed ? 1 : this.keepRuns;
    // earlier runs (S5, O8): nothing is released before the preflight passes, so a refusal changes
    // no run. With storage, the runs beyond `keep` are moved there once the window is accepted
    // (just before the fetch or the file read) and read back if the run then stops, so the runs
    // are as they were; one that cannot be written, and every one when there is no storage, stays
    // in memory (the guard counts it) and is released only after the run has succeeded.
    const spill = !!this.spillFs;
    const guard = this.memGuardFor({ learn, detail, cold, allow: allowed, kind: target !== null && target !== undefined ? (cold ? "cold" : "targeted") : "full", step, tr,
      keep: spill ? keep : null });
    let moved = null;
    const moveOut = async () => {
      if (moved || !spill) return;
      moved = { order: [...this.runs.keys()], current: this.current, ids: await this.releaseRuns(keep, { spillOnly: true }) };
      // a run that could not be written stays: the guard counts it from here on
      if (guard) guard.base.retainedRunBytes = this.memBase({ learn, detail, cold }).retainedRunBytes;
    };
    // without a baseline: a local State.cold, never assigned to this.state
    const st = cold ? State.cold(Config.fromDict(this.cfg.toDict())) : this.state;
    st.cfg = Config.fromDict(st.cfg.toDict());
    // Splunk context (design ctx 2): a loaded ctx_input, or the live TI range pull and pre-pass
    // [1a] [1b]; threat_list [1c] feeds this run only (never baselines, never the saved state)
    if (context && learn) throw new Error("a run with Splunk context never learns: its ip_intel feed is for this run only");
    const static0 = [...(st.cfg.threat_ips || [])];
    let ctxIn = null, ctxWarnings = [], live = null;
    if (context?.input) {
      const v = typeof context.input === "string" ? CTX.loadInputText(context.input) : CTX.validateInput(context.input);
      ctxIn = v.input; ctxWarnings = v.warnings;
    } else if (context && ctx?.live) {
      live = await ctx.live({ plan, target: tgt ? [...tgt.cidrs] : null, skipTi: !!context.skipTi, signal, step });
      // the fetcher's input goes through the same validation as a loaded file: cr.input (what
      // "Download context input" writes) holds the keys of design ctx 6.6 only
      ctxIn = live?.input ? CTX.validateInput(live.input).input : null;
    }
    let feed = null;
    if (ctxIn) {
      const { list, stats } = CTX.threatList(ctxIn, static0);
      st.cfg.threat_ips = list;
      feed = stats.fed ? stats.sha256 : null;
    }
    // the IP allow-list (DESIGN.md 29): a snapshot of the entries when the run starts (false: none,
    // e.g. the demo's parity check, which applies the list after it has compared the bytes); the
    // run's effective threat list is kept for the conflicts of a later re-apply
    const alList = allowlist === false ? [] : Array.isArray(allowlist) ? allowlist : (this.alEntries || []);
    const tiEff = [...(st.cfg.threat_ips || [])];
    let pb = new PlanBuilder(st.cfg, { purpose: "detect", target: tgt, progress: step });
    let report;
    try {
      if (files) await moveOut();
      await this.ingest("detect", { files, plan }, pb, { source, step, signal, watchdog: guard?.wd || null,
        preflight: async (p) => { sampleCheck(p); if (guard?.preflight) guard.preflight(p); await moveOut(); } });
      await moveOut();
      tr?.put("records", pb.records);
      const tick = new Ticker(16);
      const run = await pb.finishAsync(() => tick.maybe());
      tr?.put("sessions", run.sessions);
      guard?.wd.sessions(run.sessions, "reduce");
      report = await detect(run, st, { learn, detail, runtime, progress: step, baseline: !cold, tracker: tr, watchdog: guard?.wd || null });
      // detect() may have changed the state (learned sessions, the pattern pass): from here on the
      // steps are quiet (no cancellation point), so a cancel never leaves a half-changed state
      step({ stage: "analyst", total: report.anomalies.length, unit: "anomalies", done: 0, quiet: true });
      analyseAll(report, { campaignMinKeys: st.cfg.campaign_min_keys });
      step({ stage: "analyst", done: report.anomalies.length, quiet: true });
    } catch (e) {
      pb = null; report = null;          // the stopped run's rows go before the moved runs come back
      if (moved) await this.restoreRuns(moved);
      throw e;
    } finally { st.cfg.threat_ips = static0; }    // the feed is run-scoped: never saved
    // the run has succeeded: the runs still beyond `keep` (no storage, or not written) are released
    const released = [...(moved ? moved.ids : []), ...await this.releaseRuns(keep)];
    if (released.length) {
      const stored = released.filter((id) => this.released.get(id)?.spilled).length;
      const n = (k) => `${k} earlier run${k === 1 ? "" : "s"}`;
      const text = stored === released.length ? `moved ${n(stored)} to this browser's storage to free memory (opened again from there)`
        : `released ${n(released.length - stored)} to free memory (export runs you want to keep)${stored ? `; moved ${n(stored)} to this browser's storage` : ""}`;
      step({ warn: { code: "runs_released", text }, quiet: true });
    }
    if (report.results_file) { report.results = report._results; delete report._results; delete report.results_file; }
    // report.sampling (additive; present only when sampled): the blocks analysed and the budget,
    // as `python -m webprint.ir run --live-window "a,b;c,d" --live-budget-rows N` writes it
    const fp = pb.fetchedPlan;
    if (allowed === "sample" && fp?.purpose === "live" && fp.sampled) {
      report.sampling = { ...(report.sampling || {}), live: { blocks: (fp.blocks || [fp.window]).map(([a, b]) => [a, b]), budget_rows: fp.budgetRows ?? null } };
    }
    if (ctxIn) {
      step({ stage: "attach", quiet: true });
      if (live) ctxIn.scope_ips = CTX.scope(report, st.cfg.toDict(), CTX.settingsFromDict(ctxIn.settings).settings).ips;
      CTX.attach(report, ctxIn, st.cfg.toDict());
    }
    // after the analyst and the context attach, before the model and its summary (R18)
    if (alList.length) AL.apply(report, alList, tiEff);
    if (!tgt && !cold && (learn || st.patterns_changed)) st.settle();      // a targeted run never settles
    const runId = `run-${++this.seq}`;
    const label = tgt ? `IP ${tgt.query.join(", ")}${cold ? " (no baseline)" : ""}` : `detect ${this.seq}`;
    const model = new ReportModel(report, { runId, label, source: "engine", readOnly: false });
    model.alThreat = tiEff;
    // the High-fidelity IP list leaves out trusted proxies, allow_cidrs and Front Door back ends (R17)
    model.hifiNets = { trusted_proxies: [...(st.cfg.trusted_proxies || [])], allow_cidrs: [...(st.cfg.allow_cidrs || [])], afd_backend: [...(st.cfg.afd_backend || [])] };
    this.runs.set(runId, model);
    this.current = runId;
    const s = model.summary();
    const out = { runId, sessions: s.sessions, requests: s.requests, counts: s.counts, anomalies: s.anomalies };
    if (tgt) out.target = report.target;
    if (ctxIn) {
      this.ctxRuns.set(runId, { gen: 0, pending: !!live, input: ctxIn, feedSha: feed, error: null, window: ctxIn.window, fetchWindow: ctxIn.fetch_window,
        target: ctxIn.target, probe: live?.probe || null });
      out.context = { feed: feed !== null, warnings: ctxWarnings, pending: !!live };
    } else this.ctxRuns.set(runId, { gen: 0, pending: false, input: null, feedSha: null, error: null });
    return out;
  }

  /**
   * The baseline build's guard (0.1.8 design 5.2): {budget, base, fits, wd, preflight}, null with
   * the guard off. The preflight refuses a refused plan (its code and facts) and a plan whose
   * baseline model is over the budget; the watchdog stops the build at 1.00 of the budget.
   * R22: the current State is held while the new one is built (a rebuild), and so are the runs.
   */
  baseGuardFor({ step, tr, append = false, sliced = false, store = "memory" } = {}) {
    if (!this.memGuard) return null;
    const budget = this.memBudget();
    const mb = this.memBase({ learn: false, detail: false, cold: !append, keep: this.spillFs ? this.keepRuns : null });
    const base = { baseSessions: this.state ? this.state.store.size : 0, retainedRunBytes: mb.retainedRunBytes, poolWorkers: mb.poolWorkers, partitions: mb.partitions };
    const fits = sliced ? rowsThatFitSliced(budget, { ...base, concurrency: 4, store }) : rowsThatFitBaseline(budget, { ...base, concurrency: 4 });
    const warn = (code, text) => step({ warn: { code, text }, quiet: true });
    const wd = new Watchdog({ budget, base: sliced ? { ...base, store } : base, allow: null, cage: MEM.cage, warn, kind: "baseline",
      sub: (m) => { tr?.set?.({ sub: { mem: m } }); tr?.put?.("estBytes", m.est); } });
    const preflight = (plan) => {
      wd.plan = plan;
      // a plan with cells runs the sliced build: the sliced model and the per-cell watchdog
      const sl = sliced && Array.isArray(plan?.cells) && plan.cells.length > 0;
      wd.kind = sl ? "sliced" : "baseline";
      const r = preflightBaseline(plan, { budget, base, fits, sliced: sl, store });
      tr?.put?.("estBytes", r.est.peak);
      tr?.set?.({ sub: { mem: { est: r.est.peak, budget: budget.bytes, pct: Math.round((100 * r.est.peak) / budget.bytes) } } });
      if (r.verdict === "warn") warn("mem_estimate", `this baseline needs about ${(r.est.peak / 2 ** 30).toFixed(1)} GB of the ${(budget.bytes / 2 ** 30).toFixed(1)} GB this tab can use`);
    };
    return { budget, base, fits, wd, preflight };
  }

  /**
   * The preflight and the watchdog of one Analyse (null with the guard off). The preflight
   * checks a live Splunk plan before any fetch; the watchdog's warnings and its estimate go to
   * the progress tracker (warn mem_estimate / mem_high, cur.sub.mem, counts.estBytes).
   */
  memGuardFor({ learn, detail, cold, allow, kind, step, tr, keep = null }) {
    if (!this.memGuard) return null;
    const budget = this.memBudget();
    const base = this.memBase({ learn, detail, cold, keep });
    const warn = (code, text) => step({ warn: { code, text }, quiet: true });
    const wd = new Watchdog({ budget, base, allow, cage: MEM.cage, warn,
      sub: (m) => { tr?.set({ sub: { mem: m } }); tr?.put("estBytes", m.est); } });
    const preflight = (plan) => {
      if (plan?.purpose !== "live") return;
      wd.plan = plan;
      const fits = rowsThatFit(budget, { ...base, fetchRatio: planRows(plan).live > 0 ? planRows(plan).fetch / planRows(plan).live : 1 });
      const r = memPreflight(plan, { budget, base, allow, kind, fits: plan.limitRows ? Math.min(fits, plan.limitRows) : fits });
      tr?.put("estBytes", r.est.peak);
      tr?.set({ sub: { mem: { est: r.est.peak, budget: budget.bytes, pct: Math.round((100 * r.est.peak) / budget.bytes) } } });
      if (r.verdict === "warn") warn("mem_estimate", `this window needs about ${(r.est.peak / 2 ** 30).toFixed(1)} GB of the ${(budget.bytes / 2 ** 30).toFixed(1)} GB this tab can use`);
      if (allow === "override" && (plan.overLimit || r.verdict === "block")) warn("mem_override", "run anyway: over the memory estimate; the watchdog still stops the run before the tab runs out of memory");
    };
    return { budget, base, wd, preflight };
  }

  // ------------------------------------------------------------------ Splunk context (design ctx 2, 7)

  ctxRun(runId) {
    const m = this.model(runId);
    if (!this.ctxRuns.has(m.runId)) this.ctxRuns.set(m.runId, { gen: 0, pending: false, input: null, feedSha: null, error: null });
    return [m, this.ctxRuns.get(m.runId)];
  }

  /**
   * Put a context input on a run ([4], or "Load context input" of a file run): report.context
   * and the rows' ctx are rebuilt in place. An input whose ip_intel feed differs from the one
   * the run was scored with is refused: its TI entries would claim a score the run never had.
   */
  ctxApply(runId, input, { gen = null } = {}) {
    const [m, cr] = this.ctxRun(runId);
    if (gen !== null && gen !== cr.gen) return { applied: false, stale: true };
    const v = typeof input === "string" ? CTX.loadInputText(input) : CTX.validateInput(input);
    const cfg = this.state ? this.state.cfg.toDict() : new Config().toDict();
    const { stats } = CTX.threatList(v.input, cfg.threat_ips || []);
    const sha = stats.fed ? stats.sha256 : null;
    if (sha !== cr.feedSha) {
      throw new Error(sha ? "this context input feeds ip_intel entries to WEB-031: load it with the files before Analyse (Data), so the run is scored with them"
        : "this run was scored with an ip_intel feed that this context input does not carry: refresh the context instead");
    }
    CTX.attach(m.r, v.input, cfg);
    // the context's TI can change the allow-list conflicts (DESIGN.md 29: finalize after attach)
    if (Object.prototype.hasOwnProperty.call(m.r, "allowlist")) { AL.finalize(m.r); m.alReindex?.(); }
    m.spillPath = null;                 // the report changed: a spilled copy is stale
    Object.assign(cr, { input: v.input, pending: false, error: null, window: v.input.window, fetchWindow: v.input.fetch_window, target: v.input.target });
    return { applied: true, warnings: v.warnings };
  }


  model(runId) {
    const m = this.runs.get(runId || this.current);
    if (!m) {
      if (this.released.has(runId)) throw new RunReleased(runId);
      throw new Error(`no run ${runId}`);
    }
    return m;
  }

  listRuns() {
    // newest first by run number (a run read back from storage keeps its place)
    const num = (id) => Number(String(id).replace(/^run-/, "")) || 0;
    const kept = [...this.runs.values()].map((m) => {
      const s = m.summary();
      const t = m.r?.target;
      return { runId: m.runId, label: m.label, source: m.source, readOnly: false, sessions: s.sessions,
        anomalies: s.anomalies, window: s.window, target: t ? { query: t.query, cidrs: t.cidrs, baseline: t.baseline || "used" } : null };
    });
    const stubs = [...this.released.values()].map(({ path, gen, ...x }) => x);
    return kept.concat(stubs).sort((a, b) => num(b.runId) - num(a.runId));
  }

  /**
   * as: "text" (default) → {name, mime, text}; "blob" → {name, mime, blob, bytes}, streamed
   * (O-EXP, O1); "sha256" (canonical only) → {name, sha256, bytes}: the digest of the canonical
   * UTF-8 bytes made here in the worker, so the demo badge never moves the text (O1).
   */
  exportRun({ runId = null, format = "json", includeContext = false, as = "text" } = {}) {
    const m = this.model(runId);
    if (format === "canonical") {
      const name = `${m.runId}.report.canonical.json`, mime = "application/json";
      if (as === "text") return { name, mime, text: canonical(m.r) };
      if (as !== "blob" && as !== "sha256") throw new Error(`unknown export form ${as}`);
      const sink = new TextSink({ blob: as === "blob", sha256: as === "sha256", type: mime });
      canonicalChunks(m.r, (c) => sink.write(c));
      const o = sink.finish();
      return as === "blob" ? { name, mime, blob: o.blob, bytes: o.bytes } : { name, sha256: o.sha256, bytes: o.bytes };
    }
    if (as === "sha256") throw new Error("the sha256 export form is for the canonical report only");
    return m.exportRun({ format, includeContext, as });
  }
}

/**
 * The job's parameters for the progress panel (DESIGN.md 8.4.3): built from the RPC arguments
 * only (never a token, a URL or file contents), shown on the panel's second line.
 */
export function jobParams(op, a = {}, o = {}) {
  const p = a.plan || null;
  const w = p ? [Number(p.earliest ?? p.window?.[0]), Number(p.latest ?? p.window?.[1])] : null;
  const t = a.target ?? null;
  // as detect's Target.parse: an array of items, or one string split into items
  const ips = t === null ? null : (Array.isArray(t) || typeof t === "string" ? t : Array.isArray(t.ips) || typeof t.ips === "string" ? t.ips : []);
  const out = { source: a.files ? "files" : p ? "splunk" : null };
  if (a.files) out.files = a.files.length;
  if (w && w.every(Number.isFinite)) out.window = w;
  else if (Array.isArray(t?.window) && t.window.length === 2 && t.window.every((x) => Number.isFinite(Number(x)))) out.window = t.window.map(Number);
  if (op === "buildBaseline") { out.mode = a.mode === "append" ? "append" : "replace"; out.baselineName = typeof a.name === "string" ? a.name.slice(0, 64) : "baseline"; }
  if (op === "detect") {
    out.target = ips ? targetParams(ips) : null;
    out.baseline = a.baseline === false ? "none" : ips ? "used" : null;
    out.learn = !!a.learn;
    out.detail = a.detail !== false;
    out.context = !!o.context;
    if (a.allow === "override" || a.allow === "sample") out.allow = a.allow;
  }
  if (op === "planIr") { out.source = "splunk"; out.purpose = a.purpose || "baseline"; if (Number.isFinite(Number(a.earliest)) && Number.isFinite(Number(a.latest))) out.window = [Number(a.earliest), Number(a.latest)]; }
  const budget = Number(p?.budgetRows ?? a.budgetRows);
  if (Number.isFinite(budget) && budget > 0) out.budgetRows = budget;
  return out;
}

/**
 * This tab's folder for spilled runs (O8): runs/t<base36 ms>-<random>. A tab cannot know when it
 * closes, so folders of tabs started more than RUN_DIR_TTL ago are removed when a new one opens.
 */
const RUN_DIR_TTL = 24 * 3600e3;
export function spillDir(ufs, now = Date.now()) {
  const tag = `t${now.toString(36)}-${Math.floor(Math.random() * 36 ** 4).toString(36)}`;
  Promise.resolve().then(async () => {
    const seen = new Set();
    for (const p of await ufs.list("runs").catch(() => [])) {
      const d = String(p).split("/")[1] || "";
      const m = /^t([0-9a-z]+)-/.exec(d);
      if (!m || seen.has(d) || d === tag) continue;
      seen.add(d);
      if (now - parseInt(m[1], 36) > RUN_DIR_TTL) await ufs.remove(`runs/${d}`).catch(() => {});
    }
  }).catch(() => {});
  return ufs.sub(`runs/${tag}`);
}

/** The context settings file of this Splunk user (design ctx 8). */
const CTX_SETTINGS_PATH = "settings/splunk_context.json";

async function loadCtxSettings(host) {
  if (host.wpCtxSettings) return host.wpCtxSettings;
  let raw = null;
  try { const b = await host.ufs?.read(CTX_SETTINGS_PATH); raw = b ? JSON.parse(new TextDecoder().decode(b)) : null; } catch { raw = null; }
  const { settings, errors, dropped } = CTX.settingsFromDict(raw || {});
  // a stored file with a bad key falls back to the default for that key; dropped keys warn
  host.wpCtxSettings = { settings, warnings: [...CTX.settingsWarnings(dropped), ...Object.keys(errors).sort().map((k) => `stored setting ${k} was invalid (${errors[k]}): the default is used`)] };
  return host.wpCtxSettings;
}

/** The IP allow-list of this Splunk user (DESIGN.md 29, splunk/DESIGN.md 27): the engine storage
 * file, never localStorage. It holds the JSON export form ({version: 1, entries: [...]}). */
export const AL_PATH = "settings/allowlist.json";
const alLock = (host) => `webprint:${host.udir || "local"}:${AL_PATH}`;
/** Cap of the bytes an import may send (the parser refuses more than 1 MiB itself) */
const AL_SEND_MAX = AL.MAX_BYTES + 1;

/** Read the stored list (fresh from storage): {entries, digest}. A damaged file reads as empty, with a warning. */
async function readAllowlist(host) {
  let b = null;
  try { b = await host.ufs?.read(AL_PATH); } catch { b = null; }
  if (!b || !b.length) return { entries: [], digest: null, warning: null };
  const res = AL.parseText(b, "json", AL_PATH);
  if (res.errors.length) return { entries: [], digest: null, warning: "the stored IP allow-list could not be read and is ignored" };
  return { entries: res.entries, digest: AL.digest(res.entries), warning: null };
}

/** The list the runs use (read once per worker; every change re-reads it under the lock first) */
async function loadAllowlist(host, s) {
  if (!host.wpAllow) host.wpAllow = await readAllowlist(host);
  if (s) { s.alEntries = host.wpAllow.entries; s.alDigest = host.wpAllow.digest; }
  return host.wpAllow;
}

/** Bytes or text of an import as the worker received it (an ArrayBuffer, a typed array or text) */
function importData(a) {
  const d = a?.data ?? a?.text;
  if (d instanceof ArrayBuffer || ArrayBuffer.isView(d)) {
    if (d.byteLength > AL_SEND_MAX) return new Uint8Array(AL_SEND_MAX);       // parseText refuses it (too_large)
    return d;
  }
  if (typeof d === "string") return d;
  throw new Error("an allow-list import is a file's bytes or text");
}

/** The entries an "Allow-list this IP" form adds, validated like an imported JSON file */
function addEntries(add) {
  if (!Array.isArray(add) || !add.length || add.length > 100) throw new Error("add: one to 100 entries");
  const doc = { version: AL.ALLOWLIST_VERSION, entries: add.map((e) => {
    const g = (k) => (e && typeof e === "object" && Object.prototype.hasOwnProperty.call(e, k) && typeof e[k] === "string" ? e[k] : null);
    return { ip: g("ip") ?? g("net") ?? "", reason: g("reason"), expires: g("expires"), added: g("added") };
  }) };
  return AL.parseText(JSON.stringify(doc), "json");
}

/** Counts of addresses covered per family ("2^n" past 2^53) and the entries wider than the broad limit */
function coverage(entries) {
  let v4 = 0, v6 = 0n, broad = 0;
  for (const e of entries) {
    const [, p] = e.net.split("/");
    const v6e = e.net.includes(":");
    const plen = Number(p);
    if (v6e) v6 += 1n << BigInt(128 - plen); else v4 += 2 ** (32 - plen);
    if (plen < AL.BROAD_PREFIX[v6e ? 6 : 4]) broad++;
  }
  return { v4, v6: v6 <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(v6) : `2^${v6.toString(2).length - 1}+`, broad };
}

const VIEW_METHODS = ["overview", "anomalies", "facets", "session", "explain", "patterns", "campaigns", "graph", "vectors", "prompt", "lookup", "ips", "ipsSummary", "ipRow", "ipRows", "ipTimeline", "graphFacets", "assets", "ctxSummary", "ctxLists", "ctxPanel", "ctxAssetMarks", "allowlistInfo", "allowlistOf", "allowlistPreviewIp", "ipsHifi", "ipsHifiExport", "ipAiFidelity",
  "traffic", "artex", "artexOverview", "artexLookup", "ipArtex", "kqlExport"];

/** The engine-worker methods (worker/host.js registerMethods): fn(args, host, {signal}) */
export function engineMethods() {
  const sess = (host) => {
    if (!host.wpEngine) {
      host.wpEngine = new EngineSession();
      // O8: this tab's spilled runs, under the user's folder; older tabs' folders are removed. Not
      // on the "memory" storage rung (private browsing, blocked storage): a copy there stays in
      // this worker's heap, so a run released there is not freed. No spill there: the runs stay
      // in memory until an Analyse succeeds, then the oldest are released (stubs).
      if (host.ufs && typeof host.ufs.sub === "function" && host.ufs.kind !== "memory") host.wpEngine.spillFs = spillDir(host.ufs);
    }
    return host.wpEngine;
  };
  // the memory budget's inputs: deviceMemory (workers expose it), the page's heap limit and the
  // Settings value (init args.mem), the pool's workers (they share the renderer's cage)
  const memEnv = (host) => {
    const nav = typeof navigator !== "undefined" ? navigator : null;
    const st = host.rt?.status?.();
    const g = host.wpMemBudgetGB ?? Number(host.args?.mem?.budgetGB);
    return { deviceMemory: Number(nav?.deviceMemory) > 0 ? Number(nav.deviceMemory) : null,
      heapLimit: Number(host.args?.mem?.heapLimit) > 0 ? Number(host.args.mem.heapLimit) : null,
      budgetGB: g > 0 ? g : null, poolWorkers: Number(st?.poolWorkers ?? st?.P) > 1 ? Number(st.poolWorkers ?? st.P) : 0 };
  };
  // progress v2 (DESIGN.md 8.4): one Tracker per RPC call, routed by the call id x.id
  const tracked = async (host, x, op, a, o, fn, outcome = null) => {
    const p = planStages(op, a, o);
    const tr = new Tracker({ emit: typeof host.emit === "function" ? (ev) => host.emit(ev) : null, job: x?.id ?? null, op,
      signal: x?.signal || null, params: jobParams(op, a, o) });
    tr.plan(p.ids, { skipped: p.skipped });
    const rt = host.rt?.status?.();
    if (rt) tr.compute({ rung: rt.rung, kernel: rt.kernel || null, P: rt.P ?? null, fellBack: null });
    if (host.wpTrackers) host.wpTrackers.add(tr); else host.wpTrackers = new Set([tr]);
    try {
      const out = await fn(tr);
      tr.end("done", outcome ? outcome(out, tr) : null);
      return out;
    } catch (e) {
      const info = { name: e?.name || "Error", message: e?.message || String(e), stage: tr.cur?.id || null };
      if (Array.isArray(e?.errors)) info.items = e.errors.slice(0, 10).map(String);
      if (Array.isArray(e?.errors) && e.errors.length > 10) info.more = e.errors.length - 10;
      else if (e?.slice?.id) info.items = [String(e.slice.id)];
      // the memory guard's numbers (no address, no query: counts, bytes, the window, the stage)
      if ((e?.name === "MemoryGuardError" || e?.name === "RunReleased") && e.detail) info.detail = { ...e.detail };
      tr.end(e?.name === "AbortError" ? "cancelled" : "failed", null, info);
      throw e;
    } finally { host.wpTrackers.delete(tr); }
  };
  const runOutcome = (out, tr) => (out ? { sessions: out.sessions ?? null, anomalies: out.anomalies ?? null, flagged: tr.counts.flagged ?? null,
    patterns: tr.counts.patterns ?? null, campaigns: tr.counts.campaigns ?? null, classified: tr.counts.classified ?? null,
    runId: out.runId ?? null, baseline: out.target ? out.target.baseline || "used" : null } : null);
  // 0.1.8: a sampled build's fraction (basis points) and a k re-plan, for the job panel's done line
  const baseOutcome = (out) => (out ? { version: out.version ?? null, sessions: out.rows ?? null, added: out.added ?? null, name: out.name ?? null,
    ...(out.sampling?.fraction_bp ? { sampledBp: out.sampling.fraction_bp } : {}), ...(out.built?.mode === "sliced" ? { cells: out.built.cells, reused: out.built.reused } : {}), ...(out.replanned ? { replanned: out.replanned.oneshot ? { oneshot: true } : Number.isFinite(out.replanned.rowsPerSession) ? { rowsPerSession: out.replanned.rowsPerSession } : true } : {}) } : null);
  // 0.1.9 (design 8-11): where a Splunk baseline keeps its cells: OPFS (persistent) or, on the
  // IndexedDB and memory storage rungs and without a secure context (R20), memory for the build
  const cacheEnv = (host) => {
    if (!host.ufs) return null;
    const kind = host.fs?.kind || "memory";
    const persistent = host.wpCacheFs ? true : kind === "opfs" || kind === "opfs-sync";
    return { ufs: host.wpCacheFs || host.ufs, udir: host.udir || null, jobs: host.jobs || null, persistent, ttlH: host.wpCacheTtlH ?? host.args?.cacheTtlH ?? CACHE_IDLE_TTL_H,
      now: host.wpNow || (() => Date.now()) };
  };
  // the Splunk source of this engine (one per init; it remembers the export → jobs fallback)
  const source = (host) => {
    if (host.wpSourceFor !== host.args) { host.wpSource = splunkSource(host.args); host.wpSourceFor = host.args; }
    // cisa_rules empty (Settings > Detection rules off): the `_nocisa` IR searches, so Splunk
    // skips the CISA macros (design 11.4; the slices' ~end tag "off" gives report.cisa off)
    if (host.wpSource && host.args?.cisa !== false) host.wpSource.cisa = ((sess(host).cfg || {}).cisa_rules || []).length > 0;
    // the marks-only sources (AKS audit, DNS; design 0.1.7 R41): the Settings switch, off by default
    if (host.wpSource) host.wpSource.marks = (host.wpMarks ?? host.args?.marks) === true;
    // the shared search-job slots of the page (IR slices and context jobs, design ctx UX23)
    if (host.wpSource) host.wpSource.semaphore = (host.wpJobSem ||= new Semaphore(2));
    return host.wpSource;
  };
  // ---------------------------------------------------------------- Splunk context (design ctx 7)
  const jobSem = (host) => (host.wpJobSem ||= new Semaphore(2));
  const fetcher = (host) => {
    const src = source(host);
    if (!src) return null;
    if (host.wpCtxFor !== src) { host.wpCtx = new ContextFetcher({ client: src.client, user: host.args?.user || null, semaphore: jobSem(host) }); host.wpCtxFor = src; }
    return host.wpCtx;
  };
  const winOf = (r) => {
    const t = (x) => (typeof x === "number" ? x : Date.parse(x) / 1000);
    const a = t(r?.window?.start), b = t(r?.window?.end);
    return Number.isFinite(a) && Number.isFinite(b) ? [a, b] : null;
  };
  const changed = (host, runId, cr) => host.emit?.({ type: "ctxChanged", runId, pending: !!cr?.pending, error: cr?.error || null });
  // [1a] [1b]: the live TI part before ingest; null when the feature is off or outside Splunk
  const live = (host) => async ({ plan, target, skipTi, signal, step }) => {
    const { settings } = await loadCtxSettings(host);
    const f = settings.enabled ? fetcher(host) : null;
    const w = plan ? [Number(plan.earliest ?? plan.window?.[0]), Number(plan.latest ?? plan.window?.[1])] : null;
    if (!f || !w || !w.every(Number.isFinite)) return null;
    step({ stage: "context", detail: "Splunk context probes" });
    const probe = await f.probe({ settings, signal });
    const fw = [w[0] - PAD_DEFAULT, w[1] + PAD_DEFAULT];
    let ti = { status: "off", reason: "disabled", mode: settings.ti_mode };
    if (!skipTi && settings.ti_mode !== "off") {
      step({ stage: "context", detail: "ip_intel" });
      ti = await f.ti({ settings, window: fw, target, probe, signal });
    }
    return { probe, input: makeInput({ settings, es: probe.es, window: w, fetchWindow: fw, fetchedAt: Math.floor(Date.now() / 1000), target, ti }) };
  };
  // [3] [4]: the post-pass of a run; its result applies only while its generation is current
  const postpass = async (host, runId) => {
    const s = sess(host);
    const [m, cr] = s.ctxRun(runId);
    const gen = ++cr.gen;
    // progress v2: a background job of its own (the Threat IPs chip shows it), never the panel's
    const tr = new Tracker({ emit: typeof host.emit === "function" ? (ev) => host.emit(ev) : null, job: `ctx:${m.runId}`, op: "ctxPostpass", params: { runId: m.runId } });
    tr.plan(["context"]).stage("context", { total: 3, unit: "searches", done: 0, detail: "Splunk context probes" });
    let ok = false;
    // `fetching` names the post-pass in flight: a settings change bumps gen (this result is then
    // stale) but starts no fetch, so pending must still be cleared when this one ends
    cr.fetching = gen;
    cr.pending = true; cr.error = null;
    changed(host, m.runId, cr);
    try {
      const { settings } = await loadCtxSettings(host);
      if (!settings.enabled) throw Object.assign(new Error("Splunk context is turned off"), { reason: "disabled" });
      const f = fetcher(host);
      if (!f) throw Object.assign(new Error("Splunk context needs the app inside Splunk Web"), { reason: "not_splunk" });
      const probe = cr.probe && Date.now() / 1000 - cr.probe.at < 600 ? cr.probe : await f.probe({ settings });
      tr.set({ done: 1, detail: "ip_intel" }).pulse();
      const window = cr.window || winOf(m.r);
      if (!window) throw new Error("the run has no window");
      const fw = cr.fetchWindow || [window[0] - PAD_DEFAULT, window[1] + PAD_DEFAULT];
      const cfg = (s.state ? s.state.cfg : new Config()).toDict();
      // a run scored without the feed shows TI as display-only (it never claims a score it did not have)
      const set = cr.input?.ti || cr.feedSha ? settings : { ...settings, ti_mode: settings.ti_mode === "off" ? "off" : "display" };
      const scopeIps = CTX.scope(m.r, cfg, set).ips;
      let ti = cr.input?.ti || null;
      if (!ti) ti = set.ti_mode === "off" ? { status: "off", reason: "disabled", mode: "off" } : await f.ti({ settings: set, window: fw, target: cr.target || null, probe });
      tr.set({ done: 2, detail: `context of ${scopeIps.length} address${scopeIps.length === 1 ? "" : "es"}` }).pulse();
      const post = await f.postpass({ scopeIps, settings: set, window, probe, tiInput: ti });
      tr.set({ done: 3 });
      ok = true;
      const input = makeInput({ settings: set, es: probe.es, window, fetchWindow: fw, fetchedAt: Math.floor(Date.now() / 1000), target: cr.target || null, scopeIps, ti, post });
      if (gen !== cr.gen) return { applied: false, stale: true };      // a newer fetch or settings change won
      return s.ctxApply(m.runId, input, { gen });
    } catch (e) {
      // a reason code only: Splunk's own message text is never shown as the status (design 11.4)
      if (gen === cr.gen) { cr.pending = false; cr.error = typeof e.reason === "string" ? e.reason : e.name === "AbortError" ? "interrupted" : "error"; }
      tr.end(e?.name === "AbortError" ? "cancelled" : "failed", null, { name: e?.name || "Error", message: typeof e?.reason === "string" ? e.reason : "error", stage: "context" });
      throw e;
    } finally {
      if (ok) tr.end("done");
      if (cr.fetching === gen) { cr.fetching = null; cr.pending = false; changed(host, m.runId, cr); }
    }
  };
  const ctx = {
    ctxSettings: async (a, host) => ({ ...(await loadCtxSettings(host)), defaults: CTX.DEFAULTS, inSplunk: !!source(host) }),
    ctxSetSettings: async (a, host) => {
      const { settings, errors, dropped } = CTX.settingsFromDict(a?.settings || {});
      if (Object.keys(errors).length) return { saved: false, errors, warnings: CTX.settingsWarnings(dropped) };
      await host.ufs?.write(CTX_SETTINGS_PATH, new TextEncoder().encode(JSON.stringify(settings)));
      host.wpCtxSettings = { settings, warnings: [] };
      for (const cr of sess(host).ctxRuns.values()) cr.gen++;      // results of earlier settings are stale
      return { saved: true, settings, errors: {}, warnings: CTX.settingsWarnings(dropped) };
    },
    ctxProbe: async (a, host, x = {}) => {
      const { settings } = await loadCtxSettings(host);
      if (!settings.enabled && !a?.force) return { enabled: false, probe: null };
      const f = fetcher(host);
      if (!f) return { enabled: settings.enabled, probe: null, reason: "not_splunk" };
      return { enabled: settings.enabled, probe: await f.probe({ force: !!a?.force, settings, signal: x.signal }) };
    },
    ctxStatus: async (a, host) => {
      const { settings, warnings } = await loadCtxSettings(host);
      const s = sess(host);
      let run = null;
      if (s.runs.has(a?.runId || s.current)) {
        const [m, cr] = s.ctxRun(a?.runId);
        run = { runId: m.runId, pending: cr.pending, gen: cr.gen, error: cr.error, hasInput: !!cr.input, fed: cr.feedSha !== null,
          fetchedAt: cr.input?.fetched_at ?? null, cacheable: cr.input ? CTX.cacheable(cr.input.fetch_window, Date.now() / 1000) : false };
      }
      return { enabled: settings.enabled, inSplunk: !!source(host), warnings, probe: host.wpCtx?.probed || null, run,
        jobs: { slots: jobSem(host).n, free: jobSem(host).free } };
    },
    ctxFetch: async (a, host) => { await sess(host).load(a?.runId); return postpass(host, a?.runId); },
    ctxApply: async (a, host) => {
      const s = sess(host);
      await s.load(a?.runId);
      const res = s.ctxApply(a?.runId, a?.input);
      changed(host, s.model(a?.runId).runId, s.ctxRuns.get(s.model(a?.runId).runId));
      return res;
    },
    ctxExportInput: async (a, host) => {
      await sess(host).load(a?.runId);
      const [m, cr] = sess(host).ctxRun(a?.runId);
      if (!cr.input) throw new Error("this run has no Splunk context input");
      return { name: `${m.runId}.ctx_input.json`, mime: "application/json", text: JSON.stringify(cr.input, null, 1) };
    },
  };
  // ---------------------------------------------------------------- IP allow-list (DESIGN.md 29)
  // worker messages only: no REST, nothing sent to Splunk; no address in a progress event
  const alRuns = (s) => [...s.runs.values()].filter((m) => !m.readOnly);
  const alWindowEnd = (s) => {
    const m = s.current !== null ? s.runs.get(s.current) : null;
    const e = m?.r?.window?.end;
    return typeof e === "string" ? AL.expiresEpoch(e.replace(/\.\d+Z$/, "Z")) : null;
  };
  const expiredNow = (s, entries) => {
    const w = alWindowEnd(s);
    if (w === null) return [];
    return entries.filter((e) => e.expires !== null && AL.expiresEpoch(e.expires) < w)
      .map((e) => ({ line: 0, item: AL.display(e.net), code: "expired_now", message: AL.MESSAGES.expired_now }));
  };
  const al = {
    allowlistGet: async (a, host) => {
      const s = sess(host);
      const cur = await loadAllowlist(host, s);
      return { entries: cur.entries, digest: cur.digest, storage: host.fs?.kind || null, warning: cur.warning,
        runs: alRuns(s).length, limits: { entries: AL.MAX_ENTRIES, bytes: AL.MAX_BYTES, reason: AL.REASON_MAX } };
    },
    /** Parse an import and diff it with the stored list; nothing is saved */
    allowlistPreview: async (a, host) => {
      const s = sess(host);
      const mode = a?.mode === "replace" ? "replace" : "merge";
      const fmt = AL.FORMATS.includes(a?.format) ? a.format : null;
      const res = AL.parseText(importData(a), fmt, typeof a?.name === "string" ? a.name.slice(0, 200) : null);
      const cur = await readAllowlist(host);
      const out = { format: res.format, lines: res.lines, errors: res.errors, errors_more: res.errors_more, warnings: [...res.warnings, ...expiredNow(s, res.entries)].slice(0, AL.REPORT_MAX),
        warnings_more: res.warnings_more, entries: res.entries.length, mode, base: cur.digest, runs: alRuns(s).length, diff: null, result_count: null, coverage: coverage(res.entries) };
      if (res.errors.length) return out;
      const m = AL.merge(cur.entries, res.entries, mode);
      if (m.errors.length) return { ...out, errors: m.errors };
      return { ...out, diff: m.diff, result_count: m.entries.length };
    },
    /**
     * Change the stored list: an import ({data | text, format, name, mode}), entries to add, nets
     * to remove, or clear. base: the digest the page last saw; when the file changed since (another
     * tab) nothing is saved and {conflict: true} comes back. Re-applies to every open engine run.
     */
    allowlistSet: async (a, host) => {
      const s = sess(host);
      return withLock(alLock(host), "exclusive", async () => {
        const cur = await readAllowlist(host);
        if (a && "base" in a && (a.base ?? null) !== cur.digest) {
          host.wpAllow = cur; s.alEntries = cur.entries; s.alDigest = cur.digest;
          return { saved: false, conflict: true, digest: cur.digest };
        }
        let next, diff = null, warnings = [];
        if (a?.clear === true) { next = []; diff = { added: [], changed: [], removed: cur.entries, unchanged: [] }; }
        else if (Array.isArray(a?.remove)) {
          const gone = new Set(a.remove.filter((x) => typeof x === "string"));
          next = cur.entries.filter((e) => !gone.has(e.net));
          diff = { added: [], changed: [], removed: cur.entries.filter((e) => gone.has(e.net)), unchanged: [] };
        } else {
          const res = a?.add ? addEntries(a.add) : AL.parseText(importData(a), AL.FORMATS.includes(a?.format) ? a.format : null, typeof a?.name === "string" ? a.name.slice(0, 200) : null);
          if (res.errors.length) return { saved: false, errors: res.errors, errors_more: res.errors_more, warnings: res.warnings };
          const m = AL.merge(cur.entries, res.entries, a?.add ? "merge" : a?.mode === "replace" ? "replace" : "merge");
          if (m.errors.length) return { saved: false, errors: m.errors, warnings: res.warnings };
          next = m.entries; diff = m.diff; warnings = res.warnings;
        }
        const text = next.length ? AL.exportText(next, "json") : "";
        if (next.length) await host.ufs?.write(AL_PATH, new TextEncoder().encode(text));
        else await host.ufs?.remove(AL_PATH).catch(() => {});
        host.wpAllow = { entries: next, digest: AL.digest(next), warning: null };
        s.alEntries = next; s.alDigest = host.wpAllow.digest;
        let applied = 0;
        for (const m of alRuns(s)) if (s.alSync(m)) applied++;
        return { saved: true, entries: next, digest: host.wpAllow.digest, diff, warnings, applied };
      });
    },
    allowlistExport: async (a, host) => {
      const fmt = AL.FORMATS.includes(a?.format) ? a.format : "csv";
      const cur = await readAllowlist(host);
      const mime = { csv: "text/csv", txt: "text/plain", json: "application/json" }[fmt];
      return { name: `webprint-allowlist.${fmt}`, mime, text: AL.exportText(cur.entries, fmt), entries: cur.entries.length };
    },
    /** Put the current list on one engine run (the demo, after its parity check) */
    allowlistApply: async (a, host) => {
      const s = sess(host);
      await loadAllowlist(host, s);
      const m = await s.load(a?.runId);
      const changed = s.alSync(m);
      return { applied: changed, digest: s.alDigest, summary: changed ? m.summary() : null };
    },
  };
  const m = {
    ...ctx,
    ...al,
    getConfig: async (a, host) => sess(host).getConfig(a || {}),
    setConfig: async (a, host) => sess(host).setConfig(a || {}),
    resetConfig: async (a, host) => sess(host).resetConfig(),
    stashState: async (a, host) => sess(host).stashState(),
    restoreState: async (a, host) => sess(host).restoreState(),
    planIr: async (a, host, x = {}) => {
      const src = source(host);
      if (!src) throw new Error("planIr: Splunk windows need the app running inside Splunk Web");
      const p = a || {};
      let req = { purpose: p.purpose || "baseline", earliest: Number(p.earliest), latest: Number(p.latest), budgetRows: p.budgetRows, extras: p.extras !== false };
      if (req.purpose === "baseline") { const s0 = sess(host); s0.memEnv = memEnv(host); req = s0.baselineReq(req, { minPct: p.minPct, budgetSource: p.budgetSource }); }
      if (p.target !== null && p.target !== undefined) {
        if (req.purpose === "baseline") throw new Error("a baseline takes no target");
        const ips = Array.isArray(p.target) || typeof p.target === "string" ? p.target : p.target.ips;
        req.target = [...Target.parse(ips ?? []).cidrs];
      }
      return tracked(host, x, "planIr", p, {}, (tr) => {
        tr.stage("plan", { total: req.target && req.extras ? 3 : 2, unit: "searches" });
        return src.plan(req, { signal: x.signal, onSearch: () => tr.add(1).pulse() });
      }, (out) => (out ? { slices: out.slices?.length ?? null, estRows: out.estRows ?? null, sampled: !!out.sampled, ...(out.refused ? { refused: true } : {}),
        ...(out.sampling?.fraction_bp ? { sampledBp: out.sampling.fraction_bp } : {}) } : null));
    },
    // the bundled CISA rule tables and the ones the config enables (settings view); describe:
    // display fields of hit ids ({ids, source}) -> [{id, list, category, confidence, value, ...}]
    cisaTables: async (a, host) => ({ enabled: [...(sess(host).cfg.cisa_rules || [])], tables: cisaTables() }),
    cisaDescribe: async (a, host) => {
      const ids = (a && a.ids) || [];
      const mm = cisaMatcherOfIds(ids);
      return mm === null ? [] : ids.filter((x) => mm.ind.has(String(x).split("@")[0])).map((x) => mm.describe(String(x), (a && a.source) || "afd"));
    },
    irDiagnostics: async (a, host) => sess(host).lastIr || null,
    baselineSummary: async (a, host) => sess(host).summary(),
    lastFetch: async (a, host) => sess(host).lastFetch || null,
    // the execution facts of the last sliced build (numbers only: cells built, reused, rebased)
    lastSliced: async (a, host) => sess(host).lastSliced || null,
    // the Data card's plan text (design 14): the cells this browser holds for a planned window
    cachePreview: async (a, host, x = {}) => {
      const s = sess(host);
      s.cacheEnv = cacheEnv(host);
      return s.cachePreview(a || {}, { source: source(host), signal: x.signal || null });
    },
    storeStats: async (a, host) => {
      const st = sess(host).state?.store;
      if (!st) return null;
      const s = st.stats();
      return { ...s, postings: s.longest_postings };
    },
    buildBaseline: async (a, host, x = {}) => {
      const s = sess(host), args = a || {};
      s.memEnv = memEnv(host);
      s.cacheEnv = cacheEnv(host);
      const o = { bare: !!args.plan && !isPlanned(args.plan), append: args.mode === "append" && !!s.state,
        patterns: !!(args.mode === "append" && s.state ? s.state.cfg : s.cfg).patterns };
      // the baseline names this tab is building (host baselineJobs: not "another tab", R19)
      const nm = String(args.name || "baseline");
      host.wpBuilding = host.wpBuilding || new Map();
      host.wpBuilding.set(nm, (host.wpBuilding.get(nm) || 0) + 1);
      try {
        return await tracked(host, x, "buildBaseline", args, o, (tr) => s.buildBaseline(args, { runtime: host.rt || null, step: tr.step, source: source(host), signal: x.signal, tr }), baseOutcome);
      } finally {
        const n = (host.wpBuilding.get(nm) || 1) - 1;
        if (n > 0) host.wpBuilding.set(nm, n); else host.wpBuilding.delete(nm);
      }
    },
    // 0.1.9 (design 9): the Jobs card's Resume of a baseline build (its stored plan and cells)
    resume: async (a, host, x = {}) => {
      const j = a?.jobId && host.jobs ? await host.jobs.load(String(a.jobId)) : null;
      if (!j) throw new Error("no such job");
      if (j.kind !== "baseline") throw new Error(`a ${j.kind} job is not resumed here: run it again`);
      return m.buildBaseline({ resumeJob: j.id, name: j.args?.name || "baseline" }, host, x);
    },
    tune: async (a, host, x = {}) => tracked(host, x, "tune", a || {}, {}, (tr) => sess(host).tune(a || {}, { runtime: host.rt || null, step: tr.step }),
      (out) => (out ? { sessions: out.sessions, queries: out.queries, threshold: out.suggested_outlier_threshold } : null)),
    detect: async (a, host, x = {}) => {
      const s = sess(host), args = a || {};
      s.memEnv = memEnv(host);
      await loadAllowlist(host, s);
      let ctxOn = false;
      if (args.context?.input) ctxOn = "input";
      else if (args.context && !args.learn) { try { ctxOn = (await loadCtxSettings(host)).settings.enabled && !!source(host) ? "live" : false; } catch { ctxOn = false; } }
      const cfgNow = args.baseline === false || !s.state ? s.cfg : s.state.cfg;
      const o = { bare: !!args.plan && !args.files && !isPlanned(args.plan), context: ctxOn, patterns: !!cfgNow?.patterns };
      const out = await tracked(host, x, "detect", args, o, (tr) => s.detect(args, { runtime: host.rt || null, step: tr.step, source: source(host), signal: x.signal, ctx: { live: live(host) }, tr }), runOutcome);
      // [3]: the post-pass runs after the report is shown (not awaited; the generation guards it)
      if (out.context?.pending) postpass(host, out.runId).catch(() => {});
      return out;
    },
    runs: async (a, host) => sess(host).listRuns(),
    openRun: async (a, host) => {
      const s = sess(host);
      const model = await s.load(a?.runId);
      s.current = model.runId;
      const sum = model.summary();
      if (!("target" in sum)) sum.target = model.r?.target || null;
      return sum;
    },
    // search the run for an IP, a range, an entity or a text (splunk/DESIGN.md 22.8); answered
    // by ReportModel.lookup when the page model has it, else by engine/lookup.js directly
    lookup: async (a, host) => {
      const model = await sess(host).load(a?.runId);
      const q = { ...(a || {}) };
      if (typeof model.lookup === "function") return model.lookup(q);
      return lookupReport(model.r, q, { raw: !!host.args?.splunk });
    },
    deleteRun: async (a, host) => ({ deleted: await sess(host).deleteRun(a?.runId) }),
    // diagnostics (0.1.8 stage C, engine/statedigest.js): the canonical digests of the baseline
    // state, hex only (records: one digest per store row and per sorted profile, by position);
    // walk: also the research walk digests, with and without class names. No state change.
    stateDigest: async (a, host) => {
      const st = sess(host).state;
      if (!st) throw new Error("build a baseline first");
      const out = stateDigests(st, { records: a?.records === true });
      if (a?.walk === true) {
        out.walk = { names: walkDigests(st), noNames: walkDigests(st, { names: false }),
          content: walkDigests(st, { names: false, skip: ["cfg", "uid", "version"] }) };
      }
      return out;
    },
    // the preflight's estimate for the page (splunk/PERFORMANCE.md "Memory guard"): a plan from
    // planIr, or the files' size; no fetch, no state change
    memEstimate: async (a, host) => { const s = sess(host); s.memEnv = memEnv(host); return s.memEstimate(a || {}); },
    // the Settings value (GB; null for automatic); kept for this engine
    setMemBudget: async (a, host) => { const g = Number(a?.budgetGB); host.wpMemBudgetGB = g > 0 && g <= 64 ? g : null; const s = sess(host); s.memEnv = memEnv(host); return s.memBudget(); },
    exportRun: async (a, host) => { await sess(host).load(a?.runId); return sess(host).exportRun(a || {}); },
    // the Settings switch for the marks-only sources (AKS audit, DNS; R41): true or false, kept
    // for this engine; the next Splunk fetch uses the `_marks` extras searches
    setMarksSources: async (a, host) => { host.wpMarks = a?.on === true; return { on: host.wpMarks }; },
  };
  for (const name of VIEW_METHODS) {
    m[name] = async (a, host) => {
      const model = await sess(host).load(a?.runId);
      return model[name]({ ...(a || {}) });
    };
  }
  return m;
}

registerMethods(engineMethods());
