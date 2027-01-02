// The memory guard (splunk/PERFORMANCE.md "Memory guard"): the preflight refusal and the runtime
// watchdog of one Analyse. Counters only: each check projects the run's final peak from what was
// counted so far (rows, bytes, sessions) with engine/memmodel.js and the plan's estimate, and
// stops the run before the tab would run out of memory. It never changes a value the run
// computes: with or without it a run gives the same report bytes.
import { estimate, estimateBaseline, estimateSliced, verdict, fmtGB, MEM } from "./memmodel.js";

/**
 * Thrown by the preflight (code "over_limit" | "over_budget") and the watchdog ("mem_watchdog").
 * Every field is in `.detail` as well: worker/host.js forwards only name, message and detail.
 */
export class MemoryGuardError extends Error {
  constructor(message, d = {}) {
    super(message);
    this.name = "MemoryGuardError";
    this.code = d.code || "mem_guard";
    this.stage = d.stage ?? null;
    this.detail = {
      code: this.code, stage: this.stage, rows: d.rows ?? null, liveRows: d.liveRows ?? null, bytes: d.bytes ?? null,
      sessions: d.sessions ?? null, estBytes: d.estBytes ?? null, budget: d.budget ?? null, budgetSource: d.budgetSource ?? null,
      limitRows: d.limitRows ?? null, fits: d.fits ?? null, verdict: d.verdict ?? null, allow: d.allow ?? null,
      window: Array.isArray(d.window) ? d.window : null, kind: d.kind ?? null,
    };
  }
}

export const WARN_AT = 0.85, ABORT_AT = 1.15, ABORT_ROWS = 1.25;
/** a baseline build never runs past its budget (0.1.8 design 5.2): it stops at 1.00 */
export const ABORT_AT_BASELINE = 1.0;

/** {rows, fetch} of a baseline plan: the model rows of its blocks (web and extras) and the rows
 * it fetches */
export function baselinePlanRows(plan) {
  if (!plan) return { rows: 0, fetch: 0 };
  const rows = Number(plan.blockRows ?? plan.estRows) || 0;
  const fetch = Math.max(rows, (Number(plan.fetchEstRows) || 0) + (Number(plan.extrasEstRows) || 0));
  return { rows, fetch };
}

/** The preflight of a baseline plan (design 5.2): the refusal of the plan itself, then the
 * baseline model; → {est, verdict}; throws MemoryGuardError */
export function preflightBaseline(plan, ctx) {
  const { rows, fetch } = baselinePlanRows(plan);
  const est = estimateBaseline({ ...(ctx.base || {}), rows, fetchRows: fetch, concurrency: plan?.concurrency ?? 2 });
  const v = verdict(est.peak, ctx.budget);
  const base = { rows, liveRows: rows, estBytes: est.peak, budget: ctx.budget?.bytes ?? null, budgetSource: ctx.budget?.source ?? null,
    fits: ctx.fits ?? null, verdict: v, window: plan?.window || null, kind: "baseline", stage: "plan" };
  if (plan?.refused) {
    const r = typeof plan.refused === "object" ? plan.refused : { code: "no_tile_fits" };
    const err = new MemoryGuardError(r.text || "no time block of the window fits the row budget; shorten the window or lower the budget", { ...base, code: r.code || "no_tile_fits" });
    err.detail.facts = r.facts || null;
    throw err;
  }
  if (v === "block") {
    throw new MemoryGuardError(`this baseline needs about ${fmtGB(est.peak)} of memory, more than the ${fmtGB(ctx.budget.bytes)} this tab can use`, { ...base, code: "over_budget" });
  }
  return { est, verdict: v };
}
// "override": run past the limit and the estimate (the watchdog still stops the run);
// "sample": the live window is planned within a row budget (whole time blocks, disclosed as
// report.sampling; PERFORMANCE.md "Memory guard"): the sampled plan is still checked here
const ALLOW = new Set(["override", "sample"]);

/** The allow value of an RPC argument: "override" | "sample" | null */
export const allowOf = (a) => (ALLOW.has(a) ? a : null);

/** {live, fetch}: the rows a plan keeps after parse and the rows it fetches (pad rows included) */
export function planRows(plan) {
  if (!plan) return { live: 0, fetch: 0 };
  const web = Number(plan.estRows) || 0;
  const live = Number(plan.liveEstRows ?? plan.estRows) || 0;
  const extra = Math.max(0, live - web);
  return { live, fetch: (Number(plan.fetchEstRows) > 0 ? Number(plan.fetchEstRows) : web) + extra };
}

/**
 * The preflight of a planned live window (inside collect, before any fetch): refuses a plan over
 * the live limit or whose estimate is over the budget, unless allow is "override".
 *   ctx: {budget: {bytes, source}, base: estimate() inputs without the rows, allow, kind}
 * → {est, verdict}; throws MemoryGuardError
 */
export function preflight(plan, ctx) {
  const { live: liveRows, fetch: fetchRows } = planRows(plan);
  const est = estimate({ ...(ctx.base || {}), liveRows, fetchRows });
  const v = verdict(est.peak, ctx.budget);
  const allow = allowOf(ctx.allow);
  const base = { rows: liveRows, liveRows, estBytes: est.peak, budget: ctx.budget?.bytes ?? null, budgetSource: ctx.budget?.source ?? null,
    limitRows: plan.limitRows ?? null, fits: ctx.fits ?? null, verdict: v, allow, window: plan.window || null, kind: ctx.kind || null, stage: "plan" };
  const over = allow === "override";
  if (!over && plan.overLimit) {
    throw new MemoryGuardError(`the window holds about ${Math.round(liveRows).toLocaleString("en-US")} rows, more than the ${Number(plan.limitRows).toLocaleString("en-US")} one Analyse in a browser tab supports`, { ...base, code: "over_limit" });
  }
  if (!over && v === "block") {
    throw new MemoryGuardError(`the window needs about ${fmtGB(est.peak)} of memory, more than the ${fmtGB(ctx.budget.bytes)} this tab can use`, { ...base, code: "over_budget" });
  }
  return { est, verdict: v };
}

/**
 * Watchdog({budget, base, plan, allow, warn(code, text), onAbort(err)}): rows(), sessions(),
 * flagged(), results(), exportBytes() check the projected peak; above WARN_AT of the budget it
 * warns once (mem_high), above ABORT_AT (or rows above ABORT_ROWS x the live limit) it aborts:
 * onAbort(err) (the chained AbortController), then throws the MemoryGuardError. With allow
 * "override" it aborts only above the cage figure (`cage`).
 */
export class Watchdog {
  constructor({ budget, base = {}, plan = null, allow = null, cage = null, warn = null, onAbort = null, sub = null, kind = null } = {}) {
    // "baseline" (0.1.8, one-shot), "sliced" (0.1.9 design 5.4: per cell, MEM v6 estimateSliced), null (live)
    this.kind = kind === "baseline" || kind === "sliced" ? kind : null;
    this.budget = budget;
    this.base = base;
    this.plan = plan;
    this.allow = allowOf(allow);
    this.cage = cage;
    this.warnFn = warn;
    this.onAbort = onAbort;
    this.subFn = sub;
    this.warned = false;
    this.tripped = null;
    this.c = { rows: 0, bytes: 0, liveRows: null, sessions: null, flagged: null, detail: base.detail !== false };
    // sliced: the counters of the cells done (rows, sessions, carry, closed keys) and of the open cell
    this.s = { cells: 0, rowsDone: 0, sessionsDone: 0, carryRows: null, tGroups: null, cellRows: 0, cellPlanned: 0 };
    this.last = null;
  }

  /** the limit the projected peak is held to */
  get abortBytes() {
    if (this.allow === "override") return this.cage ?? this.budget.bytes * ABORT_AT;
    return this.budget.bytes * (this.kind ? ABORT_AT_BASELINE : ABORT_AT);
  }

  /** the projection of the final peak from the counts so far */
  project() {
    const c = this.c, p = this.plan;
    const bpr = c.rows > 0 && c.bytes > 0 ? c.bytes / c.rows : null;
    if (this.kind === "sliced") {
      // the plan's rows; the open cell's rows so far (at least its plan); the measured carry and
      // closed keys; the sessions projected from the cells done (design 5.4)
      const s = this.s, ratio = this.ratio ?? 1;
      const rows = Math.max(Number(p?.blockRows ?? p?.estRows) || 0, s.rowsDone + s.cellRows) * ratio;
      return estimateSliced({ ...this.base, rows, cellRows: Math.max(s.cellRows, s.cellPlanned * ratio, Number(p?.cellRows) || 0),
        sessions: this.projectedSessions(rows), carryRows: s.carryRows, tGroups: s.tGroups, bytesPerRow: bpr,
        heldBytes: c.final ? 0 : c.held, concurrency: p?.concurrency ?? 2 });
    }
    if (this.kind === "baseline") {
      // counters only (R24): rows fetched and parsed, the held bytes, the sessions after REDUCE
      const { rows: planRowsB, fetch: planFetchB } = baselinePlanRows(p);
      const ratio = this.ratio ?? 1;
      const share = planFetchB > 0 && planRowsB > 0 ? Math.min(1, planRowsB / planFetchB) : 1;
      const rows = c.final ? c.liveRows : Math.max(c.liveRows ?? 0, c.rows * share, planRowsB * ratio);
      const fetchRows = c.final ? 0 : Math.max(c.rows, planFetchB * ratio);
      return estimateBaseline({ ...this.base, rows, fetchRows, bytesPerRow: bpr, sessions: c.sessions, heldBytes: c.final ? 0 : c.held,
        concurrency: p?.concurrency ?? 2 });
    }
    const { live: planLive, fetch: planFetch } = planRows(p);
    // rows fetched so far are padded: the live rows are their share of the window
    const liveShare = planFetch > 0 && planLive > 0 ? Math.min(1, planLive / planFetch) : 1;
    const ratio = this.ratio ?? 1;
    const fetchRows = Math.max(c.rows, planFetch * ratio);
    // until every row is parsed the live rows are projected (at least the plan's, revised)
    const liveRows = c.final ? c.liveRows : Math.max(c.liveRows ?? 0, c.rows * liveShare, planLive * ratio);
    if (c.final) return estimate({ ...this.base, liveRows, fetchRows: 0, bytesPerRow: bpr, sessions: c.sessions });
    return estimate({ ...this.base, liveRows, fetchRows, bytesPerRow: bpr, sessions: c.sessions });
  }

  /** sliced: the sessions of the whole build, from the cells done (null before the first) */
  projectedSessions(rows = null) {
    const s = this.s;
    if (!(s.rowsDone > 0)) return null;
    const total = rows ?? Math.max(Number(this.plan?.blockRows ?? this.plan?.estRows) || 0, s.rowsDone);
    return Math.ceil((s.sessionsDone * total) / s.rowsDone);
  }
  /** sliced: the finalize term projected from the cells done (design 5.4), bytes */
  projectedFinalize() {
    const n = this.projectedSessions();
    return n === null ? null : n * (this.base.m?.finSession ?? MEM.finSession);
  }
  /** sliced: a cell starts (its planned rows); the per-cell fetch counters reset */
  cell(i, plannedRows = 0) {
    this.s.cellPlanned = Math.max(0, Number(plannedRows) || 0);
    this.s.cellRows = 0;
    this.c.rows = 0; this.c.bytes = 0; this.c.liveRows = null; this.c.held = 0;
    return this.check("cell");
  }
  /** sliced: a cell is done: its rows and sessions, the carry and closed keys now */
  cellDone({ rows = 0, sessions = 0, carryRows = null, tGroups = null } = {}) {
    const s = this.s;
    s.cells++; s.rowsDone += Math.max(0, rows); s.sessionsDone += Math.max(0, sessions);
    if (carryRows !== null) s.carryRows = carryRows;
    if (tGroups !== null) s.tGroups = tGroups;
    s.cellRows = 0; s.cellPlanned = 0;
    return this.check("cell");
  }

  /** the plan's estimate revised by the measured/estimated rows of the slices done (k re-check) */
  revise(ratio) { if (Number.isFinite(ratio) && ratio > 0) this.ratio = ratio; return this; }

  check(stage) {
    if (this.tripped) throw this.tripped;
    const est = this.project();
    this.last = { est: est.peak, stage };
    const b = this.budget.bytes;
    this.subFn?.({ est: est.peak, budget: b, pct: Math.round((100 * est.peak) / b) });
    const lim = this.plan?.limitRows;
    const rowsNow = this.c.liveRows ?? this.c.rows;
    const overRows = this.allow !== "override" && lim > 0 && rowsNow > ABORT_ROWS * lim;
    if (est.peak > this.abortBytes || overRows) {
      const err = new MemoryGuardError(overRows
        ? `stopped at ${stage}: ${Math.round(rowsNow).toLocaleString("en-US")} rows, well over the ${Number(lim).toLocaleString("en-US")} one Analyse supports`
        : `stopped at ${stage} before running out of memory: the run was heading for about ${fmtGB(est.peak)}, over the ${fmtGB(b)} this tab can use`,
      { code: "mem_watchdog", stage, rows: this.c.rows, liveRows: this.c.liveRows, bytes: this.c.bytes, sessions: this.c.sessions, estBytes: est.peak,
        budget: b, budgetSource: this.budget.source ?? null, limitRows: lim ?? null, allow: this.allow, window: this.plan?.window || null, verdict: "block" });
      this.tripped = err;
      try { this.onAbort?.(err); } catch { /* the abort never hides the error */ }
      throw err;
    }
    if (!this.warned && est.peak > WARN_AT * b) {
      this.warned = true;
      this.warnFn?.("mem_high", `memory is running high: about ${fmtGB(est.peak)} of the ${fmtGB(b)} this tab can use`);
    }
    return est;
  }

  /** bytes of fetched chunks held before parse (collect, baselines) */
  held(bytes, stage = "fetch") { this.c.held = Math.max(0, bytes); return this.check(stage); }
  /** fetched (or read) rows and bytes so far */
  rows(n, bytes, stage = "fetch") { this.c.rows = Math.max(0, n); if (bytes !== undefined) this.c.bytes = Math.max(0, bytes); return this.check(stage); }
  /** records parsed (the live rows, pad rows dropped) */
  records(n, stage = "parse", { final = false } = {}) {
    this.c.liveRows = Math.max(0, n);
    if (this.kind === "sliced") this.s.cellRows = Math.max(0, n);
    if (final) this.c.final = true;
    return this.check(stage);
  }
  sessions(n, stage = "reduce") { this.c.sessions = Math.max(0, n); return this.check(stage); }
  flagged(n, stage = "classify") { this.c.flagged = n; return this.check(stage); }
  results(n, detail = true, stage = "results") { this.c.sessions = Math.max(this.c.sessions ?? 0, n); this.base = { ...this.base, detail }; return this.check(stage); }
  /** an export of n bytes on top of the retained run */
  exportBytes(n, stage = "export") {
    const est = this.project();
    const peak = est.retained + 2 * Math.max(0, n);
    if (peak > this.abortBytes) {
      throw new MemoryGuardError(`the export needs about ${fmtGB(peak)}, over the ${fmtGB(this.budget.bytes)} this tab can use`,
        { code: "mem_watchdog", stage, estBytes: peak, budget: this.budget.bytes, budgetSource: this.budget.source ?? null, verdict: "block" });
    }
    return peak;
  }
}
