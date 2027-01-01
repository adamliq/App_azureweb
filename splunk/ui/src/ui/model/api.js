// The page's data access: one object the views call for everything they show. A run is either
// an engine run (the JS engine in the worker answers the queries) or a report opened in the
// page (an imported Python report, or the demo's): ReportModel answers the same queries with the
// same result shapes (DESIGN.md 13.8), so the views do not know which it is.
import { ReportModel, parseReportText } from "./report.js";

export const VIEW_QUERIES = ["overview", "anomalies", "facets", "session", "explain", "patterns", "campaigns", "graph", "vectors", "exportRun", "prompt", "lookup", "ips", "ipsSummary", "ipRow", "ipRows", "ipTimeline", "graphFacets", "assets", "ctxSummary", "ctxLists", "ctxPanel", "ctxAssetMarks", "allowlistInfo", "allowlistOf", "allowlistPreviewIp", "ipsHifi", "ipsHifiExport", "ipAiFidelity",
  "traffic", "artex", "artexOverview", "artexLookup", "ipArtex", "kqlExport"];

/** signal → onProgress(ev): app.jsx runOp registers its job's sink on its AbortSignal, so every
 * engine call made with that signal reports to that job's panel (progress v2, DESIGN.md 8.4). */
export const progressSinks = new WeakMap();

export class NotAvailable extends Error {
  constructor(what, why) { super(`${what} is not available: ${why}`); this.name = "NotAvailable"; }
}

export class Api {
  /** engine: EngineClient (or null: no engine at all); init: the engine's init result */
  constructor(engine, init = null) {
    this.engine = engine;
    this.init = init;
    this.methods = new Set(init?.methods || []);
    this.model = null;          // ReportModel of the open page-side run
    this.run = null;            // RunSummary of the open run
    this.reports = [];          // page-side runs opened in this tab: [{runId, label, model}]
  }

  /** Is an engine method implemented (registered) in this build? */
  has(m) { return !!this.engine && this.methods.has(m); }

  async call(method, args = {}, opts = {}) {
    if (!this.engine) throw new NotAvailable(method, "the engine did not start");
    const sink = opts?.signal && !opts.onProgress ? progressSinks.get(opts.signal) : null;
    return this.engine.call(method, args, sink ? { ...opts, onProgress: sink } : opts);
  }

  /** Open a report object in the page (read-only run). */
  openReport(report, { label = "imported report", source = "python" } = {}) {
    const runId = `report-${this.reports.length + 1}`;
    const model = new ReportModel(report, { runId, label, source, readOnly: true });
    this.reports.push({ runId, label, model });
    this.model = model;
    this.run = model.summary();
    return this.run;
  }

  openReportText(text, opts) { return this.openReport(parseReportText(text), opts); }

  /** Open a run: a page-side report by its id, else the engine's `openRun`. */
  async openRun(runId) {
    const local = this.reports.find((r) => r.runId === runId);
    if (local) { this.model = local.model; this.run = local.model.summary(); return this.run; }
    if (!this.has("openRun")) throw new NotAvailable("openRun", "the browser engine is not in this build");
    this.model = null;
    this.run = await this.call("openRun", { runId });
    return this.run;
  }

  closeRun() { this.model = null; this.run = null; }

  /**
   * Export any run by id (the Runs list and the Source card), open or not: a page-side report
   * answers from its model, an engine run from the worker (json/jsonl stream to a Blob there).
   * A released run that was not kept in storage cannot be exported (the engine says so).
   */
  async exportRunById(runId, { format = "json", includeContext = false } = {}) {
    const as = format === "csv" ? "text" : "blob";
    const local = this.reports.find((r) => r.runId === runId);
    if (local) return local.model.exportRun({ format, includeContext, as });
    if (!this.has("exportRun")) throw new NotAvailable("exportRun", "the browser engine is not in this build");
    return this.call("exportRun", { runId, format, includeContext, as });
  }

  /** A view query on the open run (overview, anomalies, session, patterns, ...). */
  async q(method, args = {}) {
    if (!this.run) throw new NotAvailable(method, "no run is open");
    if (this.model) {
      const f = this.model[method];
      if (typeof f !== "function") throw new NotAvailable(method, "this report does not support it");
      return f.call(this.model, args);
    }
    if (!this.has(method)) throw new NotAvailable(method, "the browser engine does not answer it yet");
    return this.call(method, { runId: this.run.runId, ...args });
  }

  /** Whether the open run can answer a query (views hide what it cannot). */
  can(method) {
    if (!this.run) return false;
    if (this.model) return typeof this.model[method] === "function";
    return this.has(method);
  }

  /** Engine runs plus page-side reports, newest first. */
  async runs() {
    const local = this.reports.map((r) => ({ runId: r.runId, label: r.label, source: r.model.source, readOnly: true,
      sessions: r.model.summary().sessions, anomalies: r.model.r.anomalies.length, window: r.model.r.window || null }));
    let eng = [];
    if (this.has("runs")) { try { eng = await this.call("runs"); } catch { eng = []; } }
    return [...local.reverse(), ...(Array.isArray(eng) ? eng : [])];
  }
}
