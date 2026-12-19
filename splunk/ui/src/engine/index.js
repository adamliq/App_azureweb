// The browser engine's public face: the port's entry points, and the engine-worker methods of
// DESIGN.md section 12 that run the analysis (registered with worker/host.js).
//
// The methods keep the baseline state and the runs in memory (one engine per worker). Inputs
// are IR files ({name, data: ArrayBuffer}, gzip or plain); the view queries over a run
// (anomalies, session, patterns, campaigns, ...) are answered by the page's ReportModel over the
// run's report, so the views see the same shapes for engine runs and imported Python reports.

import { Config, FIELD_TYPES } from "./config.js";
import { RecordReader } from "./records.js";
import { SLICE_CATEGORY, KEY as CISA_KEY, tables as cisaTables, matcherOfIds as cisaMatcherOfIds } from "./cisa.js";
import { PlanBuilder } from "./plan.js";
import { buildBaseline, detect, extendBaseline, tune } from "./pipeline.js";
import { analyseAll } from "./analyst.js";
import { canonical } from "./pyjson.js";
import "./extras.js";
import "./patternrun.js";
import { registerMethods } from "../worker/host.js";
import { IrReader, SCHEMA, DROP } from "./ir.js";
import { collect, splunkSource, isPlanned } from "../ingest/collect.js";
import { Target, TargetError } from "./target.js";
import { lookupReport } from "./lookup.js";
import { Ticker } from "../compute/sched.js";
import { ReportModel } from "../ui/model/report.js";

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

// ------------------------------------------------------------------------------ files

const isGzip = (b) => b.length > 2 && b[0] === 0x1f && b[1] === 0x8b;

/** The text of an IR file (gzip is decompressed with the platform's DecompressionStream) */
export async function fileText(data) {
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
  const b = data instanceof Uint8Array ? data : new Uint8Array(data);
  if (typeof TextDecoderStream === "undefined" || (isGzip(b) && typeof DecompressionStream === "undefined")) {
    yield await fileText(b);
    return;
  }
  let st = new Blob([b]).stream();
  if (isGzip(b)) st = st.pipeThrough(new DecompressionStream("gzip"));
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
  async ingest(what, { files, plan }, pb, { source = null, step = () => {}, signal = null } = {}) {
    const diag = new IrDiag();
    const onRow = (row) => diag.row(row);
    const onRecord = (rec) => pb.add(rec);
    let bytes = 0, next = 16 << 20;
    const tk = new Ticker(16);               // freeze gate (sleeping tabs) and page-thread yields
    if (files) {
      for (const f of files) {
        const rr = new RecordReader(onRecord, { onRow, slices: true });   // + its ~end tag record
        for await (const piece of fileTextPieces(f.data)) {
          rr.push(piece);
          await tk.maybe();
          bytes += piece.length;
          if (bytes >= next) {               // progress, and a cancellation point
            next = bytes + (16 << 20);
            step({ stage: "ingest", detail: `${Math.round(bytes / 2 ** 20)} MB, ${pb.records} rows` });
          }
        }
        rr.end();
      }
    } else if (plan) {
      if (!source) throw new Error(`${what}: Splunk windows need the app running inside Splunk Web; elsewhere pass IR files`);
      const got = await collect(source, plan, { purpose: what === "buildBaseline" ? "baseline" : "live", signal, progress: step });
      this.lastFetch = { what, plan: got.plan, slices: got.slices, rows: got.rows, bytes: got.bytes,
        target: got.plan?.target || null };
      for (let i = 0; i < got.texts.length; i++) {
        const rr = new RecordReader(onRecord, { onRow });
        rr.push(got.texts[i]);
        rr.end();
        got.texts[i] = null;                 // let the chunk go
        await tk.maybe();
      }
      // ir.read_ir(slices=True): one record per complete slice with its ~end f29 (the chunks
      // carry no sentinel; the splitter kept the tag), from which report.cisa.status is derived
      for (const s of got.slices) if (s.complete) onRecord({ category: SLICE_CATEGORY, [CISA_KEY]: s.endTag || "" });
    } else throw new Error(`${what}: no files and no plan`);
    this.lastIr = diag.result();
    return pb;
  }

  async buildBaseline({ files = null, plan = null, name = "baseline", mode = "replace" } = {}, { runtime = null, step = () => {}, source = null, signal = null } = {}) {
    if (plan && Array.isArray(plan.target) && plan.target.length) throw new Error("a baseline takes no target: plan the window without one");
    const append = mode === "append" && this.state;
    const cfg = append ? this.state.cfg : Config.fromDict(this.cfg.toDict());
    const pb = new PlanBuilder(cfg, { purpose: append ? "detect" : "baseline" });
    await this.ingest("buildBaseline", { files, plan }, pb, { source, step, signal });
    step("aggregate");
    const tick = new Ticker(16);
    const run = await pb.finishAsync(() => tick.maybe());
    if (append) {
      const added = extendBaseline(this.state, [...run]);
      this.state.settle();
      return this.summary({ added });
    }
    if (run.sessions === 0) throw new Error("no sessions to build a baseline from");
    step("build");
    this.state = buildBaseline(run, cfg, { progress: step });
    this.state.settle();
    this.baselineName = name;
    this.tuned = null;
    return this.summary({ added: run.sessions });
  }

  summary(extra = {}) {
    const st = this.state;
    return { name: this.baselineName, version: st ? st.version : 0, rows: st ? st.store.size : 0,
      outlier_threshold: st ? st.cfg.outlier_threshold : null, tuned: this.tuned, ...extra };
  }

  need() { if (!this.state) throw new Error("build a baseline first"); }

  async tune({ outlierPct = 0.5, margin = 0.02, apply = true } = {}, { runtime = null } = {}) {
    this.need();
    this.state.cfg = Config.fromDict(this.state.cfg.toDict());
    const res = await tune(this.state, outlierPct, margin, { runtime });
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
   */
  async detect({ files = null, plan = null, learn = false, detail = true, target = null } = {}, { runtime = null, step = () => {}, source = null, signal = null } = {}) {
    this.need();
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
    const st = this.state;
    st.cfg = Config.fromDict(st.cfg.toDict());
    const pb = new PlanBuilder(st.cfg, { purpose: "detect", target: tgt });
    await this.ingest("detect", { files, plan }, pb, { source, step, signal });
    step("aggregate");
    const tick = new Ticker(16);
    const run = await pb.finishAsync(() => tick.maybe());
    const report = await detect(run, st, { learn, detail, runtime, progress: step });
    analyseAll(report, { campaignMinKeys: st.cfg.campaign_min_keys });
    if (report.results_file) { report.results = report._results; delete report._results; delete report.results_file; }
    if (!tgt && (learn || st.patterns_changed)) st.settle();      // a targeted run never settles
    const runId = `run-${++this.seq}`;
    const label = tgt ? `IP ${tgt.query.join(", ")}` : `detect ${this.seq}`;
    const model = new ReportModel(report, { runId, label, source: "engine", readOnly: false });
    this.runs.set(runId, model);
    this.current = runId;
    const s = model.summary();
    const out = { runId, sessions: s.sessions, requests: s.requests, counts: s.counts, anomalies: s.anomalies };
    if (tgt) out.target = report.target;
    return out;
  }

  model(runId) {
    const m = this.runs.get(runId || this.current);
    if (!m) throw new Error(`no run ${runId}`);
    return m;
  }

  listRuns() {
    return [...this.runs.values()].reverse().map((m) => {
      const s = m.summary();
      const t = m.r?.target;
      return { runId: m.runId, label: m.label, source: m.source, readOnly: false, sessions: s.sessions,
        anomalies: s.anomalies, window: s.window, target: t ? { query: t.query, cidrs: t.cidrs } : null };
    });
  }

  exportRun({ runId = null, format = "json" } = {}) {
    const m = this.model(runId);
    if (format === "canonical") return { name: `${m.runId}.report.canonical.json`, mime: "application/json", text: canonical(m.r) };
    return m.exportRun({ format });
  }
}

const VIEW_METHODS = ["overview", "anomalies", "facets", "session", "explain", "patterns", "campaigns", "graph", "vectors", "prompt", "lookup", "ips", "ipsSummary", "ipRow", "ipRows", "assets"];

/** The engine-worker methods (worker/host.js registerMethods): fn(args, host, {signal}) */
export function engineMethods() {
  const sess = (host) => (host.wpEngine ||= new EngineSession());
  const progress = (host, signal) => (stage) => {
    if (signal?.aborted) throw new DOMException("cancelled", "AbortError");
    if (stage && typeof stage === "object") {
      host.emit?.({ type: "progress", stage: stage.detail ? `${stage.stage}: ${stage.detail}` : stage.stage, done: stage.done, total: stage.total, unit: stage.total ? "slices" : undefined });
    } else host.emit?.({ type: "progress", stage });
  };
  // the Splunk source of this engine (one per init; it remembers the export → jobs fallback)
  const source = (host) => {
    if (host.wpSourceFor !== host.args) { host.wpSource = splunkSource(host.args); host.wpSourceFor = host.args; }
    // cisa_rules empty (Settings > Detection rules off): the `_nocisa` IR searches, so Splunk
    // skips the CISA macros (design 11.4; the slices' ~end tag "off" gives report.cisa off)
    if (host.wpSource && host.args?.cisa !== false) host.wpSource.cisa = ((sess(host).cfg || {}).cisa_rules || []).length > 0;
    return host.wpSource;
  };
  const m = {
    getConfig: async (a, host) => sess(host).getConfig(a || {}),
    setConfig: async (a, host) => sess(host).setConfig(a || {}),
    resetConfig: async (a, host) => sess(host).resetConfig(),
    stashState: async (a, host) => sess(host).stashState(),
    restoreState: async (a, host) => sess(host).restoreState(),
    planIr: async (a, host, x = {}) => {
      const src = source(host);
      if (!src) throw new Error("planIr: Splunk windows need the app running inside Splunk Web");
      const p = a || {};
      const req = { purpose: p.purpose || "baseline", earliest: Number(p.earliest), latest: Number(p.latest), budgetRows: p.budgetRows, extras: p.extras !== false };
      if (p.target !== null && p.target !== undefined) {
        if (req.purpose === "baseline") throw new Error("a baseline takes no target");
        const ips = Array.isArray(p.target) || typeof p.target === "string" ? p.target : p.target.ips;
        req.target = [...Target.parse(ips ?? []).cidrs];
      }
      return src.plan(req, { signal: x.signal });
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
    storeStats: async (a, host) => {
      const st = sess(host).state?.store;
      if (!st) return null;
      const s = st.stats();
      return { ...s, postings: s.longest_postings };
    },
    buildBaseline: async (a, host, x = {}) => sess(host).buildBaseline(a || {}, { runtime: host.rt || null, step: progress(host, x.signal), source: source(host), signal: x.signal }),
    tune: async (a, host) => sess(host).tune(a || {}, { runtime: host.rt || null }),
    detect: async (a, host, x = {}) => sess(host).detect(a || {}, { runtime: host.rt || null, step: progress(host, x.signal), source: source(host), signal: x.signal }),
    runs: async (a, host) => sess(host).listRuns(),
    openRun: async (a, host) => {
      const s = sess(host);
      const model = s.model(a?.runId);
      s.current = model.runId;
      const sum = model.summary();
      if (!("target" in sum)) sum.target = model.r?.target || null;
      return sum;
    },
    // search the run for an IP, a range, an entity or a text (splunk/DESIGN.md 22.8); answered
    // by ReportModel.lookup when the page model has it, else by engine/lookup.js directly
    lookup: async (a, host) => {
      const model = sess(host).model(a?.runId);
      const q = { ...(a || {}) };
      if (typeof model.lookup === "function") return model.lookup(q);
      return lookupReport(model.r, q, { raw: !!host.args?.splunk });
    },
    deleteRun: async (a, host) => ({ deleted: sess(host).runs.delete(a?.runId) }),
    exportRun: async (a, host) => sess(host).exportRun(a || {}),
  };
  for (const name of VIEW_METHODS) {
    m[name] = async (a, host) => {
      const model = sess(host).model(a?.runId);
      return model[name]({ ...(a || {}) });
    };
  }
  return m;
}

registerMethods(engineMethods());
