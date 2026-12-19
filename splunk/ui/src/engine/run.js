// ir.run in the browser: the default flow exactly as the CLI runs it. Build the baseline from
// the baseline IR, tune (apply the suggested outlier threshold), detect --detail on the live IR,
// then the heuristic analyst. Returns {report, tune, results, ir}.

import { Config } from "./config.js";
import { recordsOf } from "./records.js";
import { runPlan } from "./plan.js";
import { buildBaseline, tune, detect } from "./pipeline.js";
import { analyseAll } from "./analyst.js";
import { cmpStr } from "./pystr.js";
import { asTarget } from "./target.js";
import * as CTX from "./context.js";
import "./extras.js";          // registers the extra-source parser with parser.js

const sortedObj = (o) => Object.fromEntries(Object.entries(o).sort((a, b) => cmpStr(a[0], b[0])));

/**
 * cfg: a config dict (or Config). baseline / live: IR file texts (decompressed), in order.
 * baselineWindow: [[a, b], ...] or null; liveWindow: [a, b] or null.
 * runtime: optional compute ladder for the batch scoring; progress(stage): optional.
 * target: raw items (string or list), a {ips} object, a payload or a Target; it applies to the
 * live input only (ir.run(target=...)), with the window liveWindow. Throws TargetError.
 * contextInput: a validated ctx_input v1 (ir.run(context_input=...)): its guarded ip_intel feed
 * is added to the detect run's threat_ips only, and report.context is attached after the analyst
 * (contextAttach false: the fed report without report.context, to compute a live run's scope).
 */
export async function runIr({ cfg, baseline, live, baselineWindow = null, liveWindow = null, tuneApply = true,
  learn = false, detail = true, runtime = null, progress = null, target = null, contextInput = null, contextAttach = true } = {}) {
  const tgt = target === null || target === undefined ? null : asTarget(target, liveWindow);
  if (tgt !== null && learn) throw new Error("a targeted run never learns");
  const base = cfg instanceof Config ? cfg : Config.fromDict(cfg || {});
  const step = progress || (() => {});
  const irstats = {}, lstats = {};
  const bcfg = Config.fromDict(base.toDict());
  step("baseline");
  const brecs = [...recordsOf(baseline, { windows: baselineWindow, stats: irstats, slices: true })];
  const lrecs = [...recordsOf(live, { windows: liveWindow ? [liveWindow] : null, stats: lstats, slices: true })];
  const brun = runPlan(brecs, bcfg, { purpose: "baseline" });
  brecs.length = 0;
  if (brun.sessions === 0) throw new Error("no sessions to build a baseline from");
  const st = buildBaseline(brun, bcfg);
  st.settle();                                   // State.save + State.load
  step("tune");
  st.cfg = Config.fromDict(st.cfg.toDict());
  const tres = await tune(st, 0.5, 0.02, { runtime });
  if (tuneApply) {
    st.cfg.outlier_threshold = tres.suggested_outlier_threshold;
    st.settle();
  }
  step("detect");
  st.cfg = Config.fromDict(st.cfg.toDict());
  const static0 = [...(st.cfg.threat_ips || [])];
  if (contextInput) st.cfg.threat_ips = CTX.threatList(contextInput, static0).list;
  const lrun = runPlan(lrecs, st.cfg, { purpose: "detect", target: tgt });
  lrecs.length = 0;
  const report = await detect(lrun, st, { learn, detail, runtime });
  analyseAll(report, { campaignMinKeys: st.cfg.campaign_min_keys });
  st.cfg.threat_ips = static0;                   // the feed is run-scoped: never saved
  if (contextInput && contextAttach) CTX.attach(report, contextInput, st.cfg.toDict());
  let results = null;
  if (report.results_file) { results = report._results; delete report._results; }
  return { report, tune: tres, results, state: st,
    ir: { baseline: sortedObj(irstats), live: sortedObj(lstats) } };
}
