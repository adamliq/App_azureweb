// ir.run in the browser: the default flow exactly as the CLI runs it. Build the baseline from
// the baseline IR, tune (apply the suggested outlier threshold), detect --detail on the live IR,
// then the heuristic analyst. Returns {report, tune, results, ir}.

import { Config } from "./config.js";
import { recordsOf } from "./records.js";
import { runPlan } from "./plan.js";
import { State, buildBaseline, tune, detect } from "./pipeline.js";
import { analyseAll } from "./analyst.js";
import { cmpStr } from "./pystr.js";
import { asTarget } from "./target.js";
import * as CTX from "./context.js";
import * as AL from "./allowlist.js";
import { checkSampling } from "./sampling.js";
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
 * useBaseline false (ir.run(use_baseline=False), splunk/DESIGN.md 22.12): needs a target and no
 * baseline input; nothing is built or tuned, and the live input is analysed from the window alone
 * on State.cold(cfg) ("tune": null).
 * allowlist: IP allow-list entries (ir.run(allowlist=...), DESIGN.md 29): applied after the analyst
 * and the context attach, with the detect run's effective threat list as conflicts.
 * baselineSampling (ir.run(baseline_sampled=...), 0.1.8): the sample the baseline window was
 * planned as (engine/sampling.js checkSampling's block); its blocks must equal baselineWindow.
 * The state keeps it and the report carries it as report.sampling.baseline.
 * onState(st): called with the tuned baseline state before detect (test diagnostics: the
 * canonical state digest, engine/statedigest.js); it must not change the state.
 */
export async function runIr({ cfg, baseline, live, baselineWindow = null, liveWindow = null, tuneApply = true,
  learn = false, detail = true, runtime = null, progress = null, target = null, contextInput = null, contextAttach = true,
  useBaseline = true, allowlist = null, baselineSampling = null, onState = null } = {}) {
  const tgt = target === null || target === undefined ? null : asTarget(target, liveWindow);
  if (tgt !== null && learn) throw new Error("a targeted run never learns");
  if (!useBaseline) {
    if (tgt === null) throw new Error("a run without a baseline needs a target");
    if (baseline && baseline.length) throw new Error("a run without a baseline takes no baseline input");
  }
  if (baselineSampling !== null && baselineSampling !== undefined) {
    if (!useBaseline) throw new Error("a run without a baseline has no baseline sample");
    baselineSampling = checkSampling(baselineSampling);
    const w = (baselineWindow || []).map(([a, b]) => [Number(a), Number(b)]);
    if (JSON.stringify(w) !== JSON.stringify(baselineSampling.blocks.map(([a, b]) => [a, b]))) throw new Error("the sampled blocks must equal the baseline window");
  }
  const base = cfg instanceof Config ? cfg : Config.fromDict(cfg || {});
  const step = progress || (() => {});
  const irstats = {}, lstats = {};
  const bcfg = Config.fromDict(base.toDict());
  if (!useBaseline) {
    // webprint detect --no-baseline --config C --target-ip T --detail
    const lrecs = [...recordsOf(live, { windows: liveWindow ? [liveWindow] : null, stats: lstats, slices: true })];
    step("detect");
    const st = State.cold(Config.fromDict(base.toDict()));
    return runDetect(st, lrecs, tgt, { learn: false, detail: true, runtime, contextInput, contextAttach, baseline: false,
      tres: null, irstats, lstats, allowlist });
  }
  step("baseline");
  const brecs = [...recordsOf(baseline, { windows: baselineWindow, stats: irstats, slices: true })];
  const lrecs = [...recordsOf(live, { windows: liveWindow ? [liveWindow] : null, stats: lstats, slices: true })];
  const brun = runPlan(brecs, bcfg, { purpose: "baseline" });
  brecs.length = 0;
  if (brun.sessions === 0) throw new Error("no sessions to build a baseline from");
  const st = buildBaseline(brun, bcfg);
  st.sampling = baselineSampling || null;
  st.settle();                                   // State.save + State.load
  step("tune");
  st.cfg = Config.fromDict(st.cfg.toDict());
  const tres = await tune(st, 0.5, 0.02, { runtime });
  if (tuneApply) {
    st.cfg.outlier_threshold = tres.suggested_outlier_threshold;
    st.settle();
  }
  if (onState) onState(st);                      // the tuned baseline state (parity_dump --state-digest)
  step("detect");
  st.cfg = Config.fromDict(st.cfg.toDict());
  return runDetect(st, lrecs, tgt, { learn, detail, runtime, contextInput, contextAttach, baseline: true, tres, irstats,
    lstats, allowlist });
}

/** runIr's detect step and the analyst on the live records (ir._run_detect) */
async function runDetect(st, lrecs, tgt, { learn, detail, runtime, contextInput, contextAttach, baseline, tres, irstats, lstats,
  allowlist = null }) {
  const static0 = [...(st.cfg.threat_ips || [])];
  if (contextInput) st.cfg.threat_ips = CTX.threatList(contextInput, static0).list;
  const lrun = runPlan(lrecs, st.cfg, { purpose: "detect", target: tgt });
  lrecs.length = 0;
  const report = await detect(lrun, st, { learn, detail, runtime, baseline });
  analyseAll(report, { campaignMinKeys: st.cfg.campaign_min_keys });
  const effective = [...(st.cfg.threat_ips || [])];  // static plus the feed: allow-list conflicts
  st.cfg.threat_ips = static0;                   // the feed is run-scoped: never saved
  if (contextInput && contextAttach) CTX.attach(report, contextInput, st.cfg.toDict());
  if (allowlist && allowlist.length) AL.apply(report, allowlist, effective);
  let results = null;
  if (report.results_file) { results = report._results; delete report._results; }
  return { report, tune: tres, results, state: st,
    ir: { baseline: sortedObj(irstats), live: sortedObj(lstats) } };
}
