// The job panel in the corner (progress v2, splunk/DESIGN.md 8.4): title and elapsed time, the
// job's parameters, the current stage with its bar, counts, rate and ETA (only when a total is
// known), the latest warning, Cancel, and Details (every stage, the Splunk search job, the
// compute rung, warnings, counts). A finished job keeps its summary until it is dismissed or a
// new job starts. One polite live region speaks only stage changes and the end; ticks never shift
// the layout (fixed line heights, tabular numbers, the panel grows upwards).
import { useState } from "preact/hooks";
import { fmtNum, fmtBytes, gbPair } from "../format.js";
import { stageLabel } from "../../engine/progress.js";
import { COUNT_LABEL, COMPUTE_STAGES, PHASE_LABEL, UNIT_LABEL, buildDetail, buildLine, computeLine, countsLine, etaWords, fetchDetail, fetchLine, jobTitle, paramsLine, rateLine, splunkLine, stepOf } from "../jobs.js";

export { OP_LABEL } from "../jobs.js";

const EXPANDED_KEY = "wp.jobPanel.expanded";
const readExpanded = () => { try { return localStorage.getItem(EXPANDED_KEY) === "1"; } catch { return false; } };
const TERMINAL = new Set(["done", "failed", "cancelled"]);
const ICON = { done: "\u2713", current: "\u25cf", pending: "\u25cb", skipped: "\u2013", failed: "\u2715", cancelled: "\u2715" };

/** The rate line of a fetch: "12,400 rows/s · 2 retries" */
// the panel's width holds about 50 characters: the ETA leads the rate line, so it is never cut
// off the end of the fetch line (which keeps its full text, ETA included, as the title)
function fetchRate(f) {
  const parts = [];
  if (typeof f?.etaS === "number" && f.etaS >= 0) parts.push(etaWords(f.etaS));
  if (typeof f?.rate === "number" && f.rate > 0) parts.push(`${fmtNum(f.rate)} rows/s`);
  if (Number(f?.retries) > 0) parts.push(`${fmtNum(f.retries)} ${Number(f.retries) === 1 ? "retry" : "retries"}`);
  return parts.join(" \u00b7 ");
}

export const elapsedText = (s) => { s = Math.max(0, Math.floor(s)); return `${Math.floor(s / 60)}:${String(s % 60).padStart(2, "0")}`; };

/** The view the panel shows for a job: its own engine snapshot, or the current phase's. */
export function viewOf(job) {
  if (!job) return null;
  if (job.phases) {
    const cur = job.phases.find((p) => p.state === "current") || [...job.phases].reverse().find((p) => p.child) || null;
    return cur?.child || null;
  }
  return job.child || null;
}

function StageRows({ stages, indent = false }) {
  return (stages || []).map((s) => (
    <li key={s.id} class={`st ${s.state}${indent ? " in" : ""}`} aria-current={s.state === "current" ? "step" : undefined}>
      <span class="ic" aria-hidden="true">{ICON[s.state] || ""}</span>
      <span class="nm">{stageLabel(s.id)}{s.state === "skipped" && s.why ? ` \u2014 not run (${s.why})` : ""}</span>
      <span class="nn">{s.state === "done" || s.state === "failed" ? `${typeof s.n === "number" ? `${s.unit === "bytes" ? fmtBytes(s.n) : `${fmtNum(s.n)} ${UNIT_LABEL[s.unit] || s.unit || ""}`} \u00b7 ` : ""}${(s.secs ?? 0).toFixed(1)} s` : ""}</span>
    </li>));
}

export function Progress({ job, others = [], now = Date.now(), onCancel, onDismiss, onSwitch, onInvestigate }) {
  const [expanded, setExpanded] = useState(readExpanded);
  if (!job) return null;
  const toggle = () => { const v = !expanded; setExpanded(v); try { localStorage.setItem(EXPANDED_KEY, v ? "1" : "0"); } catch { /* storage blocked */ } };
  const v = viewOf(job);
  const cur = v?.cur || null;
  const terminal = TERMINAL.has(job.status);
  const params = job.params || v?.params || null;
  const title = job.title || jobTitle(job.name, params, { demo: !!job.demo });
  const pl = paramsLine(params);
  const secs = terminal ? job.secs ?? 0 : (now - job.t0) / 1000;
  const pct = terminal ? 100 : cur && typeof cur.total === "number" && cur.total > 0 && typeof cur.done === "number" ? Math.min(100, (100 * cur.done) / cur.total) : null;
  const stages = v?.stages || [];
  const { n, m } = stepOf(stages);
  const phase = job.phases?.find((p) => p.state === "current");
  const phaseNo = job.phases ? job.phases.findIndex((p) => p.state === "current") + 1 : 0;
  const label = terminal ? (job.status === "done" ? "Done" : job.status === "cancelled" ? "Cancelled" : "Failed")
    : cur ? stageLabel(cur.id) : phase ? PHASE_LABEL[phase.id] || phase.id : "Starting\u2026";
  const stepText = terminal ? "" : job.phases ? `${phaseNo ? `Phase ${phaseNo} of ${job.phases.length}` : ""}${m && cur ? ` \u00b7 step ${n} of ${m}` : ""}` : m ? `Step ${n} of ${m}` : "";
  const warns = terminal ? job.warn || v?.warn || [] : v?.warn || [];
  const lastWarn = warns[warns.length - 1];
  const sub = cur?.sub || null;
  // 0.1.8 (design 7): a Splunk fetch shows slice i/n, rows, MB and the ETA (numbers only)
  // 0.1.9 (design 13): a baseline built in slices adds its slice line (numbers only); the fetch
  // line then counts searches
  const bl = !terminal && sub?.build ? buildLine(sub.build) : "";
  const bd = bl ? buildDetail(sub.build) : "";
  const word = bl ? "Search" : "Slice";
  // the line's place is kept for the whole of a Splunk baseline build (no layout shift)
  const slicedJob = !terminal && (job.name === "buildBaseline" || job.name === "resume") && params?.source === "splunk" && params?.mode !== "append";
  const fl = !terminal && cur?.id === "fetch" ? fetchLine(sub?.fetch, { word }) : "";
  const flShort = fl ? fetchLine({ ...sub.fetch, etaS: null }, { word }) : "";
  const fd = fl ? fetchDetail(sub.fetch, sub.plan) : "";
  const rate = terminal ? "" : fl ? fetchRate(sub.fetch) : rateLine(cur);
  const showCompute = !!v?.compute && (cur ? COMPUTE_STAGES.has(cur.id) : false);
  const counts = (terminal ? job.counts : v?.counts) || {};
  const other = others[0] || null;
  return (
    <div class={`wp-progress${terminal ? ` end ${job.status}` : ""}${expanded ? " open" : ""}`} role="region" aria-label="Job progress" data-testid="job-panel" data-status={job.status}>
      <div class="ln hd">
        <b class="ttl" title={title} data-testid="job-title">{title}</b>
        <span class="el tnum" title="Elapsed">{elapsedText(secs)}</span>
        {!terminal && onCancel && <button class="wp-btn sm" type="button" data-testid="job-cancel" aria-disabled={job.status === "cancelling" ? "true" : undefined}
          onClick={() => { if (job.status !== "cancelling") onCancel(job); }}>{job.status === "cancelling" ? "Cancelling\u2026" : "Cancel"}</button>}
        {terminal && onDismiss && <button class="wp-iconbtn x" type="button" aria-label="Dismiss the job summary" title="Dismiss" data-testid="job-dismiss" onClick={() => onDismiss(job)}>{"\u2715"}</button>}
      </div>
      {other && <button class="wp-link ln more" type="button" data-testid="job-others" onClick={() => onSwitch?.(other.id)}
        title={`Show ${other.title}`}>+{others.length} running: {other.title}</button>}
      <div class="ln wp-muted pl" title={pl || undefined} data-testid="job-params">{pl || "\u00a0"}</div>
      {pct === null
        ? <div class="track indeterminate" role="progressbar" aria-label={label} aria-valuetext="Working"><i /></div>
        : <div class="track" role="progressbar" aria-label={label} aria-valuemin="0" aria-valuemax="100" aria-valuenow={String(Math.round(pct))}><i style={{ width: `${pct}%` }} /></div>}
      <div class="ln lbl"><b data-testid="job-stage">{label}</b><span class="wp-muted tnum" data-testid="job-step">{stepText}</span></div>
      {terminal
        ? <>
          <div class="sum" data-testid="job-summary" title={job.summaryText}>{job.summaryText}</div>
          {job.cold0 && onInvestigate && <div class="ln"><button class="wp-link" type="button" data-testid="job-investigate" onClick={() => onInvestigate(job)}>
            {typeof job.outcome?.sessions === "number" ? `All ${fmtNum(job.outcome.sessions)} session${job.outcome.sessions === 1 ? " is" : "s are"} listed in Investigate` : "Open Investigate"}</button></div>}
        </>
        : <>
          <div class="ln tnum" data-testid="job-counts" title={fl || cur?.detail || undefined}>{flShort || countsLine(cur, counts)}</div>
          <div class="ln tnum wp-muted" data-testid="job-rate" style={{ visibility: rate ? "visible" : "hidden" }}>{rate || "\u00a0"}</div>
          {(bl || slicedJob) && <div class="ln tnum cells" data-testid="build-cells" title={bl || undefined} style={{ visibility: bl ? "visible" : "hidden" }}>{bl || "\u00a0"}</div>}
        </>}
      <div class="ln wn" data-testid="job-warn" style={{ visibility: lastWarn ? "visible" : "hidden" }} title={lastWarn?.text || undefined}>
        {lastWarn ? `\u26a0 ${lastWarn.text || lastWarn.code}${warns.length > 1 ? ` (+${warns.length - 1})` : ""}` : "\u00a0"}</div>
      {terminal && job.error?.items?.length > 0 && <details class="items"><summary>{fmtNum(job.error.items.length)} item{job.error.items.length === 1 ? "" : "s"}</summary>
        <ul>{job.error.items.map((x, i) => <li key={i} class="wp-mono">{String(x)}</li>)}{job.error.more ? <li>+{fmtNum(job.error.more)} more</li> : null}</ul></details>}
      <button class="wp-link ln dt" type="button" aria-expanded={expanded ? "true" : "false"} data-testid="job-details" onClick={toggle}>{expanded ? "\u25be Details" : "\u25b8 Details"}</button>
      {expanded && <div class="det" data-testid="job-detail">
        <ol class="stages" aria-label="Stages">
          {job.phases ? job.phases.map((p) => (
            <li key={`ph-${p.id}`} class={`ph ${p.state}`}>
              <div class="st"><span class="ic" aria-hidden="true">{ICON[p.state] || ""}</span><span class="nm"><b>{PHASE_LABEL[p.id] || p.id}</b></span>
                <span class="nn">{typeof p.secs === "number" ? `${p.secs.toFixed(1)} s` : ""}</span></div>
              {p.child?.stages?.length > 0 && <ol class="kids"><StageRows stages={p.child.stages} indent /></ol>}
            </li>)) : <StageRows stages={stages} />}
        </ol>
        {fd && <div class="ln wp-small wrap" data-testid="job-fetch">{fd}</div>}
        {bd && <div class="ln wp-small wrap" data-testid="build-cache">{bd}</div>}
        {sub && splunkLine(sub) && <div class="ln wp-small" data-testid="job-splunk" title={splunkLine(sub)}>{splunkLine(sub)}</div>}
        {sub?.mem && Number.isFinite(sub.mem.est) && Number.isFinite(sub.mem.budget) && <div class="ln wp-small" data-testid="job-mem">
          Memory (estimated) {gbPair(sub.mem.est, sub.mem.budget).join(" of ")}</div>}
        {(showCompute || (expanded && v?.compute)) && <div class="ln wp-small" data-testid="job-compute">{computeLine(v?.compute)}</div>}
        {warns.length > 0 && <ul class="warns" aria-label="Warnings">{warns.map((w, i) => <li key={`${w.code}-${i}`}>{"\u26a0"} {w.text || w.code}{w.n > 1 ? ` \u00d7${w.n}` : ""}</li>)}</ul>}
        {COUNT_LABEL.some(([k]) => counts[k] !== undefined) && <dl class="counts">{COUNT_LABEL.filter(([k]) => counts[k] !== undefined).flatMap(([k, lab]) => [
          <dt key={`t-${k}`}>{lab}</dt>, <dd key={`d-${k}`} class="tnum">{/Bytes$/.test(k) ? fmtBytes(counts[k]) : fmtNum(counts[k])}</dd>])}</dl>}
      </div>}
      <div class="wp-sr-only" aria-live="polite" aria-atomic="true" data-testid="job-live">{job.live || ""}</div>
    </div>
  );
}
