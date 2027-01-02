// The job panel's words (progress v2, splunk/DESIGN.md 8.4): titles, the params line, the counts
// and rate lines, the summary, and the page-side job record that merges engine snapshots. Pure
// functions (test/progress.test.mjs); the panel itself is components/Progress.jsx.
import { fmtNum, fmtBytes } from "./format.js";
import { stageLabel } from "../engine/progress.js";
import { buildSummaryExtra } from "./model/sampled.js";
import { fmtBp } from "../engine/sampling.js";
import { sinceText } from "./model/sliced.js";
export { buildLine, buildDetail } from "./model/sliced.js";

export const OP_LABEL = {
  buildBaseline: "Building baseline", detect: "Analysing", tune: "Tuning thresholds", embeddingMap: "Projecting sessions",
  graph: "Laying out graph", importFiles: "Importing files", importState: "Importing state", exportState: "Exporting state",
  exportRun: "Exporting run", bench: "Benchmarking the compute rungs", importReport: "Opening report", demo: "Running the demo",
  ctxFetch: "Fetching Splunk context", ctxApply: "Applying Splunk context", planIr: "Estimating the window", resume: "Resuming a build",
};

/** Page phases of a composite job (the demo flows). */
export const PHASE_LABEL = {
  read: "Reading files", baseline: "Building the demo baseline", tune: "Tuning thresholds", detect: "Analysing",
  restore: "Restoring your baseline", verify: "Checking against the Python reference", report: "Opening the Python report",
};

export const UNIT_LABEL = {
  rows: "rows", records: "records", sessions: "sessions", bytes: "bytes", slices: "slices", shards: "shards",
  partitions: "partitions", queries: "queries", folds: "folds", anomalies: "anomalies", addresses: "addresses",
  searches: "searches", files: "files", vectors: "vectors",
};

/** counts key → label, in display order (DESIGN.md 8.4.2) */
export const COUNT_LABEL = [
  ["rowsFetched", "Rows fetched"], ["bytesFetched", "Bytes fetched"], ["records", "Records parsed"], ["sessions", "Sessions"],
  ["fingerprints", "Fingerprinted"], ["embedded", "Vectors embedded"], ["patterns", "Pattern matches"], ["campaigns", "Campaigns"],
  ["flagged", "Flagged"], ["classified", "Classified"], ["addresses", "IP addresses"], ["opfsBytes", "Saved to browser storage"],
  ["estBytes", "Memory (estimated)"],
];

export const RUNG_LABEL = { gpu: "WebGPU", wasm: "WebAssembly", js: "JavaScript", single: "JavaScript", main: "JavaScript", page: "JavaScript" };
/** Stages whose speed depends on the compute rung: only they show the compute line. */
export const COMPUTE_STAGES = new Set(["neighbours", "embed", "store", "tune", "clusters"]);

const DAY = 86400;
/** "last 24 h" for a window ending within the last hour, else "12 Dec 10:00–14:00 UTC". */
export function windowText(w, nowS = Date.now() / 1000) {
  if (!Array.isArray(w) || w.length !== 2 || !w.every(Number.isFinite)) return "";
  const [a, b] = w, span = b - a;
  // 0.1.9 (D8, R27): the default Build window starts at 00:00 UTC and ends within two hours of now
  if (span > DAY && a % DAY === 0 && b % DAY !== 0 && nowS >= b && nowS - b < 7200) return sinceText(a);
  if (span > 0 && Math.abs(nowS - b) < 3600) {
    return span % DAY === 0 && span >= DAY ? `last ${span / DAY === 1 ? "24 h" : `${span / DAY} days`}` : `last ${Math.round(span / 3600)} h`;
  }
  const d = (t) => new Date(t * 1000);
  const mon = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
  const day = (x) => `${x.getUTCDate()} ${mon[x.getUTCMonth()]}`;
  const hm = (x) => x.toISOString().slice(11, 16);
  const da = d(a), db = d(b);
  return day(da) === day(db) ? `${day(da)} ${hm(da)}\u2013${hm(db)} UTC` : `${day(da)} ${hm(da)} \u2013 ${day(db)} ${hm(db)} UTC`;
}

/** The panel title (labels.js JOB_TITLE in the design). */
export function jobTitle(name, p = {}, { demo = false } = {}) {
  p = p || {};
  const tgt = Array.isArray(p.target) && p.target.length ? `${p.target[0]}${p.target.length > 1 ? `, +${p.target.length - 1}` : ""}` : null;
  if (demo && tgt) return `Demo: analysing ${tgt}${p.baseline === "none" ? " (no baseline)" : ""}`;
  if (name === "buildBaseline") return `${p.mode === "append" ? "Adding to" : "Building"} baseline "${p.baselineName || "baseline"}"`;
  if (name === "resume" && p.baselineName) return `${p.load ? "Loading" : "Resuming"} baseline "${p.baselineName}"`;
  if (name === "detect") {
    if (tgt) return p.baseline === "none" ? `Analysing ${tgt} (no baseline)` : `Analysing ${tgt} against the baseline`;
    const w = windowText(p.window);
    return w ? `Analysing ${w}` : "Analysing";
  }
  return OP_LABEL[name] || name;
}

/** "Splunk · last 24 h · learn off · context off" (only what applies). */
export function paramsLine(p) {
  if (!p) return "";
  const out = [];
  const src = { splunk: "Splunk", files: p.files ? `${p.files} file${p.files === 1 ? "" : "s"}` : "files", demo: "demo" }[p.source];
  if (src) out.push(src);
  const w = windowText(p.window);
  if (w) out.push(w);
  if (p.mode === "append") out.push("append");
  if (p.baseline === "used") out.push("baseline: used");
  if (p.baseline === "none") out.push("baseline: not used");
  if (p.learn !== undefined) out.push(`learn ${p.learn ? "on" : "off"}`);
  if (p.context !== undefined) out.push(`context ${p.context ? "on" : "off"}`);
  if (p.budgetRows) out.push(`budget ${fmtNum(p.budgetRows)} rows`);
  return out.join(" \u00b7 ");
}

const amount = (n, unit) => (unit === "bytes" ? fmtBytes(n) : fmtNum(n));

/** "212,000 / ~412,000 rows · 7/20 slices · 81 MB" or what is known; never blank. */
export function countsLine(cur, counts = {}) {
  if (!cur) return "Working\u2026";
  const parts = [];
  const unit = UNIT_LABEL[cur.unit] || cur.unit || "";
  if (typeof cur.done === "number" && typeof cur.total === "number" && cur.total > 0) {
    if (cur.totalKind === "estimate" && cur.done > cur.total) parts.push(`${amount(cur.done, cur.unit)} ${unit} (more than the estimated ${amount(cur.total, cur.unit)})`.replace(/ {2}/g, " "));
    else parts.push(`${amount(cur.done, cur.unit)} / ${cur.totalKind === "estimate" ? "~" : ""}${amount(cur.total, cur.unit)}${cur.unit === "bytes" ? "" : ` ${unit}`}`);
  } else if (typeof cur.done === "number" && cur.done > 0) parts.push(cur.unit === "bytes" ? `${fmtBytes(cur.done)} read` : `${fmtNum(cur.done)} ${unit}`.trim());
  const sub = cur.sub || {};
  if (Array.isArray(sub.slices)) parts.push(`${fmtNum(sub.slices[0])}/${fmtNum(sub.slices[1])} slices`);
  if (sub.bytes) parts.push(fmtBytes(sub.bytes));
  if (!parts.length && cur.unit !== "records" && counts?.records) parts.push(`${fmtNum(counts.records)} records`);
  return parts.length ? parts.join(" \u00b7 ") : cur.detail || "Working\u2026";
}

/** "about 10 s left", "about 3 min left (estimate)"; "" without an ETA (DESIGN.md 8.4 rules). */
export function etaText(cur) {
  if (!cur || typeof cur.eta !== "number") return "";
  const t = cur.eta < 60 ? `about ${cur.eta} s left` : `about ${Math.round(cur.eta / 60)} min left`;
  return cur.totalKind === "estimate" ? `${t} (estimate)` : t;
}

export function rateLine(cur) {
  if (!cur) return "";
  const parts = [];
  if (typeof cur.rate === "number" && cur.rate > 0) parts.push(cur.unit === "bytes" ? `${fmtBytes(cur.rate)}/s` : `${fmtNum(cur.rate)} ${UNIT_LABEL[cur.unit] || cur.unit || ""}/s`);
  const e = etaText(cur);
  if (e) parts.push(e);
  return parts.join(" \u00b7 ");
}

/** "Search job 1703.7 · running 64% · 51,000 events · page 31 · export mode" */
export function splunkLine(sub) {
  if (!sub) return "";
  const s = sub.splunk;
  const parts = [];
  if (s?.sid) parts.push(`Search job ${s.sid}`);
  if (s?.state) parts.push(`${String(s.state).toLowerCase()}${typeof s.pct === "number" ? ` ${s.pct}%` : ""}`);
  if (s?.events) parts.push(`${fmtNum(s.events)} events`);
  if (sub.pages) parts.push(`page ${fmtNum(sub.pages)}`);
  if (sub.mode) parts.push(`${sub.mode} mode`);
  return parts.join(" \u00b7 ");
}

/** The Splunk waits (design 7; fixed words only) */
export const WAIT_LABEL = {
  http_429: "Splunk busy", http_503: "Splunk unavailable", http_408: "Splunk timed out", http_5xx: "Splunk error",
  queued: "waiting for a search slot", idle: "no data from Splunk", network: "network error",
};

const mb = (b) => `${fmtNum(Math.round((Number(b) || 0) / 2 ** 20))} MB`;
export const etaWords = (s) => (s < 60 ? `about ${Math.max(1, Math.round(s))} s left` : `about ${fmtNum(Math.round(s / 60))} min left`);

/**
 * The job panel's fetch line (0.1.8 design 7), from progress sub.fetch (numbers only):
 * "Slice 7 of 18 · 412,000 of about 1,046,000 rows · 236 MB · about 3 min left"
 */
export function fetchLine(f, { word = "Slice" } = {}) {
  if (!f || !Array.isArray(f.slice)) return "";
  const [i, n] = f.slice;
  // a baseline built in 6-hour slices (0.1.9) calls its searches "Search i of n": "Slice" is the cell
  const parts = [`${word} ${fmtNum(i)} of ${fmtNum(n)}`];
  const rows = Number(f.rows) || 0;
  parts.push(Number(f.rowsEst) > 0 ? `${fmtNum(rows)} of about ${fmtNum(f.rowsEst)} rows` : `${fmtNum(rows)} rows`);
  parts.push(mb(f.bytes));
  if (typeof f.etaS === "number" && f.etaS >= 0) parts.push(etaWords(f.etaS));
  return parts.join(" \u00b7 ");
}

/**
 * The Details line of a fetch: "3 searches running (limit 4; quota 50 searches, 10,000 MB) ·
 * waiting 8 s (Splunk busy) · 2 retries". `plan`: progress sub.plan ({quota}).
 */
export function fetchDetail(f, plan = null) {
  if (!f) return "";
  const parts = [];
  const j = f.jobs || {};
  const q = plan?.quota || null;
  const lim = [Number(j.limit) > 0 ? `limit ${fmtNum(j.limit)}` : "", q && Number(q.jobs) > 0 ? `quota ${fmtNum(q.jobs)} search${q.jobs === 1 ? "" : "es"}, ${fmtNum(Math.round(q.diskMB || 0))} MB` : ""].filter(Boolean).join("; ");
  const running = (Number(j.running) || 0) + (Number(j.paging) || 0);
  parts.push(`${fmtNum(running)} search${running === 1 ? "" : "es"} running${lim ? ` (${lim})` : ""}`);
  if (Number(j.queued) > 0) parts.push(`${fmtNum(j.queued)} queued in Splunk`);
  const w = f.waits;
  if (w && WAIT_LABEL[w.code]) parts.push(`waiting ${fmtNum(Math.max(0, Math.round(Number(w.s) || 0)))} s (${WAIT_LABEL[w.code]})`);
  if (Number(f.retries) > 0) parts.push(`${fmtNum(f.retries)} ${Number(f.retries) === 1 ? "retry" : "retries"}`);
  const cut = (Number(f.finalized) || 0) + (Number(f.truncated) || 0);
  if (cut) parts.push(`${fmtNum(cut)} slice${cut === 1 ? "" : "s"} split`);
  if (Number(f.k) > 1) parts.push(`${fmtNum(f.k)} records per event`);
  if (typeof f.rate === "number" && f.rate > 0) parts.push(`${fmtNum(f.rate)} rows/s`);
  return parts.join(" \u00b7 ");
}

export function computeLine(c) {
  if (!c || !c.rung) return "";
  const r = RUNG_LABEL[c.rung] || c.rung;
  const w = c.P ? `${c.P} worker${c.P === 1 ? "" : "s"}` : "page thread";
  if (c.fellBack) return `Compute: WebGPU lost \u2192 WebAssembly \u00b7 ${w}`;
  if (c.rung === "gpu") return `Compute: WebGPU${c.kernel ? ` (kernel ${String(c.kernel).toUpperCase()}, ${w})` : ` \u00b7 ${w}`}`;
  return `Compute: ${r} \u00b7 ${w}`;
}

/** The planned stages that run (skipped ones are not counted in "Step n of m"). */
export function stepOf(stages) {
  const live = (stages || []).filter((s) => s.state !== "skipped");
  const i = live.findIndex((s) => s.state === "current");
  const done = live.filter((s) => s.state === "done").length;
  return { n: i >= 0 ? i + 1 : done, m: live.length };
}

const plural = (n, one, many = `${one}s`) => `${fmtNum(n)} ${Number(n) === 1 ? one : many}`;
/** Whole seconds, rounded down as the panel's elapsed clock (elapsedText) is: both show the same time. */
export const secsText = (s) => { s = Math.max(0, Math.floor(Number(s) || 0)); return s < 60 ? `${s} s` : `${Math.floor(s / 60)} min ${s % 60} s`; };

/** The summary sentence of a finished job (DESIGN.md 8.4, summary state). */
export function summaryText(job) {
  const st = job.status;
  const secs = job.secs ?? 0;
  const at = job.failedStage ? stageLabel(job.failedStage) : null;
  if (st === "cancelled") {
    const kept = job.name === "buildBaseline" || job.name === "importState" ? " The baseline in use is unchanged." : " Nothing was saved.";
    return `Cancelled${at ? ` during ${at}` : ""} after ${secsText(secs)}.${kept}`;
  }
  if (st === "failed" && job.error?.name === "MemoryGuardError") {
    // the memory guard (splunk/PERFORMANCE.md "Memory guard"): refused before the fetch, or stopped by the watchdog
    const code = job.error.detail?.code;
    const msg = String(job.error.message || "").replace(/\.\s*$/, "");
    if (code === "k_underestimated") return `Stopped${at ? ` during ${at}` : ""}: ${msg}. Nothing was saved.`;
    // 0.1.9 (R29): after the fetch, before the merge: the slices stay stored
    if (code === "mem_finalize") return `Stopped before merging the slices: ${msg}. The fetched slices stay stored; see the Baseline card.`;
    return code === "mem_watchdog" ? `Stopped before running out of memory${at ? ` during ${at}` : ""}: ${msg}. Nothing was saved.`
      : `Not started: ${msg}. Nothing was fetched.`;
  }
  if (st === "failed") return `Failed${at ? ` during ${at}` : ""}: ${job.error?.message || "error"}`;
  const o = job.outcome || {};
  const c = job.counts || {};
  if ((job.name === "buildBaseline" || job.name === "resume") && o.version !== undefined && o.version !== null) {
    return `Done in ${secsText(secs)} \u00b7 baseline "${o.name || "baseline"}" v${o.version} \u00b7 ${plural(o.sessions ?? 0, "session")}${o.added !== null && o.added !== undefined && job.params?.mode === "append" ? ` (+${fmtNum(o.added)})` : ""}${buildSummaryExtra(o, job.fetch)}`;
  }
  if (job.name === "detect" || o.runId) {
    const sessions = o.sessions ?? c.sessions;
    const flagged = c.flagged ?? o.flagged ?? o.anomalies;
    const parts = [`Done in ${secsText(secs)}`];
    if (sessions !== undefined && sessions !== null) parts.push(plural(sessions, "session"));
    if (job.params?.baseline === "none" && !flagged) {
      // 0 flagged: no session was flagged (a benign or weak pattern match may still be listed)
      return `${parts.join(" \u00b7 ")} \u00b7 0 flagged (no baseline: only a strong attack match flags a session)`;
    }
    if (flagged !== undefined && flagged !== null) parts.push(`${fmtNum(flagged)} flagged`);
    if (c.patterns) parts.push(plural(c.patterns, "pattern match", "pattern matches"));
    if (c.campaigns) parts.push(plural(c.campaigns, "campaign"));
    return parts.join(" \u00b7 ");
  }
  if (job.name === "tune" && o.threshold !== undefined) return `Done in ${secsText(secs)} \u00b7 ${plural(o.sessions ?? 0, "session")} \u00b7 suggested threshold ${Number(o.threshold).toFixed(3)}`;
  if (job.name === "planIr" && o.refused) return `Done in ${secsText(secs)} \u00b7 the window cannot be built within the limits (see the Baseline card)`;
  if (job.name === "planIr" && o.sampledBp) return `Done in ${secsText(secs)} \u00b7 ${plural(o.slices ?? 0, "slice")} \u00b7 about ${fmtNum(o.estRows)} rows (sampled ${fmtBp(o.sampledBp)})`;
  if (job.name === "planIr" && o.slices !== undefined) return `Done in ${secsText(secs)} \u00b7 ${plural(o.slices ?? 0, "slice")} \u00b7 about ${fmtNum(o.estRows)} rows${o.sampled ? " (sampled)" : ""}`;
  return `Done in ${secsText(secs)}`;
}

/** Fold one engine event (v2 snapshot, or v1 {stage, done, total}) into a child view; a stale seq is ignored. */
export function mergeSnap(prev, ev) {
  if (!ev || ev.type !== "progress") return prev;
  if (!(ev.v >= 2)) {
    // v1 (m_testJob and older engines): the old fields map onto cur
    const cur = { id: String(ev.stage || ""), done: ev.done, total: ev.total, totalKind: ev.total ? "exact" : undefined, unit: ev.unit, rate: ev.rate };
    return { ...(prev || {}), v: 1, cur, stages: prev?.stages || [], status: prev?.status || "running" };
  }
  if (prev && prev.v >= 2 && prev.job === ev.job && ev.seq !== 0 && ev.seq <= prev.seq) return prev;
  if (prev && prev.v >= 2 && prev.job === ev.job && ev.seq === 0 && prev.seq > 0) return prev;
  return { ...ev, params: ev.params ?? (prev?.job === ev.job ? prev.params : undefined) };
}
