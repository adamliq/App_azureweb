// 0.1.9 (design 13, 14): the words of a baseline built in 6-hour slices (cells), stored in this
// browser (OPFS) between builds: the Data card's plan text, the Row budget hint, the resume
// banner, the slice cache column, the job panel's build lines and the Settings storage line.
// Pure functions (test/sliced_ui.test.mjs). Their inputs are numbers, fixed words and the
// baseline's name (checked by vdb/statefs.js checkName): no address, key or query text can
// appear in any of these lines.
import TABLES from "../../engine/generated/tables.json" with { type: "json" };
import { fmtNum, fmtBytes } from "../format.js";
import { fmtBp } from "../../engine/sampling.js";

const SL = TABLES.baseline_budget.sliced;
export const CELL_S = SL.cell_s;
export const RESUME_MAX_S = SL.resume_max_s;
export const SAMPLED_DEFAULT_ROWS = SL.sampled_default_rows;
export const CACHE_TTL_DEFAULT_H = SL.cache_idle_ttl_h;
export const CACHE_TTL_RANGE_H = SL.cache_ttl_range_h;
const DAY = 86400;

const plural = (n, one, many = `${one}s`) => `${fmtNum(n)} ${Number(n) === 1 ? one : many}`;
/** "6 h", "90 min" */
export const spanText = (s) => (Number(s) % 3600 === 0 ? `${fmtNum(Number(s) / 3600)} h` : `${fmtNum(Math.round(Number(s) / 60))} min`);

/** "just now", "5 h ago", "1 day ago", "3 days ago" (ms timestamps) */
export function agoText(ms, nowMs = Date.now()) {
  const s = Math.max(0, (Number(nowMs) - Number(ms)) / 1000);
  if (!Number.isFinite(s)) return "";
  if (s < 3600) return "less than an hour ago";
  if (s < DAY) return `${plural(Math.floor(s / 3600), "hour")} ago`;
  return `${plural(Math.floor(s / DAY), "day")} ago`;
}

/** The kept-for words of a lifetime in hours: "kept 48 h", "kept only to resume a build" */
export const keptText = (h) => (Number(h) > 0 ? `kept ${fmtNum(h)} h` : "kept only to resume a build");

/** Why this browser cannot keep slices (D3, R20) */
export function noStoreText(secure = true) {
  return secure ? "This browser cannot keep slices (no OPFS storage here): the build runs without resume or reuse."
    : "This Splunk Web is not served over HTTPS, so this browser cannot keep slices: the build runs without resume or reuse.";
}

/**
 * The plan text's slice sentences (design 14), e.g. "Built in 28 slices of 6 h (UTC). 20 are
 * stored in this browser from a build 1 day ago; 8 are fetched (about 1,200,000 rows)."
 * plan: planIr's plan; pv: cachePreview's answer (or null while it is asked).
 */
export function slicedPlanText(plan, pv = null, { secure = true, nowMs = Date.now() } = {}) {
  const cells = Array.isArray(plan?.cells) ? plan.cells.length : 0;
  if (!cells || plan?.refused) return "";
  const head = `Built in ${plural(cells, "slice")} of ${spanText(Number(plan.cellS) || CELL_S)} (UTC).`;
  if (!pv) return head;
  if (pv.store === "memory") return `${head} ${noStoreText(secure)}`;
  if (pv.store !== "opfs") return head;
  const kept = Number(pv.ttlH) > 0 ? `finished slices are kept for ${fmtNum(pv.ttlH)} h after their last use, so a stopped build resumes and the next day's build fetches only the new slices`
    : "finished slices are kept only to resume a stopped build (Settings)";
  if (!pv.crossBuild) return `${head} The app's search macros could not be read, so slices stored by earlier builds are not used; ${kept.replace(/ and the next day.*$/, "")}.`;
  if (!(pv.stored > 0)) return `${head} None is stored in this browser yet; ${kept}.`;
  const from = pv.usedAt ? ` from a build ${agoText(pv.usedAt, nowMs)}` : "";
  if (pv.fetch === 0) return `${head} All ${fmtNum(cells)} are stored in this browser${from}: only the census is searched again.`;
  return `${head} ${fmtNum(pv.stored)} ${pv.stored === 1 ? "is" : "are"} stored in this browser${from}; ${fmtNum(pv.fetch)} ${pv.fetch === 1 ? "is" : "are"} fetched (about ${fmtNum(pv.fetchRows)} rows).`;
}

/**
 * The Row budget hint of a baseline built in slices (design 5.3, 14, D6, D7): a window up to
 * rowsMax is built whole (exact); above it the default sample target is min(rowsMax, 3,000,000),
 * raised to reach the minimum. → {placeholder, text}
 */
export function slicedBudgetHint(rowsMax = null, minPct = 2) {
  const cap = Number(rowsMax) > 0 ? Number(rowsMax) : null;
  if (!cap) return { placeholder: "default", text: `Empty: the whole window when this tab holds it (exact), else a time-block sample of ${fmtNum(SAMPLED_DEFAULT_ROWS)} records, raised to reach the ${String(minPct)} % minimum (Settings).` };
  const target = Math.min(cap, SAMPLED_DEFAULT_ROWS);
  return { placeholder: `${fmtNum(cap)} (default)`,
    text: `At most ${fmtNum(cap)}: what this tab's memory holds when the baseline is built in slices. Empty: a window of up to ${fmtNum(cap)} records is used whole (exact); a larger one is sampled to about ${fmtNum(target)} records, or more to reach the ${String(minPct)} % minimum (Settings).` };
}

/**
 * How the baseline in use was built (summary().built, design 14): " Built exactly from 28
 * slices (20 reused)." or, sampled, " Built from a 6.0 % time-block sample in 17 slices."
 */
export function builtText(built, sampling = null) {
  const smp = sampling && Number(sampling.fraction_bp) > 0 ? `a ${fmtBp(sampling.fraction_bp)} time-block sample` : null;
  if (!built || built.mode !== "sliced") {
    if (built?.mode === "oneshot" && built.fallback) return smp ? `Built from ${smp} of its window, in one piece (a join reference spans slices).` : "Built exactly, in one piece (a join reference spans slices).";
    return smp ? `Built from ${smp} of its window.` : "";
  }
  const re = Number(built.reused) > 0 ? ` (${fmtNum(built.reused)} reused)` : "";
  return smp ? `Built from ${smp} in ${plural(built.cells, "slice")}${re}.` : `Built exactly from ${plural(built.cells, "slice")}${re}.`;
}

/** The saved baselines table's "Slice cache" cell: "28 slices · 38 MB · kept 41 h more", or "–" */
export function cacheCellText(c) {
  if (!c || !(Number(c.cells) > 0)) return "\u2013";
  const n = Number(c.slices) > 0 ? Number(c.slices) : Number(c.cells);
  const left = c.expiresH === null || c.expiresH === undefined ? "" : Number(c.expiresH) > 0 ? ` \u00b7 kept ${fmtNum(c.expiresH)} h more` : " \u00b7 expires within the hour";
  return `${plural(n, "slice")} \u00b7 ${fmtBytes(c.bytes)}${left}`;
}

/** The slice cache of a saved baseline name: its own cache, or one whose build was saved as it */
export const cacheOf = (caches, name) => (caches || []).find((c) => c.baseline === name) || (caches || []).find((c) => (c.savedAs || []).includes(name)) || null;

/** Why a build stopped, in fixed words (the job's status and error name; never its message) */
export function stopReason(j) {
  if (!j) return "";
  if (j.status === "running" || j.status === "new") return "the tab was closed or reloaded";
  if (j.status === "stopped") return "stopped";
  const n = String(j.error?.name || "");
  if (/Timeout/i.test(n)) return "a time-out";
  if (/Network|Fetch|TypeError|Splunk|Http/i.test(n)) return "network error";
  if (n === "MemoryGuardError") return "the memory limit";
  if (n === "QuotaError" || n === "QuotaExceededError") return "browser storage full";
  return "an error";
}

/**
 * The resume banner of a baseline build job (design 9, 14, R19): {action, text}, action one of
 * "resume" | "again" | "load" | "busy" | null (nothing to offer). j: host baselineJobs' entry
 * {id, status, name, created, updated, cells: [done, total], error: {name}, busy}.
 */
export function resumeOffer(j, { nowMs = Date.now(), loadedName = null, stored = null } = {}) {
  if (!j || j.here) return { action: null, text: "" };      // this tab builds it: the job panel shows it
  const [done, total] = Array.isArray(j.cells) ? j.cells.map((x) => Number(x) || 0) : [0, 0];
  const nm = `"${j.name || "baseline"}"`;
  if (j.busy) return { action: "busy", text: `Baseline ${nm} is being built in another tab (${fmtNum(done)} of ${fmtNum(total)} slices).` };
  if (j.status === "cancelled") return { action: null, text: "" };
  if (j.status === "done") {
    if (loadedName === j.name || !(Number(stored) > 0)) return { action: null, text: "" };
    return { action: "load", text: `The build of baseline ${nm} finished, but it is not loaded in this tab: its ${plural(stored, "slice is", "slices are")} stored in this browser. Loading searches only the census again.` };
  }
  const age = (nowMs - Number(j.updated || j.created || nowMs)) / 1000;
  const why = stopReason(j);
  if (age > RESUME_MAX_S) {
    const n = Number(stored) > 0 ? Number(stored) : done;
    return { action: "again", text: `A build of baseline ${nm} stopped after ${fmtNum(done)} of ${fmtNum(total)} slices (${why}) more than a day ago. Build again: ${plural(n, "stored slice is", "stored slices are")} reused.` };
  }
  const left = Math.max(0, total - done);
  return { action: "resume", text: `A build of baseline ${nm} stopped after slice ${fmtNum(done)} of ${fmtNum(total)} (${why}). Resume fetches the remaining ${fmtNum(left)}.` };
}

/** The Jobs card's row of a baseline build: "12 of 28 slices" */
export const jobCellsText = (j) => (Array.isArray(j?.cells) && j.cells[1] > 0 ? `${fmtNum(j.cells[0])} of ${plural(j.cells[1], "slice")}` : "");

/**
 * The job panel's build line (design 13), from progress sub.build (numbers only):
 * "Slice 12 of 28 (6 h, UTC) · 16 from this browser · 4 fetched"
 */
export function buildLine(b) {
  if (!b || !Array.isArray(b.cells)) return "";
  const [i, n] = b.cells;
  const parts = [`Slice ${fmtNum(i)} of ${fmtNum(n)} (${spanText(Number(b.cellS) || CELL_S)}, UTC)`];
  const local = (Number(b.reused) || 0) + (Number(b.rebased) || 0);
  if (local) parts.push(`${fmtNum(local)} from this browser`);
  parts.push(`${fmtNum(Number(b.fetched) || 0)} fetched`);
  return parts.join(" \u00b7 ");
}

/** The Details line of a build: "Carry: 203 rows of open sessions · cache 38 MB, kept 48 h" */
export function buildDetail(b) {
  if (!b) return "";
  const parts = [];
  if (b.carry && Number.isFinite(Number(b.carry.rows))) parts.push(`Carry: ${plural(b.carry.rows, "row")} of open sessions`);
  if (b.store === "opfs") parts.push(`cache ${fmtNum(Number(b.cacheMB) || 0)} MB, ${keptText(b.keptH)}`);
  else if (b.store === "memory") parts.push("slices held in memory (no resume)");
  if (Number(b.restarts) > 0) parts.push(`${plural(b.restarts, "restart")} (a join reference spans slices)`);
  if (Number(b.redone) > 0) parts.push(`${plural(b.redone, "slice")} fetched again (changed or damaged)`);
  if (Number(b.variants) > 0) parts.push(`${plural(b.variants, "day-start copy", "day-start copies")}`);
  return parts.join(" \u00b7 ");
}

/** The default Build window (D8): from 00:00 UTC seven days ago to the last whole hour before
 * the live window's default hour (epoch seconds) */
export function defaultBaselineWindow(nowMs = Date.now()) {
  const hour = 3600e3, day = 86400e3;
  return [Math.floor(nowMs / day) * day / 1000 - 7 * DAY, Math.floor(nowMs / hour) * hour / 1000 - 3600];
}

const MON = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
/** "since 00:00 UTC on 26 Dec" for a start on a UTC day, else "" (R27) */
export function sinceText(a) {
  if (!Number.isFinite(a) || a % DAY !== 0) return "";
  const d = new Date(a * 1000);
  return `since 00:00 UTC on ${d.getUTCDate()} ${MON[d.getUTCMonth()]}`;
}

/** The Settings storage line: "OPFS: 38 MB of slices in 2 baselines · 1.2 GB free" */
export function cacheStorageLine(bc) {
  if (!bc) return "";
  const caches = bc.caches || [];
  const bytes = caches.reduce((a, c) => a + (Number(c.bytes) || 0), 0);
  const e = bc.estimate;
  const free = e && Number(e.quota) > 0 && Number.isFinite(Number(e.usage)) ? ` \u00b7 ${fmtBytes(Math.max(0, Number(e.quota) - Number(e.usage)))} free` : "";
  const where = bc.storage === "opfs" || bc.storage === "opfs-sync" ? "OPFS" : null;
  if (!where) return "This browser's storage cannot keep baseline slices: builds run without resume or reuse.";
  return `${where}: ${fmtBytes(bytes)} of slices in ${plural(caches.length, "baseline")}${free}`;
}

/** A lifetime typed in Settings: whole hours in the range, or null */
export function checkTtlH(v) {
  if (v === "" || v === null || v === undefined) return null;
  const n = Number(v);
  if (!Number.isFinite(n) || !Number.isInteger(n) || n < CACHE_TTL_RANGE_H[0] || n > CACHE_TTL_RANGE_H[1]) return null;
  return n;
}
