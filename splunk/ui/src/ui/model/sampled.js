// 0.1.8 (design 8): the words of a sampled baseline in the page. Pure functions (test/sampled_ui.test.mjs):
// the header pill and its popover, the Data view's plan text, quota line and refusal card, the
// job panel's done line. Every text is made of numbers and fixed words only (no address, no
// user or role name, no search text). The sample is a time-block sample (D1), never called a
// "stratified sample" without that qualifier.
import { fmtBp, fmtTile, sampledArg } from "../../engine/sampling.js";
import { fmtNum } from "../format.js";

/** the sampling block of a baseline, or null: {fraction_bp, tile_s, blocks, strata, ...} */
export function baselineSampling(x) {
  const s = x && typeof x === "object" && "fraction_bp" in x ? x : x?.baseline || null;
  return s && Number.isFinite(Number(s.fraction_bp)) && Number(s.fraction_bp) > 0 ? s : null;
}

/** "Sampled 2.0 %" */
export const badgeText = (s) => `Sampled ${fmtBp(s.fraction_bp)}`;

/** the number of tiles of the blocks (adjacent tiles are merged into one block) */
export function tileCount(s) {
  const L = Number(s?.tile_s) || 0;
  if (!(L > 0) || !Array.isArray(s?.blocks)) return 0;
  return s.blocks.reduce((n, [a, b]) => n + Math.max(1, Math.round((b - a) / L)), 0);
}

/** "2.08 %" (two decimals: basis points are whole numbers) */
export const bpExact = (bp) => `${Math.floor(bp / 100)}.${String(Math.floor(bp) % 100).padStart(2, "0")} %`;

/** "all 14 weekday/half-day periods", "11 of the 12 weekday/half-day periods in the window" */
export function strataText(st) {
  if (!Array.isArray(st) || st.length !== 2) return "";
  const [c, p] = st;
  return c === p ? `all ${c} weekday/half-day periods` : `${c} of the ${p} weekday/half-day periods in the window`;
}

/** The pill's popover (design 8.1) */
export function popoverText(s) {
  const n = tileCount(s);
  return [
    `This baseline was learned from a time-block sample: ${fmtNum(n)} time block${n === 1 ? "" : "s"} of ${fmtTile(s.tile_s)} (${bpExact(s.fraction_bp)} of the window's events, ${strataText(s.strata)}).`,
    "Sessions longer than a block were cut at its edges. Scores compare live sessions with this sample.",
    "How well scores from a sample of 1 to 3 % match an exact baseline has not been measured yet.",
  ];
}

/** The job panel's done line addition: " · sampled 2.0 % · 2 slices finalized" */
export function buildSummaryExtra(o = {}, fetch = null) {
  const parts = [];
  if (o?.sampledBp) parts.push(`sampled ${fmtBp(o.sampledBp)}`);
  // 0.1.9 (design 14): built in slices, some from this browser
  if (Number(o?.cells) > 0) parts.push(`${fmtNum(o.cells)} slice${o.cells === 1 ? "" : "s"}${Number(o.reused) > 0 ? ` (${fmtNum(o.reused)} from this browser)` : ""}`);
  const f = fetch || {};
  const cut = (Number(f.finalized) || 0) + (Number(f.truncated) || 0);
  if (cut) parts.push(`${fmtNum(cut)} slice${cut === 1 ? "" : "s"} split and fetched again`);
  if (Number(f.requeued) > 0) parts.push(`${fmtNum(f.requeued)} slice${f.requeued === 1 ? "" : "s"} retried`);
  // 0.1.9: why (design 5.4, D7): a join-span fallback that does not fit in one piece, sessions
  // shorter than the model assumed, or more records per event than the census
  if (o?.replanned) parts.push(`re-planned once (${o.replanned.oneshot ? "to build in one piece" : Number.isFinite(o.replanned.rowsPerSession) ? "session length" : "records per event"})`);
  return parts.length ? ` \u00b7 ${parts.join(" \u00b7 ")}` : "";
}

const QUOTA_SRC = { roles: "your roles", admin_default: "Splunk's admin defaults", user_default: "Splunk's user defaults" };

/** "Splunk quota (your roles): 50 searches, 10,000 MB of search disk; 4 at a time" */
export function quotaLine(q) {
  if (!q || !Number.isFinite(Number(q.jobs)) || !Number.isFinite(Number(q.diskMB))) return "";
  const src = QUOTA_SRC[q.source] || "defaults";
  const c = Number(q.concurrency) > 0 ? `; ${fmtNum(q.concurrency)} search${q.concurrency === 1 ? "" : "es"} at a time` : "";
  return `Splunk quota (${src}): ${fmtNum(q.jobs)} search${Number(q.jobs) === 1 ? "" : "es"}, ${fmtNum(Math.round(q.diskMB))} MB of search disk${c}.`;
}

/**
 * The plan text of a baseline window (design 8.3), e.g.
 * "The window holds about 50,120,000 records (10 per event; 4 searches). A Row budget of
 *  1,110,000 (raised to reach the 2 % minimum; at most 1,500,000) gives 15 blocks of 15 minutes,
 *  about 1,046,000 records: sampled 2.0 %, 14 of 14 weekday/half-day periods."
 * Exact: "... The Row budget of 1,000,000 holds it: the whole window is used (exact)."
 */
export function planText(plan, { searches = null } = {}) {
  if (!plan) return "";
  const k = Number(plan.rowsPerEvent) || 1;
  const total = Number(plan.totalRows);
  const head = Number.isFinite(total)
    ? `The window holds about ${fmtNum(total)} records${k !== 1 || searches ? ` (${[k !== 1 ? `${fmtNum(k)} per event` : "", searches ? `${fmtNum(searches)} searches` : ""].filter(Boolean).join("; ")})` : ""}.`
    : "";
  const b = plan.budget || null;
  const max = b && Number(b.max) > 0 ? `at most ${fmtNum(b.max)}` : "";
  const why = b?.source === "raised" ? [`raised to reach the ${fmtBp(plan.minBp ?? plan.sampling?.min_bp ?? 200).replace(".0 ", " ")} minimum`, max].filter(Boolean).join("; ")
    : b?.source === "user" ? ["typed", max].filter(Boolean).join("; ") : max;
  const bud = b ? `Row budget of ${fmtNum(b.rows)}${why ? ` (${why})` : ""}` : "";
  if (plan.refused) return [head, plan.refused.text || ""].filter(Boolean).join(" ");
  const s = plan.sampling;
  if (!s) return [head, bud ? `The ${bud} holds it: the whole window is used (exact).` : "The whole window is used (exact)."].filter(Boolean).join(" ");
  const n = tileCount(s);
  return [head, `A ${bud || "Row budget"} gives ${fmtNum(n)} block${n === 1 ? "" : "s"} of ${fmtTile(s.tile_s)}, about ${fmtNum(s.est_rows)} records: sampled ${fmtBp(s.fraction_bp)}, ${s.strata[0]} of ${s.strata[1]} weekday/half-day periods (a time-block sample).`].filter(Boolean).join(" ");
}

/**
 * The refusal card's actions (design 4.6, 8.3): {days, lowerTo, memory, raise}
 *   days: newest whole days that build (facts.suggestDays), lowerTo: a minimum in % (>= 1) that
 *   the best sample reaches, memory: whether a larger memory budget helps, raise: a Row budget
 */
export function refusalActions(refused, opts = {}) {
  const f = refused?.facts || {};
  const code = refused?.code || "";
  const out = { days: null, lowerTo: null, memory: false, raise: null };
  if (Number(f.suggestDays) >= 1) out.days = Number(f.suggestDays);
  const min = Number(f.minBp) || 0, best = Number(f.bestBp) || 0;
  if ((code === "sample_below_min" || code === "k_underestimated") && best >= 100 && best < min) out.lowerTo = Math.floor(best / 10) / 10;
  if (code === "sample_disabled") out.lowerTo = 2;
  out.memory = code === "sample_below_min" || code === "no_tile_fits" || code === "over_budget" || code === "k_underestimated";
  if ((code === "sample_disabled" || code === "no_tile_fits") && f.budgetSource === "user" && Number(f.rowsMax) > Number(f.budgetRows)) out.raise = Number(f.rowsMax);
  // 0.1.9 (R29): the merge did not fit: a sample sized by the budget over the estimate
  if (code === "mem_finalize") {
    out.memory = true;
    const rows = Number(opts.rows) || 0, est = Number(f.estBytes) || 0, bud = Number(f.budget) || 0;
    if (rows > 0 && est > bud && bud > 0) out.sample = Math.max(100000, Math.floor((0.9 * rows * bud) / est / 100000) * 100000);
  }
  return out;
}

/** The refusal card's heading */
export const REFUSAL_TITLE = {
  sample_below_min: "This window needs a sample below the minimum",
  sample_disabled: "This window is larger than the Row budget and sampling is off",
  no_tile_fits: "No time block of this window fits the Row budget",
  over_budget: "This baseline needs more memory than this tab can use",
  k_underestimated: "The records per event were higher than measured",
  append_sampled: "Append is not available for a sampled baseline",
  mem_finalize: "Merging this window's slices needs more memory than this tab can use",
};

/** The Row budget input (design 3.3, 8.3): "" is the default; a typed value is clamped to
 * [100 000, rowsMax] in steps of 100 000. → null (default) or the rows */
/**
 * The Row budget field's placeholder and help (review F3): the default is the smaller of
 * 1,000,000 and what this tab holds (rowsMax), and it is "raised" only when it can be.
 * → {placeholder, text}
 */
export function budgetHint(rowsMax = null, minPct = 2, def = 1_000_000) {
  const cap = Number(rowsMax) > 0 ? Number(rowsMax) : null;
  const d = cap ? Math.min(def, cap) : def;
  const head = cap ? `At most ${fmtNum(cap)}: what this tab's memory holds. ` : "";
  const tail = cap && cap <= def ? `Empty: ${fmtNum(d)}, the most this tab holds.`
    : `Empty: ${fmtNum(d)}, raised when the window must be sampled to reach the ${String(minPct)} % minimum (Settings).`;
  return { placeholder: `${fmtNum(d)} (default)`, text: head + tail };
}

export function clampBudget(v, rowsMax = null, { min = 100000, step = 100000 } = {}) {
  if (v === "" || v === null || v === undefined) return null;
  const n = Number(v);
  if (!Number.isFinite(n) || n <= 0) return null;
  let r = Math.round(n / step) * step;
  if (r < min) r = min;
  if (Number(rowsMax) >= min && r > rowsMax) r = Math.floor(rowsMax / step) * step;
  return r;
}

/** The refusal codes the Data view shows as a card (design 4.6) */
export const REFUSAL_CODES = new Set(Object.keys(REFUSAL_TITLE));

/** The refusal of an error (a MemoryGuardError from buildBaseline) or of a plan, or null */
export function refusalOf(x) {
  if (!x) return null;
  if (x.refused && typeof x.refused === "object") return { code: x.refused.code, facts: x.refused.facts || {}, text: x.refused.text || "" };
  const d = x.detail || null;
  const code = d?.code || x.code;
  if (!REFUSAL_CODES.has(code)) return null;
  if (code === "over_budget" && d?.kind !== "baseline") return null;
  // 0.1.9 (R29): the merge's check after the fetch: the numbers the "sample instead" offer needs
  if (code === "mem_finalize") return { code, facts: { estBytes: Number(d?.estBytes) || null, budget: Number(d?.budget) || null, sessions: Number(d?.sessions) || null }, text: String(x.message || "") };
  return { code, facts: d?.facts || x.facts || {}, text: String(x.message || "") };
}

/** The CLI text of a sampled baseline (design 8.2): the same state and report with Python.
 * 0.1.9 (design 15, R26): each block fetched in the browser's 6 h cells (`ir fetch --cells`)
 * and built in cells (`--baseline-days`), which holds the browser's records exactly.
 * Copyable text only; nothing is sent anywhere. */
export function baselineCliText(s) {
  if (!s || !Array.isArray(s.blocks) || !s.blocks.length) return "";
  const win = s.blocks.map(([a, b]) => `${a},${b}`).join(";");
  const arg = sampledArg(s);
  return ["# on a machine permitted to export this data from Splunk (it stays under your organisation's control)",
    ...s.blocks.map(([a, b], i) => `python -m webprint.ir fetch --url https://SPLUNKD_HOST:8089 --earliest ${a} --latest ${b} --cells --out baseline/block${i + 1}`),
    `python -m webprint.ir run --config config.json --baseline baseline/*/*.wpir.csv* --baseline-days --baseline-window "${win}" --baseline-sampled "${arg}" --live live/*.wpir.csv* --live-window LIVE_EARLIEST,LIVE_LATEST --report report.json`].join("\n");
}
