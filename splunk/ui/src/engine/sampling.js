// The sampling block of a sampled baseline (0.1.8 design 3.2; webprint/budget.py, byte-equal:
// vectors.json "sampling"). The browser's planner (ingest/plan.js) makes it; the engine keeps it
// on the State (State.sampling), the report carries it as report.sampling.baseline and the
// prompt, KQL and human texts print one line from it. Every value is an integer, a list of
// integers or one fixed word, so Python and JS print it identically.
import TABLES from "./generated/tables.json" with { type: "json" };

export const BB = Object.freeze(TABLES.baseline_budget);
export const SAMPLING_V = BB.sampling_v;
export const SAMPLING_KEYS = Object.freeze(["blocks", "budget_rows", "est_rows", "fraction_bp", "method", "min_bp", "strata", "tile_s", "total_rows", "v"]);
const INT_KEYS = ["budget_rows", "est_rows", "fraction_bp", "min_bp", "tile_s", "total_rows"];
const isInt = (v, lo = 0, hi = Number.MAX_SAFE_INTEGER) => typeof v === "number" && Number.isInteger(v) && v >= lo && v <= hi;

/** budget.check_sampling: the exact keys with their types and ranges; → the block with its keys
 * in sorted order (a fresh object); throws Error */
export function checkSampling(d) {
  if (!d || typeof d !== "object" || Array.isArray(d)) throw new Error("sampling: not an object");
  const keys = Object.keys(d).sort();
  if (JSON.stringify(keys) !== JSON.stringify(SAMPLING_KEYS)) throw new Error(`sampling: keys ${JSON.stringify(keys)}`);
  if (d.v !== SAMPLING_V) throw new Error(`sampling: v ${d.v}, expected ${SAMPLING_V}`);
  if (d.method !== "tiles") throw new Error(`sampling: method ${JSON.stringify(d.method)}`);
  for (const k of INT_KEYS) if (!isInt(d[k])) throw new Error(`sampling: ${k} must be a whole number >= 0`);
  if (!(d.fraction_bp >= 1 && d.fraction_bp <= 10000 && d.min_bp >= 1 && d.min_bp <= 10000)) throw new Error("sampling: fraction_bp and min_bp are 1..10000");
  if (d.tile_s < 1) throw new Error("sampling: tile_s must be positive");
  const st = d.strata;
  if (!(Array.isArray(st) && st.length === 2 && st.every((x) => isInt(x, 0, BB.n_strata)) && st[0] <= st[1])) throw new Error("sampling: strata must be [covered, present], 0..14");
  const bl = d.blocks;
  if (!Array.isArray(bl) || !bl.length) throw new Error("sampling: blocks must be a non-empty list");
  let last = null;
  for (const b of bl) {
    if (!(Array.isArray(b) && b.length === 2 && b.every((x) => isInt(x)) && b[0] < b[1])) throw new Error("sampling: a block is [a, b] whole seconds with a < b");
    if (last !== null && b[0] < last) throw new Error("sampling: blocks must be sorted and disjoint");
    last = b[1];
  }
  const out = {};
  for (const k of SAMPLING_KEYS) out[k] = k === "blocks" ? bl.map((b) => [b[0], b[1]]) : k === "strata" ? [st[0], st[1]] : d[k];
  return out;
}

/** "2.0 %" for 208 basis points (rounded down) */
export function fmtBp(bp) {
  const n = Math.floor(Number(bp));
  return `${Math.floor(n / 100)}.${Math.floor((n % 100) / 10)} %`;
}

export function fmtTile(s) {
  const n = Math.floor(Number(s));
  return n % 3600 === 0 ? `${n / 3600} h` : `${Math.floor(n / 60)} min`;
}

/** budget.sampled_line: the prompt's (and the human texts') line, or null when exact */
export function sampledLine(s) {
  if (!s) return null;
  return `Baseline: sampled ${fmtBp(s.fraction_bp)} (time blocks of ${fmtTile(s.tile_s)}, ${s.strata[0]} of ${s.strata[1]} periods); scores compare with this sample.`;
}

/** budget.kql_line */
export function kqlLine(s) {
  if (!s) return null;
  return `// baseline: sampled ${fmtBp(s.fraction_bp)} (time blocks)`;
}

/** budget.sampled_arg: the --baseline-sampled text */
export function sampledArg(s) {
  return `method=${s.method};tile_s=${s.tile_s};budget_rows=${s.budget_rows};est_rows=${s.est_rows};total_rows=${s.total_rows};` +
    `fraction_bp=${s.fraction_bp};min_bp=${s.min_bp};strata=${s.strata[0]}/${s.strata[1]}`;
}
