// runStage (DESIGN.md 9.3): one plan stage over the pool. Tasks are submitted in index order,
// may finish in any order, and are combined by index, never by completion; every input merge is
// a total order; so a stage's output does not depend on P, the rung, the spill limit or timing.

import { ledger } from "./memledger.js";

export const DEFAULT_SPILL = 200000;

/** spec: {name, fn, tasks: [{input, args, transfer?}], cmp?, spill?: bool | {limit}, fanin?}
 * opts: {pool, root, signal, progress(stage, done, total), spillLimit}
 * → {results: [...] in task order, runs: {"stage/00000": [RunRef ...]}} */
export async function runStage(spec, { pool, root = "spill", signal = null, progress = null, spillLimit = DEFAULT_SPILL, inline = false } = {}) {
  const n = spec.tasks.length;
  let limit = typeof spec.spill === "object" && spec.spill.limit ? spec.spill.limit : spillLimit;
  if (ledger.over()) limit = Math.max(1000, limit >> 2);
  let done = 0;
  const outs = await Promise.all(spec.tasks.map((t, index) => pool.run({
    fn: spec.fn, stage: spec.name, index,
    input: t.input?.runs ? { runs: t.input.runs, cmp: spec.cmp || "py", fanin: spec.fanin || 64 } : { payload: t.input?.payload ?? t.input },
    args: t.args ?? spec.args ?? null,
    spill: spec.spill ? { root: `${root}/${spec.name}`, limit, cmp: spec.cmp || "py", inline } : null,
  }, { signal, transfer: t.transfer || [] }).then((o) => { done++; progress?.(spec.name, done, n); return o; })));
  const runs = {};
  for (const o of outs) {
    for (const [k, refs] of Object.entries(o.runs || {})) (runs[k] ||= []).push(...refs);
  }
  return { results: outs.map((o) => o.result), runs: Object.fromEntries(Object.entries(runs).sort(([a], [b]) => (a < b ? -1 : 1))) };
}

/** The run refs of one destination of an output stage ("JOIN", 3 → runs["JOIN/00003"]). */
export const runsFor = (runSet, stage, dest) => runSet[`${stage}/${String(dest).padStart(5, "0")}`] || [];

/** Destinations present for a stage, ascending. */
export function destsOf(runSet, stage) {
  const out = [];
  for (const k of Object.keys(runSet)) if (k.startsWith(stage + "/")) out.push(Number(k.slice(stage.length + 1)));
  return out.sort((a, b) => a - b);
}
