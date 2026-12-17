// Runs one task where it lands (a pool worker, or the coordinator itself at P = 0): opens and
// merges the task's input runs, calls the registered function, spills its output to sorted
// runs, and returns {result, runs}. The same code runs on every rung.

import { getTask } from "./registry.js";
import { mergeRuns, Spiller } from "./spill.js";
import { Ticker, AbortedError } from "./sched.js";

const ABORTED = new Set();
export const abortTask = (id) => ABORTED.add(id);

/** task: {id, fn, stage, index, input: {runs, cmp, fanin} | {payload}, args,
 *          spill: {root, limit, cmp} | null};  env: {fs, worker} */
export async function executeTask(task, env = {}) {
  const fs = task.spill?.inline ? null : env.fs || null;
  const ticker = new Ticker(16);
  const id = task.id;
  const tname = `t${String(task.index ?? 0).padStart(5, "0")}`;
  let input = task.input?.payload;
  if (task.input?.runs) {
    input = await mergeRuns(task.input.runs, { fs: env.fs || null, cmp: task.input.cmp || "py", fanin: task.input.fanin || 64,
      tmpDir: `${task.spill?.root || "spill"}/_merge/${task.stage || "x"}/${tname}` });
  }
  const sp = task.spill ? new Spiller({ fs, root: task.spill.root, task: tname, limit: task.spill.limit || 200000, cmp: task.spill.cmp || "py" }) : null;
  let progressed = 0;
  const ctx = {
    fs: env.fs || null,
    worker: env.worker || "main",
    emit: (stage, dest, rec) => { if (!sp) throw new Error(`task ${task.fn} emits but has no spill`); sp.add(stage, dest, rec); },
    progress: (n = 1) => { progressed += n; env.progress?.(id, progressed); },
    checkAbort: () => { if (ABORTED.has(id) || env.signal?.aborted) throw new AbortedError(); },
    yield: () => ticker.maybe(),
  };
  try {
    const fn = getTask(task.fn);
    const result = await fn(input, task.args, ctx);
    const runs = sp ? await sp.close() : {};
    return { result: result === undefined ? null : result, runs };
  } finally {
    ABORTED.delete(id);
  }
}

/** ArrayBuffers to transfer back: inline runs and result.transfer (removed from the result). */
export function transfersOf(out) {
  const t = [];
  for (const refs of Object.values(out.runs || {})) for (const r of refs) if (r.bytes) t.push(r.bytes);
  if (out.result && Array.isArray(out.result.transfer)) { t.push(...out.result.transfer); delete out.result.transfer; }
  return t;
}
