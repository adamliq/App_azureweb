// Task functions that pool workers (and the in-process executor) run by name. Builder B's
// plan.js registers its stage functions here; the runtime's own tasks (vector shards, kernel
// benchmark, storage probes) are registered by compute/tasks.js.
//
// A task function: fn(input, args, ctx) → result (sync or async), where `input` is the merged
// iterator of the task's input runs (or its payload), and ctx = {emit(stage, dest, tuple),
// progress(n), checkAbort(), yield(), fs, worker}.

const TASKS = new Map();

export function registerTask(name, fn) {
  if (typeof fn !== "function") throw new TypeError(`task ${name} is not a function`);
  TASKS.set(name, fn);
}

export function registerTasks(obj, prefix = "") {
  for (const [k, v] of Object.entries(obj)) if (typeof v === "function") registerTask(prefix + k, v);
}

export function getTask(name) {
  const f = TASKS.get(name);
  if (!f) throw new Error(`unknown task ${name}`);
  return f;
}

export const taskNames = () => [...TASKS.keys()].sort();
