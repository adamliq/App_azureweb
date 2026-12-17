// Page-thread scheduling (DESIGN.md 10.7): long page loops yield every ~8 ms with
// scheduler.yield() where the browser has it, else a MessageChannel tick.
let chan = null;
const queue = [];
function tick() {
  if (!chan) {
    chan = new MessageChannel();
    chan.port1.onmessage = () => { const f = queue.shift(); if (f) f(); };
  }
  return new Promise((r) => { queue.push(r); chan.port2.postMessage(0); });
}

export function yieldToMain() {
  const s = globalThis.scheduler;
  if (s && typeof s.yield === "function") return s.yield();
  return typeof MessageChannel !== "undefined" ? tick() : new Promise((r) => setTimeout(r, 0));
}

/** Calls maybe() in a loop; it yields when ~budget ms have passed since the last yield. */
export class Slicer {
  constructor(budget = 8) { this.budget = budget; this.t = performance.now(); }
  async maybe() {
    if (performance.now() - this.t < this.budget) return false;
    await yieldToMain();
    this.t = performance.now();
    return true;
  }
}
