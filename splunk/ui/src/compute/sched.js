// Cooperative scheduling (DESIGN.md 10.7): yield to the event loop so cancel, freeze and RPC
// messages are seen during long loops; scheduler.yield when available, else a MessageChannel
// tick (never setTimeout clamping, never string timers).

let channel = null;
const queue = [];

function tick() {
  if (typeof setImmediate === "function") return new Promise((r) => setImmediate(r));     // Node (tests)
  if (typeof MessageChannel === "undefined") return new Promise((r) => setTimeout(r, 0));
  if (!channel) {
    channel = new MessageChannel();
    channel.port1.onmessage = () => { const r = queue.shift(); if (r) r(); };
  }
  return new Promise((r) => { queue.push(r); channel.port2.postMessage(0); });
}

export function yieldNow() {
  const s = globalThis.scheduler;
  if (s && typeof s.yield === "function") return s.yield();
  return tick();
}

/** Calls yieldNow at most every `ms` milliseconds: `await t.maybe()` inside hot loops. */
export class Ticker {
  constructor(ms = 16) { this.ms = ms; this.last = now(); }
  due() { return now() - this.last >= this.ms; }
  async maybe() {
    if (!this.due()) return false;
    await yieldNow();
    await gate.wait();
    this.last = now();
    return true;
  }
}

export const now = () => (typeof performance !== "undefined" ? performance.now() : Date.now());

/** Freeze gate: freeze() makes every Ticker.maybe() wait until resume() (sleeping tabs). */
export const gate = {
  frozen: null,
  freeze() { if (!this.frozen) { let r; const p = new Promise((x) => { r = x; }); this.frozen = { p, r }; } },
  resume() { if (this.frozen) { this.frozen.r(); this.frozen = null; } },
  wait() { return this.frozen ? this.frozen.p : Promise.resolve(); },
};

export class AbortedError extends Error {
  constructor(m = "cancelled") { super(m); this.name = "AbortError"; }
}

export function checkAbort(signal) {
  if (signal?.aborted) throw new AbortedError();
}
