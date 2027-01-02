// Web Locks around baseline writes (exclusive) and reads (shared), and a BroadcastChannel that
// tells other tabs a baseline changed (DESIGN.md 11.3). Without Web Locks (plain-HTTP Splunk)
// the IndexedDB backend's transactions serialise the CURRENT switch instead.

export const lockName = (userDir, baseline) => `webprint:${userDir}:${baseline}`;

export function locksAvailable() {
  try { return typeof navigator !== "undefined" && !!navigator.locks?.request; } catch { return false; }
}

/** Run fn while holding the named lock ("exclusive" | "shared"); without Web Locks, just run.
 * ifAvailable: when another holder has it, onBusy() runs instead (the sweep, eviction: R18). */
export async function withLock(name, mode, fn, { signal, ifAvailable = false, onBusy = null } = {}) {
  if (!locksAvailable()) return fn();
  if (ifAvailable) return navigator.locks.request(name, { mode, ifAvailable: true }, (lock) => (lock === null ? onBusy?.() ?? null : fn()));
  return navigator.locks.request(name, { mode, signal }, () => fn());
}

/** Whether the named lock is free now (a running job in another tab holds it, R19) */
export async function lockFree(name) {
  if (!locksAvailable() || !navigator.locks.query) return true;
  try {
    const q = await navigator.locks.query();
    return ![...(q.held || []), ...(q.pending || [])].some((l) => l.name === name);
  } catch { return true; }
}

/** Hold a lock until release() (a running job keeps its baseline locked). */
export function holdLock(name, mode = "exclusive") {
  if (!locksAvailable()) return Promise.resolve({ release() {} });
  return new Promise((resolve, reject) => {
    let release;
    const held = new Promise((r) => { release = r; });
    navigator.locks.request(name, { mode }, () => { resolve({ release }); return held; }).catch(reject);
  });
}

const CHANNEL = "webprint";

export function announce(msg) {
  try {
    const bc = new BroadcastChannel(CHANNEL);
    bc.postMessage(msg);
    bc.close();
  } catch { /* no BroadcastChannel */ }
}

export function listen(fn) {
  try {
    const bc = new BroadcastChannel(CHANNEL);
    bc.onmessage = (e) => fn(e.data);
    return () => bc.close();
  } catch { return () => {}; }
}
