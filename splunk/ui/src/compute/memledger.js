// Memory ledger (DESIGN.md 11.6): bytes held in typed arrays by category, per context
// (engine worker, pool-i). The executor lowers in-memory run sizes past the budget.

export class MemLedger {
  constructor(budget = defaultBudget()) { this.budget = budget; this.by = new Map(); this.workers = new Map(); }
  set(cat, bytes) { this.by.set(cat, Math.max(0, bytes)); }
  add(cat, delta) { this.by.set(cat, Math.max(0, (this.by.get(cat) || 0) + delta)); }
  merge(worker, snap) { this.workers.set(worker, snap); }
  local() { return Object.fromEntries([...this.by.entries()].sort()); }
  total() {
    let t = 0;
    for (const v of this.by.values()) t += v;
    for (const s of this.workers.values()) for (const v of Object.values(s)) t += v;
    return t;
  }
  snapshot() {
    return { total: this.total(), budget: this.budget, local: this.local(), workers: Object.fromEntries(this.workers) };
  }
  over() { return this.total() > this.budget; }
}

export function defaultBudget() {
  const gb = (typeof navigator !== "undefined" && navigator.deviceMemory) || 8;
  return Math.min(6 * 2 ** 30, gb * 2 ** 30 * 0.5);
}

export const ledger = new MemLedger();
