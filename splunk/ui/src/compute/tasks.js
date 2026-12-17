// The runtime's own pool tasks (registered on import): vector shards (shards.js), storage and
// capability probes, the kernel benchmark, and a memory report.
import { registerTask } from "./registry.js";
import "./shards.js";
import { ledger } from "./memledger.js";

registerTask("rt.ping", (p) => ({ pong: p ?? null, name: globalThis.name || "main" }));
registerTask("rt.memory", () => ledger.local());
registerTask("rt.probeSync", async (_p, _a, ctx) => {
  if (!ctx.fs || ctx.fs.kind !== "opfs-sync") return { opfsSync: false };
  return { opfsSync: true };
});
registerTask("rt.fail", (p) => { if (p?.crash) { globalThis.close?.(); throw new Error("crash requested"); } throw new Error(p?.message || "fail requested"); });
