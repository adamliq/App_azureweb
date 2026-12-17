// One worker module, three roles by self.name (DESIGN.md 8.1): "engine" (RPC host), "pool-N"
// (task runner with OPFS sync access handles) and "render" (builder D's OffscreenCanvas
// scatter, registered with registerRender).
import "./plugins.js";
import "../compute/tasks.js";
import { servePool } from "../compute/pool.js";
import { serveEngine } from "./host.js";
import { OpfsFs, probeSync } from "../vdb/fs.js";

let renderHandler = null;
export function registerRender(fn) { renderHandler = fn; }

async function poolFs() {
  if (!OpfsFs.available()) return null;
  try {
    const fs = new OpfsFs("webprint/1", { sync: true });
    await fs.dir();
    await probeSync(fs);
    return fs;
  } catch {
    try { const fs = new OpfsFs("webprint/1"); await fs.dir(); return fs; } catch { return null; }
  }
}

export async function serveRole(scope) {
  const name = scope.name || "";
  if (name.startsWith("pool-")) {
    // buffer early messages while storage opens (the pool waits for "ready" anyway)
    servePool(scope, { fs: await poolFs(), worker: name });
    return;
  }
  if (name === "render") {
    if (!renderHandler) { scope.postMessage({ type: "error", message: "no render handler registered" }); return; }
    renderHandler(scope);
    return;
  }
  serveEngine(scope);
}
