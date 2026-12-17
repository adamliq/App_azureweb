// The worker bundle's entry (bundled as pages/engine.host.mjs). The 3-line worker shell
// pages/engine.worker.mjs is:   import { start } from "./engine.host.mjs"; start(self);
// The page imports the same bundle for the page-thread fallback (rung R4): EngineHost.
export { serveRole as start } from "./roles.js";
export { EngineHost, registerMethods, METHODS } from "./host.js";
export { registerTask, registerTasks } from "../compute/registry.js";
export { registerRender } from "./roles.js";
