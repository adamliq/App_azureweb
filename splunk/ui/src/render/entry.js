// The worker bundle's entry as built (pages/engine.host.mjs): builder C's worker entry plus the
// render role. The page imports the same bundle for the page-thread fallback.
import { registerRender } from "../worker/entry.js";
import { serveRender } from "./scatter.js";

registerRender(serveRender);
export * from "../worker/entry.js";
export { serveRender } from "./scatter.js";
export { pca, layoutGraph } from "./compute.js";
