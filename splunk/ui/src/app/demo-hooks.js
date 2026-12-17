// Boots the engine for the page (Splunk, demo, harness) with the URL switches applied, and
// exposes it as window.__webprint for the Playwright specs and the benchmark.
import { EngineClient, urlOptions } from "./engine-client.js";

export async function bootEngine({ base, user = "anonymous", source = "splunk", extra = {} } = {}) {
  const o = urlOptions();
  const client = new EngineClient(base);
  const pagePool = o.pool === "page" ? 2 : 0;
  await client.start({ forceMainThread: o.rung === "main", pagePool });
  const init = await client.init({ user, source, rung: o.rung || "auto", pool: typeof o.pool === "number" ? o.pool : undefined, storage: o.storage || "auto", ...extra });
  if (typeof window !== "undefined") window.__webprint = { client, init };
  return { client, init };
}
