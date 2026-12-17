// Local harness page (DESIGN.md 16.4): boots the engine exactly as the app does (worker from the
// pages/ folder shape, URL switches ?wp_rung= &wp_pool= &wp_storage=) and exposes
// window.__webprint for the Playwright specs and the benchmark.
import { bootEngine } from "../../src/app/demo-hooks.js";
import { capabilityNotes } from "../../src/app/esm.js";

const out = document.getElementById("out");
// ?wp_base=<dir>/ boots a built bundle instead of src/ (bench/pipeline_bench.cjs measures the
// shipped, minified engine.host.mjs and compares it with an older build)
const base = new URL(new URLSearchParams(location.search).get("wp_base") || "./dev/", location.href).href;
const events = [];
window.__webprintEvents = events;
try {
  const { client, init } = await bootEngine({ base, user: "harness", source: "files" });
  client.on("*", (ev) => events.push({ t: performance.now(), ...ev }));
  window.__webprintMode = client.mode;
  const notes = capabilityNotes(init.caps, init.storage);
  document.getElementById("banner").textContent = notes.map((n) => n.text).join("\n");
  out.textContent = JSON.stringify({ mode: client.mode, rung: init.ladder.rung, P: init.ladder.P, storage: init.storage }, null, 1);
  window.__webprintReady = true;
} catch (e) {
  out.textContent = `failed: ${e.name}: ${e.message}`;
  window.__webprintError = `${e.name}: ${e.message}`;
}
