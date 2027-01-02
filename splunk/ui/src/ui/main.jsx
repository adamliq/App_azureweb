// Page entry, built as a classic IIFE script (appserver/static/pages/webprint.js).
//
// Splunk Web serves the "webprint" view through the built-in pages/splunk_ui_app.html template,
// which loads /config ($C) and then this file into an otherwise empty body: we mount ourselves.
// The classic Simple XML fallback sets window.WEBPRINT_MANUAL and calls window.Webprint.mount().
// The GitHub Pages demo sets window.WEBPRINT_SOURCE = "demo" before loading this file.
import { render } from "preact";
import css from "./style.css";
import { App } from "./app.jsx";
import { splunkEnv } from "./env.js";
import { marksSourcesOn, blCacheTtlH } from "./prefs.js";
import { Api } from "./model/api.js";
import { runDemo } from "./demo.js";
import { EngineClient, urlOptions } from "../app/engine-client.js";

const SCRIPT_SRC = (typeof document !== "undefined" && document.currentScript && document.currentScript.src) || null;

function injectCss() {
  if (document.getElementById("webprint-style")) return;
  const s = document.createElement("style");
  s.id = "webprint-style";
  s.textContent = css;
  document.head.appendChild(s);
}

/** Start the engine worker (page-thread fallback inside EngineClient); null if it cannot start. */
export async function startEngine(env, { timeoutMs = 8000 } = {}) {
  const o = urlOptions();
  let stored = null;
  try { stored = localStorage.getItem("webprint:rung"); } catch { /* storage blocked */ }
  const rung = o.rung || stored || "auto";
  const engine = new EngineClient(env.staticBase);
  await engine.start({ forceMainThread: rung === "main", pagePool: o.pool === "page" ? 2 : 0, timeoutMs });
  // the memory guard's budget inputs (splunk/PERFORMANCE.md "Memory guard"): the page's heap
  // limit (workers do not expose it) and the Settings value in GB (a number, nothing identifying)
  let budgetGB = null;
  try { budgetGB = Number(localStorage.getItem("webprint:memBudgetGB")) || null; } catch { /* storage blocked */ }
  const heapLimit = Number(globalThis.performance?.memory?.jsHeapSizeLimit) || null;
  // the marks-only sources switch (Settings; design 0.1.7 R41): "1" or nothing, never an address
  const marks = marksSourcesOn();
  const init = await engine.init({
    user: env.user, source: env.source, rung, pool: typeof o.pool === "number" ? o.pool : undefined, storage: o.storage || "auto",
    mem: { heapLimit, budgetGB }, marks, cacheTtlH: blCacheTtlH(),
    splunk: env.inSplunk ? { root: env.root, locale: env.locale, app: env.app, splunkdPath: env.splunkdPath, csrf: env.csrf } : null,
  });
  return { engine, init };
}

export async function mount(target, opts = {}) {
  injectCss();
  const root = typeof target === "string" ? document.querySelector(target) : target;
  if (!root) throw new Error("Webprint.mount: target element not found");
  root.classList.add("wp-root");
  root.textContent = "Starting webprint\u2026";
  const env = splunkEnv(opts.scriptSrc || SCRIPT_SRC);
  let api, engineError = null;
  try {
    const { engine, init } = await startEngine(env);
    api = new Api(engine, init);
  } catch (e) {
    engineError = e?.message || String(e);
    api = new Api(null, null);
  }
  const boot = { engineError, badge: null };
  globalThis.__webprint = { client: api.engine, init: api.init, api, env };
  if (env.source === "demo") {
    try {
      const r = await runDemo(api, globalThis.WEBPRINT_DEMO_DATA || "data/");
      boot.badge = r.badge;
    } catch (e) {
      boot.badge = { ok: false, text: "demo failed", detail: e?.message || String(e) };
    }
  }
  root.textContent = "";
  render(<App api={api} env={env} boot={boot} />, root);
  globalThis.__webprintReady = true;
  return { api, env };
}

if (typeof window !== "undefined") {
  window.Webprint = { mount, version: __WP_VERSION__ };
  if (!window.WEBPRINT_MANUAL) {
    const boot = () => {
      let el = document.getElementById("webprint-root");
      if (!el) {
        el = document.createElement("div");
        el.id = "webprint-root";
        document.body.appendChild(el);
      }
      document.body.style.margin = "0";
      mount(el).catch((e) => { globalThis.__webprintError = String(e?.stack || e); el.textContent = `webprint could not start: ${e?.message || e}`; });
    };
    if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", boot);
    else boot();
  }
}
