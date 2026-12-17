// The demo flow (DESIGN.md 19): with the browser engine, build the baseline from the demo IR,
// tune, detect, and compare the canonical report digest with the Python engine's (manifest.json).
// Without it (an engine build that does not include the analysis methods yet), open the Python
// report itself after checking its digest, and say so in the badge.
import { readMaybeGzip } from "./download.js";

export async function sha256Hex(text) {
  const d = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return [...new Uint8Array(d)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

const fetchBytes = async (url) => {
  const r = await fetch(url, { credentials: "same-origin" });
  if (!r.ok) throw new Error(`${url}: HTTP ${r.status}`);
  return r.arrayBuffer();
};

/** dataBase: URL of docs/demo/data/ (trailing slash). progress(stage) is called between steps. */
export async function runDemo(api, dataBase, { progress = () => {}, signal = null, forceReport = false } = {}) {
  const man = await (await fetch(`${dataBase}manifest.json`, { credentials: "same-origin" })).json();
  const want = man.report?.canonical_sha256;
  const engineCan = ["buildBaseline", "tune", "detect", "exportRun"].every((m) => api.has(m));
  if (engineCan && !forceReport) {
    const files = async (names) => Promise.all(names.map(async (n) => ({ name: n, data: await fetchBytes(`${dataBase}${n}`) })));
    const config = man.config ? await (await fetch(`${dataBase}${man.config}`)).json() : null;
    if (config && api.has("setConfig")) await api.call("setConfig", { config, replace: false });
    progress("baseline");
    const base = await files(man.baseline);
    await api.call("buildBaseline", { files: base, name: "demo", mode: "replace" }, { transfer: base.map((f) => f.data), signal });
    progress("tune");
    await api.call("tune", { apply: man.flow?.tune_apply !== false }, { signal });
    progress("detect");
    const live = await files(man.live);
    const run = await api.call("detect", { files: live, learn: !!man.flow?.learn, detail: man.flow?.detail !== false }, { transfer: live.map((f) => f.data), signal });
    const canon = await api.call("exportRun", { runId: run.runId, format: "canonical" });
    const got = await sha256Hex(canon.text);
    const summary = await api.openRun(run.runId);
    return { summary, badge: got === want
      ? { ok: true, text: "identical to the Python engine", detail: `sha-256 ${got}` }
      : { ok: false, text: "differs from the Python engine", detail: `browser ${got}, Python ${want}` } };
  }
  progress("report");
  const text = await readMaybeGzip(await fetchBytes(`${dataBase}${man.report.file}`));
  const got = await sha256Hex(text);
  const summary = api.openReport(JSON.parse(text), { label: "demo (Python report)", source: "python" });
  return { summary, badge: got === want
    ? { ok: true, text: "Python engine report (verified)", detail: `The browser engine is not in this build, so the demo shows the Python engine's report on the same IR. sha-256 ${got}` }
    : { ok: false, text: "report digest mismatch", detail: `got ${got}, manifest ${want}` } };
}
