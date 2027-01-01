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

/** dataBase: URL of docs/demo/data/ (trailing slash). progress(stage) is called between steps;
 * phase(id) marks the page phases of the job panel (read, baseline, tune, detect, verify). */
export async function runDemo(api, dataBase, { progress = () => {}, phase = () => {}, signal = null, forceReport = false } = {}) {
  const man = await (await fetch(`${dataBase}manifest.json`, { credentials: "same-origin" })).json();
  const want = man.report?.canonical_sha256;
  const engineCan = ["buildBaseline", "tune", "detect", "exportRun"].every((m) => api.has(m));
  if (engineCan && !forceReport) {
    const files = async (names) => Promise.all(names.map(async (n) => ({ name: n, data: await fetchBytes(`${dataBase}${n}`) })));
    const config = man.config ? await (await fetch(`${dataBase}${man.config}`)).json() : null;
    if (config && api.has("setConfig")) await api.call("setConfig", { config, replace: false });
    progress("baseline");
    phase("read");
    const base = await files(man.baseline);
    const live = await files(man.live);
    phase("baseline");
    await api.call("buildBaseline", { files: base, name: "demo", mode: "replace" }, { transfer: base.map((f) => f.data), signal });
    progress("tune");
    phase("tune");
    await api.call("tune", { apply: man.flow?.tune_apply !== false }, { signal });
    progress("detect");
    phase("detect");
    // the parity check compares the bytes without the user's IP allow-list, which is put on the
    // run right after (DESIGN.md 29: the list is a post-pass; the report is otherwise the same)
    const alOn = api.has("allowlistApply");
    const run = await api.call("detect", { files: live, learn: !!man.flow?.learn, detail: man.flow?.detail !== false, ...(alOn ? { allowlist: false } : {}) }, { transfer: live.map((f) => f.data), signal });
    phase("verify");
    // digested in the worker (O1): only the hex string comes back; an older engine returns text
    const canon = await api.call("exportRun", { runId: run.runId, format: "canonical", as: "sha256" });
    const got = canon.sha256 ?? await sha256Hex(canon.text);
    if (alOn) await api.call("allowlistApply", { runId: run.runId });
    const summary = await api.openRun(run.runId);
    return { summary, badge: got === want
      ? { ok: true, text: "identical to the Python engine", detail: `sha-256 ${got}` }
      : { ok: false, text: "differs from the Python engine", detail: `browser ${got}, Python ${want}` } };
  }
  progress("report");
  phase("report");
  const text = await readMaybeGzip(await fetchBytes(`${dataBase}${man.report.file}`));
  const got = await sha256Hex(text);
  const summary = api.openReport(JSON.parse(text), { label: "demo (Python report)", source: "python" });
  return { summary, badge: got === want
    ? { ok: true, text: "Python engine report (verified)", detail: `The browser engine is not in this build, so the demo shows the Python engine's report on the same IR. sha-256 ${got}` }
    : { ok: false, text: "report digest mismatch", detail: `got ${got}, manifest ${want}` } };
}

/**
 * A targeted run on the demo's live IR (splunk/DESIGN.md 22.8): the engine reads the files in
 * full and keeps the target's views; the window is the live IR's (manifest.target_report.window).
 * Python's reference (`ir run --target-ip`) starts from the demo baseline, freshly built and
 * tuned, so the run does too, on a scratch state: the analyst's own config, baseline (learned or
 * appended sessions included) and tune result are kept aside first and put back after, even when
 * the run fails or is cancelled. A targeted run never changes the state. When the target is the
 * manifest's, the canonical report is compared with Python's, giving a parity badge; otherwise
 * badge is null.
 * baseline: false (22.12): the same reference config (still inside stash / restore, which puts
 * the analyst's config back), but no baseline is built or tuned: the address is analysed from
 * the window alone, and the badge compares with manifest.target_report_cold (none without it).
 */
export async function runDemoTarget(api, dataBase, ips, { signal = null, baseline = true, phase = () => {} } = {}) {
  if (!api.has("stashState") || !api.has("restoreState")) throw new Error("this engine build cannot keep the current state aside");
  const man = await (await fetch(`${dataBase}manifest.json`, { credentials: "same-origin" })).json();
  const cold = baseline === false;
  const tr = (cold ? man.target_report_cold : man.target_report) || null;
  const files = async (names) => Promise.all(names.map(async (n) => ({ name: n, data: await fetchBytes(`${dataBase}${n}`) })));
  phase("read");
  const config = man.config ? await (await fetch(`${dataBase}${man.config}`)).json() : null;
  const base = cold ? [] : await files(man.baseline);
  const live = await files(man.live);
  const win = man.target_report?.window ?? man.target_report_cold?.window;
  const window = Array.isArray(win) ? win : null;
  await api.call("stashState");
  let run;
  const alOn = api.has("allowlistApply");
  const noAl = alOn ? { allowlist: false } : {};
  try {
    // the reference config on top of the defaults, as runDemo sets it on a fresh page
    if (config && api.has("resetConfig")) await api.call("resetConfig");
    if (config && api.has("setConfig")) await api.call("setConfig", { config, replace: false });
    if (cold) {
      phase("detect");
      run = await api.call("detect", { files: live, learn: false, detail: true, target: { ips, window }, baseline: false, ...noAl },
        { transfer: live.map((f) => f.data), signal });
    } else {
      phase("baseline");
      await api.call("buildBaseline", { files: base, name: "demo", mode: "replace" }, { transfer: base.map((f) => f.data), signal });
      phase("tune");
      await api.call("tune", { apply: man.flow?.tune_apply !== false }, { signal });
      phase("detect");
      run = await api.call("detect", { files: live, learn: false, detail: man.flow?.detail !== false, target: { ips, window }, ...noAl },
        { transfer: live.map((f) => f.data), signal });
    }
  } finally {
    phase("restore");
    await api.call("restoreState");
  }
  phase("verify");
  let badge = null;
  if (tr && JSON.stringify(run.target?.query || []) === JSON.stringify(tr.query || []) && api.has("exportRun")) {
    const canon = await api.call("exportRun", { runId: run.runId, format: "canonical", as: "sha256" });
    const got = canon.sha256 ?? await sha256Hex(canon.text);
    const what = cold ? "targeted run without a baseline" : "targeted run";
    badge = got === tr.canonical_sha256
      ? { ok: true, text: `${what} identical to the Python engine`, detail: `${(tr.query || []).join(", ")}: sha-256 ${got}` }
      : { ok: false, text: `${what} differs from the Python engine`, detail: `browser ${got}, Python ${tr.canonical_sha256}` };
  }
  if (alOn) await api.call("allowlistApply", { runId: run.runId });
  return { run, badge, window };
}

/** The demo's live window (epoch seconds) from its manifest, or null. */
export async function demoLiveWindow(dataBase) {
  try {
    const man = await (await fetch(`${dataBase}manifest.json`, { credentials: "same-origin" })).json();
    const w = man.target_report?.window ?? man.target_report_cold?.window;
    return Array.isArray(w) ? w : null;
  } catch { return null; }
}

/**
 * A second demo report (design 0.1.7 D6, 12.1): docs/demo/data/agw/, a synthetic Application
 * Gateway estate with ARTEX marks, for the Workers view and the AGW labels. Like a targeted
 * demo run it works on a scratch state (the analyst's config, baseline and tune result are kept
 * aside and put back, even on failure), builds the scenario's baseline, tunes and detects, and
 * compares the canonical report with the Python engine's (manifest.report). Without the
 * browser engine it opens the Python report after checking its digest.
 */
export async function runDemoScenario(api, dataBase, { signal = null, phase = () => {} } = {}) {
  const man = await (await fetch(`${dataBase}manifest.json`, { credentials: "same-origin" })).json();
  const want = man.report?.canonical_sha256;
  const engineCan = ["buildBaseline", "tune", "detect", "exportRun", "stashState", "restoreState"].every((m) => api.has(m));
  const label = man.scenario === "agw-artex" ? "AGW + ARTEX demo" : `demo ${man.scenario || ""}`.trim();
  if (!engineCan) {
    phase("report");
    const text = await readMaybeGzip(await fetchBytes(`${dataBase}${man.report.file}`));
    const got = await sha256Hex(text);
    const summary = api.openReport(JSON.parse(text), { label: `${label} (Python report)`, source: "python" });
    return { summary, badge: got === want ? { ok: true, text: "Python engine report (verified)", detail: `sha-256 ${got}` } : { ok: false, text: "report digest mismatch", detail: `got ${got}, manifest ${want}` } };
  }
  const files = async (names) => Promise.all((names || []).map(async (n) => ({ name: n, data: await fetchBytes(`${dataBase}${n}`) })));
  phase("read");
  const config = man.config ? await (await fetch(`${dataBase}${man.config}`, { credentials: "same-origin" })).json() : null;
  const base = await files(man.baseline);
  const live = await files(man.live);
  const alOn = api.has("allowlistApply");
  await api.call("stashState");
  let run;
  try {
    if (api.has("resetConfig")) await api.call("resetConfig");
    if (config && api.has("setConfig")) await api.call("setConfig", { config, replace: false });
    phase("baseline");
    await api.call("buildBaseline", { files: base, name: label, mode: "replace" }, { transfer: base.map((f) => f.data), signal });
    phase("tune");
    await api.call("tune", { apply: man.flow?.tune_apply !== false }, { signal });
    phase("detect");
    run = await api.call("detect", { files: live, learn: false, detail: man.flow?.detail !== false, ...(alOn ? { allowlist: false } : {}) },
      { transfer: live.map((f) => f.data), signal });
  } finally {
    phase("restore");
    await api.call("restoreState");
  }
  phase("verify");
  const canon = await api.call("exportRun", { runId: run.runId, format: "canonical", as: "sha256" });
  const got = canon.sha256 ?? await sha256Hex(canon.text);
  if (alOn) await api.call("allowlistApply", { runId: run.runId });
  const summary = await api.openRun(run.runId);
  return { summary, badge: got === want
    ? { ok: true, text: `${label} identical to the Python engine`, detail: `sha-256 ${got}` }
    : { ok: false, text: `${label} differs from the Python engine`, detail: `browser ${got}, Python ${want}` } };
}
