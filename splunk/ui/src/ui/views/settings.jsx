// Settings (DESIGN.md 13.7): the configuration (validated by the engine's config.js), and the
// capabilities and compute ladder: the Caps table, every rung with its benchmark time,
// correctness and reason, the rung override, the GPU adapter, storage, the ESM probe, the memory
// ledger and the CSP status.
import { useContext, useState } from "preact/hooks";
import { Ctx } from "../app.jsx";
import { Card, useAsync, ErrorNote } from "../components/basic.jsx";
import { fmtNum, fmtBytes, fmtMs, rungLabel, storageLabel } from "../format.js";
import { download, exportName } from "../download.js";
import { esmBanner } from "../../app/esm.js";
import { CisaRulesCard } from "../components/CisaRules.jsx";
import { ContextSettingsCard } from "../components/ContextSettings.jsx";
import { AllowlistCard } from "../components/Allowlist.jsx";
import { kqlDefaults, setKqlDefaults } from "../components/KqlExport.jsx";
import { marksSourcesOn, setMarksSourcesOn, sampleMinPct, setSampleMinPct, checkSampleMin, SAMPLE_MIN_RANGE, blCacheTtlH, setBlCacheTtlH, BL_TTL_RANGE } from "../prefs.js";
import { cacheStorageLine, checkTtlH } from "../model/sliced.js";
import { KQL_TABLES, KQL_LOOKBACKS, KQL_NOTE, ARTEX_NOTE, TRAFFIC_NOTE, SOURCE_NOTE } from "../labels.js";

/** The read-only threshold groups of 0.1.7 (traffic features, payload structure, ARTEX marks) */
export const V017_GROUPS = [["Traffic features", ["ua_", "hset_", "hpp_"], TRAFFIC_NOTE],
  ["Payload structure (S)", ["pv_"], "Thresholds of the varied-payload-structure signal; it fills the reaction family's payload slot only where rephrasing after blocks did not fire."],
  ["ARTEX marks", ["worker_", "marks_"], ARTEX_NOTE]];
/** [group, note, [[key, value]]] of a config object: numbers, booleans and short lists only (pure; tested) */
export function thresholdGroups(cfg) {
  const c = cfg && typeof cfg === "object" ? cfg : {};
  return V017_GROUPS.map(([g, pre, note]) => [g, note, Object.keys(c).filter((k) => pre.some((p) => k.startsWith(p))).sort()
    .map((k) => [k, c[k]]).filter(([, v]) => typeof v === "number" || typeof v === "boolean" || (Array.isArray(v) && v.length <= 24))]);
}

function V017Thresholds() {
  const { api } = useContext(Ctx);
  const cfg = useAsync(() => (api.has("getConfig") ? api.call("getConfig") : null), []);
  if (!api.has("getConfig")) return <p class="wp-small wp-muted">Needs the browser engine.</p>;
  const groups = thresholdGroups(cfg.data?.config || cfg.data);
  return (<div data-testid="v017-thresholds">
    <ErrorNote error={cfg.error} />
    {groups.map(([g, note, rows]) => <div key={g}><h3>{g}</h3><p class="wp-small wp-muted" style={{ margin: "0 0 4px" }}>{note}</p>
      {rows.length ? <dl class="wp-kv">{rows.flatMap(([k, v]) => [<dt class="wp-mono" key={`k${k}`}>{k}</dt>, <dd key={`v${k}`}>{typeof v === "number" ? fmtNum(v, 3) : Array.isArray(v) ? v.join(", ") : String(v)}</dd>])}</dl>
        : <p class="wp-small wp-muted">Not in this configuration.</p>}</div>)}
    <p class="wp-small wp-muted">Read-only here: they describe, and never change a score, verdict, tier or campaign. Change them in the Configuration JSON.</p>
  </div>);
}

/** The KQL defaults (look-back and tables; localStorage "webprint:kql", option words only) */
function KqlDefaults() {
  const [d, setD] = useState(kqlDefaults);
  const pick = (k, v) => setD(setKqlDefaults({ ...d, [k]: v }));
  return (<div data-testid="kql-defaults">
    <div class="wp-row">
      <label class="wp-field">Tables<select class="wp-input" data-testid="kql-def-tables" value={d.tables} onChange={(e) => pick("tables", e.currentTarget.value)}>
        {KQL_TABLES.map(([k, l]) => <option key={k} value={k}>{l}</option>)}</select></label>
      <label class="wp-field">Look-back<select class="wp-input" data-testid="kql-def-lookback" value={d.lookback} onChange={(e) => pick("lookback", e.currentTarget.value)}>
        {KQL_LOOKBACKS.map(([k, l]) => <option key={k} value={k}>{l}</option>)}</select></label>
    </div>
    <p class="wp-small wp-muted">{KQL_NOTE} Remembered in this browser: the two choices only, never an address or token.</p>
  </div>);
}

/** The marks-only sources (AKS audit, DNS; R41): one switch for both, off by default */
function MarksSources() {
  const { api, env, toast } = useContext(Ctx);
  const [on, setOn] = useState(marksSourcesOn);
  const splunk = env?.source === "splunk" || !!env?.inSplunk;
  const flip = async (v) => {
    setOn(setMarksSourcesOn(v));
    try { if (api.has("setMarksSources")) await api.call("setMarksSources", { on: v }); toast(v ? "AKS audit and DNS are read for marks from the next fetch" : "AKS audit and DNS are no longer fetched"); }
    catch (e) { toast(e.message, "error"); }
  };
  return (<div data-testid="marks-sources">
    <label class="wp-check"><input type="checkbox" checked={on} data-testid="marks-sources-toggle" onChange={(e) => flip(e.currentTarget.checked)} />
      {" "}Fetch AKS audit and DNS query logs for ARTEX marks</label>
    <ul class="wp-small wp-muted" style={{ margin: "4px 0 0 18px", padding: 0 }}><li>{SOURCE_NOTE.aks_audit}.</li><li>{SOURCE_NOTE.dns}.</li></ul>
    <p class="wp-small wp-muted">{splunk ? "Off: these sources are not fetched, and Source coverage says \u201cnot in this run (off in Settings)\u201d." : "Applies to Splunk fetches; files and the demo read whatever they contain."} Marks-only: they never enter sessions, scores or the kill chain.</p>
  </div>);
}

const RUNGS = ["gpu", "wasm", "js", "single", "main"];
const RUNG_NOTE = {
  gpu: "WebGPU tiles, then an exact CPU re-score of the candidates",
  wasm: "WebAssembly SIMD kernels in the worker pool",
  js: "JavaScript typed-array kernels in the worker pool",
  single: "everything in the engine worker",
  main: "the page thread (last resort)",
};

/** Rows of the ladder table: availability, benchmark, correctness, reason. Pure (tested). */
export function ladderRows(ladder, caps) {
  const timings = new Map((ladder?.decision?.timings || []).map((t) => [t.name, t]));
  return RUNGS.map((r) => {
    const t = timings.get(r);
    const avail = ladder?.available ? !!ladder.available[r] : null;
    let reason = ladder?.disabled?.[r] || null;
    if (!reason && avail === false) {
      reason = r === "gpu" ? (caps?.gpuReason || (caps && !caps.secure ? "the page is not a secure context (HTTPS)" : "no WebGPU adapter"))
        : r === "wasm" ? (caps?.wasmCompileAllowed === false ? "WebAssembly blocked by the page's Content-Security-Policy" : "no WebAssembly SIMD")
          : "no worker pool";
    }
    return { rung: r, note: RUNG_NOTE[r], available: avail, chosen: ladder?.rung === r, ms: t?.ms ?? null, ok: t ? t.ok : null, error: t?.error || null, reason };
  });
}

const yesNo = (b) => (b === null || b === undefined ? "\u2013" : b ? "yes" : "no");

function CapsTable({ caps }) {
  if (!caps) return <p class="wp-muted">The engine has not reported its capabilities.</p>;
  const g = caps.gpu;
  const rows = [
    ["Secure context (HTTPS)", yesNo(caps.secure)], ["Cross-origin isolated", yesNo(caps.coi)], ["Cores / memory", `${caps.cores ?? "\u2013"} / ${caps.memGB ?? "\u2013"} GB`],
    ["Module workers / nested", `${yesNo(caps.workers)} / ${yesNo(caps.nestedWorkers)}`],
    ["WebAssembly / compile allowed / SIMD", `${yesNo(caps.wasm)} / ${yesNo(caps.wasmCompileAllowed)} / ${yesNo(caps.wasmSimd)}`],
    ["WebGPU adapter", g ? `${g.vendor || "?"} ${g.architecture || ""}${g.isFallback ? " (software fallback)" : ""}` : caps.gpuReason || "none"],
    ...(g ? [["GPU limits", `binding ${fmtBytes(g.maxBinding)}, buffer ${fmtBytes(g.maxBuffer)}, workgroup storage ${fmtBytes(g.maxWorkgroupStorage)}`], ["GPU features", (g.features || []).join(", ") || "\u2013"]] : []),
    ["OPFS / sync handles", `${yesNo(caps.opfs)} / ${yesNo(caps.opfsSync)}`], ["IndexedDB / Storage Buckets", `${yesNo(caps.idb)} / ${yesNo(caps.buckets)}`],
    ["Storage persisted / usage / quota", `${yesNo(caps.persisted)} / ${fmtBytes(caps.usage)} / ${fmtBytes(caps.quota)}`],
    ["gzip / brotli streams", `${yesNo(caps.gunzip)} / ${yesNo(caps.brotli)}`],
    ["scheduler.yield / postTask / LoAF", `${yesNo(caps.yield)} / ${yesNo(caps.postTask)} / ${yesNo(caps.loaf)}`],
    ["Web Locks", yesNo(caps.webLocks)], ["OffscreenCanvas + WebGL2", `${yesNo(caps.offscreen)} / ${yesNo(caps.webgl2)}`],
    ["JIT probe (enhanced security mode)", caps.jit ? `${fmtMs(caps.jit.ms)} \u00b7 ${caps.jit.ok ? "JIT on" : "JIT off or slow"}` : "\u2013"],
    ["Browser", caps.ua ? `${caps.ua.brand} ${caps.ua.major || ""}` : "\u2013"],
  ];
  return <table class="wp-table wp-caps" data-testid="caps"><tbody>{rows.map(([k, v]) => <tr key={k}><td>{k}</td><td>{v}</td></tr>)}</tbody></table>;
}

function Ladder() {
  const { api, engine, ladder, setLadder, caps, runOp, toast, init } = useContext(Ctx);
  const [override, setOverride] = useState(() => {
    const fromUrl = new URLSearchParams(globalThis.location?.search || "").get("wp_rung");
    if (fromUrl) return fromUrl;
    try { return localStorage.getItem("webprint:rung") || "auto"; } catch { return "auto"; }
  });
  const status = useAsync(() => (engine && api.has("status") ? engine.call("status") : null), [ladder?.rung]);
  const rows = ladderRows(ladder, caps);
  const rerun = () => runOp("bench", async () => { const d = await engine.call("bench", { force: true }); const s = await engine.call("status"); setLadder(s.ladder); toast(s.ladder.rung === d.rung ? `Benchmark chose ${rungLabel(d.rung, s.ladder.P)}` : `Benchmark: ${rungLabel(d.rung, s.ladder.poolWorkers)} is fastest here; ${rungLabel(s.ladder.rung, s.ladder.P)} stays in use because it was chosen by hand`); }).catch(() => {});
  const apply = (r) => {
    setOverride(r);
    try { if (r === "auto") localStorage.removeItem("webprint:rung"); else localStorage.setItem("webprint:rung", r); } catch { /* storage blocked */ }
    toast(r === "auto" ? "The rung will be chosen by the benchmark at the next start" : `webprint will use ${rungLabel(r)} from the next start (reload the page)`, "info");
  };
  const persist = async () => {
    try { const ok = await navigator.storage?.persist?.(); toast(ok ? "Storage is now persistent" : "The browser declined to make storage persistent", ok ? "info" : "warn"); }
    catch (e) { toast(e.message, "error"); }
  };
  const mem = status.data?.memory;
  return (
    <div>
      <div class="wp-table-wrap"><table class="wp-table" data-testid="ladder"><thead><tr><th>Rung</th><th>How</th><th>Available</th><th class="num">Benchmark</th><th>Correct</th></tr></thead>
        <tbody>{rows.map((r) => <tr key={r.rung} aria-selected={r.chosen ? "true" : "false"}>
          <td style={{ whiteSpace: "nowrap" }}><b>{rungLabel(r.rung, r.chosen ? ladder?.P : null)}</b>{r.chosen ? " (in use)" : ""}</td>
          <td class="wp-small" style={{ minWidth: "200px" }}>{r.note}{(r.error || r.reason) && <div class="wp-muted">{r.error || r.reason}</div>}</td>
          <td>{yesNo(r.available)}</td><td class="num">{fmtMs(r.ms)}</td><td>{r.ok === null ? "\u2013" : r.ok ? "identical" : "differs"}</td></tr>)}</tbody></table></div>
      <p class="wp-small">
        Chosen: <b>{rungLabel(ladder?.rung, ladder?.P)}</b>{ladder?.decision?.forced ? " (forced)" : ladder?.decision?.cached ? " (cached decision)" : ladder?.decision ? " (benchmark)" : ""}
        {ladder?.kernel ? ` \u00b7 kernels ${ladder.kernel}` : ""} {"\u00b7"} pool workers {fmtNum(ladder?.poolWorkers)}
        {ladder?.gpuStats ? ` \u00b7 GPU queries ${fmtNum(ladder.gpuStats.queries)}, CPU fallbacks ${fmtNum(ladder.gpuStats.cpuFallback)}` : ""}.
        Every rung returns identical results; the choice only changes speed.
      </p>
      <div class="wp-row">
        <label class="wp-field">Rung override<select value={override} onChange={(e) => apply(e.target.value)} aria-label="Rung override">
          <option value="auto">auto (benchmark)</option>{RUNGS.map((r) => <option key={r} value={r}>{rungLabel(r)}</option>)}</select></label>
        <button class="wp-btn" type="button" disabled={!api.has("bench")} onClick={rerun}>Re-run benchmark</button>
        <button class="wp-btn" type="button" onClick={persist}>Persist storage</button>
      </div>
      <h3>Storage</h3>
      <p class="wp-small">Backend <b>{storageLabel(init.storage)}</b>{caps?.quota ? `; ${fmtBytes(caps.usage)} of ${fmtBytes(caps.quota)} used` : ""}{caps?.persisted ? "; persistent" : "; may be evicted under storage pressure"}.</p>
      {esmBanner(caps) && <div class="wp-banner">{esmBanner(caps)}</div>}
      <p class="wp-small">WebAssembly: {caps?.wasmCompileAllowed === false ? "blocked by the page's Content-Security-Policy (no 'wasm-unsafe-eval'); the JavaScript kernels are used" : caps?.wasmCompileAllowed ? "allowed" : "\u2013"}.</p>
      <h3>Memory ledger</h3>
      {mem ? <div>
        <div class="wp-row"><div class="wp-meter" style={{ flex: 1 }}><i style={{ width: `${Math.min(100, (100 * mem.total) / (mem.budget || 1))}%` }} /></div><span class="wp-small">{fmtBytes(mem.total)} of {fmtBytes(mem.budget)}</span></div>
        <div class="wp-small wp-muted">{Object.entries(mem.local || {}).map(([k, v]) => `${k} ${fmtBytes(v)}`).join(", ") || "engine worker: nothing held"}
          {Object.keys(mem.workers || {}).length ? ` \u00b7 ${Object.keys(mem.workers).length} pool workers reporting` : ""}</div>
      </div> : <p class="wp-small wp-muted">{"\u2013"}</p>}
      <MemBudget />
      <SampleMin />
    </div>
  );
}

/** The memory guard's budget (splunk/PERFORMANCE.md "Memory guard"): automatic, or a number of GB. */
function MemBudget() {
  const { api, toast } = useContext(Ctx);
  const [gb, setGb] = useState(() => { try { return localStorage.getItem("webprint:memBudgetGB") || ""; } catch { return ""; } });
  const cur = useAsync(() => (api.has("setMemBudget") ? api.call("setMemBudget", { budgetGB: Number(gb) || null }) : null), []);
  const apply = async (v) => {
    const n = Number(v);
    const val = n > 0 && n <= 64 ? String(n) : "";
    setGb(val);
    try { if (val) localStorage.setItem("webprint:memBudgetGB", val); else localStorage.removeItem("webprint:memBudgetGB"); } catch { /* storage blocked */ }
    if (api.has("setMemBudget")) {
      const b = await api.call("setMemBudget", { budgetGB: Number(val) || null });
      toast(`Memory budget for one Analyse: ${(b.bytes / 2 ** 30).toFixed(1)} GB (${b.source === "setting" ? "set here" : "automatic"})`, "info");
    }
  };
  const b = cur.data;
  return <div data-testid="mem-budget">
    <h3>Memory budget</h3>
    <p class="wp-small">One Analyse may use {b ? <b>{(b.bytes / 2 ** 30).toFixed(1)} GB</b> : "\u2013"}{b ? ` (${b.source === "setting" ? "set here" : b.source === "device" ? `${b.deviceGB} GB device memory or more` : b.source === "heap" ? "the page's heap limit" : b.source === "cage" ? "the tab's memory cage" : "default"})` : ""}.
      A window estimated above it is not started; the choices are to shorten it, analyse one IP or run it in the CLI. Raise it only on a machine with more memory: the tab still crashes past about 4 GB.</p>
    <div class="wp-row"><label class="wp-field">Budget (GB, empty: automatic)<input type="number" min="0.5" max="64" step="0.5" value={gb} data-testid="mem-budget-gb"
      onChange={(e) => apply(e.currentTarget.value)} /></label></div>
  </div>;
}

/** 0.1.8 (design 8.4): the baseline sample minimum, 1 to 100 % (100 %: never sample) */
export function SampleMin() {
  const { toast } = useContext(Ctx);
  const [v, setV] = useState(() => String(sampleMinPct()));
  const [bad, setBad] = useState(false);
  const apply = (x) => {
    const n = checkSampleMin(x);
    setBad(n === null);
    if (n === null) return;
    const now = setSampleMinPct(n);
    setV(String(now));
    toast(now >= 100 ? "Baselines are never sampled: a window larger than the Row budget is refused" : `Baselines are sampled at ${now} % of the window's events or more`, "info");
  };
  return <div data-testid="sample-min">
    <h3>Baseline sample minimum</h3>
    <p class="wp-small" id="wp-sample-min-help">Below this share of the window's events the app refuses to sample a baseline. 100 % turns sampling off.
      A window that fits the Row budget is always used whole (exact).</p>
    <div class="wp-row"><label class="wp-field">Minimum (%)<input type="number" min={SAMPLE_MIN_RANGE[0]} max={SAMPLE_MIN_RANGE[1]} step="0.5" value={v} data-testid="sample-min-pct"
      aria-describedby="wp-sample-min-help" aria-invalid={bad ? "true" : undefined} onInput={(e) => setV(e.currentTarget.value)} onChange={(e) => apply(e.currentTarget.value)} /></label></div>
    {bad && <p class="wp-small wp-err" role="alert" data-testid="sample-min-error">Enter a number from {SAMPLE_MIN_RANGE[0]} to {SAMPLE_MIN_RANGE[1]}.</p>}
  </div>;
}

/**
 * 0.1.9 (design 11, 14): the stored baseline slices. Their lifetime after their last use (0 keeps
 * them only to resume a build; webprint:blCacheTtlH, a number), Clear all, and the storage line.
 * The slices hold the window's addresses: they live in OPFS only and expire on their own.
 */
export function SliceCacheSettings() {
  const { api, toast } = useContext(Ctx);
  const [v, setV] = useState(() => String(blCacheTtlH()));
  const [bad, setBad] = useState(false);
  const [tick, setTick] = useState(0);
  const bc = useAsync(() => (api.has("baselineCache") ? api.call("baselineCache") : null), [tick]);
  if (!api.has("baselineCache")) return <p class="wp-small wp-muted">Needs the browser engine.</p>;
  const apply = async (x) => {
    const n = checkTtlH(x);
    setBad(n === null);
    if (n === null) return;
    const now = setBlCacheTtlH(n);
    setV(String(now));
    try {
      if (api.has("setCacheTtl")) await api.call("setCacheTtl", { hours: now });
      toast(now > 0 ? `Stored baseline slices are kept ${now} h after their last use` : "Stored baseline slices are kept only to resume a build", "info");
    } catch (e) { toast(e.message, "error"); }
    setTick((t) => t + 1);
  };
  const clearAll = () => api.call("clear", { scope: "blcache" }).then(() => { toast("Cleared all stored baseline slices", "info"); setTick((t) => t + 1); }, (e) => toast(e.message, "error"));
  const line = cacheStorageLine(bc.data);
  return <div data-testid="slice-cache">
    <ErrorNote error={bc.error} />
    <p class="wp-small" id="wp-bl-ttl-help">A baseline is built in 6-hour slices. Finished slices are kept in this browser's storage (OPFS), so a build stopped by a reload, a time-out or a network failure resumes, and the next day's build fetches only the new slices.
      They hold the window's addresses: they are deleted on their own after this many hours without use, with the baseline, and by Clear.</p>
    <div class="wp-row"><label class="wp-field">Stored baseline slices: keep for N hours after their last use (0 keeps them only to resume a build)
      <input type="number" min={BL_TTL_RANGE[0]} max={BL_TTL_RANGE[1]} step="1" value={v} data-testid="bl-cache-ttl" aria-describedby="wp-bl-ttl-help"
        aria-invalid={bad ? "true" : undefined} onInput={(e) => setV(e.currentTarget.value)} onChange={(e) => apply(e.currentTarget.value)} /></label></div>
    {bad && <p class="wp-small wp-err" role="alert" data-testid="bl-cache-ttl-error">Enter whole hours from {BL_TTL_RANGE[0]} to {BL_TTL_RANGE[1]}.</p>}
    {line && <p class="wp-small" data-testid="bl-cache-storage">{line}</p>}
    <button class="wp-btn" type="button" data-testid="bl-cache-clear-all" disabled={!api.has("clear") || !(bc.data?.caches?.length > 0)} onClick={clearAll}>Clear all stored slices</button>
  </div>;
}

function Config() {
  const { api, toast } = useContext(Ctx);
  const cfg = useAsync(() => (api.has("getConfig") ? api.call("getConfig") : null), []);
  const [text, setText] = useState(null);
  const [errors, setErrors] = useState(null);
  if (!api.has("getConfig")) return <p class="wp-small wp-muted">The configuration editor needs the browser engine, which this build does not include yet. The Python engine's <span class="wp-mono">webprint --config</span> JSON is the same format.</p>;
  const value = text ?? (cfg.data ? JSON.stringify(cfg.data.config || cfg.data, null, 1) : "");
  const save = async () => {
    try {
      const r = await api.call("setConfig", { config: JSON.parse(value) });
      if (r?.errors && Object.keys(r.errors).length) { setErrors(r.errors); toast("Some settings were rejected", "warn"); } else { setErrors(null); setText(null); toast("Configuration saved"); }
    } catch (e) { toast(e.message, "error"); }
  };
  return (
    <div>
      <ErrorNote error={cfg.error} />
      <label class="wp-field"><span>Configuration (the JSON that <span class="wp-mono">webprint --config</span> reads)</span>
        <textarea rows="18" value={value} onInput={(e) => setText(e.target.value)} spellcheck={false} /></label>
      {errors && <ul class="wp-small">{Object.entries(errors).map(([k, v]) => <li key={k}><b>{k}</b>: {v}</li>)}</ul>}
      <div class="wp-row" style={{ marginTop: "8px" }}>
        <button class="wp-btn primary" type="button" onClick={save}>Save</button>
        <button class="wp-btn" type="button" onClick={() => download(exportName("webprint-config.json"), value, "application/json")}>Export</button>
        <button class="wp-btn" type="button" disabled={!api.has("resetConfig")} onClick={() => api.call("resetConfig").then(() => { setText(null); toast("Defaults restored"); }, (e) => toast(e.message, "error"))}>Reset to defaults</button>
      </div>
    </div>
  );
}

/** Classification thresholds of the open run (report.classify.config), read-only, with their basis */
function ClassifyConfig() {
  const { run } = useContext(Ctx);
  const c = run?.classify?.config;
  if (!c) return <div class="wp-muted wp-small" data-testid="cls-config-none">{run ? "Classification not in this report (engine < 0.2)." : "Open a run to see its classification thresholds."}</div>;
  const e = Object.entries(c).filter(([k]) => k !== "thresholds_basis");
  return (<>
    <p class="wp-small">Basis: <b>{c.thresholds_basis === "floors" ? "fixed floors (not tuned to this estate)" : c.thresholds_basis || "unknown"}</b>. These thresholds set execution labels only; they never change a score, verdict or campaign.</p>
    <dl class="wp-kv" data-testid="cls-config">{e.flatMap(([k, v]) => [<dt class="wp-mono" key={`k${k}`}>{k}</dt>, <dd key={`v${k}`}>{typeof v === "number" ? fmtNum(v, 3) : String(v)}</dd>])}</dl>
  </>);
}

export function SettingsView() {
  const { caps, api, toast } = useContext(Ctx);
  return (
    <div class="wp-grid cols-2">
      <Card title="Capabilities and compute ladder" sub="What this browser offers, measured at start-up, and the rung the benchmark chose.">
        <Ladder />
      </Card>
      <Card title="Browser capabilities"><CapsTable caps={caps} /></Card>
      <Card title="Configuration" sub="Grouped as the Python Config: sessions, detection thresholds, entity mode, allow-lists, sensitive routes, threat intel, patterns and extra sources.">
        <Config />
      </Card>
      <div style={{ gridColumn: "1 / -1", minWidth: 0 }}><AllowlistCard /></div>
      <Card title="Privacy" sub="Data stays in this browser profile, under your Splunk user. Browser storage is shared by everyone who uses this profile on this Splunk site.">
        <button class="wp-btn danger" type="button" disabled={!api.has("clear")} onClick={() => api.call("clear", { scope: "all" }).then(() => toast("Cleared this user's webprint data"), (e) => toast(e.message, "error"))}>Clear my data</button>
      </Card>
      <Card title="Stored baseline slices" sub="What this browser keeps of a baseline build, and for how long.">
        <SliceCacheSettings />
      </Card>
      <Card title="Classification thresholds" sub="Execution-label thresholds of the open run (read-only; DESIGN.md 13.14 L).">
        <ClassifyConfig />
      </Card>
      <CisaRulesCard />
      <ContextSettingsCard />
      <Card title="Traffic, payload and marks thresholds" sub="Traffic features, payload structure (S) and ARTEX marks (read-only).">
        <V017Thresholds />
      </Card>
      <Card title="KQL defaults" sub="The look-back and tables the KQL downloads start from.">
        <KqlDefaults />
      </Card>
      <Card title="Extra sources for marks" sub="AKS audit and DNS query names, read only for worker IDs and self-naming tokens.">
        <MarksSources />
      </Card>
    </div>
  );
}
